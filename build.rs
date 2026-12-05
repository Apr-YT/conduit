// 构建脚本：为 Windows 目标嵌入资源（版本信息 + 应用图标）
//
// 设计原则：**资源嵌入是可选增强，绝不能阻断构建**。
//   - 资源文件缺失（assets/Conduit.rc 未随仓库分发）时直接跳过，仅打印告警。
//   - 资源编译器不可用时（gnu 目标缺 windres、msvc 目标缺 rc.exe）降级跳过，
//     仅缺失图标/版本，不影响功能与编译 —— 保证任何环境都能产出可运行的 exe。
//
// 两块资源各自独立成败：
//   1. **版本资源（VS_VERSIONINFO）**：由本脚本按 `CARGO_PKG_VERSION` 生成。
//      `service.rs` 的「拒绝版本降级」读它；缺了不阻断构建，但 `update` 会退化为
//      「跳过降级检查」。为什么必须写进资源而不是运行期自报 `<exe> --version`：
//      资源数值在签名覆盖范围内，改了签名就失效，不可伪造；而 stdout 可以任意打印，
//      且读 stdout 会把判定绑死在输出格式上。
//   2. **图标（assets/Conduit.rc）**：纯装饰。
//
// ★ 为什么 gnu 分支**不用** embed-resource（重要，CI 上踩过的坑）
//   embed-resource 2.x 在 `#[cfg(target_env = "msvc")]` 下选模块 —— 而该 cfg 指的是
//   **编译 build script 的 host**，不是 cargo `--target` 指定的目标。于是：
//     msvc host + gnu target（CI 的 cross-compile 场景）
//     → 编译进 windows_msvc 分支 → 调 rc.exe 产出 **MSVC 格式 .lib**
//     → 链接用 gnu 的 x86_64-w64-mingw32-gcc → "file format not recognized" 失败。
//   即 embed-resource 会**按 host 而非 target 选工具**，混杂配置下必然出错。
//   故 gnu 目标下我们**自己显式调 windres** 生成 .o（COFF 目标文件），
//   绕开其 host 探测 —— 这样无论 host 是 gnu 还是 msvc 都正确。

use std::path::{Path, PathBuf};

fn main() {
    // 构建脚本自身变更必须触发重跑；版本号是生成内容的输入。
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let out_dir = std::env::var("OUT_DIR").expect("No OUT_DIR env var");

    // ── 1. 版本资源：先写 .rc，再编 ──
    match write_version_rc(&out_dir) {
        Ok(rc) => embed_rc(&rc, &out_dir, &target_env, "version"),
        Err(e) => eprintln!("cargo:warning=版本资源生成失败（{e}），update 将跳过降级检查"),
    }

    // ── 2. 图标 ──
    let rc_path = Path::new("assets/Conduit.rc");
    if rc_path.exists() {
        embed_rc(rc_path, &out_dir, &target_env, "icon");
    } else {
        eprintln!(
            "cargo:warning=未找到 {}，跳过图标嵌入（不影响功能）",
            rc_path.display()
        );
    }
}

/// 生成 `VS_VERSIONINFO` 资源脚本，版本号取自 `CARGO_PKG_VERSION`。
///
/// `FILEVERSION` 是四个 0..=65535 的数值，故预发布后缀（`-beta.1`）只取数字主段；
/// 字符串块里保留完整版本，方便 `属性 → 详细信息` 里对得上。
fn write_version_rc(out_dir: &str) -> Result<PathBuf, String> {
    let full = std::env::var("CARGO_PKG_VERSION")
        .map_err(|e| format!("读 CARGO_PKG_VERSION 失败: {e}"))?;
    let (major, minor, patch) = parse_triple(&full)?;

    let body = format!(
        r#"// 由 build.rs 生成，请勿手工编辑
#include <windows.h>

VS_VERSION_INFO VERSIONINFO
 FILEVERSION {major},{minor},{patch},0
 PRODUCTVERSION {major},{minor},{patch},0
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS VOS_NT_WINDOWS32
 FILETYPE VFT_APP
 FILESUBTYPE VFT2_UNKNOWN
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Conduit"
            VALUE "FileDescription", "Conduit LOCAL SYSTEM command relay"
            VALUE "FileVersion", "{full}"
            VALUE "InternalName", "Conduit"
            VALUE "OriginalFilename", "Conduit.exe"
            VALUE "ProductName", "Conduit"
            VALUE "ProductVersion", "{full}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );

    let path = Path::new(out_dir).join("version.rc");
    std::fs::write(&path, body).map_err(|e| format!("写 {} 失败: {e}", path.display()))?;
    Ok(path)
}

/// `1.5.0` / `1.5.0-beta.2` / `1.5.0+abc` → `(1, 5, 0)`。
fn parse_triple(v: &str) -> Result<(u16, u16, u16), String> {
    let core = v.split(['-', '+']).next().unwrap_or(v);
    let mut it = core.split('.');
    let mut next = || -> Result<u16, String> {
        match it.next() {
            None => Err(format!("版本号 `{v}` 不足三段（FILEVERSION 需要 X.Y.Z）")),
            Some(s) => s.parse::<u16>().map_err(|_| {
                format!("版本号 `{v}` 含非数字段 `{s}`（FILEVERSION 只接受 0..=65535）")
            }),
        }
    };
    Ok((next()?, next()?, next()?))
}

/// 把一个 `.rc` 编成链接器可直接消费的产物，并登记到 `rustc-link-arg`。
///
/// 用 `rustc-link-arg` 而不是 `-bins`：实测两者对 `cargo test` 的 harness 都生效
/// （harness 本身也是 bin kind），取更宽的那个，是为了将来新增非 bin 目标时
/// 不会静默丢掉版本资源。
fn embed_rc(rc: &Path, out_dir: &str, target_env: &str, tag: &str) {
    if target_env == "msvc" {
        let out_file = Path::new(out_dir).join(format!("Conduit-{tag}.lib"));
        // /I out_dir 不能省：version.rc 里 `#include <windows.h>` 与 windres 一样
        // 需要 include 搜索路径；/I assets 给图标的相对引用。
        let status = std::process::Command::new("rc.exe")
            .arg("/fo")
            .arg(&out_file)
            .arg("/I")
            .arg(out_dir)
            .arg("/I")
            .arg("assets")
            .arg(rc)
            .status();
        match status {
            Ok(s) if s.success() => println!("cargo:rustc-link-arg={}", out_file.display()),
            Ok(s) => eprintln!(
                "cargo:warning=rc.exe 编译 {} 失败(status={s:?})，跳过",
                rc.display()
            ),
            Err(e) => eprintln!("cargo:warning=未找到 rc.exe({e})，跳过 {}", rc.display()),
        }
    } else {
        // gnu 目标：显式调 windres 生成 COFF 目标文件，再由链接器直接消费。
        if !tool_available("windres") {
            eprintln!("cargo:warning=未找到 windres，跳过 {}", rc.display());
            return;
        }
        // 目标架构：gnu 下我们只关心 x64（本项目仅发布 x86_64-pc-windows-gnu）。
        // windres 默认按自身前缀推导位数，显式指明更稳。
        let res_obj = Path::new(out_dir).join(format!("Conduit-{tag}-res.o"));
        let status = std::process::Command::new("windres")
            .arg("--include-dir")
            .arg(out_dir)
            .arg("-I")
            .arg("assets")
            .arg(rc)
            .arg("-O")
            .arg("coff")
            .arg(&res_obj)
            .status();
        match status {
            Ok(s) if s.success() => println!("cargo:rustc-link-arg={}", res_obj.display()),
            Ok(s) => eprintln!(
                "cargo:warning=windres 编译 {} 失败(status={s:?})，跳过",
                rc.display()
            ),
            Err(e) => eprintln!(
                "cargo:warning=调用 windres 失败({e})，跳过 {}",
                rc.display()
            ),
        }
    }
}

/// 探测某个可执行文件是否在 PATH 中可用（仅判断能否启动）。
fn tool_available(name: &str) -> bool {
    std::process::Command::new(name)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}
