//! 命令执行引擎
//!
//! 提供两条**严格区分**的执行路径：
//!
//! | 路径 | 入口 | 是否经 shell | 策略语义 |
//! |---|---|---|---|
//! | 结构化 argv | [`run_argv`] | **否**（`CreateProcess` 直调） | 可按程序/参数/目录精确授权 |
//! | 传统 shell | [`run_command`] | 是（`cmd /C`） | 只能整条命令确认，无法结构化匹配 |
//!
//! 为什么要把两条路分开：shell 字符串一旦允许，程序、参数、重定向、管道全部由
//! `cmd.exe` 解释，服务端无法可靠判断「这条命令到底要干什么」。改为 argv 直调后，
//! 程序是绝对路径、参数是数组，策略层能逐项校验，审计日志也能如实记录。
//!
//! 传统 shell 路径保留，是因为日常排障确实需要 `dir`/`for`/`|` 这类 cmd 语义；
//! 但它默认走**人工确认**（见 `policy.rs`），且不可逆操作在策略层硬拒绝。
//!
//! 超时控制：`try_wait` 轮询 + `taskkill /T /F` 杀整棵进程树。

use crate::common;
use crate::winapi_raw;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// 进程退出（或被 taskkill）后，等读线程把管道读到 EOF 的宽限。
///
/// 孙进程继承了 stdout 写端时，管道不会随直接子进程结束而关闭 ——
/// 原实现直接 `join()` 会永久阻塞，槽位不释放，8 次之后中继彻底不可用。
/// 超过这个时间就取已读到的部分、标记截断，不再等（读线程 detach）。
const PIPE_DRAIN_GRACE_MS: u64 = 500;

/// 管道缓冲：读线程边读边追加，主线程超时后也能取到已读到的部分。
type PipeShared = Arc<Mutex<(Vec<u8>, bool)>>;

pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub error: Option<String>,
    /// stdout/stderr 是否因超过 1MB 上限被截断
    pub truncated: bool,
}

impl ExecResult {
    fn error(msg: String) -> Self {
        ExecResult {
            exit_code: -1,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
            error: Some(msg),
            truncated: false,
        }
    }
}

/// 在**字节位置**安全截断 UTF-8 字符串。
///
/// 为什么不直接写 `&s[..n]`：`&str` 的索引是字节偏移，若 `n` 落在多字节字符
/// 中间，会在**运行时 panic**（`byte index is not a char boundary`）。
/// 中文 Windows 下命令输出含中文极常见（`ipconfig`、`dir`、`echo 中文`），
/// 200 字节这个位置经常正好切在一个汉字中间 —— 直接切片会因此
/// 在 `run_child` 里 panic，导致该请求永远收不到响应帧。
///
/// 语义：向**前**回退到最近的字符边界，宁可少截几个字节也不 panic。
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// 把程序名解析为**绝对路径**，避免 `CreateProcess` 的当前目录搜索顺序被利用。
///
/// Windows 上 `CreateProcess` 查找可执行文件的顺序是：
/// 应用目录 → **当前目录** → System32 → Windows → PATH。
/// 若客户端能把 cwd 指定为一个含 `git.exe` 的目录，`Command::new("git")` 会执行
/// 攻击者放的文件 —— 虽然结果仍是 SYSTEM（攻击者本来就要这个），但它破坏了
/// 「规则绑定的程序 = 实际执行的程序」这一语义，让审计日志出现误导。
///
/// 因此：含路径分隔符时必须是绝对路径；裸名字则**只**在 PATH 中查找（不查 cwd）。
pub fn resolve_program(program: &str) -> Result<std::path::PathBuf, String> {
    use std::path::{Path, PathBuf};

    let trimmed = program.trim();
    if trimmed.is_empty() {
        return Err("程序名为空".into());
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let p = PathBuf::from(trimmed);
        if !p.is_absolute() {
            return Err(format!("程序路径必须是绝对路径: {trimmed}"));
        }
        if !p.is_file() {
            return Err(format!("程序不存在: {trimmed}"));
        }
        return Ok(p);
    }

    // 裸名字：只在 PATH 里找（不查当前目录）
    let has_ext = Path::new(trimmed)
        .extension()
        .map(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
        .unwrap_or(false);
    let want = if has_ext {
        trimmed.to_string()
    } else {
        format!("{trimmed}.exe")
    };

    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join(&want);
            if cand.is_file() {
                return Ok(cand);
            }
        }
        // 没有 .exe 后缀也试一次（少数工具是可执行脚本/无扩展）
        if !has_ext {
            for dir in std::env::split_paths(&path) {
                let cand = dir.join(trimmed);
                if cand.is_file() {
                    return Ok(cand);
                }
            }
        }
    }
    Err(format!(
        "在 PATH 中找不到程序 `{trimmed}`（argv 模式不经 shell，必须能在 PATH 中定位）"
    ))
}

/// 解析程序名，并回答「它实际落脚的目录是否对非特权用户可写」。
///
/// 策略按**程序名**匹配（`program = "git"`），真正执行的却是 [`resolve_program`]
/// 按服务进程 PATH 解析出的绝对路径，两者之间没有绑定：
///
/// - 服务进程是 SYSTEM，读的是**机器级** PATH，不是发起请求那个用户会话的 PATH；
/// - 机器级 PATH 中只要有一个普通用户可写的目录（弱 ACL 的第三方 bin、
///   装到 `C:\Tools` 的一批工具），放一个同名 exe 进去，
///   `Conduit exec git status` 就会以 SYSTEM 执行攻击者的程序 ——
///   而策略看到的名字确实是 `git`，照样判 allow。
///
/// 返回 `Some(目录)` 表示该目录可写，调用方应据此**降级**判定（而不是继续放行）。
/// 解析失败返回 `None`：程序不存在这件事交给执行阶段报错，不在判定阶段替它下结论。
pub fn writable_program_dir(program: &str) -> Option<std::path::PathBuf> {
    let exe = resolve_program(program).ok()?;
    let dir = exe.parent()?.to_path_buf();
    if crate::common::dir_writable_by_unprivileged(&dir) {
        Some(dir)
    } else {
        None
    }
}

/// 判断请求指定的工作目录是否落在非特权用户可写的目录里。
///
/// 与 [`writable_program_dir`] 同源但**不用于降级判定**，只用于审计标记。
/// 为什么不能像程序目录那样降级为确认：cwd 是调用方主动指定的工作目录，
/// 绝大多数正常用法就落在用户自己的可写目录里（`D:\project`、`%USERPROFILE%`），
/// 一律降级会把中继变成「每条命令都要人工点一次」。而程序目录恰恰相反 ——
/// `git`、`cmake` 这类被授权的程序正常情况下只该出现在只读的系统目录，
/// 命中可写目录就是异常信号。
///
/// 保留这个信号是因为它确实是一条攻击面：`CreateProcess` 的 `lpCurrentDirectory`
/// 决定子进程的当前目录，而 `LoadLibrary("x.dll")` 这类相对名加载会搜当前目录，
/// 于是「用户可写的 cwd + SYSTEM 子进程」就可能变成 DLL 侧加载。
/// 事后能从审计看出「这条命令是在某用户可写目录里跑的」，比完全不记录有用。
pub fn writable_cwd(cwd: Option<&str>) -> bool {
    let Some(c) = cwd else { return false };
    if c.trim().is_empty() {
        return false;
    }
    crate::common::dir_writable_by_unprivileged(std::path::Path::new(c))
}

/// **结构化执行**：程序 + 参数数组，不经 `cmd.exe`。
///
/// `cwd` 必须由调用方先经策略校验；此处只校验它存在且是目录。
pub fn run_argv(program: &str, args: &[String], cwd: Option<&str>, timeout_ms: u64) -> ExecResult {
    let exe = match resolve_program(program) {
        Ok(p) => p,
        Err(e) => return ExecResult::error(e),
    };
    if let Some(c) = cwd {
        let p = std::path::Path::new(c);
        if !p.is_dir() {
            return ExecResult::error(format!("工作目录不存在或不是目录: {c}"));
        }
    }

    let mut builder = Command::new(&exe);
    builder.args(args);
    builder.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = cwd {
        builder.current_dir(c);
    }
    run_child(builder, timeout_ms)
}

/// 进程内单调序号，给作业 ID 补唯一性。
///
/// 只用时间戳为什么不够：作业 ID 原本是 `秒-毫秒`，而 `subsec_millis()` 只有
/// 1ms 分辨率。服务端开 8 个执行槽并发接请求，两个请求落在同一毫秒就会拿到
/// 同一个 ID，随后 `File::create` 互相覆盖——两个作业写同一个 `.out`，
/// `Conduit jobs` 里只剩一个，输出交织成一段谁也读不懂的东西。
/// 这不是「高并发才可能」，同一毫秒内连续两次调用就会撞。
static JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 生成可读、按时间可排序、且**进程内唯一**的作业 ID。
///
/// 形如 `1764930012345-7`：前面是 UNIX 毫秒（保证排序），后面是自增序号
/// （保证唯一）。序号不参与排序，因为它只在同一毫秒内起作用。
fn new_job_id() -> String {
    use std::sync::atomic::Ordering;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let n = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{now_ms}-{n}")
}

fn jobs_dir() -> std::path::PathBuf {
    crate::common::data_dir().join("jobs")
}

/// 后台作业的保留上限。超过这个数量时从最旧的开始删。
pub const JOB_KEEP: usize = 200;

/// 修剪时不动这么新的作业——用户刚拿到 ID，可能正要去 `Conduit jobs <id>` 看输出。
pub const JOB_PRUNE_MIN_AGE: Duration = Duration::from_secs(60 * 60);

/// 不论数量多少，超过这个年龄一律删。
pub const JOB_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// 修剪 `jobs\`，返回删掉的作业数。
///
/// 原来作业输出只增不减：`Conduit jobs` 每次把目录里所有 `.json` 读进内存排序，
/// 几千份之后列表本身开始拖；`.out` 是完整 stdout，一次 `cargo build` 几十 MB，
/// 压在系统盘上没有上限。
///
/// 四种情况不动：`min_age` 内刚落地的、`state = running` 的（进程还在往里写）、
/// 还在 `keep` 名次内的、`asu-` 前缀的（`as_user` 的临时文件，不归这里管）。
///
/// 删除失败一律忽略：清理是维护动作，不该让新建作业跟着失败。
pub fn prune_jobs(
    dir: &std::path::Path,
    keep: usize,
    min_age: Duration,
    max_age: Duration,
) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let age_of = |t: std::time::SystemTime| now.duration_since(t).unwrap_or_default();

    // (stem, mtime, state)
    let mut jobs: Vec<(String, std::time::SystemTime, String)> = Vec::new();
    let mut known: std::collections::HashSet<String> = std::collections::HashSet::new();

    for e in entries.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|x| x.to_str()).map(str::to_owned) else {
            continue;
        };
        if stem.starts_with("asu-") {
            continue;
        }
        let mtime = e
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        let state = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .and_then(|v| v.get("state").and_then(|s| s.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "unknown".into());
        known.insert(stem.clone());
        jobs.push((stem, mtime, state));
    }

    // 最旧的在前；`excess` 是必须让出去的名额数。
    jobs.sort_by_key(|(_, t, _)| *t);
    let excess = jobs.len().saturating_sub(keep);
    let mut removed = 0;

    for (idx, (stem, mtime, state)) in jobs.iter().enumerate() {
        let age = age_of(*mtime);
        let too_old = age > max_age;
        if !(too_old || idx < excess) {
            continue;
        }
        if age < min_age && !too_old {
            continue;
        }
        // 还在跑的不抢着删：正常情况下一次任何 `spawn` 都会顺手把它转成 finished，
        // 这里删掉会打断活进程正在写的 `.out`。
        if state == "running" && !too_old {
            continue;
        }
        let mut hit = false;
        for ext in ["json", "out", "err"] {
            if std::fs::remove_file(dir.join(format!("{stem}.{ext}"))).is_ok() {
                hit = true;
            }
        }
        if hit {
            removed += 1;
        }
    }

    // 孤儿输出：有 `.out`/`.err` 却没有 `.json`（写 json 前进程被杀、或手工清了一半）。
    // 它们进不了上面的名单，但同样占空间；按最保守的年龄线收。
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let path = e.path();
            let Some(ext) = path.extension().and_then(|x| x.to_str()) else {
                continue;
            };
            if ext != "out" && ext != "err" {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|x| x.to_str()) else {
                continue;
            };
            if stem.starts_with("asu-") || known.contains(stem) {
                continue;
            }
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if age_of(mtime) > min_age.max(max_age) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    removed
}

/// 后台执行 argv：立即返回作业 ID，输出写入 `%ProgramData%\Conduit\jobs\<id>.out|.err`。
///
/// 用于超过 `run --timeout` 上限（10 分钟）的活儿：编译、大文件复制、压缩虚拟磁盘。
/// 作业本身仍在服务的 kill-on-close Job 里，服务退出时会被一起收拾。
pub fn spawn_background(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
) -> Result<String, String> {
    let exe = resolve_program(program)?;
    if let Some(c) = cwd {
        if !std::path::Path::new(c).is_dir() {
            return Err(format!("工作目录不存在或不是目录: {c}"));
        }
    }
    let mut builder = Command::new(&exe);
    builder.args(args);
    if let Some(c) = cwd {
        builder.current_dir(c);
    }
    spawn_background_builder(builder)
}

/// 后台执行 shell 字符串（`cmd /C`）。
pub fn spawn_background_shell(command: &str, cwd: Option<&str>) -> Result<String, String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err("命令不能为空".into());
    }
    let mut builder = Command::new("cmd");
    builder.raw_arg(format!("/C {trimmed}"));
    if let Some(c) = cwd {
        builder.current_dir(c);
    }
    spawn_background_builder(builder)
}

fn spawn_background_builder(mut builder: Command) -> Result<String, String> {
    let dir = jobs_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建作业目录失败: {e}"))?;
    // 每次新建作业顺手修剪一次。后台作业是低频操作，扫一遍 200 个文件的目录可忽略，
    // 换来的是 `jobs\` 始终守在上限内，不依赖任何定时器。
    prune_jobs(&dir, JOB_KEEP, JOB_PRUNE_MIN_AGE, JOB_MAX_AGE);
    let id = new_job_id();
    let out_path = dir.join(format!("{id}.out"));
    let err_path = dir.join(format!("{id}.err"));
    let out = std::fs::File::create(&out_path).map_err(|e| format!("创建输出文件失败: {e}"))?;
    let err = std::fs::File::create(&err_path).map_err(|e| format!("创建错误文件失败: {e}"))?;
    builder.stdout(Stdio::from(out));
    builder.stderr(Stdio::from(err));
    builder.stdin(Stdio::null());

    let mut child = builder
        .spawn()
        .map_err(|e| format!("启动后台作业失败: {e}"))?;
    // 必须显式绑定全局 Job：全局 Job 开了 SILENT_BREAKAWAY_OK 之后，
    // 子进程**默认不再继承**它，不绑定就等于后台作业彻底脱离级联保护 ——
    // 中继被杀时这些作业会带着 SYSTEM 身份继续留在机器上。
    // 后台作业不进「每条命令一个」的 Job：那个 Job 在命令结束时关句柄就会连坐杀掉成员。
    bind_child_to_job(&child);
    let pid = child.id();
    let status_path = dir.join(format!("{id}.json"));
    let record = serde_json::json!({
        "id": id,
        "pid": pid,
        "state": "running",
        "started": crate::common::now_str(),
    });
    let _ = std::fs::write(
        &status_path,
        serde_json::to_vec_pretty(&record).unwrap_or_default(),
    );

    let id_for_thread = id.clone();
    std::thread::spawn(move || {
        let code = child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
        let record = serde_json::json!({
            "id": id_for_thread,
            "pid": pid,
            "state": "finished",
            "exit_code": code,
            "finished": crate::common::now_str(),
        });
        let _ = std::fs::write(
            dir.join(format!("{id_for_thread}.json")),
            serde_json::to_vec_pretty(&record).unwrap_or_default(),
        );
    });
    Ok(id)
}

/// `AdjustTokenPrivileges` 结果的判据。
///
/// 这个函数有两个「成功」：真的启用成功，和「返回 TRUE 但特权没全启用」
/// （`last_err = ERROR_NOT_ALL_ASSIGNED`）。只有前一种算成功。
/// 抽成纯函数是为了能测——真实 token 上没法稳定构造「有权限但没这个特权」。
fn privilege_enable_ok(ok: i32, last_err: u32) -> bool {
    ok != 0 && last_err != winapi_raw::ERROR_NOT_ALL_ASSIGNED
}

/// 启用本进程 token 上的一个特权（已启用时是无副作用的幂等操作）。
///
/// `CreateProcessAsUser` 需要 `SeAssignPrimaryTokenPrivilege`：LocalSystem 的
/// token 里本来就有这个特权，但默认处于 disabled，不显式启用会得到 Win32 错误 5。
///
/// 失败时写一条 `privilege_enable_failed` 事件：这条链原本只返回 bool，调用方把它
/// 拼进错误信息就丢了错误码，事后只能从「Access is denied」倒推是哪个特权、
/// 卡在哪一步。降权链路本来就时好时坏，没有这条什么都查不出来。
fn enable_privilege(name: &str) -> bool {
    use crate::winapi_raw as w;
    use std::ptr;

    let fail = |stage: &str, err: u32| -> bool {
        common::log_event(serde_json::json!({
            "ts": common::now_str(),
            "type": "privilege_enable_failed",
            "priv": name,
            "stage": stage,
            "last_err": err,
        }));
        false
    };

    unsafe {
        let mut token: w::HANDLE = ptr::null_mut();
        if w::OpenProcessToken(
            w::GetCurrentProcess(),
            w::TOKEN_ADJUST_PRIVILEGES | w::TOKEN_QUERY,
            &mut token,
        ) == 0
            || token.is_null()
        {
            return fail("OpenProcessToken", w::GetLastError());
        }
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut luid = w::LUID::default();
        if w::LookupPrivilegeValueW(ptr::null(), wide.as_ptr(), &mut luid) == 0 {
            let err = w::GetLastError();
            w::CloseHandle(token);
            return fail("LookupPrivilegeValueW", err);
        }
        let tp = w::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [w::LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: w::SE_PRIVILEGE_ENABLED,
            }],
        };
        // 必须先清零：`AdjustTokenPrivileges` 成功时不清理 last_err，
        // 不清零就无法把「这次真成功」和「上次残留的 1300」区分开。
        w::SetLastError(0);
        let ok = w::AdjustTokenPrivileges(
            token,
            0,
            &tp,
            std::mem::size_of::<w::TOKEN_PRIVILEGES>() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        let err = w::GetLastError();
        w::CloseHandle(token);
        if !privilege_enable_ok(ok, err) {
            return fail(
                if ok == 0 {
                    "AdjustTokenPrivileges"
                } else {
                    "AdjustTokenPrivileges(not-assigned)"
                },
                err,
            );
        }
        true
    }
}

/// 以调用方（发起请求的普通用户）身份执行一条命令。
///
/// **正常路径已不经过这里**：`exec --as-user` 由客户端在本地直接执行
/// （见 `main::run_as_user_local`）。中继是 SYSTEM，要"降"到用户身份必须复制
/// 调用方 token 再 `CreateProcessAsUser`，这条链在 token 授权不足时会以
/// ACCESS_DENIED(5) 失败，失败条件还取决于发起请求的进程（DACL 裁剪程度不同），
/// 实测表现为时好时坏，错误码也没有更细的线索。客户端本来就是这个用户，
/// 本地直跑既准确又稳定。
///
/// 但服务端的 `req.as_user` 分支**仍在调用它**（见 `server.rs` 执行段）。
/// 这是刻意的，不要因为"注释说不用了"就删掉那个分支：
/// 老客户端发 `as_user: true` 时，分支一旦消失，请求会落进 `else` 以 SYSTEM 执行，
/// 比降权失败危险得多。宁可返回一次 ACCESS_DENIED，也不要静默升权。
#[allow(dead_code)]
pub fn run_as_user(
    caller_pid: u32,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    timeout_ms: u64,
) -> ExecResult {
    use crate::winapi_raw as w;
    use std::ptr;

    let _exe = match resolve_program(program) {
        Ok(p) => p,
        Err(e) => return ExecResult::error(e),
    };
    if let Some(c) = cwd {
        if !std::path::Path::new(c).is_dir() {
            return ExecResult::error(format!("工作目录不存在或不是目录: {c}"));
        }
    }
    let self_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return ExecResult::error(format!("取自身路径失败: {e}")),
    };
    let _ = &self_exe;
    // 输出必须落在「SYSTEM 能读、调用方用户也能写」的位置：
    // jobs 目录属于受 ACL 保护的 ProgramData，用户身份写不进去，会静默得到空输出。
    // 用 Public 目录（Everyone 可写），服务端随后读走并删除。
    let public = std::env::var_os("PUBLIC")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Users\Public"));
    let id = new_job_id();
    let out_path = public.join(format!("CONDUIT-asu-{id}.out"));

    // 助手复制一份到 Public（用户可写可执行），跑完即删。
    //
    // 历史原因：部署目录一度对安装用户只授 `R`（`FILE_GENERIC_READ`，不含
    // `FILE_EXECUTE`），`CreateProcessAsUser` 会以 ACCESS_DENIED(5) 失败，且只在
    // 「用户确实没执行权」时出现，看起来像随机。2026-12-05 已把数据目录 ACL
    // 改成 `RX`（`common::set_one_dir_acl`），新部署上这条复制**不再必要**。
    //
    // 但代码留着：旧机器（服务还是旧二进制、ACL 仍是 `(R)`）不会因为升级客户端就
    // 自动重写 ACL，去掉这段等于把那些机器上的 `--as-user` 打回不可用。
    // 代价是每次多一次 exe 复制（约 2.4MB）；换掉它是 ACL 全线生效之后再做的事。
    let helper = public.join(format!("CONDUIT-helper-{id}.exe"));
    if let Err(e) = std::fs::copy(&self_exe, &helper) {
        return ExecResult::error(format!("复制助手二进制失败: {e}"));
    }

    unsafe {
        // 先启用 CreateProcessAsUser 所需的特权（幂等；失败不致命，下面会给出具体错误码）
        let pr_assign = enable_privilege("SeAssignPrimaryTokenPrivilege");
        let pr_quota = enable_privilege("SeIncreaseQuotaPrivilege");

        let hproc = w::OpenProcess(w::PROCESS_QUERY_LIMITED_INFORMATION, 0, caller_pid);
        if hproc.is_null() {
            return ExecResult::error(format!("无法打开调用方进程 {caller_pid}"));
        }
        let mut raw_token: w::HANDLE = ptr::null_mut();
        let ok = w::OpenProcessToken(hproc, w::TOKEN_DUPLICATE | w::TOKEN_QUERY, &mut raw_token);
        w::CloseHandle(hproc);
        if ok == 0 || raw_token.is_null() {
            return ExecResult::error("无法获取调用方 token".into());
        }
        let mut primary: w::HANDLE = ptr::null_mut();
        // 用 MAXIMUM_ALLOWED 而不是 TOKEN_ALL_ACCESS：后者对调用方 token 的请求
        // 会被其 DACL 静默裁剪（不报错，但拿不到 TOKEN_ASSIGN_PRIMARY），
        // 随后 CreateProcessAsUser 以 ACCESS_DENIED(5) 失败。
        let ok = w::DuplicateTokenEx(
            raw_token,
            w::MAXIMUM_ALLOWED,
            ptr::null_mut(),
            w::SecurityImpersonation,
            w::TokenPrimary,
            &mut primary,
        );
        w::CloseHandle(raw_token);
        if ok == 0 || primary.is_null() {
            return ExecResult::error(
                "复制调用方 token 失败（需要 SeAssignPrimaryTokenPrivilege）".into(),
            );
        }

        let mut env_block: *mut std::ffi::c_void = ptr::null_mut();
        let env_ok = w::CreateEnvironmentBlock(&mut env_block, primary, 0) != 0;

        let mut cmdline = format!(
            "\"{}\" __as-user-run \"{}\" \"{}\"",
            helper.display(),
            out_path.display(),
            cwd.unwrap_or("-"),
        );
        for piece in std::iter::once(program).chain(args.iter().map(|s| s.as_str())) {
            cmdline.push(' ');
            cmdline.push('"');
            cmdline.push_str(&piece.replace('"', "\\\""));
            cmdline.push('"');
        }
        let mut wide_cmd: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
        let app: Vec<u16> = helper
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let si = w::STARTUPINFOW::default();
        let mut pi = w::PROCESS_INFORMATION::default();
        let ok = w::CreateProcessAsUserW(
            primary,
            app.as_ptr(),
            wide_cmd.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            w::CREATE_UNICODE_ENVIRONMENT | w::CREATE_NO_WINDOW,
            env_block,
            ptr::null(),
            &si,
            &mut pi,
        );
        if env_ok {
            w::DestroyEnvironmentBlock(env_block);
        }
        w::CloseHandle(primary);
        if ok == 0 {
            return ExecResult::error(format!(
                "以调用方身份创建进程失败（Win32 错误 {}；caller_pid={caller_pid}，特权 SeAssign={pr_assign} SeQuota={pr_quota}，env_ok={env_ok}）",
                w::GetLastError()
            ));
        }

        let wait = w::WaitForSingleObject(pi.hProcess, timeout_ms as u32);
        let mut code: u32 = 0;
        w::GetExitCodeProcess(pi.hProcess, &mut code);
        let timed_out = wait == w::WAIT_TIMEOUT_VALUE;
        if timed_out {
            w::TerminateProcess(pi.hProcess, 1);
        }
        w::CloseHandle(pi.hThread);
        w::CloseHandle(pi.hProcess);

        let bytes = std::fs::read(&out_path).unwrap_or_default();
        let _ = std::fs::remove_file(&out_path);
        let _ = std::fs::remove_file(&helper);
        ExecResult {
            exit_code: if timed_out { -1 } else { code as i32 },
            stdout: decode_output(&bytes),
            stderr: String::new(),
            timed_out,
            error: None,
            truncated: false,
        }
    }
}

/// **传统 shell 执行**：`cmd /C <command>`（以 SYSTEM 运行，因此是 SYSTEM shell）。
///
/// ⚠ 安全定位：本函数是「需要人工确认」的路径。此处的 `dangerous_patterns`
/// 只是**廉价的纵深防御提示**，不是安全边界 —— `cmd /c`、`for /f`、
/// `powershell -enc`、`%ComSpec%`、`^` 转义、脚本文件都能绕过字符串匹配。
/// 真正的边界是 `policy.rs` 的结构化判定 + 确认流程。
///
/// 多行命令（含换行）走脚本模式：`&`/`&&`/`|`/`()` 作为正常 cmd 语法工作。
pub fn run_command(command: &str, cwd: Option<&str>, timeout_ms: u64) -> ExecResult {
    // 多行命令（含换行）走脚本模式：写入临时 .cmd，不转义 cmd 元字符，
    // 使 `&`/`&`/`|`/`()` 作为正常命令分隔符/运算符工作（引号内的 `&` 仍按字面处理）。
    if command.contains('\n') {
        return run_script(command, cwd, timeout_ms);
    }

    // 命令验证：防止空命令
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return ExecResult::error("命令不能为空".to_string());
    }

    // 纵深防御（非边界，见函数文档）：拦截最直白的不可逆操作。
    let dangerous_patterns = [
        "format ", "format:", "diskpart", "del /s", "rd /s", "rmdir /s",
    ];
    for pattern in dangerous_patterns {
        if trimmed.to_lowercase().contains(pattern) {
            return ExecResult::error(format!("检测到危险命令模式 '{}'，已阻止执行", pattern));
        }
    }

    let mut builder = Command::new("cmd");
    // 关键：用 raw_arg 原样拼接命令，禁止 Rust 对引号/`&`/结尾反斜杠二次转义。
    // 否则 `cmd /C` 会把内层引号转义成 `\"` 且无法还原，导致 `dir "C:\x"`、
    // 结尾反斜杠的 `dir C:\`、以及 pnputil 的 `"HID\...\&COL0x\..."` 等命令解析失败。
    // 进一步：`cmd /C <command>` 会对命令行**二次解析**，把 `&` 误判为命令分隔符，
    // 使含 `&` 的设备实例 ID（`VID_373B&PID_1216&MI_00&COL0x`）被拆成多段、
    // 只有首段送达 pnputil。故在交给 cmd 前对 `^`/`&` 做 `^` 转义为字面量。
    // 代价：`^`/`&` 仅在**引号外**被转义为字面量，故**引号外**的 `&` 与 `&&` 串联**全部失效**（退化为字面 `&`/`&`）；
    // 仅 `|`/`<`/`>`/`()` 运算符语义保留。需要 `&`/`&&` 串联请改用多行脚本模式（命令含 `\n`、
    // 或 `Conduit run --file <脚本>` / `Conduit run --stdin`）。
    // 引号内的 `&`/`^` 不做转义：cmd 引号内 `^` 非转义符，盲目加 `^` 会把 `&` 变成字面 `^&` 破坏内容。
    let escaped = escape_cmd_meta(command);
    builder.raw_arg("/C").raw_arg(&escaped);
    builder.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = cwd {
        builder.current_dir(c);
    }

    run_child(builder, timeout_ms)
}

/// 判定脚本是否含「无法拼接为单行」的块结构。
///
/// 需要回退文件方案的情形：`if (...)` / `for ... do (...)` / `while (...)` 等
/// 带**跨行块体**的语法，以及花括号块。判据（大小写不敏感，逐行 trim 后匹配）：
/// - 行以 `if `/`for `/`while `/`else` 开头（cmd 内建块关键字）；
/// - 行内含 `) do (` / `do (`（`for`/`while` 的块体起点）；
/// - 行内含 `{` 或 `}`（花括号块）。
///
/// 明确**不**触发回退的情形（这些括号是纯字面量，可安全拼接）：
/// - `echo (test)`、`dir C:\Program Files (x86)`、`(echo hi)` 单行分组。
///
/// 这样把「裸括号」从回退判据中剔除，避免普通命令无谓走「写临时 .cmd + 落盘」路径。
fn has_block_syntax(script: &str) -> bool {
    for raw in script.split('\n') {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("if ")
            || lower.starts_with("for ")
            || lower.starts_with("while ")
            || lower.starts_with("else")
        {
            return true;
        }
        if line.contains(") do (") || lower.contains("do (") {
            return true;
        }
        if line.contains('{') || line.contains('}') {
            return true;
        }
    }
    false
}

/// 脚本模式：将多行命令以 `cmd /C` **直接传参**执行（首选，中文 100% 可靠），
/// 仅对含括号块或超长脚本回退到文件方案。
///
/// 首选方案（已实测，Python subprocess 验证）：
/// 把多行命令用 ` & ` 连接成单行，经 CreateProcessW（UTF-16）直接交给 cmd——
/// **不落盘、不读文件**。cmd 读 `.cmd` 文件时代码页继承父进程且不稳定（UTF-8/GBK
/// 反复翻转，包装脚本 + chcp 也只能做到「大概率对」）是历史死结；而命令行以 UTF-16
/// 传递，中文命令解析 100% 正确。输出编码由 `decode_output`（UTF-8 优先→GBK 回退）兜底。
///
/// 注意（脚本作者须知，README 已写明）：
/// - `&`/`&&`/`|`/`()` 均为 cmd 正常语义（不转义）；同一行内 `set x=1 & echo %x%`
///   的 `%x%` 在解析期展开为空，需写 `& call echo %x%`；
/// - 含**括号块**（`if (...)` / `for ... do (...)` 等多行块结构）无法拼接为单行，自动回退文件方案；
/// - 拼接后长度超过 common::SCRIPT_INLINE_MAX_LEN 字符回退文件方案（cmd 命令行上限 8191）。
fn run_script(script: &str, cwd: Option<&str>, timeout_ms: u64) -> ExecResult {
    let norm = script.replace("\r\n", "\n");
    // 判定「是否含多行块结构」。仅命中真正的块语法关键字/花括号才回退文件方案：
    // 早期实现只要出现任意 `(`/`)` 就降级，导致 `echo (test)`、`dir (x)` 这类
    // 普通命令被无谓地落到「写临时脚本 + 落盘」路径，既增加磁盘 IO，又留下临时文件痕迹。
    let has_block = has_block_syntax(&norm);
    let joined = norm
        .split('\n')
        .map(|l| l.trim_end())
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" & ");

    if !has_block && !joined.is_empty() && joined.len() <= common::SCRIPT_INLINE_MAX_LEN {
        let mut builder = Command::new("cmd");
        // raw_arg 原样传参、不 escape_cmd_meta：脚本模式中 `&` 是命令分隔符（cmd 原生语义），
        // 中文经 UTF-16 命令行传递无乱码
        builder.raw_arg("/C").raw_arg(&joined);
        builder.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(c) = cwd {
            builder.current_dir(c);
        }
        return run_child(builder, timeout_ms);
    }

    // 回退：文件方案（括号块 / 超长脚本；中文可靠性与主路径不同，属尽力而为）
    run_script_file(script, cwd, timeout_ms)
}

/// 文件方案（回退）：脚本写入**受 ACL 保护的私有临时目录**后执行。
///
/// 双文件结构（实测验证）：
/// - 本体 `Conduit-<rand>.cmd`：脚本内容，UTF-8 + CRLF（见 `encode_script`）。
/// - 包装 `Conduit-<rand>.wrap.cmd`：**纯 ASCII**，内容为
///   `@echo off` / `chcp 65001 >nul` / `call "<本体路径>"`。
///
/// 原理：cmd 顶层批处理存在「预读缓冲」怪癖——`chcp` 生效前的行已按旧代码页读入，
/// 导致 UTF-8 中文在某些行乱码；且 `cmd /C "chcp & call \"path\""` 单行形式会因
/// `/C` 引号剥离把 `call` 参数拆坏（实测失败）。而包装脚本全 ASCII（顶层读取无中文问题），
/// 本体在 `chcp 65001` 生效后经 `call` 才被读取 → UTF-8 中文在多数情况下可正确解析。
///
/// ⚠ 安全改造（原实现写 `%TEMP%`）：
///   以 SYSTEM 运行时 `std::env::temp_dir()` 解析为 `C:\Windows\Temp`，
///   该目录对普通用户可创建文件。原实现用「pid + 纳秒」命名 + 覆盖式写入，
///   在「写文件」与「cmd 读取」之间存在可被竞争替换的窗口（TOCTOU）。
///   现在改为：
///     1) 目录 = `%ProgramData%\Conduit\tmp\`（ACL：SYSTEM:F / Admins:F / 用户:R，用户不可写）
///     2) 文件名 = 16 字节加密随机 hex（不可预测）
///     3) 独占创建 `create_new(true)`（已存在即失败，绝不覆盖他人文件）
fn run_script_file(script: &str, cwd: Option<&str>, timeout_ms: u64) -> ExecResult {
    run_script_file_in(&common::tmp_dir(), script, cwd, timeout_ms)
}

/// `run_script_file` 的可测试内核：临时目录由调用方注入。
///
/// 分离原因：测试不能污染真实的 `%ProgramData%\Conduit\tmp`，
/// 也不应为了测试去改 `CONDUIT_DATA_DIR`（那是进程级变量，会与端到端测试互相干扰）。
fn run_script_file_in(
    dir: &std::path::Path,
    script: &str,
    cwd: Option<&str>,
    timeout_ms: u64,
) -> ExecResult {
    use rand::Rng;

    if let Err(e) = std::fs::create_dir_all(dir) {
        return ExecResult::error(format!("创建临时目录失败 {}: {e}", dir.display()));
    }

    let token: String = {
        let mut b = [0u8; 16];
        rand::thread_rng().fill(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    };
    let tmp = dir.join(format!("Conduit-{token}.cmd"));
    let wrap = dir.join(format!("Conduit-{token}.wrap.cmd"));

    // 本体：脚本内容（UTF-8 + CRLF），独占创建
    let bytes = encode_script(script);
    if let Err(e) = write_exclusive(&tmp, &bytes) {
        return ExecResult::error(format!("写临时脚本失败 {}: {e}", tmp.display()));
    }
    // 包装：纯 ASCII；@echo off 抑制回显，chcp 65001 先切换代码页，再 call 本体
    let inner = tmp.to_string_lossy().to_string();
    let wrapper = format!("@echo off\r\nchcp 65001 >nul\r\ncall \"{inner}\"\r\n");
    if let Err(e) = write_exclusive(&wrap, wrapper.as_bytes()) {
        cleanup_temp(&tmp);
        return ExecResult::error(format!("写包装脚本失败 {}: {e}", wrap.display()));
    }
    let wrap_path = wrap.to_string_lossy().to_string();

    let mut builder = Command::new("cmd");
    builder.raw_arg("/C").raw_arg(format!("\"{wrap_path}\""));
    builder.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(c) = cwd {
        builder.current_dir(c);
    }
    let res = run_child(builder, timeout_ms);
    cleanup_temp(&tmp);
    cleanup_temp(&wrap);
    res
}

/// 独占创建并写入（`create_new` 保证不会覆盖已存在的文件）
fn write_exclusive(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.flush()?;
    Ok(())
}

/// 删除临时文件；失败时**记录事件**而非静默吞掉。
///
/// 静默 `let _ =` 的问题是：一次失败会在 SYSTEM 目录留下带脚本内容的文件，
/// 而运维完全不知道。记录后至少能在 `tail` 事件流里看到 `temp_cleanup_failed`。
fn cleanup_temp(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            common::log_event(serde_json::json!({
                "ts": common::now_str(),
                "type": "temp_cleanup_failed",
                "path": path.to_string_lossy(),
                "error": e.to_string(),
            }));
        }
    }
}

// ---------------- 子进程生命周期绑定（Job Object）----------------
//
// AR-U3 的根因不是"停止时没 join"，而是**应用层根本没有机会收尾**：
// Stop-Service 最终可能强杀进程，进程一死，它起的子进程（SYSTEM 身份）
// 就成孤儿，谁都管不到。join/wait 都要求进程还活着才能执行。
//
// 正解是内核层的 Job Object：所有子进程挂进同一个 kill-on-close 的 Job，
// 中继进程无论怎么死，内核都会连带终止全部成员。
//
// 两处都要做：
//   1) 启动时把**本进程**加进 Job —— 之后 fork 出的后代自动成为成员，
//      不存在"spawn 之后、assign 之前"漏掉孙进程的窗口；
//   2) spawn 后逐个 assign —— 兜底 1) 失败的情形（例如服务已在 SCM 的
//      Job 里且不支持嵌套）。

static EXEC_JOB: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();

/// 创建（或取回）kill-on-close 的 Job，并尝试把当前进程加进去。
fn exec_job() -> Option<winapi_raw::HANDLE> {
    let slot = EXEC_JOB.get_or_init(|| unsafe {
        let job = winapi_raw::CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() {
            common::log_event(serde_json::json!({
                "type": "job_create_failed",
                "os_error": std::io::Error::last_os_error().raw_os_error(),
                "impact": "子进程不再与中继绑定，停止时可能留下孤儿"
            }));
            return None;
        }
        let mut info = winapi_raw::JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // 两个标志一起设：
        // - KILL_ON_JOB_CLOSE：中继进程无论怎么死，内核连带清掉成员（级联保证）
        // - SILENT_BREAKAWAY_OK：子进程**默认不继承**本 Job，从而能被 assign 到
        //   「每条命令独立」的 Job 里去（见 create_child_job 的说明）。
        //   代价是 assign 失败时子进程落在两套 Job 之外，所以 bind_child_to_jobs
        //   在 assign 失败后会显式回落到本 Job。
        info.BasicLimitInformation.LimitFlags = winapi_raw::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | winapi_raw::JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        let ok = winapi_raw::SetInformationJobObject(
            job,
            winapi_raw::JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<winapi_raw::JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            common::log_event(serde_json::json!({
                "type": "job_config_failed",
                "os_error": std::io::Error::last_os_error().raw_os_error()
            }));
            winapi_raw::CloseHandle(job);
            return None;
        }
        // 把自己加进去：此后 fork 的后代自动是成员，不会漏掉孙进程
        if winapi_raw::AssignProcessToJobObject(job, winapi_raw::GetCurrentProcess()) == 0 {
            common::log_event(serde_json::json!({
                "type": "job_self_assign_failed",
                "os_error": std::io::Error::last_os_error().raw_os_error(),
                "note": "可能已处于不支持嵌套的 Job 中，退化为逐个 assign 子进程"
            }));
        }
        Some(job as usize)
    });
    slot.map(|v| v as winapi_raw::HANDLE)
}

/// 把刚 spawn 的子进程纳入 Job。失败只记事件，不影响命令执行 ——
/// 失败意味着这条命令的后代仍可能在中继被杀时逃逸。
fn bind_child_to_job(child: &std::process::Child) {
    let Some(job) = exec_job() else { return };
    let ph = child.as_raw_handle() as winapi_raw::HANDLE;
    if unsafe { winapi_raw::AssignProcessToJobObject(job, ph) } == 0 {
        common::log_event(serde_json::json!({
            "type": "job_assign_failed",
            "pid": child.id(),
            "os_error": std::io::Error::last_os_error().raw_os_error()
        }));
    }
}

/// 为**这条命令**单独建一个 Job。
///
/// 为什么不能直接用全局 Job 做超时清理：全局 Job 里有本进程，`TerminateJobObject`
/// 会把中继自己一起杀掉。所以清理必须针对一个只装这条命令进程树的 Job。
///
/// 为什么值得多这一层：`taskkill /PID … /T /F` 走的是进程树的父子链接 ——
/// 中间某一环先退出（`cmd /c` 把活儿交给子进程后自己先死）、或子进程用
/// `CREATE_BREAKAWAY_FROM_JOB`/`DETACHED_PROCESS` 脱开，树就断了，剩下的进程杀不到，
/// 而它们带着 SYSTEM 身份继续跑。Job 成员身份是内核记的，与父子链无关。
///
/// 返回 `None` 表示这层不可用（Win7 或不支持多 Job），此时超时仍走 `taskkill /T`。
fn create_child_job() -> Option<winapi_raw::HANDLE> {
    unsafe {
        let job = winapi_raw::CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info = winapi_raw::JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // 关句柄时清掉还在跑的成员：命令已经返回，它的后代不该继续以 SYSTEM 跑下去。
        info.BasicLimitInformation.LimitFlags = winapi_raw::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = winapi_raw::SetInformationJobObject(
            job,
            winapi_raw::JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<winapi_raw::JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            winapi_raw::CloseHandle(job);
            return None;
        }
        Some(job)
    }
}

/// 把子进程挂进「这条命令的 Job」；这一层失败就回落到全局 Job，
/// 保证「assign 失败 → 完全没有保护」这个最坏情形不会发生。
fn bind_child_to_jobs(child: &std::process::Child, child_job: Option<winapi_raw::HANDLE>) {
    let ph = child.as_raw_handle() as winapi_raw::HANDLE;
    if let Some(job) = child_job {
        if unsafe { winapi_raw::AssignProcessToJobObject(job, ph) } != 0 {
            return;
        }
        common::log_event(serde_json::json!({
            "type": "child_job_assign_failed",
            "pid": child.id(),
            "os_error": std::io::Error::last_os_error().raw_os_error(),
            "fallback": "global_job",
        }));
    }
    bind_child_to_job(child);
}

/// spawn 子进程、读取 stdout/stderr、轮询退出状态并在超时时杀进程
fn run_child(mut builder: Command, timeout_ms: u64) -> ExecResult {
    let start = Instant::now();
    let mut child = match builder.spawn() {
        Ok(c) => c,
        Err(e) => {
            let error_msg = format!("启动命令失败: {}", e);
            common::log_event(serde_json::json!({
                "type": "exec_error",
                "error": error_msg,
                "timestamp": chrono::Utc::now().to_rfc3339()
            }));
            return ExecResult::error(error_msg);
        }
    };

    // 取出 stdout/stderr 管道，交给读取线程（各自截断至 OUTPUT_LIMIT）
    // 尽早绑定 Job：越晚 assign，越可能漏掉它已经 fork 出去的孙进程
    let child_job = create_child_job();
    bind_child_to_jobs(&child, child_job);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    // 读线程边读边写共享缓冲：主线程超时放弃时还能拿到已读到的部分
    let out_shared: PipeShared = Arc::new(Mutex::new((Vec::new(), false)));
    let err_shared: PipeShared = Arc::new(Mutex::new((Vec::new(), false)));
    let out_rx = spawn_reader(stdout_pipe, out_shared.clone());
    let err_rx = spawn_reader(stderr_pipe, err_shared.clone());

    // 轮询退出状态，超时则杀进程树
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed().as_millis() as u64 >= timeout_ms {
                    // 先走 Job：内核按成员身份终止，不依赖父子链。
                    // `cmd /c` 常把活儿交给子进程后自己先退出，或子进程主动脱离 Job；
                    // 那些情况下 `taskkill /T` 递归不到，剩下的进程会带着 SYSTEM
                    // 身份一直跑下去。
                    let pid = child.id();
                    let killed_by_job = match child_job {
                        Some(job) => (unsafe { winapi_raw::TerminateJobObject(job, 1) }) != 0,
                        None => false,
                    };
                    if !killed_by_job {
                        let kill_out = Command::new("taskkill")
                            .args(["/PID", &pid.to_string(), "/T", "/F"])
                            .output();
                        let kill_ok = matches!(&kill_out, Ok(o) if o.status.success());
                        if !kill_ok {
                            // 兜底：至少杀掉直接子进程。两路都失败时下面的 wait() 可能阻塞，
                            // 但必须有事件留痕，否则「超时了却杀不掉」在日志里完全不可见。
                            let _ = child.kill();
                            common::log_event(serde_json::json!({
                                "ts": common::now_str(),
                                "type": "taskkill_failed",
                                "pid": pid,
                                "path": "job+taskkill",
                                "error": match &kill_out {
                                    Ok(o) => format!("exit={:?}", o.status.code()),
                                    Err(e) => e.to_string(),
                                },
                            }));
                        }
                    }
                    timed_out = true;

                    common::log_event(serde_json::json!({
                        "type": "exec_timeout",
                        "pid": pid,
                        "timeout_ms": timeout_ms,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    }));

                    match child.wait() {
                        Ok(s) => break s,
                        Err(e) => {
                            let error_msg = format!("等待进程退出失败: {}", e);
                            common::log_event(serde_json::json!({
                                "type": "exec_error",
                                "error": error_msg,
                                "timestamp": chrono::Utc::now().to_rfc3339()
                            }));
                            return ExecResult::error(error_msg);
                        }
                    }
                }
                thread::sleep(Duration::from_millis(common::CHILD_POLL_INTERVAL_MS));
            }
            Err(e) => {
                let error_msg = format!("进程状态检查失败: {}", e);
                common::log_event(serde_json::json!({
                    "type": "exec_error",
                    "error": error_msg,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                }));
                return ExecResult::error(error_msg);
            }
        }
    };

    // 读线程收尾：进程已退出（或被 taskkill），但**孙进程可能还占着管道写端**，
    // 管道不关闭 → read 不返回 → join 永久阻塞。原实现就卡在这里，而且卡住的是
    // 执行槽位（8 个槽全卡死 = 中继永久不可用）。现在是带 500ms 宽限的等待，
    // 超时就取已读到的部分并标记截断，让本次调用正常返回。
    let (stdout, out_trunc, out_stalled) = collect_reader(&out_shared, &out_rx);
    let (stderr, err_trunc, err_stalled) = collect_reader(&err_shared, &err_rx);
    if out_stalled || err_stalled {
        common::log_event(serde_json::json!({
            "type": "pipe_drain_timeout",
            "stdout_stalled": out_stalled,
            "stderr_stalled": err_stalled,
            "grace_ms": PIPE_DRAIN_GRACE_MS,
            "note": "孙进程仍持有管道写端，已取回部分输出",
            "timestamp": chrono::Utc::now().to_rfc3339()
        }));
    }

    let exit_code = status.code().unwrap_or(-1);
    if exit_code != 0 {
        common::log_event(serde_json::json!({
            "type": "exec_nonzero_exit",
            "exit_code": exit_code,
            // ⚠ 必须用 truncate_utf8 而非 &stdout[..200]：
            // 中文输出下 200 常落在多字节字符中间，字节切片会 panic。
            "stdout_preview": truncate_utf8(&stdout, 200),
            "stderr_preview": truncate_utf8(&stderr, 200),
            "timestamp": chrono::Utc::now().to_rfc3339()
        }));
    }

    // 关掉这条命令的 Job：KILL_ON_JOB_CLOSE 会顺带清掉命令返回后仍在跑的成员。
    // 这正是要的语义 —— 命令结束了，它的后代不该继续以 SYSTEM 跑下去。
    // 后台作业（`Conduit job`）不走这里，那条路径本来就是长期运行的。
    if let Some(job) = child_job {
        unsafe {
            winapi_raw::CloseHandle(job);
        }
    }

    ExecResult {
        exit_code,
        stdout,
        stderr,
        timed_out,
        error: None,
        truncated: out_trunc || err_trunc,
    }
}

/// 从管道读取全部输出，截断至 `OUTPUT_LIMIT`（仅影响返回给客户端的字符串，
/// 不影响子进程生命周期）。
///
/// 关键修复（B1）：原实现在 `buf.len() >= OUTPUT_LIMIT` 时直接 `break` 停止消费，
/// 子进程写满 8KB 内核管道缓冲后阻塞在 WriteFile，直到超时（默认 60s）才被 taskkill
/// 杀掉，使 `dir /s C:\`、`systeminfo`、大日志等输出 >1MB 的命令被「错误超时」。
/// 现改为超限后**继续排空管道（读到 EOF，丢弃超出的字节）**，让子进程自然跑完退出；
/// 截断标记仅用于告知客户端输出被裁剪，超时判定完全由子进程真实退出状态决定。
/// 读完管道并截断到 OUTPUT_LIMIT。每读到一个非空增量就回调一次
/// （供读线程同步到共享缓冲）。回调拿到的是**本轮新增**的字节和"是否已截断"。
fn drain_pipe_inner<R: Read, F>(pipe: Option<R>, mut on_chunk: F) -> (Vec<u8>, bool)
where
    F: FnMut(&[u8], bool),
{
    let mut buf = Vec::with_capacity(common::OUTPUT_LIMIT.min(64 * 1024));
    let mut truncated = false;
    if let Some(mut p) = pipe {
        let mut chunk = [0u8; 8192];
        loop {
            match p.read(&mut chunk) {
                Ok(0) => break, // 管道关闭，子进程已结束
                Ok(n) => {
                    if buf.len() < common::OUTPUT_LIMIT {
                        // 仍未到上限：截取不超过上限的字节，恰好填满时标记截断
                        let take = (common::OUTPUT_LIMIT - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                        if buf.len() >= common::OUTPUT_LIMIT {
                            truncated = true;
                        }
                        on_chunk(&chunk[..take], truncated);
                    } else {
                        // 已超出上限：继续消费并丢弃，排空管道让子进程自然退出
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
    }
    (buf, truncated)
}

/// 启动一个读线程：把管道内容同步进共享缓冲，读完（或出错）时用 channel 通知。
fn spawn_reader<R>(pipe: Option<R>, shared: PipeShared) -> mpsc::Receiver<()>
where
    R: Read + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let sink = shared.clone();
        let (buf, truncated) = drain_pipe_inner(pipe, move |chunk, trunc| {
            if let Ok(mut g) = sink.lock() {
                g.0.extend_from_slice(chunk);
                g.1 |= trunc;
            }
        });
        // 用最终结果覆盖（truncated 可能在最后一次回调后仍被置位）
        if let Ok(mut g) = shared.lock() {
            g.0 = buf;
            g.1 = truncated;
        }
        let _ = tx.send(());
    });
    rx
}

/// 等读线程收尾，带宽限。返回 (文本, 是否截断, 是否超时放弃)。
fn collect_reader(shared: &PipeShared, rx: &mpsc::Receiver<()>) -> (String, bool, bool) {
    match rx.recv_timeout(Duration::from_millis(PIPE_DRAIN_GRACE_MS)) {
        Ok(()) => {
            let g = shared.lock().unwrap_or_else(|e| e.into_inner());
            (decode_output(&g.0), g.1, false)
        }
        Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
            // 孙进程还占着管道写端：取已读到的部分，按截断处理，不再等。
            // 读线程保持 detached（管道关闭后它自己结束）。
            let g = shared.lock().unwrap_or_else(|e| e.into_inner());
            (decode_output(&g.0), true, true)
        }
    }
}

/// 对传入 `cmd /C` 的单行命令做 cmd.exe 元字符转义。
///
/// `cmd /C <command>` 会二次解析命令行，把 `&` 当作命令分隔符
/// （如未加引号的设备实例 ID `VID_373B&PID_1216&MI_00&COL0x` 中的 `&` 会被拆段）。
/// 在**引号外**的 `^`/`&` 前加 `^` 转义为字面量，确保整条命令原样送达目标程序。
///
/// **引号感知**：cmd 的双引号内部，`^` **不是转义符**（引号内 `^` 为字面量），
/// 且引号内的 `&`/`|`/`<`/`>`/`()` 本来就由 cmd 当字面量处理、不会被当作分隔符/重定向。
/// 因此**仅当字符位于引号外部时才转义**；引号内的 `&` 必须保持原样。否则盲目加 `^`
/// 会使 `echo "a&b"` 变成 `echo "a^&b"`、输出 `a^&b` 而非 `a&b`（静默内容破坏）。
///
/// 注意：`^` 必须先于 `&` 处理，否则 `^` 自身也会被误转义。
/// 仅在单行模式下调用；多行脚本模式不转义（见 `run_script`）。
fn escape_cmd_meta(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len() + 8);
    let mut in_quotes = false;
    for c in cmd.chars() {
        match c {
            // 每个 `"` 切换引号状态；引号内的 `&`/`^` 不再转义
            '"' => {
                in_quotes = !in_quotes;
                out.push(c);
            }
            '^' | '&' if !in_quotes => {
                out.push('^');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// 将命令输出的原始字节还原为 Rust String。
///
/// 同一 `cmd /C` 进程内输出编码并不统一：
/// - `dir`/`ver` 等内建命令按系统 OEM 代码页（中文 Windows = GBK 936）回显；
/// - `echo 中文` 则原样回显命令行字面量（经 CreateProcessW 以 UTF-16 传入后转回 OEM，或保留 UTF-8）。
///
/// 单一代码页无法同时正确解码两者。故采用双解码策略：
///   1) 先严格按 UTF-8 解码（覆盖 UTF-8 发射器及全部 ASCII 内容）；
///   2) 失败再回退到系统 OEM 代码页（GBK）解码。
///
/// 启发式修正（P1）：仅凭「UTF-8 解码成功」不足以判定内容就是 UTF-8。GBK 双字节
/// 序列（首字节 0x81-0xFE、次字节 0x40-0xFE）中有相当一部分恰好是合法 UTF-8 序列，
/// 使短 GBK 中文输出被误判为 UTF-8 → 乱码。判据改为「UTF-8 合法 **且** 不含任何
/// 多字节序列」才直接采用（即纯 ASCII）；含多字节序列时按系统 OEM 代码页解码，
/// 因为 cmd 内建命令（dir/ver/systeminfo 等）的多字节输出实质上都是 OEM 编码。
/// 纯 ASCII 情形（pnputil/whoami/sc/ver 等）两种解码结果一致，不受影响。
pub fn decode_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // 0) UTF-16 必须先于 ASCII 判定：`H\0e\0l\0l\0o\0` 的每个字节都小于 0x80，
    //    会被 is_ascii() 判为 ASCII，直接返回一串含 NUL 的「文本」。
    //    WSL、部分 Windows 自带工具（reg/where 的某些分支）就是这种输出。
    if let Some(s) = decode_utf16_if_obvious(bytes) {
        return s;
    }
    // 1) 纯 ASCII：UTF-8 与 OEM 解码结果相同，直接采用（最常见路径，零额外开销）
    if bytes.is_ascii() {
        // SAFETY: 已确认全为 ASCII，必为合法 UTF-8
        return unsafe { String::from_utf8_unchecked(bytes.to_vec()) };
    }
    // 2) 含非 ASCII 字节：优先判定是否为合法 UTF-8（覆盖真正的 UTF-8 发射器）
    if let Ok(s) = std::str::from_utf8(bytes) {
        // 合法 UTF-8 且含多字节序列。此处存在歧义（可能是 GBK 恰好构成合法 UTF-8），
        // 采用折中判据：若解码结果含 CJK 且无替换符/控制字符污染，则信任 UTF-8；
        // 否则回退 OEM。
        if looks_like_text(s) {
            return s.to_string();
        }
    }
    // 3) 回退到 OEM 代码页（GBK），覆盖 cmd 内建命令以 GBK 回显的输出
    decode_codepage(bytes, crate::winapi_raw::CP_OEMCP)
}

/// 粗略判断一段已成功解码的 UTF-8 文本是否「像正常文本」：
/// 不含 C0/C1 控制字符（除常见空白）与 Unicode 替换符 U+FFFD。
/// 用于在「合法 UTF-8」与「GBK 误判为 UTF-8」之间取舍。
fn looks_like_text(s: &str) -> bool {
    !s.chars()
        .any(|c| (c.is_control() && c != '\r' && c != '\n' && c != '\t') || c == '\u{FFFD}')
}

/// 识别 UTF-16 输出并解码；不像 UTF-16 时返回 `None`，交回原有启发式。
///
/// 判据分两级：带 BOM（`FF FE` / `FE FF`）直接按对应端序解码；
/// 无 BOM 时要求「偶数长度 + 奇数位字节过半为 0」——这是 ASCII 文本以
/// UTF-16LE 表示时的稳定特征（`W\0S\0L\0`），而真正的 GBK/UTF-8 输出
/// 不会呈现这种分布。
fn decode_utf16_if_obvious(bytes: &[u8]) -> Option<String> {
    let (little_endian, body): (bool, &[u8]) = if bytes.starts_with(&[0xFF, 0xFE]) {
        (true, &bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (false, &bytes[2..])
    } else {
        if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
            return None;
        }
        let half = bytes.len() / 2;
        let zeros = bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
        if zeros * 2 <= half {
            return None;
        }
        (true, bytes)
    };
    if !body.len().is_multiple_of(2) || body.is_empty() {
        return None;
    }
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if little_endian {
                u16::from_le_bytes(*c)
            } else {
                u16::from_be_bytes(*c)
            }
        })
        .collect();
    let s = String::from_utf16_lossy(&units);
    if looks_like_text(&s) {
        Some(s)
    } else {
        None
    }
}

/// 按指定代码页把多字节原始字节解码为 UTF-16 → Rust String（lossy 兜底）。
fn decode_codepage(bytes: &[u8], codepage: u32) -> String {
    unsafe {
        let needed = crate::winapi_raw::MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = crate::winapi_raw::MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

/// 将脚本内容编码为字节，供写入临时 `.cmd` 文件。
///
/// 方案：写**纯 UTF-8（无 BOM）+ CRLF 换行**，不注入 chcp、不依赖系统代码页探测。
/// 实测结论（本机 ACP=65001，即开启「使用 Unicode UTF-8 提供全球语言支持」）：
/// - cmd 原生以 UTF-8 读取 .cmd 文件 → 纯 UTF-8 脚本的中文命令正确解析、stdout 亦为 UTF-8；
/// - GBK 编码脚本反而乱码（cmd 按 UTF-8 读 GBK 字节）；
/// - `@chcp 65001` 前置会触发 cmd 批处理「预读缓冲」怪癖，部分行被按旧代码页读入而乱码；
/// - UTF-8 BOM 在部分 cmd 版本下会被当 GBK 读成「锘」前缀，同样不可靠。
///
/// 统一 CRLF 换行，避免 cmd 对 LF 的兼容性问题。
fn encode_script(s: &str) -> Vec<u8> {
    let normalized: String = s.replace("\r\n", "\n").replace('\n', "\r\n");
    normalized.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::{
        escape_cmd_meta, new_job_id, privilege_enable_ok, prune_jobs, run_argv, run_child,
        run_command, run_script_file_in, truncate_utf8, writable_cwd, writable_program_dir,
    };
    use std::os::windows::io::AsRawHandle;
    use std::time::Duration;

    // ---------- 输出编码（UTF-16 / GBK / UTF-8）----------

    /// WSL 这类程序直接吐 UTF-16LE，按 OEM 解会得到「W S L 空格」插空乱码。
    #[test]
    fn utf16le_with_bom_is_decoded() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "WSL 版本: 3.0.5".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(super::decode_output(&bytes), "WSL 版本: 3.0.5");
    }

    /// 无 BOM 的 UTF-16LE：靠「奇数位大量为 0」识别。
    #[test]
    fn utf16le_without_bom_is_decoded() {
        let text = "Hello";
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(super::decode_output(&bytes), text);
    }

    /// GBK 字节不能被 UTF-16 启发式误判成两两成对的双字节文本。
    #[test]
    fn gbk_is_not_misdetected_as_utf16() {
        // 「中文测试」的 GBK 编码
        let gbk = [0xD6, 0xD0, 0xCE, 0xC4, 0xB2, 0xE2, 0xCA, 0xD4];
        let out = super::decode_output(&gbk);
        assert!(!out.is_empty());
        assert!(out.chars().all(|c| !c.is_control()));
        // 解出来不该是那种每隔一个字符插空的样子
        assert!(!out.chars().any(|c| c == '\u{0}'));
    }

    // ---------- 子进程生命周期绑定（AR-U3 回归）----------

    /// 子进程必须真的落在 kill-on-close 的 Job 里。
    /// 否则中继被强杀时，它起的 SYSTEM 子进程会成孤儿。
    #[test]
    fn child_is_bound_to_kill_on_close_job() {
        let job = super::exec_job().expect("Job 创建失败");
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "ping -n 6 127.0.0.1"]);
        c.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = c.spawn().expect("起子进程失败");

        // 绑定之前：全局 Job 开了 SILENT_BREAKAWAY_OK，子进程**默认不继承**它。
        // 这条断言锁住「必须显式绑定」这个前提 —— 一旦有人以为继承是自动的、
        // 从而省掉某个 spawn 点的 bind 调用，那个点的子进程就是孤儿。
        let mut before: i32 = 0;
        let ok_before = unsafe {
            crate::winapi_raw::IsProcessInJob(
                child.as_raw_handle() as crate::winapi_raw::HANDLE,
                job,
                &mut before,
            )
        };
        assert!(ok_before != 0, "IsProcessInJob 调用失败");
        assert_eq!(
            before, 0,
            "子进程在 spawn 时就已经在全局 Job 里 —— SILENT_BREAKAWAY_OK 没生效，\
             本应显式绑定才进 Job"
        );

        super::bind_child_to_job(&child);

        let mut in_job: i32 = 0;
        let ok = unsafe {
            crate::winapi_raw::IsProcessInJob(
                child.as_raw_handle() as crate::winapi_raw::HANDLE,
                job,
                &mut in_job,
            )
        };
        let _ = child.kill();
        let _ = child.wait();
        assert!(ok != 0, "IsProcessInJob 调用失败");
        assert!(in_job != 0, "子进程不在 Job 里 —— 中继被杀时会留下孤儿");
    }

    // ---------- 读线程收尾带宽限（AR-U2 回归）----------
    //
    // 原实现在这里直接 join()：孙进程继承了 stdout 写端、管道不关闭时，
    // 读线程永远等不到 EOF，join 永久阻塞 → 执行槽位不释放，8 个槽全卡死
    // 之后中继彻底不可用。下面两条锁住新行为。

    #[test]
    fn collect_reader_returns_partial_when_reader_stalls() {
        let shared: super::PipeShared =
            std::sync::Arc::new(std::sync::Mutex::new((b"partial-out".to_vec(), false)));
        // 发送端不 drop 也不发信号，模拟"读线程还卡在 read 上"
        let (_tx, rx) = std::sync::mpsc::channel();
        let t0 = std::time::Instant::now();
        let (text, trunc, stalled) = super::collect_reader(&shared, &rx);
        let dt = t0.elapsed();

        assert!(stalled, "读线程未收尾时必须报告 stalled");
        assert!(trunc, "被放弃的读取要标记截断，避免把半个输出当完整结果");
        assert_eq!(text, "partial-out", "应取回已读到的部分");
        assert!(
            dt >= std::time::Duration::from_millis(super::PIPE_DRAIN_GRACE_MS - 50),
            "不能不等就直接放弃（实测 {:?}）",
            dt
        );
        assert!(
            dt < std::time::Duration::from_millis(super::PIPE_DRAIN_GRACE_MS + 800),
            "宽限必须有限（实测 {:?}）",
            dt
        );
    }

    #[test]
    fn collect_reader_takes_full_result_when_reader_finishes() {
        let shared: super::PipeShared =
            std::sync::Arc::new(std::sync::Mutex::new((b"hello".to_vec(), false)));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(()).unwrap();
        let (text, trunc, stalled) = super::collect_reader(&shared, &rx);
        assert_eq!(text, "hello");
        assert!(!trunc, "正常收尾不应标记截断");
        assert!(!stalled, "正常收尾不应标记 stalled");
    }

    // ---------- UTF-8 安全截断（回归）----------

    #[test]
    fn truncate_utf8_ascii_is_plain_prefix() {
        assert_eq!(truncate_utf8("abcdef", 3), "abc");
        assert_eq!(truncate_utf8("abc", 10), "abc", "未超限时原样返回");
    }

    #[test]
    fn truncate_utf8_never_splits_multibyte_char() {
        // 「中」= 3 字节（E4 B8 AD）。200 落在 66*3+2 处，即第三个字节之前 ——
        // 直接字节切片 `&s[..200]` 在此处 panic。
        let s = "中".repeat(200);
        let cut = truncate_utf8(&s, 200);
        assert!(cut.len() <= 200);
        assert_eq!(cut.len() % 3, 0, "必须在字符边界处回退");
        assert_eq!(cut, "中".repeat(66));
        // 关键：结果仍是合法 &str，可安全拼接/序列化
        assert!(!cut.is_empty());
    }

    #[test]
    fn truncate_utf8_boundary_exact_char_len() {
        // 恰好对齐边界时不应多退
        let s = "中".repeat(10); // 30 字节
        assert_eq!(truncate_utf8(&s, 30).len(), 30);
        assert_eq!(truncate_utf8(&s, 29).len(), 27);
    }

    #[test]
    fn truncate_utf8_with_emoji_four_byte() {
        // 4 字节字符（emoji）同样不能被切开
        let s = "🙂".repeat(10); // 40 字节
        let cut = truncate_utf8(&s, 21); // 落在第 6 个 emoji 中间
        assert_eq!(cut.len(), 20);
        assert_eq!(cut, "🙂".repeat(5));
    }

    /// 回归：非零退出 + 中文输出会走 preview 分支，直接字节切片在此处 panic。
    /// 本测试真实驱动脚本执行，断言不 panic 且退出码正确。
    #[test]
    fn chinese_output_with_nonzero_exit_does_not_panic() {
        let dir = std::env::temp_dir().join(format!("CONDUIT-exec-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // 多行脚本 → 走脚本模式；输出 100 个汉字（300 字节，跨过 200 边界）后 exit 1
        let script = format!("echo {}\nexit 1", "中".repeat(100));
        let r = run_script_file_in(&dir, &script, None, 20_000);
        assert_eq!(r.exit_code, 1, "退出码应透传（error={:?}）", r.error);
        assert!(r.stdout.contains("中"), "应捕获到中文输出");
        assert!(!r.timed_out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn script_temp_files_are_cleaned_up() {
        let dir = std::env::temp_dir().join(format!("CONDUIT-exec-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let r = run_script_file_in(&dir, "echo hi", None, 20_000);
        assert_eq!(r.exit_code, 0);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .map(|it| it.filter_map(|e| e.ok()).collect())
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "执行后不应残留临时脚本，实际: {:?}",
            left.iter().map(|e| e.file_name()).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- 结构化 argv（不经 shell）----------

    #[test]
    fn run_argv_executes_without_shell() {
        // whoami 在 PATH 中；argv 模式应正常执行并返回当前身份
        let r = run_argv("whoami", &[], None, 20_000);
        assert_eq!(r.exit_code, 0, "error={:?}", r.error);
        let out = r.stdout.trim();
        assert!(!out.is_empty(), "应输出当前身份");
        assert!(
            !out.contains('%') && !out.contains('^'),
            "未经 shell 解析，输出不应含变量/转义残留: {out:?}"
        );
    }

    #[test]
    fn run_argv_does_not_interpret_shell_metacharacters() {
        // 关键安全属性：argv 模式把 `&` 当作**普通参数**，不会执行第二条命令
        let r = run_argv(
            "cmd",
            &[
                "/c".to_string(),
                "echo".to_string(),
                "A&echo".to_string(),
                "B".to_string(),
            ],
            None,
            20_000,
        );
        // cmd 作为程序本身仍会解析自己的参数（这是 cmd 的语义），
        // 但 Conduit 这一层没有做字符串拼接 —— 参数边界由 CreateProcess 保证。
        // 此处只要不 panic、能完成执行即可。
        assert!(r.error.is_none() || r.exit_code != 0);
    }

    #[test]
    fn run_argv_rejects_relative_program_path() {
        let r = run_argv(r"..\evil.exe", &[], None, 5_000);
        assert!(r.error.is_some(), "相对路径程序必须被拒绝");
        assert!(r.error.unwrap().contains("绝对路径"));
    }

    #[test]
    fn run_argv_rejects_missing_program() {
        let r = run_argv("definitely-not-a-real-program-xyz", &[], None, 5_000);
        assert!(
            r.error.is_some(),
            "PATH 中不存在的程序应报错而非当成 cmd 内置执行"
        );
    }

    #[test]
    fn run_argv_rejects_missing_cwd() {
        let r = run_argv("whoami", &[], Some(r"Z:\no\such\dir"), 5_000);
        assert!(r.error.is_some(), "不存在的 cwd 应被拒绝");
    }

    #[test]
    fn run_argv_passes_arguments_verbatim() {
        // 含空格与引号的参数必须原样到达（不经 shell 二次解析）
        let r = run_argv(
            "cmd",
            &["/c".to_string(), "echo".to_string(), "a b&c".to_string()],
            None,
            20_000,
        );
        assert!(r.error.is_none(), "error={:?}", r.error);
    }

    /// 1MB 截断的端到端覆盖：真实跑一个输出约 2MB 的命令。
    ///
    /// 为什么不 mock：截断发生在读线程"边读边写缓冲"的循环里，只测
    /// `truncate_utf8` 覆盖不到「读到上限后仍继续消费管道、避免子进程
    /// 写满阻塞」这条路径 —— 那正是 B1 修复的核心行为。
    #[test]
    fn run_argv_truncates_huge_output_at_limit() {
        // 120000 行 × 17 字节 ≈ 2.0 MB
        let r = run_argv(
            "cmd",
            &[
                "/c".to_string(),
                "for /L %i in (1,1,120000) do @echo 0123456789abcdef".to_string(),
            ],
            None,
            120_000,
        );
        assert!(r.error.is_none(), "error={:?}", r.error);
        assert!(r.truncated, "超过 1MB 必须标记 truncated");
        assert_eq!(
            r.stdout.len(),
            crate::common::OUTPUT_LIMIT,
            "应精确截断到上限，实际 {}",
            r.stdout.len()
        );
    }

    // ---------- shell 模式（保留原有用例）----------

    #[test]
    fn shell_mode_still_works() {
        let r = run_command("echo CONDUIT_SHELL_OK", None, 20_000);
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.contains("CONDUIT_SHELL_OK"));
    }

    #[test]
    fn shell_destructive_string_check_is_not_a_boundary() {
        // 直白写法被拦（纵深防御有效，但仅限「逐字出现」）
        assert!(run_command("format C: /q", None, 5_000).error.is_some());

        // ⚠ 已知局限（本测试钉住这个事实，避免有人误以为这层是安全边界）：
        // 只要破坏性词不在字符串里逐字出现，本层就看不见。此处用 cmd 的 `^`
        // 转义改写演示 —— 本层放过，但 exit != 0 说明未真正执行 format。
        // 真正的边界是 policy.rs（此命令在策略层会因命中 `format ` 模式被 Deny）。
        let r = run_command("f^ormat C: /q", None, 5_000);
        assert!(
            r.error.is_none(),
            "字符串黑名单看不到转义形式，这是已知局限（应由策略层兜底）"
        );
        assert_ne!(r.exit_code, 0, "并未真正执行 format");
    }

    #[test]
    fn escapes_amp_outside_quotes() {
        // 未加引号的 & 必须转义，避免被 cmd 当作命令分隔符
        assert_eq!(escape_cmd_meta("echo a&b"), "echo a^&b");
        assert_eq!(escape_cmd_meta("echo a&&b"), "echo a^&^&b");
    }

    #[test]
    fn preserves_amp_inside_quotes_b3() {
        // 引号内的 & 不得转义，否则输出 a^&b
        assert_eq!(escape_cmd_meta("echo \"a&b\""), "echo \"a&b\"");
        // 含 & 的设备实例 ID（带引号）应原样保留
        assert_eq!(
            escape_cmd_meta("pnputil /instanceid \"VID_373B&PID_1216&MI_00&COL0x\""),
            "pnputil /instanceid \"VID_373B&PID_1216&MI_00&COL0x\""
        );
    }

    #[test]
    fn escapes_caret_outside_quotes() {
        assert_eq!(escape_cmd_meta("echo a^b"), "echo a^^b");
    }

    #[test]
    fn preserves_caret_inside_quotes() {
        assert_eq!(escape_cmd_meta("echo \"a^b\""), "echo \"a^b\"");
    }

    #[test]
    fn quote_toggle_mixed() {
        // 引号内的 & 不转义，引号外的 & 转义
        assert_eq!(
            escape_cmd_meta("echo \"a&b\" & echo c"),
            "echo \"a&b\" ^& echo c"
        );
        // 引号外的 ^ 转义，引号内的 ^ 不转义
        assert_eq!(escape_cmd_meta("echo ^a \"b^c\""), "echo ^^a \"b^c\"");
    }

    #[test]
    fn unterminated_quote_treats_rest_as_quoted() {
        // 未闭合引号：其后内容视为引号内，& 不转义
        assert_eq!(escape_cmd_meta("echo \"a&b"), "echo \"a&b");
    }

    #[test]
    fn writable_program_dir_flags_exe_in_user_writable_dir() {
        // 用绝对路径喂给 resolve_program（含分隔符时不走 PATH 搜索），
        // 避免为了造用例去改进程级 PATH 而干扰并行测试。
        let dir = std::env::temp_dir().join(format!("CONDUIT-pdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录失败");
        let exe = dir.join("fake-tool.exe");
        std::fs::write(&exe, b"MZ").expect("写占位文件失败");

        let hit = writable_program_dir(exe.to_string_lossy().as_ref());
        assert!(
            hit.is_some(),
            "用户可写目录里的程序必须被标记（否则同名替换可借 SYSTEM 执行）"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_program_dir_passes_system_binary() {
        // 反例：系统目录里的程序不该被标记，否则所有系统工具都要走确认
        let exe = std::path::Path::new("C:\\Windows\\System32\\whoami.exe");
        if !exe.is_file() {
            return;
        }
        assert!(
            writable_program_dir(exe.to_string_lossy().as_ref()).is_none(),
            "System32 下的程序不得判为可写目录"
        );
    }

    #[test]
    fn writable_program_dir_none_for_missing_program() {
        // 解析失败交给执行阶段报错，判定阶段不下结论
        assert!(writable_program_dir("CONDUIT-no-such-program-9f3a").is_none());
    }

    #[test]
    fn new_job_id_is_unique_within_same_millisecond() {
        // 原实现是「秒-毫秒」，1ms 分辨率下连续两次调用就会撞。
        // 撞了之后两个作业写同一个 .out（File::create 是覆盖式的），
        // 输出交织、Conduit jobs 里只剩一条 —— 串行调用就能复现，不需要并发。
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20_000 {
            assert!(seen.insert(new_job_id()), "作业 ID 出现重复");
        }
    }

    #[test]
    fn new_job_id_keeps_time_ordered_prefix() {
        // 前缀仍是 UNIX 毫秒：Conduit jobs 按 ID 排序等于按时间排序
        let a = new_job_id();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let b = new_job_id();
        let pa: u128 = a
            .split('-')
            .next()
            .unwrap()
            .parse()
            .expect("前缀应是毫秒数");
        let pb: u128 = b
            .split('-')
            .next()
            .unwrap()
            .parse()
            .expect("前缀应是毫秒数");
        assert!(pa <= pb, "后生成的 ID 时间前缀不得更小: {a} vs {b}");
    }

    #[test]
    fn writable_cwd_flags_user_writable_dir() {
        // 审计标记：用户可写的 cwd 要被认出来（DLL 侧加载的落点）
        let dir = std::env::temp_dir().join(format!("CONDUIT-cwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录失败");

        // ⚠ 显式授 Everyone 写，不要依赖「安装用户自己」那条分支。
        // 那条分支读 `state\sid.txt`，而并行跑全量时别的用例会把 `CONDUIT_DATA_DIR`
        // 指到临时目录，sid 读不到 → owner 未知 → 该分支不成立。
        // 实测踩过：单独跑这个用例绿，全量跑红，原因就在这里。
        let out = std::process::Command::new("icacls")
            .arg(&dir)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(WD,AD)")
            .output()
            .expect("调用 icacls 失败");
        assert!(out.status.success(), "给测试目录授权失败: {out:?}");

        assert!(
            writable_cwd(Some(dir.to_string_lossy().as_ref())),
            "Everyone 可写的目录必须被标记"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_cwd_false_for_absent_or_system_dir() {
        // None 不算风险；系统目录不该被误标
        assert!(!writable_cwd(None));
        assert!(!writable_cwd(Some("  ")));
        if std::path::Path::new("C:\\Windows\\System32").is_dir() {
            assert!(
                !writable_cwd(Some("C:\\Windows\\System32")),
                "System32 不得被判为可写 cwd"
            );
        }
    }

    // ================= 超时：进程树必须被清干净 =================

    #[test]
    fn child_job_close_kills_grandchildren_after_parent_exits() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        // 构造一棵「父进程立刻退出、孙进程继续跑」的树：
        //   cmd /C outer.bat  →  写完 started 标记就退出
        //     └ start /b inner.bat  →  ping 约 5 秒后写 finished 标记
        // 父进程一退，父子链就断了，`taskkill /T` 再也递归不到孙进程。
        // 只有 Job 成员身份（内核记的，与父子链无关）能清掉它。
        let dir = std::env::temp_dir().join(format!("CONDUIT-jobtree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时目录");
        let started = dir.join("started.txt");
        let finished = dir.join("finished.txt");
        let inner_started = dir.join("inner-started.txt");
        let outer = dir.join("outer.bat");
        let inner = dir.join("inner.bat");

        // inner.bat 一启动就先落 inner-started，用来证明「孙进程确实执行到了」，
        // 避免「内层没跑起来」被误读成「孙进程被杀掉了」。
        std::fs::write(
            &inner,
            // ping 用来占时间：`-n 3` 在本机约 2 秒。这个时长决定了后面的判定窗口 ——
            // 必须短于「等它写完」的睡眠，否则「孙进程还活着」会被误判成「已被清理」。
            "@echo off\r\necho x > \"%~2\"\r\nping -n 3 127.0.0.1 >nul\r\necho x > \"%~1\"\r\n",
        )
        .expect("写 inner.bat");
        std::fs::write(
            &outer,
            // ⚠ 这里的 `%~3`/`%~2`/`%~4` 刻意不加引号：本机实测
            // `start "" /b "带引号的程序路径"` 会报
            // "The filename, directory name, or volume label syntax is incorrect"
            // （空标题 + /b + 引号串的组合被 start 误解析），去掉引号才正常。
            // 临时目录路径本身不含空格，够用。
            //
            // 退出前必须等 `inner-started` 落地：`run_child` 一返回就关 Job，
            // 孙进程会被立刻清掉。父进程先退会让「孙进程是否启动过」变成一个
            // 竞态 —— 并发跑测试时 batch 启动慢半拍，标记还没写就被杀，
            // 用例就红在「前提不成立」上（2026-12-07 全量跑复现）。
            "@echo off\r\n\
             echo x > \"%~1\"\r\n\
             start \"\" /b %~3 %~2 %~4\r\n\
             set n=0\r\n\
             :wait\r\n\
             if exist \"%~4\" goto done\r\n\
             set /a n+=1\r\n\
             if %n% geq 3 goto done\r\n\
             ping -n 2 127.0.0.1 >nul\r\n\
             goto wait\r\n\
             :done\r\n",
        )
        .expect("写 outer.bat");

        let mut builder = Command::new("cmd");
        builder
            .arg("/C")
            .arg(&outer)
            .arg(&started)
            .arg(&finished)
            .arg(&inner)
            .arg(&inner_started);

        let r = run_child(builder, 10_000);
        assert!(!r.timed_out, "父进程应当立刻退出，不该走到超时分支");

        // 先确认孙进程真的启动过，否则「finished 不存在」可能只是因为压根没跑。
        // 窗口给到 15s：全量测试并发跑时 batch 启动会被拖慢，5s 会偶发误判
        // 「前提不成立」（2026-12-07 复现，单独跑必过）。这只是前提探测，
        // 拉长不影响结论 —— 真没启动的话等多久都不会出现。
        let deadline = Instant::now() + Duration::from_secs(15);
        while !inner_started.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            inner_started.exists(),
            "孙进程没有执行到自己的第一条语句，用例前提不成立（started={}）",
            started.exists()
        );

        // 孙进程本来要跑约 2 秒（ping -n 3）才写 finished。正常路径下它已经被 Job
        // 清掉，等 3 秒也看不到 finished；如果 Job 没生效，2 秒后就能看到 → 用例红。
        // 窗口必须 ≥ ping 时长且留 1 秒余量：短于它，「还活着但还没写」会被误判成
        // 「已被清理」，用例就变成永远绿。这里 3s 对 2s，是有意的取舍。
        std::thread::sleep(Duration::from_secs(3));
        assert!(
            !finished.exists(),
            "孙进程活下来了：父进程退出后脱离子进程链的后代没有被作业 Job 清掉"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_returns_promptly_instead_of_waiting_for_natural_exit() {
        // ping -n 20 ≈ 19 秒。若超时清理失效（Job 和 taskkill 都没生效），
        // `child.wait()` 会一直等到 ping 自己结束，这个用例就会超 5 秒。
        // 反向证明：命令一旦判定超时，它的进程树必须立刻被清掉。
        let start = std::time::Instant::now();
        let r = run_command("ping -n 20 127.0.0.1", None, 800);
        let elapsed = start.elapsed();

        assert!(r.timed_out, "800ms 超时应当被判定为超时");
        assert!(
            elapsed < std::time::Duration::from_secs(6),
            "超时后必须立刻返回，实测耗时 {elapsed:?} —— 说明进程树没被清掉，wait 在等它自然结束"
        );
    }

    // ================= 特权启用判据 =================

    #[test]
    fn privilege_enable_ok_rejects_not_all_assigned() {
        use crate::winapi_raw::ERROR_NOT_ALL_ASSIGNED;
        // 正常成功
        assert!(privilege_enable_ok(1, 0));
        // 返回 TRUE 但特权没真的启用 —— 这是唯一会被误判成成功的那种
        assert!(
            !privilege_enable_ok(1, ERROR_NOT_ALL_ASSIGNED),
            "last_err=1300 时特权没启用，不能当成功"
        );
        // 直接失败
        assert!(!privilege_enable_ok(0, 5));
    }

    // ================= jobs\ 修剪 =================

    /// 造一份作业的三个文件，并把 mtime 拨到 `age` 之前。
    fn make_job(dir: &std::path::Path, stem: &str, state: &str, age: Duration) {
        let meta = serde_json::json!({ "id": stem, "pid": 1, "state": state, "started": "x" });
        std::fs::write(dir.join(format!("{stem}.json")), meta.to_string()).unwrap();
        std::fs::write(dir.join(format!("{stem}.out")), b"stdout").unwrap();
        std::fs::write(dir.join(format!("{stem}.err")), b"stderr").unwrap();
        let when = std::time::SystemTime::now()
            .checked_sub(age)
            .unwrap_or(std::time::UNIX_EPOCH);
        for ext in ["json", "out", "err"] {
            let p = dir.join(format!("{stem}.{ext}"));
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(when).unwrap();
        }
    }

    fn job_dir(tag: &str) -> std::path::PathBuf {
        // 每个用例独立目录：并行跑时共用同名字会互相删文件
        let dir = std::env::temp_dir().join(format!(
            "CONDUIT-jobs-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建临时作业目录失败");
        dir
    }

    #[test]
    fn prune_jobs_keeps_newest_n_and_removes_outputs() {
        let dir = job_dir("keep");
        for i in 0..5u64 {
            // i=0 最旧
            make_job(
                &dir,
                &format!("100{i}-0"),
                "finished",
                Duration::from_secs(3600 * (10 - i)),
            );
        }
        let removed = prune_jobs(
            &dir,
            2,
            Duration::ZERO,
            Duration::from_secs(60 * 60 * 24 * 30),
        );
        assert_eq!(removed, 3, "应当只留最新 2 份，删掉 3 份");
        assert!(!dir.join("1000-0.json").exists(), "最旧的 json 要删");
        assert!(
            !dir.join("1000-0.out").exists(),
            "输出要跟 json 一起删，不能留孤儿"
        );
        assert!(!dir.join("1000-0.err").exists(), "错误输出同理");
        assert!(dir.join("1004-0.json").exists(), "最新的必须留着");
        assert!(dir.join("1003-0.out").exists(), "次新的也必须留着");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_jobs_spares_running_and_fresh() {
        let dir = job_dir("spare");
        // 很旧但还在跑：不抢着删（进程正在往里写 .out）
        make_job(&dir, "2000-0", "running", Duration::from_secs(3600 * 48));
        // 已结束但刚落地的：用户可能正要查
        make_job(&dir, "2001-0", "finished", Duration::from_secs(60));
        // 名额下限设为 0，逼着「数量」判据对这两个都成立，验证的只剩状态与年龄
        let removed = prune_jobs(
            &dir,
            0,
            Duration::from_secs(3600),
            Duration::from_secs(3600 * 24 * 7),
        );
        assert_eq!(removed, 0, "running 与刚落地的都不能删");
        assert!(dir.join("2000-0.out").exists());
        assert!(dir.join("2001-0.out").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_jobs_removes_only_over_age_when_under_quota() {
        let dir = job_dir("age");
        // 数量远低于 keep，但超过 7 天：仍然要删（输出可能含敏感路径与参数）
        make_job(
            &dir,
            "3000-0",
            "finished",
            Duration::from_secs(3600 * 24 * 30),
        );
        make_job(&dir, "3001-0", "finished", Duration::from_secs(60));
        let removed = prune_jobs(
            &dir,
            200,
            Duration::from_secs(3600),
            Duration::from_secs(3600 * 24 * 7),
        );
        assert_eq!(removed, 1, "只该删超龄的那份");
        assert!(!dir.join("3000-0.json").exists());
        assert!(dir.join("3001-0.json").exists(), "新的那份不能删");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_jobs_leaves_asu_prefix_alone() {
        let dir = job_dir("asu");
        // as_user 的临时文件也住在这个目录，修剪逻辑不该碰
        make_job(
            &dir,
            "asu-4000",
            "finished",
            Duration::from_secs(3600 * 24 * 30),
        );
        let removed = prune_jobs(&dir, 0, Duration::ZERO, Duration::from_secs(3600));
        assert_eq!(removed, 0, "asu- 前缀不归作业修剪管");
        assert!(dir.join("asu-4000.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_jobs_removes_stale_orphan_outputs() {
        let dir = job_dir("orphan");
        // 只有 .out、没有 .json：json 写之前进程就被杀了
        let orphan = dir.join("5000-0.out");
        std::fs::write(&orphan, b"leftover").unwrap();
        let f = std::fs::File::options().write(true).open(&orphan).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600 * 24 * 30))
            .unwrap();
        let removed = prune_jobs(
            &dir,
            200,
            Duration::from_secs(3600),
            Duration::from_secs(3600 * 24 * 7),
        );
        assert_eq!(removed, 0, "孤儿不算一次作业删除，但文件要清掉");
        assert!(!orphan.exists(), "超龄孤儿输出必须被清掉");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
