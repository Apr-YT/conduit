//! Conduit —— 入口与子命令分发
//!
//! 子命令：
//!   install    注册为 LocalSystem 自启服务（需管理员）
//!   uninstall  卸载服务（需管理员）
//!   start      启动服务（需管理员）
//!   stop       停止服务（需管理员）
//!   status     查询服务状态
//!   server     前台管道服务模式（当前进程直接运行，演练/多实例用）
//!   run <cmd>  以客户端身份连接管道并执行命令（非提权即可）
//!   --service  SCM 派发进入服务主循环（用户勿直接调用）

mod common;
mod config;
mod consent;
mod exec;
mod framing;
mod policy;
mod protocol;
mod server;
mod service;
mod signature;
mod winapi_raw;

use std::io::IsTerminal;
use std::process::exit;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;
use windows_service::service::ServiceState;

/// 进程退出码。默认 1；需要在错误里区分「不存在 / 令牌坏 / 服务不可用」时由
/// `exit_tag` 改，`main` 末尾统一取它。agent 靠退出码分支，比解析中文更稳。
static EXIT_CODE: AtomicI32 = AtomicI32::new(1);

/// 给本次失败打个可分支的退出码（不覆盖更具体的既有码）。
fn exit_tag(code: i32) {
    EXIT_CODE.store(code, Ordering::Relaxed);
}

// ============================================================
// 终端着色：仅交互式终端生效，管道/重定向自动降级，尊重 NO_COLOR/CLICOLOR
// ============================================================

/// 是否对 stdout 启用 ANSI 颜色：
/// - NO_COLOR 存在（任意值，含空）→ 禁用（https://no-color.org）
/// - CLICOLOR=0 → 禁用
/// - 仅当 stdout 真正接终端（is_terminal）才上色；管道/文件重定向一律纯文本，
///   避免把 ESC 序列写进日志或污染 AI 消费流（AI 走 `run --json`，本保护是双保险）。
fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if let Ok(v) = std::env::var("CLICOLOR") {
        if v == "0" {
            return false;
        }
    }
    std::io::stdout().is_terminal()
}

/// 用 ANSI 转义包裹文本（仅当 on=true）。每段独立 reset，互不串色。
fn c(code: &str, s: &str, on: bool) -> String {
    if on {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

// 固定语义色（与终端主题无关）
const C_DIM: &str = "2"; // 暗灰：时间戳、caller、附注
const C_BOLD: &str = "1"; // 加粗
const C_CYAN: &str = "36"; // 开始 / 进行
const C_GREEN: &str = "32"; // 成功
const C_RED: &str = "31"; // 失败 / 错误
const C_YELLOW: &str = "33"; // 警告 / 待定
const C_BLUE: &str = "34"; // 服务事件

/// `Conduit tail` 启动回放历史时最多显示的最近行数（避免打开即刷屏）
const TAIL_INITIAL_MAX: usize = 200;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        // 无参数（典型：双击 exe）：打印帮助并等待按键，防止终端一闪而过。
        // 管道/重定向场景 stdin 为 EOF，read 立即返回，不阻塞 AI 调用。
        let on = color_enabled();
        println!();
        println!("{}", c(C_BOLD, "Conduit 终端版", on));
        println!(
            "以 SYSTEM 执行命令请用 {}；",
            c(C_CYAN, "Conduit run <命令>", on)
        );
        println!(
            "实时查看 AI 操作可用 {}。命令行完整用法见下方帮助。",
            c(C_CYAN, "Conduit tail", on)
        );
        println!();
        print_help(on);
        println!();
        println!("{}", c(C_DIM, "按任意键退出...", on));
        wait_key();
        return;
    }

    let cmd = args[1].as_str();
    // CLI 输出在交互式终端下可见；启动前附加父进程控制台使输出可见；
    // 管道/重定向场景标准句柄有效，AttachConsole 不破坏；
    // 父进程无控制台（如 SCM 服务、计划任务）时静默忽略。
    attach_parent_console();
    let result: Result<(), String> = match cmd {
        "-h" | "--help" | "help" => {
            print_help(color_enabled());
            Ok(())
        }
        "--service" => service::run_as_service().map_err(|e| e.to_string()),
        "install" => service::install().map_err(|e| e.to_string()),
        "grant" => {
            // 对已存在的服务补发用户 STOP/START 授权（需管理员；deploy.ps1 部署后自动调用一次）
            service::grant_acl().map_err(|e| e.to_string())
        }
        "uninstall" => service::uninstall().map_err(|e| e.to_string()),
        "rotate-token" => {
            // 轮换共享令牌：生成新令牌写盘，服务端下一请求自动热加载（无需重启）。
            // 需对 token.txt 有写权限（管理员/SYSTEM）；输出仅打印一次，勿写入日志。
            match common::rotate_token() {
                Ok(tok) => {
                    println!("[ok] 令牌已轮换（服务端自动热加载，旧令牌立即失效）");
                    println!("新令牌: {tok}");
                    println!("[安全] 令牌等同 SYSTEM 凭据，请妥善传递，勿写入日志/提交仓库");
                    Ok(())
                }
                Err(e) => Err(format!("令牌轮换失败: {e}")),
            }
        }
        "start" => service::start_svc().map_err(|e| e.to_string()),
        "stop" => service::stop_svc().map_err(|e| e.to_string()),
        "update" => {
            // 自主更新服务二进制：
            // 停服务用 install 时授权的 STOP/START（普通用户即可），但**替换部署目录里的
            // 文件需要写权限** —— 普通用户对 %ProgramData%\Conduit 只有读。所以这里在
            // 非提权时用 UAC 重新拉起自己，提权后再走真正的替换流程。
            if args.len() < 3 {
                eprintln!("用法: Conduit update <新exe路径>");
                exit(1);
            }
            if !is_elevated() {
                match relaunch_self_elevated(&["update", &args[2]]) {
                    Ok(()) => {
                        println!("[ok] 已在提权进程中完成更新");
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                service::update_self(std::path::Path::new(&args[2])).map_err(|e| e.to_string())
            }
        }
        "doctor" => doctor(),
        "status" => {
            // 概览：服务状态 + 启用标志 + 管道名 + 令牌就绪情况，一行一属性，带语义色。
            let enabled = common::is_enabled();
            let pipe = common::pipe_name();
            let token_ok = common::read_token().is_some();
            let on = color_enabled();
            match service::query_status() {
                Ok(state) => {
                    let (label, code) = match state {
                        ServiceState::Running => ("运行中", C_GREEN),
                        ServiceState::Stopped => ("已停止", C_DIM),
                        ServiceState::StartPending | ServiceState::StopPending => {
                            ("◐ 启动/停止中…", C_YELLOW)
                        }
                        ServiceState::ContinuePending
                        | ServiceState::PausePending
                        | ServiceState::Paused => ("◐ 挂起/暂停", C_YELLOW),
                    };
                    println!("{} {}", c(C_BOLD, "服务状态:", on), c(code, label, on));
                    println!(
                        "  {} {}",
                        c(C_DIM, "启用标志:", on),
                        if enabled {
                            c(C_GREEN, "开 (enabled.flag 存在)", on)
                        } else {
                            c(C_RED, "关 (enabled.flag 不存在)", on)
                        }
                    );
                    println!("  {} {}", c(C_DIM, "管道名称:", on), pipe);
                    println!(
                        "  {} {}",
                        c(C_DIM, "共享令牌:", on),
                        if token_ok {
                            c(C_GREEN, "已就绪", on)
                        } else {
                            c(C_RED, "缺失 (需 Conduit install)", on)
                        }
                    );
                }
                Err(_) => {
                    println!(
                        "{} {}",
                        c(C_BOLD, "服务状态:", on),
                        c(C_RED, "未安装 / 不可访问", on)
                    );
                }
            }
            Ok(())
        }
        "server" => {
            server::run_pipe_server_forever();
            Ok(())
        }
        "__as-user-run" => {
            // 内部助手：由服务端以调用方身份拉起。
            // 参数：args[2]=输出文件 args[3]=cwd（`-` 表示不指定）args[4]=程序 args[5..]=参数
            let out = args.get(2).cloned().unwrap_or_default();
            let cwd = args.get(3).cloned().unwrap_or_else(|| "-".to_string());
            let program = match args.get(4) {
                Some(p) => p.clone(),
                None => {
                    eprintln!("[__as-user-run] 缺少程序名");
                    exit(2);
                }
            };
            let forwarded: Vec<String> = args.iter().skip(5).cloned().collect();
            let cwd_opt = if cwd == "-" { None } else { Some(cwd.as_str()) };
            let r = exec::run_argv(&program, &forwarded, cwd_opt, 600_000);
            let text = format!("{}{}", r.stdout, r.stderr);
            let _ = std::fs::write(&out, text.as_bytes());
            exit(r.exit_code);
        }
        "--version" | "-V" | "version" => {
            println!("Conduit {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "run" => match parse_and_run(&args[2..]) {
            Ok(code) => exit(code),
            Err(e) => Err(e),
        },
        "exec" => match parse_exec(&args[2..]) {
            Ok(code) => exit(code),
            Err(e) => Err(e),
        },
        "explain" => explain_command(&args[2..]),
        "log" => log_command(&args[2..]),
        "job" => job_command(&args[2..]),
        "op" => match parse_op(&args[2..]) {
            Ok(code) => exit(code),
            Err(e) => Err(e),
        },
        "pending" | "approvals" => show_pending(&args[2..]),
        "approve" => do_approve(args.get(2).map(|s| s.as_str())),
        "deny" => do_deny(&args[2..]),
        "policy" => show_policy(),
        "config" => match args.get(2).map(|s| s.as_str()) {
            Some("check") => config_check(),
            Some("show") => config_show(args.iter().any(|a| a == "--json")),
            Some("path") => {
                config_path();
                Ok(())
            }
            Some("init") => config_init(),
            Some("migrate") => config_migrate(),
            Some("set") => config_set(&args[3..]),
            _ => Err("用法: Conduit config <check|show|path|init|migrate|set>".into()),
        },
        "signature" | "sig" => show_signature(args.get(2).map(|s| s.as_str())),
        "trust-publisher" => do_trust_publisher(args.get(2).map(|s| s.as_str())),
        "gui" => Err("本构建为纯终端版，未包含 GUI 控制面板。".to_string()),
        "tail" => {
            // 实时跟随 events.jsonl（增量读），终端实时显示 AI 操作（exec_start/exec_done 等）。
            // 支持 --caller/--type/--since 过滤，AI 可快速锁定特定事件。
            // Ctrl+C 退出；Ctrl+C 无法在 Rust 中优雅捕获，直接终止即可（无副作用）。
            tail_events(&args[2..])
        }
        _ => {
            print_help(color_enabled());
            Ok(())
        }
    };

    if let Err(e) = result {
        // 空消息表示「逐条错误已经打过了，不再补一行汇总」
        if !e.is_empty() {
            eprintln!("[错误] {e}");
        }
        exit(EXIT_CODE.load(Ordering::Relaxed));
    }
}

/// 一次请求的完整描述（客户端侧）
struct CallSpec {
    op: Option<String>,
    argv: Option<Vec<String>>,
    command: Option<String>,
    target: Option<String>,
    cwd: Option<String>,
    timeout_ms: u64,
    /// 后台执行：立即拿 job id，不等待命令结束
    background: bool,
    /// 以调用方用户身份执行（而不是 SYSTEM）
    as_user: bool,
}

/// 统一的请求发送与结果打印。返回进程退出码。
///
/// 退出码约定（与 README 一致）：
/// - `0..`: 被执命令自身的退出码
/// - `3`  : **需要人工确认**（响应 decision=confirm，附 request id）
/// - `1`  : 客户端/中继层错误（未安装、令牌缺失、策略拒绝、连接失败…）
fn client_call(spec: CallSpec, json_mode: bool) -> i32 {
    let token = match common::read_token() {
        Some(t) => t,
        None => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "exit_code": -1, "stdout": "", "stderr": "",
                        "error": "未找到令牌，请先以管理员运行: Conduit install"})
                );
            } else {
                eprintln!("[错误] 未找到令牌，请先以管理员运行: Conduit install");
            }
            return 1;
        }
    };

    let mut file = match protocol::connect_client() {
        Ok(f) => f,
        Err(e) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "exit_code": -1, "stdout": "", "stderr": "",
                        "error": format!("连接失败: {e}")})
                );
            } else {
                eprintln!("[错误] 连接失败: {e}");
            }
            return 1;
        }
    };

    let session = my_session_tag();
    let req = protocol::Request {
        token,
        v: Some(protocol::PROTOCOL_VERSION),
        op: spec.op,
        argv: spec.argv,
        command: spec.command,
        target: spec.target,
        cwd: spec.cwd,
        timeout_ms: Some(spec.timeout_ms),
        background: spec.background,
        as_user: spec.as_user,
        session,
    };
    let bytes = match serde_json::to_vec(&req) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[错误] 序列化失败: {e}");
            return 1;
        }
    };
    if let Err(e) = protocol::write_frame(&mut file, &bytes) {
        eprintln!("[错误] 发送失败: {e}");
        return 1;
    }

    // 读超时：必须覆盖「命令执行超时」+ 传输余量。
    // 固定 60s 会让 `--timeout 300000` 的请求在 60s 就被客户端放弃，
    // 而服务端仍在跑（表现为「命令跑了但调用方超时」）。
    let read_budget = spec.timeout_ms.saturating_add(30_000);
    let resp_bytes = match protocol::read_frame_timeout(&mut file, read_budget) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[错误] 读取响应失败: {e}");
            return 1;
        }
    };
    let resp: protocol::Response = match serde_json::from_slice(&resp_bytes) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("[错误] 响应解析失败");
            return 1;
        }
    };

    if json_mode {
        println!(
            "{}",
            serde_json::json!({
                "ok": resp.ok,
                "exit_code": resp.exit_code,
                "stdout": resp.stdout,
                "stderr": resp.stderr,
                "error": resp.error,
                "truncated": resp.truncated,
                "run_id": resp.run_id,
                "duration_ms": resp.duration_ms,
                "caller": resp.caller,
                "timed_out": resp.timed_out,
                "decision": resp.decision,
                "rule_id": resp.rule_id,
                "reason": resp.reason,
                "confirmation_id": resp.confirmation_id,
            })
        );
        // 需要确认时也给专用退出码，便于 AI 分支处理
        if resp.decision.as_deref() == Some("confirm") {
            return 3;
        }
        return if resp.ok { resp.exit_code } else { 1 };
    }

    let on = color_enabled();

    // 需要确认：把「下一步该做什么」直接打出来，不要让人去翻文档
    if resp.decision.as_deref() == Some("confirm") {
        if let Some(e) = &resp.error {
            eprintln!("{}", c(C_YELLOW, e, on));
        }
        if let Some(rid) = &resp.confirmation_id {
            eprintln!();
            eprintln!(
                "{}",
                c(
                    C_YELLOW,
                    &format!("等待管理员批准后，重新执行同一条命令即可。请求 ID: {rid}"),
                    on
                )
            );
        }
        return 3;
    }

    if let Some(jid) = &resp.job_id {
        println!("{} {jid}", c(C_BOLD, "[job]", on));
        println!(
            "  {} {}",
            c(C_DIM, "查询输出:", on),
            c(C_DIM, &format!("Conduit job {jid}"), on)
        );
        return 0;
    }

    if !resp.stdout.is_empty() {
        println!("{}", resp.stdout);
    }
    if !resp.stderr.is_empty() {
        eprint!("{}", c(C_RED, &resp.stderr, on));
        if !resp.stderr.ends_with('\n') {
            eprintln!();
        }
    }
    if resp.truncated {
        eprintln!("{}", c(C_YELLOW, "[注意] 输出超过 1MB 已被截断", on));
    }
    if resp.timed_out {
        eprintln!(
            "{}",
            c(
                C_YELLOW,
                "[超时] 命令执行超过时限被终止（非命令自身报错）",
                on
            )
        );
    }
    if let Some(e) = &resp.error {
        // 策略拒绝时顺便回显命中的规则，便于定位该调哪条策略
        let extra = resp
            .rule_id
            .as_deref()
            .map(|r| format!(" [规则 {r}]"))
            .unwrap_or_default();
        eprintln!("{}", c(C_RED, &format!("[relay error]{extra} {e}"), on));
        return 1;
    }
    resp.exit_code
}

/// `Conduit exec [--cwd D] [--timeout MS] [--json] [--] <程序> [参数...]`
///
/// 结构化执行：程序与参数以数组传给 CreateProcess，**不经 cmd.exe**。
/// 策略可以按「程序 + 参数前缀 + 目录」精确授权，因此这是高自主性模式的主路径。
fn parse_exec(args: &[String]) -> Result<i32, String> {
    let mut cwd: Option<String> = None;
    let mut timeout_ms = default_timeout_ms();
    let mut json_mode = false;
    let mut background = false;
    let mut as_user = false;
    let mut capture = false;
    let mut rest: Vec<String> = Vec::new();
    let mut after_dd = false;

    let mut i = 0;
    while i < args.len() {
        if after_dd {
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => after_dd = true,
            "--cwd" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --cwd 参数值".into());
                }
                cwd = Some(args[i].clone());
            }
            "--timeout" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --timeout 参数值".into());
                }
                timeout_ms = args[i]
                    .parse::<u64>()
                    .map_err(|_| format!("--timeout 参数无效: {}", args[i]))?;
            }
            "--json" => json_mode = true,
            "--background" => background = true,
            "--as-user" => as_user = true,
            "--capture" => capture = true,
            other => rest.push(other.to_string()),
        }
        i += 1;
    }

    if rest.is_empty() {
        return Err(
            "用法: Conduit exec [--json] [--cwd D] [--timeout MS] -- <程序> [参数...]".into(),
        );
    }

    if as_user {
        return Ok(run_as_user_local(&rest, cwd.as_deref(), capture));
    }

    Ok(client_call(
        CallSpec {
            op: Some("run_argv".into()),
            argv: Some(rest),
            command: None,
            target: None,
            cwd,
            timeout_ms,
            background,
            as_user,
        },
        json_mode,
    ))
}

/// `exec --as-user`：以当前用户身份在**本地**执行。
///
/// 不走中继。中继是 SYSTEM，要"降"到用户身份得复制 token + `CreateProcessAsUser`，
/// 那条链在 token 授权不足时会以 ACCESS_DENIED 失败，而失败条件取决于发起请求的
/// 进程 —— 实测表现为时好时坏，且错误码只有 5，没有更细的线索。
/// 客户端本来就是这个身份，本地直接跑既准确又稳定。
///
/// 代价是这次执行不经过服务端审计，所以执行前仍走一遍同样的策略判定：
/// 拒绝就停，需要确认也停（本地没有确认通道），只有 allow 才执行。
fn run_as_user_local(argv: &[String], cwd: Option<&str>, capture: bool) -> i32 {
    let on = color_enabled();
    if argv.is_empty() {
        eprintln!("[错误] 缺少程序名");
        return 1;
    }
    let program = argv[0].as_str();
    let args = &argv[1..];

    let paths = config::Paths::resolve();
    let effective = config::load_readonly(&paths);
    let protected = server::protected_paths();
    let action = policy::Action::Argv { program, args, cwd };
    let verdict = effective.policy.evaluate(&action, &protected);
    match verdict.decision {
        policy::Decision::Deny => {
            eprintln!(
                "{}",
                c(
                    C_RED,
                    &format!("[策略拒绝] {}：{}", verdict.rule_id, verdict.reason),
                    on
                )
            );
            return 1;
        }
        policy::Decision::Confirm => {
            eprintln!(
                "{}",
                c(
                    C_YELLOW,
                    &format!("[需要确认] {}：{}", verdict.rule_id, verdict.reason),
                    on
                )
            );
            eprintln!(
                "{}",
                c(
                    C_DIM,
                    "--as-user 在本地执行，没有服务端确认通道；请先把该程序加入 allow 规则",
                    on
                )
            );
            return 3;
        }
        policy::Decision::Allow => {}
    }

    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }

    // `--capture`：捕获后走中继同一套解码。默认直通，让 TUI/交互式程序正常；
    // 但 wsl.exe 这类输出 UTF-16 的程序直通到终端会花屏，需要捕获解码。
    if capture {
        return match cmd.output() {
            Ok(o) => {
                let out = exec::decode_output(&o.stdout);
                let err = exec::decode_output(&o.stderr);
                if !out.is_empty() {
                    print!("{out}");
                }
                if !err.is_empty() {
                    eprint!("{err}");
                }
                o.status.code().unwrap_or(-1)
            }
            Err(e) => {
                eprintln!("[错误] 启动失败: {e}");
                1
            }
        };
    }

    match cmd.status() {
        Ok(st) => st.code().unwrap_or(-1),
        Err(e) => {
            eprintln!("[错误] 启动失败: {e}");
            1
        }
    }
}

/// `Conduit op <操作名> [--target X] [--json] [--timeout MS]`
///
/// 结构化操作：不涉及命令字符串，参数由服务端按固定语义处理。
/// `explain`：只判不跑。
///
/// 结论取自 `Policy::explain`，与 `exec`/`run` 走的是同一条判定链，因此
/// 「explain 说会放行」和「exec 真的执行」不会出现分歧。区别是它不连管道、
/// 不读令牌、不产生任何副作用，用来在改策略前确认影响范围。
/// 判断 `explain` 收到的单个 token 看起来更像「一整条命令行」而不是一个程序。
///
/// 起因（2026-12-06）：把 `"winget install 7zip.7zip"` 当成一个参数传进来时，
/// 它被当作 program 名，于是既没有规则命中、也没有内置拦截，静默返回
/// `confirm (default)`。这种「解释得头头是道但结论错误」比不解释更有害。
///
/// 判据刻意保守，只抓最典型的误用：含空格、且不是绝对路径、也不是带解释器后缀的
/// 可执行文件名（这样 `C:\Program Files\App\app.exe` 这类合法带空格路径不会误伤）。
fn looks_like_command_line(token: &str) -> bool {
    if !token.contains(' ') {
        return false;
    }
    let t = token.trim();
    if t.starts_with('"') || t.starts_with('\'') {
        return false;
    }
    // 绝对路径 / UNC / 相对路径样式，都当作一个合法程序路径
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("\\\\")
        || lower.starts_with('/')
        || lower.contains(":\\")
        || lower.starts_with(".\\")
    {
        return false;
    }
    if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
        return false;
    }
    true
}

fn explain_command(args: &[String]) -> Result<(), String> {
    let on = color_enabled();
    let mut cwd: Option<String> = None;
    let mut want_shell = false;
    let mut json = false;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cwd" => {
                i += 1;
                cwd = args.get(i).cloned();
                if cwd.is_none() {
                    return Err("--cwd 需要一个目录".into());
                }
            }
            "--shell" => want_shell = true,
            "--json" => json = true,
            "--" => {
                rest.extend_from_slice(&args[i + 1..]);
                break;
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    if rest.is_empty() {
        return Err(
            "用法: Conduit explain [--shell] [--cwd <目录>] [--json] <程序|命令> [参数...]".into(),
        );
    }

    // 整条命令被当成一个 token 传进来是最常见的误用，而且结果看起来「正常」：
    // program 名带空格 → 没有规则命中 → 落到 default。直接报错，别给假结论。
    if !want_shell && rest.len() == 1 && looks_like_command_line(&rest[0]) {
        return Err(format!(
            "看不懂 `{}`：它含空格但不像一个程序路径。\n  \
             如果这是一整条命令，请用 `--shell`；如果是程序加参数，请分开传：`explain <程序> <参数...>`",
            rest[0]
        ));
    }

    // 先把可能属于 shell 的字符串落成 String，避免 Action 借用临时值
    let merged_cmd = if want_shell {
        Some(rest.join(" "))
    } else {
        None
    };
    let action = match merged_cmd.as_deref() {
        Some(cmd) => policy::Action::Shell {
            command: cmd,
            cwd: cwd.as_deref(),
        },
        None => policy::Action::Argv {
            program: rest[0].as_str(),
            args: &rest[1..],
            cwd: cwd.as_deref(),
        },
    };

    let paths = config::Paths::resolve();
    let effective = config::load(&paths);
    if effective.policy.is_degraded() {
        eprintln!("[警告] 当前策略处于降级状态，解释结果可能与预期不符");
    }
    let protected = server::protected_paths();
    let (verdict, steps) = effective.policy.explain(&action, &protected);

    let describe = match &action {
        policy::Action::Shell { command, .. } => format!("shell: {command}"),
        policy::Action::Argv { program, args, .. } => {
            if args.is_empty() {
                format!("argv: {program}")
            } else {
                format!("argv: {program} {}", args.join(" "))
            }
        }
        policy::Action::Op { op, target } => match target {
            Some(t) => format!("op: {} {}", op.as_str(), t),
            None => format!("op: {}", op.as_str()),
        },
    };

    if json {
        let payload = serde_json::json!({
            "decision": verdict.decision.as_str(),
            "rule_id": verdict.rule_id,
            "reason": verdict.reason,
            "request": describe,
            "steps": steps.iter().map(|s| serde_json::json!({
                "layer": s.layer,
                "decided": s.decided,
                "rule_id": s.rule_id,
                "detail": s.detail,
            })).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
        );
        return Ok(());
    }

    println!("{} {}", c(C_BOLD, "判定对象:", on), describe);
    println!(
        "{}",
        c(
            C_DIM,
            "────────────────────────────────────────────────────────",
            on
        )
    );
    for (idx, s) in steps.iter().enumerate() {
        let mark = if s.decided {
            c(C_RED, "◀ 决定", on)
        } else {
            c(C_DIM, "·", on)
        };
        println!("  {}. {:<16} {} {}", idx + 1, s.layer, mark, s.detail);
    }
    println!(
        "{}",
        c(
            C_DIM,
            "────────────────────────────────────────────────────────",
            on
        )
    );
    let verdict_color = match verdict.decision {
        policy::Decision::Allow => C_GREEN,
        policy::Decision::Confirm => C_YELLOW,
        policy::Decision::Deny => C_RED,
    };
    println!(
        "{} {}  ({})",
        c(C_BOLD, "结论:", on),
        c(verdict_color, verdict.decision.as_str(), on),
        verdict.rule_id
    );
    println!("{} {}", c(C_BOLD, "说明:", on), verdict.reason);
    Ok(())
}

fn parse_op(args: &[String]) -> Result<i32, String> {
    let mut json_mode = false;
    let mut target: Option<String> = None;
    let mut timeout_ms = default_timeout_ms();
    let mut name: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--target" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --target 参数值".into());
                }
                target = Some(args[i].clone());
            }
            "--timeout" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --timeout 参数值".into());
                }
                timeout_ms = args[i]
                    .parse::<u64>()
                    .map_err(|_| format!("--timeout 参数无效: {}", args[i]))?;
            }
            other if name.is_none() => name = Some(other.to_string()),
            other => return Err(format!("多余参数: {other}")),
        }
        i += 1;
    }

    let Some(op) = name else {
        return Err(
            "用法: Conduit op <query_system_info|query_service|restart_service|read_state_file> [--target X]"
                .into(),
        );
    };

    Ok(client_call(
        CallSpec {
            op: Some(op),
            argv: None,
            command: None,
            target,
            cwd: None,
            timeout_ms,
            background: false,
            as_user: false,
        },
        json_mode,
    ))
}

// ============================================================
// 确认流程（管理员侧）
// ============================================================

/// 当前进程是否已提权（管理员且已通过 UAC）。
///
/// 用 `whoami /groups` 里的完整性级别 SID `S-1-16-12288`（High）判断：
/// 组成员身份与提权是两件事 —— 用户可能属于 Administrators 但进程是 filtered token，
/// 那种情况下仍然**不能**写受 ACL 保护的目录。SID 是 ASCII，不受系统语言影响。
fn is_elevated() -> bool {
    std::process::Command::new("whoami")
        .args(["/groups", "/fo", "csv", "/nh"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("S-1-16-12288"))
        .unwrap_or(false)
}

fn require_admin() -> Result<(), String> {
    if is_elevated() {
        Ok(())
    } else {
        Err("此操作需要管理员权限：请以「管理员身份运行」的终端执行（UAC 提权后重试）".into())
    }
}

/// 以管理员身份重新拉起自身并等待结束（会弹一次 UAC）。
///
/// 用途：动作本身需要写受 ACL 保护的目录，而当前进程只是普通用户 ——
/// `update` 替换部署目录里的二进制就是这种情况：停服务有 install 授权的
/// STOP/START 就够了，但写 `%ProgramData%\Conduit` 需要提权。
fn relaunch_self_elevated(subargs: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("取自身路径失败: {e}"))?;
    let quoted_args = subargs
        .iter()
        .map(|a| format!("'{}'", a.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "try {{ $p = Start-Process -FilePath '{}' -ArgumentList @({quoted_args}) -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode }} catch {{ exit 1 }}",
        exe.display().to_string().replace('\'', "''")
    );
    let status = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script.as_str(),
        ])
        .status()
        .map_err(|e| format!("拉起提权进程失败: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("提权进程未成功完成（UAC 被拒或更新失败），部署目录未改动".into())
    }
}

fn show_pending(argv: &[String]) -> Result<(), String> {
    let json = argv.iter().any(|a| a == "--json");
    let ids_only = argv.iter().any(|a| a == "--ids");
    // 未知参数报错，不要静默忽略 —— `pending --jsn` 这种拼错若被当成默认
    // 格式，agent 的 JSON 解析器会拿到中文表格却以为是成功。
    if let Some(bad) = argv
        .iter()
        .find(|a| !matches!(a.as_str(), "--json" | "--ids"))
    {
        return Err(format!(
            "未知参数 {bad}；可用: Conduit pending [--json|--ids]"
        ));
    }
    let me = current_user();
    let my_session = my_session_tag();
    let dir = common::data_dir();
    let list = consent::list(&dir);

    // 机器可读输出：agent 不该靠解析中文表格拿 ID。`--ids` 每行一个，
    // `--json` 带全部字段；两者都不加才走人类可读格式。
    if ids_only {
        for r in &list {
            println!("{}", r.id);
        }
        return Ok(());
    }
    if json {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let arr: Vec<serde_json::Value> = list
            .iter()
            .map(|r| {
                let mine = is_my_request(r, &me, my_session.as_deref());
                serde_json::json!({
                    "id": r.id,
                    "op": r.op,
                    "target": r.target,
                    "params": r.params,
                    "risk": r.risk,
                    "caller": r.caller,
                    "caller_pid": r.caller_pid,
                    "caller_sid": r.caller_sid,
                    "session": r.session,
                    "created_at": r.created_at,
                    "expires_at_unix": r.expires_at_unix,
                    "expires_in_secs": r.expires_at_unix.saturating_sub(now),
                    // 是否本调用方发起：决定这条能不能被 deny（服务端按身份校验）。
                    // 多 agent 同账户时，别人的单子会混在同一张列表里。
                    "mine": mine,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({"count": arr.len(), "caller": me, "requests": arr})
        );
        return Ok(());
    }

    let on = color_enabled();
    if list.is_empty() {
        println!("{}", c(C_DIM, "没有待确认请求", on));
        return Ok(());
    }
    println!(
        "{}",
        c(C_BOLD, &format!("待确认请求 {} 条:", list.len()), on)
    );
    for r in list {
        let mine = is_my_request(&r, &me, my_session.as_deref());
        println!();
        println!("  {} {}", c(C_CYAN, "请求 ID:", on), c(C_BOLD, &r.id, on));
        println!("    时间  : {}", r.created_at);
        if mine {
            println!("    发起方: {} (pid={})", r.caller, r.caller_pid);
        } else {
            println!(
                "    发起方: {} (pid={})  {}",
                r.caller,
                r.caller_pid,
                c(
                    C_YELLOW,
                    "他方提交 —— 你不能 deny，需其本人或管理员处理",
                    on
                )
            );
        }
        println!("    操作  : {}", r.op);
        println!("    参数  : {}", r.params);
        if let Some(t) = &r.target {
            println!("    目标  : {t}");
        }
        println!("    风险  : {}", c(C_YELLOW, &r.risk, on));
        println!(
            "    操作  : {}  /  {}",
            c(C_CYAN, &format!("Conduit approve {}", r.id), on),
            c(C_CYAN, &format!("Conduit deny {}", r.id), on)
        );
    }
    Ok(())
}

fn do_approve(id: Option<&str>) -> Result<(), String> {
    let Some(id) = id else {
        return Err("用法: Conduit approve <请求ID>（用 Conduit pending 查看）".into());
    };
    require_admin()?;
    let by = current_user();
    let dir = common::data_dir();
    let r = consent::approve(&dir, id, &by)?;
    println!("[ok] 已批准请求 {}", r.id);
    println!("  批准者: {by}");
    println!("  操作  : {}", r.op);
    println!("  参数  : {}", r.params);
    println!("  风险  : {}", r.risk);
    println!("  提示  : 现在重新执行原命令即可（参数必须完全一致，否则会生成新的确认请求）");
    Ok(())
}

/// 本进程的会话标签（`CONDUIT_SESSION`）。口径与服务端一致：trim 后非空才算。
fn my_session_tag() -> Option<String> {
    std::env::var("CONDUIT_SESSION")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 这条待确认请求是不是本进程能处理的那一条。
///
/// 账户名相同还不够：同账户下多个 agent 窗口共用同一个 Windows 身份，
/// 靠 `session` 标签区分。任一侧没有标签就退回老口径（只看名字）——
/// 否则老客户端会看不到自己的单，比误伤更糟。
fn is_my_request(r: &consent::PendingRequest, me: &str, session: Option<&str>) -> bool {
    if !r.caller.eq_ignore_ascii_case(me) {
        return false;
    }
    match (r.session.as_deref(), session) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => true,
    }
}

/// `Conduit deny [--all-mine] <请求ID> [<请求ID>...]`
///
/// 拒绝是安全方向的操作：只撤销待确认请求，不放行任何命令，所以不需要管理员。
/// 支持多 ID 与 `--all-mine` —— agent 一次触发多条 confirm 后要能一次清完，
/// 否则每条都要一次进程启动 + 一次手工拼 ID。
fn do_deny(argv: &[String]) -> Result<(), String> {
    let all_mine = argv.iter().any(|a| a == "--all-mine");
    let mut ids: Vec<String> = argv
        .iter()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .collect();

    if all_mine {
        let dir = common::data_dir();
        let me = current_user();
        let my_session = my_session_tag();
        for r in consent::list(&dir) {
            if is_my_request(&r, &me, my_session.as_deref()) && !ids.contains(&r.id) {
                ids.push(r.id);
            }
        }
        if ids.is_empty() {
            println!("[ok] 没有属于 {me} 的待确认请求");
            return Ok(());
        }
    }
    if ids.is_empty() {
        return Err("用法: Conduit deny <请求ID> [<请求ID>...] | Conduit deny --all-mine".into());
    }

    let mut failed = 0usize;
    for id in &ids {
        if let Err(e) = deny_one(id) {
            eprintln!("[错误] {id}: {e}");
            failed += 1;
        }
    }
    if failed > 0 {
        // 单条时上面的逐条错误已经说清，不再补一句汇总（否则同一件事两行）
        return if ids.len() > 1 {
            Err(format!("{failed}/{} 条拒绝失败", ids.len()))
        } else {
            Err(String::new())
        };
    }
    if ids.len() > 1 {
        println!("[ok] 已处理 {} 条请求", ids.len());
    }
    Ok(())
}

/// 拒绝单条。状态先判一遍再动手，这样「重复拒绝」「已过期」「ID 写错」三种
/// 情形各有明确结论，而不是统统变成一句「可能已过期或已处理」。
fn deny_one(id: &str) -> Result<(), String> {
    let dir = common::data_dir();
    match consent::state(&dir, id) {
        // 已经是拒绝状态：重复拒绝是幂等成功（agent 重试不该报错）
        consent::PendingState::Denied => {
            println!("[ok] 请求 {id} 已处于拒绝状态，无需重复操作");
            return Ok(());
        }
        // 已过期：窗口已过，这条请求再也执行不了，拒绝的目标已经达成，不必重试
        consent::PendingState::Expired => {
            println!("[ok] 请求 {id} 已过期（确认窗口内未处理），无法执行，无需拒绝");
            return Ok(());
        }
        consent::PendingState::Missing => {
            exit_tag(2);
            return Err(
                "请求不存在（ID 写错，或已被清理）。用 `Conduit pending --ids` 核对".into(),
            );
        }
        consent::PendingState::Invalid => {
            exit_tag(2);
            return Err("请求 ID 格式无效（应为十六进制）".into());
        }
        // 待确认 / 已批准（拒绝会撤销批准）都走正常拒绝流程
        consent::PendingState::Pending | consent::PendingState::Approved => {}
    }

    // 已提权：管理员直接写。管理员代拒别人的请求是原先就有的语义
    // （`deny` 在管道版之前就是 `require_admin()`），这里保留。
    if is_elevated() {
        let by = current_user();
        consent::deny(&dir, id, &by)?;
        println!("[ok] 已拒绝请求 {id}（拒绝者: {by}）");
        return Ok(());
    }

    // 非提权：只能经管道 op，由服务端按「管道对端身份」校验归属。
    //
    // 这里**不再自动弹 UAC**：无令牌 / 服务没起时弹一次 UAC，在非交互环境里
    // 就是等人点确认，超时后回一句「部署目录未改动」，agent 既不知道怎么修
    // 也不知道该不该重试。三种前置条件分别给结论，各自有退出码。
    let token = match common::read_token() {
        Some(t) => t,
        None => {
            exit_tag(5);
            return Err("未找到令牌：首次使用需管理员运行 Conduit install，令牌损坏则 Conduit rotate-token。本操作不会弹 UAC。".into());
        }
    };
    // 令牌形态先自查：格式坏了还发出去，会按身份累计鉴权失败，第 5 次起
    // 整个账户被锁 120 秒——连 pending/exec 一起失效，现场看起来跟 deny 无关。
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        exit_tag(5);
        return Err("令牌文件为空或格式异常（应为 64 位十六进制）。不要重试：连续失败会按身份锁定鉴权。请管理员运行 Conduit rotate-token".into());
    }
    if let Err(e) = protocol::connect_client() {
        exit_tag(6);
        return Err(format!(
            "中继服务不可用（{e}）。先 Conduit start；若服务已停用，请用管理员终端执行 Conduit deny {id}"
        ));
    }
    let code = client_call(
        CallSpec {
            op: Some("deny_pending".into()),
            argv: None,
            command: None,
            target: Some(id.to_string()),
            cwd: None,
            timeout_ms: default_timeout_ms(),
            background: false,
            as_user: false,
        },
        false,
    );
    // 服务端的具体原因已经由 client_call 打到 stderr（[relay error] 那一行），
    // 这里不再重复一遍，只补一句给调用方看的分支提示。
    if code == 0 {
        Ok(())
    } else {
        Err("服务端拒绝（原因见上方 relay error 行）".into())
    }
}

/// 当前 `DOMAIN\user`，作为批准/拒绝动作在审计里的主体。
///
/// 用 `whoami` 取：本机唯一无需额外依赖的方式，且与 `icacls` 的显示形式一致，
/// 方便和 `pending\` 目录的 ACL 记录对照。取不到时退化为 `pid=N`，
/// 让审计里「身份未知」与「身份缺失」能区分开。
fn current_user() -> String {
    std::process::Command::new("whoami")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pid={}", std::process::id()))
}

// ============================================================
// 策略 / 签名
// ============================================================

fn show_policy() -> Result<(), String> {
    let paths = config::Paths::resolve();
    let on = color_enabled();
    let eff = config::load_readonly(&paths);
    let p = &eff.policy;

    println!("{}", c(C_BOLD, "Conduit 授权策略", on));
    println!("  策略文件: {}", paths.policy().display());
    println!("  规则目录: {}", paths.rules_dir().display());
    println!(
        "  用户偏好: {}（{}）",
        paths.user_file().display(),
        eff.layers.user.label()
    );
    println!(
        "  状态    : {}",
        match &p.state {
            policy::LoadState::Loaded => c(C_GREEN, "正常", on),
            policy::LoadState::CreatedDefault => c(C_YELLOW, "已生成默认策略", on),
            policy::LoadState::Degraded(e) => c(C_RED, &format!("降级（仅只读查询可用）：{e}"), on),
        }
    );
    println!("  模式    : {}", p.file.mode.as_str());
    println!("  默认决策: {}", p.file.default_decision.as_str());
    println!(
        "  可信发布者: {}",
        if p.file.trusted_publishers.is_empty() {
            c(C_RED, "（空 → update 一律拒绝）", on)
        } else {
            c(
                C_GREEN,
                &format!("{} 个", p.file.trusted_publishers.len()),
                on,
            )
        }
    );
    if p.file.approved_services.is_empty() {
        println!("  已批准服务: 空（restart_service 需逐次确认）");
    } else {
        println!("  已批准服务: {}", p.file.approved_services.join(", "));
    }
    println!("  规则数  : {}", p.file.rules.len());
    println!();
    println!("{}", c(C_BOLD, "自动允许的程序（argv 模式）:", on));
    let mut allows: Vec<&str> = p
        .file
        .rules
        .iter()
        .filter(|r| r.decision == policy::Decision::Allow)
        .filter_map(|r| r.program.as_deref())
        .collect();
    allows.sort_unstable();
    if allows.is_empty() {
        println!("  （无）");
    } else {
        println!("  {}", allows.join(", "));
    }
    if !eff.notes.is_empty() {
        println!();
        println!("{}", c(C_BOLD, "说明：", on));
        for n in &eff.notes {
            println!("  - {n}");
        }
    }
    println!();
    println!(
        "{}",
        c(
            C_DIM,
            "改配置后执行 `Conduit config check`；策略/规则文件受 ACL 保护，需管理员编辑",
            on
        )
    );
    Ok(())
}

fn show_signature(path: Option<&str>) -> Result<(), String> {
    let Some(path) = path else {
        return Err("用法: Conduit signature <exe 路径>".into());
    };
    let p = std::path::Path::new(path);
    // 只读加载：展示签名不应创建策略文件
    let trusted = config::load_readonly(&config::Paths::resolve())
        .policy
        .file
        .trusted_publishers;
    let r = signature::verify_file(p, &trusted);
    let on = color_enabled();
    println!(
        "{}",
        c(C_BOLD, &format!("签名信息: {}", r.path.display()), on)
    );
    println!(
        "  Windows 信任链: {}",
        if r.chain_trusted {
            c(C_GREEN, "通过（嵌入签名有效）", on)
        } else {
            c(
                C_RED,
                &format!("未通过（{}）", r.trust_error.as_deref().unwrap_or("-")),
                on,
            )
        }
    );
    println!(
        "  签名者      : {}",
        r.signer_subject.as_deref().unwrap_or("<无签名>")
    );
    println!(
        "  证书 SHA-256: {}",
        r.signer_thumbprint.as_deref().unwrap_or("-")
    );
    println!(
        "  在信任列表  : {}",
        if r.publisher_allowed {
            c(C_GREEN, "是", on)
        } else {
            c(C_RED, "否", on)
        }
    );
    if let Some(h) = &r.file_sha256 {
        println!("  文件 SHA-256: {h}");
    }
    if !r.chain_trusted {
        println!();
        println!(
            "{}",
            c(
                C_DIM,
                "说明：catalog 签名（System32 常见）不被接受；更新包必须做 Authenticode 嵌入签名。",
                on
            )
        );
    }
    Ok(())
}

fn do_trust_publisher(path: Option<&str>) -> Result<(), String> {
    let Some(path) = path else {
        return Err("用法: Conduit trust-publisher <已签名的 Conduit.exe>".into());
    };
    require_admin()?;
    let p = std::path::Path::new(path);
    let r = signature::verify_file(p, &[]);
    if !r.chain_trusted {
        return Err(format!(
            "该文件未通过签名验证（{}），不能作为信任根。\n\
             提示：必须是 Authenticode 嵌入签名；未签名/catalog 签名均不被接受。",
            r.trust_error.as_deref().unwrap_or("未知原因")
        ));
    }
    let Some(thumb) = r.signer_thumbprint.clone() else {
        return Err("无法提取签名者证书指纹".into());
    };
    let on = color_enabled();
    println!(
        "发布者: {}",
        r.signer_subject.as_deref().unwrap_or("<未知>")
    );
    println!("证书 SHA-256: {thumb}");
    let t = config::add_trusted_publisher(&config::Paths::resolve(), &thumb)?;
    println!(
        "{}",
        c(
            C_GREEN,
            &format!("[ok] 已加入可信发布者列表，此后仅接受该证书签名的更新包（{t}）"),
            on
        )
    );
    Ok(())
}

/// 解析 `run` 子命令参数，装载命令文本后交给 client_run。
///
/// 支持调用形态：
///   Conduit run "单行命令"
///   Conduit run --file <脚本路径>   读取脚本文件（多行）
///   Conduit run --stdin            从标准输入读取脚本（多行）
///   Conduit run --timeout <毫秒>   覆盖默认 60s 超时（上限 10 分钟，服务端钳制）
///   Conduit run --cwd <目录>       指定命令工作目录（默认 SYSTEM 的 System32）
///   Conduit run --json             结构化 JSON 输出（AI 消费方推荐）
///   Conduit run -- <命令>          显式分隔符：`--` 之后全部原样视为命令（含 - 开头参数）
///
/// 含换行符的内容会被服务端识别为「脚本模式」，此时 `&`/`&&`/`|`/`()` 恢复 cmd 正常语义，
/// 这是 AI 批量自治多命令时的推荐路径。
fn parse_and_run(args: &[String]) -> Result<i32, String> {
    use std::io::Read;
    let mut file_path: Option<String> = None;
    let mut stdin_mode = false;
    let mut timeout_ms: u64 = default_timeout_ms();
    let mut json_mode = false;
    let mut cwd: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut after_dashdash = false;

    let mut i = 0;
    while i < args.len() {
        if after_dashdash {
            positional.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => after_dashdash = true, // 之后全部为命令原文
            "-f" | "--file" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 -f/--file 参数".to_string());
                }
                file_path = Some(args[i].clone());
            }
            "--stdin" | "-" => {
                stdin_mode = true;
            }
            "--timeout" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --timeout 参数值".to_string());
                }
                timeout_ms = args[i]
                    .parse::<u64>()
                    .map_err(|_| format!("--timeout 参数无效: {}", args[i]))?;
            }
            "--cwd" => {
                i += 1;
                if i >= args.len() {
                    return Err("缺少 --cwd 参数值".to_string());
                }
                cwd = Some(args[i].clone());
            }
            "--json" => json_mode = true,
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let command = if stdin_mode {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("读取标准输入失败: {e}"))?;
        buf
    } else if let Some(p) = file_path {
        std::fs::read_to_string(&p).map_err(|e| format!("读取脚本文件失败: {e}"))?
    } else {
        positional.join(" ")
    };

    // 空命令校验：run 后无命令、或仅带 flag 不带命令、或 --stdin/--file 内容为空，
    // 都会得到空字符串，最终以 SYSTEM 执行 `cmd /C ""`（无害但无意义）。
    // 在此（命令组装完成后）统一拦截，避免无谓的管道连接与 SYSTEM 提权调用。
    if command.trim().is_empty() {
        return Err("命令为空：请在 `run` 后传入命令，或用 --file/--stdin 提供脚本".to_string());
    }

    Ok(client_call(
        CallSpec {
            op: Some("run_shell".into()),
            argv: None,
            command: Some(command),
            target: None,
            cwd,
            timeout_ms,
            background: false,
            as_user: false,
        },
        json_mode,
    ))
}

/// GUI 子系统程序无控制台，交互式 cmd/PowerShell 终端下 stdout/stderr 不可见
/// （管道与重定向捕获不受影响）。CLI 路径启动时附加父进程控制台解决此问题。
/// 失败静默忽略：ERROR_ACCESS_DENIED=已附加 / ERROR_INVALID_HANDLE=父进程无控制台。
fn attach_parent_console() {
    unsafe {
        let _ = winapi_raw::AttachConsole(winapi_raw::ATTACH_PARENT_PROCESS);
    }
}

/// 从 stdin 读取一个字节（双击场景下等待用户按键，避免终端一闪而过）。
/// 管道/重定向场景 stdin 立即 EOF，read 返回 0，不阻塞 AI 自动化调用。
fn wait_key() {
    use std::io::Read;
    let mut b = [0u8; 1];
    let _ = std::io::stdin().read(&mut b);
}

/// `Conduit tail` 的事件过滤条件（由 --caller/--type/--since 解析）。
struct TailFilter {
    /// caller 字段包含该子串（大小写不敏感）即匹配
    caller: Option<String>,
    /// type 字段精确等于
    type_: Option<String>,
    /// ts 晚于该时间点才显示（相对时长换算的本地时刻）
    since: Option<chrono::NaiveDateTime>,
}

/// 解析相对时长（如 `5m`/`1h`/`30s`/`1d`）为本地截止时刻。
///
/// 非法输入必须报错，不能静默退化成「不过滤」：`log --since garbage` 曾把
/// 全部事件原样吐出来，调用方以为按时间筛过了，实际一条没筛。
fn parse_since(spec: &str) -> Result<chrono::NaiveDateTime, String> {
    let s = spec.trim();
    if s.is_empty() {
        return Err("--since 需要一个相对时长，例如 30m / 1h / 2d".into());
    }
    // 末位单位字符（ASCII，单字节安全）
    let unit = *s.as_bytes().last().expect("s 非空");
    if !matches!(unit, b's' | b'm' | b'h' | b'd') {
        return Err(format!("--since 不支持 {spec:?}：单位必须是 s / m / h / d"));
    }
    let num_str = &s[..s.len() - 1];
    let n: i64 = num_str
        .parse()
        .map_err(|_| format!("--since 的数值部分不是整数：{spec:?}"))?;
    if n < 0 {
        return Err("--since 不能为负数".into());
    }
    // checked_mul：`9999999999999999d` 这种量级直接 overflow，不能让 release
    // 构建静默回绕成一个负的截止时刻。
    let secs = match unit {
        b's' => Some(n),
        b'm' => n.checked_mul(60),
        b'h' => n.checked_mul(3600),
        b'd' => n.checked_mul(86400),
        _ => None,
    }
    .ok_or_else(|| format!("--since 的时长过大：{spec:?}"))?;
    let cutoff = chrono::Local::now() - chrono::Duration::seconds(secs);
    Ok(cutoff.naive_local())
}

/// 解析 `tail` 的过滤参数（位置参数忽略，仅认 --caller/--type/--since）。
fn parse_tail_filter(args: &[String]) -> Result<TailFilter, String> {
    let mut f = TailFilter {
        caller: None,
        type_: None,
        since: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--caller" => {
                i += 1;
                if i < args.len() {
                    f.caller = Some(args[i].clone());
                }
            }
            "--type" => {
                i += 1;
                if i < args.len() {
                    f.type_ = Some(args[i].clone());
                }
            }
            "--since" => {
                i += 1;
                let raw = args.get(i).ok_or("--since 需要一个值")?;
                f.since = Some(parse_since(raw)?);
            }
            _ => {}
        }
        i += 1;
    }
    Ok(f)
}

/// 单条事件是否通过过滤条件（任一条件不满足即不显示）。
fn event_matches(line: &str, f: &TailFilter) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        // 非 JSON 行：caller/type 过滤下直接丢弃；since 下也丢弃（无时间可比）
        return false;
    };
    if let Some(c) = &f.caller {
        let caller = v["caller"].as_str().unwrap_or("");
        if !caller.to_lowercase().contains(&c.to_lowercase()) {
            return false;
        }
    }
    if let Some(t) = &f.type_ {
        if v["type"].as_str().unwrap_or("") != t {
            return false;
        }
    }
    if let Some(cutoff) = f.since {
        if let Some(ts) = v["ts"].as_str() {
            if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S") {
                if dt < cutoff {
                    return false;
                }
            }
        }
    }
    true
}

/// `Conduit tail`：实时跟随 events.jsonl，终端打印 AI 操作信息流。
/// 先按过滤条件回放历史（过多则只显示最近 TAIL_INITIAL_MAX 行，避免打开即刷屏），
/// 再每 300ms 增量读取新增事件并应用同一过滤，直到 Ctrl+C。
/// 把作业 id 前缀解析成完整 id。完整 id 直接命中；否则要求前缀唯一。
fn resolve_job_prefix(dir: &std::path::Path, prefix: &str) -> Result<String, String> {
    if dir.join(format!("{prefix}.json")).is_file() {
        return Ok(prefix.to_string());
    }
    let mut hits: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("读取作业目录失败: {e}"))?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_suffix(".json").map(|s| s.to_string())
        })
        .filter(|n| n.starts_with(prefix))
        .collect();
    hits.sort();
    hits.dedup();
    match hits.len() {
        1 => Ok(hits.remove(0)),
        0 => Err(format!("找不到作业 {prefix}")),
        n => Err(format!(
            "前缀 `{prefix}` 命中 {n} 个作业，请多输几位：{}",
            hits.join(", ")
        )),
    }
}

/// `job`：后台作业的查看、等待与终止。
///
/// - `Conduit job`               列出所有作业
/// - `Conduit job <id>`          查看状态与输出
/// - `Conduit job <id> --wait`   阻塞到结束（默认 60s，可 --timeout）
/// - `Conduit job <id> --kill`   终止该作业（经中继用 SYSTEM 调 taskkill）
fn job_command(args: &[String]) -> Result<(), String> {
    let on = color_enabled();
    let json_mode = args.iter().any(|a| a == "--json");
    let wait = args.iter().any(|a| a == "--wait");
    let kill = args.iter().any(|a| a == "--kill");
    let mut timeout_ms: u64 = 60_000;

    let mut id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--timeout" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    timeout_ms = v.parse().map_err(|_| format!("--timeout 无效: {v}"))?;
                }
            }
            "--json" | "--wait" | "--kill" => {}
            other if !other.starts_with("--") && id.is_none() => {
                id = Some(other.to_string());
            }
            _ => {}
        }
        i += 1;
    }

    let dir = common::data_dir().join("jobs");
    let load = |jid: &str| -> Option<serde_json::Value> {
        let text = std::fs::read_to_string(dir.join(format!("{jid}.json"))).ok()?;
        serde_json::from_str(&text).ok()
    };

    // 无 id：列出全部
    let Some(id) = id else {
        let mut rows: Vec<(String, serde_json::Value)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = p.file_stem().and_then(|x| x.to_str()) else {
                    continue;
                };
                if stem.starts_with("asu-") {
                    continue;
                }
                if let Some(v) = load(stem) {
                    rows.push((stem.to_string(), v));
                }
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.is_empty() {
            eprintln!("{}", c(C_DIM, "没有后台作业", on));
            return Ok(());
        }
        if json_mode {
            let payload: Vec<serde_json::Value> = rows.iter().map(|(_, v)| v.clone()).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
            return Ok(());
        }
        println!("{}", c(C_BOLD, "后台作业:", on));
        for (jid, v) in &rows {
            println!(
                "  {:<18} {:<9} exit={:<4} pid={}",
                jid,
                v.get("state").and_then(|x| x.as_str()).unwrap_or("?"),
                v.get("exit_code")
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
                v.get("pid")
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
            );
        }
        return Ok(());
    };

    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("非法 job id: {id}"));
    }
    // 支持前缀：作业 id 是时间戳，每次完整复制很烦，输前几位能唯一命中即可
    let id = resolve_job_prefix(&dir, &id)?;

    // --kill：拿 pid 后经中继以 SYSTEM 身份 taskkill
    if kill {
        let Some(status) = load(&id) else {
            return Err(format!("找不到作业 {id}"));
        };
        let Some(pid) = status.get("pid").and_then(|v| v.as_u64()) else {
            return Err(format!("作业 {id} 没有可用 pid"));
        };
        println!("{} {} (pid={pid})", c(C_DIM, "终止作业:", on), id);
        let code = client_call(
            CallSpec {
                op: Some("run_argv".into()),
                argv: Some(vec![
                    "taskkill.exe".into(),
                    "/F".into(),
                    "/PID".into(),
                    pid.to_string(),
                ]),
                command: None,
                target: None,
                cwd: None,
                timeout_ms: 30_000,
                background: false,
                as_user: false,
            },
            false,
        );
        if code != 0 {
            return Err(format!("taskkill 退出码 {code}"));
        }
    }

    // --wait：轮询到 finished
    if wait {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
            match load(&id) {
                Some(v) if v.get("state").and_then(|x| x.as_str()) == Some("finished") => break,
                Some(_) => {}
                None => return Err(format!("找不到作业 {id}")),
            }
            if std::time::Instant::now() >= deadline {
                return Err(format!("等待作业 {id} 超时（{timeout_ms} ms）"));
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    let Some(status) = load(&id) else {
        return Err(format!("找不到作业 {id}（{}）", dir.display()));
    };
    // 按原始字节读再用中继同一套解码逻辑：ping/robocopy 这类输出是 GBK，
    // read_to_string 会直接 Err，被 unwrap_or_default 吞成空串。
    let out = std::fs::read(dir.join(format!("{id}.out")))
        .map(|b| exec::decode_output(&b))
        .unwrap_or_default();
    let err = std::fs::read(dir.join(format!("{id}.err")))
        .map(|b| exec::decode_output(&b))
        .unwrap_or_default();

    if json_mode {
        let payload = serde_json::json!({
            "status": status,
            "stdout": out,
            "stderr": err,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return Ok(());
    }

    println!(
        "{} {}  ({})",
        c(C_BOLD, "作业:", on),
        id,
        status
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
    );
    if let Some(pid) = status.get("pid") {
        println!("  {} {pid}", c(C_DIM, "pid:", on));
    }
    if let Some(code) = status.get("exit_code") {
        println!("  {} {code}", c(C_DIM, "exit:", on));
    }
    if !out.is_empty() {
        println!("{}", out);
    }
    if !err.is_empty() {
        eprint!("{}", c(C_RED, &err, on));
    }
    Ok(())
}

/// `log`：一次性读取事件流并按条件过滤，不跟随。
///
/// 与 `tail` 的分工：`tail` 给人盯屏，`log` 给程序查询 —— 支持 `--json`
/// 原样输出每一行事件，便于直接喂给 jq 或别的消费方。
fn log_command(args: &[String]) -> Result<(), String> {
    let on = color_enabled();
    let filter = parse_tail_filter(args)?;
    let json_mode = args.iter().any(|a| a == "--json");

    let mut limit: usize = 200;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--limit" {
            let raw = args.get(i + 1).ok_or("--limit 需要一个数字")?;
            limit = raw
                .parse()
                .map_err(|_| format!("--limit 需要正整数，收到 {raw:?}"))?;
            if limit == 0 {
                return Err("--limit 必须大于 0".into());
            }
        }
        i += 1;
    }

    let (lines, _) = common::read_events_since(0);
    let matched: Vec<String> = lines
        .into_iter()
        .filter(|l| event_matches(l, &filter))
        .collect();
    let total = matched.len();
    if total == 0 {
        eprintln!("{}", c(C_DIM, "没有匹配的事件", on));
        return Ok(());
    }
    if total > limit {
        eprintln!(
            "{}",
            c(
                C_DIM,
                &format!(
                    "… 已省略 {} 条更早事件，仅显示最近 {}",
                    total - limit,
                    limit
                ),
                on
            )
        );
    }
    for line in &matched[total.saturating_sub(limit)..] {
        if json_mode {
            println!("{line}");
        } else {
            println!("{}", event_line_text(line, on));
        }
    }
    Ok(())
}

fn tail_events(args: &[String]) -> Result<(), String> {
    let on = color_enabled();
    let filter = parse_tail_filter(args)?;
    let mut offset: u64 = 0;
    println!(
        "{} {}",
        c(C_DIM, "[Conduit tail]", on),
        c(C_DIM, "实时事件流（Ctrl+C 退出）", on)
    );
    if let Some(cv) = &filter.caller {
        println!("{} {}", c(C_DIM, "过滤 caller 含:", on), c(C_DIM, cv, on));
    }
    if let Some(t) = &filter.type_ {
        println!("{} {}", c(C_DIM, "过滤 type =", on), c(C_DIM, t, on));
    }
    if let Some(s) = &filter.since {
        println!(
            "{} {}",
            c(C_DIM, "过滤 since >=", on),
            c(C_DIM, &s.format("%Y-%m-%d %H:%M:%S").to_string(), on)
        );
    }
    println!(
        "{} {}",
        c(C_DIM, "日志:", on),
        c(C_DIM, &common::events_path().display().to_string(), on)
    );
    let (hist, new_off) = common::read_events_since(offset);
    offset = new_off;
    // 先过滤再截断：保证「不刷屏」的同时只显示命中条件的最近 N 条
    // 注意：用 into_iter 让 filter 闭包拿到 &String（而非 &&String），
    // 否则 &&String 不会自动解引用到 event_matches 所需的 &str，编译失败。
    let filtered: Vec<String> = hist
        .into_iter()
        .filter(|l| event_matches(l, &filter))
        .collect();
    let total = filtered.len();
    let show = if total > TAIL_INITIAL_MAX {
        &filtered[total - TAIL_INITIAL_MAX..]
    } else {
        &filtered[..]
    };
    if total > TAIL_INITIAL_MAX {
        println!(
            "{}",
            c(
                C_DIM,
                &format!(
                    "… 已省略 {} 条更早历史，仅显示最近 {}",
                    total - TAIL_INITIAL_MAX,
                    TAIL_INITIAL_MAX
                ),
                on
            )
        );
    }
    for l in show {
        println!("{}", event_line_text(l, on));
    }
    loop {
        let (lines, new_off) = common::read_events_since(offset);
        offset = new_off;
        for l in lines.iter() {
            if event_matches(l, &filter) {
                println!("{}", event_line_text(l, on));
            }
        }
        thread::sleep(Duration::from_millis(300));
    }
}

/// events.jsonl 单行 → 终端可读文本（交互式终端带 ANSI 语义色；管道/重定向自动降级）。
/// 时间戳/调用者暗灰，开始青、成功绿、失败红、警告黄、服务事件蓝，命令本身加粗。
/// 若事件含 run_id，在行尾以暗灰 `[rid=...]` 展示，便于与 JSON 响应 / 其他事件配对。
fn event_line_text(line: &str, on: bool) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
        return line.to_string();
    };
    let ts = v["ts"].as_str().unwrap_or("--:--:--");
    let ty = v["type"].as_str().unwrap_or("");
    let cmd = v["cmd"].as_str().unwrap_or("").replace('\n', " ");
    let caller = v["caller"].as_str().unwrap_or("");
    let ts_s = c(C_DIM, ts, on);
    let body = match ty {
        "exec_start" => format!(
            "{} {} {} ({}{})",
            ts_s,
            c(C_CYAN, "开始", on),
            c(C_BOLD, &cmd, on),
            c(C_DIM, "caller=", on),
            c(C_DIM, caller, on)
        ),
        "exec_done" => {
            let exit = v["exit"].as_i64().unwrap_or(-1);
            let dur = v["duration_ms"].as_i64().unwrap_or(0);
            let preview: String = v["out_preview"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(40)
                .collect();
            let (mark, mcolor) = if exit == 0 {
                ("✔ 完成", C_GREEN)
            } else {
                ("✘ 失败", C_RED)
            };
            let mut s = format!(
                "{} {} {} → exit={} ({}ms, caller={})",
                ts_s,
                c(mcolor, mark, on),
                c(C_BOLD, &cmd, on),
                exit,
                dur,
                caller
            );
            if !preview.is_empty() {
                s.push_str(&format!("  {}", c(C_DIM, &format!("[{preview}]"), on)));
            }
            s
        }
        "token_rotate" => format!(
            "{} {}",
            ts_s,
            c(C_YELLOW, "⚠ 令牌轮换（旧令牌立即失效）", on)
        ),
        "service_start" => format!(
            "{} {} {}",
            ts_s,
            c(C_BLUE, "◇ 服务启动", on),
            c(
                C_DIM,
                &format!("(pipe={})", v["pipe"].as_str().unwrap_or("")),
                on
            )
        ),
        _ => return line.to_string(),
    };
    let run_id = v["run_id"].as_str().unwrap_or("");
    if run_id.is_empty() {
        body
    } else {
        format!("{body}{}", c(C_DIM, &format!(" [rid={run_id}]"), on))
    }
}

/// 用户配置里的默认超时（无配置则用编译期默认）
fn default_timeout_ms() -> u64 {
    config::user_prefs()
        .and_then(|u| u.effective_timeout_ms())
        .unwrap_or(common::DEFAULT_COMMAND_TIMEOUT_MS)
}

// ============================================================
// config 子命令
// ============================================================

fn config_path() {
    let p = config::Paths::resolve();
    let on = color_enabled();
    println!("{}", c(C_BOLD, "Conduit 配置路径", on));
    println!("  机器级目录  : {}", p.machine.display());
    println!("    授权策略  : {}", p.policy().display());
    println!("    规则目录  : {}", p.rules_dir().display());
    println!("    秘密      : {}", p.secrets().display());
    println!("    日志      : {}", p.logs().display());
    println!("    状态      : {}", p.state().display());
    println!("  用户级目录  : {}", p.user.display());
    println!("    用户偏好  : {}", p.user_file().display());
}

/// 校验所有配置层。**只读**：不创建、不迁移任何文件。
fn config_check() -> Result<(), String> {
    let paths = config::Paths::resolve();
    let eff = config::load_readonly(&paths);
    let on = color_enabled();

    println!("{}", c(C_BOLD, "Conduit 配置检查", on));
    println!("  机器级: {}", paths.machine.display());
    println!("  用户级: {}", paths.user.display());
    println!();

    let mut failed = false;

    match &eff.layers.admin {
        config::LayerState::Missing => {
            println!(
                "  {} 授权策略    未初始化（首次 install 或 `Conduit config init` 后生成）",
                c(C_DIM, "[--]  ", on)
            );
        }
        config::LayerState::Error(e) => {
            println!("  {} 授权策略    {}", c(C_RED, "[FAIL]", on), e);
            failed = true;
        }
        other => {
            println!(
                "  {} 授权策略    {}",
                c(C_GREEN, "[OK]  ", on),
                other.label()
            );
        }
    }

    if eff.layers.rules.is_empty() {
        println!(
            "  {} 规则目录    无独立规则文件（内联规则仍在策略文件里）",
            c(C_DIM, "[--]  ", on)
        );
    }
    for (name, st) in &eff.layers.rules {
        let ok = st.ok();
        println!(
            "  {} 规则 {:<28} {}",
            if ok {
                c(C_GREEN, "[OK]  ", on)
            } else {
                c(C_RED, "[FAIL]", on)
            },
            name,
            st.label()
        );
        if !ok {
            failed = true;
        }
    }

    match &eff.layers.user {
        config::LayerState::Missing => {
            println!("  {} 用户偏好    未配置（可选）", c(C_DIM, "[--]  ", on));
        }
        config::LayerState::Error(e) => {
            println!("  {} 用户偏好    {}", c(C_RED, "[WARN]", on), e);
            println!(
                "        {}",
                c(C_DIM, "用户层已被忽略（结果只会更严）；修正后自动生效", on)
            );
        }
        other => {
            println!(
                "  {} 用户偏好    {}",
                c(C_GREEN, "[OK]  ", on),
                other.label()
            );
        }
    }

    if config::needs_layout_migration(&paths) {
        println!(
            "  {} 旧布局     检测到 v1.1 扁平布局，执行 `Conduit config migrate`（管理员）迁移",
            c(C_YELLOW, "[!!]  ", on)
        );
    }

    println!();
    println!("{}", c(C_BOLD, "生效结果：", on));
    println!("  模式        : {}", eff.policy.file.mode.as_str());
    println!(
        "  默认决策    : {}",
        eff.policy.file.default_decision.as_str()
    );
    println!("  规则数      : {}", eff.policy.file.rules.len());
    println!(
        "  可信发布者  : {}",
        if eff.policy.file.trusted_publishers.is_empty() {
            "（空 → update 一律拒绝）".to_string()
        } else {
            format!("{} 个", eff.policy.file.trusted_publishers.len())
        }
    );
    println!("  确认有效期  : {}s", eff.policy.confirm_timeout_secs());
    if let Some(t) = eff.user.as_ref().and_then(|u| u.effective_timeout_ms()) {
        println!("  默认超时    : {t}ms（来自用户配置）");
    }

    if !eff.notes.is_empty() {
        println!();
        println!("{}", c(C_BOLD, "说明：", on));
        for n in &eff.notes {
            println!("  - {n}");
        }
    }

    println!();
    if failed {
        println!(
            "{}",
            c(
                C_RED,
                "检查未通过：存在配置错误。服务端按「失败即收紧」处理（只读查询以外全部拒绝）。",
                on
            )
        );
        return Err("配置检查未通过".into());
    }
    println!("{}", c(C_GREEN, "检查通过。", on));
    Ok(())
}

/// 显示合并后的生效配置。`--json` 输出机器可消费格式。
fn config_show(json_mode: bool) -> Result<(), String> {
    let paths = config::Paths::resolve();
    let eff = config::load_readonly(&paths);

    if json_mode {
        let out = serde_json::json!({
            "paths": {
                "policy": paths.policy().to_string_lossy(),
                "rules_dir": paths.rules_dir().to_string_lossy(),
                "user": paths.user_file().to_string_lossy(),
                "secrets": paths.secrets().to_string_lossy(),
                "logs": paths.logs().to_string_lossy(),
                "state": paths.state().to_string_lossy(),
            },
            "layers": {
                "admin": eff.layers.admin.label(),
                "user": eff.layers.user.label(),
                "rules": eff.layers.rules.iter()
                    .map(|(n, s)| serde_json::json!({"file": n, "state": s.label()}))
                    .collect::<Vec<_>>(),
            },
            "effective": {
                "mode": eff.policy.file.mode.as_str(),
                "default_decision": eff.policy.file.default_decision.as_str(),
                "rule_count": eff.policy.file.rules.len(),
                "confirm_timeout_secs": eff.policy.confirm_timeout_secs(),
                "approved_services": eff.policy.file.approved_services,
                "trusted_publishers": eff.policy.file.trusted_publishers,
                "allow_legacy_shell": eff.policy.file.allow_legacy_shell,
                "workspace_roots": eff.policy.file.workspace_roots,
            },
            "notes": eff.notes,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return Ok(());
    }

    let on = color_enabled();
    println!("{}", c(C_BOLD, "Conduit 生效配置", on));
    println!("  策略文件  : {}", paths.policy().display());
    println!("  规则目录  : {}", paths.rules_dir().display());
    println!(
        "  用户配置  : {}（{}）",
        paths.user_file().display(),
        eff.layers.user.label()
    );
    println!();
    println!("  模式        : {}", eff.policy.file.mode.as_str());
    println!(
        "  默认决策    : {}",
        eff.policy.file.default_decision.as_str()
    );
    println!("  规则数      : {}", eff.policy.file.rules.len());
    println!("  确认有效期  : {}s", eff.policy.confirm_timeout_secs());
    println!(
        "  传统 shell  : {}",
        if eff.policy.file.allow_legacy_shell {
            "免逐次确认"
        } else {
            "逐次确认"
        }
    );
    println!(
        "  已批准服务  : {}",
        if eff.policy.file.approved_services.is_empty() {
            "（空 → restart_service 需确认）".to_string()
        } else {
            eff.policy.file.approved_services.join(", ")
        }
    );
    println!(
        "  可信发布者  : {}",
        if eff.policy.file.trusted_publishers.is_empty() {
            "（空 → update 拒绝）".to_string()
        } else {
            format!("{} 个", eff.policy.file.trusted_publishers.len())
        }
    );
    println!();
    println!("{}", c(C_BOLD, "自动允许的程序（argv）:", on));
    let mut progs: Vec<&str> = eff
        .policy
        .file
        .rules
        .iter()
        .filter(|r| r.decision == policy::Decision::Allow)
        .filter_map(|r| r.program.as_deref())
        .collect();
    progs.sort_unstable();
    println!(
        "  {}",
        if progs.is_empty() {
            "（无）".to_string()
        } else {
            progs.join(", ")
        }
    );

    if let Some(u) = &eff.user {
        println!();
        println!("{}", c(C_BOLD, "用户配置（只能收紧）：", on));
        println!(
            "  mode={}  confirm_timeout={}  default_timeout={}",
            u.mode.map(|m| m.as_str()).unwrap_or("-"),
            u.confirm_timeout_secs
                .map(|t| format!("{t}s"))
                .unwrap_or_else(|| "-".into()),
            u.effective_timeout_ms()
                .map(|t| format!("{t}ms"))
                .unwrap_or_else(|| "-".into()),
        );
    }

    if !eff.notes.is_empty() {
        println!();
        println!("{}", c(C_BOLD, "说明：", on));
        for n in &eff.notes {
            println!("  - {n}");
        }
    }
    Ok(())
}

/// 生成默认管理员策略（已存在则不覆盖）
/// `Conduit config set <key>=<value>` 或 `<key> <value>`。
///
/// 通过中继以 SYSTEM 身份改策略文件的顶层键：那份文件对安装用户只读，
/// 过去只能写临时脚本去改。改动写回后服务端会立即校验，失败自动还原。
fn config_set(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(
            "用法: Conduit config set <key>=<value>（例：config set default_decision=allow）"
                .into(),
        );
    }
    let (key, value) = if args.len() == 1 {
        match args[0].split_once('=') {
            Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
            None => {
                return Err("缺少值：写成 key=value，或用空格分隔".into());
            }
        }
    } else {
        (args[0].clone(), args[1..].join(" "))
    };
    if key.is_empty() || value.is_empty() {
        return Err("键和值都不能为空".into());
    }
    let code = client_call(
        CallSpec {
            op: Some("policy_edit".into()),
            argv: None,
            command: None,
            target: Some(format!("{key}={value}")),
            cwd: None,
            timeout_ms: 30_000,
            background: false,
            as_user: false,
        },
        false,
    );
    if code == 0 {
        Ok(())
    } else {
        Err(format!("config set 失败（退出码 {code}）"))
    }
}

/// `Conduit doctor`：一条命令体检。
///
/// 把平时要分开跑的 status / config check / 日志检查汇总成一次输出，
/// 并且把「能自动恢复但需要人知道」的状态（策略快照、降级、离群日志）也算进结论。
fn doctor() -> Result<(), String> {
    let on = color_enabled();
    let mut warnings = 0usize;
    let mut failures = 0usize;

    println!("{} {}", c(C_BOLD, "Conduit", on), env!("CARGO_PKG_VERSION"));
    println!(
        "{}",
        c(C_DIM, "────────────────────────────────────────", on)
    );

    // 服务
    match service::query_status() {
        Ok(ServiceState::Running) => {
            println!("  {} 服务      运行中", c(C_GREEN, "OK  ", on));
        }
        Ok(other) => {
            println!("  {} 服务      状态 {:?}", c(C_YELLOW, "WARN", on), other);
            warnings += 1;
        }
        Err(_) => {
            println!("  {} 服务      未安装或不可访问", c(C_RED, "FAIL", on));
            failures += 1;
        }
    }

    // 数据目录 ACL —— 2026-12-05 实测故障的正主。
    // 客户端 `Conduit.exe` 就住在数据目录里，安装用户必须有**执行位**；
    // 只授 `R`（FILE_GENERIC_READ，不含 FILE_EXECUTE）时非提权会话直接 Access is denied，
    // 而「不需要 UAC 提权」正是这个中继存在的理由。这条以前 doctor 不查，
    // 于是故障表现成「命令跑不起来」，没人知道是 ACL。
    let data_dir = common::data_dir();
    if !data_dir.is_dir() {
        println!(
            "  {} 数据目录  {} 不存在（未安装？）",
            c(C_RED, "FAIL", on),
            data_dir.display()
        );
        failures += 1;
    } else {
        match common::verify_dir_acl(&data_dir) {
            Ok(()) => println!(
                "  {} 数据目录  {}（无宽泛主体可写，SYSTEM 完全控制）",
                c(C_GREEN, "OK  ", on),
                data_dir.display()
            ),
            Err(e) => {
                println!("  {} 数据目录  {}", c(C_RED, "FAIL", on), e.0);
                failures += 1;
            }
        }
        match common::granted_user_sid() {
            None => {
                println!(
                    "  {} 安装用户  SID 未知（state\\sid.txt 缺失）",
                    c(C_RED, "FAIL", on)
                );
                println!(
                    "            {}管道 ACL 会退回 INTERACTIVE：所有交互登录用户都能拿 SYSTEM",
                    c(C_RED, "! ", on)
                );
                failures += 1;
            }
            Some(sid) => match common::dir_ace_mask(&data_dir, &sid) {
                Some(m) if m & common::FILE_EXECUTE != 0 => println!(
                    "  {} 安装用户  可读+可执行（掩码 0x{m:08X}）",
                    c(C_GREEN, "OK  ", on)
                ),
                Some(m) => {
                    println!(
                        "  {} 安装用户  缺执行位（掩码 0x{m:08X}）",
                        c(C_RED, "FAIL", on)
                    );
                    println!(
                        "            {}Conduit.exe 在这个目录里，非提权会话会 Access is denied",
                        c(C_RED, "! ", on)
                    );
                    println!("            处置：重启服务（启动时经 set_dir_acl 重写）或重跑 Conduit install");
                    failures += 1;
                }
                None => {
                    println!(
                        "  {} 安装用户  数据目录上没有显式 ACE",
                        c(C_RED, "FAIL", on)
                    );
                    println!("            后果：客户端读不到 secrets\\token.txt，中继整体不可用");
                    failures += 1;
                }
            },
        }
    }

    // 管道：服务在跑不等于管道能连。ACL 挡住客户端、实例全忙，表现都是「叫不动」。
    let pipe_wide = common::to_wide(&common::pipe_name());
    // 刚 `update` / `sc start` 完时，SCM 已把服务标成 RUNNING，但服务线程还没走到
    // 第一条 `CreateNamedPipeW`，此时探查必然 FILE_NOT_FOUND。只对这一个错误重试
    // （最多约 2s），它代表「还没建好」；ACL 拒绝、实例全忙不在此列，重试只会把
    // 假红换成假慢。实测：`update` 后立刻 doctor 原本稳定 FAIL 一次，2s 后全绿。
    // 刚 `update` / `sc start` 完时，SCM 已把服务标成 RUNNING，但服务线程要读策略、
    // 校验 ACL、修剪 `pending\` 之后才建第一条管道 —— 实测 start → 可连接约 3.1s。
    // 只在这个窗口里重试（最长 5s），且仅当服务确实 Running：服务根本没起时立即报缺失，
    // 不该让人等 5 秒。ACL 拒绝、实例全忙不重试，那两种要如实报。
    let svc_running = matches!(service::query_status(), Ok(ServiceState::Running));
    let mut pipe_ready = unsafe { winapi_raw::WaitNamedPipeW(pipe_wide.as_ptr(), 1) };
    let mut pipe_err = 0u32;
    let mut tries = 0u32;
    while pipe_ready == 0 && svc_running && tries < 25 {
        pipe_err = unsafe { winapi_raw::GetLastError() };
        if pipe_err != winapi_raw::ERROR_FILE_NOT_FOUND {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        pipe_ready = unsafe { winapi_raw::WaitNamedPipeW(pipe_wide.as_ptr(), 1) };
        tries += 1;
    }
    if pipe_ready != 0 {
        println!("  {} 管道      可连接", c(C_GREEN, "OK  ", on));
    } else {
        let err = if pipe_err != 0 {
            pipe_err
        } else {
            unsafe { winapi_raw::GetLastError() }
        };
        if err == winapi_raw::ERROR_FILE_NOT_FOUND {
            println!(
                "  {} 管道      {} 不存在（服务未运行或未建管道）",
                c(C_RED, "FAIL", on),
                common::pipe_name()
            );
            failures += 1;
        } else if err == winapi_raw::ERROR_PIPE_BUSY || err == winapi_raw::ERROR_SEM_TIMEOUT {
            println!(
                "  {} 管道      存在但 1ms 内没有空闲实例（并发请求全部在占槽）",
                c(C_YELLOW, "WARN", on)
            );
            warnings += 1;
        } else {
            println!(
                "  {} 管道      探测失败 err={err}（可能被 ACL 拒绝）",
                c(C_YELLOW, "WARN", on)
            );
            warnings += 1;
        }
    }

    // 共享令牌
    if common::read_token().is_some() {
        println!("  {} 令牌      已就绪", c(C_GREEN, "OK  ", on));
    } else {
        println!(
            "  {} 令牌      缺失（需 Conduit install）",
            c(C_RED, "FAIL", on)
        );
        failures += 1;
    }

    // 启用开关
    if common::is_enabled() {
        println!("  {} 启用标志  开", c(C_GREEN, "OK  ", on));
    } else {
        println!(
            "  {} 启用标志  关（enabled.flag 不存在，中继不接请求）",
            c(C_YELLOW, "WARN", on)
        );
        warnings += 1;
    }

    // 策略
    let paths = config::Paths::resolve();
    let eff = config::load_readonly(&paths);
    let rule_count = eff.policy.file.rules.len();
    if eff.policy.is_degraded() {
        println!(
            "  {} 策略      降级（只放行只读查询）",
            c(C_RED, "FAIL", on)
        );
        failures += 1;
    } else {
        println!(
            "  {} 策略      模式={} 默认={} 规则={}",
            c(C_GREEN, "OK  ", on),
            eff.policy.file.mode.as_str(),
            eff.policy.file.default_decision.as_str(),
            rule_count
        );
        // 只查**本轮被收紧的那四个**，不是所有 allow-dev-*。
        // 判据在 policy::stale_tightened_rules 里，注释写了为什么不能广撒网
        // （55 条 allow-dev-* 里大多是 autonomy 模式有意放行的构建工具）。
        let stale = policy::stale_tightened_rules(&eff.policy.file.rules);
        if !stale.is_empty() {
            println!(
                "  {} 旧规则    {} 条已收紧的 allow 规则仍在生效",
                c(C_YELLOW, "WARN", on),
                stale.len()
            );
            for id in &stale {
                println!("            {id}");
            }
            println!("            后果：对应的包管理器/驱动安装仍会自动放行，不走确认");
            println!(
                "            处置：删掉 policy.toml 里这 {} 段 [[rules]]（rules.d 覆盖不了 allow）",
                stale.len()
            );
            // 删掉 allow 规则只是「不再命中 allow」，判定会继续往下走。
            // 2026-12-06 真机实测：本机 default_decision=allow，四条删完之后
            // `winget install` 落到 default 仍然 allow —— 看着收紧了，实际零效果。
            // 建议必须跟着默认判定走，否则运维照做只得到安全感的错觉。
            if matches!(eff.policy.file.default_decision, policy::Decision::Allow) {
                println!(
                    "            ⚠ 只删不够：default_decision=allow，删完后这些程序会落到默认放行"
                );
                println!("              同时补 confirm 规则（如 confirm-dev-winget），或收紧 default_decision");
            }
            warnings += 1;
        }
    }

    // 自愈快照
    let snap = paths.state().join("policy.last-good.toml");
    if snap.is_file() {
        println!("  {} 快照      {}", c(C_GREEN, "OK  ", on), snap.display());
    } else {
        println!(
            "  {} 快照      尚未生成（下次成功加载后写入，用于策略解析失败时自愈）",
            c(C_YELLOW, "WARN", on)
        );
        warnings += 1;
    }

    // 审计流
    let events = common::events_path();
    match std::fs::metadata(&events) {
        Ok(m) => {
            let mb = m.len() as f64 / 1024.0 / 1024.0;
            let line = format!(
                "  {} 审计      {}（{:.1} MB）",
                c(C_GREEN, "OK  ", on),
                events.display(),
                mb
            );
            println!("{line}");
            if mb > 50.0 {
                println!("             {}审计流偏大，考虑归档", c(C_YELLOW, "! ", on));
                warnings += 1;
            }
        }
        Err(_) => {
            println!(
                "  {} 审计      尚未写入（还没有执行记录）",
                c(C_DIM, "--  ", on)
            );
        }
    }

    // 未清理的策略坏文件
    let broken: Vec<_> =
        std::fs::read_dir(paths.policy().parent().unwrap_or(std::path::Path::new(".")))
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("policy.toml.broken-")
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
    if !broken.is_empty() {
        println!(
            "  {} 坏文件    {} 份 policy.toml.broken-*（曾自愈）",
            c(C_YELLOW, "WARN", on),
            broken.len()
        );
        warnings += 1;
    }

    println!(
        "{}",
        c(C_DIM, "────────────────────────────────────────", on)
    );
    if failures > 0 {
        println!(
            "{} {} 项失败、{} 项警告",
            c(C_RED, "结论:", on),
            failures,
            warnings
        );
        // 退出码必须能反映「有问题」：doctor 的主要用法之一是被脚本或 Agent 调用，
        // 打印一堆 FAIL 却 return Ok，等于让调用方以为一切正常。
        return Err(format!("{failures} 项失败"));
    } else if warnings > 0 {
        println!("{} {} 项警告，功能可用", c(C_YELLOW, "结论:", on), warnings);
    } else {
        println!("{} 全部正常", c(C_GREEN, "结论:", on));
    }
    Ok(())
}

fn config_init() -> Result<(), String> {
    require_admin()?;
    let paths = config::Paths::resolve();
    if paths.policy().exists() {
        return Err(format!(
            "策略已存在，未覆盖：{}（如需重置，先备份并手工删除）",
            paths.policy().display()
        ));
    }
    std::fs::create_dir_all(&paths.machine).map_err(|e| format!("创建目录失败: {e}"))?;
    config::write_default_policy(&paths)?;
    let _ = common::set_dir_acl(&paths.machine);
    config::invalidate_cache();
    println!("[ok] 已生成默认策略: {}", paths.policy().display());
    println!("  下一步: `Conduit config check` 校验，或直接 `Conduit install`");
    Ok(())
}

/// 迁移旧布局/旧格式
fn config_migrate() -> Result<(), String> {
    require_admin()?;
    let paths = config::Paths::resolve();
    let actions = config::migrate_layout(&paths)?;
    common::set_dir_acl(&paths.machine).map_err(|e| format!("迁移后设置 ACL 失败: {e}"))?;
    config::invalidate_cache();
    println!("[ok] 配置迁移完成，共 {} 步：", actions.len());
    for a in actions {
        println!("  - {a}");
    }
    println!("  提示: 旧版本 Conduit 无法读取新布局（回滚方法见 docs/配置说明.md）");
    Ok(())
}

fn print_help(on: bool) {
    let title = c(
        C_BOLD,
        &format!(
            "Conduit v{} —— LocalSystem 受控提权中继（策略 + 确认）",
            env!("CARGO_PKG_VERSION")
        ),
        on,
    );
    let body = r#"
用法:
  Conduit install      注册为 LocalSystem 自启服务（需管理员，首次一次性）
  Conduit grant        对已存在服务补发用户 STOP/START 授权（需管理员）
  Conduit uninstall    卸载服务（需管理员）
  Conduit rotate-token 轮换共享令牌（服务端自动热加载，旧令牌立即失效）
  Conduit start        启动服务（install 授权后非提权即可）
  Conduit stop         停止服务（install 授权后非提权即可）
  Conduit update <exe> 自主更新（需签名验证 + 信任根；不再接受任意 PE）
  Conduit exec <程序> [参数...]  结构化执行，不经 shell（策略可精确授权，推荐）
  Conduit exec --background ...  后台执行，立即返回 job id（跳过 10 分钟上限）
  Conduit exec --as-user ...     以调用方用户身份执行（WSL / 用户级操作，非 SYSTEM）
  Conduit exec --capture ...     捕获输出后解码（配合 --as-user，修 UTF-16 花屏）
  Conduit job <id> [--json]      查看后台作业状态与输出（id 支持唯一前缀）
  Conduit job                    列出所有后台作业
  Conduit job <id> --wait        阻塞到作业结束（默认 60s，可 --timeout）
  Conduit job <id> --kill        终止作业（经中继以 SYSTEM 身份 taskkill）
  Conduit explain <程序> [参数...]  只判不跑：打印完整判定链与最终决策
  Conduit explain --shell <命令>   以 shell 形态判定（不执行）
  Conduit explain --json           判定结果供程序消费
  Conduit op <操作> [--target X] 结构化操作（query_system_info / query_service /
                                 restart_service / read_state_file / deny_pending）
  Conduit pending [--json|--ids]  查看待确认请求（--ids 每行一个 ID，供脚本消费）
  Conduit approve <id> 批准一条待确认请求（需管理员）
  Conduit deny <id>... [--all-mine]
                       拒绝待确认请求（不需管理员；只撤销请求，不放行命令）
  Conduit policy       查看当前授权策略与自动允许范围
  Conduit config check 校验全部配置层（默认/用户/管理员/规则目录），有错返回非零
  Conduit config show  显示合并后的生效配置与路径（--json 供程序消费）
  Conduit config path  打印各配置文件路径
  Conduit config init  生成默认管理员策略（管理员，已存在则不覆盖）
  Conduit config set <k>=<v>  受控修改策略顶层键（走审计，写坏自动还原）
  Conduit config migrate  执行旧布局/旧格式迁移（管理员）
  Conduit signature <exe>        查看 Authenticode 签名与信任状态
  Conduit trust-publisher <exe>  把该证书加入 update 信任根（需管理员）
  Conduit --version    打印版本
  Conduit status       查询服务状态
  Conduit doctor       一条命令体检（服务/令牌/策略/快照/审计/坏文件）
  Conduit server       前台管道服务模式（测试用）
  Conduit run <命令>             连接管道并执行命令（非提权即可）
  Conduit run --file <脚本>      以脚本模式执行多行命令（&/&& 正常）
  Conduit run --stdin            从标准输入读取脚本执行
  Conduit run --timeout <毫秒>   覆盖默认 60s 超时（上限 10 分钟）
  Conduit run --cwd <目录>       指定命令工作目录（默认 SYSTEM 的 System32）
  Conduit run --json             结构化 JSON 输出（AI 消费方推荐）
  Conduit run -- <命令>          `--` 后全部原样作为命令（含 - 开头参数）
  Conduit tail                   实时跟随事件流（终端实时查看 AI 操作，Ctrl+C 退出）
  Conduit log [--caller X] [--type Y] [--since 1h] [--limit N] [--json]
                                 一次性查询事件流（不跟随，程序消费用）
  Conduit tail --type exec_done  仅显示执行完成事件
  Conduit tail --caller DOMAIN\\user   仅显示指定调用者
  Conduit tail --since 5m        仅显示最近 5 分钟内的事件（支持 s/m/h/d）
  Conduit --service    [内部] SCM 派发入口

示例:
  Conduit run "whoami"                          # 应以 NT AUTHORITY\SYSTEM 身份返回
  Conduit run "pnputil /enum-devices"
  Conduit run --file C:\tmp\batch.cmd           # 多行脚本，&/&&/| 均正常
  echo 命令行 & pnputil /enum-devices | Conduit run --stdin
  Conduit run --timeout 5000 "ping -n 10 127.0.0.1"   # 5 秒超时杀进程树
  Conduit run --cwd C:\tmp "dir"                # 在 C:\tmp 下执行
  Conduit run --json "whoami"                   # JSON 输出（含 run_id/duration_ms/caller/timed_out）
  Conduit update D:\Conduit-target\...\Conduit.exe   # AI 自主更新（零 UAC）
  Conduit rotate-token                             # 轮换令牌（SYSTEM 凭据，勿入日志）
"#;
    // 小节标题上色（用法/示例），其余正文保持原样。
    let body = body
        .replace("用法:", &c(C_CYAN, "用法:", on))
        .replace("示例:", &c(C_CYAN, "示例:", on));
    println!("{title}{body}");
}

#[cfg(test)]
mod tests {
    use super::looks_like_command_line;
    use super::parse_since;

    #[test]
    fn command_line_smell_only_flags_real_command_lines() {
        // 应该报错：整条命令被当成一个程序名
        assert!(looks_like_command_line("winget install 7zip.7zip"));
        assert!(looks_like_command_line("cmd /c dir"));
        // 不该报错：带空格的合法程序路径 / 带后缀的可执行文件名 / 单段名字
        assert!(!looks_like_command_line(r"C:\Program Files\App\app.exe"));
        assert!(!looks_like_command_line(r"\\server\share\tool.exe"));
        assert!(!looks_like_command_line(r".\tools\my tool.exe"));
        assert!(!looks_like_command_line("winget"));
        assert!(!looks_like_command_line(
            r#""C:\Program Files\App\app.exe""#
        ));
    }

    /// 安全边界：approve 必须显式管理员且绝不自动提权；deny 不需管理员，
    /// 非提权走管道 op（由服务端校验归属），已提权才直写。
    /// 谁把 deny 加回自动 UAC、或把 approve 的 require_admin 删掉，这条会红。
    #[test]
    fn only_approve_requires_admin_and_deny_never_self_elevates() {
        let src = include_str!("main.rs");
        // 取「函数体直到下一个 fn 定义」，够用于这几个函数（都紧跟着另一个 fn）。
        let body_of = |name: &str| -> &str {
            src.split(name)
                .nth(1)
                .and_then(|s| s.split("\nfn ").next())
                .unwrap_or("")
        };
        let approve = body_of("fn do_approve(");
        let deny = body_of("fn do_deny(");
        let deny_one = body_of("fn deny_one(");

        assert!(
            approve.contains("require_admin()"),
            "approve 必须显式要管理员"
        );
        assert!(
            !approve.contains("relaunch_self_elevated"),
            "approve 绝不能自动提权"
        );
        assert!(
            !deny.contains("require_admin()"),
            "deny 不应要求管理员——只撤销请求，不放行命令"
        );
        assert!(
            !deny_one.contains("relaunch_self_elevated"),
            "deny 不得自动弹 UAC：非交互环境会卡在等人点确认"
        );
        assert!(
            deny_one.contains("\"deny_pending\"") && deny_one.contains("is_elevated()"),
            "deny 应走管道 op（非提权）或直写（已提权）"
        );
    }

    #[test]
    fn parse_since_accepts_relative_units() {
        assert!(parse_since("30s").is_ok());
        assert!(parse_since("5m").is_ok());
        assert!(parse_since("2h").is_ok());
        assert!(parse_since("1d").is_ok());
        assert!(parse_since(" 15m ").is_ok(), "两端空白应被裁掉");
        assert!(parse_since("0h").is_ok(), "0 表示从此刻起，合法");
    }

    /// 非法输入曾经被静默当成「不过滤」：`log --since garbage` 会把全部事件
    /// 原样吐出来，调用方以为筛过了。现在必须报错。
    #[test]
    fn parse_since_rejects_invalid_input() {
        for bad in ["", "garbage", "5x", "h", "1.5h", "-5m", "9999999999999999d"] {
            assert!(parse_since(bad).is_err(), "{bad:?} 应当报错");
        }
    }
}
