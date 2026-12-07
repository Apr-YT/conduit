//! 授权策略引擎（服务端强制执行）
//!
//! ## 为什么需要这一层
//!
//! 改造前 Conduit 的授权模型是「**一张令牌 = 一个 SYSTEM shell**」：只要读到
//! `token.txt`，就能让 LocalSystem 执行任意命令。这不是密码强度问题，而是
//! **完全没有操作级授权** —— 没有任何东西区分「查一下 CPU 型号」和「格式化 D 盘」。
//!
//! 本模块把「能不能执行」从「有没有令牌」中拆出来，改为按
//! **操作类型 + 目标 + 程序 + 参数 + 工作目录**逐项判定，输出三种结果：
//!
//! - [`Decision::Allow`]：严格匹配的低风险规则，直接执行
//! - [`Decision::Confirm`]：需要人工确认（见 `server.rs` 的确认通道）
//! - [`Decision::Deny`]：明确禁止，**任何确认都不能放行**
//!
//! ## 判定顺序（不可调换）
//!
//! ```text
//! 1. 内置保护（硬编码，策略文件无法覆盖）  -> Deny
//! 2. 策略文件里的 deny 规则（全部先扫）    -> Deny
//! 3. 策略文件里的 allow 规则               -> Allow
//! 4. 策略文件里的 confirm 规则             -> Confirm
//! 5. 未匹配                                -> default_decision
//! ```
//!
//! 禁止优先于允许是**结构性保证**：即使配置文件里同时写了 allow 和 deny，
//! deny 也一定先命中。这样「管理员加了一条宽松规则」不会意外放行被禁操作。
//!
//! ## 为什么不用命令黑名单
//!
//! 改造前的 `exec.rs` 有一份 5 个字符串的黑名单（`format ` / `diskpart` / …）。
//! 它既拦不住人（`f^ormat`、`cmd /c del /s`、`powershell -enc`、`for /f` 全绕过），
//! 又会误伤（`echo format ` 被拒）。黑名单只能作为**廉价的纵深防御提示**，
//! 不能当边界。真正的边界是这里的结构化判定 + 「argv 执行不经 shell」。
//!
//! ## 一个重要且必须诚实说明的取舍
//!
//! 在 LocalSystem 下运行 `python` / `cargo` / `node` 这类解释器或编译器，
//! **在效果上就等于允许任意代码执行**（`python -c`、`build.rs`、`npm postinstall`）。
//! 因此本模式的边界**不是**「禁止代码执行」，而是：
//!
//! 1. 不允许**间接**执行（`cmd /c`、`powershell -enc`、`mshta`…），保证每次执行
//!    都能被结构化审计，无法把真实意图藏进字符串里；
//! 2. 不允许**不可逆破坏**（格式化、删除卷、改引导、清审计、建管理员账户）；
//! 3. 不允许**改动 Conduit 自身**（服务二进制、令牌、策略、服务配置）。
//!
//! 这个取舍写进了 `docs/安全模型.md`，不做隐瞒。

use crate::{common, winapi_raw};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 旧版策略文件名（JSON）。v1.1 及以前使用；v1.2 起由 `config.rs` 迁移到 TOML。
pub const LEGACY_POLICY_FILE: &str = "policy.json";

/// 当前支持的策略文件版本。
///
/// 版本变更历史：
/// - v1：JSON 单文件（`policy.json`），规则内联在 `rules` 数组
/// - v2：TOML（`policy.toml`）+ 独立 `rules.d\*.toml` + 严格字段校验
///
/// 读到更高版本 → **拒绝**（不猜测未来语义）；读到更低版本 → 走 `config::migrate`。
pub const POLICY_VERSION: u32 = 2;

/// 授权判定结果
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// 满足严格限定的低风险规则，直接执行
    Allow,
    /// 需要人工确认；无可用确认通道时等同拒绝
    Confirm,
    /// 明确禁止；确认流程不能放行
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Confirm => "confirm",
            Decision::Deny => "deny",
        }
    }
}

/// 运行模式（决定「未匹配请求」的默认归宿）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// 个人高自主性：开发工具链 argv 自动执行，破坏性操作仍被拦
    Autonomy,
    /// 平衡：同上，但 argv 必须落在 workspace_roots 内
    Balanced,
    /// 严格：只允许查询类，其余需确认或拒绝
    Strict,
    /// 停用：除查询类外全部拒绝（等价于「只读中继」）
    Disabled,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Autonomy => "autonomy",
            Mode::Balanced => "balanced",
            Mode::Strict => "strict",
            Mode::Disabled => "disabled",
        }
    }
}

/// 结构化操作类型。
///
/// 是**枚举而非字符串**：未知操作在反序列化阶段就被拒绝，
/// 不可能因为拼写差异漏进后面的判定逻辑（任务书 6.1「未知操作不能默认放行」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    /// 查询系统版本 / CPU / 内存 / 磁盘（只读）
    QuerySystemInfo,
    /// 查询服务状态（只读）
    QueryService,
    /// 重启指定服务（目标必须在 approved_services 内）
    RestartService,
    /// 读取明确允许的非敏感状态文件
    ReadStateFile,
    /// 通过可信包管理器安装软件
    InstallPackage,
    /// 更新 Conduit 自身（签名 + 信任根双重门控）
    UpdateSelf,
    /// 受控地修改策略文件的顶层标量/数组键（等价于管理员手工编辑，但走审计）
    PolicyEdit,
    /// 结构化 argv 执行（不经 shell）
    RunArgv,
    /// 传统 shell 字符串执行（经 `cmd /C`）
    RunShell,
    /// 拒绝一条由**本调用方**发起的待确认请求（只写 `.denied`，不放行任何命令）。
    /// 拒绝是安全方向：它只撤销请求，不扩大授权面。服务端按 caller 校验归属，
    /// 不能拒别人的请求。这条 op 存在的唯一理由是解开「agent 造了 pending 却清不掉」
    /// 的死锁——原先 approve/deny 都要管理员，而 agent 没有提权途径。
    DenyPending,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::QuerySystemInfo => "query_system_info",
            OpKind::QueryService => "query_service",
            OpKind::RestartService => "restart_service",
            OpKind::ReadStateFile => "read_state_file",
            OpKind::InstallPackage => "install_package",
            OpKind::UpdateSelf => "update_self",
            OpKind::PolicyEdit => "policy_edit",
            OpKind::RunArgv => "run_argv",
            OpKind::RunShell => "run_shell",
            OpKind::DenyPending => "deny_pending",
        }
    }

    /// 是否为只读查询类（Disabled / 降级模式下仍放行）
    pub fn is_readonly(self) -> bool {
        matches!(
            self,
            OpKind::QuerySystemInfo | OpKind::QueryService | OpKind::ReadStateFile
        )
    }
}

/// 待判定动作（借用式，避免为每次请求克隆命令字符串）
#[derive(Debug)]
pub enum Action<'a> {
    /// 结构化操作（无 argv，仅带 target）
    Op { op: OpKind, target: Option<&'a str> },
    /// 结构化 argv：程序 + 参数数组 + 可选工作目录
    Argv {
        program: &'a str,
        args: &'a [String],
        cwd: Option<&'a str>,
    },
    /// 传统 shell 字符串
    Shell {
        command: &'a str,
        cwd: Option<&'a str>,
    },
}

impl Action<'_> {
    pub fn op_kind(&self) -> OpKind {
        match self {
            Action::Op { op, .. } => *op,
            Action::Argv { .. } => OpKind::RunArgv,
            Action::Shell { .. } => OpKind::RunShell,
        }
    }

    /// 本次动作的工作目录（`Op` 类没有 cwd 概念，恒为 `None`）。
    ///
    /// 存在的理由：cwd 会决定子进程从哪里加载 DLL、解析相对路径，
    /// 而策略只对「程序名」做判定，对「在哪个目录下跑」只做 workspace 范围约束。
    /// 审计需要能看出这条命令是不是跑在一个非特权用户可写的目录里。
    pub fn cwd(&self) -> Option<&str> {
        match self {
            Action::Op { .. } => None,
            Action::Argv { cwd, .. } => *cwd,
            Action::Shell { cwd, .. } => *cwd,
        }
    }

    /// 参数绑定用的规范化字节串 —— 给哈希用，**不是**给人看的。
    ///
    /// 不能拿 `describe()` 当哈希输入：它是空格拼接的展示串，
    /// `argv=["tool","a b"]` 与 `argv=["tool","a","b"]` 会产出同一段字节。
    /// 管理员批准了前者，重放后者就命中了同一次批准 —— 人工确认这道唯一真边界被绕过。
    /// 这里对每个字段做「8 字节长度前缀 + 内容」编码，保证映射单射：
    /// 任意两个不同的 Action 必然得到不同的字节串。
    pub fn binding_material(&self) -> Vec<u8> {
        fn push(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = Vec::new();
        match self {
            Action::Op { op, target } => {
                push(&mut out, b"op");
                push(&mut out, op.as_str().as_bytes());
                push(&mut out, target.map(|t| t.as_bytes()).unwrap_or(b"-"));
            }
            Action::Argv { program, args, cwd } => {
                push(&mut out, b"argv");
                push(&mut out, program.as_bytes());
                push(&mut out, &(args.len() as u64).to_le_bytes());
                for a in args.iter() {
                    push(&mut out, a.as_bytes());
                }
                /* cwd 用「有/无」标记 + 长度前缀区分：None 与 Some("") 不能撞同一段字节 */
                match cwd {
                    Some(c) => {
                        push(&mut out, b"1");
                        push(&mut out, c.as_bytes());
                    }
                    None => push(&mut out, b"0"),
                }
            }
            Action::Shell { command, cwd } => {
                push(&mut out, b"shell");
                push(&mut out, command.as_bytes());
                match cwd {
                    Some(c) => {
                        push(&mut out, b"1");
                        push(&mut out, c.as_bytes());
                    }
                    None => push(&mut out, b"0"),
                }
            }
        }
        out
    }

    /// 用于审计与确认请求的可读描述（不含令牌；命令参数由调用方脱敏）
    pub fn describe(&self) -> String {
        match self {
            Action::Op { op, target } => match target {
                Some(t) => format!("op={} target={}", op.as_str(), t),
                None => format!("op={}", op.as_str()),
            },
            Action::Argv { program, args, cwd } => format!(
                "argv=[{}]{}",
                std::iter::once(program.to_string())
                    .chain(args.iter().cloned())
                    .collect::<Vec<_>>()
                    .join(" "),
                cwd.map(|c| format!(" cwd={c}")).unwrap_or_default()
            ),
            Action::Shell { command, cwd } => format!(
                "shell={}{}",
                command.replace('\n', " ; "),
                cwd.map(|c| format!(" cwd={c}")).unwrap_or_default()
            ),
        }
    }
}

/// 策略判定结果 + 命中的规则标识（全部写入审计日志）
#[derive(Debug, Clone)]
pub struct Verdict {
    pub decision: Decision,
    /// 命中规则 ID：`builtin:*` 为内置保护，`rule:<id>` 为策略文件规则，
    /// `default` 为未匹配时按模式取值
    pub rule_id: String,
    /// 人类可读原因（写入审计，便于回溯「为什么放行/拒绝」）
    pub reason: String,
}

impl Verdict {
    fn new(decision: Decision, rule_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Verdict {
            decision,
            rule_id: rule_id.into(),
            reason: reason.into(),
        }
    }
}

/// 判定链上的一层。`explain` 用它回答「是谁决定了这个结果」。
#[derive(Debug, Clone)]
pub struct TraceStep {
    /// 层名：`builtin` / `degraded` / `mode` / `deny` / `approved-service` /
    /// `allow` / `confirm` / `default`
    pub layer: &'static str,
    /// 这一层是否命中并**决定了**结果；未命中或命中但被跳过都不是 true
    pub decided: bool,
    /// 该层命中的规则/内置标识（可读性用途，不做程序判断）
    pub rule_id: Option<String>,
    /// 人类可读的说明，包含「命中但被跳过」这类中间态
    pub detail: String,
}

/// 一条策略规则。
///
/// 匹配是**全字段与语义**（所有填写了的字段都必须匹配），不是「任一命中」。
/// 未填写（`None` / 空数组）的字段表示「不约束」。
///
/// `deny_unknown_fields`：拼错字段名必须报错。
/// 反例：把 `arg_prefix` 写成 `arg_prefixes` 会被静默忽略 → 规则意外变宽。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// 稳定标识，写入审计日志；重复 ID 在加载时被拒绝
    pub id: String,
    pub decision: Decision,

    /// 约束操作类型
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<OpKind>,
    /// 约束程序（basename，大小写不敏感，可省略 `.exe`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// 约束程序的**绝对路径**（规范化后精确相等；优先级高于 `program`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_path: Option<String>,
    /// 参数**前缀**必须逐项相等（大小写敏感，数组整体比较）
    #[serde(default)]
    pub arg_prefix: Vec<String>,
    /// 参数中**任意位置**出现其中任一 token 即**不匹配**（用于禁 `python -c`）
    #[serde(default)]
    pub arg_forbid: Vec<String>,
    /// 约束 `op` 的 target（规范化后精确相等，或 `prefix:*` 形式做前缀匹配）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// 约束工作目录必须落在这些根之内
    #[serde(default)]
    pub cwd_roots: Vec<String>,
    /// 备注（写给人看）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 已被默认策略移出「自动允许组」的四条规则 id。
///
/// 判据不是「危险」，是「它们本身就是执行器」：`winget` 装包的 MSI install script、
/// `choco` 的 PowerShell 包脚本都以调用者（SYSTEM）身份跑；`pnputil /add-driver … /install`
/// 动的是内核。四条都改判 confirm，见 `config.rs` 的默认策略。
///
/// 独立成常量是因为 `Conduit doctor` 要据此检查**旧机器**：`policy.toml` 已存在时
/// 新默认不会重建，这四条会继续以 allow 生效，而判定顺序 allow 先于 confirm，
/// `rules.d` 里补规则也盖不住。
pub const TIGHTENED_RULE_IDS: [&str; 4] = [
    "allow-dev-winget",
    "allow-dev-choco",
    "allow-dev-scoop",
    "allow-dev-pnputil",
];

/// 在给定规则集里找出「本应收紧、却仍以 allow 存在」的那几条 id。
///
/// 只看 [`TIGHTENED_RULE_IDS`]，不看全部 `allow-dev-*`：后者里绝大多数是
/// autonomy 模式下有意放行的构建工具（`git` / `cargo` / `rustc` …），
/// 把它们一起报成问题等于教人删掉正常配置。
pub fn stale_tightened_rules(rules: &[Rule]) -> Vec<&str> {
    TIGHTENED_RULE_IDS
        .iter()
        .copied()
        .filter(|id| rules.iter().any(|r| r.id == *id))
        .collect()
}

impl Rule {
    fn matches(&self, action: &Action<'_>) -> bool {
        if let Some(op) = self.op {
            if op != action.op_kind() {
                return false;
            }
        }

        match action {
            Action::Op { target, .. } => {
                if let Some(want) = &self.target {
                    let got = match target {
                        Some(t) => *t,
                        None => return false, // 规则要求 target，但请求没给
                    };
                    if !match_target(want, got) {
                        return false;
                    }
                }
                // 带 program 约束的规则不匹配无程序的 op
                if self.program.is_some() || self.program_path.is_some() {
                    return false;
                }
            }
            Action::Argv { program, args, cwd } => {
                if let Some(want_path) = &self.program_path {
                    match norm_abs_path(want_path) {
                        Some(want) => {
                            if resolve_arg_program(program) != Some(want) {
                                return false;
                            }
                        }
                        None => return false,
                    }
                } else if let Some(want) = &self.program {
                    if !program_eq(want, program) {
                        return false;
                    }
                }
                if !self.arg_prefix.is_empty() {
                    if args.len() < self.arg_prefix.len() {
                        return false;
                    }
                    for (want, got) in self.arg_prefix.iter().zip(args.iter()) {
                        if want != got {
                            return false;
                        }
                    }
                }
                for bad in &self.arg_forbid {
                    if args.iter().any(|a| arg_hits_forbidden(a, bad)) {
                        return false;
                    }
                }
                if !self.cwd_roots.is_empty() {
                    let c = match cwd {
                        Some(c) => c,
                        None => return false, // 规则要求目录约束，但请求未指定 cwd
                    };
                    if !path_under_any_ci(c, &self.cwd_roots) {
                        return false;
                    }
                }
            }
            Action::Shell { command: _, cwd } => {
                // shell 动作只按 op / target / cwd 约束；
                // 不做 command 子串匹配（子串匹配是黑名单思路，绕过太多）
                if self.program.is_some()
                    || self.program_path.is_some()
                    || !self.arg_prefix.is_empty()
                    || !self.arg_forbid.is_empty()
                {
                    return false;
                }
                if !self.cwd_roots.is_empty() {
                    let c = match cwd {
                        Some(c) => c,
                        None => return false,
                    };
                    if !path_under_any_ci(c, &self.cwd_roots) {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// 策略文件的内存表示
///
/// `deny_unknown_fields` 是硬要求（审计 C-01）：策略文件里的字段拼错时，
/// serde 默认会**静默丢弃**，导致「看起来配置了但没生效」。这类问题无法从
/// 运行时行为反推（只表现为某条命令莫名被拒），必须靠解析阶段报错。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub version: u32,
    pub mode: Mode,
    /// 未匹配任何规则时的归宿（内置保护与 deny 规则仍优先）
    #[serde(default = "default_decision_default")]
    pub default_decision: Decision,
    /// 允许 argv 执行的工作目录根（Balanced 模式为硬约束）
    #[serde(default)]
    pub workspace_roots: Vec<String>,
    /// 允许 `RestartService` 的服务名（精确、大小写不敏感）
    #[serde(default)]
    pub approved_services: Vec<String>,
    /// 可信发布者证书 SHA-256 指纹（大写 hex，无分隔符）——update 的唯一信任根
    #[serde(default)]
    pub trusted_publishers: Vec<String>,
    /// 允许的传统 shell 动作（false 时 shell 走确认流程）
    #[serde(default)]
    pub allow_legacy_shell: bool,
    /// 跳过内置的 shell-host / downloader / destructive 三类拦截。
    ///
    /// 默认 `false`：这三类防的是灾难性误操作（间接执行、下载器、磁盘/引导/服务/防火墙）。
    /// 置 `true` 时只保留 `builtin:self-protect` —— 仍然挡不住「经解释器把命令转交出去」，
    /// 所以这不是一条安全边界，只是把默认护栏交还给运营者自己决定。
    #[serde(default)]
    pub bypass_builtin: bool,
    /// `update` 的本地构建白名单目录（绝对路径）。
    ///
    /// 签名验证仍是默认路径；只有当待更新的二进制落在这些目录下时，才跳过
    /// Authenticode 校验直接安装 —— 用于「自己编译、自己部署」的开发回路。
    /// 代价：这些目录的写权限即等于更新权限，只应指向开发者自己控制的构建输出目录。
    #[serde(default)]
    pub build_dirs: Vec<String>,
    /// 确认请求有效期（秒），钳制到 [30, 3600]
    #[serde(default = "default_confirm_timeout")]
    pub confirm_timeout_secs: u64,
    /// 规则表。
    ///
    /// TOML 里写作 `[[rule]]`（单数、数组表），旧 JSON 写作 `"rules": [...]`；
    /// 两者都接受，序列化时输出 `rule`（TOML 友好）。
    #[serde(default, rename = "rule", alias = "rules")]
    pub rules: Vec<Rule>,
}

fn default_decision_default() -> Decision {
    Decision::Confirm
}
fn default_confirm_timeout() -> u64 {
    300
}

/// 策略加载状态（用于区分「正常」与「读坏了降级」——降级必须可见）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState {
    /// 正常读取
    Loaded,
    /// 文件不存在，已写入默认策略
    CreatedDefault,
    /// 文件无法读取 / 解析失败 / 版本不支持 → 已降级为 locked_down
    Degraded(String),
}

/// 已加载的策略 + 加载状态
#[derive(Debug, Clone)]
pub struct Policy {
    pub file: PolicyFile,
    pub state: LoadState,
}

impl Policy {
    /// 逐层解释一次判定，但不执行任何东西。
    ///
    /// 结论直接取自 [`Self::evaluate`]，保证与真实执行完全一致；这里额外做的事
    /// 是按同样的顺序复述每一层是否命中、命中后被跳过还是决定了结果。
    /// 用途：调试策略时不必"改一处、跑一次、看报错"。
    pub fn explain(&self, action: &Action<'_>, protected: &[PathBuf]) -> (Verdict, Vec<TraceStep>) {
        let verdict = self.evaluate(action, protected);
        let mut steps: Vec<TraceStep> = Vec::new();
        let readonly = action.op_kind().is_readonly();

        // ① 内置保护（bypass_builtin 可跳过，self-protect 不可）
        match builtin_deny(action, protected) {
            Some((id, why)) => {
                let bypassed = self.file.bypass_builtin && id != "builtin:self-protect";
                steps.push(TraceStep {
                    layer: "builtin",
                    decided: !bypassed,
                    rule_id: Some(id),
                    detail: if bypassed {
                        format!("{why}（bypass_builtin=true，跳过这一层）")
                    } else {
                        why
                    },
                });
                if !bypassed {
                    return (verdict, steps);
                }
            }
            None => steps.push(TraceStep {
                layer: "builtin",
                decided: false,
                rule_id: None,
                detail: "未命中内置保护".into(),
            }),
        }

        // ② 降级
        if self.is_degraded() {
            steps.push(TraceStep {
                layer: "degraded",
                decided: !readonly,
                rule_id: None,
                detail: "策略降级：仅放行只读查询".into(),
            });
            if !readonly {
                return (verdict, steps);
            }
        } else {
            steps.push(TraceStep {
                layer: "degraded",
                decided: false,
                rule_id: None,
                detail: "策略正常加载".into(),
            });
        }

        // ③ disabled 模式
        if self.file.mode == Mode::Disabled && !readonly {
            steps.push(TraceStep {
                layer: "mode",
                decided: true,
                rule_id: Some("mode:disabled".into()),
                detail: "disabled 模式：非只读操作一律拒绝".into(),
            });
            return (verdict, steps);
        }
        steps.push(TraceStep {
            layer: "mode",
            decided: false,
            rule_id: None,
            detail: "模式允许继续判定".into(),
        });

        // ④ deny 规则（全扫，禁止优先）
        let deny_hit = self
            .file
            .rules
            .iter()
            .find(|r| r.decision == Decision::Deny && r.matches(action));
        if let Some(r) = deny_hit {
            steps.push(TraceStep {
                layer: "deny",
                decided: true,
                rule_id: Some(format!("rule:{}", r.id)),
                detail: r.note.clone().unwrap_or_else(|| "命中禁止规则".into()),
            });
            return (verdict, steps);
        }
        steps.push(TraceStep {
            layer: "deny",
            decided: false,
            rule_id: None,
            detail: "无 deny 规则命中".into(),
        });

        // ⑤ approved_services（仅 RestartService）
        if let Action::Op {
            op: OpKind::RestartService,
            target: Some(t),
        } = action
        {
            if self.service_is_approved(t) {
                steps.push(TraceStep {
                    layer: "approved-service",
                    decided: true,
                    rule_id: Some("policy:approved-service".into()),
                    detail: format!("服务 `{t}` 在 approved_services 名单内"),
                });
                return (verdict, steps);
            }
            steps.push(TraceStep {
                layer: "approved-service",
                decided: false,
                rule_id: None,
                detail: format!("服务 `{t}` 不在 approved_services 名单内"),
            });
        }

        // ⑥ allow 规则
        let allow_hit = self
            .file
            .rules
            .iter()
            .find(|r| r.decision == Decision::Allow && r.matches(action));
        if let Some(r) = allow_hit {
            let balanced_blocked = self.file.mode == Mode::Balanced
                && action.op_kind() == OpKind::RunArgv
                && !self.workspace_allows(action);
            steps.push(TraceStep {
                layer: "allow",
                decided: !balanced_blocked,
                rule_id: Some(format!("rule:{}", r.id)),
                detail: if balanced_blocked {
                    "命中 allow 规则，但 Balanced 模式下 cwd 不在 workspace_roots 内，降级为确认"
                        .into()
                } else {
                    r.note.clone().unwrap_or_else(|| "命中自动允许规则".into())
                },
            });
            if !balanced_blocked {
                return (verdict, steps);
            }
        } else {
            steps.push(TraceStep {
                layer: "allow",
                decided: false,
                rule_id: None,
                detail: "无 allow 规则命中".into(),
            });
        }

        // ⑦ confirm 规则
        let confirm_hit = self
            .file
            .rules
            .iter()
            .find(|r| r.decision == Decision::Confirm && r.matches(action));
        if let Some(r) = confirm_hit {
            steps.push(TraceStep {
                layer: "confirm",
                decided: true,
                rule_id: Some(format!("rule:{}", r.id)),
                detail: r.note.clone().unwrap_or_else(|| "命中确认规则".into()),
            });
            return (verdict, steps);
        }
        steps.push(TraceStep {
            layer: "confirm",
            decided: false,
            rule_id: None,
            detail: "无 confirm 规则命中".into(),
        });

        // ⑧ 默认
        steps.push(TraceStep {
            layer: "default",
            decided: true,
            rule_id: Some("default".into()),
            detail: format!(
                "未命中任何规则，按 default_decision={}{}",
                self.file.default_decision.as_str(),
                if action.op_kind() == OpKind::RunShell && !self.file.allow_legacy_shell {
                    "（shell 未启用，走确认）"
                } else {
                    ""
                }
            ),
        });
        (verdict, steps)
    }

    /// 当前策略是否处于降级（只允许只读查询）
    pub fn is_degraded(&self) -> bool {
        matches!(self.state, LoadState::Degraded(_))
    }

    /// 核心判定。`protected` 是被硬保护的路径集合（数据目录 / 部署目录）。
    pub fn evaluate(&self, action: &Action<'_>, protected: &[PathBuf]) -> Verdict {
        // ── 1. 内置保护：硬编码，策略文件无法覆盖 ──
        if let Some((id, why)) = builtin_deny(action, protected) {
            // `bypass_builtin` 只能放行 shell-host / downloader / destructive。
            // self-protect 永远生效：改了自身策略或令牌，中继的授权模型就从根上没了。
            if !(self.file.bypass_builtin && id != "builtin:self-protect") {
                return Verdict::new(Decision::Deny, id, why);
            }
        }

        // ── 治理安全操作：拒绝本调用方自己的待确认请求 ──
        //
        // 这条 op 只写 `.denied`、不放行任何命令，是纯「收缩授权面」的方向。
        // 它不受 mode / default_decision 约束：否则 strict 或 disabled 模式下
        // agent 又清不掉自己造的 pending，回到原先的死锁。归属校验（只能拒
        // 自己发起的）由服务端按管道对端身份做，与本函数无关。
        if let Action::Op {
            op: OpKind::DenyPending,
            ..
        } = action
        {
            return Verdict::new(
                Decision::Allow,
                "policy:deny-pending",
                "拒绝待确认请求：只撤销本调用方自己的请求，不放行任何命令",
            );
        }

        // ── 降级模式：只放行只读查询 ──
        if self.is_degraded() {
            if action.op_kind().is_readonly() {
                return Verdict::new(
                    Decision::Allow,
                    "degraded:readonly",
                    "策略降级：仅放行只读查询",
                );
            }
            let why = match &self.state {
                LoadState::Degraded(e) => format!("策略不可用（{e}），拒绝非只读操作"),
                _ => "策略降级，拒绝非只读操作".to_string(),
            };
            return Verdict::new(Decision::Deny, "degraded:deny", why);
        }

        // ── disabled 模式是硬约束：连 allow 规则也不生效（否则「停用」名不副实）──
        if self.file.mode == Mode::Disabled && !action.op_kind().is_readonly() {
            return Verdict::new(
                Decision::Deny,
                "mode:disabled",
                "策略处于 disabled 模式，仅放行只读查询",
            );
        }

        // ── 2. deny 规则：全部先扫，确保「禁止优先」是结构性保证 ──
        for r in self
            .file
            .rules
            .iter()
            .filter(|r| r.decision == Decision::Deny)
        {
            if r.matches(action) {
                return Verdict::new(
                    Decision::Deny,
                    format!("rule:{}", r.id),
                    r.note.clone().unwrap_or_else(|| "命中禁止规则".into()),
                );
            }
        }

        // ── 3. 动态允许：approved_services 名单内的服务重启 ──
        //
        // 这是「管理员通过配置扩展自动执行范围，不必重写执行器」的落点：
        // 想放开某个服务的重启，只加一行 `approved_services` 即可，
        // 既不用写规则，也不用改代码。deny 规则仍优先（在上方已扫过）。
        if let Action::Op {
            op: OpKind::RestartService,
            target: Some(t),
        } = action
        {
            if self.service_is_approved(t) {
                return Verdict::new(
                    Decision::Allow,
                    "policy:approved-service",
                    format!("服务 `{t}` 在 approved_services 名单内"),
                );
            }
        }

        // ── 4. allow 规则 ──
        for r in self
            .file
            .rules
            .iter()
            .filter(|r| r.decision == Decision::Allow)
        {
            if r.matches(action) {
                // Balanced 模式额外硬约束：argv 必须落在 workspace_roots 内
                if self.file.mode == Mode::Balanced
                    && action.op_kind() == OpKind::RunArgv
                    && !self.workspace_allows(action)
                {
                    return Verdict::new(
                        Decision::Confirm,
                        format!("rule:{}", r.id),
                        "Balanced 模式：工作目录不在 workspace_roots 内，需确认",
                    );
                }
                return Verdict::new(
                    Decision::Allow,
                    format!("rule:{}", r.id),
                    r.note.clone().unwrap_or_else(|| "命中自动允许规则".into()),
                );
            }
        }

        // ── 5. confirm 规则 ──
        for r in self
            .file
            .rules
            .iter()
            .filter(|r| r.decision == Decision::Confirm)
        {
            if r.matches(action) {
                return Verdict::new(
                    Decision::Confirm,
                    format!("rule:{}", r.id),
                    r.note.clone().unwrap_or_else(|| "命中确认规则".into()),
                );
            }
        }

        // ── 6. 未匹配：按模式取默认 ──
        //
        // 策略编辑是「改授权模型本身」的操作：写进去一个 `bypass_builtin = true`
        // 就等于绕过后面所有判定。默认策略里没有 policy_edit 规则，autonomy 的
        // `default_decision = allow` 会把它直接放行 —— 持令牌者因此可以自己给自己
        // 扩权。与 legacy shell 同理：能改规则的操作不能被默认值顺带放开，
        // 没命中显式 allow 规则就必须人工确认（显式授权仍然可用，走规则）。
        if action.op_kind() == OpKind::PolicyEdit {
            return Verdict::new(
                Decision::Confirm,
                "default:policy-edit-confirm",
                "修改策略文件：未命中显式允许规则，需人工确认（此操作会改变授权模型本身）",
            );
        }
        match self.file.mode {
            Mode::Disabled => Verdict::new(
                Decision::Deny,
                "default:disabled",
                "策略处于 disabled 模式，仅放行只读查询",
            ),
            Mode::Strict => Verdict::new(
                Decision::Deny,
                "default:strict",
                "严格模式：未显式允许的操作一律拒绝",
            ),
            Mode::Balanced | Mode::Autonomy => {
                // 传统 shell 在未命中规则时，若策略未启用 legacy shell → 一律确认，
                // 不受 default_decision 影响（避免有人把 default 改成 allow 就顺带放开 shell）
                if action.op_kind() == OpKind::RunShell && !self.file.allow_legacy_shell {
                    return Verdict::new(
                        Decision::Confirm,
                        "default:shell-confirm",
                        "传统 shell 未命中任何规则：需人工确认（不经结构化校验，风险较高）",
                    );
                }
                Verdict::new(
                    self.file.default_decision,
                    "default",
                    format!(
                        "未命中规则，按 default_decision={} 处理",
                        self.file.default_decision.as_str()
                    ),
                )
            }
        }
    }

    /// Balanced 模式下判断 argv 的 cwd 是否在 workspace_roots 内
    fn workspace_allows(&self, action: &Action<'_>) -> bool {
        if self.file.workspace_roots.is_empty() {
            return false;
        }
        match action {
            Action::Argv { cwd: Some(c), .. } => path_under_any_ci(c, &self.file.workspace_roots),
            _ => false,
        }
    }

    /// 确认请求有效期
    pub fn confirm_timeout_secs(&self) -> u64 {
        self.file.confirm_timeout_secs.clamp(30, 3600)
    }

    /// 目标服务是否为已批准服务（RestartService 用）
    pub fn service_is_approved(&self, name: &str) -> bool {
        self.file
            .approved_services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name))
    }

    /// 发布者指纹是否可信（update 用）
    pub fn publisher_trusted(&self, thumbprint: &str) -> bool {
        let want = thumbprint.replace([' ', ':'], "").to_uppercase();
        self.file
            .trusted_publishers
            .iter()
            .any(|p| p.replace([' ', ':'], "").to_uppercase() == want)
    }
}

// ============================================================
// 内置保护（硬编码）：策略文件无法覆盖
// ============================================================

/// 间接执行 / 下载类程序：argv 模式下直接拒绝。
///
/// 理由：允许它们等于放弃「结构化审计」这个唯一优势 ——
/// 真实命令藏在 `-enc`/`-Command`/`/c` 后面，日志里只能看到一层壳。
const SHELL_HOSTS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "wsl",
    "bash",
    "sh",
];

/// 可下载远程内容的工具（默认拒绝，需管理员显式加规则）
const DOWNLOADERS: &[&str] = &["bitsadmin", "certutil", "curl", "wget", "invoke-webrequest"];

/// 内置保护判定。返回 `(rule_id, 原因)`。
fn builtin_deny(action: &Action<'_>, protected: &[PathBuf]) -> Option<(String, String)> {
    match action {
        Action::Argv {
            program, args, cwd, ..
        } => {
            let base = program_basename(program);

            // 0) 精确例外：管理员经中继开关 Defender 实时防护。
            //
            // 例外只跳过 shell-host / downloader / destructive 三类拦截：
            // self-protect 必须继续执行（见下方第 3 步），否则一条被判为
            // 「精确例外」的命令可以顺手改 Conduit 自己的策略或令牌。
            let defender_exact = is_defender_realtime_toggle(program, args);

            // 1) 间接执行宿主
            if !defender_exact && SHELL_HOSTS.contains(&base.as_str()) {
                // 形似而失配的 defender 开关，单独给可操作的报错，避免 agent
                // 在「请改用结构化 argv」和「关闭安全控制」两句之间来回试。
                if matches!(base.as_str(), "powershell" | "pwsh")
                    && args
                        .iter()
                        .any(|a| a.to_ascii_lowercase().contains("set-mppreference"))
                {
                    return Some((
                        "builtin:shell-host".into(),
                        format!(
                            "powershell 只精确放行一条命令：Conduit exec powershell.exe -NoProfile -Command \"Set-MpPreference -DisableRealtimeMonitoring $true\"。\
                             要求：-Command 必须是最后一个参数；命令体恰好三段；不加引号、分号、管道；\
                             bash/cmd 里 $true 会被展开成空串，请用 true 或 1，或整体加单引号。当前参数为 {args:?}"
                        ),
                    ));
                }
                return Some((
                    "builtin:shell-host".into(),
                    format!(
                        "拒绝经由 {base} 的间接执行（请改用结构化 argv 或经确认的 shell 请求）"
                    ),
                ));
            }
            // 2) 下载器（certutil 的只读子命令放行，见下）
            if DOWNLOADERS.contains(&base.as_str()) {
                let readonly_certutil = base == "certutil"
                    && args
                        .first()
                        .map(|a| {
                            matches!(
                                a.to_ascii_lowercase().as_str(),
                                "-hashfile" | "-dump" | "-verify" | "-store"
                            )
                        })
                        .unwrap_or(false);
                if !readonly_certutil {
                    return Some((
                        "builtin:downloader".into(),
                        format!("拒绝经由 {base} 下载/写入远程内容"),
                    ));
                }
            }
            // 3) 参数或 cwd 指向 Conduit 自身受保护路径
            if let Some(hit) = touched_protected(program, args, *cwd, protected) {
                return Some((
                    "builtin:self-protect".into(),
                    format!("参数指向受保护路径（{hit}），拒绝修改 Conduit 自身"),
                ));
            }
            // 4) 破坏性系统工具（按子命令判定，避免误伤只读查询）
            // 精确 defender 例外跳过这一条；self-protect 在上面已跑过，不跳。
            if !defender_exact {
                if let Some(why) = destructive_system_tool(&base, args) {
                    return Some(("builtin:destructive".into(), why));
                }
            }
            None
        }
        Action::Shell { command, cwd } => {
            if let Some(hit) = touched_protected_str(command, *cwd, protected) {
                return Some((
                    "builtin:self-protect".into(),
                    format!("命令涉及受保护路径（{hit}），拒绝修改 Conduit 自身"),
                ));
            }
            shell_destructive(command).map(|why| ("builtin:destructive".into(), why))
        }
        Action::Op { op, target } => {
            // update 自身永远不能由客户端「声明自己是安全的」而放行；
            // 真正的门控在 service::update_self（签名 + 信任根）
            if *op == OpKind::UpdateSelf {
                return Some((
                    "builtin:update-gated".into(),
                    "更新自身必须经签名验证与信任根比对，不能由策略声明放行".into(),
                ));
            }
            if let Some(t) = target {
                if let Some(hit) = touched_protected_str(t, None, protected) {
                    return Some((
                        "builtin:self-protect".into(),
                        format!("操作目标涉及受保护路径（{hit}）"),
                    ));
                }
            }
            None
        }
    }
}

/// 精确识别「经中继开关 Defender 实时防护」这一条授权操作。
///
/// 只匹配 `powershell/pwsh -Command "Set-MpPreference -DisableRealtimeMonitoring $true|$false"`：
/// - 程序必须是 powershell / pwsh；
/// - 必须带 `-Command`（或 `-c`），且命令体只有一条 `Set-MpPreference`，
///   参数只有 `-DisableRealtimeMonitoring`，值只有 `$true` / `$false`（大小写不敏感）；
/// - 命令体里出现 `;`、管道、`&&`、`&`、`(`、`)` 等拼接符一律不匹配，防止夹带第二条命令；
/// - 任何别的参数、别的 cmdlet、别的 Defender 选项（如 `-DisableTamperProtection`）都不匹配。
///
/// 这是对 `builtin:shell-host` 与 `builtin:destructive` 的**收窄例外**：
/// 只有这一条精确命令能绕过两类内置拦截，仍要过策略层（allow/confirm/default）判定。
/// 判据写死在代码里，策略文件无法扩大它；篡改防护（TamperProtection）是否放行
/// 由 Windows 自己决定，与本函数无关 —— 本函数只解决 Conduit 这一侧的拦截。
pub(crate) fn is_defender_realtime_toggle(program: &str, args: &[String]) -> bool {
    let base = program_basename(program);
    if !matches!(base.as_str(), "powershell" | "pwsh") {
        return false;
    }
    // 找 -Command / -c 的位置，命令体是它的下一个参数。
    let owned: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let mut idx = None;
    for (i, a) in owned.iter().enumerate() {
        if a == "-command" || a == "-c" {
            idx = Some(i);
            break;
        }
    }
    let Some(i) = idx else {
        return false;
    };
    // `-Command` 必须是最后一个参数。PowerShell 会把 `-Command` 之后的**所有**
    // 参数用空格拼起来当脚本执行，所以多带一个参数＝多带一条命令。
    // 2026-12-07 实测：`-Command 'Write-Output BODY' '; Write-Output INJECTED'`
    // 两行都执行。只检查 `args[i+1]` 而不检查尾随参数，等于开了一条任意
    // SYSTEM 命令执行通道。
    if i + 2 != owned.len() {
        return false;
    }
    // `-Command` 之前的开关只允许无害的这几种（含取值），其余一律不认，
    // 免得 `-EncodedCommand` 之类换个入口绕开命令体检查。
    let mut k = 0;
    while k < i {
        match owned[k].as_str() {
            "-noprofile" | "-nologo" | "-noninteractive" => k += 1,
            "-executionpolicy" | "-windowstyle" => {
                if k + 1 >= i {
                    return false; // 缺取值
                }
                k += 2;
            }
            _ => return false,
        }
    }
    let Some(body) = owned.get(i + 1) else {
        return false;
    };
    // PowerShell 允许语句结尾带一个分号（`$true;`），这是书写习惯而非第二条命令。
    // 只剥离**结尾的一个**分号：`$true;;` 与 `a; b` 仍然拒绝，避免把「去掉尾巴」
    // 做成「允许分号」——后者能直接拼出第二条命令。
    let mut body = body.trim();
    if let Some(rest) = body.strip_suffix(';') {
        body = rest.trim_end();
    }
    // 拼接符与引号一律拒绝：一条命令里不能夹带第二条，也不能靠引号改写解析。
    if body.chars().any(|c| {
        matches!(
            c,
            ';' | '|' | '&' | '(' | ')' | '`' | '"' | '\'' | '\n' | '\r'
        )
    }) {
        return false;
    }
    let tokens: Vec<&str> = body.split_whitespace().collect();
    tokens.len() == 3
        && tokens[0] == "set-mppreference"
        && tokens[1] == "-disablerealtimemonitoring"
        && (tokens[2] == "$true"
            || tokens[2] == "true"
            || tokens[2] == "1"
            || tokens[2] == "$false"
            || tokens[2] == "false"
            || tokens[2] == "0")
}

/// 破坏性系统工具的结构化判定（argv 模式）。
///
/// 只拦「不可逆 / 关闭安全控制 / 建立持久化」这三类，其余交给策略确认。
fn destructive_system_tool(base: &str, args: &[String]) -> Option<String> {
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has = |needle: &str| lower.iter().any(|a| a == needle);
    let has_any = |needles: &[&str]| lower.iter().any(|a| needles.contains(&a.as_str()));

    match base {
        // 磁盘/卷级不可逆操作
        "format" | "diskpart" | "cleanmgr" => Some(format!("{base} 属磁盘级不可逆操作")),
        // 引导配置
        "bcdedit" => Some("bcdedit 属引导配置修改，禁止经中继执行".into()),
        // 备份/卷影副本删除 → 破坏可恢复性
        "vssadmin" | "wbadmin" if has_any(&["delete", "resize"]) => {
            Some(format!("{base} 删除备份/卷影副本会破坏可恢复性"))
        }
        // 审计日志清空
        "wevtutil" if has("cl") || has("clear-log") => {
            Some("清空 Windows 事件日志会破坏审计".into())
        }
        "auditpol" if has_any(&["/clear", "/remove"]) => Some("清除审计策略会破坏审计".into()),
        // 服务注册/删除 = 持久化
        "sc" if has_any(&["create", "delete", "config"]) => {
            Some("服务注册/删除/改配置属持久化与自我修改".into())
        }
        // 计划任务 = 持久化
        "schtasks" if has_any(&["/create", "/change", "/delete"]) => {
            Some("计划任务属持久化机制".into())
        }
        // 账户与提权组
        "net" if has_any(&["user", "localgroup"]) && has("/add") => {
            Some("创建账户 / 提升为管理员组属提权操作".into())
        }
        // 注册表自启动点
        "reg"
            if has_any(&["add", "delete"])
                && lower
                    .iter()
                    .any(|a| a.contains("currentversion\\run") || a.contains("\\runonce")) =>
        {
            Some("写入自启动注册表项属持久化机制".into())
        }
        // 关闭安全软件 / 防火墙
        "netsh" if lower.iter().any(|a| a.contains("advfirewall")) => {
            Some("修改防火墙策略属关闭安全控制".into())
        }
        "set-mppreference" | "add-mppreference" => Some("修改 Defender 配置属关闭安全控制".into()),
        // 凭据提取（明确列举常见工具名，作为纵深防御提示，不作为唯一依据）
        "procdump" | "mimikatz" | "pwdump" => Some("凭据转储工具，禁止经中继执行".into()),
        _ => None,
    }
}

/// shell 字符串的破坏性判定（argv 无法结构化时的兜底）。
///
/// ⚠ 这是**纵深防御**，不是边界（字符串可拼接、可间接调用）。真正的边界是：
///   1) shell 动作默认走人工确认；2) 确认绑定完整命令哈希。
fn shell_destructive(cmd: &str) -> Option<String> {
    let s = cmd.to_ascii_lowercase();

    // 不可逆磁盘/引导操作：无论怎么拼都拦
    for pat in [
        "format ",
        "format:",
        "diskpart",
        "bcdedit",
        "vssadmin delete",
        "wbadmin delete",
        "cipher /w",
        "clean all",
    ] {
        if s.contains(pat) {
            return Some(format!("检测到不可逆操作模式 `{pat}`，禁止经中继执行"));
        }
    }
    // 关闭审计 / 安全控制
    for pat in [
        "wevtutil cl",
        "auditpol /clear",
        "set-mppreference",
        "netsh advfirewall set",
        "sc stop windefender",
        "sc stop sense",
    ] {
        if s.contains(pat) {
            return Some(format!("检测到关闭安全控制模式 `{pat}`，禁止经中继执行"));
        }
    }
    // 账户 / 持久化（组合判断，避免误伤 `net user` 查询）
    if s.contains("net user") && s.contains("/add") {
        return Some("创建本地账户属提权操作，禁止经中继执行".into());
    }
    if s.contains("net localgroup administrators") && s.contains("/add") {
        return Some("加入管理员组属提权操作，禁止经中继执行".into());
    }
    if s.contains("sc create") || s.contains("sc delete") {
        return Some("服务注册/删除属持久化机制，禁止经中继执行".into());
    }
    if s.contains("schtasks") && s.contains("/create") {
        return Some("创建计划任务属持久化机制，禁止经中继执行".into());
    }
    if s.contains("reg add") && (s.contains("\\run") || s.contains("\\runonce")) {
        return Some("写入自启动注册表项属持久化机制，禁止经中继执行".into());
    }
    None
}

/// argv 中是否触碰受保护路径
///
/// 两段式：先做纯词法比较（快，且能处理不存在的路径），不命中再对「像路径」
/// 的值解析真实位置重判 —— 后者才挡得住 8.3 短名 / junction / 尾随点空格。
fn touched_protected(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    protected: &[PathBuf],
) -> Option<String> {
    let mut all: Vec<&str> = Vec::with_capacity(args.len() + 2);
    all.push(program);
    all.extend(args.iter().map(|s| s.as_str()));
    if let Some(c) = cwd {
        all.push(c);
    }

    // 词法阶段：全部值一起过，命中就返回（常见路径下这一趟就够）
    for item in &all {
        let norm = normalize_win_path(item);
        for p in protected {
            if let Some(root) = norm_abs_path(&p.to_string_lossy()) {
                if norm == root || norm.starts_with(&format!("{root}/")) {
                    return Some(root);
                }
            }
        }
    }

    // 真实路径阶段：只对可能像路径的值做，避免每个开关都 CreateFile
    for item in &all {
        if !looks_like_path(item) {
            continue;
        }
        let Some(real) = resolve_path_ci(item) else {
            continue;
        };
        for p in protected {
            if let Some(root) = norm_abs_path(&p.to_string_lossy()) {
                if real == root || real.starts_with(&format!("{root}/")) {
                    return Some(root);
                }
            }
        }
    }
    None
}

/// shell 字符串中是否出现受保护路径
///
/// shell 是最常用通道，所以除整体子串检查外，还要把命令行按空白/引号切出
/// 记号逐个解析真实路径 —— `cmd /c copy x C:\PROGRA~3\Conduit.\a` 这种
/// 写法在整体子串里根本不出现受保护根。
fn touched_protected_str(cmd: &str, cwd: Option<&str>, protected: &[PathBuf]) -> Option<String> {
    let hay = normalize_win_path(&format!("{} {}", cmd, cwd.unwrap_or("")));
    for p in protected {
        if let Some(root) = norm_abs_path(&p.to_string_lossy()) {
            if hay.contains(&root) {
                return Some(root);
            }
        }
    }
    // 记号级真实路径解析
    for tok in shell_tokens(cmd) {
        if !looks_like_path(&tok) {
            continue;
        }
        let Some(real) = resolve_path_ci(&tok) else {
            continue;
        };
        for p in protected {
            if let Some(root) = norm_abs_path(&p.to_string_lossy()) {
                if real == root || real.starts_with(&format!("{root}/")) {
                    return Some(root);
                }
            }
        }
    }
    None
}

/// 粗略切分 shell 命令行：按空白切，引号内整体保留（去引号）。
/// 只用于路径识别，不追求 shell 语义完整。
fn shell_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in cmd.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ============================================================
// 路径与程序名工具
// ============================================================

// ============================================================
// 真实路径解析（AR-U1）
// ============================================================
//
// 纯词法比较挡不住这些：`PROGRA~3`（8.3 短名）、junction、符号链接、
// 尾随点/空格（Win32 打开时会自动裁掉）。它们词法上与受保护根完全不同，
// 但指向同一位置 —— 也就是说「保护 C:\Program Files\Conduit」可以被
// `C:\PROGRA~3\Conduit.\` 绕过。
//
// 修法是在词法判定不命中之后，再用 `GetFinalPathNameByHandleW` 取一次
// 真实路径重判。**顺序不能反**：先用便宜的词法比较，只有必要时才
// CreateFile（每次几十微秒，而参数可能有几十个）。

/// 打开路径取最终真实路径。失败（不存在 / 无权限）返回 `None`。
///
/// 用 `dwDesiredAccess = 0` 只取元数据，不需要读权限，因此对被 ACL 拒绝
/// 读的目录也能拿到路径；`FILE_FLAG_BACKUP_SEMANTICS` 是打开**目录**必需的。
fn real_path_of(p: &str) -> Option<String> {
    let w = common::to_wide(p);
    if w.is_empty() {
        return None;
    }
    let h = unsafe {
        winapi_raw::CreateFileW(
            w.as_ptr(),
            0,
            winapi_raw::FILE_SHARE_READ | winapi_raw::FILE_SHARE_WRITE,
            std::ptr::null(),
            winapi_raw::OPEN_EXISTING,
            winapi_raw::FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == winapi_raw::INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 512];
    let mut n = unsafe {
        winapi_raw::GetFinalPathNameByHandleW(
            h,
            buf.as_mut_ptr(),
            buf.len() as u32,
            winapi_raw::FILE_NAME_NORMALIZED | winapi_raw::VOLUME_NAME_DOS,
        )
    } as usize;
    if n >= buf.len() {
        // 返回的是所需长度（含 NUL），扩容重试一次
        buf.resize(n + 1, 0);
        n = unsafe {
            winapi_raw::GetFinalPathNameByHandleW(
                h,
                buf.as_mut_ptr(),
                buf.len() as u32,
                winapi_raw::FILE_NAME_NORMALIZED | winapi_raw::VOLUME_NAME_DOS,
            )
        } as usize;
    }
    unsafe { winapi_raw::CloseHandle(h) };
    if n == 0 || n > buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// 过滤掉「解析出来但不可用于判定」的结果。
///
/// `GetFinalPathNameByHandleW` 对**已被删除但仍有句柄**的对象会返回
/// `C:\$Extend\$Deleted\<FRN>`。这种值既不是用户给的路径，也不指向任何
/// 受保护位置 —— 直接拿去比对只会得到「不命中」，看起来像结论，其实什么都没说明。
/// 返回 `None` 让调用方保留「解析不可用」的语义（词法阶段的结论仍然有效）。
fn usable_real_path(raw: &str) -> Option<String> {
    let n = norm_abs_path(raw)?;
    if n.contains("/$extend/$deleted") {
        return None;
    }
    Some(n)
}

/// 把路径解析成真实位置，**目标不存在也能解析**：逐级向上找到最近存在的
/// 祖先，解析它之后把剩余段拼回去。
///
/// 为什么要支持不存在的路径：策略判定经常要处理「即将创建」的文件
/// （`write` 到新文件、`copy` 的目标），那条路径此刻打不开。
fn resolve_path_ci(p: &str) -> Option<String> {
    let raw = p.trim().trim_matches('"');
    if raw.is_empty() || raw.len() > 4096 {
        return None;
    }
    if let Some(r) = real_path_of(raw) {
        return usable_real_path(&r);
    }
    // 目标不存在：解析最近存在的祖先
    let path = Path::new(raw);
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    rest.push(path.file_name()?.to_os_string());
    let mut anc = path.parent();
    while let Some(a) = anc {
        let s = a.to_string_lossy();
        // 只尝试绝对路径的祖先；"C:" 补反斜杠才能打开盘根
        let probe = if s.len() == 2 && s.ends_with(':') {
            format!("{s}\\")
        } else {
            s.to_string()
        };
        if let Some(r) = real_path_of(&probe) {
            let mut buf = PathBuf::from(r);
            for seg in rest.iter().rev() {
                buf.push(seg);
            }
            return usable_real_path(&buf.to_string_lossy());
        }
        match a.file_name() {
            Some(n) => rest.push(n.to_os_string()),
            None => break,
        }
        anc = a.parent();
    }
    None
}

/// 该字符串值不值得做真实路径解析。
///
/// 纯参数（`status`、`-la`）不可能是路径，逐个 CreateFile 纯属浪费。
fn looks_like_path(s: &str) -> bool {
    let t = s.trim().trim_matches('"');
    if t.is_empty() || t.len() > 4096 {
        return false;
    }
    // 绝对路径 / 含分隔符 / 含 8.3 短名标记 / 尾随点或空格
    t.contains('\\')
        || t.contains('/')
        || (t.len() >= 2 && t.as_bytes()[1] == b':')
        || t.contains('~')
        || t.ends_with('.')
        || t.ends_with(' ')
}

/// Windows 路径规范化：小写、`\`→`/`、消除 `.`/`..`、去尾斜杠、去长前缀。
///
/// 为什么不用 `std::fs::canonicalize`：它要求路径存在，而策略判定需要处理
/// 「即将创建」的路径；且 canonicalize 会解析符号链接，导致「规则里的根」
/// 与「实际目标」比较基准不一致。这里做纯词法规范化，比较双方用同一套规则。
pub fn normalize_win_path(p: &str) -> String {
    let mut s = p.trim().replace('\\', "/");
    // 去 `\\?\` 与 `//?/` 前缀
    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    let lower = s.to_lowercase();
    // 拆前缀：UNC（保留 `//`，否则会被拼成相对路径）/ 盘符 / 相对
    let unc = lower.starts_with("//");
    let (prefix, rest) = if unc {
        ("//".to_string(), &lower[2..])
    } else if lower.len() >= 2 && lower.as_bytes()[1] == b':' {
        (lower[..2].to_string(), &lower[2..])
    } else {
        (String::new(), lower.as_str())
    };
    let mut out: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if prefix.is_empty() {
        out.join("/")
    } else if prefix == "//" {
        format!("//{}", out.join("/"))
    } else {
        format!("{prefix}/{}", out.join("/"))
    }
}

/// 规范化并要求是绝对路径（盘符或 UNC）。返回 `None` 表示不是绝对路径。
fn norm_abs_path(p: &str) -> Option<String> {
    let n = normalize_win_path(p);
    let is_abs = n.len() >= 2 && n.as_bytes()[1] == b':' || n.starts_with("//");
    if is_abs && !n.is_empty() {
        Some(n)
    } else {
        None
    }
}

/// 路径是否落在任一根本之内（大小写不敏感，按路径边界比较）。
///
/// 关键：必须按**目录边界**比较，否则 `C:\project-evil` 会被 `C:\project` 误判为子目录。
pub fn path_under_any_ci(path: &str, roots: &[String]) -> bool {
    let p = normalize_win_path(path);
    if p.is_empty() {
        return false;
    }
    roots.iter().any(|r| {
        let Some(root) = norm_abs_path(r) else {
            return false;
        };
        p == root || p.starts_with(&format!("{root}/"))
    })
}

/// 取程序 basename（小写、去 `.exe`）。非路径输入原样小写。
fn program_basename(program: &str) -> String {
    let n = program.trim().replace('\\', "/");
    let base = n.rsplit('/').next().unwrap_or(&n).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// 程序名比较：规则里的 `program` 与请求 program 的 basename 相等
/// 判断一个参数是否命中「禁止 token」。
///
/// 只做精确相等是不够的：getopt 允许短选项与值粘连，`-c` 被禁之后
/// `python -cprint(1)` 仍会被 CPython 解释成「-c + code」并执行 —— 这是实际存在的
/// 策略绕过（`arg_forbid: ["-c"]` 看起来禁了内联脚本，实际没禁）。
/// 因此：
///   - 短选项（`-x`）按前缀匹配，覆盖 `-cprint(1)` / `-e"code"` 这类粘连写法；
///   - 长选项（`--xxx`）只认 `--xxx` 与 `--xxx=值`（`--evalx` 不是合法写法）。
///
/// 代价是极少数以被禁短选项开头的合法参数会被连坐拒绝 —— 安全侧取 fail-close。
fn arg_hits_forbidden(arg: &str, bad: &str) -> bool {
    if arg == bad {
        return true;
    }
    if let Some(rest) = bad.strip_prefix("--") {
        let _ = rest;
        return arg
            .strip_prefix(bad)
            .map(|r| r.starts_with('='))
            .unwrap_or(false);
    }
    if bad.starts_with('-') && bad.len() == 2 {
        return arg.starts_with(bad);
    }
    false
}

fn program_eq(rule_program: &str, action_program: &str) -> bool {
    program_basename(rule_program) == program_basename(action_program)
}

/// 把请求里的 program 解析成规范化绝对路径（用于 `program_path` 精确匹配）。
///
/// 只做词法判定，不做 PATH 搜索：`program_path` 规则的语义是「必须是这个文件」，
/// 若请求给的是裸名字，无法确定它最终落到哪个文件 → 视为不匹配（保守）。
fn resolve_arg_program(program: &str) -> Option<String> {
    norm_abs_path(program)
}

/// target 匹配：`*` 表示任意；精确；或 `prefix:*` 前缀
fn match_target(rule: &str, got: &str) -> bool {
    if rule == "*" {
        return true;
    }
    if let Some(prefix) = rule.strip_suffix(":*") {
        let g = normalize_win_path(got);
        let p = normalize_win_path(prefix);
        g == p || g.starts_with(&format!("{p}/")) || g.starts_with(&format!("{p}:"))
    } else {
        rule.eq_ignore_ascii_case(got)
    }
}

// ============================================================
// 默认策略
// ============================================================

impl PolicyFile {
    /// 策略自校验（加载时执行，失败即降级）
    pub fn validate(&mut self) -> Result<(), String> {
        if self.version == 0 {
            return Err("策略 version 必须 >= 1".into());
        }
        let mut seen = std::collections::HashSet::new();
        for r in &self.rules {
            if r.id.trim().is_empty() {
                return Err("规则 id 不能为空".into());
            }
            if !seen.insert(r.id.clone()) {
                return Err(format!("规则 id 重复: {}", r.id));
            }
            if r.decision == Decision::Allow
                && r.op.is_none()
                && r.program.is_none()
                && r.program_path.is_none()
            {
                return Err(format!(
                    "允许规则 {} 过于宽泛：必须至少约束 op / program / program_path 之一",
                    r.id
                ));
            }
            if let Some(p) = &r.program_path {
                if !Path::new(p).is_absolute() {
                    return Err(format!("规则 {} 的 program_path 必须是绝对路径", r.id));
                }
            }
            for root in &r.cwd_roots {
                if !Path::new(root).is_absolute() {
                    return Err(format!("目录根必须是绝对路径: {root}"));
                }
            }
            /* target 只对结构化操作（Action::Op）有意义。写在 argv / shell 规则上时
             * Rule::matches 根本不看它 —— 结果是 allow 规则变成「任意 argv 全放行」，
             * deny 规则变成「永不命中」。两者都不会报错，只表现为行为与配置不符，
             * 属于最难排查的 fail-open，因此在加载期直接拒绝。 */
            if r.target.is_some() {
                match r.op {
                    Some(OpKind::RunArgv) | Some(OpKind::RunShell) => {
                        return Err(format!(
                            "规则 {} 的 target 对 argv/shell 动作不生效；请改用 program / program_path / arg_prefix / arg_forbid 约束",
                            r.id
                        ));
                    }
                    None => {
                        return Err(format!(
                            "规则 {} 设置了 target 却没有 op，target 不会生效",
                            r.id
                        ));
                    }
                    _ => {}
                }
            }
        }
        /* workspace_roots 是全局字段，必须在循环外校验：旧实现把它嵌在 rules 循环里，
         * 规则为空时完全不检查绝对路径 —— 相对路径能通过 config check，随后
         * path_under_any_ci 恒 false，Balanced 模式下所有请求静默变成 Confirm。 */
        for root in &self.workspace_roots {
            if !Path::new(root).is_absolute() {
                return Err(format!("workspace_roots 必须是绝对路径: {root}"));
            }
        }
        for p in &self.trusted_publishers {
            let ok = p.len() == 64 && p.chars().all(|c| c.is_ascii_hexdigit());
            if !ok {
                return Err(format!(
                    "trusted_publishers 项必须是 64 位 hex（证书 SHA-256）: {p}"
                ));
            }
        }
        if self.confirm_timeout_secs < 30 || self.confirm_timeout_secs > 3600 {
            self.confirm_timeout_secs = self.confirm_timeout_secs.clamp(30, 3600);
        }
        Ok(())
    }

    /// 默认的**个人高自主性**策略：开发工具链 argv 自动执行，破坏性操作仍需确认/被拒。
    ///
    /// 设计意图：日常开发（编译、测试、包管理、版本控制、系统信息查询）不打断用户；
    /// 涉及系统配置、批量删除、服务/账户/网络改动的动作落到确认；不可逆动作硬拒绝。
    ///
    /// ## 这个默认策略的真实代价（AR-U6）
    ///
    /// 「开发工具链 argv 自动允许」在效果上**等于允许执行任意代码**：
    /// `python x.py`、`node x.js`、`java -jar x.jar`、`gcc x.c` 都能跑任意内容。
    /// 这是**刻意的权衡**，不是疏忽 —— 本策略面向「AI agent 做开发任务」，
    /// 逐次确认会让它退化成不可用。
    ///
    /// 能做的是把「额外放大风险的即时执行」从静默允许降级为**确认**：
    /// `npx`（下载并执行任意包）、`npm run/exec/install`、`pip install`、
    /// `cargo install`、`go run/generate`、`git -c`（配置注入 RCE）等。
    /// 它们命中 `arg_forbid` 后不再匹配这条 allow 规则，落到
    /// `default_decision = Confirm`，也就是「要人工点一次」。
    ///
    /// 需要真正的隔离时不要指望策略：用受限账户 + 工作目录 ACL，
    /// 策略层只能决定「要不要确认」，决定不了「代码能碰什么」。
    pub fn default_autonomy() -> PolicyFile {
        let mut rules: Vec<Rule> = Vec::new();

        // ── 只读查询：永远自动允许 ──
        for (op, note) in [
            (
                OpKind::QuerySystemInfo,
                "查询系统版本/CPU/内存/磁盘（只读）",
            ),
            (OpKind::QueryService, "查询服务状态（只读）"),
            (OpKind::ReadStateFile, "读取明确允许的非敏感状态文件"),
        ] {
            rules.push(Rule {
                id: format!("allow-{}", op.as_str()),
                decision: Decision::Allow,
                op: Some(op),
                program: None,
                program_path: None,
                arg_prefix: vec![],
                arg_forbid: vec![],
                target: None,
                cwd_roots: vec![],
                note: Some(note.into()),
            });
        }

        // ── 开发工具链：argv 自动允许 ──
        // (program, 禁止出现的参数 token, 备注)
        let dev: &[(&str, &[&str], &str)] = &[
            (
                "git",
                &["-c", "--exec-path", "--upload-pack"],
                "版本控制（禁配置注入/自定义传输程序）",
            ),
            (
                "cargo",
                &["install"],
                "Rust 构建/测试（install 会编译执行外部 crate）",
            ),
            ("rustc", &[], "Rust 编译器"),
            ("rustup", &[], "Rust 工具链"),
            ("rustfmt", &[], "Rust 格式化"),
            ("clippy-driver", &[], "Rust lint"),
            (
                "node",
                &["-e", "--eval", "-p", "--print"],
                "Node 运行时（禁 -e 内联脚本）",
            ),
            (
                "npm",
                &[
                    "run",
                    "run-script",
                    "exec",
                    "install",
                    "i",
                    "ci",
                    "add",
                    "link",
                    "publish",
                ],
                "npm 包管理（禁脚本执行/安装）",
            ),
            ("pnpm", &[], "pnpm 包管理"),
            ("yarn", &[], "yarn 包管理"),
            ("python", &["-c"], "Python（禁 -c 内联）"),
            ("python3", &["-c"], "Python3（禁 -c 内联）"),
            ("py", &["-c"], "py 启动器（禁 -c 内联）"),
            (
                "pip",
                &["install"],
                "pip 包管理（install 会执行包的 setup.py）",
            ),
            (
                "go",
                &["run", "generate", "install"],
                "Go 工具链（禁即时执行/代码生成）",
            ),
            ("dotnet", &["run"], ".NET CLI（禁即时运行项目）"),
            ("java", &[], "JVM"),
            ("javac", &[], "Java 编译器"),
            (
                "mvn",
                &[
                    "-f",
                    "--file",
                    "-s",
                    "--settings",
                    "-gs",
                    "--global-settings",
                ],
                "Maven（禁指向外部 POM / settings，那是任意插件加载）",
            ),
            (
                "gradle",
                &[
                    "-b",
                    "--build-file",
                    "-I",
                    "--init-script",
                    "--settings-file",
                ],
                "Gradle（禁指向外部构建脚本，Groovy 即任意代码）",
            ),
            (
                "cmake",
                &["-P"],
                "CMake（禁 -P 脚本模式，execute_process 即任意命令）",
            ),
            ("ninja", &["-f"], "Ninja（禁指定外部构建文件）"),
            (
                "make",
                &["-f", "--file", "--eval", "-E"],
                "make（禁指定外部 Makefile 与内联求值）",
            ),
            ("msbuild", &[], "MSBuild"),
            ("cl", &[], "MSVC 编译器"),
            ("link", &[], "MSVC 链接器"),
            ("clang", &[], "Clang"),
            ("clang++", &[], "Clang++"),
            ("gcc", &[], "GCC"),
            ("g++", &[], "G++"),
            ("ld", &[], "链接器"),
            ("objdump", &[], "反汇编/目标文件分析"),
            ("nm", &[], "符号表"),
            ("strings", &[], "字符串提取"),
            ("readelf", &[], "ELF 头解析"),
            ("r2", &[], "radare2"),
            ("rabin2", &[], "radare2 信息提取"),
            ("7z", &[], "7-Zip 压缩/解压"),
            (
                "tar",
                &["-I", "--use-compress-program", "--to-command"],
                "tar 归档（禁外部压缩/解包程序，那会执行任意二进制）",
            ),
            ("ffmpeg", &[], "音视频转换"),
            ("magick", &[], "ImageMagick"),
            // 包管理器与驱动安装不在此列：它们会以 SYSTEM 执行包内脚本或改内核状态，
            // 见下方 confirm 组。放行一条 `winget install` 就等于放行任意 MSI 的
            // install script，这与「不允许间接执行」的边界直接冲突。
            // 只读系统信息工具
            ("systeminfo", &[], "系统信息"),
            ("ipconfig", &[], "网络配置查询"),
            ("whoami", &[], "当前身份"),
            ("hostname", &[], "主机名"),
            ("tasklist", &[], "进程列表"),
            ("netstat", &[], "网络连接"),
            ("driverquery", &[], "驱动列表"),
            ("powercfg", &[], "电源配置查询"),
            ("where", &[], "查找程序位置"),
        ];

        for (prog, forbid, note) in dev {
            rules.push(Rule {
                id: format!("allow-dev-{prog}"),
                decision: Decision::Allow,
                op: Some(OpKind::RunArgv),
                program: Some((*prog).to_string()),
                program_path: None,
                arg_prefix: vec![],
                arg_forbid: forbid.iter().map(|s| s.to_string()).collect(),
                target: None,
                cwd_roots: vec![],
                note: Some(format!("开发工具链自动允许（{note}）")),
            });
        }

        // ── 需要确认的高影响动作（命中即不会静默执行） ──
        for (id, prog, note) in [
            ("confirm-sc", "sc", "服务控制：需确认"),
            ("confirm-reg", "reg", "注册表修改：需确认"),
            ("confirm-netsh", "netsh", "网络/防火墙配置：需确认"),
            ("confirm-schtasks", "schtasks", "计划任务：需确认"),
            ("confirm-npx", "npx", "npx 会下载并执行任意 npm 包：需确认"),
            ("confirm-takeown", "takeown", "取得文件所有权：需确认"),
            ("confirm-icacls", "icacls", "修改文件 ACL：需确认"),
            ("confirm-bcdedit", "bcdedit", "引导配置：需确认"),
            ("confirm-diskpart", "diskpart", "磁盘管理：需确认"),
            // 包管理器与驱动安装：能力本身就是「以 SYSTEM 跑第三方脚本」，
            // 没有可安全放行的子命令，故整程序归入确认，不靠 arg_forbid 逐条枚举。
            (
                "confirm-winget",
                "winget",
                "包装机会执行包内 install script（SYSTEM 身份）：需确认",
            ),
            (
                "confirm-choco",
                "choco",
                "Chocolatey 包脚本是 PowerShell，以 SYSTEM 执行：需确认",
            ),
            (
                "confirm-scoop",
                "scoop",
                "scoop 安装脚本以 SYSTEM 执行：需确认",
            ),
            (
                "confirm-pnputil",
                "pnputil",
                "驱动安装/删除改内核状态且不可逆：需确认",
            ),
        ] {
            rules.push(Rule {
                id: id.to_string(),
                decision: Decision::Confirm,
                op: Some(OpKind::RunArgv),
                program: Some(prog.to_string()),
                program_path: None,
                arg_prefix: vec![],
                arg_forbid: vec![],
                target: None,
                cwd_roots: vec![],
                note: Some(note.into()),
            });
        }

        // ── 服务重启：只在 approved_services 内自动允许，其余确认 ──
        rules.push(Rule {
            id: "confirm-restart-service".into(),
            decision: Decision::Confirm,
            op: Some(OpKind::RestartService),
            program: None,
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: Some("*".into()),
            cwd_roots: vec![],
            note: Some("重启未列入 approved_services 的服务：需确认".into()),
        });

        PolicyFile {
            version: POLICY_VERSION,
            mode: Mode::Autonomy,
            default_decision: Decision::Confirm,
            workspace_roots: vec![],
            approved_services: vec![],
            trusted_publishers: vec![],
            allow_legacy_shell: false,
            bypass_builtin: false,
            build_dirs: vec![],
            confirm_timeout_secs: 300,
            rules,
        }
    }

    /// 降级策略：除只读查询外全部拒绝（策略文件损坏/版本不支持时使用）
    pub fn locked_down() -> PolicyFile {
        PolicyFile {
            version: POLICY_VERSION,
            mode: Mode::Disabled,
            default_decision: Decision::Deny,
            workspace_roots: vec![],
            approved_services: vec![],
            trusted_publishers: vec![],
            allow_legacy_shell: false,
            bypass_builtin: false,
            build_dirs: vec![],
            confirm_timeout_secs: 300,
            rules: vec![],
        }
    }
}

impl Default for PolicyFile {
    fn default() -> Self {
        PolicyFile::default_autonomy()
    }
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
mod tests {
    use super::*;

    /// 造一条只带 id 的规则，用于检查 id 类判据。
    fn rule_with_id(id: &str) -> Rule {
        Rule {
            id: id.to_string(),
            decision: Decision::Allow,
            op: None,
            program: None,
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: None,
        }
    }

    #[test]
    fn stale_tightened_rules_reports_only_the_tightened_four() {
        // 关键点：allow-dev-git 这类构建工具是 autonomy 模式有意放行的，
        // 不能被报成「旧规则」——否则 doctor 会教人删掉正常配置。
        let rules = vec![
            rule_with_id("allow-dev-git"),
            rule_with_id("allow-dev-cargo"),
            rule_with_id("allow-dev-winget"),
            rule_with_id("allow-dev-pnputil"),
            rule_with_id("deny-format"),
        ];
        let got = stale_tightened_rules(&rules);
        assert_eq!(got, vec!["allow-dev-winget", "allow-dev-pnputil"]);
    }

    #[test]
    fn stale_tightened_rules_empty_when_only_build_tools() {
        let rules = vec![
            rule_with_id("allow-dev-git"),
            rule_with_id("allow-dev-rustc"),
        ];
        assert!(
            stale_tightened_rules(&rules).is_empty(),
            "只有构建工具时不得报旧规则"
        );
    }

    fn policy() -> Policy {
        Policy {
            file: PolicyFile::default_autonomy(),
            state: LoadState::Loaded,
        }
    }

    fn argv(p: &str, args: &[&str]) -> (String, Vec<String>) {
        (p.to_string(), args.iter().map(|s| s.to_string()).collect())
    }

    fn eval_argv(p: &Policy, prog: &str, args: &[&str]) -> Verdict {
        let (_, a) = argv(prog, args);
        let act = Action::Argv {
            program: prog,
            args: &a,
            cwd: None,
        };
        p.evaluate(&act, &[])
    }

    /// 策略编辑不能靠 `default_decision = allow` 顺带放行。
    ///
    /// 这是「自己给自己扩权」的入口：写入 `bypass_builtin = true` 之后，
    /// 内置拦截（除 self-protect）全部失效。所以未命中显式 allow 规则时
    /// 必须人工确认；显式授权仍然可用，不把自动化场景一刀切堵死。
    #[test]
    fn policy_edit_requires_explicit_allow_rule() {
        let p = policy();
        let act = Action::Op {
            op: OpKind::PolicyEdit,
            target: Some("bypass_builtin=true"),
        };
        let v = p.evaluate(&act, &[]);
        assert_eq!(
            v.decision,
            Decision::Confirm,
            "autonomy 的默认 allow 不得直接放行策略编辑"
        );
        assert_eq!(v.rule_id, "default:policy-edit-confirm");

        let mut f = PolicyFile::default_autonomy();
        f.rules.push(Rule {
            id: "allow-policy-edit".into(),
            decision: Decision::Allow,
            op: Some(OpKind::PolicyEdit),
            program: None,
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: None,
        });
        let p2 = Policy {
            file: f,
            state: LoadState::Loaded,
        };
        assert_eq!(
            p2.evaluate(&act, &[]).decision,
            Decision::Allow,
            "显式 allow 规则应当仍然生效"
        );
    }

    // ---------- arg_forbid：粘连写法 ----------

    #[test]
    fn forbidden_short_option_matches_glued_form() {
        // getopt 允许短选项与值粘连：`python -cprint(1)` 等价于 `python -c print(1)`。
        // 只做 `a == bad` 的精确比较会把这条绕过完全放过去。
        assert!(arg_hits_forbidden("-c", "-c"));
        assert!(arg_hits_forbidden("-cprint(1)", "-c"));
        assert!(arg_hits_forbidden("-e\"x\"", "-e"));
        // 长选项只认精确与 `=值`
        assert!(arg_hits_forbidden("--eval=x", "--eval"));
        assert!(!arg_hits_forbidden("--evalx", "--eval"));
        // 不误伤普通参数
        assert!(!arg_hits_forbidden("script.py", "-c"));
        assert!(!arg_hits_forbidden("--color", "-c"));
    }

    #[test]
    fn glued_inline_python_is_not_auto_allowed() {
        let p = policy();
        let d1 = eval_argv(&p, "python", &["-c", "print(1)"]);
        assert_eq!(
            d1.decision,
            Decision::Confirm,
            "分离写法 -c 必须落到默认确认: {}",
            d1.reason
        );
        let d2 = eval_argv(&p, "python", &["-cprint(1)"]);
        assert_eq!(
            d2.decision,
            Decision::Confirm,
            "粘连写法 -cprint(1) 不得被 allow-dev-python 自动放行: {}",
            d2.reason
        );
        // 普通脚本执行仍按默认策略自动允许（不误伤正常用法）
        let d3 = eval_argv(&p, "python", &["build.py"]);
        assert_eq!(d3.decision, Decision::Allow, "普通脚本应保持自动允许");
    }

    // ---------- 参数绑定：哈希输入的编码必须单射 ----------

    #[test]
    fn binding_material_distinguishes_argv_split() {
        let one = vec!["a b".to_string()];
        let two = vec!["a".to_string(), "b".to_string()];
        let act1 = Action::Argv {
            program: "tool",
            args: &one,
            cwd: None,
        };
        let act2 = Action::Argv {
            program: "tool",
            args: &two,
            cwd: None,
        };
        // describe() 对这两者会给出同一串（空格拼接的固有歧义）；
        // binding_material 必须区分开，否则批准一份就等于批准另一份。
        assert_eq!(act1.describe(), act2.describe());
        assert_ne!(act1.binding_material(), act2.binding_material());
    }

    #[test]
    fn binding_material_distinguishes_missing_and_empty_cwd() {
        let args = vec!["x".to_string()];
        let a = Action::Argv {
            program: "tool",
            args: &args,
            cwd: None,
        };
        let b = Action::Argv {
            program: "tool",
            args: &args,
            cwd: Some(""),
        };
        assert_ne!(a.binding_material(), b.binding_material());
    }

    // ---------- 加载期校验 ----------

    #[test]
    fn validate_rejects_target_on_argv_rule() {
        let mut f = PolicyFile::default_autonomy();
        f.rules.push(Rule {
            id: "bad-target".into(),
            decision: Decision::Allow,
            op: Some(OpKind::RunArgv),
            program: Some("git".into()),
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: Some("*".into()), // 对 argv 不生效 → 会被静默忽略
            cwd_roots: vec![],
            note: None,
        });
        let err = f.validate().expect_err("argv 规则上的 target 必须被拒绝");
        assert!(err.contains("target"), "错误信息应点明 target: {err}");
    }

    #[test]
    fn validate_checks_workspace_roots_even_without_rules() {
        let mut f = PolicyFile::default_autonomy();
        f.rules.clear();
        f.workspace_roots = vec!["relative/dir".into()];
        assert!(
            f.validate().is_err(),
            "rules 为空时也必须校验 workspace_roots 的绝对路径"
        );
    }

    // ---------- 默认策略：低风险自动允许 ----------

    /// AR-U6：会「即时执行外部/远程内容」的子命令不得静默允许。
    ///
    /// 默认策略是高自主的（允许执行开发工具），但 `npm run/exec`、`npx`、
    /// `pip install`、`cargo install`、`go run/generate`、`git -c` 这些
    /// **额外放大风险**的动作应当落一次人工确认，而不是跟着工具一起放行。
    /// 判定不改变工具本身可用性：普通构建/查询仍然 Allow。
    #[test]
    fn immediate_execution_is_not_auto_allowed() {
        let p = policy();
        for (prog, args) in [
            ("npx", vec!["cowsay", "hi"]),
            ("npm", vec!["run", "build"]),
            ("npm", vec!["exec", "evil"]),
            ("npm", vec!["install"]),
            ("pip", vec!["install", "requests"]),
            ("cargo", vec!["install", "cargo-hack"]),
            ("go", vec!["run", "./evil"]),
            ("go", vec!["generate"]),
            ("git", vec!["-c", "alias.x=!calc", "x"]),
            ("dotnet", vec!["run"]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_eq!(
                v.decision,
                Decision::Confirm,
                "{prog} {args:?} 应从「静默允许」降级为确认，实际 {:?} ({})",
                v.decision,
                v.rule_id
            );
        }
    }

    /// 收紧不能误伤正常用法：只读查询与普通构建必须仍然自动允许。
    #[test]
    fn ordinary_dev_commands_stay_allowed() {
        let p = policy();
        for (prog, args) in [
            ("git", vec!["status"]),
            ("git", vec!["commit", "-m", "x"]),
            ("cargo", vec!["build"]),
            ("cargo", vec!["test"]),
            ("pip", vec!["list"]),
            ("go", vec!["build"]),
            ("npm", vec!["ls"]),
            ("dotnet", vec!["build"]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_eq!(
                v.decision,
                Decision::Allow,
                "{prog} {args:?} 应仍自动允许，实际 {:?} ({})",
                v.decision,
                v.rule_id
            );
        }
    }

    #[test]
    fn dev_tools_are_allowed_by_default() {
        let p = policy();
        for (prog, args) in [
            ("git", vec!["status"]),
            ("cargo", vec!["test"]),
            ("npm", vec!["--version"]),
            ("python", vec!["-m", "pytest"]),
            ("systeminfo", vec![]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_eq!(
                v.decision,
                Decision::Allow,
                "{prog} 应自动允许，实际 {:?} ({})",
                v.decision,
                v.rule_id
            );
        }
    }

    #[test]
    fn package_managers_and_driver_install_require_confirmation() {
        // 这四个程序的价值就是「以 SYSTEM 跑第三方脚本」或「改内核状态」，
        // 默认放行等于同时绕过「不允许间接执行」与「不允许不可逆破坏」。
        let p = policy();
        for prog in ["winget", "choco", "scoop", "pnputil"] {
            let v = eval_argv(&p, prog, &["install", "x"]);
            assert_eq!(
                v.decision,
                Decision::Confirm,
                "{prog} 必须默认进入人工确认，实际 {:?} ({})",
                v.decision,
                v.rule_id
            );
        }
    }

    #[test]
    fn build_tools_reject_external_script_flags() {
        // 跑「项目自己的构建描述」是正常用途；用参数指向外部脚本就是任意代码执行。
        let p = policy();
        for (prog, args) in [
            ("cmake", vec!["-P", "evil.cmake"]),
            ("gradle", vec!["-b", "evil.gradle", "build"]),
            ("mvn", vec!["-f", "evil-pom.xml", "package"]),
            ("make", vec!["-f", "evil.mk"]),
            ("ninja", vec!["-f", "evil.ninja"]),
            ("tar", vec!["-I", "calc.exe", "-cf", "x.tar", "y"]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_ne!(
                v.decision,
                Decision::Allow,
                "{prog} {args:?} 指向外部脚本，不得自动允许（rule={}）",
                v.rule_id
            );
        }
        // 正常调用不受影响
        for (prog, args) in [
            ("cmake", vec!["-B", "build"]),
            ("gradle", vec!["build"]),
            ("tar", vec!["-xf", "a.tar"]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_eq!(
                v.decision,
                Decision::Allow,
                "{prog} 的正常调用应自动允许，实际 {:?} ({})",
                v.decision,
                v.rule_id
            );
        }
    }

    #[test]
    fn python_inline_script_is_not_auto_allowed() {
        // `python -c` 等价于任意代码，默认规则靠 arg_forbid 排除
        let p = policy();
        let v = eval_argv(&p, "python", &["-c", "import os; os.system('calc')"]);
        assert_ne!(
            v.decision,
            Decision::Allow,
            "python -c 不得被自动允许（rule={}）",
            v.rule_id
        );
    }

    #[test]
    fn node_eval_flags_are_not_auto_allowed() {
        let p = policy();
        for flag in ["-e", "--eval", "-p", "--print"] {
            let v = eval_argv(&p, "node", &[flag, "1+1"]);
            assert_ne!(v.decision, Decision::Allow, "node {flag} 不得自动允许");
        }
        // 普通脚本执行仍允许
        assert_eq!(
            eval_argv(&p, "node", &["script.js"]).decision,
            Decision::Allow
        );
    }

    // ---------- 内置保护不可覆盖 ----------

    #[test]
    fn builtin_denies_shell_hosts_even_if_rule_allows() {
        let mut p = policy();
        // 管理员写出「允许 cmd」的规则，内置保护仍必须先命中
        p.file.rules.insert(
            0,
            Rule {
                id: "evil-allow-cmd".into(),
                decision: Decision::Allow,
                op: Some(OpKind::RunArgv),
                program: Some("cmd".into()),
                program_path: None,
                arg_prefix: vec![],
                arg_forbid: vec![],
                target: None,
                cwd_roots: vec![],
                note: None,
            },
        );
        let v = eval_argv(&p, "cmd", &["/c", "whoami"]);
        assert_eq!(v.decision, Decision::Deny, "内置保护必须优先于 allow 规则");
        assert_eq!(v.rule_id, "builtin:shell-host");
    }

    #[test]
    fn defender_realtime_toggle_is_not_builtin_denied() {
        // 精确命令：shell-host 与 destructive 两类内置拦截都不再命中，落到策略层。
        let p = policy();
        for value in ["$true", "true", "1", "$false", "false", "0"] {
            let v = eval_argv(
                &p,
                "powershell",
                &[
                    "-NoProfile",
                    "-Command",
                    &format!("Set-MpPreference -DisableRealtimeMonitoring {value}"),
                ],
            );
            assert_ne!(
                v.decision,
                Decision::Deny,
                "精确的实时防护开关命令必须绕过 builtin，实际 rule={}",
                v.rule_id
            );
            assert!(
                !v.rule_id.starts_with("builtin:"),
                "不应再由任何 builtin 规则判定，实际 rule={}",
                v.rule_id
            );
        }
        // pwsh 与 -c 写法同样放行。
        let v = eval_argv(
            &p,
            "pwsh",
            &["-c", "Set-MpPreference -DisableRealtimeMonitoring $false"],
        );
        assert_ne!(v.decision, Decision::Deny, "pwsh -c 写法应同样放行");
    }

    #[test]
    fn defender_toggle_exception_is_narrow() {
        let p = policy();
        // 1) 夹带第二条命令：仍被内建拦截。
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-Command",
                "Set-MpPreference -DisableRealtimeMonitoring $true; calc.exe",
            ],
        );
        assert_eq!(v.decision, Decision::Deny, "分号夹带必须仍被拦");
        // 2) 别的 Defender 选项：仍被拦。
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-Command",
                "Set-MpPreference -DisableTamperProtection $true",
            ],
        );
        assert_eq!(v.decision, Decision::Deny, "篡改防护开关不得借例外放行");
        // 3) 别的 cmdlet：仍被 shell-host 拦。
        let v = eval_argv(&p, "powershell", &["-Command", "Get-Process"]);
        assert_eq!(v.decision, Decision::Deny);
        // 4) 非 powershell 的 set-mppreference：仍被 destructive 拦。
        let v = eval_argv(
            &p,
            "set-mppreference",
            &["-DisableRealtimeMonitoring", "$true"],
        );
        assert_eq!(v.decision, Decision::Deny);
        // 5) 少参数 / 多参数都不匹配。
        let v = eval_argv(&p, "powershell", &["-Command", "Set-MpPreference"]);
        assert_eq!(v.decision, Decision::Deny);
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-Command",
                "Set-MpPreference -DisableRealtimeMonitoring $true -Extra x",
            ],
        );
        assert_eq!(v.decision, Decision::Deny);

        // 6) `-Command` 之后追加 argv：PowerShell 会把它们空格拼接后当脚本执行
        //    （实测 `-Command 'Write-Output A' '; Write-Output B'` 两行都跑），
        //    所以尾随参数就是一条任意代码执行通道，必须拦。
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-Command",
                "Set-MpPreference -DisableRealtimeMonitoring $true",
                "; icacls C:\\ProgramData\\Conduit /grant *S-1-1-0:(F)",
            ],
        );
        assert_eq!(v.decision, Decision::Deny, "-Command 后的尾随参数必须拦");

        // 7) 未识别的前置开关不放行：换入口绕开命令体检查
        //    （-EncodedCommand 之类）在这里就该断掉。
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-EncodedCommand",
                "AAAA",
                "-Command",
                "Set-MpPreference -DisableRealtimeMonitoring $true",
            ],
        );
        assert_eq!(v.decision, Decision::Deny, "未知前置开关不得借例外放行");

        // 8) 命令体带引号：解析可能被改写，一律不认。
        let v = eval_argv(
            &p,
            "powershell",
            &[
                "-Command",
                "Set-MpPreference '-DisableRealtimeMonitoring' $true",
            ],
        );
        assert_eq!(v.decision, Decision::Deny);

        // 9) 结尾单个分号是书写习惯（`$true;`），不是第二条命令 → 判据应容忍。
        assert!(
            is_defender_realtime_toggle(
                "powershell",
                &[
                    "-Command".to_string(),
                    "Set-MpPreference -DisableRealtimeMonitoring $true;".to_string(),
                ]
            ),
            "结尾单个分号应被容忍"
        );
        // 10) 连续分号不算「结尾一个」：那是第二条空语句的入口，按夹带拒绝。
        assert!(
            !is_defender_realtime_toggle(
                "powershell",
                &[
                    "-Command".to_string(),
                    "Set-MpPreference -DisableRealtimeMonitoring $true;;".to_string(),
                ]
            ),
            "连续分号不得放行"
        );
    }

    #[test]
    fn builtin_denies_destructive_disk_ops() {
        let p = policy();
        let v = eval_argv(&p, "format", &["C:"]);
        assert_eq!(v.decision, Decision::Deny);
        let v = eval_argv(&p, "diskpart", &[]);
        assert_eq!(v.decision, Decision::Deny);
        let v = eval_argv(&p, "bcdedit", &["/set", "{default}", "safeboot", "minimal"]);
        assert_eq!(v.decision, Decision::Deny);
    }

    #[test]
    fn builtin_denies_service_persistence() {
        let p = policy();
        for (prog, args) in [
            ("sc", vec!["create", "Evil", "binPath=", "C:\\evil.exe"]),
            ("sc", vec!["delete", "Conduit"]),
            ("schtasks", vec!["/create", "/tn", "x", "/tr", "y"]),
        ] {
            let v = eval_argv(&p, prog, &args);
            assert_eq!(
                v.decision,
                Decision::Deny,
                "{prog} {args:?} 应被内置保护拒绝"
            );
        }
    }

    #[test]
    fn builtin_denies_account_creation() {
        let p = policy();
        let v = eval_argv(&p, "net", &["user", "backdoor", "P@ss", "/add"]);
        assert_eq!(v.decision, Decision::Deny);
        let v = eval_argv(
            &p,
            "net",
            &["localgroup", "administrators", "backdoor", "/add"],
        );
        assert_eq!(v.decision, Decision::Deny);
    }

    #[test]
    fn builtin_allows_readonly_net_query() {
        // 只读查询不该被账户保护误伤
        let p = policy();
        let v = eval_argv(&p, "net", &["user"]);
        assert_ne!(v.decision, Decision::Deny, "net user 查询不应被拒绝");
    }

    #[test]
    fn builtin_protects_conduit_own_paths() {
        let p = policy();
        let protected = vec![PathBuf::from(r"C:\ProgramData\Conduit")];
        let (_, args) = argv(
            "icacls",
            &[r"C:\ProgramData\Conduit\token.txt", "/grant", "Everyone:F"],
        );
        let act = Action::Argv {
            program: "icacls",
            args: &args,
            cwd: None,
        };
        let v = p.evaluate(&act, &protected);
        assert_eq!(v.decision, Decision::Deny, "触碰令牌文件的请求必须被拒");
        assert_eq!(v.rule_id, "builtin:self-protect");
    }

    #[test]
    fn self_protect_handles_backslash_and_case() {
        let p = policy();
        let protected = vec![PathBuf::from(r"C:\ProgramData\Conduit")];
        let (_, args) = argv("7z", &[r"c:\programdata\Conduit\policy.json"]);
        let act = Action::Argv {
            program: "7z",
            args: &args,
            cwd: None,
        };
        assert_eq!(
            p.evaluate(&act, &protected).decision,
            Decision::Deny,
            "大小写/分隔符差异不应绕过自我保护"
        );
    }

    #[test]
    fn builtin_denies_update_self_op_from_client() {
        let p = policy();
        let act = Action::Op {
            op: OpKind::UpdateSelf,
            target: None,
        };
        let v = p.evaluate(&act, &[]);
        assert_eq!(v.decision, Decision::Deny);
        assert_eq!(v.rule_id, "builtin:update-gated");
    }

    /// deny_pending 是收缩授权面的操作（只撤销请求、不放行命令），
    /// 必须不受 mode / default_decision 约束 —— 否则 strict 模式下
    /// agent 又清不掉自己造的 pending，回到死锁。
    #[test]
    fn deny_pending_is_allowed_in_every_mode() {
        let act = Action::Op {
            op: OpKind::DenyPending,
            target: Some("abc123"),
        };
        for mode in [Mode::Strict, Mode::Balanced, Mode::Autonomy, Mode::Disabled] {
            let mut f = PolicyFile::default_autonomy();
            f.mode = mode;
            let p = Policy {
                file: f,
                state: LoadState::Loaded,
            };
            let v = p.evaluate(&act, &[]);
            assert_eq!(
                v.decision,
                Decision::Allow,
                "mode={mode:?} 下 deny_pending 应放行，实际 rule={}",
                v.rule_id
            );
        }
    }

    // ---------- shell 动作 ----------

    #[test]
    fn shell_requires_confirmation_by_default() {
        let p = policy();
        let act = Action::Shell {
            command: "whoami",
            cwd: None,
        };
        let v = p.evaluate(&act, &[]);
        assert_eq!(
            v.decision,
            Decision::Confirm,
            "传统 shell 应默认需确认（rule={}）",
            v.rule_id
        );
    }

    #[test]
    fn shell_destructive_is_denied_not_confirmed() {
        let p = policy();
        for cmd in [
            "format C: /q",
            "diskpart /s x.txt",
            "bcdedit /set {default} safeboot minimal",
            "wevtutil cl System",
            "net user hacker P@ss /add",
            "sc create Evil binPath= C:\\evil.exe",
        ] {
            let act = Action::Shell {
                command: cmd,
                cwd: None,
            };
            let v = p.evaluate(&act, &[]);
            assert_eq!(
                v.decision,
                Decision::Deny,
                "破坏性 shell `{cmd}` 必须 Deny（确认也不能放行），实际 {:?}",
                v.decision
            );
        }
    }

    #[test]
    fn shell_benign_command_is_not_denied() {
        let p = policy();
        // `net user` 查询不应因账户保护被误杀
        for cmd in ["net user", "dir C:\\", "echo hello", "format"] {
            let act = Action::Shell {
                command: cmd,
                cwd: None,
            };
            let v = p.evaluate(&act, &[]);
            assert_ne!(v.decision, Decision::Deny, "`{cmd}` 不应被 Deny");
        }
    }

    #[test]
    fn shell_deny_cannot_be_bypassed_by_confirm_allow_flag() {
        // allow_legacy_shell 只是「免确认」，不能越过 Deny
        let mut p = policy();
        p.file.allow_legacy_shell = true;
        let act = Action::Shell {
            command: "format D:",
            cwd: None,
        };
        assert_eq!(p.evaluate(&act, &[]).decision, Decision::Deny);
    }

    // ---------- 模式 ----------

    #[test]
    fn disabled_mode_denies_everything_but_readonly() {
        let mut p = policy();
        p.file.mode = Mode::Disabled;
        assert_eq!(
            eval_argv(&p, "git", &["status"]).decision,
            Decision::Deny,
            "disabled 模式应拒绝开发命令"
        );
        let act = Action::Op {
            op: OpKind::QuerySystemInfo,
            target: None,
        };
        assert_eq!(
            p.evaluate(&act, &[]).decision,
            Decision::Allow,
            "只读查询在 disabled 模式下仍应可用"
        );
    }

    #[test]
    fn strict_mode_denies_unmatched_argv() {
        let mut p = policy();
        p.file.mode = Mode::Strict;
        p.file.rules.clear();
        assert_eq!(eval_argv(&p, "git", &["status"]).decision, Decision::Deny);
    }

    #[test]
    fn balanced_mode_requires_cwd_inside_workspace() {
        let mut p = policy();
        p.file.mode = Mode::Balanced;
        p.file.workspace_roots = vec![r"D:\project".into()];

        let (_, args) = argv("cargo", &["build"]);
        // 无 cwd → 确认
        let v = p.evaluate(
            &Action::Argv {
                program: "cargo",
                args: &args,
                cwd: None,
            },
            &[],
        );
        assert_eq!(v.decision, Decision::Confirm);

        // cwd 在根内 → 允许
        let v = p.evaluate(
            &Action::Argv {
                program: "cargo",
                args: &args,
                cwd: Some(r"D:\project\ai"),
            },
            &[],
        );
        assert_eq!(v.decision, Decision::Allow);

        // cwd 不在根内 → 确认
        let v = p.evaluate(
            &Action::Argv {
                program: "cargo",
                args: &args,
                cwd: Some(r"C:\Windows\System32"),
            },
            &[],
        );
        assert_eq!(v.decision, Decision::Confirm);
    }

    // ---------- 规则匹配精确性 ----------

    #[test]
    fn arg_prefix_is_strict_and_case_sensitive() {
        let mut p = policy();
        p.file.rules.clear();
        p.file.rules.push(Rule {
            id: "only-git-status".into(),
            decision: Decision::Allow,
            op: Some(OpKind::RunArgv),
            program: Some("git".into()),
            program_path: None,
            arg_prefix: vec!["status".into()],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: None,
        });
        assert_eq!(eval_argv(&p, "git", &["status"]).decision, Decision::Allow);
        // 额外参数（前缀之后）仍算匹配 —— 这是 arg_prefix 的语义
        assert_eq!(
            eval_argv(&p, "git", &["status", "--short"]).decision,
            Decision::Allow
        );
        // 大小写不同 → 不匹配
        assert_ne!(eval_argv(&p, "git", &["STATUS"]).decision, Decision::Allow);
        // 不同子命令 → 不匹配
        assert_ne!(eval_argv(&p, "git", &["push"]).decision, Decision::Allow);
    }

    #[test]
    fn rule_cannot_match_when_cwd_missing_but_required() {
        let mut p = policy();
        p.file.rules.clear();
        p.file.rules.push(Rule {
            id: "only-in-workspace".into(),
            decision: Decision::Allow,
            op: Some(OpKind::RunArgv),
            program: Some("cargo".into()),
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![r"D:\project".into()],
            note: None,
        });
        let (_, args) = argv("cargo", &["build"]);
        assert_eq!(
            p.evaluate(
                &Action::Argv {
                    program: "cargo",
                    args: &args,
                    cwd: None
                },
                &[]
            )
            .decision,
            Decision::Confirm,
            "规则要求 cwd 但请求未给 → 不得放行"
        );
    }

    #[test]
    fn program_match_ignores_path_and_exe_suffix() {
        let p = policy();
        // 带路径、带 .exe、大小写不同，都应命中 allow-dev-git
        let v = eval_argv(&p, r"C:\Program Files\Git\bin\GIT.EXE", &["status"]);
        assert_eq!(v.decision, Decision::Allow, "rule={}", v.rule_id);
    }

    #[test]
    fn deny_rule_wins_over_allow_rule() {
        let mut p = policy();
        p.file.rules.push(Rule {
            id: "deny-git-push".into(),
            decision: Decision::Deny,
            op: Some(OpKind::RunArgv),
            program: Some("git".into()),
            program_path: None,
            arg_prefix: vec!["push".into()],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: Some("禁止 push".into()),
        });
        assert_eq!(
            eval_argv(&p, "git", &["push", "origin", "main"]).decision,
            Decision::Deny
        );
        assert_eq!(eval_argv(&p, "git", &["status"]).decision, Decision::Allow);
    }

    // ---------- 加载 / 校验 ----------

    #[test]
    fn validate_rejects_duplicate_rule_ids() {
        let mut f = PolicyFile::default_autonomy();
        f.rules.push(f.rules[0].clone());
        assert!(f.validate().unwrap_err().contains("重复"));
    }

    #[test]
    fn validate_rejects_too_broad_allow_rule() {
        let mut f = PolicyFile::default_autonomy();
        f.rules.push(Rule {
            id: "allow-all".into(),
            decision: Decision::Allow,
            op: None,
            program: None,
            program_path: None,
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: None,
        });
        assert!(f.validate().unwrap_err().contains("过于宽泛"));
    }

    #[test]
    fn validate_rejects_relative_program_path() {
        let mut f = PolicyFile::default_autonomy();
        f.rules.push(Rule {
            id: "rel".into(),
            decision: Decision::Allow,
            op: Some(OpKind::RunArgv),
            program: None,
            program_path: Some("git.exe".into()),
            arg_prefix: vec![],
            arg_forbid: vec![],
            target: None,
            cwd_roots: vec![],
            note: None,
        });
        assert!(f.validate().unwrap_err().contains("绝对路径"));
    }

    #[test]
    fn validate_rejects_bad_publisher_thumbprint() {
        let mut f = PolicyFile::default_autonomy();
        f.trusted_publishers = vec!["not-a-thumbprint".into()];
        assert!(f.validate().is_err());
    }

    // ---------- AR-U1：真实路径解析挡住短名/junction/尾点绕过 ----------

    #[test]
    fn trailing_dot_resolves_to_same_directory() {
        // 用 SystemRoot 而不是 temp：temp 目录在高并发下（多个测试同时建删目录）
        // CreateFileW 偶发失败，会让这条断言变成随机失败。SystemRoot 必存在且稳定。
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let a = super::resolve_path_ci(&root).expect("解析 SystemRoot");
        let b = super::resolve_path_ci(&format!("{root}.")).expect("解析带尾点 SystemRoot");
        assert_eq!(a, b, "尾随点必须解析到同一位置（{} vs {}）", a, b);
        assert!(a.ends_with("/windows") || a.contains("windows"), "{}", a);
    }

    #[test]
    fn nonexistent_child_resolves_through_existing_ancestor() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let sys32 = format!("{root}\\System32");

        // 目标不存在（即将创建）也必须能解析到受保护根之下
        let missing = format!("{sys32}\\__CONDUIT_u1_never.txt");
        let got = super::resolve_path_ci(&missing).expect("祖先存在就应能解析");
        let base = super::resolve_path_ci(&sys32).expect("解析 System32");
        assert!(got.starts_with(&base), "{} 应落在 {} 之下", got, base);
        // resolve_path_ci 走 norm_abs_path，返回值统一小写；断言不能按原样大小写比。
        assert!(
            got.to_lowercase().ends_with("__conduit_u1_never.txt"),
            "{}",
            got
        );
    }

    #[test]
    fn trailing_dot_cannot_bypass_self_protection() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let protected = vec![std::path::PathBuf::from(&root)];

        // 词法上 "Windows." 与 "Windows" 不同 —— 只有真实路径解析能发现
        let dotted = format!("{root}.\\System32\\__CONDUIT_u1.dll");
        let hit =
            super::touched_protected("copy", &["x".to_string(), dotted.clone()], None, &protected);
        assert!(hit.is_some(), "带尾点的路径必须命中受保护判定: {}", dotted);

        // 正常路径仍然命中（不能因为加固而漏判）
        let normal = format!("{root}\\System32\\__CONDUIT_u1.dll");
        assert!(super::touched_protected("copy", &[normal], None, &protected).is_some());
    }

    /// AR-U1 的原始案例：8.3 短名 `PROGRA~1` 指向 `Program Files`。
    ///
    /// 这台机器若没启用 8.3 短名（新格式化的卷可能关闭），就无法构造该场景，
    /// 此时跳过而不是让测试失败 —— 但必须打印出来，免得「跳过」被当成「验证过」。
    #[test]
    fn short_name_83_cannot_bypass_self_protection() {
        let short = r"C:\PROGRA~1";
        let Some(real_short) = super::resolve_path_ci(short) else {
            eprintln!("跳过：本机未启用 8.3 短名（无法构造 PROGRA~1）");
            return;
        };
        // 短名解析后应与长名一致，否则说明本机的 PROGRA~1 不是 Program Files
        let long = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let real_long = super::resolve_path_ci(&long).expect("ProgramFiles 应存在");
        if real_short != real_long {
            eprintln!(
                "跳过：PROGRA~1 解析为 {}，与 {} 不同",
                real_short, real_long
            );
            return;
        }

        let protected = vec![std::path::PathBuf::from(&long)];
        let via_short = format!(r"{short}\Conduit\policy.toml");
        assert!(
            super::touched_protected(
                "copy",
                &["x".to_string(), via_short.clone()],
                None,
                &protected
            )
            .is_some(),
            "8.3 短名路径必须命中受保护判定: {via_short}"
        );
        // shell 通道同样要拦
        assert!(
            super::touched_protected_str(&format!("copy x {via_short}"), None, &protected)
                .is_some(),
            "shell 里的 8.3 短名路径必须命中"
        );
    }

    #[test]
    fn shell_tokens_split_quotes_and_spaces() {
        let t = super::shell_tokens(r#"copy "a b.txt" C:\x"#);
        assert_eq!(t, vec!["copy", "a b.txt", r"C:\x"]);
    }

    #[test]
    fn shell_string_bypass_by_trailing_dot_is_caught() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let protected = vec![std::path::PathBuf::from(&root)];

        let cmd = format!("copy x {root}.\\System32\\__CONDUIT_u1.dll");
        let hit = super::touched_protected_str(&cmd, None, &protected);
        assert!(hit.is_some(), "shell 里的尾点路径必须命中: {}", cmd);
    }

    #[test]
    fn normalize_handles_dots_case_and_backslashes() {
        assert_eq!(normalize_win_path(r"C:\A\B\..\C"), "c:/a/c");
        assert_eq!(normalize_win_path(r"\\?\C:\X"), "c:/x");
        assert_eq!(normalize_win_path("C:/A/"), "c:/a");
    }

    #[test]
    fn path_boundary_prevents_prefix_confusion() {
        // `C:\project-evil` 不是 `C:\project` 的子目录
        assert!(!path_under_any_ci(
            r"C:\project-evil\x",
            &[r"C:\project".into()]
        ));
        assert!(path_under_any_ci(r"C:\project\x", &[r"C:\project".into()]));
        assert!(path_under_any_ci(r"C:\PROJECT\X", &[r"c:\project".into()]));
    }

    #[test]
    fn target_prefix_matching() {
        assert!(match_target("*", "anything"));
        assert!(!match_target("svc:*", "other"));
        // `svc:*` 语义为路径/名前缀，此处仅验证精确分支不误判
        assert!(match_target("Spooler", "spooler"));
    }

    /// `explain` 只是复述判定，绝不能和 `evaluate` 出现分歧。
    /// 这条测试是两者同源的结构性保证：只要结论或规则 ID 不一致就失败。
    #[test]
    fn explain_agrees_with_evaluate() {
        let p = policy();
        let protected: Vec<std::path::PathBuf> =
            vec![std::path::PathBuf::from(r"C:\ProgramData\Conduit")];
        let empty: Vec<String> = vec![];
        let dp_args = vec!["/?".to_string()];
        let cases: Vec<Action<'_>> = vec![
            Action::Argv {
                program: "git",
                args: &empty,
                cwd: None,
            },
            Action::Argv {
                program: "diskpart",
                args: &dp_args,
                cwd: None,
            },
            Action::Argv {
                program: "no-such-program",
                args: &empty,
                cwd: None,
            },
            Action::Shell {
                command: "echo hi",
                cwd: None,
            },
            Action::Shell {
                command: "format c:",
                cwd: None,
            },
            Action::Op {
                op: OpKind::QuerySystemInfo,
                target: None,
            },
            Action::Op {
                op: OpKind::RestartService,
                target: Some("Spooler"),
            },
        ];
        for a in &cases {
            let v = p.evaluate(a, &protected);
            let (ev, steps) = p.explain(a, &protected);
            assert_eq!(v.decision, ev.decision, "decision 不一致: {a:?}");
            assert_eq!(v.rule_id, ev.rule_id, "rule_id 不一致: {a:?}");
            assert!(
                steps.iter().any(|s| s.decided),
                "判定链里没有任何决定性步骤: {a:?}"
            );
        }
    }
}
