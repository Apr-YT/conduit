//! 用户确认通道（文件型，无 GUI 依赖）
//!
//! ## 为什么是「文件 + 管理员命令」而不是「弹窗」
//!
//! 服务以 LocalSystem 运行在 session 0，**没有交互桌面** —— 它无法弹 UAC、
//! 无法显示 GUI 窗口。任何号称「服务端弹窗确认」的实现，要么需要在用户会话里
//! 常驻一个接收端（新增攻击面），要么其实是在骗自己。
//!
//! ## 无状态重放模型（关键设计）
//!
//! 「服务端阻塞等人点确认」在本协议下会死锁：客户端是一问一答，
//! 它必须**先拿到请求 ID** 才能去批准，而服务端若阻塞等待就拿不到把 ID 发出去的机会。
//!
//! 因此改成无状态：
//!
//! ```text
//! 第 1 次请求 → 判定 confirm → 生成 <rid>.req.json（含参数哈希）→ 立刻返回
//!              { ok:false, decision:"confirm", confirmation_id:"<rid>" }
//! 用户        → Conduit approve <rid>   （管理员终端；写 <rid>.approved，内容=哈希）
//! 第 2 次请求 → 同样的命令 → 重算出同样的哈希 → 扫到匹配的 .approved
//!              → 一次性消费（删文件）→ 执行
//! ```
//!
//! ## 安全属性
//!
//! 1. **不可伪造**：`pending\` 继承数据目录 ACL（SYSTEM:F / Administrators:F / 安装用户:R），
//!    普通用户（含 Agent 进程）**无法写入** `.approved`。
//! 2. **与参数绑定**：哈希 = `sha256(op | 完整参数摘要)`。
//!    **不含请求 ID** —— 保证「同一条命令重放」能匹配到批准；
//!    而参数改一个字符就是另一个哈希，旧批准作废 → 必须重新确认。
//!    这正是任务书要求的「确认后参数变化必须重新确认」。
//! 3. **一次性**：批准被消费即删除，不能用于第二次执行。
//! 4. **不接受客户端声明**：协议里没有 `confirmed` 字段（`deny_unknown_fields`
//!    下带它会直接解析失败）。确认只来自文件系统，且只有管理员能写。
//! 5. **过期即废**：批准文件与请求文件都带 TTL，`approve` 会拒绝过期请求；
//!    服务端消费前也会比对。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::policy::Action;

/// 确认请求子目录名
pub const PENDING_DIR: &str = "pending";

/// 待确认请求在盘上的最长存活时长（秒）：24 小时。
///
/// `confirm_timeout` 默认只有 300 秒，一天都没人处理的请求基本是僵尸。不删的代价是
/// `pending\` 只增不减，而 `<id>.req.json` 里存着**命令原文与 cwd** —— 相当于把
/// 「这个机器上跑过什么」永久留在盘上，还占着确认列表。
///
/// 为什么按文件落地时间而不是 `expires_at_unix`：过期只表示「不能再批准」，
/// 保留现场对排障有价值（用户能看到它为什么过期、当时请求了什么）。
/// 给一个上限比「过期即删」更合适。
pub const PENDING_MAX_AGE_SECS: u64 = 24 * 3600;

/// 一条待确认请求（写入 `<rid>.req.json`）
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PendingRequest {
    pub id: String,
    /// 人类可读创建时间
    pub created_at: String,
    /// 过期时刻（UNIX 秒）
    pub expires_at_unix: u64,
    /// 发起方身份（服务端从管道对端解析，不来自客户端声明）
    pub caller: String,
    pub caller_pid: u32,
    /// 发起方 SID（`S-1-5-21-...`）。归属判定优先用它：`caller` 是可读账户名，
    /// 域解析退化时会变成 `pid=N`，两侧同时退化就有可能相等 —— 那是 fail-open。
    /// 旧版本写下的请求没有这个字段，读回为 `None`，判定退回比 `caller`。
    #[serde(default)]
    pub caller_sid: Option<String>,
    /// 发起方自报的会话标签（`CONDUIT_SESSION`），只用于同账户多 agent 的软隔离。
    /// **不是安全边界**：同账户的进程可以随便伪造它，而同账户本来就有拒单权。
    /// 它的作用是「别让 A 窗口误清 B 窗口的队列」。缺省表示老客户端，不参与比较。
    #[serde(default)]
    pub session: Option<String>,
    /// 操作类型（policy::OpKind::as_str）
    pub op: String,
    /// 操作目标（若有）
    pub target: Option<String>,
    /// 完整参数摘要（命令原文 / argv 数组 + cwd）
    pub params: String,
    /// 参数绑定哈希：sha256(op|params)，**不含 id**
    pub request_hash: String,
    /// 风险说明（给确认者看）
    pub risk: String,
}

pub fn pending_dir(dir: &Path) -> PathBuf {
    dir.join(PENDING_DIR)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_id() -> String {
    use rand::Rng;
    let mut b = [0u8; 8];
    rand::thread_rng().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 参数绑定哈希：`sha256(op | binding_material)`，**刻意不含请求 ID**。
///
/// 不含 ID 是为了让「同一条命令重放」能匹配到批准；含 ID 会让每次重放都产生
/// 新哈希，批准永远对不上。参数级绑定由 [`Action::binding_material`] 保证 ——
/// **不再用 describe()**：那是空格拼接的展示串，不同 argv 切分可能撞同一段字节。
/// 前缀 `v2` 表示编码方式已变：旧版本的 pending 请求会失配，需重新批准（一次性
/// 语义下这是可接受的，且比沿用弱绑定安全）。
pub fn request_hash_for(action: &Action<'_>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"CONDUIT-BIND-v2|");
    h.update(action.op_kind().as_str().as_bytes());
    h.update(b"|");
    h.update(action.binding_material());
    h.finalize().iter().map(|b| format!("{b:02X}")).collect()
}

/// 发起方身份（全部由服务端从管道对端解析，`session` 除外 —— 它由客户端自报，只做软隔离）。
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub name: &'a str,
    pub sid: Option<&'a str>,
    pub pid: u32,
    pub session: Option<&'a str>,
}

/// 这条待确认请求是否属于「现在这个调用方」。
///
/// 判定顺序：
/// 1. **身份**：两侧都有 SID 就比 SID（唯一、与显示名无关）；否则退回比账户名。
///    SID 优先是为了堵住「域解析退化后两边都变成 `pid=N` 而误判同一个人」。
/// 2. **会话**：两侧都有标签才比，缺一侧就不区分（老客户端 + 新客户端混跑时不误伤）。
///
/// 第 2 步不承担安全职责 —— 标签可伪造。它只回答「要不要把这个人的单子算成你的」，
/// 真正防止越权的是第 1 步。
pub fn same_principal(
    req: &PendingRequest,
    name: &str,
    sid: Option<&str>,
    session: Option<&str>,
) -> bool {
    let identity_ok = match (req.caller_sid.as_deref(), sid) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => req.caller.eq_ignore_ascii_case(name),
    };
    if !identity_ok {
        return false;
    }
    match (req.session.as_deref(), session) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => true,
    }
}

/// 创建（或复用）确认请求并落盘。
///
/// 去重：同一参数哈希的待确认请求只保留一条，重复请求返回同一个 rid ——
/// 避免 AI 反复重试把 `pending\` 刷满。
///
/// 生产路径走 [`create_for`]（带 SID 与会话标签）；这个简化入口保留给
/// 只关心参数语义的调用方与测试。
#[allow(dead_code)]
pub fn create(
    dir: &Path,
    caller: &str,
    caller_pid: u32,
    action: &Action<'_>,
    target: Option<&str>,
    ttl_secs: u64,
    gate_reason: Option<&str>,
) -> Result<PendingRequest, String> {
    create_for(
        dir,
        Requester {
            name: caller,
            sid: None,
            pid: caller_pid,
            session: None,
        },
        action,
        target,
        ttl_secs,
        gate_reason,
    )
}

/// 带完整身份信息的 [`create`]（生产路径走这个；`create` 保留给只关心参数的调用方）。
pub fn create_for(
    dir: &Path,
    who: Requester<'_>,
    action: &Action<'_>,
    target: Option<&str>,
    ttl_secs: u64,
    gate_reason: Option<&str>,
) -> Result<PendingRequest, String> {
    let pd = pending_dir(dir);
    std::fs::create_dir_all(&pd).map_err(|e| format!("创建 pending 目录失败: {e}"))?;

    let hash = request_hash_for(action);
    // 复用未过期的同哈希请求 —— 但必须同发起方。
    //
    // 只比 hash 会把「别人的待确认单」发给本次调用方：服务端复用后直接把那条
    // rid 当成本次请求的确认单返回，提示「管理员拒绝：Conduit deny <rid>」，
    // 而 deny 的归属校验只放行发起方，于是调用方拿到一张自己没有权限处理的单子，
    // 重放同一命令又拿回同一条 → 永久卡死（2026-12-07 双 agent 同账户场景）。
    // 代价是不同发起方各留一份同 hash 的 pending，磁盘可忽略。
    for existing in list(dir) {
        if existing.request_hash == hash
            && existing.expires_at_unix >= now_unix()
            && same_principal(&existing, who.name, who.sid, who.session)
        {
            return Ok(existing);
        }
    }

    let id = new_id();
    let req = PendingRequest {
        id: id.clone(),
        created_at: crate::common::now_str(),
        expires_at_unix: now_unix() + ttl_secs,
        caller: who.name.to_string(),
        caller_pid: who.pid,
        caller_sid: who.sid.map(|s| s.to_string()),
        session: who.session.map(|s| s.to_string()),
        op: action.op_kind().as_str().to_string(),
        target: target.map(|s| s.to_string()),
        // 落盘即脱敏：pending\*.req.json 会被 `Conduit pending` / `approve` 原样打印，
        // 且安装用户对该目录可读。明文口令（-pSecret / URL 内嵌凭据）不该出现在这里。
        params: crate::common::redact(&action.describe()),
        request_hash: hash,
        // gate_reason：策略本来判了 allow、但被服务端的解析门降级的情况
        // （典型是程序目录对普通用户可写）。这类原因必须出现在确认单里，
        // 否则批准的人只看得到「git status」，看不到「那个 git 可能是被替换过的」。
        risk: match gate_reason {
            Some(r) => format!("{}\n  触发门禁：{r}", risk_note(action)),
            None => risk_note(action),
        },
    };

    let path = pd.join(format!("{id}.req.json"));
    let json = serde_json::to_vec_pretty(&req).map_err(|e| e.to_string())?;
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| format!("写确认请求失败 {}: {e}", path.display()))?;
    f.write_all(&json)
        .map_err(|e| format!("写确认请求失败: {e}"))?;
    f.flush().map_err(|e| format!("落盘确认请求失败: {e}"))?;
    Ok(req)
}

/// 依据动作给出风险提示（给执行 `approve` 的人看）
fn risk_note(action: &Action<'_>) -> String {
    match action {
        Action::Shell { .. } => {
            "传统 shell：命令由 cmd.exe 解释，程序/参数/重定向无法结构化校验，风险最高".into()
        }
        Action::Argv { program, .. } => {
            format!("结构化执行 `{program}`：程序与参数已固定，实际影响取决于该程序自身能力")
        }
        Action::Op { op, .. } => format!("结构化操作 {}：按目标与参数范围执行", op.as_str()),
    }
}

/// 独占抢占并删除一个 `.approved` 文件。返回 `true` 表示**本次调用**拿到了它。
///
/// 实现要点（AR-U5，全部由实测确定）：
///
/// - **不能靠 `remove_file` / `rename` 判成败**。Windows 上多个线程可以各自打开
///   同一文件的句柄（默认允许共享删除），对同一个 file object 做删除或改名时
///   每个调用都返回成功 —— 8 线程并发实测出现过 4 个「成功」，串行时第二次却
///   必然失败。也就是说这不是竞态窗口太窄，而是并发语义本身不排他。
/// - **`dwShareMode = 0` 的独占打开才是排他点**：只有一个调用能拿到句柄，
///   其余直接得到共享冲突。拿到句柄后在句柄上标记删除，关闭时文件才真正消失，
///   期间别的线程也打不开它。
fn claim_and_delete(path: &Path) -> bool {
    let w = crate::common::to_wide(&path.to_string_lossy());
    let h = unsafe {
        crate::winapi_raw::CreateFileW(
            w.as_ptr(),
            crate::winapi_raw::GENERIC_READ | crate::winapi_raw::DELETE,
            0, // 不共享：这就是互斥点
            std::ptr::null(),
            crate::winapi_raw::OPEN_EXISTING,
            crate::winapi_raw::FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if h == crate::winapi_raw::INVALID_HANDLE_VALUE {
        return false; // 已被别人抢走 / 已删除
    }
    let mut info = crate::winapi_raw::FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        crate::winapi_raw::SetFileInformationByHandle(
            h,
            crate::winapi_raw::FileDispositionInfo,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<crate::winapi_raw::FILE_DISPOSITION_INFO>() as u32,
        )
    };
    unsafe { crate::winapi_raw::CloseHandle(h) }; // 关闭后删除生效
    ok != 0
}

/// 服务端消费一次批准：返回 `Some(rid)` 表示「这条参数确实被批准过」。
///
/// 消费即删除（一次性），避免同一份批准被重复使用。
///
/// **为什么不用「先查找、再删除」**（AR-U5）：那样两个并发请求都能查到同一份
/// `.approved`，然后各自删一次、各自返回成功 —— 一份批准被消费两次，等于
/// 一次人工确认放行了两次操作。抢占细节见 [`claim_and_delete`]。
pub fn take_approval(dir: &Path, action: &Action<'_>) -> Option<(String, String)> {
    let hash = request_hash_for(action);
    let pd = pending_dir(dir);
    let rd = std::fs::read_dir(&pd).ok()?;
    for e in rd.filter_map(|e| e.ok()) {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(rid) = name.strip_suffix(".approved") else {
            continue;
        };
        let appr_path = e.path();
        // 批准内容必须与哈希逐字相等
        let Ok(content) = std::fs::read_to_string(&appr_path) else {
            continue;
        };
        let (content_hash, approver) = parse_approval(&content);
        if content_hash != hash {
            continue;
        }
        // 对应的请求必须存在且未过期（防止残留批准被复用）
        let Ok(req) = load(dir, rid) else {
            continue;
        };
        // 已被拒绝的请求不得被批准文件复活。`approve` 本身已经拒绝对 `.denied`
        // 再批准，这里是纵深防御：即使批准文件是绕过 CLI 手工写下的，也不放行。
        if pd.join(format!("{rid}.denied")).exists() {
            continue;
        }
        if req.expires_at_unix < now_unix() {
            let _ = std::fs::remove_file(&appr_path);
            cleanup(dir, rid);
            continue;
        }
        // 抢占点：独占打开 + 在句柄上标记删除
        if !claim_and_delete(&appr_path) {
            continue;
        }
        // 已抢到：把请求与拒绝标记一并清掉（尽力而为）
        let _ = std::fs::remove_file(pd.join(format!("{rid}.req.json")));
        let _ = std::fs::remove_file(pd.join(format!("{rid}.denied")));
        return Some((rid.to_string(), approver));
    }
    None
}

/// 删除一次性文件（req / approved / denied）
pub fn cleanup(dir: &Path, id: &str) {
    let pd = pending_dir(dir);
    for suffix in [".req.json", ".approved", ".denied"] {
        let _ = std::fs::remove_file(pd.join(format!("{id}{suffix}")));
    }
}

/// 清掉长期无人处理的待确认请求与残留标记，返回删除的文件数。
///
/// 三个后缀都按各自的 mtime 判断：`.req.json` 是请求本体，`.approved` /
/// `.denied` 是处理标记。三者通常同一时刻落地，所以会一起超龄；分开判断的好处是
/// 「请求被删了、标记还留着」这种孤儿也能被清掉，不需要先重建请求。
///
/// 目录不存在（真实运行里 `pending\` 从未被创建）或读不动时返回 0，不报错 ——
/// 这是启动路径，清理失败不该拦住服务。
pub fn prune_pending(dir: &Path, max_age: std::time::Duration) -> usize {
    let pd = pending_dir(dir);
    let Ok(entries) = std::fs::read_dir(&pd) else {
        return 0;
    };
    let cutoff = SystemTime::now().checked_sub(max_age).unwrap_or(UNIX_EPOCH);
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !(name.ends_with(".req.json")
            || name.ends_with(".approved")
            || name.ends_with(".denied"))
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(mtime) = meta.modified() else { continue };
        if mtime < cutoff && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 读取单条待确认请求
pub fn load(dir: &Path, id: &str) -> Result<PendingRequest, String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("请求 ID 格式无效（应为 hex）".into());
    }
    let path = pending_dir(dir).join(format!("{id}.req.json"));
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("找不到待确认请求 {id}（可能已过期或已处理）: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("解析确认请求失败: {e}"))
}

/// 一条请求的当前状态。
///
/// 存在的意义是让调用方（尤其 agent）能区分「该做的事已经做过了」与「做错了」：
/// 对同一个 ID 重复 `deny` 不该报错，而对不存在的 ID 必须报错。原来只有
/// `load` 的 `Result`，两种情况都变成一句「可能已过期或已处理」，无法分派。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingState {
    /// 待确认：可以批准或拒绝
    Pending,
    /// 已被拒绝（终局）：再拒绝是幂等成功，不能再批准
    Denied,
    /// 已批准、等执行：拒绝会撤销该批准
    Approved,
    /// 已过期：既不能批准也不能执行，只剩清理
    Expired,
    /// 文件不存在：ID 写错，或已被清理
    Missing,
    /// ID 不是十六进制，直接拒绝（防路径穿越）
    Invalid,
}

/// 判定单条请求的状态。只读，不动任何文件。
pub fn state(dir: &Path, id: &str) -> PendingState {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return PendingState::Invalid;
    }
    let pd = pending_dir(dir);
    // 标记优先：`.denied` 是终局，`.approved` 其次
    if pd.join(format!("{id}.denied")).exists() {
        return PendingState::Denied;
    }
    if pd.join(format!("{id}.approved")).exists() {
        return PendingState::Approved;
    }
    match load(dir, id) {
        Ok(req) if req.expires_at_unix < now_unix() => PendingState::Expired,
        Ok(_) => PendingState::Pending,
        Err(_) => PendingState::Missing,
    }
}

/// 列出当前所有待确认请求（按创建时间升序）
pub fn list(dir: &Path) -> Vec<PendingRequest> {
    let pd = pending_dir(dir);
    let Ok(rd) = std::fs::read_dir(&pd) else {
        return vec![];
    };
    let now = now_unix();
    let mut out: Vec<PendingRequest> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let id = name.strip_suffix(".req.json")?;
            // 已批准（等执行）与已拒绝的都不是「待确认」。列出来会让人以为还能
            // 批一次 —— 2026-12-06 实测：deny 过的请求仍然显示「操作: approve」。
            if pd.join(format!("{id}.approved")).exists()
                || pd.join(format!("{id}.denied")).exists()
            {
                return None;
            }
            let s = std::fs::read_to_string(e.path()).ok()?;
            let req: PendingRequest = serde_json::from_str(&s).ok()?;
            // 过期请求批不动（`approve` 会直接报过期），同样不算待确认
            if req.expires_at_unix < now {
                return None;
            }
            Some(req)
        })
        .collect();
    out.sort_by_key(|r| r.created_at.clone());
    out
}

/// 批准一条请求。返回被批准的请求（调用方应打印参数让用户复核）。
///
/// ⚠ 能否写入 `pending\` 目录本身由 ACL 决定（只有 SYSTEM/Administrators 可写），
/// CLI 层还会额外要求管理员已提权，双重保证。
///
/// `by` 是**批准者**身份，写进 `.approved` 并落一条 `consent_approved` 事件。
/// 不记它，事后只剩「某条命令被执行了」——`caller=` 是调用方不是批准方，
/// 而批准文件在 `take_approval` 消费时即被删除，没有第二处可查。
pub fn approve(dir: &Path, id: &str, by: &str) -> Result<PendingRequest, String> {
    let req = load(dir, id)?;
    let pd = pending_dir(dir);
    // 拒绝是终局：已拒绝的请求不能再批准。否则「deny → approve → 重放」会把一次
    // 明确拒绝变成放行（2026-12-06 真机复现：deny 过的 pnputil 请求被 approve 后
    // 重放真的执行了，事后从文件里看不出曾经拒绝过）。
    if pd.join(format!("{id}.denied")).exists() {
        return Err(format!("请求 {id} 已被拒绝，拒绝是终局，不能再批准"));
    }
    // 避免重复批准覆盖批准者与批准时刻（审计里「谁批的」会被后一次覆盖）
    if pd.join(format!("{id}.approved")).exists() {
        return Err(format!("请求 {id} 已批准，正在等待执行；不能重复批准"));
    }
    if now_unix() > req.expires_at_unix {
        cleanup(dir, id);
        return Err(format!("请求 {id} 已过期，未批准"));
    }
    let path = pending_dir(dir).join(format!("{id}.approved"));
    // 内容从「裸 hash」升级为 JSON，多带批准者与批准时刻。
    // 读取侧 `parse_approval` 兼容旧格式，升级前已躺着的批准不会失效。
    let payload = serde_json::json!({
        "hash": req.request_hash,
        "by": by,
        "at": now_unix(),
    });
    std::fs::write(
        &path,
        serde_json::to_vec(&payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("写入批准失败（需要管理员权限）: {e}"))?;

    crate::common::log_event(serde_json::json!({
        "ts": crate::common::now_str(),
        "type": "consent_approved",
        "request_id": id,
        "request_hash": req.request_hash,
        "approved_by": by,
        "op": req.op,
        "params": req.params,
        "requested_by": req.caller,
    }));
    Ok(req)
}

/// 解析 `.approved` 文件内容 → `(请求哈希, 批准者)`。
///
/// 兼容两种格式：新版 JSON（`hash`/`by`/`at`）与旧版裸 hash。
/// 旧格式没有批准者信息，返回带标记的占位串而不是空串 —— 审计里「不知道谁批的」
/// 和「字段缺失」必须能区分开。
fn parse_approval(raw: &str) -> (String, String) {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
        if let (Some(h), Some(by)) = (
            v.get("hash").and_then(|x| x.as_str()),
            v.get("by").and_then(|x| x.as_str()),
        ) {
            return (h.to_string(), by.to_string());
        }
    }
    (raw.trim().to_string(), "unknown(旧格式)".to_string())
}

/// 拒绝一条请求。
///
/// 拒绝**撤销已存在的批准**：否则「先批准、后反悔」只是加了个 `.denied` 标记，
/// 重放到批准时照样执行 —— 那等于「拒绝」无效。实测（2026-12-06）：
/// 已 denied 的请求被 approve 后重放真的执行了，所以两个方向都要堵。
pub fn deny(dir: &Path, id: &str, by: &str) -> Result<(), String> {
    let req = load(dir, id)?;
    let pd = pending_dir(dir);
    let approved = pd.join(format!("{id}.approved"));
    let mut revoked = false;
    if approved.exists() {
        std::fs::remove_file(&approved)
            .map_err(|e| format!("撤销已有批准失败（需要管理员权限）: {e}"))?;
        revoked = true;
    }
    let path = pd.join(format!("{id}.denied"));
    std::fs::write(&path, &req.request_hash)
        .map_err(|e| format!("写入拒绝失败（需要管理员权限）: {e}"))?;
    if revoked {
        crate::common::log_event(serde_json::json!({
            "ts": crate::common::now_str(),
            "type": "consent_approval_revoked",
            "request_id": id,
            "request_hash": req.request_hash,
            "revoked_by": by,
            "op": req.op,
            "params": req.params,
        }));
    }
    crate::common::log_event(serde_json::json!({
        "ts": crate::common::now_str(),
        "type": "consent_denied",
        "request_id": id,
        "request_hash": req.request_hash,
        "denied_by": by,
        "op": req.op,
        "params": req.params,
        "requested_by": req.caller,
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::OpKind;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("CONDUIT-consent-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn act(target: &'static str) -> Action<'static> {
        Action::Op {
            op: OpKind::RestartService,
            target: Some(target),
        }
    }

    fn shell(cmd: &str) -> Action<'_> {
        Action::Shell {
            command: cmd,
            cwd: None,
        }
    }

    #[test]
    fn create_writes_request_with_hash_binding() {
        let d = tmp("create");
        let a = act("Spooler");
        let req = create(&d, "TEST\\user", 1234, &a, Some("Spooler"), 60, None).unwrap();
        assert_eq!(req.request_hash.len(), 64);
        let back = load(&d, &req.id).unwrap();
        assert_eq!(back.request_hash, req.request_hash);
        assert_eq!(back.op, "restart_service");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn create_dedupes_only_within_same_caller() {
        // 同参数、不同发起方必须各拿一个 rid。否则后到者拿到的是别人的确认单，
        // 而 deny 的归属校验只放行发起方 → 它手中有一条自己处理不了的请求，
        // 重放同一命令又复用同一条，卡到 TTL 到期（2026-12-07 双 agent 复现）。
        let d = tmp("dedupe-caller");
        let a = act("Spooler");
        let first = create(&d, "TEST\\alice", 100, &a, Some("Spooler"), 300, None).unwrap();
        let second = create(&d, "TEST\\bob", 200, &a, Some("Spooler"), 300, None).unwrap();
        assert_ne!(first.id, second.id, "不同发起方不能共用同一条待确认请求");
        assert_eq!(second.caller, "TEST\\bob");

        // 同一发起方重复提交仍然复用（保留去重的原意：别把 pending 刷满）。
        let again = create(&d, "TEST\\alice", 101, &a, Some("Spooler"), 300, None).unwrap();
        assert_eq!(again.id, first.id, "同一发起方应复用同一条");

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn same_principal_prefers_sid_and_honors_session() {
        // 归属判定不能只看显示名：域解析退化时两侧都可能变成 `pid=N`，
        // 名字相等就成了 fail-open。SID 全局唯一，能兜住这种情况。
        let d = tmp("principal");
        let a = act("Spooler");
        let req = create_for(
            &d,
            Requester {
                name: "TEST\\alice",
                sid: Some("S-1-5-21-1"),
                pid: 10,
                session: Some("sess-A"),
            },
            &a,
            Some("Spooler"),
            300,
            None,
        )
        .unwrap();

        // 同 SID + 同会话：显示名不同也认（域解析结果不该影响归属）
        assert!(same_principal(
            &req,
            "OTHER\\display",
            Some("S-1-5-21-1"),
            Some("sess-A")
        ));
        // 同 SID + 不同会话：软隔离，不算同一个人
        assert!(!same_principal(
            &req,
            "TEST\\alice",
            Some("S-1-5-21-1"),
            Some("sess-B")
        ));
        // 不同 SID：即便显示名相同也不认（SID 优先于名字）
        assert!(!same_principal(
            &req,
            "TEST\\alice",
            Some("S-1-5-21-2"),
            Some("sess-A")
        ));
        // 任一侧没有会话标签（老客户端）：退回不区分会话的老行为
        assert!(same_principal(
            &req,
            "TEST\\alice",
            Some("S-1-5-21-1"),
            None
        ));

        // 两侧都没有 SID：退回比名字（旧请求文件的兼容路径）
        let legacy = create(&d, "TEST\\legacy", 11, &act("WinDefend"), None, 300, None).unwrap();
        assert!(same_principal(&legacy, "test\\LEGACY", None, None));
        assert!(!same_principal(&legacy, "TEST\\someoneelse", None, None));

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn approve_then_replay_is_allowed_once() {
        let d = tmp("approve");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        approve(&d, &req.id, "TEST\\admin").unwrap();

        // 第一次重放：应拿到批准，且批准者随记录一并带出
        let (rid, by) = take_approval(&d, &a).expect("首次重放应命中批准");
        assert_eq!(rid, req.id);
        assert_eq!(by, "TEST\\admin", "批准者必须能从 .approved 里读回来");
        // 第二次重放：批准已被消费 → 不得再次放行
        assert_eq!(take_approval(&d, &a), None, "批准必须一次性");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn approval_does_not_carry_over_to_changed_params() {
        // 关键断言（任务书 §7）：确认后参数变化必须重新确认
        let d = tmp("changed");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        approve(&d, &req.id, "TEST\\admin").unwrap();

        // 目标变了 → 哈希不同 → 不能用同一份批准
        let b = act("WinDefend");
        assert_eq!(take_approval(&d, &b), None, "参数变化后旧批准必须失效");
        // 原参数仍可用（未被误删）
        assert!(take_approval(&d, &a).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shell_command_change_requires_new_approval() {
        let d = tmp("shellchg");
        let a = shell("whoami");
        let req = create(&d, "u", 1, &a, None, 60, None).unwrap();
        approve(&d, &req.id, "TEST\\admin").unwrap();
        // 多一个空格也是另一条命令
        assert_eq!(take_approval(&d, &shell("whoami ")), None);
        assert!(take_approval(&d, &shell("whoami")).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 先确认基础语义：源文件被改名后，第二次 rename 同一源必须失败。
    #[test]
    fn rename_same_source_twice_second_fails() {
        let d = tmp("ren");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        assert!(std::fs::rename(&a, d.join("b.txt")).is_ok(), "第一次应成功");
        let second = std::fs::rename(&a, d.join("c.txt"));
        assert!(
            second.is_err(),
            "源已不存在，第二次 rename 必须失败: {second:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// AR-U5：并发消费同一份批准，只能有一个成功。
    ///
    /// 「先查找、再删除」的写法下，多个并发请求都能查到同一份 `.approved`，
    /// 各自删一次、各自返回成功 —— 一次人工确认放行了多次操作。
    ///
    /// 跑多轮是必要的：这是竞态，单轮很容易「碰巧通过」。实测用 remove_file
    /// 当抢占点时，单轮几乎总是 1 个成功，多轮里才会冒出 2 个。
    #[test]
    fn concurrent_take_approval_yields_exactly_one() {
        let d = tmp("race");
        let a = act("Spooler");
        for round in 0..20 {
            let _ = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
            let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
            approve(&d, &req.id, "TEST\\admin").unwrap();

            let mut hits = 0usize;
            std::thread::scope(|s| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        let d = &d;
                        let a = &a;
                        s.spawn(move || take_approval(d, a).is_some())
                    })
                    .collect();
                for h in handles {
                    if h.join().unwrap() {
                        hits += 1;
                    }
                }
            });
            assert_eq!(
                hits, 1,
                "第 {round} 轮：8 个并发消费只能有 1 个成功（实际 {hits}）"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn forged_approval_content_is_ignored() {
        let d = tmp("forge");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        std::fs::write(
            pending_dir(&d).join(format!("{}.approved", req.id)),
            "deadbeef",
        )
        .unwrap();
        assert_eq!(
            take_approval(&d, &a),
            None,
            "内容与哈希不符的批准必须被忽略"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn approval_for_one_request_does_not_unlock_another() {
        let d = tmp("bind");
        let a = act("Spooler");
        let b = act("WinDefend");
        let ra = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        let _rb = create(&d, "u", 1, &b, Some("WinDefend"), 60, None).unwrap();
        approve(&d, &ra.id, "TEST\\admin").unwrap();
        // 把 A 的批准文件复制成 B 的批准文件
        let pd = pending_dir(&d);
        std::fs::copy(
            pd.join(format!("{}.approved", ra.id)),
            pd.join(format!("{}.approved", _rb.id)),
        )
        .unwrap();
        assert_eq!(
            take_approval(&d, &b),
            None,
            "复制的批准文件不能解锁别的参数"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn duplicate_request_reuses_same_rid() {
        let d = tmp("dedup");
        let a = act("Spooler");
        let r1 = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        let r2 = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        assert_eq!(r1.id, r2.id, "同参数重复请求应复用同一条待确认项");
        assert_eq!(list(&d).len(), 1, "不应刷出多条");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expired_request_cannot_be_approved() {
        let d = tmp("expired");
        let a = act("Spooler");
        let mut req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        req.expires_at_unix = now_unix() - 1;
        let p = pending_dir(&d).join(format!("{}.req.json", req.id));
        std::fs::write(&p, serde_json::to_vec(&req).unwrap()).unwrap();
        assert!(approve(&d, &req.id, "TEST\\admin")
            .unwrap_err()
            .contains("过期"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn stale_approval_of_expired_request_is_not_used() {
        let d = tmp("stale");
        let a = act("Spooler");
        let mut req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        approve(&d, &req.id, "TEST\\admin").unwrap();
        // 事后把请求改成已过期
        req.expires_at_unix = now_unix() - 1;
        let p = pending_dir(&d).join(format!("{}.req.json", req.id));
        std::fs::write(&p, serde_json::to_vec(&req).unwrap()).unwrap();
        assert_eq!(take_approval(&d, &a), None, "过期请求的批准不得被消费");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn load_rejects_path_traversal_id() {
        let d = tmp("badid");
        assert!(load(&d, "../etc/passwd").is_err(), "路径穿越式 id 必须被拒");
        assert!(load(&d, "").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn deny_marks_request() {
        let d = tmp("deny");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        deny(&d, &req.id, "TEST\\admin").unwrap();
        assert!(pending_dir(&d).join(format!("{}.denied", req.id)).exists());
        // 被拒绝的请求不得被批准使用
        assert_eq!(take_approval(&d, &a), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---------- 拒绝的终局性（2026-12-06 真机复现的缺陷）----------

    #[test]
    fn approve_after_deny_is_refused() {
        let d = tmp("deny-then-approve");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        deny(&d, &req.id, "TEST\\admin").unwrap();
        assert!(
            approve(&d, &req.id, "TEST\\admin").is_err(),
            "已被拒绝的请求不能再批准 —— 否则 deny 只是加了个标记"
        );
        assert_eq!(take_approval(&d, &a), None, "被拒绝的请求不得被放行");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn deny_revokes_existing_approval() {
        let d = tmp("approve-then-deny");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        approve(&d, &req.id, "TEST\\admin").unwrap();
        let pd = pending_dir(&d);
        assert!(pd.join(format!("{}.approved", req.id)).exists());

        deny(&d, &req.id, "TEST\\admin").unwrap();
        assert!(
            !pd.join(format!("{}.approved", req.id)).exists(),
            "后补的拒绝必须撤销批准文件，否则重放照样执行"
        );
        assert_eq!(take_approval(&d, &a), None, "批准被撤销后重放不得执行");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn handwritten_approval_cannot_resurrect_denied_request() {
        // 绕过 CLI 手工放一份 .approved（更早版本的批准文件、或有人直接写文件）
        let d = tmp("resurrect");
        let a = act("Spooler");
        let req = create(&d, "u", 1, &a, Some("Spooler"), 60, None).unwrap();
        let pd = pending_dir(&d);
        std::fs::write(pd.join(format!("{}.denied", req.id)), &req.request_hash).unwrap();
        std::fs::write(pd.join(format!("{}.approved", req.id)), &req.request_hash).unwrap();
        assert_eq!(
            take_approval(&d, &a),
            None,
            ".denied 在场时，即使批准文件存在也不得消费（纵深防御）"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn list_excludes_processed_and_expired() {
        let d = tmp("list-filter");
        let approved = create(&d, "u", 1, &act("Spooler"), Some("Spooler"), 60, None).unwrap();
        approve(&d, &approved.id, "TEST\\admin").unwrap();
        let denied = create(
            &d,
            "u",
            2,
            &act("Print Spooler"),
            Some("Print Spooler"),
            60,
            None,
        )
        .unwrap();
        deny(&d, &denied.id, "TEST\\admin").unwrap();
        let fresh = create(&d, "u", 3, &act("Fax"), Some("Fax"), 60, None).unwrap();
        let mut expired = create(
            &d,
            "u",
            4,
            &act("Spooler Service"),
            Some("Spooler Service"),
            60,
            None,
        )
        .unwrap();
        expired.expires_at_unix = now_unix() - 1;
        std::fs::write(
            pending_dir(&d).join(format!("{}.req.json", expired.id)),
            serde_json::to_vec(&expired).unwrap(),
        )
        .unwrap();

        let l = list(&d);
        assert_eq!(
            l.len(),
            1,
            "只应列出真正待确认的一条，实得 {:?}",
            l.iter().map(|r| &r.id).collect::<Vec<_>>()
        );
        assert_eq!(l[0].id, fresh.id);
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---------- pending\ 的 TTL 清扫 ----------

    /// 把文件的修改时间往前推 `secs` 秒。
    fn backdate(path: &Path, secs: u64) {
        let t = SystemTime::now() - std::time::Duration::from_secs(secs);
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_times(std::fs::FileTimes::new().set_modified(t))
            .unwrap();
    }

    #[test]
    fn prune_pending_removes_stale_and_keeps_fresh() {
        let d = tmp("prune-old");
        // 旧请求 + 它的批准标记（请求与标记一起超龄）
        let old = create(&d, "u", 1, &act("Spooler"), Some("Spooler"), 60, None).unwrap();
        approve(&d, &old.id, "TEST\\admin").unwrap();
        // 孤儿标记：没有对应请求的 .approved（请求可能已被 take_approval 消费掉）
        let orphan = pending_dir(&d).join("deadbeef.approved");
        std::fs::write(&orphan, "deadbeef").unwrap();
        // 新鲜请求，必须留着
        let fresh = create(
            &d,
            "u",
            2,
            &act("Print Spooler"),
            Some("Print Spooler"),
            60,
            None,
        )
        .unwrap();

        let pd = pending_dir(&d);
        backdate(
            &pd.join(format!("{}.req.json", old.id)),
            PENDING_MAX_AGE_SECS + 60,
        );
        backdate(
            &pd.join(format!("{}.approved", old.id)),
            PENDING_MAX_AGE_SECS + 60,
        );
        backdate(&orphan, PENDING_MAX_AGE_SECS + 60);

        let removed = prune_pending(&d, std::time::Duration::from_secs(PENDING_MAX_AGE_SECS));
        assert_eq!(removed, 3, "旧请求、旧批准、孤儿标记都应被清掉");
        assert!(!pd.join(format!("{}.req.json", old.id)).exists());
        assert!(!pd.join(format!("{}.approved", old.id)).exists());
        assert!(!orphan.exists());
        assert!(
            pd.join(format!("{}.req.json", fresh.id)).exists(),
            "未超龄的请求不得被清"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_pending_tolerates_missing_dir() {
        let d = tmp("prune-nodir");
        // 真实运行里 pending\ 从未被创建过，启动清理必须静默跳过
        assert_eq!(prune_pending(&d, std::time::Duration::from_secs(86400)), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
