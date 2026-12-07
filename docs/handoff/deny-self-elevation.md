# 交接：deny_pending 结构化 op + 双代理审查后的收口

## 做到哪

`deny_pending` 落地后，用两个只读子代理（可用性 / 安全）各审一遍，按报告修到收口。
本轮改动分三类：

### 安全修复（Blocker，必须先看）

- **`-Command` 尾随参数可绕过 defender 例外 → 任意 SYSTEM 命令执行。**
  PowerShell 把 `-Command` 之后的所有参数空格拼接后当脚本执行（实测
  `-Command 'Write-Output A' '; Write-Output B'` 两行都跑）。旧实现只看 `args[i+1]`，
  于是 `[..., "Set-MpPreference … $true", "; icacls C:\ProgramData\Conduit /grant …"]`
  能过例外；且旧实现提前 `return None`，连 `builtin:self-protect` 一起跳过。
  修法：`i + 2 == args.len()`（`-Command` 必须最后）；前置开关白名单
  （`-NoProfile/-NoLogo/-NonInteractive/-ExecutionPolicy/-WindowStyle`），其余不认；
  命令体禁引号；例外只跳过 shell-host / downloader / destructive，self-protect 继续跑。
- **confirm 去重不看发起方。** `consent::create` 只比参数哈希，后到者拿到别人的
  `pending.id`，而 deny 的归属校验只放行发起方 → 手上有单子却处理不了，重放到 TTL。
  修法：复用条件加 `caller.eq_ignore_ascii_case`。确认单补一句「同命令的待确认项共享
  同一份批准，谁先重放谁执行，批准随即被消费，其余需重新审批」。

### 可用性改造

- `pending --json | --ids`：`--ids` 每行一个 ID；`--json` 带
  `id/op/params/target/risk/caller/caller_pid/created_at/expires_in_secs/mine`。
  `mine` 决定这条能不能 deny。未知参数报错，不静默降级。
- `deny <id>... [--all-mine]`：批量清理自己的队列。`--all-mine` 在客户端按
  `list()` 的 `caller` 过滤，服务端归属校验仍然兜底。
- `deny` **不再自动弹 UAC**。三种前置条件分开报：无令牌 / 令牌格式异常 → exit 5
  （明确「不要重试」，格式坏还发会触发按身份的鉴权锁定）；服务连不上 → exit 6
  （提示 `Conduit start` 或管理员终端直写）；已提权 → 直写（管理员代拒他人，保留原语义）。
- `consent::state()`：pending / denied / approved / expired / missing / invalid。
  重复拒绝幂等成功、已过期告知无需拒绝（都 exit 0）；ID 不存在或格式非法 exit 2。
- 失败信息降噪：服务端原因只由 `[relay error]` 打一次，不再追加重复句。
- 越权报错不回显对方身份，`owner`/`caller` 只进审计 `deny_pending_forbidden`。
- 执行 defender 例外命令后，stdout 追加「退出码 0 ≠ 已生效，请用 Get-MpPreference 核对」。

## 为什么这么设计

- **只放 deny，不放 approve**：拒绝只收缩授权面，approve 是放行，必须人工。
- **归属校验在服务端**：caller 来自管道对端进程令牌解析，不信客户端声明。
- **恒定 allow**：受 mode 约束就又回到「清不掉自己造的 pending」。
- **不自动提权**：对 agent 来说，一次无人应答的 UAC 比一条明确的错误更糟。

## 实测结论（本轮，新二进制 `9FCC57F9…` 已部署）

- `pending --json` 正常输出 `mine`；`--bogus` 报错 exit 1。
- 造两条 pending → `deny --all-mine` → 两条都清、exit 0。
- `deny 0000000000000000` → exit 2；`deny` 无参数 → exit 1。
- defender 例外：精确形态 `allow`；尾随参数、引号命令体、`Get-Process`、分号夹带全 `deny`。
- **实测这条命令这次真的生效了**：`RealTimeProtectionEnabled=False`，
  `TamperProtectionSource=UI`——篡改防护已在安全中心被关掉，`DisableRealtimeMonitoring`
  写进去了。前几轮「SYSTEM 也改不动」的前提不再成立。

## 验证状态

- 新增/扩展测试：`defender_toggle_exception_is_narrow`（+3 反例）、
  `create_dedupes_only_within_same_caller`、`only_approve_requires_admin_and_deny_never_self_elevates`。
- 全量 251 passed / 3 failed；`git stash` 跑基线为 250 passed / **同样这 3 个** failed
  （两个 `whoami` PATH 门禁 + 一个孙进程偶发），非本次引入。
- clippy 零告警、`cargo fmt --check` 干净。

## 剩余边界（如实记录，未修）

- **同账户多会话互相清队列**：授权粒度是 Windows 身份，不是进程/会话。A 能拒 B
  （同一账户）的 pending。审计侧无法区分，`pending --json` 的 `mine` + `caller_pid`
  只能人工推断。不要用 pid 做判据——每次 exec 都是新进程，会全量误报。
- **归属比的是显示名不是 SID**：身份解析退化时 caller 会变成 `pid=N`，两侧都退化才可能
  相等（条件性 fail-open）。修法是给 `PendingRequest` 加 `caller_sid`，本轮未做。
- **服务停用时非提权无法清理**：需管理员终端直写；这是有意的（不弹 UAC）。
- **`policy_edit` 在部署策略下走 default allow**：持令牌者可改 `bypass_builtin`/`mode`。
  这是早于这三轮改动的既有洞，应单独立项，别与本轮混在一起。
- **`-Command` 命令体尾随分号被拒**（`$true;`）：安全侧偏保守的取舍，如需支持再单独收窄。
