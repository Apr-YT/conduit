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

- 新增/扩展测试：`defender_toggle_exception_is_narrow`（+4 反例与正例）、
  `create_dedupes_only_within_same_caller`、`same_principal_prefers_sid_and_honors_session`、
  `session_tag_is_bounded_and_sanitized`、`e2e_deny_pending_respects_session_isolation`、
  `policy_edit_requires_explicit_allow_rule`、`only_approve_requires_admin_and_deny_never_self_elevates`。
- 全量 **258 passed / 0 failed**（2026-12-07 第二轮收口后）。
- 变异验证（每条断言都确认过「能红」）：去掉 session 比较 → 两条会话用例红；
  去掉 SID 优先 → `same_principal` 红；去掉分号剥离 → 例外用例红；
  同时摘掉两层 Job 绑定 → 孙进程用例红在「孙进程活下来了」；
  摘掉 `policy_edit` 护栏 → 新用例红。
- clippy 零告警、`cargo fmt --check` 干净。

## 剩余边界（2026-12-07 第二轮收口后）

已修：归属按 SID 判定、会话软隔离、`policy_edit` 默认确认、结尾单个分号、
两条依赖宿主 PATH 的 e2e 用例、孙进程用例的启动竞态。

仍有意保留的：

- **服务停用时非提权无法清理**：需管理员终端直写；这是有意的（不弹 UAC）。
- **会话隔离是软的**：`CONDUIT_SESSION` 由客户端自报，同账户可伪造。它解决的是
  「A 窗口误清 B 窗口的队列」，不解决「同账户恶意者」。真正的防线是 SID 与管理身份。
- **不设 `CONDUIT_SESSION` 时仍同账户共享队列**：老客户端行为保留，要隔离的 agent
  自己设标签（建议启动时生成随机短串，不要用窗口标题这类可撞的值）。
- **同参数多发起方各留一条 pending**：去重按「同 SID + 同会话」隔离，磁盘会有重复，
  但不会再出现「手上有单子却处理不了」。清理靠 TTL 24h 与 `deny --all-mine`。
