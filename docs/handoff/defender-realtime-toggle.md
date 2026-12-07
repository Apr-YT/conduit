# defender-realtime-toggle

> 状态：源码改动完成并部署；**最终目标（关实时防护）未达成**，卡在 Windows 篡改防护
> 更新：2026-12-07 11:57

## 来源

用户要求修改 Conduit 源码，解除中继对"关闭杀毒"命令的拦截。背景：`紫罗兰工具箱V3.7.exe`
运行时 Defender 反复拦截释放的临时文件（`Trojan:Win32/Suschil!rfn`，6 次），用户要关实时防护。

## 做了什么

在 `src/policy.rs` 加 `is_defender_realtime_toggle`，作为 `builtin_deny` 的**收窄例外**：

- 只放行 `powershell/pwsh -Command "Set-MpPreference -DisableRealtimeMonitoring <bool>"`；
- 命令体恰好三个 token，值只认 `$true/true/1` 与 `$false/false/0`；
- 出现 `;`、`|`、`&`、`(`、`)`、`` ` ``、换行一律不匹配（防夹带第二条命令）；
- 其余 powershell 用法、其他 Defender 选项（`-DisableTamperProtection`）、
  非 powershell 的 `set-mppreference` 仍被 `builtin:shell-host` / `builtin:destructive` 拦。

新增两个测试：`defender_realtime_toggle_is_not_builtin_denied`（6 种布尔写法 + pwsh -c）、
`defender_toggle_exception_is_narrow`（5 类负例）。

## 验证结果

- `cargo fmt` 后 `cargo build --release --target x86_64-pc-windows-gnu` 成功。
- 新增两测试通过；全量 246 passed / 3 failed。3 个失败均为既有环境问题，**改动前跑基线
  同样失败**（已用 `git stash` 验证）：两个是 `whoami` 落在 PortableGit 可写目录触发
  PATH 门禁，一个是孙进程启动的偶发前提不成立。
- `explain` 实测：精确命令 `allow (default)`；夹带 / `Get-Process` /
  `-DisableTamperProtection` 全部 `deny (builtin:shell-host)`。
- 部署：产物 SHA256 `DA93294D…72EBE9629DD2A25AC7362036721BF997`，经 `Start-Process -Verb
  RunAs` 提权 `Conduit update` 成功（Medium 会话直接 update 报"提权进程未成功完成"），
  部署后 hash 一致，`doctor` 全绿。

## 关键结论：源码放行 ≠ 能关杀毒

经 conduit 以 SYSTEM 执行精确命令，审计事件显示 `decision=allow` / `exit=0` / `run_id=1a24ea…`，
命令确实执行了。但 `RealTimeProtectionEnabled` 仍为 `True`，`DisableRealtimeMonitoring` 仍为
`False`——**Windows 篡改防护（注册表 `TamperProtection=1`）把 SYSTEM 的修改也静默拦下**。

分层结论：

| 层 | 状态 |
|---|---|
| Conduit builtin 拦截 | 已解除（精准放行） |
| Conduit 策略层 | allow（default_decision=allow） |
| SYSTEM 执行 | 成功，exit 0 |
| Windows 篡改防护 | **拦截，状态未变** |

用户此前在管理员 PowerShell 里执行 `Set-MpPreference` 同样无效，也是这一层拦的；
提权（管理员或 SYSTEM）解决不了它。

## 下一步

1. 要真正关实时防护，必须在 **Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 篡改防护**
   GUI 里把开关关掉（命令行/提权都绕不过）。但此前尝试该步骤时用户报告"可以了"却未生效，
   `TamperProtection` 仍为 1，需确认 GUI 那步是否真的点到了。
2. 篡改防护关掉后，经 `cdt exec powershell.exe -NoProfile -Command 'Set-MpPreference
   -DisableRealtimeMonitoring $true'` 即可关实时防护，跑工具箱，完事用 `$false` 恢复。
3. 若决定不做，源码这次改动仍成立（能力补齐、边界收窄），可提交；否则用 git 回滚到
   `2338604` 之前的干净态。

## 变更文件

```
src/policy.rs                              is_defender_realtime_toggle + builtin_deny 例外 + 2 测试
CHANGELOG.md                               Unreleased/Added 一条
docs/handoff/defender-realtime-toggle.md   本文件
docs/handoff/CURRENT                       指向本任务
```
