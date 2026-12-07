# 交接：deny_pending 结构化 op（免 UAC 清 pending）

## 做到哪

新增结构化 op `deny_pending`，agent 经 conduit 以 SYSTEM 身份拒绝**自己的**待确认请求，
无需 UAC。三层都改了：

- `policy.rs`：`OpKind::DenyPending` + `as_str`；`evaluate()` 里在降级/disabled 判定之前
  恒定返回 `Allow`（`policy:deny-pending`），不受 mode / default_decision 影响。
- `protocol.rs`：验证白名单加 `deny_pending`。
- `server.rs`：`op_from_str` 映射；`run_structured_op` 新增 `caller` 参数；执行分支先
  `consent::load` 比对 `req.caller` 与当前 caller，不等则报「越权」，等则 `consent::deny`。
- `main.rs`：`do_deny` 优先走管道 op（先探测 token+连接），成功即返回；仅管道不可用时
  回退 UAC 自助提权。

新二进制 `B0A67D85…` 已部署。CHANGELOG 已记。

## 为什么这么设计

- **只放 deny，不放 approve**：拒绝只收缩授权面（撤销请求/撤销已批准），approve 是放行，
  必须人工。approve 一行没动。
- **归属校验在服务端**：caller 来自 `GetNamedPipeClientProcessId` 解析，不信客户端声明。
  只允许拒自己发起的，防止一个 agent 清掉别人的队列。
- **恒定 allow**：若让这条 op 受 mode 约束，strict/disabled 下又清不掉，死锁重现。

## 实测结论

- 造 `reg query HKLM` confirm → `Conduit deny <id>` 普通权限 → 0.04s、无 UAC、pending 清空；
- 审计落 `consent_denied`；
- approve 仍报「需要管理员」；
- 无效 ID → 服务端报「找不到待确认请求」，不回退 UAC。

## 验证状态

- 新增 3 测试全过：`deny_pending_is_allowed_in_every_mode`、
  `e2e_deny_pending_rejects_foreign_requests`、`e2e_deny_pending_clears_own_request`。
- 全量 251 passed / 2 failed；2 个失败是既有 PATH 门禁问题（`whoami` 解析到可写目录被判
  confirm），与本次改动无关，上一轮 `git stash` 基线已确认。
- clippy 零告警、`cargo fmt --check` 干净。

## 剩余边界

- 无。原先「完全无人值守」的缺口已补齐。
- 回退路径（无令牌/服务未起）仍需 UAC，属兜底，正常部署下不会走到。

## 前一轮（已并入）

上一步给 `do_deny` 加的自助 UAC（`relaunch_self_elevated`）保留为回退路径，
不再是主路径——正常部署下有令牌能连管道，直接走 `deny_pending`。
