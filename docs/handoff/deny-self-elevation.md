# 交接：deny 自助 UAC 提权

## 做到哪

`do_deny`（`src/main.rs`）改为非提权时调用 `relaunch_self_elevated(["deny", id])`，
复用 `update` 既有的 UAC 自拉起路径。新二进制已编译（`14B3D256…`）并经 `Conduit update`
提权部署到 `C:\ProgramData\Conduit\Conduit.exe`。CHANGELOG 已记。

## 为什么这么改

agent 触发 confirm 后留下 pending，但：
- pending 目录 ACL 只允许 ADMIN/SYSTEM 写，当前用户只有 RX；
- `approve`/`deny` 原来都要显式管理员；
- 经 conduit exec 执行 `Conduit.exe deny` 会被 `builtin:self-protect` 拦（参数指向
  `C:\ProgramData\Conduit`）。

三条路都堵死，形成死锁。deny 是安全方向（只撤销请求、不放行命令），
所以给它自助 UAC；approve 保持显式管理员。

## 实测结论

- 造 `reg query HKLM` confirm → pending 出现一条；
- 普通权限跑 `Conduit.exe deny <id>` → exit=0，UAC 自助提权，pending 清空；
- 审计 `events.jsonl` 落 `consent_denied`；
- 同一 ID 跑 approve → 仍报「需要管理员」，exit=1。安全边界守住。

## 验证状态

- `cargo test`：247 passed / 2 failed；2 个失败是既有 PATH 门禁问题
  （`e2e_argv_allowed_by_policy_runs_without_confirmation`、
  `e2e_user_config_cannot_inject_rules`），`git stash` 跑基线为 246 passed / 3 failed，
  确认改动没引入新失败。
- `cargo clippy --all-targets -- -D warnings`：零告警。
- 新增测试 `only_deny_gets_self_elevation_not_approve`（源码级断言，守住 approve 不放开）。

## 下一步 / 剩余边界

- 完全无人值守：当前 deny 仍需人工点一次 UAC。若要做成零交互，需新增结构化 op
  （服务端以 SYSTEM 只写 `.denied`，不碰 `.approved`），属于较大改动，先不碰。
- 若要把「agent 自助清 pending」写进规则，见 `RULES_SHELL` §八的 confirm 分支：
  目前写的是「能提权时用提权执行，不能就交还用户」，新行为属于「能提权」那条。
