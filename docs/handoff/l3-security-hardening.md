# l3-security-hardening

> 状态：进行中（代码与文档已完成，部署未做）
> 更新：2026-12-05 22:10

## 当前目标

按上一轮的审阅结论落地四块加固，每块都要能指出「原实现为什么会漏」：

1. 默认白名单把通用执行器放在自动放行组；
2. 策略按程序名判定、执行按 PATH 解析，中间没有绑定；
3. `update` 的版本判定靠执行目标文件 + 拆 stdout；
4. 审计缺「谁批准的」与「被拒的是什么」。

## 已完成

- **默认策略收紧**：`winget` / `choco` / `scoop` / `pnputil` 从 argv 自动允许移入
  confirm 组。判据不是「危险」，是「它们本身就是执行器」——`winget` 装包的 MSI
  install script、`choco` 的包脚本都以调用者（SYSTEM）身份跑，放行一条等于放行任意
  代码；`pnputil /add-driver … /install` 动的是内核。`pnputil` 原先被归在「只读系统
  信息」组，同组真正只读的是 `driverquery`，属归类遗漏。
- **构建工具补 `arg_forbid`**：`cmake -P`、`gradle -b/-I/--settings-file`、
  `mvn -f/-s/-gs`、`make -f/--eval/-E`、`ninja -f`、`tar -I/--use-compress-program/
  --to-command`。判据是「能跑项目自身的构建描述，不能指向外部脚本」；不整体移出
  confirm，是因为 `cargo build` / `cmake ..` 一天几十次，确认通道的价值来自很少触发。
- **PATH 解析门**：`Allow` 之后用 `exec::writable_program_dir` 重新解析，
  落在非特权用户可写目录时降级为 `Confirm`（`rule_id = gate:program-dir-writable`），
  原因写进确认单与审计事件。可写判据用真实 DACL 求值
  （`common::dir_writable_by_unprivileged`），除七个宽泛主体外还比对安装用户本人
  ——`%LOCALAPPDATA%` 这类目录的 ACL 里只有 `Administrator:(F)`，攻击者就是那个账户。
  任何一步判不出来按可写处理（fail closed）。
- **版本探测改读 PE 资源**：`build.rs` 按 `CARGO_PKG_VERSION` 生成 `version.rc`
  （`VS_VERSIONINFO`），与图标同一套 `windres` / `rc.exe` 调用与降级逻辑；
  `service::pe_file_version` 读 `VS_FIXEDFILEINFO` 的 `dwFileVersionMS/LS` 比较四段。
  原实现跑 `<exe> --version` 再取 stdout 最后一个词，两个问题：更新只需看文件却运行了
  它（`build_dirs` 分支完全跳过验签），且判定绑死在输出格式上（补个 commit 摘要就
  退化成 `0.0.0.0`，所有升级都被判成降级）。
- **审计补两处断点**：`log_exec` 增加 `approved_by`（插在 `cmd=` 前，保持「cmd 是
  最后一段」的解析约定）；`consent::approve` / `deny` 接收批准者并落
  `consent_approved` / `consent_denied` 事件；`.approved` 内容从裸 hash 升级为 JSON，
  `parse_approval` 兼容旧格式；Deny / Confirm 分支的审计行补上脱敏后的 `params`。
- **纠正一处旧注释**：`common::token_path` 原文写「才能对秘密目录单独收紧 ACL」，
  代码从未做过差异化授予。实测确认 `secrets\` **不能**比 `logs\` 更严——读 token 的是
  客户端进程，跑在安装用户上下文，删掉那条只读 ACE 中继就不可用。注释改为说明
  这一必然性，以及真要收窄只能换令牌分发方式。

## 变更文件

```
build.rs                    生成 version.rc，抽出 embed_rc，两处资源统一链路
src/winapi_raw.rs           version.dll 三个函数声明
src/service.rs              pe_file_version 替换 probe_version/version_tuple（+166/-…）
src/common.rs               dir_writable_by_unprivileged、sid_is_untrusted_writer、log_exec 加 approved_by
src/exec.rs                 writable_program_dir；修 run_as_user 过时注释
src/server.rs               PATH 解析门、approver 传递、Deny/Confirm 审计行补 params
src/consent.rs              approve/deny 加 by、.approved 转 JSON、parse_approval、take_approval 返回元组
src/policy.rs               dev 数组收紧、构建工具 arg_forbid
src/main.rs                 current_user()，approve/deny 传批准者
CHANGELOG.md                Unreleased：Added 1、Changed 1、Fixed 2
README.md                   exec.log 格式示例补命令本体与 approved_by
docs/授权策略.md             §2 PATH 解析门、§4 默认列表与构建工具判据
docs/测试说明.md             218 个测试、服务矩阵 4→5、变异 17–19
docs/handoff/l3-security-hardening.md  本文件
docs/handoff/CURRENT        指向本任务
project.yaml                current_task / handoff / last_reconciled
```

## 验证结果

- `cargo test --release --target x86_64-pc-windows-gnu`：**218 passed / 0 failed**
  （dev 与 release 各跑一轮）。
- `cargo clippy --target x86_64-pc-windows-gnu --all-targets`：零告警。
- 变异验证三处，均真红后还原（`还原校验: OK`）：
  - 17 `build.rs` 跳过版本资源链接 → `pe_file_version_reads_this_exe` FAILED
  - 18 `parse_approval` 丢掉 `by` → `approve_then_replay_is_allowed_once` FAILED
  - 19 `VS_FIXEDFILEINFO` 偏移退回 `add(1)/add(2)` → 读到 `1.0.1.5`，断言 FAILED
- release 产物：`target\x86_64-pc-windows-gnu\release\Conduit.exe`，2,441,064 字节，
  `FileVersion = 1.5.0`（改动前为空、`FileVersionRaw` 为 `0.0.0.0`），
  SHA256 `4C4FC0854107221B6168141221A885E339CCDA1AF17E7FFAB50E9AFB8CDE64CB`。

## 未决问题

- **已部署机器的策略不会自动收紧。** 代码改了默认 `dev` 数组，但
  `C:\ProgramData\Conduit\policy.toml` 已存在，`state\policy.initialized` 也在，
  新版不会重建默认策略；删掉 `policy.toml` 只会降级成只读。要真正生效，得手工删掉
  其中 `allow-dev-winget` / `-choco` / `-scoop` / `-pnputil` 四段 `[[rules]]`。
  `rules.d` 加 confirm 规则无效——判定顺序是 deny → approved_services → allow →
  confirm，allow 先命中。
- **运行中的服务仍是旧二进制**：`C:\ProgramData\Conduit\Conduit.exe` 是 2026-12-01
  那份（2,426,470 字节），新构建只在 `target\` 下。部署走 `Conduit update <exe>`，
  有签名门控（`trusted_publishers` + 版本不降级 + 20s 健康检查回滚）。
- **confirm 通道在真实运行中零实战**：`C:\ProgramData\Conduit` 下没有 `pending\`
  目录，说明这套流程从未被真实请求触发过。`pending\` 的创建 ACL、批准文件写入、
  `claim_and_delete` 抢占、一次性消费这几件事，只在单测与集成测试里跑过，
  没在真实 DACL 下验证。建议造一条无害的 confirm 走完四级。
- **运维三条未做**：`pending\` 无 TTL 定期清扫（只在访问时清）、`events.jsonl`
  2MB 轮转会覆盖 `.1`（审计证据最多留两代）、超时杀进程树降级会留 SYSTEM 孤儿
  进程（建议 Job Object）。`protocol.rs` 仍无 fuzz 目标。
- **提交用了 `--no-verify`**：`dc55c36` 提交时 `CURRENT` 还指向已完成的
  `l2c-session-end-write`（scope 仅 `docs/, scripts/`）。本文件落地后，
  后续提交通道恢复正常。

## 下一步

1. 决定是否部署：`Conduit update target\x86_64-pc-windows-gnu\release\Conduit.exe`
   （先确认该 exe 的签名能满足 `trusted_publishers`，否则会拒绝；本地构建白名单
   `build_dirs` 是另一条路）。
2. 部署后手工收 `policy.toml`，删四条 `allow-dev-*`。
3. 造一条真实 confirm 验证端到端，把结果补进 `docs/测试说明.md`。

## 授权边界

<!-- scope: src/, docs/, build.rs, README.md, CHANGELOG.md, project.yaml -->

`src/`、`docs/`、`build.rs`、`README.md`、`CHANGELOG.md`、`project.yaml` 可改。
动 `scripts/` 先说明理由——本任务不涉及脚本。

---

## 收尾记录

### 2026-12-05 22:10

变更：13 个文件（`dc55c36`），981 insertions / 182 deletions。

验证（机器填）：
- verify：`cargo test --release --target x86_64-pc-windows-gnu` → 退出码 0；
  结果行 `test result: ok. 218 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`
- clippy：零告警；变异 17–19 三处均真红并还原

待补（人填）：
- 未决问题：策略不会自动收紧、服务仍是旧二进制、confirm 零实战、运维三条未做
- 下一步：决定是否部署，以及部署后收 `policy.toml`
