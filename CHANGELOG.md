# Changelog

本文件记录 Conduit 的版本变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Fixed

- **归属判定只看显示名，域解析退化时会 fail-open。** `deny_pending` 用
  `req.caller.eq_ignore_ascii_case(caller)` 判归属，而 `caller` 是
  `LookupAccountSidW` 的可读结果 —— 域不可达时两侧都可能退化成 `pid=N`，
  「别人的单子算成自己的」于是条件性成立。修法：`PendingRequest` 增
  `caller_sid`（由管道对端令牌解析，纯本地、无域控往返），归属判定 SID 优先、
  缺失时才退回比名字；旧请求文件没有该字段，读回 `None` 走兼容分支。
- **同账户多窗口互相清队列。** 授权粒度是 Windows 身份，服务端分不出同一个人的
  两个 agent 窗口，`deny --all-mine` 会把两边混在一起。新增 `CONDUIT_SESSION`
  环境变量（协议字段 `session`，客户端自报，字符集与长度都受限），服务端记录并
  参与归属过滤；两侧都有标签时才比较。它是**软隔离，不是安全边界** ——
  同账户可伪造，真正的越权防线仍是 SID。
- **`policy_edit` 被 `default_decision = allow` 顺带放行。** 默认策略里没有
  `policy_edit` 规则，autonomy 模式下直接 allow，持令牌者写一个
  `bypass_builtin = true` 就绕过全部内置拦截（self-protect 除外）。现在未命中
  显式 allow 规则时统一降级为人工确认（`default:policy-edit-confirm`）；
  显式授权仍然可用，不把自动化场景一刀切堵死。
- **Defender 例外不认结尾分号。** `Set-MpPreference -DisableRealtimeMonitoring $true;`
  这种书写习惯被当成夹带拒绝。改为剥离**结尾单个**分号后再判定；`$true;;` 与
  `a; b` 仍然拒绝 —— 放行的是书写习惯，不是分号本身。
- **两条 e2e 用例依赖宿主 PATH。** `e2e_argv_allowed_by_policy_runs_without_confirmation`
  与 `e2e_user_config_cannot_inject_rules` 用裸名 `whoami`，命中 PATH 里
  PortableGit `usr\bin`（Users 可写）的解析门禁而红。门禁本身是对的（服务端以
  SYSTEM 的 PATH 解析），改用 System32 绝对路径，断言不再受机器环境影响。
- **孙进程用例并发时红在「前提不成立」。** 父进程退出后 `run_child` 立刻关 Job，
  孙进程来不及写 `inner-started` 就被清掉，用例把它误判成「没启动」。改为父进程
  等到标记落地再退出，消除了这个竞态；Job 失效时仍会红在「孙进程活下来了」。
- **安全：Defender 精确例外可被 `-Command` 尾随参数绕过（任意 SYSTEM 命令执行）。**
  `is_defender_realtime_toggle` 原来只看 `-Command` 的下一个参数，而 PowerShell 会把
  `-Command` 之后的**所有**参数用空格拼接后当脚本执行（实测
  `-Command 'Write-Output A' '; Write-Output B'` 两行都跑）。于是
  `["powershell","-Command","Set-MpPreference -DisableRealtimeMonitoring $true","; icacls …"]`
  能过例外，且因为例外提前 `return None`，连 `builtin:self-protect` 也一起跳过。
  修法：`-Command` 必须是最后一个参数（`i + 2 == args.len()`）；前置开关只认
  `-NoProfile/-NoLogo/-NonInteractive/-ExecutionPolicy/-WindowStyle`，其余（如
  `-EncodedCommand`）一律不匹配；命令体禁引号；例外只跳过 shell-host / downloader /
  destructive，**self-protect 继续执行**。新增三条反例测试。
- **confirm 去重不比对发起方，后到者拿到别人的待确认单。** `consent::create` 原来只比
  参数哈希，服务端把复用到的 `pending.id` 当成本次调用方的确认单返回，而 `deny_pending`
  的归属校验只放行发起方 → 调用方手里有一条自己处理不了的请求，重放同一命令又复用同一条，
  卡到 TTL 到期（双 agent / 多会话同账户场景）。修法：复用条件加
  `existing.caller.eq_ignore_ascii_case(caller)`，不同发起方各留一份；新增
  `create_dedupes_only_within_same_caller` 测试。确认单同时写明「同命令的待确认项共享
  同一份批准：谁先重放谁执行，批准随即被消费，其余需重新审批」。

### Changed

- **`deny` 不再自动弹 UAC。** 上一版在管道不可用时 `relaunch_self_elevated`，非交互
  环境里就是卡在等人点确认，超时后回一句「部署目录未改动」，agent 既不知道怎么修也不知道
  该不该重试。现在三种前置条件分别给结论并带退出码：无令牌 / 令牌格式异常 → 5（并提示
  不要重试，格式坏了重试会触发按身份的鉴权限流）；服务连不上 → 6（提示 `Conduit start`
  或管理员终端直写）；已提权 → 直写（管理员代拒别人的请求，保留原语义）。
- **`deny` 失败信息降噪**：服务端原因只由 `[relay error]` 打一次，不再追加一句重复的
  「拒绝请求失败」；单 ID 失败不再补「1/1 条失败」汇总。
- **越权报错不回显对方身份**（`owner`/`caller` 只进审计 `deny_pending_forbidden`），
  避免借同参数去重读别人的账户名。
- **`deny` 前置状态判定**：新增 `consent::state`（pending/denied/approved/expired/missing/
  invalid）。重复拒绝是幂等成功、已过期直接告知无需拒绝（都 exit 0）；ID 不存在 / 格式非法
  exit 2，不再和「已过期」「已执行」混成一句「可能已过期或已处理」。
- **执行 Defender 例外命令后追加复核提示**：篡改防护会把修改静默忽略、进程仍 exit 0，
  现在 stdout 末尾明确写「退出码 0 ≠ 已生效，请用 Get-MpPreference 核对」。

### Added

- **`Conduit pending --json | --ids`**：agent 不必再解析中文表格取 ID。`--json` 带
  `id/op/params/target/risk/caller/caller_pid/created_at/expires_in_secs/mine`，
  `mine` 标出「是否本调用方发起」（决定这条能不能 deny）。未知参数报错而不是静默忽略。
  人类可读格式里，他方提交的请求会标注「你不能 deny，需其本人或管理员处理」。
- **`Conduit deny <id>... [--all-mine]`**：支持多 ID 与批量清理自己的队列，
  不再「`deny a b` 只处理 a 却 exit 0」。
- **结构化 op `deny_pending`：agent 免 UAC 清自己的待确认请求。** 服务端以 SYSTEM 身份
  只写 `.denied`（`consent::deny`），并按管道对端身份校验「只能拒本调用方自己发起的请求」，
  越权直接报错。策略层对这条 op 恒定 `allow`（`policy:deny-pending`），不受 mode /
  `default_decision` 约束——它只收缩授权面、不放行任何命令，若被 strict/disabled 挡住
  就又回到「agent 清不掉自己造的 pending」的死锁。客户端 `Conduit deny <id>` 优先走管道
  op，实测 0.04s、无 UAC。
  `approve` 保持显式管理员，绝不自动提权。
  新增测试：`deny_pending_is_allowed_in_every_mode`（四种 mode 全 allow）、
  `e2e_deny_pending_rejects_foreign_requests`（越权拒绝且不删他人请求）、
  `e2e_deny_pending_clears_own_request`（正向清队列）。

- **deny 支持自助 UAC 提权，解开 agent 自造 pending 的死锁。**（已被上方「deny 不再
  自动弹 UAC」取代：自助清理改走管道 op，不再需要 UAC；本条仅留作历史。）`do_deny` 在非提权时
  复用 `update` 既有的 `relaunch_self_elevated`，弹一次 UAC 后以管理员身份完成拒绝；
  之前 agent 触发 confirm 后，pending 目录 ACL 只允许 ADMIN/SYSTEM 写（`KING\Administrator`
  只有 RX），而 `approve`/`deny` 都要显式管理员，agent 清不掉自己造的请求，只能留给人工。
  拒绝是安全方向的操作（只撤销请求、不放行命令），所以允许自助；**approve 保持显式管理员，
  绝不加自动提权**，新增源码级测试 `only_deny_gets_self_elevation_not_approve` 守住这条边界。
  实测：造一条 `reg query` confirm → 普通权限 `Conduit deny <id>` → pending 清空、审计落
  `consent_denied`；同一 ID 跑 approve 仍报「需要管理员」。
  **边界**：仍需人工点一次 UAC；完全无人值守要加新的结构化 op（只写 `.denied`），本次未做。

- **精确例外：经中继开关 Defender 实时防护。** 新增 `is_defender_realtime_toggle`，
  只对 `powershell/pwsh -Command "Set-MpPreference -DisableRealtimeMonitoring $true|$false"`
  这一条精确命令跳过 `builtin:shell-host` 与 `builtin:destructive` 拦截，交回策略层判定。
  判据写死在代码里：命令体恰好三个 token、程序名只认 powershell/pwsh、值只认
  `$true/true/1` 与 `$false/false/0`，出现 `;`、`|`、`&`、`(`、`` ` `` 等拼接符一律不匹配。
  其余 powershell 用法、其他 Defender 选项（如 `-DisableTamperProtection`）、
  非 powershell 的 `set-mppreference` 仍被内置保护拒绝。新增两个测试覆盖放行与收窄边界。
  **注意**：这只解除 Conduit 一侧的拦截；Windows 篡改防护（TamperProtection=1）开启时，
  即使以 SYSTEM 执行，`Set-MpPreference` 仍会被 Windows 静默拒绝——实测执行 exit 0
  但 `DisableRealtimeMonitoring` 保持 False。要真正关实时防护，须先在 Windows 安全中心
  GUI 里关闭篡改防护。

- **CI 补上格式与静态检查（`.github/workflows/ci.yml`）。** 现有的 `build-gnu` job
  只做 `build.sh` + `cargo test`，`rustfmt` 差异和 clippy 告警都拦不住——而正是
  这类问题曾长期潜伏（rustfmt 组件没装、153 处差异无人发现）。现在在构建之后加两步：
  `cargo fmt --check`，以及
  `cargo clippy --release --target x86_64-pc-windows-gnu --all-targets -- -D warnings`。
  两步放在 gnu job 而不是 msvc job：gnu 与本机 target 一致，本地已验证零差异、零告警，
  CI 结论可直接对照；msvc 路径没在本机验过 clippy，不拿它当门禁。clippy 排在 build
  之后，复用已编译依赖，增量耗时很小。

## [1.6.0] - 2026-12-06

### Added

- **帧层抽出 `src/framing.rs`，补上能真正跑的 fuzz。** `FrameBody` 原本长在
  `protocol.rs` 里，和 `PeekNamedPipe`、`CreateFileW` 这些 Win32 I/O 混在一起；
  而它守的恰好是最贵的那个缺陷——帧头只有 4 字节，未鉴权的连接声明 16MB，
  `read_frame_timeout` 发生在令牌校验之前，按声明长度预分配就能把 SYSTEM 服务推高。
  更麻烦的是这层**没法 fuzz**：`cargo fuzz` 的 target 必须挂在 lib 上，项目是纯
  bin crate；libFuzzer 需要 nightly + ASAN，而 `x86_64-pc-windows-gnu` 上没有可用的
  sanitizer 运行时。
  现在纯逻辑（`FrameBody`、`FRAME_CHUNK`、`declared_len`、`declared_len_ok`）独立成
  `src/framing.rs`，不碰任何 Win32 API；`src/lib.rs` 只暴露它；fuzz target 在
  `fuzz/fuzz_targets/framing.rs`，输入前 4 字节当帧头、其余按 `chunk_for` 切块喂入。
  实测（WSL / Ubuntu 24.04 / nightly 1.102 / clang 17）：60 秒 12,534,130 次执行、
  约 205k exec/s、零崩溃；累计 45 个覆盖边。变异验证：把 `new` 改回
  `Vec::with_capacity(len)`，15 秒内产出 crash、`cargo fuzz run` exit 77。
  代价是同一份 `framing.rs` 被 bin 与 lib 各编一次（模块很小），换来跨平台、
  可长期复跑的护栏。

- **`scripts\policy-check.ps1`：表驱动断言部署策略。** 每行 `{Name, Args, Expect}`，
  逐条跑 `explain` 并对输出正则断言，任一失配 `exit 1`。起因是同一天凭肉眼读
  `explain` 输出，把 `cmd /c winget install …` 的 `deny` 误记成 `confirm` 生效。
  首版六条覆盖三开关边界（shell-host、包管理器 confirm、未知程序 confirm(default)、
  allow 规则、`--shell`）。断言只匹配 ASCII 的 `decision + (reason)`，不碰中文标签。
  注意：脚本自身必须是纯 ASCII，否则 `powershell -File` 解析失败且不留日志。

- **`pending\` 的待确认请求按 TTL 自动清扫。** 以前只有访问时才顺手清，长期没人
  处理的请求会一直躺在盘上 —— 而 `<id>.req.json` 里存着**命令原文与 cwd**，
  等于把「这台机器上跑过什么」永久留在盘上，确认列表也越来越长。
  新增 `consent::prune_pending(dir, max_age)`，在服务启动（两个 serve 入口）时跑一次，
  上限 `PENDING_MAX_AGE_SECS` = 24 小时。判据是**文件 mtime** 而不是
  `expires_at_unix`：过期只表示不能再批准，保留现场对排障有用（能看到它当时请求了
  什么、为什么过期）；`confirm_timeout` 默认 300 秒，一天没人处理的请求已可确定是
  僵尸。三个后缀（`.req.json` / `.approved` / `.denied`）各按自己 mtime 判断，
  于是「请求被消费、标记还留着」这种孤儿也能清掉。目录不存在（真实运行里
  `pending\` 从未被创建）返回 0，不报错。
  调用点放在 `set_enabled` 之前：那一步收紧 ACL 之后非 SYSTEM 进程就删不动了。
  验证：`prune_pending_removes_stale_and_keeps_fresh`（3 个超龄文件删除、1 个新鲜
  请求保留）、`prune_pending_tolerates_missing_dir`。变异：把 mtime 判据改成恒真，
  前者报 `left: 4 / right: 3` FAILED。

- **`jobs\` 按数量与年龄自动修剪。** 后台作业输出原本只增不减：`Conduit jobs`
  每次把目录里所有 `.json` 读进内存排序，几千份之后列表本身开始拖；`.out` 是完整
  stdout，一次 `cargo build` 几十 MB，压在系统盘上没有上限。
  现在 `exec::prune_jobs` 在**服务启动**与**每次新建作业**时各跑一次，判据三条：
  超过 `JOB_KEEP`（200 份）的按 mtime 从旧到新删；超过 7 天的一律删（输出可能含
  敏感路径与参数）；没有 `.json` 的孤儿 `.out`/`.err` 按 7 天线清。
  四种情况不动：`state = running`（进程还在往里写）、一小时内刚落地的（用户可能正
  要去 `Conduit jobs <id>` 看）、还在 200 名内的、`asu-` 前缀（`as_user` 的临时文件）。
  前台 `Conduit server` 的修剪放在 `set_enabled` **之前**：那一步会把数据目录 ACL
  收紧到安装用户只剩 `R`，之后再删就删不动了。
  实测：隔离数据目录里造 3 份 30 天前的作业 + 1 份当天的，启动服务后 9 个旧文件
  全部消失、当天那份的两个文件保留。变异验证：`excess` 恒 0 后
  `prune_jobs_keeps_newest_n_and_removes_outputs` FAILED；去掉 `running` 守卫后
  `prune_jobs_spares_running_and_fresh` FAILED。
- `scripts/check-sync.sh`：收尾一致性检查。改 `project.yaml` 里 `public_paths`
  的文件却没动 `docs_to_update`、或改 `config_paths` 却没更新 `env_example` 时
  返回 1 并列出漏项；默认对比「未提交改动 + 最近一次提交」，`--base <ref>` 可指定
  基准。非 git 项目跳过。已接入 `scripts/session.sh end`。
- `scripts/session.sh end` 的收尾记录改为结构化追加：`## 收尾记录` 父段下按
  `### <时间>` 累加子段，机器能确定的部分（变更清单、check-sync 结论、可选
  verify 结果）由脚本填好，只留「未决问题 / 下一步」两行给人补。新增
  `--yes`（跳过 `yes` 确认，管道与 agent 场景用；同一分钟重复 `--write`
  判定为幂等，不再堆出多个同名标题）和 `--verify`（跑 `project.yaml` 的
  `verify` 命令，记录退出码与结果行）。
- **构建期嵌入 `VS_VERSIONINFO`。** `build.rs` 按 `CARGO_PKG_VERSION` 生成
  `version.rc`，与图标走同一套 `windres` / `rc.exe` 调用与降级逻辑（编译器缺失时
  只告警、不阻断构建）。版本号因此落在签名覆盖范围内 —— 改了它签名就失效，
  成为 `update` 判断「拒绝降级」时唯一不可伪造的输入。
- **`Conduit doctor` 补三项检查，并在有 FAIL 时返回非零退出码。**
  新增：
  1. **数据目录 ACL**（`verify_dir_acl`）+ **安装用户执行位**（`dir_ace_mask` 断言
     `FILE_EXECUTE`）。2026-12-05 实测故障的正主：数据目录只授 `R` 时
     `Conduit.exe` 跑不起来，而非提权可用正是这个中继的存在理由。以前 doctor 不查，
     故障只能表现为「命令跑不起来」，没人知道是 ACL。
  2. **管道连通性**（`WaitNamedPipeW` 1ms 探测）。服务 RUNNING 与管道可连是两件事，
     客户端被 ACL 挡住或实例全忙，表现都是「叫不动」。
  3. **旧规则残留**（`policy::stale_tightened_rules`）。`policy.toml` 已存在时新默认
     不会重建，`winget`/`choco`/`scoop`/`pnputil` 四条会继续以 allow 生效；
     判定顺序 allow 先于 confirm，`rules.d` 补规则也盖不住。只查这四条、不广撒网
     —— 打出来 55 条 `allow-dev-*`、其中大半是 autonomy 模式有意放行的构建工具，
     一起报会教人删掉正常配置。
  退出码改为有 FAIL 时返回 `Err`（进程退出 1）：doctor 的主要用法之一就是被脚本或
  Agent 调用，打印一堆 FAIL 却 `Ok(())` 等于让调用方以为一切正常。
- **`policy_decision` 审计事件增加 `cwd_writable`。** 表示本次请求的工作目录是否
  对非特权用户可写。它不参与判定，只做记录：`CreateProcess` 的 `lpCurrentDirectory`
  决定子进程当前目录，`LoadLibrary("x.dll")` 这类相对名加载会搜当前目录，
  于是「用户可写的 cwd + SYSTEM 子进程」是一条已知的 DLL 侧加载面。
  为什么不像程序目录那样降级为确认：程序目录命中可写是异常信号（`git` 正常只该在
  只读系统目录里），而 cwd 落在用户自己的项目目录是**正常用法**，一律降级会让
  中继退回「每条命令都要人工点一次」。记录而不拦，是这个位置唯一合理的取舍。

### Changed

- **`default_decision` 从 `confirm` 改为 `allow`。** 消费者是 AI：落进 confirm
  的命令会停在 `pending\` 等人批，而批准确认要管理员终端，AI 自己批不了——白名单
  外的命令因此全部断链。用户逐项确认后选择放行表外命令，换来无人值守可用。
  仍在生效的闸：内置保护（shell 套壳、磁盘/引导/服务删除、破坏性参数、自我保护）、
  `deny` 规则、`--shell` 的 `default:shell-confirm`、以及各 confirm 规则。
  代价说清楚：表外命令不再有任何人工确认，写错一条就直接以 SYSTEM 执行，审计日志
  是事后唯一的凭据。改前备份 `policy.toml.bak-20261206-062241`，可一条命令回滚。
  验证：`notepad.exe` / `brokenapp.exe` → `allow (default)`；`exec -- ping …` 端到端
  exit 0；`winget` / `sc stop` / `reg delete` 仍 `confirm`；`cmd /c`、`sc delete`
  仍 `deny`；`policy-check.ps1` 13 例全 PASS。

- **`scripts\test.ps1` 把格式检查并入测试流程。** 这一轮才发现 `rustfmt` 组件
  从来没装，`cargo fmt --check` 一直直接报错，153 处格式差异长期没人看见 ——
  「靠人记得去跑」的检查等于没有。现在每次跑测试先执行 `cargo fmt --check`，
  再单独用 `rustfmt --check` 覆盖不在 workspace 里的 fuzz target；格式不合规整体
  `exit 1`，人类报告与 `-Json` 都带结论（`Fmt` / `FmtFiles`）。工具链缺 rustfmt
  时记「跳过」而不是失败，避免把工具不全误报成代码不规范；`-SkipFmt` 留给需要
  秒过的场景。

- **Windows 专属依赖移入 `[target.'cfg(windows)'.dependencies]`，并新增 `[lib]` 只暴露帧层。**
  目的是让 `cargo build --lib` 能在 Linux 上编译，从而用 libFuzzer + ASAN 覆盖帧层
  （`x86_64-pc-windows-gnu` 没有可用的 ASAN 运行时，Windows 上这条路走不通）。
  Windows 侧二进制不受影响：`default-run` 与产物一致，`build.rs` 本来就按
  `CARGO_CFG_TARGET_OS` 提前返回。

- **`events.jsonl` / `exec.log` 的轮转从「只留一代」改成代数链。** 原实现改名 `.1`
  就结束，下一次轮转直接把 `.1` 覆盖掉，实际只有当前 + 一代（4MB）。`exec.log` 是
  事后追责的唯一长期凭据（README 写着「长期保留」），活跃机器上几小时就能把前一天的
  记录顶掉。现在 `rotate_chain` 按代数整体后移：事件流保留 5 代（约 12MB），审计日志
  保留 10 代（约 22MB）。仍然是上限 —— 真要长期存档得靠外部收集，不是本地文件能解决的。
  链尾的 `.N` 由最后一次 rename 覆盖，不需要单独 `remove`（第一版写过这个删除，
  测试咬不住，说明是死代码，已删）。
  变异验证：把链循环改成空循环后 `rotate_chain_keeps_requested_generations` FAILED；
  把阈值改成 `u64::MAX` 后 `log_file_rotates_chain_when_exceeding_max` FAILED。

- **默认策略收紧：包管理器与驱动安装不再自动放行。** `winget` / `choco` / `scoop` /
  `pnputil` 从 argv 自动允许组移入 confirm 组。这四个程序的价值就是「以 SYSTEM
  执行第三方脚本」（MSI 的 install script、Chocolatey 的 PowerShell 包脚本）或
  「改内核状态」（`pnputil /add-driver … /install`），放行一条就等于同时绕过
  「不允许间接执行」与「不允许不可逆破坏」两条边界。`docs/授权策略.md` §4 原先把
  `pnputil` 归在「只读系统信息」里，是归类遗漏 —— 同段的 `driverquery` 才是只读的。
- **构建工具补 `arg_forbid`，堵「指向外部脚本」这一形态。** `cmake -P`、
  `gradle -b/--build-file/-I/--init-script/--settings-file`、`mvn -f/--file/-s/--settings`、
  `make -f/--file/--eval/-E`、`ninja -f`、`tar -I/--use-compress-program/--to-command`
  均不再匹配自动允许规则。判据与已有的 `cargo install` / `pip install` / `npm run`
  一致：跑**项目自身**的构建描述是正常用途，用参数指向外部脚本就是任意代码执行。
- `consent::take_approval` 返回值从 `Option<String>` 变为 `Option<(String, String)>`
  （请求 ID + 批准者），`consent::approve` / `consent::deny` 各增加一个 `by: &str`
  参数。下游调用点只有 `server.rs` 与 `main.rs`，已同步。

### Fixed

- **`doctor` 在服务刚重启时报假「管道不存在」。** 实测 `sc start` 到管道可连接约
  3.1 秒，而这 3 秒里 SCM 已把服务状态标成 RUNNING；原实现只探查 1 ms，`update`
  之后立刻跑 `doctor` 会稳定看到一次红色 FAIL。假红比漏报更坏——它会训练人忽略红色。
  现在只在「服务确实 Running」且错误为 `ERROR_FILE_NOT_FOUND` 时重试，最长 5 秒；
  服务停着时 76 ms 内就报缺失，ACL 拒绝与实例全忙照旧如实报。
  验证：`update` 后立刻 `doctor` → 全绿（耗时约 2.7 s）；`sc stop` 后 → 76 ms 内
  `FAIL 管道`、exit 1。

- **八条写着「需确认」的规则，`decision` 实际是 `allow`。** `confirm-sc` /
  `confirm-reg` / `confirm-netsh` / `confirm-schtasks` / `confirm-takeown` /
  `confirm-icacls` / `confirm-bcdedit` / `confirm-restart-service` 的 `id` 与
  `note` 都标着「需确认」，实际判定却是放行——`explain sc stop Conduit` 返回
  `allow (rule:confirm-sc)`，`reg delete HKLM\… /f` 同样。部署文件、启动快照、
  本地 hardened 副本三份一致，不是加载失败，是策略本身写错。已全部改回
  `confirm` 并部署（备份 `policy.toml.bak-20261206-055121`）。改后实测：`sc stop`
  → `confirm (rule:confirm-sc)`、`reg delete` → `confirm (rule:confirm-reg)`、
  `takeown` → `confirm (rule:confirm-takeown)`；`icacls` 指向 `C:\ProgramData\Conduit`
  被内置 `self-protect` 先挡，`netsh`/`schtasks`/`bcdedit`/`sc delete` 被内置
  `destructive` 先挡。`scripts\policy-check.ps1` 补七条断言防回归（13 例全 PASS）。

- **`explain` 把整条命令当成一个 program，静默给出假结论。**
  `Conduit explain "winget install 7zip.7zip"` 里那串被当作 program 名：没有规则命中、
  也没有内置拦截，于是落到 `default` 并正常输出 —— 看起来像「规则没生效」，实际是
  传参方式错。这次误判让人一路查到 `Policy::evaluate`、`matches`、`program_eq`
  和策略快照，全是冤枉路。现在未带 `--shell` 且只有一个 token、含空格、又不像
  程序路径（绝对/UNC/相对路径，或带 `.exe`/`.cmd`/`.bat` 后缀）时报错，提示用
  `--shell` 或分开传参。`C:\Program Files\App\app.exe` 这类合法带空格路径不误伤。

- **`enable_privilege` 把「返回 TRUE 但特权没启用」当成成功，失败也不留痕。**
  `AdjustTokenPrivileges` 在 token 里没有该特权时**返回 TRUE**，只把 `GetLastError`
  置成 `ERROR_NOT_ALL_ASSIGNED(1300)`。原实现只看返回值，于是降权链失败时拼进错误
  信息的 `SeAssign=true` 是假的，往下只能从「Access is denied」倒推。
  两处修：判据抽成纯函数 `privilege_enable_ok(ok, last_err)`，`1300` 视为失败；
  调用前 `SetLastError(0)` —— 这个 API 成功时不清理 last_err，不清零就无法分辨
  「这次真成功」和「上一次残留的 1300」。失败时写 `privilege_enable_failed` 事件，
  带 `priv` / `stage` / `last_err`（原来只返回 bool，调用方拼进错误串后错误码就丢了）。
  变异验证：判据退回 `ok != 0` 后 `privilege_enable_ok_rejects_not_all_assigned` FAILED。

- **判定与执行之间补了 PATH 解析门。** 策略按程序名匹配（`program = "git"`），
  实际执行按服务进程（SYSTEM）的**机器级** PATH 解析成绝对路径，两者之间原本没有
  绑定：机器级 PATH 里只要有一个普通用户可写的目录，放一个同名 exe 进来，
  `Conduit exec git status` 就会以 SYSTEM 执行攻击者的程序，而策略看到的名字确实
  是 `git`，照样判 allow。现在 `Allow` 之后会重新解析一次，落在「非特权用户可写」
  目录时降级为 `Confirm`（`rule_id = gate:program-dir-writable`），原因同时写进
  `policy_decision` 审计事件和确认单的风险字段。
  可写判据用真实 DACL 求值（`common::dir_writable_by_unprivileged`），覆盖
  Everyone / Users / Authenticated Users / INTERACTIVE / ANONYMOUS / Guests /
  NETWORK 七个宽泛主体**以及安装用户自己**。后者容易漏：`%LOCALAPPDATA%` 下的目录
  ACL 里既没有 Everyone 也没有 Users，但攻击面就是那个账户本身。
  判据抽成纯函数 `sid_is_untrusted_writer`，以便覆盖「owner 未知」「owner 是别人」
  这类无法在真机上稳定构造的组合。
- 修 `exec::run_as_user` 的过时注释：原文写「服务端分支已不再调用它」，但
  `server.rs` 的 `req.as_user` 分支仍在调用。注释改为说明**为什么不能删那个分支**
  —— 删掉后老客户端发 `as_user: true` 会落进 `else` 以 SYSTEM 执行，比降权失败危险。

- 修 `set_dir_acl_strips_inherited_users_write` 的误报：旧断言对整行做
  `contains("Users") && contains("AD")`，Administrator 身份下临时路径
  `C:\Users\ADMINI~1\...` 同时命中 `Users` 与 `AD`，在实现完全正确时误报安全回归。
  改为按 icacls 的「主体:权限」段解析，只对括号组内的权限 token 判定。
  变异验证：把实现改回 `/inheritance:e` 后该测试仍 FAILED。
- **`update` 的版本探测不再执行目标文件。** 原实现跑 `<exe> --version`、取 stdout
  第一行最后一个词，两个问题叠在一起：更新流程只需要**看**文件，却把它**运行**了，
  而签名只证明「由 `trusted_publishers` 中某张证书签署」，不证明「它就是 Conduit」
  —— 白名单允许挂多张证书，`build_dirs` 命中的本地构建分支更是**完全跳过验签**；
  同时判定被绑死在输出格式上，版本行哪天补上 commit 摘要，`split_whitespace().last()`
  取到非数字串，三段解析共同退化成 `0.0.0.0`，于是**所有升级**都会被判成版本降级
  而拒绝，报错还会写成「目标 0.0.0.0」。现在改读 PE 资源的 `VS_FIXEDFILEINFO`
  （`service::pe_file_version`），比较四段数值；读不到就是 `None` 并跳过检查
  （与旧行为一致），不再存在「解析成 0.0.0.0」这个中间态。
  实现过程中被自己的测试抓到一次真错误：`VS_FIXEDFILEINFO` 的 `[1]` 是
  `dwStrucVersion`（恒为 0x00010000），不是文件版本，误读会把 `1.5.0` 解析成
  `1.0.1.5`。变异验证：把偏移退回 `add(1)/add(2)` 后该测试 FAILED。
- **审计补上「谁批准」与「拒绝了什么」。** `exec.log` 的执行行原先只有
  `<rule_id argv confirmed=true>`：没有命令本体，也没有批准者。而批准文件
  （`pending\{id}.approved`）在 `take_approval` 消费时即被删除，`events.jsonl`
  又会按 2MB 轮转覆盖 —— 事后要回答「这条 SYSTEM 命令是谁批准的、攻击者到底试了
  什么」，两处都没有答案。现在 `consent::approve` / `deny` 接收批准者并落
  `consent_approved` / `consent_denied` 事件（含 `request_hash`、`op`、脱敏后的
  `params`、`requested_by`）；`.approved` 内容从裸 hash 升级为 JSON
  （`hash` / `by` / `at`），`parse_approval` 兼容旧格式，升级前已躺着的批准不会
  失效；`log_exec` 增加 `approved_by` 字段（插在 `cmd=` 之前，保持「cmd 是最后一段」
  这个既有解析约定）；Deny 与 Confirm 分支的审计行补上脱敏后的 `params`。
  变异验证：让 `parse_approval` 丢掉 `by` 后 `approve_then_replay_is_allowed_once`
  FAILED。
- **数据目录的安装用户 ACE 从 `R` 提到 `RX`，修「客户端自己跑不起来」。**
  `set_one_dir_acl` 原先给安装用户与 `INTERACTIVE` 授 `(OI)(CI)R`。`R` 是
  `FILE_GENERIC_READ`，**不含 `FILE_EXECUTE`**，而 `Conduit.exe` 就住在同一个
  数据目录里、客户端必须以该用户身份启动它。2026-12-05 造真实 confirm 演练时
  撞到：Medium 完整性会话执行 `C:\ProgramData\Conduit\Conduit.exe --help` 直接
  `拒绝访问`，经 `C:\WINDOWS\Conduit.cmd` 转发同样 `Access is denied`；
  `Get-Acl` 显示该用户只有 `Read, Synchronize`，而 `BUILTIN\Administrators` 与
  SYSTEM 都是 `FullControl`（继承），所以提权会话察觉不到、只有普通会话全废
  —— 而「不需要 UAC 提权」正是这个中继存在的理由。
  写位仍为 0：`RX` 只比 `R` 多执行位，目录不可写这条底线不变。
  新测试 `set_dir_acl_grants_execute_to_installed_user` 用二进制 DACL 遍历断言
  `FILE_EXECUTE` 置位且 `WRITE_BITS` 为空（不解析 `icacls` 文本，那是本地化的）；
  变异验证：把 `rx` 退回 `r` 后该测试 FAILED，报「缺少 FILE_EXECUTE（掩码
  `0x00120089`）」。注意**已部署机器需要重跑一次 `set_dir_acl` 才会变更 ACL**
  （服务启动时经 `ensure_service_acl` 调用），旧二进制装的机器上仍是 `(R)`。
- **后台作业 ID 会在同一毫秒内重复。** 原实现是 `秒-毫秒`，
  `subsec_millis()` 只有 1ms 分辨率，服务端 8 个执行槽并发时两个请求落在同一毫秒
  就拿到同一个 ID；`spawn_background` 用 `File::create` 写 `jobs\<id>.out`，
  两个作业因此互相覆盖，`Conduit jobs` 里只剩一条、输出交织。这不是高并发才可能，
  **同一毫秒内串行调两次就会撞**。改为 `UNIX毫秒-自增序号`：序号来自进程内
  `AtomicU64`，保证唯一；毫秒仍在前缀，`Conduit jobs` 按 ID 排序等于按时间排序，
  前缀匹配的用法不受影响。变异验证：退回旧格式后
  `new_job_id_is_unique_within_same_millisecond` FAILED。
- **命名管道名字可被抢注，客户端会把 SYSTEM 令牌交给假服务。** 服务端每次
  `accept_one` 都用 `PIPE_UNLIMITED_INSTANCES` 建实例、不带
  `FILE_FLAG_FIRST_PIPE_INSTANCE`，`\\.\pipe\Conduit` 谁先建谁占；客户端
  `connect_client` 连上就发令牌，从不检查对端是谁。结果是：低权限进程只要在服务
  启动前（或重启窗口里）建了同名管道，就能收走一个等同于 SYSTEM 的令牌。
  服务侧：首实例带 `FILE_FLAG_FIRST_PIPE_INSTANCE`，名字已被占用时
  `CreateNamedPipeW` 返回 `ERROR_ACCESS_DENIED`，转成 `AddrInUse`、记
  `pipe_name_squatted` 事件并让服务拒绝启动 —— 把「名字被占」变成可见的启动失败，
  而不是继续跑一个客户端连不上（或悄悄连到别人）的服务。后继实例不带该标志。
  客户端侧：发送任何字节前先校验对端。先比对 `service::running_process_id()`
  （SCM 记录的 PID）与 `GetNamedPipeServerProcessId`，相等即通过；不等或服务未跑时
  退回 `OpenProcess` + `QueryFullProcessImageNameW` 读映像路径，只接受
  `data_dir\Conduit.exe` 或当前程序自身（比较忽略大小写）。
  为什么不能只按路径校验：Medium 完整性下 `OpenProcess` 打开 SYSTEM 进程直接返回
  `拒绝访问 (os error 5)`（2026-12-05 实测），只走路径会把所有非提权客户端全断掉，
  正好砸掉中继存在的理由；而抢注者与客户端同用户，`OpenProcess` 打得开、路径校验
  能正常挡住。
  验证：`Conduit exec whoami` → `nt authority\system`，正常链路没被误杀；用
  `CONDUIT_PIPE_NAME` 指向一个 `NamedPipeServerStream` 假服务，客户端报
  「管道对端不是本机的 Conduit 进程（image=…pwsh.exe）」并退出 1，假服务读到
  **0 字节**。变异验证：去掉 `FILE_FLAG_FIRST_PIPE_INSTANCE` 后
  `first_pipe_instance_flag_rejects_existing_name` FAILED；`image_allowed` 恒返回
  true 后 `image_allowed_rejects_foreign_image` FAILED。
- **超时杀树走 `taskkill /T`，杀不到脱离父子链的后代。** `taskkill /PID … /T /F`
  靠进程树的父子链接递归：`cmd /c` 把活儿交给子进程后自己先退出、或子进程用
  `CREATE_BREAKAWAY_FROM_JOB` / `DETACHED_PROCESS` 脱开，链一断就递归不到，剩下的
  进程带着 SYSTEM 身份继续跑。Job 成员身份是内核记的、与父子链无关，所以超时改为
  `TerminateJobObject`。全局 Job 里有中继自身，对它终止会把中继一起杀掉，因此加了
  第二层「每条命令一个 Job」（`create_child_job`）：超时先终止它，失败才回落
  `taskkill /T`，再失败 `child.kill()`，`taskkill_failed` 事件带
  `path: "job+taskkill"`。为让子进程能被 assign 到不相交的 Job，全局 Job 的
  `LimitFlags` 加 `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` —— 否则子进程一出生就是
  全局 Job 成员，再 assign 到另一个 Job 会 `ACCESS_DENIED`。
  **行为变化**：`run_child` 返回前 `CloseHandle` 这条命令的 Job（`KILL_ON_JOB_CLOSE`），
  于是**命令结束后它残留的后代会被清掉**，不再继续以 SYSTEM 跑下去。后台作业
  （`Conduit job`）不走这条路径，行为不变。
  验证：实测超时分支 `killed_by_job=true`（`ping -n 20` 在 800ms 超时下 0.83s 返回）。
  `child_job_close_kills_grandchildren_after_parent_exits` 用「父进程立刻退出、
  孙进程 `start /b` 继续跑」的树证明后代被清掉；把 `CloseHandle` 换成空操作后
  该测试 FAILED。
- **`SILENT_BREAKAWAY_OK` 让后台作业默认脱离级联保护。** 上一改动之后子进程不再
  自动继承全局 Job，而 `spawn_background_builder` 原本正是靠继承获得「中继一死
  连带清掉」的保护，于是变成裸奔：中继被杀时后台作业会带着 SYSTEM 身份留在机器上。
  改为 spawn 后显式 `bind_child_to_job`（只进全局 Job，不进「每条命令一个」的 Job
  —— 那个 Job 在命令结束时关句柄就会连坐杀掉成员）。
  `child_is_bound_to_kill_on_close_job` 补了绑定前的断言：`IsProcessInJob` 必须为假，
  钉住「必须显式绑定」这个前提；去掉 `SILENT_BREAKAWAY_OK` 后该断言 FAILED
  （`left: 1`）。
- **「拒绝」不是终局，且拒绝过的请求仍显示为待确认。** 2026-12-06 首次真机跑通
  确认通道时按顺序复现了三处：
  1. `approve` 不检查 `.denied`，拒绝过的请求能被再批准（实测：先 deny 的
     `pnputil /enum-drivers` 请求被 approve 后重放**真的执行了**，事后从文件里
     看不出曾经拒绝过）。
  2. `deny` 不删除 `.approved`，「先批准、后反悔」只是加了个标记，重放照样执行。
  3. `pending` 列表只读 `.req.json`，已批准/已拒绝/已过期的请求全部列为
     「待确认请求 N 条」并提示 `approve/deny`。
  修法：`approve` 拒绝 `.denied` 在场地请求、拒绝重复批准（避免覆盖批准者）；
  `deny` 先删 `.approved` 再写 `.denied`（记 `consent_approval_revoked` 事件）；
  `take_approval` 遇到 `.denied` 直接跳过（纵深防御，即使批准文件是绕过 CLI 手工
  写进去的也不放行）；`list` 只返回既未处理也未过期的请求。
  验证：`approve_after_deny_is_refused`、`deny_revokes_existing_approval`、
  `handwritten_approval_cannot_resurrect_denied_request`、
  `list_excludes_processed_and_expired`。变异 34（approve 去掉 denied 检查）、
  35（deny 不撤销批准）均 FAILED。
- **`doctor` 的旧规则处置建议在 `default_decision=allow` 下是无效的。** 原文案让
  人「删掉 policy.toml 里这 4 段 `[[rules]]`」。真机按它做了：删完之后 `winget install`
  落到 `default_decision=allow`，仍然放行 —— 从「显式 allow 规则」变成「默认 allow」，
  安全收益为零，却很容易被当成已收紧。现在有 `default_decision=allow` 时追加一行
  警告，要求同时补 confirm 规则或收紧默认判定。本轮部署的做法就是删 4 段 allow、
  在**同一位置**换成 4 条 `confirm-dev-*`。
- **帧体按帧头声明长度预分配，未鉴权连接即可放大内存。** `read_frame_timeout`
  读完 4 字节帧头就 `vec![0u8; len]`，而这段读取发生在令牌校验**之前**。
  2026-12-06 在部署机上实测（SYSTEM 服务，操作者是无令牌的 Medium 用户）：
  连上管道只写 4 字节 `00 00 00 01`（声明 16MB），服务私有提交从 1.2MB 跳到
  17.3MB；10 个并发连接 → 129.8MB（+128.6MB）。全部在空闲超时（10s）后释放，
  服务不崩，但可被反复触发：4 字节换 16MB，放大 400 万倍。
  修法：帧体改用增量缓冲（`FrameBody`），容量只随**实际到达**的字节按
  `max(64KB, 已到达字节)` 的几何步长增长，声明长度只用于判断「读到哪算完」。
  修复后同条件 10 连接增量 0.9MB（仅线程栈）。


## [1.5.0] - 2026-12-01

### Changed

- **项目改名：AI-Root 更名为 Conduit。** crate 名、二进制（`Conduit.exe`）、
  服务名（`Conduit`）、命名管道（`\\.\pipe\Conduit`）、机器级数据目录
  （`%ProgramData%\Conduit`）、环境变量（`CONDUIT_EXE` / `CONDUIT_DATA_DIR`）
  全部同步；资源文件改为 `assets/Conduit.rc` / `Conduit.ico`。
  1.4.x 及更早的条目保留原名，那是当时的事实。
  **升级注意**：旧服务 `AI-Root` 与旧目录 `%ProgramData%\AI-Root` 不会被自动识别。
  迁移步骤：停旧服务 → `sc.exe delete AI-Root` → 把旧目录内容整体搬到
  `%ProgramData%\Conduit`（`secrets\token.txt` 一起搬，否则客户端令牌对不上）
  → 用新二进制安装服务。

### Added

- `Conduit explain <程序> [参数...]`：只判不跑。按真实判定链逐层打印
  （builtin → degraded → mode → deny → approved-service → allow → confirm → default），
  标明哪一层决定了结果、哪一层命中后被 `bypass_builtin` 跳过。结论直接取自
  `Policy::evaluate`，并由 `explain_agrees_with_evaluate` 测试钉住二者不漂移。
  支持 `--shell`、`--cwd`、`--json`。

- `Conduit log [--caller X] [--type Y] [--since 1h] [--limit N] [--json]`：
  一次性查询 `events.jsonl`，不跟随。`tail` 是给人盯屏的，`log` 给程序查。

- `Conduit exec --background` 与 `Conduit job`：后台执行立即返回 job id，
  输出落 `jobs\<id>.out|.err`，绕开 `run --timeout` 的 10 分钟上限。
  `job` 支持列出（无参数）、查看、`--wait`（默认 60s）、`--kill`（经中继
  taskkill）、`--json`。

- `Conduit exec --as-user`：以发起请求的用户身份执行，而不是服务的 SYSTEM。
  最终实现为**客户端本地执行**（中继只做策略判定）：中继是 SYSTEM，要"降"到
  用户身份必须复制调用方 token 再 `CreateProcessAsUser`，这条链在 token 授权不足
  时会以 ACCESS_DENIED(5) 失败，而失败条件取决于发起请求的进程（DACL 裁剪程度
  不同），实测时好时坏且错误码无更细线索。客户端本来就是这个用户，本地直跑稳定。
  取舍：该路径**不经过服务端审计**，且需要提权的操作会失败（`diskpart` 报
  os error 740）；执行前仍走同一套策略判定，Deny 直接停、Confirm 也停
  （本地没有确认通道）。

- 策略新增 `bypass_builtin`：跳过 `builtin:shell-host` / `downloader` /
  `destructive` 三类硬编码拦截（`self-protect` 永远生效）。把这些护栏交还给
  运营者显式决定，而不是改源码才能放开。

- 策略新增 `build_dirs`：`update` 的本地构建白名单。待更新二进制落在这些目录
  下时跳过 Authenticode 验证，用于自己编译自己部署的回路。

- **策略自愈**：每次成功加载后把生效策略快照到 `state\policy.last-good.toml`；
  解析失败（加字段、手改错字符）时自动用快照顶上，坏文件另存
  `policy.toml.broken-<时间戳>`，并写一条 `policy_auto_restore` 事件
  （含解析错误原文与行号）。此前这种情况会降级 `locked_down`，而降级态只放行
  只读查询，连写回策略文件的通道也会一起锁死，只能靠 UAC 换二进制救回。
  `config show` 这类只读加载不写文件，只展示快照并标注。

- **`Conduit config set <key>=<value>`**：受控修改策略文件的顶层键。
  策略文件 ACL 是 SYSTEM 写、安装用户只读，过去每次改配置都要写临时脚本经中继
  去改。新增 `policy_edit` op 走管道，服务端以 SYSTEM 写回，只接受
  `mode` / `default_decision` / `workspace_roots` / `approved_services` /
  `trusted_publishers` / `allow_legacy_shell` / `bypass_builtin` /
  `confirm_timeout_secs` / `build_dirs` 九个顶层键（不开放 `rule` / `rules`，
  规则数组的语义交给手工编辑）。写前校验值可解析且类型与现值一致，写后立即
  重新解析，失败原样还原；每次修改写一条 `policy_edit` 审计事件。

- **`Conduit doctor`**：一条命令体检。汇总服务、令牌、启用标志、策略（模式/
  默认决策/规则数/是否降级）、自愈快照是否存在、审计流大小（超 50 MB 提示归档）、
  未清理的 `policy.toml.broken-*`，最后给出「全部正常 / N 项警告 / N 项失败」。

- **`exec --capture`**：捕获输出后走中继同一套解码再打印。默认直通，让 TUI 与
  交互式程序正常；但 `wsl.exe --status` 这类输出 UTF-16 的程序直通到终端会花屏
  （`--as-user` 本地执行不经过服务端解码），加这个开关就好。

- **`job <id>` 支持唯一前缀**：作业 id 是时间戳（`1796109144-261`），每次完整
  复制很烦。现在输前几位能唯一命中即可，歧义时报出所有候选。

### Fixed

- **`log --since` / `tail --since` 的非法输入被静默忽略**。`parse_since` 原来
  返回 `Option`，`garbage`、`1.5h`、`-5m` 这类输入解析失败后当作「不过滤」，
  于是 `log --since garbage` 把全部事件原样吐出来，调用方以为按时间筛过了，
  实际一条没筛。现在返回 `Result`，坏输入直接报错并以非零退出；顺带给时长
  乘法加了 `checked_mul`，`9999999999999999d` 不会在 release 里静默回绕。
- **`update` 从未成功过**。`query_config().executable_path` 是完整命令行
  （注册时带 `--service`），代码却当纯路径去 `rename`，每次都以「系统找不到
  指定的文件」失败。新增 `image_path_of` 剥离参数。
- **`update` 在非提权客户端里必然失败**：停服务靠 install 授权的 STOP/START
  就够，但写 `%ProgramData%\Conduit` 需要提权。现在非提权时用 UAC 重新拉起
  自己，并把退出码接回主流程 —— 此前提权子进程失败也会打印「已成功」，
  正是它掩盖了上一条。
- **`update` 的复制后校验**拿 `report.file_sha256` 比对，本地构建路径下
  `report` 根本不存在。改为直接比「暂存副本 vs 源文件」的哈希，两条信任路径通用。
- **`job` 输出永远为空**：`read_to_string` 遇到 GBK 字节（ping、robocopy）
  直接 `Err`，被 `unwrap_or_default` 吞成空串。改为读原始字节再走中继同一套
  `decode_output`。
- **UTF-16 输出乱码**：`decode_output` 先判 `is_ascii()`，而 `W\0S\0L\0`
  每个字节都小于 0x80，会被当成 ASCII 返回含 NUL 的「文本」。UTF-16 检测
  （BOM 优先，无 BOM 时看「奇数位过半为 0」）现在提到 ASCII 之前。

- `exec --as-user` 的 `CreateProcessAsUser` 返回 Win32 错误 5，四个独立成因：
  LocalSystem 的 token 里 `SeAssignPrimaryTokenPrivilege` 默认 disabled，需显式
  `AdjustTokenPrivileges` 打开（`whoami /priv` 显示「已启用」是继承后的结果，
  有误导性）；`DuplicateTokenEx` 用 `TOKEN_ALL_ACCESS` 请求会被调用方 token 的
  DACL **静默裁剪**，拿不到 `TOKEN_ASSIGN_PRIMARY` —— 裁剪多少取决于发起请求的
  进程，表现为「时好时坏」，改用 `MAXIMUM_ALLOWED` 后消失；**部署目录对安装用户
  只有 `(R)`、没有执行权限**，助手进程用该 exe 启动必然 ACCESS_DENIED，现在复制
  一份到 `C:\Users\Public` 再启动、跑完即删（改用 cmd 批处理的方案被否掉了：
  它会让参数经 cmd 二次解析，`wsl --status` 会变成 bash 命令）；助手写不进受 ACL
  保护的 `ProgramData\jobs`，输出也落 `C:\Users\Public`。

### Tests

- 208 passed（新增 explain/evaluate 一致性、UTF-16 解码、管道实例忙时的连接重试、`--since` 解析、1MB 截断端到端用例）。


## [1.4.2] - 2026-10-21


### Fixed

- 数据目录 DACL 可能残留过宽的显式 ACE。`icacls /inheritance:r` 只断开并清除
  继承的条目，不会删除已经显式写入的 ACE。如果某次运行拿不到安装用户 SID，
  走了退化分支写入 `INTERACTIVE:(R)`，之后即使拿到 SID，这条 ACE 也删不掉，
  两条会长期并存。

  影响：`INTERACTIVE` 覆盖所有交互登录的本地用户，多用户机器上其他账号也能读到
  `secrets\token.txt`。`verify_dir_acl` 只检查写权限，读权限不在判定范围内，
  所以这个残留不会触发告警。

  现在每次硬化前会先移除 INTERACTIVE、Authenticated Users、Everyone、Users、
  Guests、ANONYMOUS LOGON、NETWORK 这些主体的显式 ACE，再按需重新授予。
  补了一条测试：先人为写入 `INTERACTIVE:(R)`，调用硬化后断言其消失；
  变异验证（去掉移除逻辑）会立刻 FAILED。

### Tests

- 178 passed。

## [1.4.1] - 2026-10-21


### Fixed

- `read_state_file` 的白名单写死为 `policy.json`，而策略文件在 v1.2 已改名
  `policy.toml`，导致该 op 对唯一允许的目标也返回「读取失败」。
  改为引用 `config::POLICY_FILE`，并补一条端到端测试，同时断言 `token.txt`、
  `sid.txt` 和路径穿越写法都被拒绝。

### Changed

文档修正，不影响代码行为。

- `docs/授权策略.md` 的五处规则示例还是 JSON 格式，而配置从 v1.2 起就是 TOML。
  同一节里的 `policy.json` 路径、`version: 1`、`rules` 数组、`program_path: null`
  都不适用于当前实现，照抄会解析失败。改为 `[[rule]]` 表写法，并说明规则可以放到
  `rules.d\*.toml`。
- 同文件的加载失败表写着「文件不存在就写入默认策略」。实际是有
  `state\policy.initialized` 标记时降级为只读、不重建默认，否则删掉策略文件就等于
  放开所有开发工具。
- `docs/授权策略.md` 5.3 节的示例路径含真实用户名，改为 `C:\Users\example`。
- `docs/安全模型.md` 写着「本机未安装服务，因此这部分未实测」，该路径已在
  Windows 11 25H2 上实测通过，按实际结果更新。
- README 纠正与实现不符的描述：
  - 事件流路径与事件名。原文写 `events.jsonl` 在数据目录根部、事件名为 `exec_start`，
    实际在 `logs\` 下，且没有 `exec_start`，对应的是 `policy_decision`、`exec_done`、
    `command_audit` 三条，以 `run_id` 关联。
  - 令牌路径补上 `secrets\` 子目录。
  - 环境变量表移除 `AIROOT_DEPLOY_DIR`（已无代码读取），补上 `AIROOT_USER_DIR`。
  - 测试数量与模块分布更新为实测值。
  - 免责声明原写「持有令牌即等同于拥有 SYSTEM 命令执行权」，与授权策略层矛盾，已更正。
  - 开头的架构图改为纵向流程图。原图两个并排框按字符数算宽度，中文字符实际占两格，
    框线和箭头都对不齐；同时补上服务端的策略判定一步。
- `docs/配置说明.md` 与 `docs/授权策略.md` 各有一处指向已归档审计报告的死链。
- 全部文档统一表达：去掉章节开头的引言块、emoji 对勾、编号式修辞标题，以及正文里的
  破折号和大部分加粗。技术事实、数据、命令和错误信息未改动。

### Tests

- 177 passed。

## [1.4.0] - 2026-10-21


### Removed

- `install-service.ps1`。破坏性变更，改用 `scripts\install.ps1`。
  旧脚本缺少幂等判断、签名检查、`-PreflightOnly` 和安装后自检。
- 死代码：`CLIENT_READ_TIMEOUT_MS`、`log_path()`、`read_frame()`、`ACCESS_DENIED_ACE_TYPE`。
  `is_valid_pe` 改为 `#[cfg(test)]`。

### Changed

- 审计报告移入 `docs/audit/`，文件头标注为历史记录。
- 重写 `docs/项目结构说明.md`。原文声称 `server.rs` 1,247 行（实际 2,027），
  漏掉 `config`、`policy`、`consent`、`signature` 四个模块，也没有 `scripts/`。
  新版只描述职责，不记录行数。
- README 部署章节只保留 `scripts\install.ps1`，删掉旧脚本的分步说明。
- 源码注释去掉改造过程叙述和 bug 编号，保留安全相关的设计理由。

### Fixed

- clippy 警告从 20 条降到 0。
- 帧上限的两条断言改为编译期 `const _: () = assert!(...)`。

### Tests

- 176 passed，clippy 0 warning，CI 的 msvc 与 gnu 两个 job 均通过。

## [1.3.1] - 2026-10-21


### Fixed：安装会直接失败（严重）

在本机实测 `install` 失败：

```text
[错误] secrets 目录权限不安全（未写入令牌）：残留 3 条继承 ACE
（/inheritance:r 未生效，父目录权限会继续传播）
```

根因：`icacls /inheritance:r` 只作用于指定目录，不递归子目录。

`ensure_token` 的顺序是 `create_dir_all(secrets)` → `set_dir_acl(数据目录)`。
创建 `secrets` 时，父目录 `%ProgramData%\AI-Root` 还是从 `ProgramData` 继承来的弱
DACL，于是 `secrets` 把 3 条 ACE（含 `Users` 可写）固化为自己的继承 ACE。
之后对父目录执行 `/inheritance:r` 并不会清除子目录里已固化的 ACE，
`verify_dir_acl(secrets)` 随即拒绝写入令牌，安装失败。

修复：`set_dir_acl` 改为递归硬化（深度 2，覆盖
`secrets` / `logs` / `rules.d` / `state\{tmp,pending}`），每个目录独立断继承并显式授权。

校验逻辑没有放宽：`verify_dir_acl` 仍然拒绝任何继承 ACE。放宽校验会让秘密目录
真的保留可写 ACE；正确做法是让硬化覆盖到子目录。

### Fixed：`-Force` 重装只卸载、不安装（严重）

`install.ps1 -Force` 在卸载之后没有执行安装：`$svc` 是卸载之前取的快照，
`if ($svc.Exists)` 仍为真，外层 `else`（全新安装）分支因此永远不可达。

实测结果：服务被删掉后只剩一个 delete-pending 的僵尸（SCM 里 `DISABLED` 却仍显示
`RUNNING`）、没有令牌文件，`exec` 直接报「未找到令牌，请先以管理员运行 install」。

修复：把安装动作抽成 `Install-Service` 函数，`-Force` 分支在卸载后显式调用；
并对「同名服务仍处于 delete-pending」增加 2s 后重试一次。

### Fixed：`uninstall` 对运行中的服务只做标记删除

`delete()` 不会终止正在运行的进程，只是把服务标记为删除。于是紧接着删 exe 会因
文件仍被占用而失败（os error 5），部署目录残留上一版二进制，服务继续跑旧代码，
而调用方以为已换版。

修复：`delete` 之前先 `stop` 并等待 `STOPPED`（最多 5 秒）；删文件改为
重试 6 次 × 200ms。

### Tests

- 新增 `set_dir_acl_hardens_preexisting_subdirs`：先在父目录硬化前创建两级子目录，
  使其继承弱 ACE，再断言三者都被硬化。已做变异验证：把递归深度改成 0 时该用例
  立即失败（报「残留 4 条继承 ACE」），恢复后通过，确认它能抓住旧缺陷而不是摆设。
- 测试数 175 → 176。
- 真机补齐此前一直标记为「未验证」的链路：
  `install` 成功 → 服务 `Running` → `exec whoami` 返回 `nt authority\system` →
  重复 `install` 幂等（输出「已安装，未做变更」，exit 0）→
  `secrets` 目录 ACL 全显式（`SYSTEM:F` / `Administrators:F` / 用户 `:R`，无 `(I)` 标记）。

v1.3.0 的 Release 产物含此缺陷，安装会失败，请使用 v1.3.1。

## [1.3.0] - 2026-10-21


### Added：scripts\

- `scripts/doctor.ps1`：检查 PowerShell 版本、进程架构、Rust 工具链、
  已装 target、MSVC `link.exe` / MinGW `as.exe`、Windows SDK、仓库路径编码、
  配置层校验与服务状态；每项缺失都给出可复制执行的修复建议。只读，不装任何东西。
- `scripts/build.ps1`：Release 编译，输出 EXE 绝对路径、版本、大小、SHA256。
  仓库路径含非 ASCII 字符时自动把 `CARGO_TARGET_DIR` 切到
  `%LOCALAPPDATA%\AI-Root\build-target`（MinGW `ld` 无法处理中文路径）。
- `scripts/test.ps1`：运行测试并区分「通过 / 失败 / 环境跳过」，同时明确列出
  当前环境根本无法覆盖的项（真实 SCM 生命周期、SYSTEM 上下文 ACL、update 端到端、域环境）。
- `scripts/install.ps1`：非管理员时通过 UAC 自提权；幂等（已安装只报状态、不重装）；
  `-PreflightOnly` 只检查不落盘；签名状态展示 + `-StrictSignature` 强制；
  安装后自检服务状态、`config check`、数据目录 ACL 与 `exec whoami` 冒烟。
- `scripts/uninstall.ps1`：清单预览 + 确认 + 默认备份 + `-DryRun`；
  `-Purge` 才彻底删除，且默认先备份到 `%ProgramData%\AI-Root-backup-<时间戳>`。
- `scripts/dev.ps1`：统一入口 `-Action doctor|build|test|install|uninstall|all`，
  子脚本以独立进程执行并汇总退出码。

### Fixed：卸载会删掉用户数据（严重）

- `service.rs::uninstall` 原先 `remove_dir_all(deploy_dir)`，而 `deploy_dir` 就是
  `%ProgramData%\AI-Root`，`policy.toml`、`rules.d\`、`logs\` 与凭据同在此目录。
  于是「卸载服务」实际等于「静默重置全部配置并删除审计日志」，紧接着却打印
  「执行日志/事件流保留于 …」，注释也写着「数据目录保留日志供审计查阅」，
  实现与声明自相矛盾。
- 现在只删除：程序文件（`AI-Root.exe` / `.old` / `.new`）、运行期残留
  （`state\tmp`、`state\pending`、`state\enabled.flag`）、凭据（`secrets\token.txt`、
  `state\sid.txt`）与全局包装器；保留 `policy.toml`、`rules.d\`、`logs\`、
  `state\policy.initialized` 与 `%LOCALAPPDATA%\AI-Root\user.toml`，并在结束时逐项列出保留内容。

### Changed

- `scripts/uninstall.ps1` 只把部署目录内的 exe 计入删除项；构建产物
  （`target\` 或 `build-target\`）不属于安装内容，卸载不会碰。
- README 增补 [脚本](#脚本scripts) 章节：首次安装三条命令、日常更新两条命令、行为边界表。

### Tests

- 全部脚本已在 Windows 11 25H2 / PowerShell 5.1 真机执行：
  `doctor` 通过（1 警告：非 ASCII 仓库路径，已自动处理）；
  `build` 成功（31.5s，EXE 2.0 MB）；
  `test` 175 passed / 0 failed（含从非仓库目录调用的路径验证）；
  `install -PreflightOnly` 正确识别未签名并保持零变更；
  `uninstall -DryRun` 在未安装时输出「无需卸载」；
  `dev.ps1 -Action doctor` 汇总正常。
- 未真实执行：服务安装/卸载（会改变主力机的 SYSTEM 服务状态）、UAC 提权路径、
  `-Update` 成功路径（需签名包 + 信任根）。这些需在可恢复虚拟机验证。

## [1.2.0] - 2026-10-21


### Added：配置系统

- `src/config.rs`：三层加载与合并（默认值 → 用户偏好 → 管理员策略），
  提供层状态报告、合并说明（`notes`）与带指纹的缓存（保留"改配置即生效"）。
- TOML 配置（替代 JSON）：`policy.toml` 支持注释；规则可拆到 `rules.d\*.toml`，
  按文件名字典序合并，按主题维护。
- 用户偏好层 `%LOCALAPPDATA%\AI-Root\user.toml`：可调 `mode`（只能收紧）、
  `confirm_timeout_secs`（只能缩短）、`default_timeout_ms`（钳制到 1s..600s）。
- 新命令：`AI-Root config check|show|path|init|migrate`。
  `check` 逐层校验并给出可定位的 TOML 行号错误，有错退出码 1。
- 示例配置 `examples/`：`policy.toml` + `rules.d/10-dev-tools.toml` +
  `rules.d/20-services.toml` + `user.toml`，已用 `config check` 实测通过，不含真实秘密。

### Changed：磁盘布局（v2）

```text
%ProgramData%\AI-Root\
├── policy.toml          管理员策略（TOML）
├── rules.d\            自动化规则
├── secrets\            令牌（更严的独立目录）
├── logs\               events.jsonl / exec.log
└── state\              enabled.flag / sid.txt / policy.initialized / pending\ / tmp\
```

- 秘密、日志、状态、临时脚本分目录存放（原实现全在根目录，ACL 只能一刀切）。
- 自动迁移旧扁平布局：`install` / 服务启动 / `config migrate` 时执行，幂等；
  不覆盖已存在的目标文件，迁移前备份旧策略到 `state\legacy\`。
- `token_path` / `log_path` / `events_path` / `enabled_flag_path` / `user_sid_path` /
  `tmp_dir` 全部指向新位置。

### Security：配置错误不再放宽权限

- 修复 C-01：`PolicyFile` / `Rule` / `UserConfig` 全部加 `#[serde(deny_unknown_fields)]`。
  拼错字段（如 `trusted_publisher`）现在解析即报错并指出期望字段名，不再静默忽略。
- 修复 C-02：新增 `state\policy.initialized` 标记。策略文件曾初始化后被删除时
  降级为 `locked_down`（只读查询以外全拒），不再自动重建宽松默认策略。
  旧行为等于"删掉配置文件 = 权限回到出厂状态"。
- 修复 C-03：版本迁移链。v1 JSON 自动迁移为 v2 TOML（备份原文件）；
  v1 TOML 按 v2 语义解释（字段超集）；高于当前版本一律拒绝。
- 规则文件 fail-closed：任一 `rules.d\*.toml` 解析失败或规则 ID 跨文件重复 →
  整体降级。跳过坏文件会丢失 deny 规则，等于放宽。
- 用户层只能收紧：`UserConfig` 里没有 `rules` / `approved_services` /
  `trusted_publishers` / `allow_legacy_shell` 字段；写了报错且整层忽略。
  `mode` 按 `strictness` 取 max，`confirm_timeout_secs` 取 min。
- 用户配置损坏不影响管理员策略：忽略用户层（结果只会更严），并在 `config check` 提示。
- 原子写：策略写入改为 `.tmp` + `rename`，避免保存过程中被读到半截文件。

### Fixed：一致性与可用性

- C-06 `secrets\` 在 `ensure_token` 里单独复验 DACL（继承之外再确认一次）。
- C-07 每请求加载改为带 mtime/大小指纹的缓存：配置不变时只做几次 `metadata`，
  变化时立即重载（热生效保留）。
- C-09 `AIROOT_DEPLOY_DIR` 不再影响部署位置（统一 `config::machine_dir()`），
  避免"服务二进制受保护"与"配置受保护"分裂成两套边界。
- `AI-Root policy` / `signature` 为只读命令，不创建任何文件。

### Tests

- 测试数 152 → 175，全部通过（Windows 25H2 真机，`cargo test --release`，
  耗时 0.76s）。新增 23 项配置测试 + 3 项端到端：
  - 三层合并：mode 只能收紧（4 种组合）、confirm 只能缩短、超时钳制；
  - fail-closed：策略删除不重建、规则文件损坏整体降级、跨文件重复 ID 降级；
  - 严格字段：策略/规则里拼错字段必须报错；
  - 迁移：v1 JSON → TOML（含备份）、旧布局 → 分层布局（不覆盖已存在目标）；
  - 缓存：文件改动后重新加载；
  - 端到端：用户配置收紧为 `disabled` 后 argv 白名单失效（`mode:disabled`）；
    用户配置注入规则无效；策略缺失时真实请求被拒（`degraded:deny`）。
- 实机验证：`config check` 对拼错字段给出 `unknown field ... expected one of ...`
  并返回退出码 1；`examples/` 三个示例文件通过校验（mode=strict、规则 14 条）。

### 未验证（明确记录）

- 布局迁移在真实 SYSTEM 服务上下文中的执行（本机未安装服务）；
- 迁移后旧版本回滚的完整流程（文档给了手工步骤，未实测）；
- `%ProgramData%` 被组策略重定向 / 非系统盘 ProgramData 的场景。

## [1.1.0] - 2026-10-21


### Security：更新与部署（Critical）

- 修复：非提权用户可替换 SYSTEM 服务二进制（审计 V-01）。旧 `update` 只需 PE 头校验，
  任何能执行它的用户都能把任意代码变成 LocalSystem 服务。
  现改为三道门控：`WinVerifyTrust` 验证 Authenticode 嵌入签名 →
  发布者证书 SHA-256 命中策略 `trusted_publishers` → 目标路径取自 SCM 实际 `ImagePath`
  且必须位于受保护数据目录。
- 新增：架构必须与当前进程一致（x86 二进制不再能替换 x64 服务）；
  拒绝版本降级；复制后二次比对 SHA-256；启动 20s 未 Running 自动回滚到 `.old`。
- 修复：部署失败回退到源路径（V-03）。`deploy_global` 失败现在直接返回 `Err`，
  不再把用户可写目录里的 exe 注册为 SYSTEM 服务。
- 移除：`update` 依赖 `AIROOT_DEPLOY_DIR` 推算目标路径（既是功能缺陷，也是任意目录写入原语）。

### Security：ACL（High）

- 修复：`set_dir_acl` 返回 `Result` 并传播每条 `icacls` 的错误（V-04，原先全部 `let _ =` 丢弃）。
- 新增：`verify_dir_acl` 用 `GetNamedSecurityInfoW` 解析二进制 DACL 校验三条不变量
  （危险 SID 无写权限 / SYSTEM 有写 / 无残留继承 ACE），不再依赖 `icacls` 文本匹配本地化账户名。
- 变更：服务启动时 ACL 设置或校验失败 → 拒绝启动（fail closed），写 `acl_setup_failed` 事件。
- 变更：`ensure_token` 先硬化目录 ACL 再写令牌；令牌已存在时也复验目录权限（V-16）。
- 移除：`acl_has_system_full`（只查 `contains("SYSTEM") && contains("(F)")` 的弱判据）。

### Security：执行与授权（Critical）

- 新增 `src/policy.rs`：Allow / Confirm / Deny 三级判定；内置保护硬编码不可覆盖
  （间接执行宿主、下载器、不可逆磁盘/引导、关闭安全控制、账户/持久化、改 AI-Root 自身）；
  deny 规则优先于 allow；未知操作/未知字段一律拒绝；策略损坏自动降级为「只读」。
- 新增 `AI-Root exec`：结构化 argv 执行，不经 shell；程序解析成绝对路径（不查当前目录）；
  参数是数组。策略可按「程序 + 参数前缀 + 目录」精确授权。
- 变更：`AI-Root run`（传统 shell）默认进入人工确认流程。
- 新增 `src/consent.rs`：文件型确认通道。批准内容 = `sha256(op|完整参数摘要)`，
  与参数绑定、一次性、带 TTL；普通用户无法写 `pending\`（ACL）。
- 新增：`AI-Root pending` / `approve` / `deny` / `policy` / `signature` / `trust-publisher`。

### Security：协议与审计（Medium）

- 协议 v2：`Request` 增加 `op` / `argv` / `target` / `v`；`#[serde(deny_unknown_fields)]`
 ，发 `"confirmed": true` 会解析失败而不是被静默忽略（V-09）。
- 响应增加 `decision` / `rule_id` / `reason` / `confirmation_id`，调用方能看到「为什么被拒绝」。
- 新增 `common::redact`：审计日志遮蔽 `--password=` / `-p` / `API_KEY=` 等参数（V-11）。
- 新增：`policy_decision` / `confirm_consumed` / `update_rejected` / `update_rollback` 事件类型。

### Fixed：稳定性

- 修复 panic：`exec.rs` 用 `&stdout[..200]` 做预览，中文输出时第 200 字节常落在字符中间
  → thread panic，客户端收不到响应（V-07）。改为 `truncate_utf8` 向前回退到字符边界。
- 修复 TOCTOU：脚本模式临时文件从 `%TEMP%`（SYSTEM 下为 `C:\Windows\Temp`，用户可写）
  迁到 `%ProgramData%\AI-Root\tmp\`（ACL 保护）+ 16 字节加密随机名 + `create_new`（V-08）。
- 修复：超时 `taskkill` 失败现在记录 `taskkill_failed` 事件并降级为 `child.kill()`（V-13）。
- 修复：临时文件清理失败记录 `temp_cleanup_failed`（含路径），不再静默。
- 修复：客户端读响应超时从固定 60s 改为「执行超时 + 30s」，避免长命令被客户端提前放弃。
- 修复：测试日志污染真实 `%ProgramData%\AI-Root`（测试构建下固定写 `%TEMP%\airoot-test-logs`）。

### Changed：行为与兼容

- `Request.command` 变为 `Option<String>`（v1 客户端仍可用，语义为 legacy shell）。
- `AI-Root update` 在未配置 `trusted_publishers` 时一律拒绝，并提示如何建立信任根。
- `AI-Root policy` / `signature` 为只读命令，不会创建 `%ProgramData%\AI-Root`。

### Tests

- 测试数 57 → 152（新增策略引擎、确认通道、ACL 二进制校验、签名验证、UTF-8 截断、
  协议严格字段、授权端到端等用例）。全部在 Windows 25H2 真机通过。
- 未验证项（明确记录）：服务安装/启动/真正的 SYSTEM 上下文 ACL 行为、
  `update` 端到端签名替换、域环境行为，需在可恢复的 Windows 虚拟机验证。

## [1.0.0] - 2026-10-04


### Fixed：构建与 CI

- CI 从未成功执行：workflow 顶层 `env:` 使用了 `${{ runner.temp }}`，而该 context 在
  解析期即被展开（此时尚无 runner 实例），导致 GitHub 拒绝整份文件。
  症状具有强误导性：工作流名显示为文件路径、`check_runs: 0`、日志 404、push 后数秒即 failure。
  影响：此前「msvc 路径靠 CI 验证」的假设长期为空（18/18 次运行全部失败）。
- gnu job 工具链自省失败：原按目录名硬匹配 `stable-x86_64-pc-windows-gnu`，但
  `rustup toolchain install stable --target ...-gnu` 实际装出的是 msvc host + 附加 gnu target，
  `toolchains/` 下并无该目录。改为按「是否已装目标 target」挑选工具链。
- rust 根目录结构假设错误：原写死 `<root>/{cargo,rustup}`，而 CI 使用默认布局
  `%USERPROFILE%\{.cargo,.rustup}`，`dirname` 下并无 `cargo\` 子目录 → 全部候选落空。
  改为直接向 rustup 自省（`rustup which cargo`），适配任意布局与任意 host 名。
- gnu 链接期 `file format not recognized`：`embed-resource` 2.x 按
  `#[cfg(target_env = "msvc")]` 选择模块，而该 cfg 指编译 build script 的 host，非 cargo
  `--target`。在「msvc host + gnu target」下会调用 `rc.exe` 产出 MSVC 格式 `.lib`。
  已移除该依赖，`build.rs` 改为 gnu 分支直接调用 `windres -O coff`。

### Fixed：安全（数据目录 ACL 隔离）

- 缺陷 A：`icacls /grant:r` 的 `:r` 只替换指定 SID 的 ACE，不清除其它 SID ，
  `C:\ProgramData` 继承来的 `BUILTIN\Users:(WD,AD,WEA,WA)` 被原样保留，
  任意本地用户可覆写 `token.txt` 从而自授权获得 SYSTEM 命令执行权。
  修复：改用 `/inheritance:r` 断开继承并清除全部继承 ACE。
- 缺陷 B：`icacls` 参数中裸 SID 会被当账户名解析而失败，且**整条命令非零退出、
  一个 ACE 都不写**（grant 全有或全无）。修复：SID 统一加 `*` 前缀，并逐条独立调用。
- 上述两缺陷互相遮蔽，必须一并修复，单独修 A 会导致空 DACL 使 SYSTEM 自身也无法访问。
- 缺陷 C（服务自降为只读）：服务以 LocalSystem 启动时调用 `set_dir_acl`，
  旧实现用 `get_user_sid()` 取「当前用户」，而 SYSTEM 身份下 `whoami /user` 返回
  `S-1-5-18`（自己）→ 「授予用户只读」实为把 SYSTEM 覆盖为 `(R)` → 服务无法写数据目录。
  修复：新增纯函数 `select_grant_sid(persisted, current)`，优先读 `sid.txt`（install 权威写入），
  回退当前身份但硬性拒绝 `S-1-5-18`。

### Changed：构建系统

- 仓库迁移至纯 ASCII 路径，根治 MinGW `ld`/`dlltool` 按 ANSI 代码页解释含中文产物路径
  导致的「文件存在却找不到」；随之删除外部 `CARGO_TARGET_DIR` + ASCII 前置校验等整套绕行机制。
- 新增 `.cargo/config.toml` 作为单一事实来源，承载所有与机器无关的稳定配置；
  构建脚本只保留与机器相关的工作（定位工具链、注入 binutils、调 cargo）。
- 构建脚本改为向系统自省而非猜测路径；所有候选路径均经存在性校验后才采用。
- 修复 `build.ps1` 不回写 `CARGO_HOME`/`RUSTUP_HOME` 的缺陷（曾导致与 `build.sh` 使用
  两套 registry 源）。
- `build.sh` 由 212 行精简至约 116 行，`build.ps1` 由 207 行精简至约 145 行。

### Changed：其他

- 移除全部本机私有路径与身份痕迹，机器相关配置一律改由环境变量传入
  （`AIROOT_DEPLOY_DIR` / `AIROOT_RUST_ROOT` / `MINGW_BINUTILS_BIN`）。
  部署目录默认值由硬编码改为通用的 `%ProgramData%\AI-Root`。
- `profile.release` 的 `strip` 由 `symbols` 改为 `debuginfo` ，
  `symbols` 下 panic 回溯完全为空，排障代价远高于 256 KB 体积收益。

### Added

- 新增 5 个 `handle_client` 端到端测试（真实驱动读帧→校验→鉴权→执行→回写全链路）。
- 新增 3 个 ACL 安全回归测试，其中 `select_grant_sid` 相关断言覆盖 persisted/current 全组合。
- 新增 `AI-Root tail` 实时事件流查看（支持 `--caller` / `--type` / `--since` 过滤）。
- 新增 `AI-Root update` 的 PE 输入校验（MZ + PE 头 + Machine 类型）。
- 新增 `install-service.ps1` 管理员安装脚本（6 步自检，逐步打印结果）。
- CI 新增 `build-gnu` job，覆盖开发者实际使用的 `build.sh` 路径。

### Removed

- GUI 控制面板彻底移除（2026-08-07），改为纯终端版；系统托盘与 `AI-Root-gui.exe` 不再提供。
- 移除 `embed-resource` 构建依赖及其 `vswhom` / `winreg` 传递依赖。

### 测试状态

- 测试数 6 → 57，全部通过。集成测试使用真实命名管道与真实 `icacls`，不 mock IO。
- 关键缺陷均经变异测试验证（改坏实现必须精确 FAILED）。

## [0.9.0] - 2026-08-28


`0.9.0` 是 1.0.0 之前的开发里程碑，没有发布过 Release，所以没有 tag 链接。

### Added

- 令牌轮转：`rotate_token()` 支持安全轮换，服务端按文件 mtime 自动热加载。
- 命令安全：阻止危险命令模式（`format` / `diskpart` 等）执行。
- 输入验证：`validate_request()` 校验令牌格式、命令长度、工作目录、超时范围。
- 详细审计：日志包含完整命令执行信息与结构化事件。

### Changed

- 性能：管道缓冲区 8 KB → 64 KB；减少不必要的克隆与分配。
- 连接控制:新增 5 分钟最大连接时间，防止资源长期占用。
- 稳定性：增强进程状态检查、超时处理与错误日志。

### 文档

- 新增项目结构说明、多语言集成示例与优化总结。

---

[Unreleased]: https://gitee.com/wei-yetao/Conduit/compare/v1.0.0...HEAD
[1.0.0]: https://gitee.com/wei-yetao/Conduit/releases/tag/v1.0.0
