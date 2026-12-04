# l2b-check-sync

> 状态：已完成
> 更新：2026-12-04 18:10

## 当前目标

给 Conduit 加 `scripts/check-sync.sh`：收尾时检查「改了公共文件/配置、却没同步文档」。
规格来自 `project.yaml` 已有字段（`public_paths` / `docs_to_update` / `config_paths` /
`env_example`），由 l0-bootstrap 的未决问题与 `session.sh end` 的预留调用点确定，
不另造检查清单。

## 已完成

- `scripts/check-sync.sh`：默认对比「未提交改动 + 最近一次提交」，`--base <ref>`
  显式指定基准；规则两条——改了 `public_paths` 未动 `docs_to_update`、
  改了 `config_paths` 未更新非空的 `env_example`。中文路径用
  `core.quotePath=false` 原样比对。非 git 项目跳过。
- `session.sh end` 的 check-sync 段由「跳过」变为实际调用（`[ -x ]` 在 Git Bash 下
  对 .sh 为真，实测 X-YES）。
- 一并修了 `src/common.rs` 里 `set_dir_acl_strips_inherited_users_write` 的断言误报：
  旧写法对整行做 `contains("Users") && contains("AD")`，Administrator 身份下
  临时路径 `C:\Users\ADMINI~1\...` 同时命中，误报安全回归。改为解析
  「主体:权限」段、只对括号组内 token 判定。
- 脚本清单同步：README 与 `docs/项目结构说明.md` 的脚本表各加 `session.sh` /
  `check-sync.sh`（结构说明另加 `_memenv.sh`）。

## 变更文件

```
scripts/check-sync.sh          新增
scripts/session.sh             工作区/收尾段的 git 输出不再转义中文路径
src/common.rs                  测试断言修正（新增解析辅助 + 四处断言改写）
README.md                      脚本表加行 + .sh 运行说明
docs/项目结构说明.md           脚本表加行 + .sh 行尾说明
CHANGELOG.md                   [Unreleased] 加 Added / Fixed
docs/handoff/*                 验收记录、L2b 交接、CURRENT 与 project.yaml 同步
```

## 验证结果

- 隔离测试（临时 git 仓库 + 复制脚本，`D:\AI\AI-tmp\check-sync-test.sh`）：
  12 项全过——干净不告警、改公共文件告警、同步 README 放行、改配置告警、
  同步 example 放行、`--base HEAD` 两态、中文路径 `docs/说明.md` 命中、
  只改文档不告警、未知参数与缺参数退出码 1。隔离目录测试后已删除。
- 真实项目 `session.sh end Conduit`：check-sync 段输出「无未同步项」、退出码 0。
- `cargo test --release --target x86_64-pc-windows-gnu`：208 passed / 0 failed。
- 变异验证：把实现临时改回 `/inheritance:e`，`set_dir_acl_strips_inherited_users_write`
  仍 FAILED（`after` 里 Users 写 ACE 被正确识别），再还原为 `/inheritance:r`。

## 未决问题

- ~~`session.sh end --write` 只追加「变更清单」，验证结果/未决问题靠人填~~：
  已由 `l2c-session-end-write` 处理。机器段（变更 / check-sync / 可选 verify）机填，
  人只补「未决问题 / 下一步」两行。
- check-sync 默认把「最近一次提交」计入变更集，粒度偏粗。保留现状：只看工作区会漏掉
  「提交完才收尾」的情况，两种都覆盖更稳；要精确基线就显式 `--base <ref>`。

## 授权边界

只读。要改 `src/` 或 `scripts/` 先说明理由并等确认；改 `docs/` 可以直接做。

## 下一步

下次收尾时用 `scripts/session.sh end Conduit --write` 实跑两次，按实际手感决定
「验证结果段落」是机填还是人填。

## 未确认项

- 208 这个测试数修复前后未变，README 徽章与正文无需更新；若将来测试数变化，
  只改 README 与 `docs/测试说明.md`，不复制到 AGENTS.md。
