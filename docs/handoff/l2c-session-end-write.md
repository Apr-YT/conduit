# l2c-session-end-write

> 状态：已完成
> 更新：2026-12-04 18:05

## 当前目标

处理 l2b 留的未决项：`session.sh end --write` 只追加变更清单，验证结果/未决问题
全要人填。先在真实项目上量出短板，再定「机填到什么程度」。

## 已完成

- 真实项目连跑两次 `end --write`（管道喂 `yes`）的观察：两次得到两个
  `## 本次收尾（同一分钟）` 一级标题堆叠；每段只有一行变更清单，
  `验证结果 / 未决问题 / 下一步` 永远是空模板，脚本不提供骨架；非交互环境
  必须自己拼 `printf 'yes\n' |`。
- `scripts/session.sh end` 改造：收尾记录改为 `## 收尾记录` 父段 + `### <时间>`
  子段；机器能确定的部分（变更清单、check-sync 结论、可选 verify 结果）由脚本填，
  只留「未决问题 / 下一步」两行给人；同一分钟重复 `--write` 判幂等、不堆标题；
  新增 `--yes` 与 `--verify`；原文件末尾无换行时补一个再追加。
- 文档同步：`README.md` 与 `docs/项目结构说明.md` 的脚本表、`CHANGELOG.md`。

## 变更文件

```
scripts/session.sh              end 段重写：结构化收尾记录、--yes、--verify、幂等
README.md                       脚本表补参数说明
docs/项目结构说明.md            脚本表补参数说明
CHANGELOG.md                    [Unreleased] Added 一条
docs/handoff/l2b-check-sync.md  两条未决项收口（引用本任务）
docs/handoff/l2c-session-end-write.md  新增
docs/handoff/CURRENT            指向本任务
project.yaml                    current_task / handoff 同步
```

## 验证结果

- 隔离仓库（`D:\AI\AI-tmp\session-end-test.sh`：临时 git 仓库 + 复制三个脚本）9 项全过：
  草稿只读、输入 `no` 取消不改文件、`--write --yes` 写入结构化段、同分钟重复跑幂等、
  跨分钟父标题唯一且子段累加、`--verify` 记录命令与结果行、verify 失败记退出码 127
  且脚本自身仍退 0、缺 handoff 时新建、无尾换行文件追加后不粘连。
- `bash -n scripts/session.sh` 通过；`tr -cd '\r'` 为 0，符合 `*.sh` 行尾 LF。
- `cargo test --release --target x86_64-pc-windows-gnu`：208 passed / 0 failed（改动前跑的基线；
  改动只在 shell 脚本与文档，未触及 Rust）。收尾时机器段的 `--verify` 再记一次。

## 未决问题

- 同分钟幂等靠 `### <时间>` 字符串判定，重跑跳过而不是合并。一天内多次收尾会累积
  多个子段，属预期行为，不合并（合并会覆盖人填内容）。
- `--verify` 失败时脚本自身仍退 0，只把退出码写进记录。有意为之：收尾脚本不替人
  决定「验证没过该不该停」。
- 人填两行（未决问题 / 下一步）仍是自由文本，没有校验；这是脚本管不了的部分。

## 下一步

下次开工用 `scripts/session.sh start Conduit` 读一遍，确认 context pack 能从本任务的
未决问题里接上。L2 记忆层到此收口，是否做 L3 先问 AprYT。

## 授权边界

<!-- scope: docs/, scripts/ -->

`scripts/`、`docs/`、`project.yaml` 可改；动 `src/` 先说明理由并等确认。

---

## 收尾记录

### 2026-12-04 17:58

变更：
```
 M CHANGELOG.md
 M README.md
 M docs/handoff/CURRENT
 M docs/handoff/l2b-check-sync.md
 M docs/项目结构说明.md
 M project.yaml
 M scripts/session.sh
?? docs/handoff/l2c-session-end-write.md
```

验证（机器填）：
- check-sync：无未同步项（退出码 0）
- verify：`cargo test --release --target x86_64-pc-windows-gnu` → 退出码 0；结果行 `test result: ok. 208 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.87s`

待补（人填）：
- 未决问题：同分钟幂等靠 `### <时间>` 字符串判定，重跑会跳过而不是合并；一天内多次
  收尾会累积多个子段，属预期，不合并。`--verify` 失败时脚本自身仍退 0（只记录退出码），
  是有意的：收尾不替人决定该不该停。
- 下一步：下次开工用 `scripts/session.sh start Conduit` 读一遍，确认 context pack 能从
  本任务的未决问题里接上；L2 记忆层到此收口，是否做 L3 先问 AprYT。
