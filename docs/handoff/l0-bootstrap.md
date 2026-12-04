# l0-bootstrap

> 状态：已完成
> 更新：2026-12-04 17:50

## 当前目标

为 Conduit 建立最小记忆层（L0）：三份文件 + handoff 目录，让新会话不读聊天记录也能接上活。

## 已完成

- `AGENTS.md`：只写项目特有内容（构建/测试命令、目录职责、五条硬约定、交接入口），36 行
- `project.yaml`：id / path / stack / vcs / verify / status / memory_version / last_reconciled / current_task / handoff
- `docs/handoff/CURRENT` 与 `docs/handoff/l0-bootstrap.md`

## 变更文件

```
AGENTS.md                      新增
project.yaml                   新增
docs/handoff/CURRENT           新增
docs/handoff/l0-bootstrap.md   新增
```

## 验证结果

- `cargo test --release --target x86_64-pc-windows-gnu`：未跑（本轮只加文档，没有代码改动；历史基线是 208 个测试全过，见 `docs/测试说明.md`）
- `git status`：只有上述四个新增文件
- `AGENTS.md` 行数：`wc -l` 得 36，符合 ≤40 的约定

## 未决问题

- `project.yaml` 的 `config_paths` 填的是 `.cargo/config.toml`。Conduit 没有 `src/config/` 目录，配置逻辑在 `src/config.rs` 与运行时 `%ProgramData%\Conduit\policy.toml`，check-sync 的「改配置目录未改 .env.example」这条对它不适用，接 L2b 时按 `vcs`/`config_paths` 做分支。

## 下一步

本任务已收尾，后续工作见 `docs/handoff/CURRENT` 指向的那份（当前是 `l2a-session-script.md`）。

## 未确认项

- 「36 行」是本轮实测，后续改动会变，不在别处引用这个数字
