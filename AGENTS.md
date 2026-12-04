# AGENTS.md — Conduit

Windows 特权命令中继：SYSTEM 服务按策略判定后执行命令，PC 侧 AI 通过 CLI 或 MCP 调用。
规则层级与红线见 `D:\AI\AI-rules\MEMORY.md`，本文件只写这个项目特有的东西。

## 构建与测试

```powershell
pwsh -File scripts\dev.ps1 -Action test     # 统一入口
pwsh -File scripts\doctor.ps1               # 环境体检，构建失败先跑这个
pwsh -File build.ps1                        # Release 构建，输出 exe 路径与 SHA256
cargo test --release --target x86_64-pc-windows-gnu
```

## 目录

| 路径 | 职责 |
|---|---|
| `src/` | Rust 源码，模块职责见 `docs/项目结构说明.md` |
| `scripts/` | 构建、测试、安装、卸载、体检，入口 `dev.ps1` |
| `mcp/` | MCP 桥，零依赖 Node，把 CLI 暴露成 `conduit_*` 工具 |
| `docs/` | 有效文档 6 篇；`docs/audit/` 是历史审计，不作当前行为依据 |
| `examples/` | 可直接复制的配置示例 |

## 硬约定

- 所有 `.ps1` 存 UTF-8 **with BOM**。PowerShell 5.1 按系统 ANSI 读脚本，无 BOM 的中文会乱码，甚至因乱码产生不配对引号报语法错误。
- 仓库路径尽量纯 ASCII：MinGW 的 `ld`/`dlltool` 处理不了中文路径，脚本会自动把产物切到 `%LOCALAPPDATA%\Conduit\build-target`。
- fail closed：策略不可解析、ACL 校验失败、签名不可信，一律拒绝，不降级放行。
- 令牌不等于授权：每个请求仍要过策略判定。
- 会变的数字（行数、测试数量）只写在 `docs/` 对应文件里，不要复制进本文件。

## 交接

当前任务名在 `docs/handoff/CURRENT`，正文是同名 `docs/handoff/<task>.md`。
任务状态只放 `docs/handoff/`，不要另建 `TASKS.md`。
