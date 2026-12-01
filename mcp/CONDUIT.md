# Conduit 使用规则（给 AI 助手读的）

本机装了一个提权中继 **Conduit**。它把「以 SYSTEM 身份执行命令」变成了一条普通命令，
不需要 UAC 弹窗、不需要你再问用户。你应当自己判断什么时候用它，不必等用户提醒。

## 什么时候用

只有下面这些事**必须**用它，因为普通权限做不到：

- Windows 服务：注册、删除、启停、改配置（`sc.exe`、`servicemanager`）
- 注册表 `HKLM` 写入、`HKLM\SYSTEM` 读取
- 驱动与设备（`pnputil`、`devcon`）
- 防火墙规则（`netsh advfirewall`）
- 分区与磁盘（`diskpart`）—— 注意运行**不等于**该做，先跟用户确认目标盘
- 写系统目录：`C:\Windows`、`C:\Program Files`、`C:\ProgramData\<受保护目录>`
- 读被 ACL 保护的目录或文件
- 停止/启用系统服务、结束其他用户的进程
- 修改别人（非当前用户）的配置或 profile

## 什么时候不要用

- 普通文件读写、代码编辑、跑构建、跑测试 —— 用你自己的文件/终端工具，别绕这一层
- 日常命令（`dir`、`git`、`node`、`python`）—— 当前用户权限就够
- 网络请求、搜索 —— 与它无关
- 只是想「看看」某个命令能不能跑 —— 用 `Conduit explain`，不要真跑

## 怎么调用

如果你有 MCP 工具（`conduit_*`），直接用工具，不要敲命令：

| 工具 | 用途 |
|---|---|
| `conduit_exec` | 以 SYSTEM 执行。`program` + `args` 数组，不经 shell |
| `conduit_exec_as_user` | 以当前用户执行。WSL、用户级工具用它 |
| `conduit_explain` | 只判不跑，看会被哪条规则拦 |
| `conduit_log` | 查审计：谁在什么时候执行了什么、结果如何 |
| `conduit_job` | 后台作业：查看 / 等待 / 终止 |

没有 MCP 时用命令行。`Conduit` 由安装脚本部署到 `C:\Windows\Conduit.cmd`，全局可用；
开发期想跑仓库里刚构建的那个，用 `D:\compile\Conduit\target\release\Conduit.exe`
（或 `D:\Kiln\bin\cdt.cmd`，它指向成品目录 `D:\Kiln\Conduit\Conduit.exe`）。

```bat
Conduit exec sc.exe create MySvc binPath= "C:\path\svc.exe" start= auto
Conduit exec --as-user wsl.exe -d Ubuntu -- ls
Conduit explain diskpart.exe /?          :: 只判定，不执行
Conduit log --since 1h --type command_audit
Conduit exec --background make.exe all   :: 长任务，返回 job id
Conduit job <id> --wait                  :: 等它结束
```

要点：

- `exec` 是 **argv 模式**，参数必须逐项传，不要拼成一条带管道的字符串。
  要跑 shell 语法请用 `Conduit run "<命令>"`。
- 需要用户环境变量或 WSL 时加 `--as-user`；需要提权时**不要**加。
- 结果里会带 `exit=`、`decision=`、`rule=`，先看 `decision` 再解释失败。

## 用之前先判定

不确定会不会被拦时，先 `Conduit explain <程序> <参数>`。它输出完整判定链，
告诉你命中了哪条规则、是不是被内置保护跳过、最终是 allow / confirm / deny。

`confirm` 表示需要人工批准，你**不能**自己批准，应该把请求 id 交给用户。
`deny` 表示被策略禁止，不要尝试绕过 —— 报告给用户，由用户决定是否改策略。

## 出错时

- `[策略拒绝]`：被规则拦下，看 `rule_id` 与原因，不要换参数硬试
- `连接失败: 中继服务未运行`：服务没启动，需要 `Conduit install` 或 `Conduit start`
- `os error 740`：用 `--as-user` 跑需要提权的操作了，去掉 `--as-user`
- `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`：WSL 拒绝 SYSTEM，加 `--as-user`
- 输出为空但退出码 0：命令可能把结果写到了文件或标准错误

## 审计

凡是经 `Conduit exec` 执行的东西都会写入 `%ProgramData%\Conduit\logs\`，
`events.jsonl` 是实时流，`exec.log` 是长期记录。用户可以随时查你做了什么 ——
所以执行前想清楚，不要用它做与任务无关的事。
