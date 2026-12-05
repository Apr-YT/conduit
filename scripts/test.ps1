# scripts/test.ps1 —— 运行测试并区分「通过 / 失败 / 无法在当前环境执行」
#
# 用法:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test.ps1
#   ... -File scripts\test.ps1 -Filter policy      # 只跑名字含 policy 的测试
#   ... -File scripts\test.ps1 -Target msvc
#
# 说明:
#   - 本项目部分测试需要真实 Windows 服务 / SYSTEM 上下文 / 有效签名样本。
#     缺少条件时测试自身会打印 [skip] 并返回（不谎报通过），本脚本把这些单独统计。
#   - 另有一批行为在当前环境「根本无法触发」（如 install 的真实 SCM 注册），
#     本脚本在结尾明确列出，避免把「测试全绿」误读成「全部已验证」。

[CmdletBinding()]
param(
    [string]$Filter = "",

    [ValidateSet("auto", "msvc", "gnu")]
    [string]$Target = "auto",

    # 结构化输出（便于 CI/自动化消费）
    [switch]$Json,

    # 跳过 rustfmt 检查（默认会跑；格式不合规算失败）
    [switch]$SkipFmt
)

$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "_common.ps1")

$repoRoot = Get-RepoRoot
$cargo = Get-ToolPath "cargo.exe"
if (-not $cargo) {
    Write-Bad "找不到 cargo.exe，请先安装 Rust（https://rustup.rs）或运行 scripts\doctor.ps1"
    exit 1
}

# 与 build.ps1 相同的路径适配
$buildDir = Get-BuildTargetDir $repoRoot
if (-not $env:CARGO_TARGET_DIR -and -not (Test-AsciiPath $repoRoot)) {
    $env:CARGO_TARGET_DIR = $buildDir
}

$cargoArgs = @("test", "--release")
if ($Target -ne "auto") {
    $cargoArgs += @("--target", "x86_64-pc-windows-$Target")
}
if ($Filter) {
    $cargoArgs += @($Filter)
}

# ------------------------------------------------------------
# 格式检查：先跑 rustfmt，别把「测试全绿」当成一切正常
# ------------------------------------------------------------
# 2026-12-06 之前 rustfmt 组件根本没装，`cargo fmt --check` 一直直接报错，
# 153 处格式差异因此长期没人发现。这一步把它并入测试流程。
# 工具链缺 rustfmt 组件时记为「跳过」而不是失败：工具不全不等于代码不合规。
$fmtState = if ($SkipFmt) { "off" } else { "skip" }
$fmtFiles = New-Object System.Collections.ArrayList
if (-not $SkipFmt) {
    Push-Location $repoRoot
    try {
        $fmtOut = & $cargo fmt --check 2>&1 | ForEach-Object { $_.ToString() }
        $fmtCode = $LASTEXITCODE

        # fuzz crate 不在 workspace 里，`cargo fmt` 覆盖不到，单独用 rustfmt 查
        $fuzzTarget = Join-Path $repoRoot "fuzz\fuzz_targets\framing.rs"
        if ((Test-Path $fuzzTarget) -and $fmtCode -eq 0) {
            $rustfmt = Get-ToolPath "rustfmt.exe"
            if ($rustfmt) {
                $fuzzOut = & $rustfmt --edition 2021 --check $fuzzTarget 2>&1 |
                    ForEach-Object { $_.ToString() }
                if ($LASTEXITCODE -ne 0) {
                    $fmtCode = 1
                    $fmtOut = @($fmtOut) + @($fuzzOut)
                }
            }
        }
    } finally {
        Pop-Location
    }

    if ($fmtCode -eq 0) {
        $fmtState = "ok"
    } elseif (($fmtOut -join "`n") -match "not installed") {
        $fmtState = "skip"
    } else {
        $fmtState = "fail"
        foreach ($line in $fmtOut) {
            if ($line -match "^Diff in (.+?):\d+:") {
                $p = $Matches[1] -replace '^\\\\\?\\', ''
                if (-not $fmtFiles.Contains($p)) { [void]$fmtFiles.Add($p) }
            }
        }
        if ($fmtFiles.Count -eq 0) { [void]$fmtFiles.Add("（rustfmt 输出无法解析，见上方日志）") }
    }
}

if (-not $Json) {
    Write-Host ""
    Write-Host "=== 运行测试 ===" -ForegroundColor Cyan
    Write-Host "  命令: cargo $($cargoArgs -join ' ')" -ForegroundColor DarkGray
    if ($env:CARGO_TARGET_DIR) {
        Write-Host "  产物: $($env:CARGO_TARGET_DIR)" -ForegroundColor DarkGray
    }
    Write-Host ""
}

# ------------------------------------------------------------
# 执行并实时转发输出
# ------------------------------------------------------------
$collected = New-Object System.Collections.ArrayList
# 必须切到仓库根再调用 cargo：cargo 按**进程当前目录**查找 Cargo.toml，
# 而用户可能在任意目录执行本脚本（例如从仓库父目录运行 scripts\test.ps1）。
Push-Location $repoRoot
try {
    & $cargo @cargoArgs 2>&1 | ForEach-Object {
        $line = $_.ToString()
        [void]$collected.Add($line)
        if (-not $Json) { Write-Host $line }
    }
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
}

# ------------------------------------------------------------
# 解析
# ------------------------------------------------------------
$passed = 0
$failed = 0
$ignored = 0
$failNames = New-Object System.Collections.ArrayList
$skipNotes = New-Object System.Collections.ArrayList

foreach ($l in $collected) {
    if ($l -match "test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored") {
        $passed += [int]$Matches[1]
        $failed += [int]$Matches[2]
        $ignored += [int]$Matches[3]
    }
    if ($l -match "^----\s+(.+?)\s+stdout\s+----") {
        [void]$failNames.Add($Matches[1])
    }
    if ($l -match "\[skip\]") {
        [void]$skipNotes.Add(($l -replace "^\s+", "").Trim())
    }
}

# 环境能力（用于解释 skip 与「无法覆盖」）
$isAdmin = Test-IsAdmin
$svc = Get-ConduitServiceState
$exe = Find-ConduitExe -RepoRoot $repoRoot

if ($Json) {
    [pscustomobject]@{
        Passed     = $passed
        Failed     = $failed
        Ignored    = $ignored
        ExitCode   = $exitCode
        Failures   = $failNames
        Skips      = $skipNotes
        Fmt        = $fmtState
        FmtFiles   = $fmtFiles
        Environment = [pscustomobject]@{
            Admin        = $isAdmin
            ServiceState = $svc.State
            Exe          = $exe.Path
            TargetDir    = $env:CARGO_TARGET_DIR
        }
    } | ConvertTo-Json -Depth 5
    if ($exitCode -ne 0 -or $fmtState -eq "fail") { exit 1 } else { exit 0 }
}

# ------------------------------------------------------------
# 报告
# ------------------------------------------------------------
Write-Host ""
Write-Host "=== 测试结果 ===" -ForegroundColor Cyan
Write-Host ("  通过      : {0}" -f $passed) -ForegroundColor Green
if ($failed -gt 0) {
    Write-Host ("  失败      : {0}" -f $failed) -ForegroundColor Red
} else {
    Write-Host ("  失败      : {0}" -f $failed) -ForegroundColor Green
}
Write-Host ("  忽略      : {0}" -f $ignored) -ForegroundColor DarkGray
$fmtColor = switch ($fmtState) {
    "ok" { "Green" }
    "skip" { "Yellow" }
    "off" { "DarkGray" }
    default { "Red" }
}
$fmtText = switch ($fmtState) {
    "ok" { "通过（rustfmt）" }
    "skip" { "跳过（工具链未安装 rustfmt）" }
    "off" { "跳过（-SkipFmt）" }
    default { "不合规（$($fmtFiles.Count) 个文件，运行 cargo fmt 修正）" }
}
Write-Host ("  格式      : {0}" -f $fmtText) -ForegroundColor $fmtColor
Write-Host ("  环境跳过  : {0}" -f $skipNotes.Count) -ForegroundColor Yellow

if ($failNames.Count -gt 0) {
    Write-Host ""
    Write-Host "失败用例:" -ForegroundColor Red
    foreach ($n in $failNames) { Write-Host "  - $n" -ForegroundColor Red }
}

if ($skipNotes.Count -gt 0) {
    Write-Host ""
    Write-Host "因当前环境缺少条件而跳过的断言（测试如实声明，不算通过）:" -ForegroundColor Yellow
    foreach ($n in $skipNotes) { Write-Host "  - $n" -ForegroundColor Yellow }
}

# ------------------------------------------------------------
# 当前环境无法覆盖的部分（基于项目实际验证边界，非猜测）
# ------------------------------------------------------------
Write-Host ""
Write-Host "当前环境无法覆盖、需在可恢复虚拟机验证的项:" -ForegroundColor DarkGray
# 只列**确实没有**覆盖的项。install/start/stop/uninstall 已在真机执行过，
# 不能再标为「未验证」——那同样是失真。
$notCovered = @(
    "update 端到端：签名包替换、健康检查失败后自动回滚（需签名包 + 信任根）"
    "服务以 LocalSystem 启动时的目录 ACL 自检路径（install 由管理员身份执行，两者不同）"
    "域环境下的管道 SDDL 与非交互登录连接"
)
if ($svc.Exists) {
    Write-Host "  （本机已安装 Conduit 服务，状态 $($svc.State)；上述用例不依赖它的存在）" -ForegroundColor DarkGray
}
foreach ($n in $notCovered) { Write-Host "  - $n" -ForegroundColor DarkGray }

if ($fmtFiles.Count -gt 0) {
    Write-Host ""
    Write-Host "格式不合规的文件:" -ForegroundColor Red
    foreach ($f in $fmtFiles) { Write-Host "  - $f" -ForegroundColor Red }
}

Write-Host ""
if ($exitCode -ne 0) {
    Write-Host "结论: 测试失败（exit=$exitCode）。" -ForegroundColor Red
    exit 1
}
if ($fmtState -eq "fail") {
    Write-Host "结论: 测试通过，但格式不合规（exit=0）。" -ForegroundColor Red
    exit 1
}
Write-Host "结论: 测试通过（失败 $failed，忽略 $ignored，环境跳过 $($skipNotes.Count)）。" -ForegroundColor Green
exit 0
