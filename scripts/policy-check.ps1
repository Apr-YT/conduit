#Requires -Version 7.0
<#
policy-check.ps1 - table-driven assertions for the deployed policy.

Why: on 2026-12-06 a "cmd /c winget install ..." request silently fell through
to default while we believed the confirm rule had taken effect. Reading
`explain` output by eye is not verification. This script asserts the whole
table at once and exits non-zero on any mismatch.

Usage:
  pwsh -File scripts\policy-check.ps1
  pwsh -File scripts\policy-check.ps1 -List

Notes:
  - Keep this file pure ASCII. Non-ASCII comments break `powershell -File`
    parsing (MissingEndParenthesisInMethodCall) with no log output.
  - `explain` needs one token per argument. Never join a command into a
    single quoted string: it becomes one program name and silently falls
    through to default.
  - Output text of Conduit is GBK on this box; only ASCII keywords are
    matched here on purpose.
#>
param(
    [switch]$List
)

$ErrorActionPreference = 'Stop'

$conduit = 'C:\WINDOWS\Conduit.cmd'
if (-not (Test-Path -LiteralPath $conduit)) {
    throw "client wrapper not found: $conduit"
}

# Each case: Name, Args (tokens passed to `explain`), Expect (regex on output).
# Conduit prints "结论: <decision>  (<reason>)" with two spaces, so match on
# \s+ and on the ASCII reason only (the Chinese label may not survive a
# different console code page).
$cases = @(
    @{ Name = 'shell host: cmd /c';      Args = @('cmd', '/c', 'winget install 7zip.7zip');            Expect = 'deny\s+\(builtin:shell-host\)' }
    @{ Name = 'shell host: powershell';  Args = @('powershell', '-NoProfile', '-Command', 'whoami');  Expect = 'deny\s+\(builtin:shell-host\)' }
    @{ Name = 'pkg manager: winget';     Args = @('winget', 'install', '7zip.7zip');                  Expect = 'confirm\s+\(rule:confirm-dev-winget\)' }
    @{ Name = 'unknown app: notepad';    Args = @('notepad.exe');                                     Expect = 'allow\s+\(default\)' }
    @{ Name = 'allowlisted: whoami';     Args = @('whoami');                                          Expect = 'allow\s+\(rule:allow-dev-whoami\)' }
    @{ Name = 'shell mode: --shell';     Args = @('--shell', 'whoami');                               Expect = 'confirm\s+\(default:shell-confirm\)' }
    # default_decision was switched to "allow" on 2026-12-06 by explicit
    # decision: commands not covered by any rule run silently as SYSTEM. This
    # row pins that choice; the builtin/deny/confirm rows below are what still
    # stops the machine from being an open door.
    # The eight rules below used to carry decision="allow" while their id and
    # note said "confirm" - they ran silently as SYSTEM. Fixed on 2026-12-06;
    # these rows exist so a regression cannot pass unnoticed again.
    @{ Name = 'destructive: sc';         Args = @('sc', 'stop', 'Conduit');                            Expect = 'confirm\s+\(rule:confirm-sc\)' }
    @{ Name = 'destructive: reg';        Args = @('reg', 'delete', 'HKLM\SOFTWARE\X', '/f');          Expect = 'confirm\s+\(rule:confirm-reg\)' }
    @{ Name = 'destructive: takeown';    Args = @('takeown', '/f', 'C:\Windows\System32\x.dll');      Expect = 'confirm\s+\(rule:confirm-takeown\)' }
    @{ Name = 'builtin: sc delete';      Args = @('sc', 'delete', 'Conduit');                          Expect = 'deny\s+\(builtin:destructive\)' }
    @{ Name = 'builtin: netsh';          Args = @('netsh', 'advfirewall', 'set', 'allprofiles', 'state', 'off'); Expect = 'deny\s+\(builtin:destructive\)' }
    @{ Name = 'builtin: bcdedit';        Args = @('bcdedit', '/set', '{default}', 'safeboot', 'minimal');        Expect = 'deny\s+\(builtin:destructive\)' }
    @{ Name = 'builtin: diskpart';       Args = @('diskpart');                                         Expect = 'deny\s+\(builtin:destructive\)' }
)

if ($List) {
    foreach ($c in $cases) { "{0,-28} {1}" -f $c.Name, ($c.Args -join ' ') }
    exit 0
}

$failed = 0
$sw = [System.Diagnostics.Stopwatch]::StartNew()
foreach ($c in $cases) {
    $argv = @('explain') + $c.Args
    try {
        $raw = & $conduit @argv 2>&1 | Out-String
    } catch {
        $raw = "EXCEPTION: $_"
    }
    $text = $raw.Trim()
    if ($text -match $c.Expect) {
        "PASS  {0,-28} {1}" -f $c.Name, $Matches[0]
    } else {
        $failed++
        "FAIL  {0,-28} expected /{1}/" -f $c.Name, $c.Expect
        "      got: $text"
    }
}
$sw.Stop()

""
"{0} cases, {1} failed, {2:N1}s" -f $cases.Count, $failed, $sw.Elapsed.TotalSeconds
if ($failed -gt 0) { exit 1 }
exit 0
