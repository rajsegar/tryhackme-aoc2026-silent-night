# Run locally on the Windows computer holding memory.mem (authorised CTF only).
# Assumes 'vol' (Volatility 3) is on PATH; see SETUP_AND_TROUBLESHOOTING.md.
param(
    [string]$Memory = (Join-Path $HOME 'Downloads\memory.mem'),
    [int]$TargetPid = 8844
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Memory)) { throw "Memory image not found: $Memory" }
$out = Join-Path (Get-Location).Path 'local-evidence'
New-Item -ItemType Directory -Force -Path $out | Out-Null
Write-Host "Memory image: $Memory"
Write-Host "Results (do not commit): $out"
vol -q -f $Memory windows.pslist | Out-File (Join-Path $out 'pslist.txt') -Encoding utf8
vol -q -f $Memory windows.cmdline | Out-File (Join-Path $out 'cmdline.txt') -Encoding utf8
vol -q -f $Memory windows.dlllist --pid $TargetPid | Out-File (Join-Path $out 'dlllist.txt') -Encoding utf8
vol -q -f $Memory windows.envars --pid $TargetPid | Out-File (Join-Path $out 'envars.txt') -Encoding utf8
vol -q -f $Memory windows.netscan | Out-File (Join-Path $out 'netscan.txt') -Encoding utf8
Select-String -Path (Join-Path $out 'dlllist.txt') -Pattern 'version.dll'
Write-Host 'Review envars.txt privately: it contains environment-variable secrets.'
Write-Host 'To dump DLL images separately:'
Write-Host '  vol -q -o .\local-evidence\dll-dumps -f <memory.mem> windows.dlllist --pid 8844 --dump'
