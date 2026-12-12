# Run with PowerShell in the repository root. Assumes capture.pcapng is a local lab file.
param(
    [string]$Capture = (Join-Path $HOME 'Downloads\capture.pcapng'),
    [string]$Tshark = 'C:\Program Files\Wireshark\tshark.exe',
    [int]$Stream = 84
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Capture)) { throw "Capture not found: $Capture" }
if (-not (Test-Path $Tshark)) { throw "TShark not found: $Tshark" }
$out = Join-Path (Get-Location).Path 'local-evidence'
New-Item -ItemType Directory -Force -Path $out | Out-Null
& $Tshark -r $Capture -Y 'tls.handshake.type == 1' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name |
    Out-File (Join-Path $out 'tls-sni.txt') -Encoding utf8
& $Tshark -r $Capture -Y 'tls.handshake.type == 2' -T fields -e frame.number -e ip.src -e tls.handshake.ciphersuite |
    Out-File (Join-Path $out 'tls-serverhello.txt') -Encoding utf8
& $Tshark -r $Capture -Y "tcp.stream == $Stream && tls.handshake.type == 11" -V |
    Out-File (Join-Path $out 'tls-certificate-details.txt') -Encoding utf8
Write-Host 'TLS metadata saved under local-evidence/.'
Write-Host 'Inspect TLS stream in Wireshark: tcp.stream == 84'
Write-Host 'Dissector X509AF warnings in unrelated frames do not necessarily invalidate results.'
