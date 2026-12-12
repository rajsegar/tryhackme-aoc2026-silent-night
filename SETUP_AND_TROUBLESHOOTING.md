# Full Windows Setup, Commands, Troubleshooting and Evidence Checklist

This appendix documents the **actual setup mistakes** encountered in the Silent Night CTF investigation. It complements `README.md` and `MEDIUM_DRAFT.md`. All commands target **authorised, locally held TryHackMe artefacts**.

## A. Files and working directories

The original analysis ran from `C:\Users\rajse\Downloads`; use `$HOME\Downloads` on your own PC.

```powershell
cd "$HOME\Downloads"
Get-Item .\memory.mem
Get-Item .\capture.pcapng
Get-ChildItem .\out
```

Observed evidence sizes:

```text
memory.mem:                   5,560,598,528 bytes
capture.pcapng:                  17,171,576 bytes
verified suspicious_version.dll:   28,672 bytes
DepotView.exe:                       24,576 bytes
```

### Hashes and duplicate names

```powershell
Get-FileHash .\capture.pcapng -Algorithm SHA256
Get-FileHash .\out\suspicious_version.dll -Algorithm SHA256
Get-FileHash .\DepotView.exe -Algorithm SHA256
```

We encountered two files called `suspicious_version.dll` in different uploaded contexts, one **28,672 bytes** and another **24,576 bytes**. Only the former matched the Ghidra table evidence. Always check both byte size **and** SHA-256 before applying byte offsets.

## B. Python and Volatility installation

```powershell
python --version
python -m pip --version
python -m pip install volatility3==2.28.2
vol -h
```

### Error: `vol : The term 'vol' is not recognized`

The Volatility Python package was installed but its launcher was outside `PATH`. This specific machine used Microsoft Store Python 3.13; its user-level scripts path was:

```powershell
$folder = "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts"
Test-Path (Join-Path $folder 'vol.exe')
$env:Path += ";$folder"
vol -h
```

If you want a persistent user-level PATH entry, add it only once:

```powershell
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $folder) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$folder", 'User')
}
```

Close and reopen PowerShell after changing permanent PATH. Other Python installations can use a different Scripts directory; do not blindly copy a machine-specific path if `Test-Path` returns `False`.

### Volatility triage commands

```powershell
cd "$HOME\Downloads"
vol -q -f .\memory.mem windows.pslist
vol -q -f .\memory.mem windows.cmdline
vol -q -f .\memory.mem windows.pslist --pid 8844
vol -q -f .\memory.mem windows.cmdline --pid 8844
vol -q -f .\memory.mem windows.dlllist --pid 8844
vol -q -f .\memory.mem windows.envars --pid 8844 | Select-String DEPOT_SESSION
vol -q -f .\memory.mem windows.netscan
```

Other useful exploratory plugins (run when needed, not necessarily all):

```powershell
vol -q -f .\memory.mem windows.pstree
vol -q -f .\memory.mem windows.threads --pid 8844
vol -q -f .\memory.mem windows.vadinfo --pid 8844
```

**Note:** Volatility's first Windows symbol resolution can produce lengthy progress output. Large process-thread listings can be very long; redirect to a file instead of filling your terminal.

### DLL dumping and renaming

```powershell
New-Item -ItemType Directory -Force .\out | Out-Null
vol -q -o .\out -f .\memory.mem windows.dlllist --pid 8844 --dump
Get-ChildItem .\out | Where-Object Name -Match 'version'
```

The dumped filenames contain dynamically assigned identifiers and addresses; **do not copy a filename verbatim from another analyst's run**. Copy the app-local `VERSION.dll` dump once you have verified its size/hash, e.g.:

```powershell
# After identifying the correct source file in the listing:
# Copy-Item -LiteralPath '<exact dumped filename>' -Destination '.\out\suspicious_version.dll'
Get-Item .\out\suspicious_version.dll
```

## C. Ghidra setup, JDK compatibility and correct import

### Problem 1: Java 8 JRE only

Observed behaviour:

```text
java -version -> Java HotSpot build 25.481 (Java 8)
javac -version -> command not recognized
```

A JRE is not equivalent to a supported JDK. Installing any JDK is still insufficient if its version is below your Ghidra build's requirement.

### Problem 2: JDK 21 was valid but incompatible with Ghidra

We installed `Microsoft.OpenJDK.21` and verified both `java` and `javac`, then Ghidra displayed:

```text
Java version 21.0.13 (64-bit) is outside of supported range: [25+ 64-bit]
```

### Fix: JDK 25

```powershell
winget install --id Microsoft.OpenJDK.25 -e
Get-ChildItem 'C:\Program Files\Microsoft' -Directory
$jdk = Get-ChildItem 'C:\Program Files\Microsoft' -Directory -Filter 'jdk-25*' | Select-Object -First 1
$jdk.FullName
& "$($jdk.FullName)\bin\java.exe" -version
& "$($jdk.FullName)\bin\javac.exe" -version
```

Observed JDK directory:

```text
C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot
```

At Ghidra's `Enter path to JDK home directory` prompt, enter the exact **folder path**, not a file in `bin`.

### Problem 3: importing the wrong image

The first import dialog was pointed at `memory.mem` and said **Format: Raw Binary**. Cancel that import. Instead:

1. Create a **Non-Shared Project** named `Silent Night`.
2. Import `out\suspicious_version.dll`.
3. Confirm format **Portable Executable (PE)**, x86-64 (language `x86:LE:64:default`).
4. Double-click the DLL, run automatic analysis.
5. Expand **Symbol Tree → Exports** and open `VerQueryValueW`.
6. If Ghidra shows `entry(void) { return 1; }`, you are looking at the entry point, not the API hook.

**Verified locations for the 28,672-byte dump:**

```text
Image base:               0x7fff00690000
VerQueryValueW:            0x7fff00691140
23-byte table Ghidra VA:   0x7fff006920b0
Table file offset:         0x20B0
```

Do not assume that VA, RVA and file offset are interchangeable for every PE file. They happened to correspond conveniently for the table in this particular verified dump.

### Confirm the bytes at the table offset

```powershell
python -c "from pathlib import Path; p=Path.home()/'Downloads'/'out'/'suspicious_version.dll'; b=p.read_bytes(); print(b[0x20b0:0x20b0+23].hex(' '))"
```

This prints **23 bytes**. The raw values are intentionally not copied into this publication appendix.

## D. Process environment value and local token

```powershell
vol -q -f .\memory.mem windows.envars --pid 8844 | Select-String 'DEPOT_SESSION'
```

The name `DEPOT_SESSION` is not the value itself. Don't use `b'<DEPOT_SESSION value>'` as a literal placeholder in Python. The published script asks for the real value interactively:

```powershell
python .\scripts\02_reconstruct_token.py --dll "$HOME\Downloads\out\suspicious_version.dll"
```

The script stores `local-secrets\depot-token.bin`; this folder is ignored by Git and should never be committed or emailed.

### Earlier synthetic XOR test

Before processing evidence we verified the Python XOR operation independently:

```python
data = bytes.fromhex('48 65 6c 6c 6f')
mask = 0x20
result = bytes(b ^ mask for b in data)
restored = bytes(b ^ mask for b in result)
print(data, result, restored)
# b'Hello' b'hELLO' b'Hello'
```

This test demonstrates the byte operation; it is **not** the CTF key.

## E. Network connectivity (separate from the packet capture)

An early RDP test failed against the wrong lab IP. The machine named `THM-SILENT` actually reported a different dynamic address in `ipconfig`. The host's RDP service itself was running and listening.

Run on the lab machine:

```powershell
ipconfig
hostname
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress
Get-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen
Get-NetConnectionProfile
```

Run on your own Windows computer, using the **current IP shown on the TryHackMe dashboard**:

```powershell
$target = 'REPLACE_WITH_CURRENT_THM_IP'
Test-NetConnection $target -Port 3389
route print -4
mstsc /v:$target
```

Successful `TcpTestSucceeded : True` proves reachability to port 3389; it does not prove RDP authentication will succeed. Also distinguish local lab **RDP IPs** from the **192.168.1.141** server address captured in historical pcap traffic. Leave Windows Firewall enabled while diagnosing; don't make unneeded broad firewall changes.

**Port 8000 note:** Our earlier `Get-NetTCPConnection -LocalPort 8000 -State Listen` found no listener. That is not a TLS decryption problem and port 8000 was not used by this HTTP-over-TLS stream (which used port **443**).

## F. TShark and TLS certificate extraction

```powershell
$ts = 'C:\Program Files\Wireshark\tshark.exe'
& $ts -r .\capture.pcapng -Y 'tls.handshake.type == 1' `
 -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name

& $ts -r .\capture.pcapng -Y 'tcp.stream == 84 && tls.handshake.type == 11' -V > .\stage5_certificate.txt
Get-Item .\stage5_certificate.txt
Select-String -Path .\stage5_certificate.txt -Pattern 'Frame 14240|modulus:|publicExponent:|Cipher Suite:' -Context 0,2
```

Observed output file:

```text
stage5_certificate.txt — 20,164 bytes
```

### Warning: `Dissector bug, protocol X509AF`

TShark emitted warnings about dissector assertions on unrelated packet numbers. It still created the certificate-details file and included the target frame. Always verify file existence, size and contents. Do not interpret the presence of this warning as proof that frame 14240 or the entire pcap is broken.

### Warning: `modulus: 0x...` appears cut off

The textual `-V` display abbreviated the large RSA modulus. A truncated line is not the complete integer. Our Python scripts extract raw DER bytes from the lab pcap and validate the expected encoding before performing factorisation.

## G. RSA scripts and dependency setup

```powershell
python -m pip install cryptography==51.0.1
python .\scripts\04_rsa_check.py .\capture.pcapng
python .\scripts\05_build_rsa_key.py .\capture.pcapng
```

Observed checks:

```text
RSA modulus size: 1024 bits
Public exponent: 65537
Fermat steps: 0
p*q == n: True
Private RSA key verified against certificate public key: True
```

The second script writes `silent-night-rsa.pem` beside the pcap. **Never commit the PEM or add it to an article attachment.** Our `.gitignore` excludes `*.pem`.

### Earlier toy Fermat experiment

We also ran a fully synthetic sanity check with `p=101`, `q=103`, `n=10403`. Reproduce it with:

```powershell
python .\examples\fermat_toy.py
```

If a toy Python script fails with `NameError` after being edited, review the complete file and make sure `n`, `p`, `q` and the imports are defined before use. Do not confuse a toy run with evidence from the target certificate.

## H. Wireshark decryption and follow-stream workflow

1. Open `capture.pcapng` in Wireshark.
2. Set display filter `tcp.stream == 84`.
3. Go to **Edit → Preferences → RSA Keys** or **Protocols → TLS → RSA keys list**.
4. Add the lab RSA private-key PEM, IP **192.168.1.141**, port **443**, protocol **http**; password blank.
5. Apply and reload/reprocess the file.
6. Confirm that **frame 14243** is decoded as an HTTP `GET` and **frame 14244** as `HTTP/1.1 200 OK`.
7. Right-click frame 14244 → **Follow → HTTP Stream**.

Successful result:

```text
GET /manifest/latest HTTP/1.1
Host: silent-night.thm
...
HTTP/1.1 200 OK
Content-Type: application/json
```

If you still see only **TLS Application Data**, verify the private key was saved, the correct server IP and port were configured, the selected stream is 84, and Wireshark has reprocessed the file. The presence of a `.pem` file does not by itself guarantee successful decryption on arbitrary TLS traffic.

## I. RC4 manifest processing

From the decrypted JSON, the relevant fields are `cipher=rc4`, `key=depot token`, `encoding=hex` and `sealed=<hex>`. The **actual key is the 23-byte reconstructed token**. The string `depot token` is not a password.

```powershell
# From repository root, after Stage 3 has created local-secrets/depot-token.bin
python .\scripts\06_decrypt_manifest.py --manifest .\examples\manifest.json
```

This writes nothing to the repository and prints the fragments only in your local terminal. **Do not paste those outputs into public README files or git commits.**

## J. Validate scripts before publication

```powershell
python -m unittest discover -s tests -v
python .\examples\fermat_toy.py
Get-ChildItem .\scripts\*.py
```

Before any Git commit:

```powershell
git status --short
git diff --cached --name-only
```

Never stage any unredacted process environment output, raw binaries, pcap, memory image, PEM private key, generated token, or final CTF flag.
