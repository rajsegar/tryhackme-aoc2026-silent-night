# Silent Night: From a 5.56 GB Memory Dump to a Decrypted TLS Manifest | TryHackMe Advent of Cyber 2026 SQ5

*An evidence-led Windows forensics walkthrough using Volatility 3, Ghidra, TShark, Python, RSA factorisation and Wireshark.*

**By Rajsegar Alagarathnam**  
**Reading time:** approximately 18–22 minutes  
**Suggested Medium tags:** `Cybersecurity`, `Digital Forensics`, `TryHackMe`, `Reverse Engineering`, `Python`

> **Editorial status: PRIVATE DRAFT — not for publication while this challenge is active.** TryHackMe's current acceptable-use policy describes limitations on publishing solutions to non-retired content. Confirm that the room is eligible for public write-ups first. This version deliberately omits the actual flag and recovered process-environment secret, while preserving the investigation methods and reproducible commands. No real-world target was tested; all evidence belongs to an authorised CTF lab.

---

## Introduction: one memory dump, one packet capture, and a suspicious utility

I expected to perform a relatively straightforward digital forensics analysis in **TryHackMe Advent of Cyber 2026 — Side Quest 5: Silent Night**. Instead, this challenge required me to connect several seemingly unrelated disciplines: Windows memory forensics, DLL loading behaviour, reverse engineering, process environment analysis, weak RSA key generation, TLS decryption, and finally an old stream cipher.

The scenario centred on a small depot utility executed on a compromised Windows machine. The evidence bundle comprised a Windows RAM image of roughly **5.56 GB** and a **17.17 MB** packet capture. Somewhere inside these artefacts was enough material to identify a questionable application, explain a suspicious DLL, recover an intermediate token, and decrypt an application manifest.

I completed the investigation on a Windows workstation using PowerShell. Along the way I also dealt with missing command-line tools, incorrect Java versions, a changing TryHackMe IP address, and a noisy TShark dissector warning. I am documenting those problems because a forensic workflow isn't reproducible if it skips the environment and troubleshooting steps.

**Tools and versions observed:** Windows PowerShell; Python 3.13; Volatility 3 **2.28.2**; Ghidra with **JDK 25**; Wireshark/TShark; Python `cryptography` **51.0.1**.

### Investigation map

| Stage | Question | Technique |
|---|---|---|
| 1 | Which process is unusual? | Volatility process and command-line triage |
| 2 | Why are there two version DLLs? | Loaded-module analysis / DLL side-loading |
| 3 | What is the suspicious function producing? | Ghidra + XOR + process environment |
| 4 | Which server was contacted? | TLS SNI and certificate inspection |
| 5 | Can the TLS session be inspected offline? | Close-prime RSA factorisation + Wireshark |
| 6 | What does the HTTP manifest contain? | RC4 decoding of hex-encoded data |

*Suggested figure: `evidence/screenshots/ghidra-verqueryvaluew.png` — suspicious API export in Ghidra.*

## 0. Preparing the Windows analysis workstation

I stored the lab files in `Downloads`:

```text
C:\Users\<analyst>\Downloads\
├── memory.mem                 (5,560,598,528 bytes)
├── capture.pcapng             (17,171,576 bytes)
├── DepotView.exe              (optional extracted executable)
└── out\
    └── suspicious_version.dll (28,672 bytes; the verified DLL dump)
```

I first confirmed the evidence was present instead of assuming an extraction or download had succeeded:

```powershell
cd "$HOME\Downloads"
Get-Item .\memory.mem
Get-Item .\capture.pcapng
Get-FileHash .\capture.pcapng -Algorithm SHA256
```

The capture's SHA-256 in my working copy was:

```text
234326a399e0d45469bb36b098025ae8a0814fa9949366a824cdcc968046fc0b
```

### Python and Volatility 3

I installed Volatility directly into my Windows Python environment:

```powershell
python --version
python -m pip install volatility3==2.28.2
vol -h
```

At first, PowerShell reported that `vol` was not recognised. The package was installed, but the Microsoft Store Python **Scripts** folder was missing from my current `PATH`. The temporary fix was:

```powershell
$pyScripts = "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts"
$env:Path += ";$pyScripts"
vol -h
```

The important distinction: a successful `pip install` does **not** automatically imply that the command-line launcher is visible to the current shell. You can also inspect the path with `python -m site --user-base` and the console-script warning printed by pip.

### Ghidra and the Java trap

My computer initially had an old Java runtime. The compiler check failed:

```powershell
java -version
javac -version
```

I then installed JDK 21, which worked for Java itself but was rejected by my Ghidra release with:

```text
Java version 21.0.13 (64-bit) is outside of supported range: [25+ 64-bit]
```

The successful fix was **Microsoft OpenJDK 25**:

```powershell
winget install --id Microsoft.OpenJDK.25 -e
Get-ChildItem 'C:\Program Files\Microsoft' -Directory -Filter 'jdk-25*'
```

For this particular machine, Ghidra accepted:

```text
C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot
```

It must be the **JDK home folder**, not `\bin` or `java.exe`. Other Ghidra versions can require different JDK releases, so check the requirement displayed by your own installation.

## 1. Memory triage with Volatility 3

My starting commands were:

```powershell
cd "$HOME\Downloads"
vol -q -f .\memory.mem windows.pslist
vol -q -f .\memory.mem windows.cmdline
```

I focused on `DepotView.exe`, a small application launched from the user's AppData directory:

```text
Image:       DepotView.exe
PID:         8844
Parent PID:  2720 (explorer.exe)
Created:     2026-11-25 14:15:19 UTC
Path:        C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe
```

To narrow the evidence:

```powershell
vol -q -f .\memory.mem windows.pslist --pid 8844
vol -q -f .\memory.mem windows.cmdline --pid 8844
vol -q -f .\memory.mem windows.netscan
```

An AppData location by itself is not malicious, but this program was an appropriate candidate for deeper investigation. The process identity and path were independently supported by the command-line output and its loaded modules.

## 2. The decisive module-list finding

I moved to the process's loaded DLLs:

```powershell
vol -q -f .\memory.mem windows.dlllist --pid 8844
```

There were two modules with the same familiar Windows DLL name:

```text
VERSION.dll   0x7fff00690000   ...\AppData\Local\CypherCreek\DepotView\VERSION.dll
version.dll   0x7fff17310000   C:\Windows\system32\version.dll
```

That combination strongly suggested **application-local DLL side-loading**. The suspicious DLL was adjacent to the utility, while the legitimate version-information DLL was also loaded from System32. This is exactly the sort of inconsistency that makes process module lists valuable in memory forensics.

I dumped the modules:

```powershell
New-Item -ItemType Directory -Force .\out | Out-Null
vol -q -o .\out -f .\memory.mem windows.dlllist --pid 8844 --dump
Get-ChildItem .\out
```

After locating the app-local module dump, I copied it to `out\suspicious_version.dll` for analysis. I verified that the file was **28,672 bytes**, with SHA-256:

```text
8e4abf2b4b5d4a7ac614d6c30de060678324a4ca7621f92e143232a4a7009859
```

**A mistake worth avoiding:** I also had a smaller 24,576-byte file with a very similar name. These files were **not identical**. I based the static-data offsets below on the **28,672-byte verified dump**. A correct filename with the wrong binary can waste hours.

## 3. Ghidra: the `VerQueryValueW` hook

I created a Ghidra project named `Silent Night` and imported **the extracted DLL**, not the entire memory image. Importing `memory.mem` as a raw binary would have been the wrong approach for this stage.

In **Symbol Tree → Exports**, I opened `VerQueryValueW` and reviewed the decompiler. The key logic was:

```c
if (lstrcmpiW(lpSubBlock, L"\\StringFileInfo\\040904b0\\DepotToken") != 0)
    return real_VerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen);

int n = GetEnvironmentVariableA("DEPOT_SESSION", env, 64);
if (n < 1 || n > 63) return FALSE;
for (int i = 0; i < 23; i++)
    token[i] = env[i % n] ^ table[i];
```

Most normal version queries were forwarded to the genuine Windows API. The special `DepotToken` query took a different path: the DLL read a process environment variable, XORed those bytes repeatedly against **23 static bytes**, and returned the derived token.

Ghidra's decompiler showed a reference around **`0x7fff006920b0`**; in this dump the corresponding table lived at file offset **`0x20B0`**. The relevant bytes can be printed using Python's built-in file I/O without installing a hex viewer:

```powershell
python -c "from pathlib import Path; b=Path(r'C:\Users\<analyst>\Downloads\out\suspicious_version.dll').read_bytes(); print(b[0x20B0:0x20B0+23].hex(' '))"
```

On Windows, replace the illustrative `<analyst>` portion in that example with your actual username, or avoid the absolute path entirely:

```powershell
python -c "from pathlib import Path; p=Path.home()/'Downloads'/'out'/'suspicious_version.dll'; b=p.read_bytes(); print(b[0x20B0:0x20B0+23].hex(' '))"
```

But the static table was only **half** of the input. The DLL also needed a value from the process environment. Although the derived token had been cleared in memory, the environment still survived inside the process's **PEB** (Process Environment Block).

```powershell
vol -q -f .\memory.mem windows.envars --pid 8844 | Select-String 'DEPOT_SESSION'
```

This produced the name and value of the environment variable for the relevant process. I used an interactive Python script that prompts for that value rather than placing it in a public source file:

```powershell
# From the accompanying GitHub project root:
python .\scripts\02_reconstruct_token.py --dll "$HOME\Downloads\out\suspicious_version.dll"
```

The output was exactly **23 bytes**, and formed the first part of the challenge answer. I do not include the token itself here.

**Technical insight:** clearing an output buffer is not equivalent to clearing every earlier source of key material. If the source survives in the PEB, the value can often be derived again.

## 4. From noisy traffic to one TLS server

The packet capture was mostly normal browser and Windows background traffic. I used TShark to enumerate TLS Client Hello messages and the **Server Name Indication (SNI)** extension:

```powershell
$ts = 'C:\Program Files\Wireshark\tshark.exe'
& $ts -r .\capture.pcapng -Y 'tls.handshake.type == 1' `
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name
```

The relevant connection stood out:

```text
SNI:         silent-night.thm
Client:      10.0.0.15
Server:      192.168.1.141:443
TCP stream:  84
```

I examined the handshake and certificate:

```powershell
& $ts -r .\capture.pcapng -Y 'tls.handshake.type == 2' `
  -T fields -e frame.number -e ip.src -e tls.handshake.ciphersuite

& $ts -r .\capture.pcapng -Y 'tcp.stream == 84 && tls.handshake.type == 11' `
  -V > .\stage5_certificate.txt

Select-String -Path .\stage5_certificate.txt `
  -Pattern 'Frame 14240|issuer:|subject:|modulus:|publicExponent:|Cipher Suite:' -Context 0,2
```

The certificate was associated with **Cypher Creek Supply Depot**. The crucial properties were:

```text
Certificate frame:   14240
Protocol:            TLS 1.2
Cipher suite:        TLS_RSA_WITH_AES_128_GCM_SHA256
RSA public key:      1024 bits
Public exponent:     65537
```

TShark printed a warning about `X509AF` dissector assertions on unrelated packets. That was unsettling until I checked the actual output file: it had been written successfully and the needed certificate detail was present. **A warning is not the same as a failed investigation; verify the requested output.**

## 5. The RSA weakness: factorisation in zero steps

The challenge deliberately used an RSA modulus whose two prime factors were extremely close. That makes it vulnerable to **Fermat factorisation**, which searches for a difference of squares:

\[
n = p q = a^2 - b^2 = (a-b)(a+b)
\]

For a well-generated RSA key, recovering the secret prime factors from the public modulus should be computationally infeasible. In this lab, an unusually poor choice of primes meant that Fermat's method succeeded without advancing the initial candidate even once.

I first checked the public certificate with the provided Python script:

```powershell
python .\scripts\04_rsa_check.py .\capture.pcapng
```

The relevant verification was:

```text
RSA modulus size: 1024 bits
Public exponent: 65537
Fermat steps: 0
p*q == n: True
```

I then installed `cryptography` and reconstructed the private key **only for the authorised lab capture**:

```powershell
python -m pip install cryptography==51.0.1
python .\scripts\05_build_rsa_key.py .\capture.pcapng
```

The resulting output confirmed that the private key corresponded to the public certificate, and saved an unencrypted **PEM** key locally for Wireshark. The PEM is deliberately **not** included with this project or shared publicly.

### What the RSA result does—and does not—prove

The matching key and weak modulus made **offline decryption of this specific captured TLS 1.2 RSA-key-exchange session possible**. It does not imply that modern ECDHE-based TLS 1.2 or TLS 1.3 traffic can be decrypted simply by recovering a server RSA key. The cipher suite and handshake are essential details.

## 6. Wireshark: watching ciphertext become HTTP

In Wireshark I opened the capture and added the local PEM file using **Edit → Preferences → RSA Keys**, or the RSA keys list in **Protocols → TLS** depending on the version.

The entry used the lab server IP **`192.168.1.141`**, port **`443`**, protocol **`http`**, and the locally reconstructed PEM private key. I clicked **Apply**, reloaded, and filtered:

```text
tcp.stream == 84
```

Before loading the key, the application packets were simply **TLS Application Data**. Afterwards, the same conversation was decoded as:

```text
Frame 14243: GET /manifest/latest HTTP/1.1
Frame 14244: HTTP/1.1 200 OK (application/json)
```

*Suggested figure: `evidence/screenshots/wireshark-before-decryption.png` — TLS packets before loading the reconstructed key.*  
*Suggested figure: `evidence/screenshots/wireshark-after-decryption.png` — HTTP request and response after decryption.*

Following the **HTTP Stream** revealed a short JSON response containing:

```json
{
  "depot": "Cypher Creek Supply Depot",
  "manifest": "2.3",
  "cipher": "rc4",
  "key": "depot token",
  "encoding": "hex",
  "sealed": "<hexadecimal ciphertext>"
}
```

That was the bridge between the memory evidence and the packet capture. The application response explicitly said to use the **depot token** from the DLL investigation as the key.

## 7. Opening the sealed manifest with RC4

The JSON did not contain plaintext. It contained hex-encoded ciphertext encrypted with **RC4**. I used the 23-byte output from Stage 3 as the RC4 key—not the literal text `depot token`.

I created an offline Python implementation of RC4 that performs the **key scheduling algorithm (KSA)** followed by the **pseudo-random generation algorithm (PRGA)**, XORing each byte of the ciphertext with the generated keystream. The full reviewed implementation is in the accompanying project under `scripts/crypto_utils.py` and `scripts/06_decrypt_manifest.py`.

The local run is intentionally simple:

```powershell
python .\scripts\06_decrypt_manifest.py --manifest .\examples\manifest.json
```

The program loads `local-secrets/depot-token.bin` (created during Stage 3), decodes the hex blob, decrypts it and concatenates the result with the first fragment. The expected result is a complete locally reconstructed answer; the flag is omitted from this article.

**Important:** RC4 is obsolete and unsuitable for modern security applications. Its use here reflects a deliberately vulnerable teaching scenario, not a recommended encryption method.

## What took the longest: troubleshooting the tools

This wasn't simply a sequence of perfect commands. The main snags were:

- **`vol` was not recognised.** The installed executable was in Python's per-user `Scripts` directory, which was missing from `PATH`.
- **Ghidra rejected Java.** A Java 8 runtime lacked the required JDK compiler, and JDK 21 was still below this Ghidra build's **JDK 25+** requirement.
- **I initially selected the full memory image in Ghidra.** The correct target for reverse engineering was the much smaller extracted PE DLL.
- **Two similar DLL filenames had different sizes.** The table offset applied to the verified 28,672-byte DLL, not the smaller file.
- **A TryHackMe machine IP was mistyped.** One RDP connectivity test failed because I used a different address from the one assigned to the running lab machine. `ipconfig`, `Get-Service TermService`, and `Test-NetConnection` resolved that diagnostic confusion.
- **TShark emitted X509AF warnings.** The certificate file was still successfully produced; I verified it rather than assuming the extraction had failed.
- **The public RSA modulus appeared truncated in terminal text.** Extracting its raw DER encoding avoided depending on an abbreviated `modulus:` line.
- **The process-derived token was not available as a simple string in memory.** I had to combine Ghidra's static-table evidence with the PEB environment value.
- **The manifest's `key` field wasn't a literal key.** It was a pointer back to the token recovered in Stage 3.

The repository includes a separate `SETUP_AND_TROUBLESHOOTING.md` with commands for these exact issues.

## Appendix: complete Windows command checklist

For readers who prefer a single command reference, these are the main tools and checks in the order I used them. Each command assumes a local, authorised evidence copy and a PowerShell shell unless otherwise indicated. The target process and network addresses shown above belong only to this challenge, not to live infrastructure.

### Evidence verification

```powershell
cd "$HOME\Downloads"
Get-Item .\memory.mem, .\capture.pcapng
Get-FileHash .\capture.pcapng -Algorithm SHA256
Get-FileHash .\out\suspicious_version.dll -Algorithm SHA256
```

### Python and Volatility setup

```powershell
python --version
python -m pip --version
python -m pip install volatility3==2.28.2
vol -h
```

If `vol` cannot be found after installation in the Windows Store Python environment:

```powershell
$folder = "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts"
Test-Path (Join-Path $folder 'vol.exe')
$env:Path += ";$folder"
vol -h
```

To add the folder to the user PATH permanently (only once), open a new PowerShell window after:

```powershell
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $folder) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$folder", 'User')
}
```

### Memory triage and module extraction

```powershell
vol -q -f .\memory.mem windows.pslist
vol -q -f .\memory.mem windows.pstree
vol -q -f .\memory.mem windows.cmdline
vol -q -f .\memory.mem windows.pslist --pid 8844
vol -q -f .\memory.mem windows.cmdline --pid 8844
vol -q -f .\memory.mem windows.dlllist --pid 8844
vol -q -f .\memory.mem windows.netscan
vol -q -f .\memory.mem windows.vadinfo --pid 8844
vol -q -f .\memory.mem windows.threads --pid 8844
New-Item -ItemType Directory -Force .\out | Out-Null
vol -q -o .\out -f .\memory.mem windows.dlllist --pid 8844 --dump
Get-ChildItem .\out | Where-Object Name -Match 'version'
```

I renamed a **verified app-local** DLL dump for convenience. Dump names can differ between analysts; do not blindly reuse an automatically generated filename.

### Ghidra setup and Java compatibility

```powershell
java -version
javac -version
winget install --id Microsoft.OpenJDK.25 -e
$jdk = Get-ChildItem 'C:\Program Files\Microsoft' -Directory -Filter 'jdk-25*' | Select-Object -First 1
$jdk.FullName
& "$($jdk.FullName)\bin\java.exe" -version
```

Import the **DLL**, not the RAM image. Use Ghidra's PE analyser, open **Symbol Tree → Exports → VerQueryValueW**, and save the project after analysis. Confirm the actual table address in your own decompilation rather than assuming every PE dump shares the same file layout.

### Process environment and table inspection

```powershell
vol -q -f .\memory.mem windows.envars --pid 8844 | Select-String 'DEPOT_SESSION'
python -c "from pathlib import Path; p=Path.home()/'Downloads'/'out'/'suspicious_version.dll'; b=p.read_bytes(); print(b[0x20b0:0x20b0+23].hex(' '))"
```

The Python tool in the local project takes the environment value interactively; avoid putting it into a published example or shell history.

### TShark protocol and certificate review

```powershell
$ts = 'C:\Program Files\Wireshark\tshark.exe'
& $ts -r .\capture.pcapng -Y 'tls.handshake.type == 1' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name
& $ts -r .\capture.pcapng -Y 'tcp.stream == 84 && tls.handshake.type == 11' -V > .\stage5_certificate.txt
Get-Item .\stage5_certificate.txt
Select-String -Path .\stage5_certificate.txt -Pattern 'Frame 14240|subject:|issuer:|modulus:|publicExponent:|Cipher Suite:' -Context 0,2
```

### RSA verification and TLS confirmation

```powershell
python -m pip install cryptography==51.0.1
python .\scripts\04_rsa_check.py .\capture.pcapng
python .\scripts\05_build_rsa_key.py .\capture.pcapng
```

After importing the key into Wireshark's TLS/RSA key preferences, filter `tcp.stream == 84`. A successful decode identifies the HTTP GET and JSON response; a packet labelled TLS Application Data alone is not sufficient evidence of successful decryption.

### Local RC4 analysis

```powershell
python .\scripts\02_reconstruct_token.py --dll "$HOME\Downloads\out\suspicious_version.dll"
python .\scripts\06_decrypt_manifest.py --manifest .\examples\manifest.json
```

The companion project holds script sources. Keep their output files inside an ignored `local-secrets` directory; never commit the process environment value, generated token, RSA private key, memory image, or the decrypted challenge answer.

### Short RDP troubleshooting note

I also had a **separate connectivity issue** while accessing the assigned TryHackMe Windows machine. This did not affect the offline PCAP workflow. On the lab machine I verified the actual current IP, running Remote Desktop service, and listener:

```powershell
ipconfig
hostname
Get-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen
```

From the workstation, I tested the **current dashboard IP**, not an older one, with `Test-NetConnection <current-target-ip> -Port 3389`, inspected `route print -4`, and then used `mstsc /v:<current-target-ip>`. My first tests failed because I had typed the wrong target address. No blanket firewall changes were required.

## Defensive takeaways

I took away five practical lessons. First, **loaded DLL paths matter**: a familiar module name does not guarantee a genuine module. Second, **memory preserves context**: even when a derived buffer has been zeroed, the underlying environment variable can survive. Third, **cryptographic details matter more than labels**: RSA key size, prime generation, cipher suite and key exchange all changed the feasibility of this investigation. Fourth, **packet captures become far more valuable when correlated with host artefacts**. Finally, **small scripts and careful notes make an investigation auditable** rather than just a sequence of guesses.

## Conclusion

Silent Night was a layered challenge because no single artefact was sufficient. The memory dump identified the unusual process and DLL. Ghidra explained the custom token calculation. Volatility recovered the other token input. The packet capture identified an RSA-based TLS conversation. A weak RSA modulus allowed the legitimate offline lab session to be decrypted. The resulting JSON manifest pointed back to the token, completing the chain.

The most valuable result wasn't the final string. It was learning how to **carry evidence from one tool into the next**, test each assumption, and document both the successful and unsuccessful steps so another analyst can reproduce the method.

---

**Repository (add only once sharing is permitted):** Add your GitHub URL once created (for example, `https://github.com/rajsegar/tryhackme-aoc2026-silent-night`). Keep it private until public solutions are permitted.  
**TryHackMe:** https://tryhackme.com/  
**Volatility 3 documentation:** https://volatility3.readthedocs.io/  
**Ghidra installation:** https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md  
**Wireshark TLS documentation:** https://wiki.wireshark.org/TLS  
**ATT&CK DLL search order hijacking:** https://attack.mitre.org/techniques/T1574/001/  
**Supplementary reference:** https://tejapunna.in/blog/tryhackme-aoc-2026-side-quest-5-silent-night-walkthrough

*All practical activity was performed against supplied evidence in an authorised TryHackMe environment. This manuscript is an original account of my own workflow; the linked supplementary write-up was consulted during troubleshooting.*


**Editorial note:** This detailed article is retained privately while the referenced room remains active. Once TryHackMe marks it retired, review its publication policy again, verify screenshots do not reveal account information, and only then adapt it for Medium.
