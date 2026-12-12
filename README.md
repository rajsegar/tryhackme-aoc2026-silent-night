# Silent Night — TryHackMe Advent of Cyber 2026, Side Quest 5

**Windows memory forensics · DLL side-loading · Ghidra reverse engineering · TLS 1.2 / RSA · RC4**

> **Publication / spoiler notice (12 December 2026):** This repository is a reproducible **draft for authorised CTF study**, not an announcement that the challenge is retired. Check [TryHackMe's current acceptable-use and write-up guidance](https://tryhackme.com/legal/acceptable-use-policy) before publishing or making this repository public. The room's flag and process-environment secret are deliberately **not** written into this README. The scripts can reconstruct answers on your own authorised evidence. Keep the repository **private** while that guidance restricts write-ups for active rooms.

This project documents a Windows/PowerShell investigation carried out on **11–12 December 2026** using a Windows memory image, a network capture and extracted artefacts from TryHackMe's **Silent Night** lab. Instead of presenting an unexplained answer, it preserves the evidence chain, failed commands, environment fixes, and reproducible scripts.

## Start here

- **[Medium private draft](MEDIUM_DRAFT.md)** — full chronological story and command appendix.
- **[Upload instructions](UPLOAD_TO_GITHUB.md)** — create a private GitHub repo and push from Windows.
- **[Evidence inventory](evidence/HASH_MANIFEST.md)** — verifiable hashes and source artefacts.
- **[Investigation timeline](evidence/INVESTIGATION_TIMELINE.md)** — evidence chain in reading order.
- **[Selected Volatility log rows](evidence/VOLATILITY_EXCERPTS.txt)** and **[TLS metadata](evidence/TLS_SESSION_EVIDENCE.md)**.
- **[Setup and troubleshooting](SETUP_AND_TROUBLESHOOTING.md)** — every major error and fix.
- **[Privacy and publication rules](REPOSITORY_PRIVACY.md)** — why this full repo must remain private while the room is active.

## At a glance

| Stage | Tool | Evidence and outcome |
| --- | --- | --- |
| 1. Memory triage | Volatility 3 | `DepotView.exe`, PID **8844**, user AppData location |
| 2. Side-loading | Volatility 3 `dlllist` | App-local `VERSION.dll` loaded alongside genuine System32 `version.dll` |
| 3. Token reconstruction | Ghidra + Volatility + Python | `VerQueryValueW` hook, 23-byte XOR algorithm, environment variable |
| 4. Network triage | TShark / Wireshark | `silent-night.thm`, TLS stream **84**, certificate frame **14240** |
| 5. Weak RSA / TLS | Python + Wireshark | 1024-bit RSA modulus, `e=65537`, Fermat factorisation in **0** steps; decrypted HTTP |
| 6. Manifest | Python | RC4 + hex-encoded manifest, final output reconstructed locally |

![Ghidra decompiler showing the VerQueryValueW hook](evidence/screenshots/ghidra-verqueryvaluew.png)

## Artefacts and integrity

The **large/raw** artefacts are deliberately NOT in Git:

| Local artefact | Size / SHA-256 |
| --- | --- |
| `memory.mem` | **5,560,598,528 bytes** (~5.56 GB); SHA-256 not measured in this copy |
| `capture.pcapng` | **17,171,576 bytes**; SHA-256 `234326a399e0d45469bb36b098025ae8a0814fa9949366a824cdcc968046fc0b` |
| `out/suspicious_version.dll` | **28,672 bytes**; SHA-256 `8e4abf2b4b5d4a7ac614d6c30de060678324a4ca7621f92e143232a4a7009859` |
| `DepotView.exe` | **24,576 bytes**; SHA-256 `41b7388881eb6e5a37c17f7e0e18ae8398e26e34eaea342950b6e587c3ab0d37` |

**Important:** There were two different `suspicious_version.dll`-named files available during the investigation. The **28,672-byte** file is the one verified in Ghidra and used for the XOR table at offset `0x20B0`. Do **not** silently substitute the 24,576-byte file with the same name: its SHA-256 differs. Prefer verified size and hash over filenames.

Recalculate hashes locally:

```powershell
Get-Item "$HOME\Downloads\memory.mem"
Get-FileHash "$HOME\Downloads\capture.pcapng" -Algorithm SHA256
Get-FileHash "$HOME\Downloads\out\suspicious_version.dll" -Algorithm SHA256
```

## 0. Environment setup on Windows

The lab used **Python 3.13**, **Volatility 3 v2.28.2**, **Wireshark/TShark**, **Ghidra requiring JDK 25**, and Python package **cryptography 51.0.1**. Consult [SETUP_AND_TROUBLESHOOTING.md](SETUP_AND_TROUBLESHOOTING.md) for the real installation problems (Java 8, `javac` missing, JDK 21 not supported, `vol` PATH, VPN/RDP address mismatch and X509 dissector warnings).

```powershell
cd "$HOME\Downloads"
python --version
python -m pip install volatility3==2.28.2
python -m pip install cryptography==51.0.1
vol -h

# Ghidra version used in the investigation required JDK 25+:
winget install --id Microsoft.OpenJDK.25 -e
Get-ChildItem 'C:\Program Files\Microsoft' -Directory -Filter 'jdk-25*'
& 'C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot\bin\java.exe' -version
```

On this specific laptop, `vol.exe` was located under the Microsoft Store Python user installation:

```powershell
$pyScripts = "$env:LOCALAPPDATA\Packages\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\LocalCache\local-packages\Python313\Scripts"
$env:Path += ";$pyScripts"  # current PowerShell window
vol -h
```

Ghidra prompted `Enter path to JDK home directory`. The correct entry was the **JDK root**, not `bin`:

```text
C:\Program Files\Microsoft\jdk-25.0.5.103-hotspot
```

## 1. Volatility 3 — find the unexpected process

Run commands where your memory image actually lives; **do not import the entire 5.56 GB image into Ghidra**.

```powershell
cd "$HOME\Downloads"
Get-Item .\memory.mem
vol -q -f .\memory.mem windows.pslist
vol -q -f .\memory.mem windows.cmdline
vol -q -f .\memory.mem windows.pslist --pid 8844
vol -q -f .\memory.mem windows.cmdline --pid 8844
```

Observed process:

```text
PID:  8844
PPID: 2720 (explorer.exe)
Name: DepotView.exe
Path: C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe
Created: 2026-11-25 14:15:19 UTC
```

The AppData location, single-threaded program and unusual version-API usage made this a candidate for closer investigation—not proof of maliciousness by themselves.

Optional additional triage:

```powershell
vol -q -f .\memory.mem windows.pstree
vol -q -f .\memory.mem windows.netscan
vol -q -f .\memory.mem windows.threads --pid 8844
```

A convenience collector is provided as `scripts/01_memory_triage.ps1`. It saves outputs into ignored `local-evidence/`; beware that `envars.txt` may contain secrets.

## 2. Confirm DLL side-loading

```powershell
vol -q -f .\memory.mem windows.dlllist --pid 8844
New-Item -ItemType Directory -Force .\out | Out-Null
vol -q -o .\out -f .\memory.mem windows.dlllist --pid 8844 --dump
Get-ChildItem .\out -Filter '*version*'
```

Observed evidence:

```text
0x7fff00690000  0x7000  VERSION.dll  ...\AppData\Local\CypherCreek\DepotView\VERSION.dll
0x7fff17310000  0xa000  version.dll  C:\Windows\system32\version.dll
```

The app-local DLL masqueraded as the Windows version-information library and forwarded normal API calls to the real DLL. **Analyse the 28,672-byte extracted DLL, not a smaller or unrelated dump.** The memory dump includes a mapped-module representation, so confirm bytes and hashes before using file offsets.

## 3. Ghidra — find `VerQueryValueW` and the XOR material

Import the verified `suspicious_version.dll` as a **Portable Executable (PE)** into a Ghidra project named `Silent Night` and run automatic analysis. Do **not** select `memory.mem`.

In **Symbol Tree → Exports → VerQueryValueW**, the hook is at approximately `0x7fff00691140` in this image. Decompiled behaviour:

```c
if (lstrcmpiW(lpSubBlock, L"\\StringFileInfo\\040904b0\\DepotToken") != 0)
    return real_VerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen);

int n = GetEnvironmentVariableA("DEPOT_SESSION", env, 64);
if (n < 1 || n > 63) return FALSE;

for (int i = 0; i < 23; i++)
    token[i] = env[i % n] ^ static_table[i];
```

The table reference was identified at **VA `0x7fff006920b0`**, corresponding in the verified dump to **file offset `0x20B0`**. The 23-byte table can be checked without external hex tools:

```powershell
python -c "from pathlib import Path; p=Path(r'C:\Users\rajse\Downloads\out\suspicious_version.dll'); b=p.read_bytes(); print(b[0x20B0:0x20B0+23].hex(' '))"
```

The environment value was still present in the process's PEB:

```powershell
vol -q -f .\memory.mem windows.envars --pid 8844 | Select-String 'DEPOT_SESSION'
```

Use the repository's interactive reconstruction script (the environment value is prompted, **not stored** in this repository):

```powershell
# From the repository root
python .\scripts\02_reconstruct_token.py --dll "$HOME\Downloads\out\suspicious_version.dll"
```

This writes a local-only, ignored file: `local-secrets/depot-token.bin`.

## 4. TShark — locate the TLS conversation

```powershell
$ts = 'C:\Program Files\Wireshark\tshark.exe'
& $ts -r "$HOME\Downloads\capture.pcapng" -Y 'tls.handshake.type == 1' `
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name
& $ts -r "$HOME\Downloads\capture.pcapng" -Y 'tls.handshake.type == 2' `
  -T fields -e frame.number -e ip.src -e tls.handshake.ciphersuite
& $ts -r "$HOME\Downloads\capture.pcapng" -Y 'tcp.stream == 84 && tls.handshake.type == 11' `
  -V > .\local-evidence\stage5_certificate.txt
```

For the relevant stream:

```text
SNI:           silent-night.thm
Client:        10.0.0.15:49763
Server:        192.168.1.141:443
TCP stream:    84
ClientHello:   frame 14238
Certificate:   frame 14240
Cipher suite:  TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009c)
Public key:    RSA 1024-bit, e=65537
```

Do not confuse the **historic pcap server IP** with a dynamically assigned **TryHackMe RDP machine IP**. A TShark `X509AF` dissector warning on unrelated frames appeared in our run and did **not** prevent extraction of the 20,164-byte certificate-details text file.

## 5. RSA — verify the close-prime weakness

The RSA public key was a 1024-bit modulus, with primes sufficiently close for Fermat factorisation to succeed immediately. The bundled script searches for the **known DER encoding used by this lab only**; it is not a general-purpose certificate parser.

```powershell
python .\scripts\04_rsa_check.py "$HOME\Downloads\capture.pcapng"
```

Observed verification (without revealing private material in README):

```text
RSA modulus size: 1024 bits
Public exponent: 65537
Fermat steps: 0
p*q == n: True
```

To construct a PEM key for local forensic decryption:

```powershell
python -m pip install -r .\requirements.txt
python .\scripts\05_build_rsa_key.py "$HOME\Downloads\capture.pcapng"
```

The script writes `silent-night-rsa.pem` **next to the capture**, not into Git. Keep it private; `*.pem` is ignored.

The mathematical relationship is `n = p × q`; for sufficiently close primes, Fermat identifies integers `a, b` satisfying `n = a² − b²`, so `p = a − b`, `q = a + b`. This challenge's immediate result is an artificial example of why RSA prime generation quality matters.

## 6. Wireshark — decrypt TLS 1.2 stream 84

Open the capture in Wireshark and use **Edit → Preferences → RSA Keys** (or **Protocols → TLS → RSA keys list** on versions where it appears). Configure:

```text
IP:        192.168.1.141
Port:      443
Protocol:  http
Key file:  <path to your generated silent-night-rsa.pem>
Password:  blank
```

Click **Apply**, reload the capture and filter:

```text
tcp.stream == 84
```

Your screen should now label **frame 14243** as `GET /manifest/latest HTTP/1.1` and **frame 14244** as `HTTP/1.1 200 OK (application/json)`. Right-click frame 14244 → **Follow → HTTP Stream**, or expand **Hypertext Transfer Protocol** in the packet details.

![Encrypted TLS records before loading the RSA key](evidence/screenshots/wireshark-before-decryption.png)

![HTTP visible after successful TLS decryption](evidence/screenshots/wireshark-after-decryption.png)

**Why it worked:** this was TLS 1.2 using **static RSA key exchange**, not forward-secret ECDHE or TLS 1.3. A captured handshake and matching recovered server RSA key allowed offline decryption of the lab session. See [Wireshark's TLS decryption documentation](https://wiki.wireshark.org/TLS).

## 7. RC4 — decode the sealed manifest

The decrypted response included these fields:

```json
{
  "depot": "Cypher Creek Supply Depot",
  "manifest": "2.3",
  "cipher": "rc4",
  "key": "depot token",
  "encoding": "hex",
  "sealed": "<24 encrypted bytes in hex>"
}
```

The phrase **`depot token` is a description**: the RC4 key must be the **23-byte reconstructed token**, not the literal characters `depot token`.

An example of the JSON response obtained from our lab is provided in `examples/manifest.json` (ciphertext only; no plaintext flag). Use:

```powershell
# Run from the repository root after Stage 3; outputs stay on your computer.
python .\scripts\06_decrypt_manifest.py --manifest .\examples\manifest.json
```

The script prints the second fragment and concatenated final output **locally**. It uses a minimal, self-contained RC4 implementation for compatibility with this historical CTF artefact; RC4 is deprecated and **must not be used for new security designs**.

## Reproducibility and tests

```powershell
python -m unittest discover -s tests -v
python .\examples\fermat_toy.py
```

The unit tests use synthetic data, including a published RC4 test vector, to check the implementation without embedding CTF answers in source code. An extended command-by-command installation and repair log is in **[SETUP_AND_TROUBLESHOOTING.md](SETUP_AND_TROUBLESHOOTING.md)**.

## GitHub hygiene

**Do not commit** `memory.mem`, `capture.pcapng`, any `.dll` or `.exe`, the reconstructed `.pem` private key, `local-secrets/`, process environment-variable values, or an unredacted flag. These are excluded in `.gitignore`. Use `git status` / `git diff --cached` before every push, and keep the repository private while the room remains subject to restrictions on public write-ups.

## Defensive lessons

- **DLL search-order hijack:** Avoid locating privileged code and DLL dependencies in user-writable directories; use safe DLL search configuration and protected installation paths.
- **Module-load telemetry:** Unexpected application-local Windows DLL names and duplicated modules are high-value leads for investigation.
- **Environment variables aren't durable secret stores:** A deleted derived buffer does not erase the environment value retained in process memory.
- **Weak RSA construction:** Key size alone is not enough; prime factors generated too close together are vulnerable to simple arithmetic factoring.
- **Static RSA TLS lacks forward secrecy:** If a matching private key is recovered, old captured sessions can be decrypted (under the necessary handshake/cipher requirements).
- **RC4 and XOR are not modern data protection:** Use authenticated modern cryptography; don't invent cryptographic protocols.

## References and credit

- [TryHackMe — Advent of Cyber](https://tryhackme.com/)
- [TryHackMe acceptable-use / write-up guidance](https://tryhackme.com/legal/acceptable-use-policy)
- [Volatility 3 Windows tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html)
- [Ghidra Getting Started](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md)
- [Wireshark TLS guide](https://wiki.wireshark.org/TLS)
- [MITRE ATT&CK T1574.001 — DLL Search Order Hijacking](https://attack.mitre.org/techniques/T1574/001/)
- [Teja Punna's Silent Night walkthrough](https://tejapunna.in/blog/tryhackme-aoc-2026-side-quest-5-silent-night-walkthrough), used as a supplementary learning reference. All commands, checkpoints and evidence in this repository reflect our own verified lab session; this README is independently written.

**Author:** Rajsegar Alagarathnam · MSc Cyber Security · Security Research / Digital Forensics

*Lab-only investigation. Never apply private-key recovery or network decryption to systems or traffic without authorization.*
