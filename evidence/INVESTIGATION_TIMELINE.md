# Evidence-led investigation timeline

| Stage | Action | Evidence / validation |
|---|---|---|
| Acquisition | Download lab memory image and packet capture | File sizes recorded; capture SHA-256 in `HASH_MANIFEST.md` |
| Host triage | `windows.pslist`, `windows.cmdline` | PID 8844 `DepotView.exe` and child PID 8852 |
| Module inspection | `windows.dlllist --pid 8844` | Two version DLLs, one application-local and one in System32 |
| Extraction | `windows.dlllist --dump` | 28,672-byte DLL verified by SHA-256 |
| Reverse engineering | Ghidra `VerQueryValueW` | Selective `DepotToken` branch, XOR loop for 23 output bytes |
| Process environment | Volatility `windows.envars` | Session variable observed; raw value *not included here* |
| Network triage | TShark certificate and SNI analysis | TLS stream 84, certificate frame 14240 |
| RSA validation | Python Fermat analysis | 1024-bit modulus, 65537 exponent, immediate factorisation |
| TLS application traffic | Wireshark with recovered local-only PEM | HTTP request frame 14243 and JSON response frame 14244 |
| Manifest interpretation | Local Python RC4 decoder | Output validated privately, redacted from Git history |

Times in the capture are historical and distinct from the dates of analysis (11–12 December 2026).
