# Repository privacy and publication

**Keep this complete repository private** while TryHackMe's Silent Night room is active. TryHackMe's Acceptable Use Policy (effective August 2026) does not permit public distribution of step-by-step walkthroughs, room-specific exploit code, solutions, flags or answers for active content.

Policy: https://tryhackme.com/legal/acceptable-use-policy

The present project contains a complete private learning record, so hiding just the final flag is **not sufficient** to make it public during active-room restrictions. Use `PUBLIC_SAFE_OVERVIEW.md` for a spoiler-free public discussion, subject to the room rules.

## Included in this private project
- Full Medium draft and Markdown GitHub README
- Evidence inventory, integrity hashes, selected Volatility rows and TLS frame observations
- Ghidra/Wireshark screenshots (cropped to avoid analyst local identifiers)
- PowerShell triage and capture processing scripts
- Python XOR, RSA verification, key construction and RC4 analysis scripts
- Synthetic tests, tools, and troubleshooting history

## Excluded from Git history (even private unless separately approved)
- Memory image, packet capture, DLL and EXE samples, keys/certificates generated during decryption
- Process `DEPOT_SESSION` value, recovered plaintext token, private RSA PEM and final flag
- Personal credentials, tokens, local user information and raw environment dumps

Do not publish the complete project merely by flipping the repository visibility to public. Before publishing, remove or revise all active-room solution instructions, check all screenshots and Git history, and obtain the necessary permission/retired-room status.
