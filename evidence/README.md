# Screenshots and evidence notes

The screenshots were taken during the user's authorised lab analysis on 11 December 2026. They have been **cropped** to remove the Windows taskbar and application title bars containing local file paths. No flag text or decrypted secret material is shown in these published images.

- `screenshots/ghidra-entry-view.png` — Ghidra loaded the DLL and initially displayed its entry function.
- `screenshots/ghidra-verqueryvaluew.png` — Ghidra's `VerQueryValueW` hook and XOR loop.
- `screenshots/wireshark-before-decryption.png` — TLS stream 84 before configuring the recovered RSA key.
- `screenshots/wireshark-after-decryption.png` — HTTP request/response visible after Wireshark TLS decryption.

Other sensitive and large artefacts (memory dump, packet capture, raw DLLs, private RSA PEM, process environment and complete flag) are **not part of this repository**.

Additional non-secret evidence files: `HASH_MANIFEST.md`, `VOLATILITY_EXCERPTS.txt`, `TLS_SESSION_EVIDENCE.md`, `INVESTIGATION_TIMELINE.md`.
