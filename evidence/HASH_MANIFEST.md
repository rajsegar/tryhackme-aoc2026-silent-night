# Evidence inventory, hashes and handling

This inventory documents the artefacts examined during the private authorised lab. The actual binaries/captures are intentionally excluded from Git history. SHA-256 values are computed from the locally available input files, not copied from filenames.

| Artefact | Bytes | SHA-256 |
|---|---:|---|
| `memory.mem` | 5,560,598,528 | `not measured (original image not mounted here)` |
| `capture.pcapng` | 17,171,576 | `234326a399e0d45469bb36b098025ae8a0814fa9949366a824cdcc968046fc0b` |
| `app-local VERSION.dll (28,672-byte dump)` | 28,672 | `8e4abf2b4b5d4a7ac614d6c30de060678324a4ca7621f92e143232a4a7009859` |
| `DepotView.exe` | 24,576 | `41b7388881eb6e5a37c17f7e0e18ae8398e26e34eaea342950b6e587c3ab0d37` |
| `smaller VERSION.dll image (distinct file)` | 24,576 | `57e6cacca8d7cc184f554bd084a0f9f3231e158ac1950d8e406f296fba6d2e82` |

## Verification on Windows

```powershell
Get-FileHash "$HOME\Downloads\capture.pcapng" -Algorithm SHA256
Get-FileHash "$HOME\Downloads\out\suspicious_version.dll" -Algorithm SHA256
Get-FileHash "$HOME\Downloads\DepotView.exe" -Algorithm SHA256
```

**Important:** the 28,672-byte app-local DLL dump and the 24,576-byte DLL file are distinct. Verify the 28,672-byte hash before reading the table from file offset `0x20B0`.

`memory.mem` itself is ~5.56 GB and is not present in this working environment; its full-file SHA-256 has **not** been independently computed. Do not invent one.

The screenshots in `screenshots/` are cropped for local privacy. They document on-screen tool states, not substitute evidence for the underlying binary artefacts.
