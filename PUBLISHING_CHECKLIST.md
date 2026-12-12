# Medium + GitHub Publishing Checklist

## Important policy status

**As at 11 December 2026**, TryHackMe's Acceptable Use Policy indicates write-ups can be published for content it has **designated retired**, in line with its guidance. Verify the challenge's status and current guidance directly before publishing a full solution. The technically detailed Medium article and GitHub project in this package are **private drafts** for now. A non-spoiler public synopsis is available in `PUBLIC_SAFE_OVERVIEW.md`.

## Medium

1. Open [Medium](https://medium.com/) → **Write** → **New story**.
2. Use the title and subtitle from `MEDIUM_DRAFT.md`.
3. Copy the Markdown into the editor in sections; check Markdown code fences and tables manually because Medium's rich-text paste/import behaviour can vary.
4. Insert the three screenshots from `evidence/screenshots/` at the indicated positions.
5. Add image alt text, captions, tags, and source references.
6. Update the GitHub URL **only after** you have created the repository; don't publish a guessed or non-existent URL.
7. Review every heading, code block, URL and screenshot in Preview.
8. Remove any final flag, process secret, private key, live room answer or personal machine information.
9. Confirm TryHackMe policy allows this room to be discussed at this level before clicking Publish.

**Recommended title:** `Silent Night: From a 5.56 GB Memory Dump to a Decrypted TLS Manifest | TryHackMe AoC 2026 SQ5`

**Suggested subtitle:** `Windows forensics, DLL side-loading, XOR, close-prime RSA, TLS decryption and an RC4 manifest — with every tool setup issue documented.`

**Tags:** Cybersecurity, Digital Forensics, TryHackMe, Reverse Engineering, Python.

## GitHub

A linked GitHub account with username `rajsegar` was verified during preparation. However, the available connected GitHub tools did **not** expose a `create_repository` action, so **no repository has been created or uploaded by this package**.

**Recommended repository name:** `tryhackme-aoc2026-silent-night`  
**Recommended initial visibility:** **Private**.  
**Recommended description:** `Reproducible Windows memory-forensics and cryptographic-analysis workflow for TryHackMe AoC 2026 SQ5 Silent Night (private CTF research draft).`

### Option A — Create it with the GitHub website, then push using Git

1. On GitHub, click **New repository** and create `rajsegar/tryhackme-aoc2026-silent-night` as **Private**.
2. Leave **Initialize this repository with a README** unchecked (we already have one).
3. Unzip the delivered `silent-night-thm-writeup.zip` to a local folder.
4. Open PowerShell inside the extracted project folder and run:

```powershell
git --version
cd "$HOME\Downloads\silent-night-thm-writeup"
git init
git add .
git status --short
git diff --cached --name-only
# Make sure no .mem, .pcapng, .dll, .exe, .pem, flags or secrets are staged.
git commit -m "Document Silent Night forensic investigation and lab-only scripts"
git branch -M main
git remote add origin https://github.com/rajsegar/tryhackme-aoc2026-silent-night.git
git push -u origin main
```

GitHub will request authentication or your credential manager will handle the sign-in. If Git is not installed, install Git for Windows from the official project site. Do not paste passwords/tokens in a chat or repository.

### Option B — GitHub CLI (`gh`), if installed and authenticated

```powershell
gh --version
gh auth status
cd "$HOME\Downloads\silent-night-thm-writeup"
git init
git add .
git commit -m "Document Silent Night forensic investigation"
gh repo create rajsegar/tryhackme-aoc2026-silent-night --private --source=. --remote=origin --push
```

Use **either** Option A or B, not both. If a remote already exists, check `git remote -v` rather than adding it twice. If you add a medium article link later, commit only the modified README.

### Before a repository becomes public

- [ ] TryHackMe has designated the room retired or has expressly permitted this level of publication.
- [ ] `.gitignore` is present and checked.
- [ ] No memory dumps, packet captures, DLL/EXE binaries or recovered private keys were committed.
- [ ] No challenge secrets / flags / environment values in source, screenshots, git history or commit messages.
- [ ] Screenshots contain no private desktop identifiers you don't want published.
- [ ] Python tests pass and all relative file paths are correct.
- [ ] Reference author(s) credited and content is your original wording.
- [ ] Medium and repository URLs work and link to each other.

## What is and isn't included

**Included:** Medium draft, README, complete setup/troubleshooting, PowerShell triage and TShark scripts, XOR/token Python utility, RSA/Fermat verification, private-key reconstruction script, RC4 manifest decoder, synthetic unit tests, sample cipher-only JSON, screenshots, and Git hygiene rules.

**Not included in the GitHub ZIP:** `memory.mem`, pcap, extracted binaries, the actual RSA PEM, the environment-variable value, the reconstructed token or the final CTF flag. `silent-night-private-notes.md` is a separate local-only file; never add it to this repository.
