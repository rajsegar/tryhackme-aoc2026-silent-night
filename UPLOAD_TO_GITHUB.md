# Publish the private repository to GitHub from Windows

GitHub account confirmed for this workspace: `rajsegar`. Proposed repo: `tryhackme-aoc2026-silent-night`.

The ChatGPT GitHub connection can manage existing repositories but does not currently expose a **create repository** operation. This ZIP has **not** been uploaded.

## Option 1 — GitHub website + Git

1. Open https://github.com/new and create a repository named `tryhackme-aoc2026-silent-night` under `rajsegar`, with **Private** visibility. Do **not** initialize it with an extra README.
2. Extract the ZIP so the `README.md` is directly inside `Downloads\silent-night-thm-writeup`.
3. Open PowerShell and run:

```powershell
cd "$HOME\Downloads\silent-night-thm-writeup"
git --version
git init
git add .
git status --short
git diff --cached --name-only
# Review staged files. Stop if any capture, memory, DLL, EXE, .pem or token appears.
git commit -m "Add Silent Night forensic write-up, scripts and evidence index"
git branch -M main
git remote add origin https://github.com/rajsegar/tryhackme-aoc2026-silent-night.git
git push -u origin main
```

If `git` is missing: `winget install --id Git.Git -e` and restart PowerShell. GitHub will guide you through authentication; never paste access tokens into a chat.

## Option 2 — GitHub CLI (if authenticated)

```powershell
cd "$HOME\Downloads\silent-night-thm-writeup"
gh auth status
git init
git add .
git status --short
git commit -m "Add Silent Night forensic documentation"
gh repo create rajsegar/tryhackme-aoc2026-silent-night --private --source=. --remote=origin --push
```

If `gh` is missing, install GitHub CLI: `winget install --id GitHub.cli -e`, then `gh auth login`.

**Do not run both options**. If the repo or remote already exists, check `git remote -v` instead of adding it twice.

## Privacy check before push

```powershell
git status --short
git ls-files | Select-String '(\.mem$|\.pcapng$|\.dll$|\.exe$|\.pem$|local-secrets|local-evidence)'
```

The second command should return **nothing**. Keep the GitHub repository private until publication is permitted.
