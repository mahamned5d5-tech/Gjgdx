# Installation

## A. Tested Python core (any OS with Python 3.10+; no pip installs)

```bash
git clone <your-repo-url> CyberSentinel && cd CyberSentinel
python3 run.py --create-admin admin            # prompts twice for the password
CS_SECRET=<long-random-string> \
python3 run.py --data-dir data --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000 and log in
```

Environment: `CS_SECRET` (token signing; otherwise a `0600` `.secret` file is
created in the data dir), `CS_MAX_UPLOAD_MB` (default 50), optional
`CS_LLM_BASE_URL` / `CS_LLM_MODEL` / `CS_LLM_API_KEY` / `CS_LLM_PROVIDER`
(`openai-compatible` default, or `ollama`).

Optional external scanners improve depth when present on PATH: `semgrep`,
`gitleaks`, `trivy`, `nmap`, `nuclei`, `yara`. Absence is reported in
`/api/tools`; nothing breaks.

## B. Windows desktop/API (.NET 10) — via GitHub Actions or local SDK

Local (Windows + .NET 10 SDK):

```powershell
cd dotnet
dotnet restore CyberSentinel.sln
dotnet build CyberSentinel.sln -c Release
dotnet run --project src\CyberSentinel.Api     # API (see printed URLs)
dotnet run --project src\CyberSentinel.Desktop # WPF shell; set API URL in Settings
```

Self-contained publish (produces `CyberSentinel.exe` in the output folder):

```powershell
dotnet publish src\CyberSentinel.Desktop\CyberSentinel.Desktop.csproj `
  -c Release -r win-x64 --self-contained true -o ..\releases\publish
```

Installer (optional, needs Inno Setup 6): open/compile
`installers\CyberSentinel.iss` → `releases\CyberSentinel-Installer.exe`.
Without Inno Setup, ship the portable publish folder/ZIP instead.

CI: push this repo to GitHub and run the **CyberSentinel Windows Release**
workflow (manual dispatch or `v*` tag). See `docs/KNOWN_LIMITATIONS.md` #1–2
for the current evidence status — do not treat the workflow file alone as a
built EXE.

## C. Scaled data services (optional, Docker host)

`docker compose up -d` with passwords via a local `.env` (never committed).
The Python core runs fully without these (SQLite mode).
