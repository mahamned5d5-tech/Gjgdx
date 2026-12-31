# CyberSentinel Enterprise Ultimate — PROJECT PHANTOM SENTINEL

Next-generation AI-powered cybersecurity platform combining offensive assessment,
defensive monitoring, universal asset analysis, cloud/API/mobile security,
threat intelligence and automated security operations — built in validated phases,
with evidence-based findings only (no fabricated results).

> **Honest status (v0.2.0-phantom):** The runnable core below is implemented and
> tested on Linux with the Python standard library only (Phase 1–3). The .NET
> 10 / WPF solution under `dotnet/` now has a real EF Core API slice and a
> functional navigation shell, built on Windows via `.github/workflows/
> windows-release.yml` — check `docs/TEST_RESULTS.md` for the actual build
> evidence before claiming an EXE. Anything not yet real is listed in
> `docs/KNOWN_LIMITATIONS.md` / `docs/IMPLEMENTATION_MATRIX.md` — nothing is faked.

## Run the tested core (30 seconds)

Requirements: Python 3.10+ (no pip installs needed).

```bash
cd CyberSentinel
python3 run.py --create-admin admin          # prompts for a password (min 8 chars)
python3 run.py --data-dir data --port 8000   # dashboard + API at http://127.0.0.1:8000
```

Then log in in the browser, create an asset, upload a ZIP of source code and run
a scan. Website scans require an admin-approved scope (`POST /api/scopes`).

Environment: `CS_SECRET` (token signing secret; otherwise a `0600` file is kept
in the data dir), `CS_MAX_UPLOAD_MB` (default 50).

## Test

```bash
python3 -m unittest discover -s tests -v
```

The smoke tests exercise the real HTTP API: auth, assets, a vulnerable ZIP
(SQL injection, hardcoded secret, `os.system` are found with file/line),
zip-slip rejection, scope blocking, SIEM brute-force alerting, evidence-citing
copilot answers, plus unit tests for SVG/OpenAPI/passive-web scanners.

## What works today

| Area | Real implementation |
|---|---|
| AuthN/Z | PBKDF2-HMAC-SHA256 passwords, signed expiring bearer tokens, roles admin/analyst/viewer, audit log |
| Assets | CRUD + inventory counts (servers, sites, APIs, apps, …) |
| Uploads | Multipart, size limits, SHA-256, kind sniffing, **never executed**, safe archive extraction (traversal/symlink/size guards) |
| SAST | Regex rule engine with file/line evidence: SQLi, XSS, command injection, path traversal, insecure deserialization, weak crypto, TLS-off, debug, hardcoded secrets, AWS keys, private keys |
| SCA | Parses requirements.txt / package.json / .csproj / pom.xml / go.mod / Gemfile.lock; flags unpinned deps and a small bundled CVE snapshot (verify on OSV/NVD) |
| IaC | Dockerfile checks (latest tag, root user, curl\|sh) + server-config checks (SSH, TLS, bind, PHP) |
| Website | **Passive only**: DNS, TLS cert/protocol, status, security headers, cookies, CORS `*`, version banners; off-host redirects not followed |
| API spec | OpenAPI checks: HTTP servers, missing security, per-operation security, secrets-in-query |
| Binary | Static only: hash, entropy, strings, suspicious-API indicators, URLs (not executed) |
| Document/Image | PDF active-content markers, Office macros/embedded OLE/external rels, SVG script, EXIF/GPS presence |
| Mobile | APK static: manifest permission strings (best-effort on binary XML), debuggable, native libs, DEX URLs |
| SIEM | Event ingestion/normalization + explainable rules (brute-force burst, suspicious processes, PowerShell `-enc`) → alerts + incidents |
| Threat intel | Local IOC store + lookups in copilot answers |
| Copilot | Deterministic evidence-grounded answers + TF-IDF retrieval; optional LLM provider (Ollama/OpenAI-compatible via `CS_LLM_*`) synthesizes only from that evidence — failures are disclosed, never simulated |
| SBOM/licences | CycloneDX-shaped SBOM export per source scan; licence-text detection with copyleft review findings |
| Network/PCAP | Scope-gated authorized port assessment (≤20 ports); classic-PCAP flow/DNS analysis |
| Cloud/iOS | Cloud JSON config review (wildcard IAM, open CIDRs, redacted secrets); IPA static inspection (plist/ATS/provisioning); APK signing-block detection |
| Forensics/ops | Cases + evidence hash re-verification, risk scores, unified timeline, lab scenarios + purple evaluation, safe playbooks, honeypot config generation (not deployed), YARA-lite evaluator |
| Reports | JSON / CSV / HTML per scan |
| Dashboard | Dark enterprise UI driven by the API (posture stats, severity chart, assets, uploads, scans, findings) |

Optional external tools (`semgrep`, `gitleaks`, `trivy`, `nmap`, `nuclei`,
`yara`) are detected at runtime; Semgrep is invoked with an argument list when
present. They are **not** required and their absence is reported honestly.

## Layout

```
run.py                     entry point (--create-admin / serve)
cyber_sentinel/
  db.py                    SQLite schema + access (Postgres DDL in sql/)
  auth.py                  PBKDF2 passwords, HMAC tokens, RBAC
  scanners.py              SAST/SCA/IaC/binary/document/mobile/API/passive-web
  siem.py                  event normalization + detection rules
  copilot.py               evidence-grounded answers + TF-IDF retrieval
  server.py                stdlib HTTP API + scan orchestration (async threads)
  static/dashboard.html    enterprise dashboard (API-driven)
dotnet/                    .NET 10 API (EF/SQLite slice) + WPF shell (see its README)
sql/postgres_schema.sql    PostgreSQL DDL mirroring the SQLite schema
docker-compose.yml         Postgres/Redis/Neo4j/Redpanda for the scaled deployment (untested here)
docs/ARCHITECTURE.md       per-module design, diagrams, roadmap, limitations
docs/                      status/matrix/test-results/release/limitations + guides (see IMPLEMENTATION_MATRIX.md)
assets/                    PHANTOM SENTINEL logo/icon/splash (regenerate: tools/make_assets.py)
installers/                Inno Setup script for CyberSentinel-Installer.exe
.github/workflows/         windows-release.yml — Windows build/publish pipeline
tests/test_smoke.py        Phase 1–2 real-HTTP smoke tests
tests/test_phase3.py       Phase 3 module + API tests
```

## Security rules enforced by design

- Uploaded files are untrusted and **never executed** on the host; dynamic
  analysis belongs in disposable VMs (roadmap).
- Active testing is out of scope for this build: the website scanner is passive,
  and it refuses hosts outside an admin-approved scope.
- No hardcoded credentials; secrets come from env/CLI and the signing secret is
  a `0600` file or `CS_SECRET`.
- Archive extraction rejects `..`, absolute paths, symlinks/hardlinks and
  expanded-size bombs.

## Roadmap (see docs/ARCHITECTURE.md §40 for the full phased plan)

Phases 1–3 are delivered and tested above (see `docs/IMPLEMENTATION_MATRIX.md`).
Next: green Windows build evidence for the .NET shell (GitHub Actions), auth +
scanner ports to the .NET API, Semgrep/Gitleaks/Trivy/MobSF/ZAP in CI images,
Postgres + ClickHouse pipelines, Sigma-rule SIEM, agents (eBPF/Sysmon), and
live read-only cloud/SaaS connectors.
