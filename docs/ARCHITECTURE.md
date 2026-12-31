# CyberSentinel — Architecture & Implementation Explanation

## 1. System architecture (as delivered)

```
                        ┌────────────────────────────────────────────┐
 Browser dashboard      │  cyber_sentinel/server.py (stdlib HTTP)    │
 (static/dashboard.html)│  REST API · RBAC · audit · scan threads    │
 ─────────────────────► │                                            │
                        │  scanners.py ── SAST/SCA/IaC/binary/doc/   │
                        │                 mobile/API/passive-web     │
                        │  siem.py ────── normalize → rules → alerts │
                        │  copilot.py ─── evidence + TF-IDF retrieval│
                        │  db.py ──────── SQLite (WAL)               │
                        │  auth.py ────── PBKDF2 + HMAC tokens       │
                        └───────┬───────────────┬────────────────────┘
                                │               │ optional, if installed
                     data/uploads (untrusted,  semgrep (arg-list exec,
                     never executed)           timeout, JSON parsed)
                                │
                     data/sandbox/<scan_id>  (safe extraction only)
```

Deployment today: one Python process, stdlib only. Scaled target (spec §3,
`docker-compose.yml`): API gateway → services → Postgres/Redis/ClickHouse/
Neo4j/vector store, Kafka/Redpanda bus, Windows/Linux agents, isolated lab VMs
for dynamic analysis. That topology is **configuration, not yet a tested
deployment** — Docker was unavailable on the build device.

## 2. Per-module explanation (spec §38)

| Module | Purpose | Key design choices | DB/API | Error & security handling | Tests |
|---|---|---|---|---|---|
| Auth (`auth.py`) | Identity, RBAC | PBKDF2-HMAC-SHA256 (240k iters), per-user salt; HMAC-SHA256 bearer tokens, 8h expiry | `users`; `POST /api/auth/{register,login}`, `GET /api/auth/me` | Constant-time compares; bootstrap registration only when zero users exist, else admin-only; min password 8 | Wrong-password & unauthenticated cases in smoke tests |
| DB (`db.py`) | Persistence | SQLite WAL for the zero-dep core; identical table shapes in `sql/postgres_schema.sql` | `users, assets, uploads, authorized_scopes, scan_jobs, findings, security_events, alerts, incidents, threat_indicators, audit_logs` | Parameterized SQL everywhere; indexes on scan/severity/type/event | Schema used by every test |
| Uploads (`server.py`) | Universal intake | Multipart parser (stdlib), 50MB default cap, SHA-256, MIME/kind sniffing | `uploads`; `POST/GET /api/uploads` | Filenames sanitized; stored hashed-by-id; **never executed** | Zip-slip test proves rejection |
| Extraction (`scanners.safe_extract`) | Archive handling | zip/tar streaming copy with counters | — | Rejects `..`/absolute/symlink/hardlink members, >5000 files, >200MB expanded, >100MB/member | `../evil.py` member → scan `failed`, nothing written outside sandbox |
| SAST/SCA (`scanners.py`) | Source security | Regex rules with CWE/OWASP/MITRE/remediation; dependency parsers for 6 ecosystems | `findings` (file+line+evidence) | Placeholders (`example`, `your_…`) skipped for secret rule; >2MB text files skipped | Vulnerable fixture yields SQLi/secret/command findings with lines |
| SCA advisories | Known-CVE flags | Tiny bundled snapshot (Log4J, Spring4Shell, PyYAML, requests, urllib3) with `fixed_in` versions | findings category `SCA` | Every advisory finding says “bundled snapshot; verify on OSV/NVD” | Version-compare unit path exercised via fixtures |
| Passive web (`scanners.py`) | Site posture | One GET, no-redirect opener, TLS handshake, DNS | `POST /api/scans type=website` | **Scope gate**: host must match an admin-approved pattern (exact/`*.`/CIDR) or HTTP 403; off-host redirects not followed | Scope-block test; local-server test asserts status/header findings |
| API spec | OpenAPI review | Parsed JSON when possible, text fallback for YAML | findings category `API` | No live API probing in this phase | Fixture asserts HTTP-server + missing-security findings |
| Binary/Doc/Mobile | Static triage | Magic sniffing, entropy, strings, PDF markers, Office zip parts, SVG script, EXIF presence, APK permission strings | findings categories `Binary/Document/Metadata/Mobile` | Indicator language only (“not proof”); binary AXML permission detection is best-effort and labelled | SVG script unit test |
| SIEM (`siem.py`) | Detection | Normalize to one event shape; deterministic rules with human-readable reasons | `security_events→alerts→incidents`; `POST /api/events` | Rules count stored events (brute-force ≥5/10min per host) | 5 auth_failed events produce a Brute-force alert in tests |
| Copilot (`copilot.py`) | Analyst assistant | Findings search + TF-IDF over bundled KB + local IOC lookup | `POST /api/copilot/ask` | Separates *verified evidence* from *hypotheses* (none asserted); states no LLM is configured | Answer cites the SQLi finding for the scan |
| Reports (`server.py`) | Deliverables | JSON (default), CSV, HTML generated from stored findings | `GET /api/reports/{id}?format=` | HTML-escaped; evidence trimmed to 2000 chars at write time | Report endpoint used by tests & dashboard links |
| Dashboard (`static/`) | SOC view | Single-page app calling the same APIs; severity bar chart on canvas | `/`, `/api/dashboard` | Token in localStorage (demo-grade; use httpOnly cookies in production) | Exercised via API counts in tests |
| .NET/WPF (`dotnet/`) | Spec stack on Windows | ASP.NET Core API + WPF/MVVM shell mirroring endpoint contracts | — | **Not compiled on the build device** (no SDK/Windows); treat as source scaffold | To be built/tested on Windows + CI |

## 3. Data flow (upload → finding)

```
POST /api/uploads ─► data/uploads/<id>/<sanitized> ─► SHA-256 + kind
POST /api/scans {type, upload_id} ─► job(queued) ─► thread(analyze)
   source: safe_extract ─► SAST rules + SCA parsers (+semgrep if present)
   website: scope check ─► passive fetch ─► header/TLS/cookie findings
findings ─► DB ─► /api/findings, /api/reports/*, dashboard, copilot evidence
```

## 4. Sequence (website scan, scope-gated)

```
Analyst ─► POST /api/scans(website) ─► API: resolve host, match scopes
API ─►(no match) 403                          API ─►(match) queue job
Worker ─► DNS/TLS/GET(no redirects) ─► findings ─► DB ─► report
```

## 5. Limitations (explicit, per spec §44)

- No .NET/WPF build or Windows installer was produced here (no Windows/.NET on
  the device); SSE/WebView2/Three.js belong to the Windows shell phase.
- No active exploitation, fuzzing, credential attacks, persistence, or
  out-of-scope testing is implemented or permitted by the code paths above.
- Dynamic malware/mobile analysis, EDR/NDR agents, honeypots, SOAR actions,
  cloud/SaaS connectors, Kafka/ClickHouse/Neo4j/vector stores, and generative
  LLM/RAG are **roadmap items**, present only as schemas/config stubs where
  noted — they are not claimed as working.
- Bundled CVE data is a small snapshot; production SCA must query OSV/NVD and
  official feeds. Threat-map endpoint returns stored, observed events only —
  no invented geolocation (coordinates stay `null` until a real source exists).
- SQLite is for the zero-dependency core; use the Postgres DDL + migrations for
  multi-node deployments.

## 6. Phased roadmap vs. spec §39

Phase 1 (foundation: auth, DB, assets, API, dashboard) and Phase 2 (upload,
source/SAST/SCA, passive website, API-spec review) are implemented + tested.
Phases 3–10 proceed module-by-module behind the same contracts, each gated by
acceptance tests before the next is claimed.
