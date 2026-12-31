# Implementation Matrix — CyberSentinel Enterprise Ultimate

Status key: ✅ implemented+tested · 🟡 implemented, needs live/Windows verification · ⬜ roadmap (not claimed)

| Area (spec §) | Capability | Status | Evidence / location |
|---|---|---|---|
| Auth/RBAC (§37) | PBKDF2 passwords, signed tokens, admin/analyst/viewer, audit | ✅ | `auth.py`, `server.py`; smoke tests |
| Assets (§5) | Inventory CRUD + risk scores | ✅ | `/api/assets`, `/api/risk/assets` |
| Uploads (§6) | Multipart, limits, SHA-256, safe extraction, never executed | ✅ | `server.py`, `scanners.safe_extract`; zip-slip test |
| SAST (§7) | SQLi/XSS/RCE/traversal/deserialization/crypto/secrets rules w/ file+line | ✅ | `scanners.RULES`; fixture test |
| SCA/SBOM (§7) | 6 ecosystem parsers, unpinned flags, bundled CVE snapshot, CycloneDX SBOM export, licence detection (incl. copyleft review) | ✅ (snapshot must be re-verified vs OSV/NVD) | `sca_findings`, `sbom.py`, `/api/sbom/{id}` |
| IaC/server config (§10,16) | Dockerfile + SSH/TLS/bind/PHP config checks | ✅ | `scan_server_config_text` |
| Website (§8) | Passive DNS/TLS/headers/cookies/CORS assessment | ✅ | `passive_web_scan` |
| API (§9) | OpenAPI static review (security, HTTP servers, secrets-in-query) | ✅ | `scan_api_spec` |
| Authorized ports (§10) | Scope-gated connect/banner assessment, ≤20 ports | ✅ | `network.port_assessment`; localhost-listener test |
| PCAP (§17) | Classic pcap parse: flows, DNS names, cleartext ports | ✅ (pcapng unsupported) | `network.parse_pcap`; crafted-packet test |
| Android (§11) | Permissions (binary-XML best-effort), debuggable, native libs, DEX URLs, signing-block presence | ✅ static (deep manifest decode needs aapt/MobSF) | `scan_apk` |
| iOS (§11) | IPA plist/ATS/URL schemes/provisioning/frameworks | ✅ static only (stated in findings) | `ios.py` |
| Binary (§12) | Hash/entropy/strings/suspicious APIs, static only | ✅ | `scan_binary` |
| Documents (§13) | PDF active content, Office macros/OLE, SVG script, EXIF/GPS | ✅ | `scan_document` |
| Cloud (§14) | JSON config review: wildcard policies, 0.0.0.0/0, encryption flags, secret redaction | ✅ static export review; live connectors ⬜ | `cloud.py` |
| SaaS (§15) | Integrations registry (metadata only; secret fields refused) | ✅ registry; live OAuth sync ⬜ | `/api/integrations` |
| SIEM (§19) | Ingest/normalize, explainable rules → alerts/incidents, timeline | ✅ | `siem.py`, `ops.timeline` |
| Threat intel (§28) | Local IOC store + lookup + copilot enrichment | ✅ local; external feeds ⬜ | `/api/indicators`, `/api/ioc/lookup` |
| Copilot (§20) | Evidence-grounded answers; optional LLM provider (OpenAI-compatible/Ollama) with evidence-only prompt; failures stated | ✅ (LLM verified vs fake local endpoint; no real provider key used) | `copilot.py` |
| Lab/Purple (§23,24) | Scenario definitions + evidence-based detection evaluation (lab targets only) | ✅ evaluation logic; launching lab VMs ⬜ | `ops.py`, `/api/lab/*` |
| Deception (§25) | Honeypot config generation (OpenCanary-style), status `configured-not-deployed` | ✅ generation; deployment ⬜ (operator task) | `/api/honeypots/config` |
| SOAR (§30) | Safe playbooks (enrich/notify/hash); sensitive isolation = record-only recommendation with approval gate | ✅ safe subset | `ops.run_playbook` |
| Forensics (§27) | Cases, evidence hash re-verification, chain-of-custody records, timeline | ✅ | `/api/forensics/*` |
| YARA (§12) | YARA-lite subset evaluator + builtin indicator rules (full YARA when binary present is roadmap) | ✅ subset | `yara_lite.py` |
| Reports (§34) | JSON/CSV/HTML per scan; SBOM JSON | ✅ (PDF/DOCX/XLSX ⬜ WPShell phase) | `/api/reports`, `/api/sbom` |
| Dashboard (§36) | API-driven web dashboard + PHANTOM branding | ✅ | `static/dashboard.html` |
| Desktop (§7 of mission) | WPF MVVM shell: navigation panels (Dashboard/Assets/Findings/Settings/About), API refresh, icon+splash | 🟡 source complete; Windows build pending Actions/local SDK | `dotnet/src/CyberSentinel.Desktop` |
| .NET API (§7) | EF Core/SQLite assets+findings slice, health/tools | 🟡 source complete; build pending evidence | `dotnet/src/CyberSentinel.Api` |
| Windows EXE/installer (§11,14) | Self-contained publish + Inno Setup script + workflow | 🟡 automation ready; **no EXE claimed until a green Windows build exists** | `.github/workflows/windows-release.yml`, `installers/` |
| Compliance (§32) | CWE/OWASP/MITRE mappings on findings; framework reports ⬜ | 🟡 mappings ✅, formal framework packs ⬜ | findings fields |
| 3D threat map (§31) | `/api/threat-map` returns observed stored events only (no invented geo) | 🟡 data honest; Three.js globe is WPF/WebView2 phase ⬜ | `server.py` |
