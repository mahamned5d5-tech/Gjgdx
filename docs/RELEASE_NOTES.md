# Release Notes

## v0.2.0-phantom — 2026-12-31 (PROJECT PHANTOM SENTINEL)

### Added
- SBOM export (CycloneDX-shaped) + licence-file detection incl. copyleft review findings.
- YARA-lite subset evaluator with builtin indicator rules (`POST /api/yara/evaluate`).
- Authorized, scope-gated port/service assessment (≤20 ports, connect/banner only).
- Classic PCAP analysis (flows, DNS QNAMEs, cleartext-port observation).
- Cloud config JSON assessment (wildcard IAM, open CIDRs, encryption flags, redacted secret detection).
- iOS IPA static inspection (Info.plist, ATS, URL schemes, provisioning, frameworks).
- APK signing-block presence detection (v2 magic / JAR v1 fallback warning).
- Asset risk scoring, unified investigation timeline, forensics cases with evidence hash re-verification/chain-of-custody records.
- Cyber-range scenario catalogue + evidence-based purple-team evaluation; safe SOAR playbooks with approval gate for sensitive actions; honeypot config generation (explicitly not deployed).
- Integrations registry that refuses secret fields (metadata only).
- Optional LLM provider integration for the Copilot (Ollama / OpenAI-compatible), evidence-grounded; retrieval-only mode remains the labelled default.
- PHANTOM SENTINEL original branding: `assets/logo.svg`, `icon.svg/png/ico`, `splash.png` (regenerate with `tools/make_assets.py`), integrated into web dashboard and WPF shell (icon + splash + About).
- GitHub Actions Windows release workflow + Inno Setup installer script (portable EXE package fallback documented).
- Docs set: installation, user/admin guides, security architecture, API reference, database schema, testing/deployment/troubleshooting guides, development status, implementation matrix, known limitations.

### Changed
- WPF shell: functional navigation (Dashboard/Assets/Findings/Settings/About), API refresh, branded header.
- .NET API: EF Core/SQLite-backed assets/findings slice (health/tools endpoints retained).

### Fixed during development (found by new tests)
- PCAP parser: undefined variable on cleartext-port check.
- YARA-lite: same-line multiple string definitions and inline rule closing brace now parse correctly.
- (Phase 1–2 fixes retained: SIEM events placeholder count, file-handle leaks.)

### Verification
- Python suite: see `docs/TEST_RESULTS.md` (filled from the actual run at release packaging).
- Windows EXE/installer: **pending green GitHub Actions run** — see `KNOWN_LIMITATIONS.md` #1. No EXE is bundled with this source checkpoint until that evidence exists.

## v0.1.0-phase1-2 — initial delivered core
Auth/RBAC, assets, safe uploads, SAST/SCA, passive web/API review, static binary/document/APK, SIEM, retrieval copilot, JSON/CSV/HTML reports, web dashboard, .NET/WPF scaffold.
