# Testing Guide

## Python core (primary, runs anywhere)
```bash
python3 -m unittest discover -s tests -v
```
- `tests/test_smoke.py` — real-HTTP flow: auth/401, assets, vulnerable-ZIP scan
  (SQLi/secret/`os.system` with lines), scope-block 403, zip-slip rejection,
  SIEM brute-force alert, copilot evidence citation, dashboard counts;
  scanner units: SVG script, OpenAPI gaps, passive scan vs local HTTP server.
- `tests/test_phase3.py` — SBOM/licences, YARA-lite, crafted-PCAP DNS parse,
  cloud wildcards, IPA ATS/URL schemes, LLM provider vs a fake local endpoint,
  API flows: integrations secret refusal, scope-gated port scan vs a real
  local listener, lab evaluation honesty, playbook approval gate, honeypot
  `configured-not-deployed`, forensics hash verification, risk/timeline/SBOM.

## .NET (Windows / GitHub Actions)
```bash
dotnet build CyberSentinel.sln -c Release
dotnet test  CyberSentinel.sln -c Release   # when the test project is added
```
The Actions workflow runs restore→build→(test)→publish→checksums on
`windows-latest`. **Until a green run exists, the EXE is not claimed** —
see `KNOWN_LIMITATIONS.md`.

## Manual UI checks (web dashboard)
Login/bootstrap · create asset · upload each scan type · scope gate (403
message) · findings/report/SBOM downloads · copilot answer sections ·
responsive widths. WPF: navigation panels, Refresh success/failure states,
Settings URL change, About branding. Capture screenshots for release notes;
do not mark UI complete from source inspection alone.

## Regression rule
Every fix lands with a failing-then-passing test (see DEVELOPMENT_STATUS:
PCAP/YARA defects found this way). Full suite must pass before packaging.
