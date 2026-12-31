# Test Results — PROJECT PHANTOM SENTINEL

Build environment (actual): Android/Linux aarch64 proot host, Python 3.14.11,
no .NET SDK initially (see .NET section), no Docker, no Windows.

## Python suite (actual run, 2026-12-31)

Command: `python3 -m unittest discover -s tests -v`

| Test | Expected | Actual | Result |
|---|---|---|---|
| test_smoke.Smoke.test_full_flow | Auth/401, asset, vuln ZIP findings w/ lines, scope 403, zip-slip failed, SIEM alert, copilot evidence, dashboard counts | All assertions passed | PASS |
| test_smoke.ScannerUnits.test_svg_and_apispec_and_local_web | SVG script finding; OpenAPI HTTP/missing-security; passive scan vs local server | Passed | PASS |
| test_phase3.Phase3Units.test_sbom_license | AGPL/MIT detection, GPL copyleft finding, CycloneDX shape | Passed | PASS |
| test_phase3.Phase3Units.test_yara_lite | 3 builtin rules parse; mimikatz/injection rules hit; benign clean; custom rule | Passed (after parser fix) | PASS |
| test_phase3.Phase3Units.test_pcap_parser | Crafted pcap → UDP + example.com DNS evidence | Passed (after undefined-variable fix) | PASS |
| test_phase3.Phase3Units.test_cloud_and_ipa | Wildcard admin + 0.0.0.0/0 findings; IPA ATS + URL schemes | Passed | PASS |
| test_phase3.Phase3Units.test_copilot_llm_provider_via_fake_endpoint | OpenAI-compatible call sends evidence, returns synthesis | Passed vs local fake endpoint (no real provider contacted) | PASS |
| test_phase3.Phase3API.test_ops_flows | Integration secret refusal; scope-gated port scan vs real listener; lab honesty; playbook gate; honeypot not-deployed; forensics hash verified; risk/timeline | Passed | PASS |

**Total: 8 tests, OK (8.2 s).** No failures hidden; the 3 defects found on the
first Phase-3 run (PCAP variable, YARA parsing, LLM test handler) were fixed
and re-run green — see `DEVELOPMENT_STATUS.md`.

## Live server smoke (actual)
`run.py` on 127.0.0.1:8027 → `GET /health` 200 ok; `GET /static/logo.svg`
200 `image/svg+xml`; dashboard contains PHANTOM SENTINEL branding, risk card
and network card. PASS.

## .NET build (evidence-driven — updated when a build runs)

- Attempt 1: `dotnet-install.sh --channel 10.0` → FAIL (could not connect to
  `builds.dotnet.microsoft.com:443` after 131 s). Recorded, not hidden.
- Attempt 2: direct SDK 10.0.100 arm64 tarball from official CDN
  `dotnetcli.azureedge.net` (HEAD 200, 231,804,420 bytes) → FAIL: repeated
  `OpenSSL SSL_read: unexpected eof` during resumed download; tarball grew to
  252,571,545 bytes (> content-length, resume corruption), `tar: corrupted
  data / short read`. Corrupt file deleted. Also noted: this host is
  Alpine/musl, so the glibc `linux-arm64` asset would additionally need
  `gcompat`/the musl asset.
- GitHub Actions `windows-release.yml` (windows-latest) is therefore the
  production path for the EXE/installer: `gh` is authenticated in this
  environment (owner account, masked token — a PAT pasted into chat was
  **not** used or stored, and the owner was advised to revoke/rotate it).

| Check | Expected | Actual | Result |
|---|---|---|---|
| `dotnet build` (GitHub Actions windows-latest) | Solution compiles | Run 53046141506 FAILED: CS1061 in `Entities.cs` (`Severity` property shadowing the enum). Fixed in 6eceea4 (fully-qualified enum). Run 53046420360 (tag v0.2.1-phantom): Build ✓ | PASS (after fix) |
| `dotnet publish -r win-x64 --self-contained` | CyberSentinel.exe produced | Run 53046420360 Publish step ✓; release assets include `CyberSentinel-Ultimate-Windows-x64.zip` | PASS |
| Inno Setup installer | CyberSentinel-Installer.exe | ISCC step ✓; release asset `CyberSentinel-Installer.exe` present | PASS |
| Python tests in CI | stdlib suite green on ubuntu | python-tests job ✓ in 11s (run 53046420360) | PASS |
| WPF UI launch/navigation screenshots | Verified screens | Not captured (headless CI); shell navigation is code-implemented — manual Windows launch still to be screenshot-verified by owner | PENDING-MANUAL |

Release location: https://github.com/mahamned5d5-tech/Gjgdx/releases/tag/v0.2.1-phantom
(assets: CyberSentinel-Installer.exe, CyberSentinel-Ultimate-Windows-x64.zip, SHA256SUMS.txt).
Local artifact verification (actual): downloaded run 53046420360 artifact (111,102,403 bytes);
`CyberSentinel-Ultimate-Windows-x64.zip` = 403 files incl. `CyberSentinel.exe`;
SHA-256 recomputed locally matches SHA256SUMS.txt exactly for both files
(Installer 6df9ce67…, ZIP e37c0f71…).
Warning retained from build: NU1903 for SQLitePCLRaw.lib.e_sqlite3 2.1.11 (GHSA-2m69-gcr7-jv3q) via EF Core Sqlite 10.0.0 — track an updated transitive/native package; build succeeds with warning.
