# Known Limitations (disclosed, per release criteria #15)

1. **No Windows EXE/installer has been produced yet in this environment.**
   The build device is Android/Linux (Alpine/musl). Both local .NET 10 SDK
   attempts failed with network corruption (build host unreachable; CDN
   resume corrupted by SSL EOFs — see TEST_RESULTS.md). The verified build
   path is `.github/workflows/windows-release.yml` on `windows-latest` —
   until a green Actions run exists, do not claim an EXE.
2. **GitHub push awaits explicit owner confirmation.** `gh` is authenticated
   in this environment (masked token; a PAT pasted into chat was not used,
   stored, or logged — revoke/rotate it). Push = create a new private repo
   and push `main`; the workflow then builds/tests/publishes artifacts.
   Optionally set the `GH_TOKEN` repo secret for release publishing (the
   workflow falls back to the built-in `GITHUB_TOKEN`).
3. **Passive-first security model.** Web/ports assessment is scope-gated and
   non-exploitative. There is no credential attack, persistence, destructive,
   or out-of-scope capability — by design. Active validation belongs in the
   isolated lab scenarios.
4. **Static ≠ dynamic.** Android/iOS/binary/document analysis is static only;
   findings say so. Runtime behaviour needs MobSF/emulators/lab VMs (roadmap).
5. **Bundled CVE snapshot is small** (Log4j, Spring4Shell, PyYAML, requests,
   urllib3). Production SCA must query OSV/NVD/feeds; SBOM export exists to
   feed such tooling.
6. **Android manifest parsing is best-effort** on binary AXML (string search).
   Exported-component certainty needs aapt2/apktool decoding in the pipeline.
7. **PCAP parser** supports classic pcap (Ethernet/IPv4/TCP/UDP/DNS names);
   pcapng and IPv6 payload depth are roadmap items.
8. **YARA-lite is a documented subset**, not full YARA (no modules/externals).
   Use the real `yara` binary for production rulesets when available.
9. **LLM copilot**: no provider is configured by default (deterministic
   retrieval mode, labelled in every answer). With `CS_LLM_*` set it calls
   Ollama/OpenAI-compatible endpoints with evidence-only context; failures are
   reported, never masked. No real provider was contacted during development
   (verified against a local fake endpoint).
10. **Honeypots/playbooks**: configs are generated, playbook isolation is
    record-only. Nothing is deployed or acted upon on real hosts by this code.
11. **Cloud live connectors** (AWS/Azure/GCP APIs, SaaS OAuth sync) are not
    implemented; config-export review + metadata-only integration registry are.
12. **Auth on the .NET scaffold API is not yet ported** (localhost dev slice);
    the tested Python API enforces PBKDF2 + tokens + RBAC. Do not expose the
    scaffold API beyond localhost until the port checklist in
    `dotnet/README.md` is completed.
13. **Dashboard token storage** uses localStorage (demo-grade). Production
    should use httpOnly secure cookies + CSRF protections (roadmap).
14. **3D globe**: `/api/threat-map` returns observed events with no invented
    coordinates; the Three.js visualisation is part of the Windows shell phase.
