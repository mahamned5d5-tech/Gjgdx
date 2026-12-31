# Security Architecture

## Principles
Least privilege · evidence over assertion · passive-first · scope-gated
active checks · untrusted-input isolation · no secrets in code/logs/reports.

## Trust boundaries
```
Analyst browser/WPF ──Bearer token──► API (RBAC: viewer<analyst<admin)
                                        │ uploads: hashed, size-capped,
                                        │ stored unexecuted in data/uploads
                                        ▼
                              Scan workers (threads; sandbox extraction
                              with traversal/symlink/size guards)
                                        │
              Optional semgrep (arg-list, timeout) ─ Findings (DB, evidence)
                                        │
              SIEM events ─► rules ─► alerts/incidents ─► playbooks (safe)
              Copilot: evidence + retrieval (+ optional LLM, evidence-only
              prompt; provider failures disclosed, never simulated)
```

## Key controls (tested)
Password hashing PBKDF2-HMAC-SHA256 (240k, per-user salt, constant-time
verify) · HMAC-signed expiring tokens · bootstrap-only open registration ·
scope gate before any network-touching scan · archive bomb/traversal guards ·
upload kind sniffing + SHA-256 (evidence re-verification endpoint) ·
integrations registry refuses credential fields · findings carry
file/line/evidence + CWE/OWASP/MITRE · audit log of security-relevant actions.

## Authentication flow
```
Register(first user=admin | admin-only) ─► PBKDF2+salt ─► users
Login ─► verify ─► issue token (sub,usr,role,exp; HMAC-SHA256) ─► Bearer
API ─► verify signature+expiry ─► load user+role ─► endpoint minimum role
```

## Scan lifecycle
```
queued ─► scope/upload validation ─► running ─► completed(findings+deps)
   └─► failed(error recorded)        └─► cancelled (findings discarded)
```
Website/network scans additionally require admin-approved scope match and
cap work (single passive GET with no off-host redirects; ≤20 connect ports).

## Known residual risks
localStorage token (demo-grade) · SQLite single-node · bundled CVE snapshot
(re-verify vs OSV) · binary-XML APK permissions are best-effort · .NET
scaffold API auth not yet ported (localhost only) — see KNOWN_LIMITATIONS.
