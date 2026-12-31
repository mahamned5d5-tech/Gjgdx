# Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `401 authentication required` | Missing/expired token — log in again; check `CS_SECRET` changes invalidate old tokens by design. |
| Website/network scan returns 403 | Host not in an admin-approved scope. Admin: `POST /api/scopes` with the exact host, `*.domain`, or CIDR. |
| Scan stuck `failed: unsafe archive member path` | ZIP contained `..`/absolute entries — expected rejection; repackage without traversal entries. |
| Upload rejected 413 | Over `CS_MAX_UPLOAD_MB` (default 50 MB) — raise the env value or split archives. |
| Dashboard shows `tools: semgrep:no …` | Optional scanners absent — install them on PATH for deeper SAST, or ignore (built-in rules still run). |
| Copilot says “retrieval-only” | No LLM configured — set `CS_LLM_BASE_URL` + `CS_LLM_MODEL` (and key/provider) for synthesis; evidence answers work regardless. |
| Copilot says LLM configured but failed | Provider endpoint unreachable/key invalid — the error is shown in the answer; fix provider config. |
| WPF shell “Cannot reach API” | API not running or wrong URL — start Python core/API, set Settings → API base URL, Refresh. |
| .NET restore/build fails on Linux | WPF requires Windows (`EnableWindowsTargeting` only helps syntax checks) — build on Windows or via the GitHub Actions workflow. |
| `dotnet` download timeout | Network block to Microsoft hosts — retry via CDN/Azure edge or let CI build; never claim an EXE without a build log. |
| GitHub workflow not triggering | Repo not pushed (push includes `.github/`), or trigger is tag/manual only — run workflow_dispatch from Actions. |
| Evidence status `mismatch` | Stored file changed since upload — investigate integrity; do not overwrite evidence, open a new record. |
