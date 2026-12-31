# API Reference (Python core, base `http://127.0.0.1:8000`)

Auth: `Authorization: Bearer <token>` on all but `/health`, login, and
bootstrap registration. Roles: viewer < analyst < admin. Errors:
`{"error": "..."}` with 400/401/403/404/413/500.

## Health & dashboard
- `GET /health` → status, version, tool availability (public)
- `GET /api/dashboard` (viewer) → counts, findings_by_severity, assets_by_type, recent scans, tools
- `GET /api/tools` (viewer)

## Auth
- `POST /api/auth/register` {username,password,role?} — first user becomes admin; afterwards admin-only
- `POST /api/auth/login` {username,password} → {token,user}
- `GET /api/auth/me`

## Assets / risk / timeline
- `GET|POST /api/assets` · `GET /api/assets/{id}` (incl. findings+scans)
- `GET /api/risk/assets` · `GET /api/timeline?asset_id=`

## Uploads & scans
- `POST /api/uploads` multipart field `file` (+optional `asset_id`) → {id,sha256,kind,size} (analyst)
- `GET /api/uploads` (viewer)
- `POST /api/scans` (analyst) {type, asset_id?, upload_id?, target?, config?}
  types: `source, website, api_spec, binary, document, mobile, ipa, pcap,
  cloud_config, server_config, network`
  - `website`/`network` require approved scope (403 otherwise); network config: `{host, ports[≤20]}`
- `GET /api/scans`, `GET /api/scans/{id}`, `DELETE /api/scans/{id}` (cancel)

## Findings, reports, SBOM
- `GET /api/findings?scan_id=&severity=`
- `GET /api/reports/{scan_id}?format=json|csv|html`
- `GET /api/sbom/{scan_id}` → CycloneDX-shaped JSON from the scan's dependency inventory

## Scopes (admin)
- `POST|GET /api/scopes` {pattern: host | *.domain | CIDR}

## SIEM / intel
- `POST /api/events` (analyst) {source,event_type,severity,host,message,fields} → {id,alerts[]}
- `GET /api/events|/api/alerts|/api/incidents` (viewer)
- `GET /api/threat-map` → observed stored events only (no invented geo)
- `POST|GET /api/indicators` {kind,value,source,description} · `GET /api/ioc/lookup?value=`

## Copilot / lab / playbooks / honeypots
- `POST /api/copilot/ask` (analyst) {question, scan_id?} → {answer, matched_findings, mode, sources, kb}
- `GET /api/lab/scenarios` · `POST /api/lab/evaluate` {scenario_id, window_minutes}
- `GET /api/playbooks` · `POST /api/playbooks/run` {playbook_id, incident_id?, approved?}
- `POST /api/honeypots/config` {kind: ssh|http, name} → generated YAML, status `configured-not-deployed` · `GET /api/honeypots`

## Forensics / integrations / YARA / audit
- `POST|GET /api/forensics/cases` · `POST /api/forensics/cases/{id}/evidence` {upload_id,notes?} → hash re-verification result · `GET /api/forensics/evidence`
- `POST|GET /api/integrations` — credential fields (`token/secret/password/api_key/...`) refused with 400
- `POST /api/yara/evaluate` (analyst) {upload_id, rules_text?} → yara-lite subset matches
- `GET /api/audit` (admin)
