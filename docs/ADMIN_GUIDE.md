# Administrator Guide

## Bootstrap & users
- First admin: `python3 run.py --create-admin <name>` (interactive prompt), or
  the dashboard “create first admin” button **only while zero users exist**.
- Additional users: admin-only `POST /api/auth/register` with `role`
  (`admin|analyst|viewer`). Passwords: PBKDF2-HMAC-SHA256, min 8 chars.
- Review `GET /api/audit` (admin) for logins, uploads, scans, scope and
  playbook actions.

## Authorized scopes (critical control)
`POST /api/scopes` (admin) with a host, `*.domain`, or CIDR. Website and
network scans refuse hosts outside scope (403). Add staging/lab hosts
explicitly; never blanket-scope production ranges without change approval.

## Secrets & configuration
- Set `CS_SECRET` (long random) in production; never commit `.secret`, `.env`,
  or tokens. Uploads/integrations endpoints **refuse credential fields** —
  keep it that way; wire real SaaS/cloud credentials through your vault at
  deploy time, least-privilege and read-only first.
- LLM (optional): `CS_LLM_BASE_URL`, `CS_LLM_MODEL`, `CS_LLM_API_KEY`,
  `CS_LLM_PROVIDER=openai-compatible|ollama`.

## Data & backups
SQLite (core mode): back up the whole `data/` dir (DB + `uploads/` +
`.secret`) consistently; verify evidence hashes after restore via
`/api/forensics/*`. Server mode: use `sql/postgres_schema.sql` + managed
backups (`docker-compose.yml` is a starting point, untested on the build host).

## Safety defaults to preserve in any fork
Never execute uploads on the host · archive extraction guards (traversal,
symlinks, size) · passive/scope-gated active checks · playbook sensitive
actions are record-only · honeypot configs are generation-only (deploy on
isolated segments with egress denied, after review).

## Release operations
Windows build: GitHub Actions workflow (see INSTALLATION). Publish releases
only from a green run; attach `SHA256SUMS.txt`. Rotate any token ever pasted
into a terminal/log — treat it as compromised.
