# Database Schema

SQLite (core, WAL) is authoritative for local mode; `sql/postgres_schema.sql`
mirrors it for server mode. All access is parameterized.

| Table | Purpose | Key fields |
|---|---|---|
| `users` | Accounts/RBAC | username(unique), password_hash, salt, role, is_active |
| `assets` | Inventory | name, type, owner, environment, classification, risk_level |
| `uploads` | Untrusted artifacts | filename, stored_name, sha256, size, kind |
| `authorized_scopes` | Approved active-test targets | pattern(host/*.domain/CIDR), approved_by |
| `scan_jobs` | Scan lifecycle | type, target, status, config_json, error, timestamps |
| `findings` | Evidence-based results | severity, category, evidence, file_path, line, cwe, owasp, mitre, cvss, remediation |
| `security_events` | SIEM normalized events | source, event_type, severity, host, message, fields_json |
| `alerts` / `incidents` | Detections & cases | title, severity, status, event/alert link |
| `threat_indicators` | Local IOC store | kind, value, source (unique kind+value) |
| `forensic_cases` / `evidence_records` | Chain of custody | sha256_at_collection vs sha256_verified, status |
| `integrations` | SaaS/cloud registry (**no secret columns by design**) | provider, granted_scopes, status |
| `honeypots` | Generated deception configs | config_yaml, status=`configured-not-deployed` |
| `playbook_runs` | SOAR audit of safe actions | actions_json, approved_by |
| `audit_logs` | Actor/action trail | actor, action, detail |

Indexes: findings(scan), findings(severity), assets(type),
events(type,created_at), uploads(sha256).
Migrations: `CREATE TABLE IF NOT EXISTS` on startup upgrades older DBs by
adding new tables; column changes in future phases ship as explicit
migrations (EF Core in server mode). Back up `data/` atomically (DB + uploads).
