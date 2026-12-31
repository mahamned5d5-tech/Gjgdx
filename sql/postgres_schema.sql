-- PostgreSQL DDL mirroring cyber_sentinel/db.py (SQLite core).
-- Production migrations should be managed with EF Core migrations / Flyway;
-- this file is the reviewed baseline schema.
CREATE TABLE IF NOT EXISTS users (id UUID PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst',
  is_active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS assets (id UUID PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
  owner TEXT DEFAULT '', description TEXT DEFAULT '', environment TEXT DEFAULT 'production',
  classification TEXT DEFAULT 'internal', risk_level TEXT DEFAULT 'unknown',
  discovery_source TEXT DEFAULT 'manual', created_by TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS uploads (id UUID PRIMARY KEY, asset_id UUID REFERENCES assets(id),
  filename TEXT NOT NULL, stored_name TEXT NOT NULL, sha256 TEXT NOT NULL, size BIGINT NOT NULL,
  mime TEXT DEFAULT '', kind TEXT DEFAULT 'unknown', created_by TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS authorized_scopes (id UUID PRIMARY KEY, pattern TEXT NOT NULL,
  approved_by TEXT NOT NULL, note TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS scan_jobs (id UUID PRIMARY KEY, asset_id UUID REFERENCES assets(id),
  upload_id UUID REFERENCES uploads(id), type TEXT NOT NULL, target TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued', config_json JSONB DEFAULT '{}', error TEXT DEFAULT '',
  created_by TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), started_at TIMESTAMPTZ, ended_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS findings (id UUID PRIMARY KEY, scan_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
  asset_id UUID REFERENCES assets(id), upload_id UUID REFERENCES uploads(id), title TEXT NOT NULL,
  severity TEXT NOT NULL, category TEXT DEFAULT '', description TEXT DEFAULT '', evidence TEXT DEFAULT '',
  file_path TEXT DEFAULT '', line INTEGER, cwe TEXT DEFAULT '', owasp TEXT DEFAULT '', mitre TEXT DEFAULT '',
  cvss DOUBLE PRECISION, remediation TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE TABLE IF NOT EXISTS security_events (id UUID PRIMARY KEY, source TEXT NOT NULL, event_type TEXT NOT NULL,
  severity TEXT DEFAULT 'info', host TEXT DEFAULT '', message TEXT DEFAULT '', fields_json JSONB DEFAULT '{}',
  created_by TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS alerts (id UUID PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
  description TEXT DEFAULT '', event_id UUID REFERENCES security_events(id), status TEXT DEFAULT 'open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS incidents (id UUID PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
  status TEXT DEFAULT 'open', alert_id UUID REFERENCES alerts(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS threat_indicators (id UUID PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL,
  source TEXT DEFAULT 'manual', description TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS audit_logs (id UUID PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
-- Roadmap tables (spec section 35): detection_rules, evidence, forensic_cases,
-- response_workflows/actions, ai_models/ai_analysis, honeypots, cloud_resources,
-- saas_integrations are added per phase with migrations before use.
