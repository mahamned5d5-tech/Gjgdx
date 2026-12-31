"""SQLite persistence layer (stdlib). Postgres DDL mirror lives in sql/postgres_schema.sql."""
import json, sqlite3, threading, time, uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst',
  is_active INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
  owner TEXT DEFAULT '', description TEXT DEFAULT '', environment TEXT DEFAULT 'production',
  classification TEXT DEFAULT 'internal', risk_level TEXT DEFAULT 'unknown',
  discovery_source TEXT DEFAULT 'manual', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, asset_id TEXT DEFAULT '', filename TEXT NOT NULL,
  stored_name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, mime TEXT DEFAULT '',
  kind TEXT DEFAULT 'unknown', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS authorized_scopes (id TEXT PRIMARY KEY, pattern TEXT NOT NULL,
  approved_by TEXT NOT NULL, note TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS scan_jobs (id TEXT PRIMARY KEY, asset_id TEXT DEFAULT '', upload_id TEXT DEFAULT '',
  type TEXT NOT NULL, target TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'queued',
  config_json TEXT DEFAULT '{}', error TEXT DEFAULT '', created_by TEXT DEFAULT '',
  created_at REAL NOT NULL, started_at REAL, ended_at REAL);
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, asset_id TEXT DEFAULT '',
  upload_id TEXT DEFAULT '', title TEXT NOT NULL, severity TEXT NOT NULL, category TEXT DEFAULT '',
  description TEXT DEFAULT '', evidence TEXT DEFAULT '', file_path TEXT DEFAULT '', line INTEGER,
  cwe TEXT DEFAULT '', owasp TEXT DEFAULT '', mitre TEXT DEFAULT '', cvss REAL,
  remediation TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS security_events (id TEXT PRIMARY KEY, source TEXT NOT NULL,
  event_type TEXT NOT NULL, severity TEXT DEFAULT 'info', host TEXT DEFAULT '', message TEXT DEFAULT '',
  fields_json TEXT DEFAULT '{}', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
  description TEXT DEFAULT '', event_id TEXT DEFAULT '', status TEXT DEFAULT 'open', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
  status TEXT DEFAULT 'open', alert_id TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS threat_indicators (id TEXT PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL,
  source TEXT DEFAULT 'manual', description TEXT DEFAULT '', created_at REAL NOT NULL, UNIQUE(kind,value));
CREATE TABLE IF NOT EXISTS audit_logs (id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS forensic_cases (id TEXT PRIMARY KEY, title TEXT NOT NULL,
  description TEXT DEFAULT '', status TEXT DEFAULT 'open', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS evidence_records (id TEXT PRIMARY KEY, case_id TEXT NOT NULL, upload_id TEXT NOT NULL,
  sha256_at_collection TEXT NOT NULL, sha256_verified TEXT DEFAULT '', status TEXT DEFAULT 'pending',
  collected_by TEXT DEFAULT '', notes TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS integrations (id TEXT PRIMARY KEY, provider TEXT NOT NULL, name TEXT NOT NULL,
  granted_scopes TEXT DEFAULT '', status TEXT DEFAULT 'configured', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS honeypots (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
  config_yaml TEXT DEFAULT '', status TEXT DEFAULT 'configured-not-deployed', created_by TEXT DEFAULT '', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS playbook_runs (id TEXT PRIMARY KEY, playbook_id TEXT NOT NULL, incident_id TEXT DEFAULT '',
  actions_json TEXT DEFAULT '{}', approved_by TEXT DEFAULT '', created_at REAL NOT NULL);
"""
INDEXES = [
 "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)",
 "CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity)",
 "CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type)",
 "CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type,created_at)",
 "CREATE INDEX IF NOT EXISTS idx_uploads_sha ON uploads(sha256)",
]

def new_id(): return uuid.uuid4().hex
def now(): return time.time()

class Database:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        conn = self.connect()
        conn.executescript(SCHEMA)
        for s in INDEXES: conn.execute(s)
        conn.commit(); conn.close()
    def connect(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON"); c.execute("PRAGMA journal_mode=WAL")
        return c
    def q(self, sql, args=(), one=False):
        with self.lock:
            c = self.connect()
            try:
                rows = c.execute(sql, args).fetchall()
                return (dict(rows[0]) if rows else None) if one else [dict(r) for r in rows]
            finally: c.close()
    def x(self, sql, args=()):
        with self.lock:
            c = self.connect()
            try:
                cur = c.execute(sql, args); c.commit(); return cur.lastrowid
            finally: c.close()
    def audit(self, actor, action, detail=""):
        self.x("INSERT INTO audit_logs VALUES (?,?,?,?,?)", (new_id(), actor, action, detail, now()))
    def add_finding(self, scan_id, f, asset_id="", upload_id=""):
        self.x("""INSERT INTO findings(id,scan_id,asset_id,upload_id,title,severity,category,
            description,evidence,file_path,line,cwe,owasp,mitre,cvss,remediation,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (new_id(), scan_id, asset_id, upload_id, f.get("title",""), f.get("severity","info"),
             f.get("category",""), f.get("description",""), f.get("evidence","")[:2000],
             f.get("file_path",""), f.get("line"), f.get("cwe",""), f.get("owasp",""),
             f.get("mitre",""), f.get("cvss"), f.get("remediation",""), now()))
