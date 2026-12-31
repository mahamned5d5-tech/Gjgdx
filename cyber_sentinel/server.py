"""HTTP API + dashboard server (stdlib http.server). No uploaded code is executed."""
import csv, html, io, ipaddress, json, os, re, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import auth as authmod
from .copilot import answer as copilot_answer
from .db import Database, new_id, now
from .scanners import (detect_kind, passive_web_scan, safe_extract, scan_apk, scan_api_spec,
                       scan_binary, scan_document, scan_server_config_text, scan_source_dir,
                       scan_text_rules, sha256_file, tools_status)
from .cloud import scan_cloud_config
from .ios import scan_ipa
from .network import parse_pcap, port_assessment
from . import ops as opsmod
from .sbom import build_sbom
from .siem import ingest as siem_ingest
from .yara_lite import BUILTIN_RULES, evaluate as yara_evaluate

def scope_matches(pattern, host):
    host = host.lower().strip("[]")
    p = pattern.lower().strip()
    try:
        if "/" in p:  # CIDR
            return ipaddress.ip_address(host) in ipaddress.ip_network(p, strict=False)
    except Exception:
        return False
    if p.startswith("*."):
        return host == p[2:] or host.endswith(p[1:])
    return host == p

def parse_multipart(body, boundary):
    fields, files = {}, {}
    sep = b"--" + boundary
    parts = body.split(sep)
    for part in parts:
        if not part or part in (b"--\r\n", b"--"): continue
        part = part[2:] if part.startswith(b"\r\n") else part
        if b"\r\n\r\n" not in part: continue
        head, data = part.split(b"\r\n\r\n", 1)
        if data.endswith(b"\r\n"): data = data[:-2]
        head = head.decode("utf-8","ignore")
        m_name = re.search(r'name="([^"]+)"', head)
        m_file = re.search(r'filename="([^"]*)"', head)
        if not m_name: continue
        name = m_name.group(1)
        if m_file and m_file.group(1):
            files[name] = (os.path.basename(m_file.group(1)), data)
        else:
            fields[name] = data.decode("utf-8","ignore")
    return fields, files

class App:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.db = Database(os.path.join(data_dir, "cybersentinel.db"))
        secret = os.environ.get("CS_SECRET") or authmod.load_or_create_secret(os.path.join(data_dir, ".secret"))
        self.tokens = authmod.TokenService(secret)
        self.upload_dir = os.path.join(data_dir, "uploads"); os.makedirs(self.upload_dir, exist_ok=True)
        self.sandbox_dir = os.path.join(data_dir, "sandbox"); os.makedirs(self.sandbox_dir, exist_ok=True)
        self.max_upload = int(os.environ.get("CS_MAX_UPLOAD_MB", "50")) * 1024 * 1024
        self.jobs = {}  # scan_id -> Thread

    def user_count(self): return self.db.q("SELECT COUNT(*) c FROM users")[0]["c"]
    def current_user(self, handler):
        h = handler.headers.get("Authorization","")
        if not h.startswith("Bearer "): return None
        p = self.tokens.verify(h[7:].strip())
        if not p: return None
        u = self.db.q("SELECT id,username,role,is_active FROM users WHERE id=?", (p["sub"],), one=True)
        return u if u and u["is_active"] else None

    # ---------- scan execution ----------
    def _set_scan(self, sid, **kw):
        cols = {"status":kw.get("status"), "error":kw.get("error",""), "started_at":kw.get("started_at"), "ended_at":kw.get("ended_at")}
        sets = [f"{k}=?" for k,v in cols.items() if v is not None]
        if sets: self.db.x(f"UPDATE scan_jobs SET {','.join(sets)} WHERE id=?", tuple(v for v in cols.values() if v is not None)+(sid,))

    def run_scan(self, sid):
        job = self.db.q("SELECT * FROM scan_jobs WHERE id=?", (sid,), one=True)
        if not job: return
        self._set_scan(sid, status="running", started_at=now())
        try:
            findings, extra = [], {}
            up = None
            if job["upload_id"]:
                up = self.db.q("SELECT * FROM uploads WHERE id=?", (job["upload_id"],), one=True)
                if not up: raise ValueError("upload not found")
                stored = os.path.join(self.upload_dir, up["stored_name"])
            t = job["type"]
            if t == "source":
                if up and up["kind"] == "archive":
                    dest = os.path.join(self.sandbox_dir, sid)
                    files = safe_extract(stored, dest)
                    findings, deps = scan_source_dir(dest)
                    extra["dependencies"] = [{"name":n,"version":v} for n,v,_ in deps]
                    extra["files_scanned"] = len(files)
                else:
                    findings = scan_text_rules([stored])
            elif t == "binary": findings = scan_binary(stored)
            elif t == "document": findings = scan_document(stored)
            elif t == "mobile": findings = scan_apk(stored)
            elif t == "api_spec": findings = scan_api_spec(stored)
            elif t == "server_config":
                text = open(stored, encoding="utf-8", errors="ignore").read()
                findings = scan_server_config_text(text, up["filename"] if up else "")
            elif t == "website": findings = passive_web_scan(job["target"])
            elif t == "network":
                cfg = json.loads(job["config_json"] or "{}")
                findings = port_assessment(job["target"] or cfg.get("host",""), cfg.get("ports") or None)
            elif t == "pcap": findings = parse_pcap(stored)
            elif t == "ipa": findings = scan_ipa(stored)
            elif t == "cloud_config": findings = scan_cloud_config(stored)
            else: raise ValueError(f"unknown scan type: {t}")
            cur = self.db.q("SELECT status FROM scan_jobs WHERE id=?", (sid,), one=True)
            if cur and cur["status"] == "cancelled": return
            for f in findings:
                self.db.add_finding(sid, f, job["asset_id"] or "", job["upload_id"] or "")
            extra["finding_count"] = len(findings)
            extra["tools"] = tools_status()
            self.db.x("UPDATE scan_jobs SET status='completed', ended_at=?, config_json=? WHERE id=?",
                      (now(), json.dumps({"input": job["config_json"], "result": extra})[:8000], sid))
        except Exception as e:
            self._set_scan(sid, status="failed", error=str(e)[:1000], ended_at=now())

    def start_scan(self, sid):
        th = threading.Thread(target=self.run_scan, args=(sid,), daemon=True)
        self.jobs[sid] = th; th.start()

def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        # helpers
        def send_json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type","application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def send_text(self, text, code=200, ctype="text/plain; charset=utf-8"):
            body = text.encode() if isinstance(text,str) else text
            self.send_response(code); self.send_header("Content-Type",ctype)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def body_json(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            try: return json.loads(raw or b"{}")
            except Exception: raise ValueError("invalid JSON body")
        def auth(self, minimum=None):
            u = app.current_user(self)
            if not u: self.send_json({"error":"authentication required"},401); return None
            if minimum and not authmod.require_role(u, minimum):
                self.send_json({"error":f"{minimum} role required"},403); return None
            return u
        def route(self, method):
            parsed = urllib.parse.urlparse(self.path)
            path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
            try: self.dispatch(method, path, qs)
            except ValueError as e: self.send_json({"error":str(e)},400)
            except Exception as e: self.send_json({"error":str(e)[:500]},500)
        def do_GET(self): self.route("GET")
        def do_POST(self): self.route("POST")
        def do_DELETE(self): self.route("DELETE")

        def dispatch(self, method, path, qs):
            db = app.db
            if path == "/health" and method=="GET":
                return self.send_json({"status":"ok","version":"0.1.0-phase1-2","tools":tools_status()})
            if path in ("/","/index.html") and method=="GET":
                p = os.path.join(os.path.dirname(__file__),"static","dashboard.html")
                return self.send_text(open(p,encoding="utf-8").read(),200,"text/html; charset=utf-8")
            if path.startswith("/static/") and method=="GET":
                name = os.path.basename(path)
                p = os.path.join(os.path.dirname(__file__),"static",name)
                if os.path.isfile(p):
                    ctype = {".svg":"image/svg+xml", ".png":"image/png", ".ico":"image/x-icon",
                             ".css":"text/css", ".js":"text/javascript"}.get(os.path.splitext(name)[1].lower(), "text/html; charset=utf-8")
                    with open(p,"rb") as fh: return self.send_text(fh.read(),200,ctype)
                return self.send_json({"error":"not found"},404)

            # Auth
            if path == "/api/auth/register" and method=="POST":
                data = self.body_json(); bootstrap = app.user_count()==0
                if not bootstrap:
                    u = self.auth("admin")
                    if not u: return
                role = "admin" if bootstrap else data.get("role","analyst")
                user = authmod.create_user(db, data["username"], data["password"], role)
                db.audit(user["username"],"user.created",role)
                return self.send_json(user,201)
            if path == "/api/auth/login" and method=="POST":
                data = self.body_json()
                u = db.q("SELECT * FROM users WHERE username=?", (data.get("username",""),), one=True)
                if not u or not u["is_active"] or not authmod.verify_password(data.get("password",""), u["password_hash"], u["salt"]):
                    return self.send_json({"error":"invalid credentials"},401)
                tok = app.tokens.issue(u["id"], u["username"], u["role"])
                db.audit(u["username"],"auth.login","")
                return self.send_json({"token":tok,"user":{"id":u["id"],"username":u["username"],"role":u["role"]}})
            if path == "/api/auth/me" and method=="GET":
                u = self.auth();  return self.send_json(u) if u else None

            # Dashboard
            if path == "/api/dashboard" and method=="GET":
                if not self.auth("viewer"): return
                cnt = lambda tbl, where="": db.q(f"SELECT COUNT(*) c FROM {tbl} {where}")[0]["c"]
                sev = {r["severity"]: r["c"] for r in db.q("SELECT severity,COUNT(*) c FROM findings GROUP BY severity")}
                types = {r["type"]: r["c"] for r in db.q("SELECT type,COUNT(*) c FROM assets GROUP BY type")}
                return self.send_json({"assets":cnt("assets"),"assets_by_type":types,"uploads":cnt("uploads"),
                    "scans":cnt("scan_jobs"),"findings":cnt("findings"),"findings_by_severity":sev,
                    "open_alerts":cnt("alerts","WHERE status='open'"),"open_incidents":cnt("incidents","WHERE status='open'"),
                    "indicators":cnt("threat_indicators"),"tools":tools_status(),
                    "recent_scans":db.q("SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT 10")})

            # Assets
            if path == "/api/assets" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM assets ORDER BY created_at DESC"))
            if path == "/api/assets" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json(); aid = new_id()
                db.x("INSERT INTO assets VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (aid, d.get("name","")[:200], d.get("type","server")[:60], u["username"], d.get("description","")[:1000],
                      d.get("environment","production"), d.get("classification","internal"),
                      d.get("risk_level","unknown"), d.get("discovery_source","manual"), u["username"], now()))
                # owner is 4th col per schema (owner), created_by is 10th - values above follow schema order
                db.audit(u["username"],"asset.created",aid)
                return self.send_json(db.q("SELECT * FROM assets WHERE id=?",(aid,),one=True),201)
            m = re.match(r"^/api/assets/([^/]+)$", path)
            if m and method=="GET":
                if not self.auth("viewer"): return
                a = db.q("SELECT * FROM assets WHERE id=?",(m.group(1),),one=True)
                if not a: return self.send_json({"error":"not found"},404)
                a["findings"] = db.q("SELECT * FROM findings WHERE asset_id=? ORDER BY created_at DESC LIMIT 100",(a["id"],))
                a["scans"] = db.q("SELECT * FROM scan_jobs WHERE asset_id=? ORDER BY created_at DESC LIMIT 20",(a["id"],))
                return self.send_json(a)

            # Uploads
            if path == "/api/uploads" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                ctype = self.headers.get("Content-Type","")
                bm = re.search(r"boundary=([^;]+)", ctype)
                if not bm: return self.send_json({"error":"multipart/form-data required"},400)
                n = int(self.headers.get("Content-Length") or 0)
                if n > app.max_upload + (1<<20): return self.send_json({"error":"upload exceeds size limit"},413)
                raw = self.rfile.read(n)
                fields, files = parse_multipart(raw, bm.group(1).strip().strip('"').encode())
                if "file" not in files: return self.send_json({"error":"form field 'file' required"},400)
                filename, data = files["file"]
                if len(data) > app.max_upload: return self.send_json({"error":"upload exceeds size limit"},413)
                safe_name = re.sub(r"[^A-Za-z0-9._\-]+","_", filename)[:120] or "upload.bin"
                uid = new_id(); stored = f"{uid}_{safe_name}"
                dest_dir = os.path.join(app.upload_dir, uid); os.makedirs(dest_dir, exist_ok=True)
                stored_rel = os.path.join(uid, safe_name)
                with open(os.path.join(app.upload_dir, stored_rel),"wb") as f: f.write(data)
                sha = sha256_file(os.path.join(app.upload_dir, stored_rel))
                kind = detect_kind(filename, data[:512])
                db.x("INSERT INTO uploads VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (uid, fields.get("asset_id",""), filename[:300], stored_rel, sha, len(data),
                      self.headers.get("Content-Type",""), kind, u["username"], now()))
                db.audit(u["username"],"upload.created",f"{filename} sha256={sha}")
                return self.send_json(db.q("SELECT * FROM uploads WHERE id=?",(uid,),one=True),201)
            if path == "/api/uploads" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM uploads ORDER BY created_at DESC LIMIT 200"))

            # Authorized scopes (admin)
            if path == "/api/scopes" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM authorized_scopes ORDER BY created_at DESC"))
            if path == "/api/scopes" and method=="POST":
                u = self.auth("admin")
                if not u: return
                d = self.body_json(); sid = new_id()
                db.x("INSERT INTO authorized_scopes VALUES (?,?,?,?,?)",(sid, d.get("pattern","").lower(), u["username"], d.get("note",""), now()))
                db.audit(u["username"],"scope.created",d.get("pattern",""))
                return self.send_json({"id":sid,"pattern":d.get("pattern","")},201)

            # Scans
            if path == "/api/scans" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT 200"))
            if path == "/api/scans" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json(); stype = d.get("type","")
                valid = {"source","website","api_spec","binary","document","mobile","server_config",
                         "network","pcap","ipa","cloud_config"}
                if stype not in valid: return self.send_json({"error":"invalid scan type"},400)
                target, upload_id = d.get("target",""), d.get("upload_id","")
                cfg_in = d.get("config") or {}
                if stype in ("website", "network"):
                    host = re.sub(r"^https?://","",target).split("/")[0].split(":")[0].strip("[]")
                    if stype == "network":
                        host = (cfg_in.get("host") or target).strip("[]"); target = host
                    scopes = [r["pattern"] for r in db.q("SELECT pattern FROM authorized_scopes")]
                    if not any(scope_matches(p, host) for p in scopes):
                        return self.send_json({"error":f"host {host} is not in an admin-approved authorized scope; create one via POST /api/scopes (admin) first"},403)
                    if stype == "network":
                        ports = cfg_in.get("ports") or []
                        cfg_in["ports"] = [int(p) for p in ports if str(p).isdigit() and 1 <= int(p) <= 65535][:20]
                else:
                    if not upload_id: return self.send_json({"error":"upload_id required for this scan type"},400)
                    if not db.q("SELECT id FROM uploads WHERE id=?",(upload_id,),one=True):
                        return self.send_json({"error":"upload not found"},404)
                sid = new_id()
                db.x("INSERT INTO scan_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (sid, d.get("asset_id",""), upload_id, stype, target, "queued", json.dumps(cfg_in),
                      "", u["username"], now(), None, None))
                db.audit(u["username"],"scan.created",f"{sid} {stype}")
                app.start_scan(sid)
                return self.send_json(db.q("SELECT * FROM scan_jobs WHERE id=?",(sid,),one=True),201)
            m = re.match(r"^/api/scans/([^/]+)$", path)
            if m and method=="GET":
                if not self.auth("viewer"): return
                s = db.q("SELECT * FROM scan_jobs WHERE id=?",(m.group(1),),one=True)
                return self.send_json(s) if s else self.send_json({"error":"not found"},404)
            if m and method=="DELETE":
                u = self.auth("analyst")
                if not u: return
                db.x("UPDATE scan_jobs SET status='cancelled' WHERE id=? AND status IN ('queued','running')",(m.group(1),))
                return self.send_json({"id":m.group(1),"status":"cancelled"})

            # Findings / reports
            if path == "/api/findings" and method=="GET":
                if not self.auth("viewer"): return
                sql, args = "SELECT * FROM findings WHERE 1=1", []
                if qs.get("scan_id"): sql += " AND scan_id=?"; args.append(qs["scan_id"][0])
                if qs.get("severity"): sql += " AND severity=?"; args.append(qs["severity"][0])
                sql += " ORDER BY created_at DESC LIMIT 500"
                return self.send_json(db.q(sql, tuple(args)))
            m = re.match(r"^/api/reports/([^/]+)$", path)
            if m and method=="GET":
                if not self.auth("viewer"): return
                s = db.q("SELECT * FROM scan_jobs WHERE id=?",(m.group(1),),one=True)
                if not s: return self.send_json({"error":"scan not found"},404)
                rows = db.q("SELECT * FROM findings WHERE scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END",(s["id"],))
                fmt = (qs.get("format") or ["json"])[0]
                if fmt == "csv":
                    buf = io.StringIO(); w = csv.writer(buf)
                    w.writerow(["severity","title","category","file","line","cwe","owasp","mitre","evidence","remediation"])
                    for r in rows: w.writerow([r["severity"],r["title"],r["category"],r["file_path"],r["line"],r["cwe"],r["owasp"],r["mitre"],r["evidence"],r["remediation"]])
                    return self.send_text(buf.getvalue(),200,"text/csv; charset=utf-8")
                if fmt == "html":
                    items = "".join(f"<tr><td>{html.escape(r['severity'])}</td><td>{html.escape(r['title'])}</td><td>{html.escape(r['file_path'] or '')}:{r['line'] or ''}</td><td>{html.escape(r['cwe'])}</td><td><code>{html.escape(r['evidence'])}</code></td></tr>" for r in rows)
                    doc = f"<!doctype html><title>CyberSentinel report {s['id']}</title><h1>Scan report</h1><p>Type {html.escape(s['type'])} Status {html.escape(s['status'])} Findings {len(rows)}</p><p>Passive/authorized scope only; findings are patterns requiring validation.</p><table border=1><tr><th>Severity</th><th>Title</th><th>Location</th><th>CWE</th><th>Evidence</th></tr>{items}</table>"
                    return self.send_text(doc,200,"text/html; charset=utf-8")
                return self.send_json({"scan":s,"findings":rows})

            # SIEM
            if path == "/api/events" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json()
                ev, alerts = siem_ingest(db, u["username"], d)
                db.audit(u["username"],"event.ingested",ev)
                return self.send_json({"id":ev,"alerts":alerts},201)
            if path in ("/api/events","/api/alerts","/api/incidents") and method=="GET":
                if not self.auth("viewer"): return
                tbl = {"api/events":"security_events","api/alerts":"alerts","api/incidents":"incidents"}[path.lstrip("/")]
                return self.send_json(db.q(f"SELECT * FROM {tbl} ORDER BY created_at DESC LIMIT 200"))
            if path == "/api/threat-map" and method=="GET":
                if not self.auth("viewer"): return
                rows = db.q("SELECT * FROM security_events ORDER BY created_at DESC LIMIT 200")
                # Only stored, observed events are returned. No coordinates are invented.
                return self.send_json([{"id":r["id"],"source":r["source"],"host":r["host"],"type":r["event_type"],
                    "severity":r["severity"],"created_at":r["created_at"],"observed":True,"simulated":False} for r in rows])

            # Threat intel (local store)
            if path == "/api/indicators" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM threat_indicators ORDER BY created_at DESC"))
            if path == "/api/indicators" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json(); iid = new_id()
                db.x("INSERT OR IGNORE INTO threat_indicators VALUES (?,?,?,?,?,?)",
                     (iid, d.get("kind","ip"), str(d.get("value","")).lower(),
                      d.get("source","manual"), d.get("description",""), now()))
                return self.send_json({"id":iid},201)

            # Copilot
            if path == "/api/copilot/ask" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json()
                return self.send_json(copilot_answer(db, d.get("question",""), d.get("scan_id","")))

            # Audit (admin)
            if path == "/api/audit" and method=="GET":
                if not self.auth("admin"): return
                return self.send_json(db.q("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 500"))
            if path == "/api/tools" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(tools_status())

            # SBOM (CycloneDX-shaped) from a completed source scan's dependency inventory
            m = re.match(r"^/api/sbom/([^/]+)$", path)
            if m and method=="GET":
                if not self.auth("viewer"): return
                s = db.q("SELECT * FROM scan_jobs WHERE id=?",(m.group(1),),one=True)
                if not s: return self.send_json({"error":"scan not found"},404)
                try: deps = (json.loads(s["config_json"] or "{}").get("result") or {}).get("dependencies") or []
                except Exception: deps = []
                lic_rows = db.q("SELECT evidence,file_path FROM findings WHERE scan_id=? AND category='License'",(s["id"],))
                licenses = {r["file_path"]: r["evidence"] for r in lic_rows if r.get("evidence")}
                return self.send_json(build_sbom(deps, licenses))

            # Risk scoring + investigation timeline
            if path == "/api/risk/assets" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(opsmod.asset_risk(db))
            if path == "/api/timeline" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(opsmod.timeline(db, (qs.get("asset_id") or [""])[0]))

            # Digital forensics: cases + evidence integrity (hash re-verification)
            if path == "/api/forensics/cases" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM forensic_cases ORDER BY created_at DESC"))
            if path == "/api/forensics/cases" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json(); cid = new_id()
                db.x("INSERT INTO forensic_cases VALUES (?,?,?,?,?,?)",
                     (cid, d.get("title","case")[:200], d.get("description","")[:1000], "open", u["username"], now()))
                db.audit(u["username"],"forensics.case.created",cid)
                return self.send_json(db.q("SELECT * FROM forensic_cases WHERE id=?",(cid,),one=True),201)
            m = re.match(r"^/api/forensics/cases/([^/]+)/evidence$", path)
            if m and method=="POST":
                u = self.auth("analyst")
                if not u: return
                case = db.q("SELECT * FROM forensic_cases WHERE id=?",(m.group(1),),one=True)
                if not case: return self.send_json({"error":"case not found"},404)
                d = self.body_json()
                up = db.q("SELECT * FROM uploads WHERE id=?",(d.get("upload_id",""),),one=True)
                if not up: return self.send_json({"error":"upload not found"},404)
                stored = os.path.join(app.upload_dir, up["stored_name"])
                verified = sha256_file(stored) if os.path.isfile(stored) else ""
                status = "verified" if verified == up["sha256"] else "mismatch"
                eid = new_id()
                db.x("INSERT INTO evidence_records VALUES (?,?,?,?,?,?,?,?,?)",
                     (eid, case["id"], up["id"], up["sha256"], verified, status, u["username"], d.get("notes","")[:500], now()))
                db.audit(u["username"],"forensics.evidence.collected",f"{eid} {status}")
                return self.send_json({"id":eid,"case_id":case["id"],"upload_id":up["id"],
                                       "sha256_at_upload":up["sha256"],"sha256_verified":verified,"status":status},201)
            if path == "/api/forensics/evidence" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM evidence_records ORDER BY created_at DESC LIMIT 200"))

            # SaaS/cloud integrations registry — metadata ONLY, tokens are refused
            if path == "/api/integrations" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT * FROM integrations ORDER BY created_at DESC"))
            if path == "/api/integrations" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json()
                if any(k.lower() in ("token","secret","password","api_key","apikey","access_key") for k in d):
                    return self.send_json({"error":"credential fields are refused: register integrations without secrets (use your vault / env at deploy time)"},400)
                iid = new_id()
                db.x("INSERT INTO integrations VALUES (?,?,?,?,?,?,?)",
                     (iid, d.get("provider","")[:80], d.get("name","")[:200], d.get("granted_scopes","")[:1000],
                      d.get("status","configured-not-verified"), u["username"], now()))
                db.audit(u["username"],"integration.registered",d.get("provider",""))
                return self.send_json({"id":iid,"note":"metadata only; no live connection was made or verified"},201)

            # Cyber range / purple-team evaluation (evidence-based, lab only)
            if path == "/api/lab/scenarios" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(opsmod.SCENARIOS)
            if path == "/api/lab/evaluate" and method=="POST":
                if not self.auth("analyst"): return
                d = self.body_json()
                since = now() - int(d.get("window_minutes", 1440)) * 60 if d.get("window_minutes") else 0
                return self.send_json(opsmod.evaluate_scenario(db, d.get("scenario_id",""), since))

            # Response playbooks (safe actions; sensitive ones record-only)
            if path == "/api/playbooks" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(opsmod.PLAYBOOKS)
            if path == "/api/playbooks/run" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json()
                return self.send_json(opsmod.run_playbook(db, u["username"], d.get("playbook_id",""),
                                                           d.get("incident_id",""), bool(d.get("approved"))))

            # Honeypot configuration generation (stored, NOT deployed)
            if path == "/api/honeypots" and method=="GET":
                if not self.auth("viewer"): return
                return self.send_json(db.q("SELECT id,kind,name,status,created_by,created_at FROM honeypots ORDER BY created_at DESC"))
            if path == "/api/honeypots/config" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json(); kind = d.get("kind","ssh"); name = d.get("name","phantom-honeypot")
                cfg_text = opsmod.honeypot_config(kind, name)
                hid = new_id()
                db.x("INSERT INTO honeypots VALUES (?,?,?,?,?,?,?)",
                     (hid, kind, name[:120], cfg_text, "configured-not-deployed", u["username"], now()))
                db.audit(u["username"],"honeypot.config.generated",hid)
                return self.send_json({"id":hid,"kind":kind,"config_yaml":cfg_text,
                                       "status":"configured-not-deployed",
                                       "note":"Generation only. Deploy on an isolated segment with egress denied; nothing is running."},201)

            # YARA-lite evaluation against an uploaded artifact
            if path == "/api/yara/evaluate" and method=="POST":
                u = self.auth("analyst")
                if not u: return
                d = self.body_json()
                up = db.q("SELECT * FROM uploads WHERE id=?",(d.get("upload_id",""),),one=True)
                if not up: return self.send_json({"error":"upload not found"},404)
                stored = os.path.join(app.upload_dir, up["stored_name"])
                with open(stored,"rb") as fh: blob = fh.read()
                rules = d.get("rules_text") or BUILTIN_RULES
                return self.send_json({"matches": yara_evaluate(blob, rules), "engine": "yara-lite-subset",
                                       "note": "Heuristic subset evaluator; use full YARA where available for production rulesets."})

            # IOC lookup
            if path == "/api/ioc/lookup" and method=="GET":
                if not self.auth("viewer"): return
                v = (qs.get("value") or [""])[0].lower()
                return self.send_json(db.q("SELECT * FROM threat_indicators WHERE value=?",(v,)))

            return self.send_json({"error":"not found"},404)
    return Handler

def serve(data_dir, host="127.0.0.1", port=8000):
    app = App(data_dir)
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    print(f"CyberSentinel listening on http://{host}:{port}  (data: {data_dir})")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    return app
