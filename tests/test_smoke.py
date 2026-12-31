import io, json, os, sys, tempfile, threading, time, unittest, urllib.request, urllib.error, zipfile
from http.server import ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cyber_sentinel import auth as authmod
from cyber_sentinel.db import Database
from cyber_sentinel.server import App, make_handler

class Smoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.app = App(os.path.join(cls.tmp, "data"))
        authmod.create_user(cls.app.db, "admin", "AdminPass123", "admin")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()

    def req(self, method, path, data=None, token=None, raw=None, ctype="application/json"):
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
        r = urllib.request.Request(self.base+path, data=body, method=method)
        if body: r.add_header("Content-Type", ctype)
        if token: r.add_header("Authorization", "Bearer "+token)
        try:
            with urllib.request.urlopen(r, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            b = e.read(); e.close()
            try: return e.code, json.loads(b or b"{}")
            except Exception: return e.code, {"raw": b.decode("utf-8","ignore")}

    def login(self):
        s, d = self.req("POST", "/api/auth/login", {"username":"admin","password":"AdminPass123"})
        self.assertEqual(s, 200, d); return d["token"]

    def upload(self, token, filename, data):
        boundary = "----CSBoundary1234"
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.req("POST", "/api/uploads", token=token, raw=body, ctype=f"multipart/form-data; boundary={boundary}")

    def wait_scan(self, token, sid, timeout=20):
        end = time.time()+timeout
        while time.time() < end:
            s, d = self.req("GET", f"/api/scans/{sid}", token=token)
            if d.get("status") in ("completed","failed","cancelled"): return d
            time.sleep(0.2)
        self.fail("scan did not finish")

    def test_full_flow(self):
        s, _ = self.req("GET", "/api/assets")
        self.assertEqual(s, 401)
        tok = self.login()
        s, asset = self.req("POST", "/api/assets", {"name":"Demo API","type":"api","environment":"lab"}, tok)
        self.assertEqual(s, 201, asset)
        # vulnerable source in a zip
        src = ('import os, sqlite3\npassword = "SuperSecret123!"\n'
               'def q(user):\n    cur.execute("SELECT * FROM users WHERE name=\'" + user + "\'")\n    os.system("echo " + user)\n')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z: z.writestr("app.py", src)
        s, up = self.upload(tok, "proj.zip", buf.getvalue()); self.assertEqual(s, 201, up)
        self.assertEqual(up["kind"], "archive"); self.assertTrue(up["sha256"])
        s, scan = self.req("POST", "/api/scans", {"type":"source","upload_id":up["id"],"asset_id":asset["id"]}, tok)
        self.assertEqual(s, 201, scan)
        done = self.wait_scan(tok, scan["id"]); self.assertEqual(done["status"], "completed", done)
        s, rep = self.req("GET", f"/api/reports/{scan['id']}", token=tok)
        titles = " | ".join(f["title"] for f in rep["findings"])
        self.assertIn("SQL Injection", titles)
        self.assertIn("Hardcoded secret", titles)
        self.assertTrue(any(f["line"] for f in rep["findings"]), rep["findings"])
        # website scan blocked without scope
        s, d = self.req("POST", "/api/scans", {"type":"website","target":"https://example.com"}, tok)
        self.assertEqual(s, 403, d)
        s, scope = self.req("POST", "/api/scopes", {"pattern":"example.com"}, tok); self.assertEqual(s, 201, scope)
        # zip-slip is rejected at scan time, nothing escapes the sandbox
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as z:
            z.writestr(zipfile.ZipInfo("../evil.py"), "x=1\n")
        s, up2 = self.upload(tok, "evil.zip", buf2.getvalue()); self.assertEqual(s, 201, up2)
        s, scan2 = self.req("POST", "/api/scans", {"type":"source","upload_id":up2["id"]}, tok); self.assertEqual(s, 201, scan2)
        done2 = self.wait_scan(tok, scan2["id"]); self.assertEqual(done2["status"], "failed", done2)
        self.assertIn("unsafe archive", done2.get("error",""))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.app.sandbox_dir), "evil.py")))
        # SIEM brute-force rule
        for _ in range(5):
            s, ev = self.req("POST", "/api/events", {"source":"test","event_type":"auth_failed","host":"h1","message":"bad login"}, tok)
            self.assertEqual(s, 201, ev)
        s, alerts = self.req("GET", "/api/alerts", token=tok)
        self.assertTrue(any("Brute-force" in a["title"] for a in alerts), alerts)
        # Copilot cites evidence
        s, ans = self.req("POST", "/api/copilot/ask", {"question":"explain sql injection","scan_id":scan["id"]}, tok)
        self.assertEqual(s, 200, ans); self.assertIn("Verified evidence", ans["answer"]); self.assertGreater(ans["matched_findings"], 0)
        # Dashboard
        s, dash = self.req("GET", "/api/dashboard", token=tok)
        self.assertEqual(dash["assets"], 1); self.assertGreaterEqual(dash["findings"], 3)

class ScannerUnits(unittest.TestCase):
    def test_svg_and_apispec_and_local_web(self):
        from cyber_sentinel.scanners import scan_api_spec, scan_document, passive_web_scan
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as THS
        with tempfile.TemporaryDirectory() as td:
            svg = os.path.join(td, "x.svg")
            with open(svg, "w") as fh: fh.write('<svg><script>alert(1)</script></svg>')
            self.assertTrue(any("SVG" in f["title"] for f in scan_document(svg)))
            spec = os.path.join(td, "openapi.json")
            with open(spec, "w") as fh:
                fh.write(json.dumps({"openapi":"3.0.0","servers":[{"url":"http://api.example.com"}],
                                     "paths":{"/a":{"get":{}}}}))
            titles = " ".join(f["title"] for f in scan_api_spec(spec))
            self.assertIn("HTTP", titles); self.assertIn("security", titles.lower())
            class H(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200); self.send_header("Server","Test/1.0"); self.end_headers(); self.wfile.write(b"ok")
                def log_message(self,*a): pass
            srv = THS(("127.0.0.1",0), H); threading.Thread(target=srv.serve_forever,daemon=True).start()
            try:
                fs = passive_web_scan(f"http://127.0.0.1:{srv.server_address[1]}/")
                self.assertTrue(any("passive" in f["title"].lower() or "HTTP status" in f["title"] for f in fs), fs)
            finally:
                srv.shutdown(); srv.server_close()

if __name__ == "__main__": unittest.main(verbosity=2)
