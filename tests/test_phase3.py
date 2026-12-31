import io, json, os, plistlib, socket, struct, sys, tempfile, threading, time, unittest, urllib.request, urllib.error, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cyber_sentinel import auth as authmod
from cyber_sentinel.server import App, make_handler

class Phase3Units(unittest.TestCase):
    def test_sbom_license(self):
        from cyber_sentinel.sbom import build_sbom, detect_license, scan_license_files
        self.assertEqual(detect_license("GNU AFFERO GENERAL PUBLIC LICENSE Version 3"), "AGPL-3.0")
        self.assertEqual(detect_license("MIT License\nPermission is hereby granted, free of charge"), "MIT")
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "LICENSE")
            with open(p, "w") as fh: fh.write("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007")
            findings, found = scan_license_files([p])
            self.assertEqual(found[p], "GPL-3.0")
            self.assertTrue(any("Copyleft" in f["title"] for f in findings))
        sbom = build_sbom([("requests", "2.32.0", "requirements.txt"), {"name": "urllib3", "version": "2.0.0"}])
        self.assertEqual(sbom["bomFormat"], "CycloneDX"); self.assertEqual(len(sbom["components"]), 2)

    def test_yara_lite(self):
        from cyber_sentinel.yara_lite import BUILTIN_RULES, evaluate, parse_rules
        self.assertGreaterEqual(len(parse_rules(BUILTIN_RULES)), 3)
        blob = b"MZ.... sekurlsa mimikatz VirtualAlloc WriteProcessMemory powershell -EncodedCommand"
        hits = evaluate(blob, BUILTIN_RULES)
        names = {h["rule"] for h in hits}
        self.assertIn("mimikatz_indicators", names); self.assertIn("suspicious_process_injection", names)
        self.assertEqual(evaluate(b"benign hello world", BUILTIN_RULES), [])
        custom = 'rule t { strings: $a = "hello" nocase condition: $a }'
        self.assertEqual(len(evaluate(b"say HELLO", custom)), 1)

    def test_pcap_parser(self):
        from cyber_sentinel.network import parse_pcap
        # Build one Ethernet/IPv4/UDP packet carrying a DNS query for example.com
        dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        for part in ("example", "com"): dns += bytes([len(part)]) + part.encode()
        dns += b"\x00" + struct.pack(">HH", 1, 1)
        udp = struct.pack(">HHHH", 53123, 53, 8 + len(dns), 0) + dns
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + socket.inet_aton("10.0.0.2") + socket.inet_aton("8.8.8.8") + udp
        eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", 0x0800) + ip
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "t.pcap")
            with open(p, "wb") as fh:
                fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                fh.write(struct.pack("<IIII", 0, 0, len(eth), len(eth))); fh.write(eth)
            findings = parse_pcap(p)
            blob = " ".join(f["title"] + " " + f["description"] + " " + f["evidence"] for f in findings)
            self.assertIn("example.com", blob); self.assertIn("UDP", blob)

    def test_cloud_and_ipa(self):
        from cyber_sentinel.cloud import scan_cloud_config
        from cyber_sentinel.ios import scan_ipa
        with tempfile.TemporaryDirectory() as td:
            cfg = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                   "Region": {"Cidr": "0.0.0.0/0"}, "AmazonawsArn": "arn:aws:iam::123:user/x"}
            p = os.path.join(td, "aws.json")
            with open(p, "w") as fh: json.dump(cfg, fh)
            titles = " ".join(f["title"] for f in scan_cloud_config(p))
            self.assertIn("Wildcard admin", titles); self.assertIn("Open to the internet", titles)
            ipa = os.path.join(td, "Test.ipa")
            plist = {"CFBundleExecutable": "Test", "CFBundleURLTypes": [{"CFBundleURLSchemes": ["myapp"]}],
                     "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
            with zipfile.ZipFile(ipa, "w") as z:
                z.writestr("Payload/Test.app/Info.plist", plistlib.dumps(plist))
                z.writestr("Payload/Test.app/Test", b"\xfe\xed\xfa\xce" + b"\x00" * 64)
            titles = " ".join(f["title"] for f in scan_ipa(ipa))
            self.assertIn("arbitrary loads", titles); self.assertIn("URL schemes", titles)

    def test_copilot_llm_provider_via_fake_endpoint(self):
        from cyber_sentinel.copilot import llm_config, try_llm
        seen = []
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                seen.append(body["messages"][0]["content"])
                out = {"choices": [{"message": {"content": "synthesis-from-fake-endpoint"}}]}
                b = json.dumps(out).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def log_message(self, *a): pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        old = {k: os.environ.get(k) for k in ("CS_LLM_BASE_URL", "CS_LLM_MODEL", "CS_LLM_API_KEY", "CS_LLM_PROVIDER")}
        try:
            os.environ["CS_LLM_BASE_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
            os.environ["CS_LLM_MODEL"] = "fake-1"
            cfg = llm_config(); self.assertIsNotNone(cfg)
            text, err = try_llm("explain x", "evidence text", cfg)
            self.assertIsNone(err); self.assertEqual(text, "synthesis-from-fake-endpoint")
            self.assertIn("EVIDENCE", seen[0])
        finally:
            for k, v in old.items():
                if v is None: os.environ.pop(k, None)
                else: os.environ[k] = v
            srv.shutdown(); srv.server_close()

class Phase3API(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.app = App(os.path.join(cls.tmp, "data"))
        authmod.create_user(cls.app.db, "admin", "AdminPass123", "admin")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.app))
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()

    def req(self, method, path, data=None, token=None):
        body = json.dumps(data).encode() if data is not None else None
        r = urllib.request.Request(self.base + path, data=body, method=method)
        if body: r.add_header("Content-Type", "application/json")
        if token: r.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(r, timeout=15) as resp: return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            b = e.read(); e.close()
            try: return e.code, json.loads(b or b"{}")
            except Exception: return e.code, {"raw": b.decode("utf-8", "ignore")}

    def login(self):
        s, d = self.req("POST", "/api/auth/login", {"username": "admin", "password": "AdminPass123"})
        self.assertEqual(s, 200, d); return d["token"]

    def wait_scan(self, tok, sid, timeout=25):
        end = time.time() + timeout
        while time.time() < end:
            s, d = self.req("GET", f"/api/scans/{sid}", token=tok)
            if d.get("status") in ("completed", "failed", "cancelled"): return d
            time.sleep(0.2)
        self.fail("scan timeout")

    def test_ops_flows(self):
        tok = self.login()
        # integrations refuse secrets
        s, d = self.req("POST", "/api/integrations", {"provider": "github", "name": "org", "token": "should-not-store"}, tok)
        self.assertEqual(s, 400, d)
        s, d = self.req("POST", "/api/integrations", {"provider": "github", "name": "org", "granted_scopes": "repo:read"}, tok)
        self.assertEqual(s, 201, d)
        # network scan: scope-gated, against a real local listener
        listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(1)
        lport = listener.getsockname()[1]
        try:
            s, d = self.req("POST", "/api/scans", {"type": "network", "target": "127.0.0.1", "config": {"ports": [lport]}}, tok)
            self.assertEqual(s, 403, d)  # no scope yet
            s, d = self.req("POST", "/api/scopes", {"pattern": "127.0.0.1"}, tok); self.assertEqual(s, 201, d)
            s, scan = self.req("POST", "/api/scans", {"type": "network", "target": "127.0.0.1", "config": {"ports": [lport]}}, tok)
            self.assertEqual(s, 201, scan)
            done = self.wait_scan(tok, scan["id"]); self.assertEqual(done["status"], "completed", done)
            s, rep = self.req("GET", f"/api/reports/{scan['id']}", token=tok)
            self.assertTrue(any(str(lport) in f["title"] for f in rep["findings"]), rep["findings"])
        finally: listener.close()
        # lab evaluation with no matching evidence in window -> honestly not detected
        s, ev = self.req("POST", "/api/lab/evaluate", {"scenario_id": "lab-juiceshop-sqli", "window_minutes": 1}, tok)
        self.assertEqual(s, 200, ev); self.assertFalse(ev["detected"])
        # playbook sensitive gate
        s, d = self.req("POST", "/api/playbooks/run", {"playbook_id": "isolate-host"}, tok)
        self.assertEqual(s, 400, d)
        s, d = self.req("POST", "/api/playbooks/run", {"playbook_id": "enrich-and-notify"}, tok)
        self.assertEqual(s, 200, d); self.assertTrue(any(a["action"] == "create_alert" for a in d["actions"]))
        # honeypot config: generated, explicitly not deployed
        s, hp = self.req("POST", "/api/honeypots/config", {"kind": "ssh", "name": "phantom-01"}, tok)
        self.assertEqual(s, 201, hp); self.assertEqual(hp["status"], "configured-not-deployed")
        self.assertIn("2222", hp["config_yaml"])
        # forensics: case + evidence hash verification using an uploaded file
        boundary = "----CSB2"
        raw = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ev.bin\"\r\n\r\n").encode() \
              + b"EVIDENCEBYTES" + f"\r\n--{boundary}--\r\n".encode()
        r = urllib.request.Request(self.base + "/api/uploads", data=raw, method="POST")
        r.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        r.add_header("Authorization", "Bearer " + tok)
        with urllib.request.urlopen(r, timeout=15) as resp: up = json.loads(resp.read())
        s, case = self.req("POST", "/api/forensics/cases", {"title": "Case 1"}, tok); self.assertEqual(s, 201, case)
        s, evr = self.req("POST", f"/api/forensics/cases/{case['id']}/evidence", {"upload_id": up["id"]}, tok)
        self.assertEqual(s, 201, evr); self.assertEqual(evr["status"], "verified")
        self.assertEqual(evr["sha256_verified"], up["sha256"])
        # risk + timeline + sbom endpoints respond
        s, risk = self.req("GET", "/api/risk/assets", token=tok); self.assertEqual(s, 200)
        s, tl = self.req("GET", "/api/timeline", token=tok); self.assertEqual(s, 200); self.assertTrue(tl)
        s, sbom = self.req("GET", "/api/sbom/does-not-exist", token=tok); self.assertEqual(s, 404)

if __name__ == "__main__": unittest.main(verbosity=2)
