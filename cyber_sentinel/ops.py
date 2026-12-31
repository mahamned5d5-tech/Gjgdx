"""Security operations helpers: risk scoring, timelines, cyber-range/lab
scenarios + purple-team evaluation, response playbooks (safe actions only),
and honeypot configuration generation (generation only — nothing is deployed
or claimed running by this code).
"""
import json, time
from .db import new_id, now

SEV_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}

SCENARIOS = [
 {"id": "lab-juiceshop-sqli", "name": "OWASP Juice Shop — SQL injection attempt (lab only)",
  "target": "OWASP Juice Shop (isolated lab)", "mitre": "T1190",
  "objective": "Detect an authorized SQLi probe against the lab app.",
  "expected": "sqli/sql injection", "detection_keywords": ["sql"]},
 {"id": "lab-dvwa-xss", "name": "DVWA — reflected XSS probe (lab only)",
  "target": "DVWA (isolated lab)", "mitre": "T1059.007",
  "objective": "Detect an authorized reflected-XSS probe.",
  "expected": "xss/cross-site", "detection_keywords": ["xss"]},
 {"id": "lab-bruteforce", "name": "Credential-guessing burst (lab only)",
  "target": "Lab SSH/HTTP auth service", "mitre": "T1110",
  "objective": "Detect repeated authentication failures.",
  "expected": "brute-force/auth_failed", "detection_keywords": ["brute", "auth_failed", "failed"]},
 {"id": "lab-honeypot-ssh", "name": "SSH honeypot interaction (deception lab)",
  "target": "Cowrie/OpenCanary honeypot (isolated segment)", "mitre": "T1021.004",
  "objective": "Capture SSH password guesses from the honeypot segment.",
  "expected": "honeypot/ssh", "detection_keywords": ["honeypot", "ssh"]},
]

PLAYBOOKS = [
 {"id": "enrich-and-notify", "name": "Enrich IOCs and create analyst alert",
  "sensitive": False, "actions": ["ioc_enrich", "create_alert"]},
 {"id": "collect-evidence", "name": "Collect evidence hashes for linked uploads",
  "sensitive": False, "actions": ["hash_uploads", "audit"]},
 {"id": "isolate-host", "name": "Recommend host isolation (manual execution required)",
  "sensitive": True, "actions": ["create_recommendation", "audit"]},
]

def asset_risk(db):
    assets = db.q("SELECT * FROM assets")
    out = []
    for a in assets:
        sev = {r["severity"]: r["c"] for r in db.q("SELECT severity,COUNT(*) c FROM findings WHERE asset_id=? GROUP BY severity", (a["id"],))}
        incidents = db.q("SELECT COUNT(*) c FROM incidents WHERE status='open'")[0]["c"]
        score = sum(SEV_WEIGHTS.get(k, 0) * v for k, v in sev.items())
        out.append({**a, "risk_score": score, "findings_by_severity": sev})
    # incidents are global in this schema; do not attribute them per-asset.
    return sorted(out, key=lambda x: x["risk_score"], reverse=True)

def timeline(db, asset_id=""):
    items = []
    for r in db.q("SELECT * FROM uploads ORDER BY created_at"):
        if asset_id and r.get("asset_id") != asset_id: continue
        items.append({"ts": r["created_at"], "kind": "upload", "title": r["filename"], "detail": r["sha256"][:16]})
    for r in db.q("SELECT * FROM scan_jobs ORDER BY created_at"):
        if asset_id and r.get("asset_id") != asset_id: continue
        items.append({"ts": r["created_at"], "kind": "scan", "title": f"{r['type']} scan", "detail": r["status"]})
    for r in db.q("SELECT * FROM findings WHERE severity IN ('critical','high','medium') ORDER BY created_at"):
        if asset_id and r.get("asset_id") != asset_id: continue
        items.append({"ts": r["created_at"], "kind": "finding", "title": r["title"],
                      "detail": f"{r['severity']} {r.get('file_path') or ''}:{r.get('line') or ''}"})
    for r in db.q("SELECT * FROM alerts ORDER BY created_at"):
        items.append({"ts": r["created_at"], "kind": "alert", "title": r["title"], "detail": r["status"]})
    for r in db.q("SELECT * FROM security_events ORDER BY created_at"):
        items.append({"ts": r["created_at"], "kind": "event", "title": r["event_type"],
                      "detail": f"{r.get('host','')} {r.get('message','')}"[:200]})
    return sorted(items, key=lambda x: x["ts"])

def evaluate_scenario(db, scenario_id, since_ts=0):
    sc = next((s for s in SCENARIOS if s["id"] == scenario_id), None)
    if not sc: raise ValueError("unknown scenario")
    blob_alerts = db.q("SELECT * FROM alerts WHERE created_at>=?", (since_ts,))
    blob_events = db.q("SELECT * FROM security_events WHERE created_at>=?", (since_ts,))
    blob_findings = db.q("SELECT * FROM findings WHERE created_at>=? AND (mitre=? OR lower(title) LIKE ?)",
                         (since_ts, sc["mitre"], "%" + sc["detection_keywords"][0] + "%"))
    def _hit(row):
        txt = (row.get("title","") + " " + row.get("description","") + " " + row.get("message","") + " " +
               row.get("event_type","")).lower()
        return any(k in txt for k in sc["detection_keywords"])
    det_a = [a for a in blob_alerts if _hit(a)]
    det_e = [e for e in blob_events if _hit(e)]
    detected = bool(det_a or blob_findings)
    return {"scenario": sc, "detected": detected, "alert_matches": len(det_a),
            "event_matches": len(det_e), "finding_matches": len(blob_findings),
            "coverage_note": "Detected means a stored alert/finding/event matched the scenario keywords/MITRE id in the window; absence means no evidence was recorded — not proof the attack occurred or failed."}

def run_playbook(db, actor, playbook_id, incident_id="", approved=False):
    pb = next((p for p in PLAYBOOKS if p["id"] == playbook_id), None)
    if not pb: raise ValueError("unknown playbook")
    if pb["sensitive"] and not approved:
        raise ValueError("sensitive playbook requires approved=true (human approval); even then this build only records a recommendation — it does not isolate any host")
    actions = []
    for act in pb["actions"]:
        if act == "ioc_enrich":
            n = db.q("SELECT COUNT(*) c FROM threat_indicators")[0]["c"]
            actions.append({"action": act, "detail": f"{n} local indicator(s) available for enrichment"})
        elif act == "create_alert":
            aid = new_id()
            db.x("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",
                 (aid, f"Playbook {pb['id']} executed", "info", f"Incident ref: {incident_id or '-'}", "", "open", now()))
            actions.append({"action": act, "alert_id": aid})
        elif act == "hash_uploads":
            rows = db.q("SELECT id,sha256 FROM uploads ORDER BY created_at DESC LIMIT 20")
            actions.append({"action": act, "uploads_considered": len(rows)})
        elif act == "create_recommendation":
            aid = new_id()
            db.x("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)",
                 (aid, "RECOMMENDATION (manual): isolate host", "high",
                  "Human operator must isolate via their EDR/firewall tooling. CyberSentinel recorded this recommendation only.", "", "open", now()))
            actions.append({"action": act, "alert_id": aid, "executed_on_host": False})
        elif act == "audit":
            actions.append({"action": act, "detail": "recorded in audit log"})
    db.x("INSERT INTO playbook_runs VALUES (?,?,?,?,?,?)",
         (new_id(), playbook_id, incident_id, json.dumps(actions)[:4000], actor if approved else "", now()))
    db.audit(actor, "playbook.run", playbook_id)
    return {"playbook": pb, "actions": actions, "approved": approved}

def honeypot_config(kind, name="phantom-ssh-01"):
    if kind == "ssh":
        return (f"# Generated CyberSentinel honeypot config (OpenCanary ssh module sketch)\n"
                f"# Deploy ONLY on an isolated segment with egress denied; review before use.\n"
                f"SSH:\n  enabled: true\n  bindaddr: 0.0.0.0\n  bindport: 2222\n"
                f"  log_passwords: true\n  keep_alive_timeout: 600\n")
    if kind == "http":
        return (f"# Generated CyberSentinel honeypot config (OpenCanary http sketch)\n"
                f"# Deploy ONLY on an isolated segment with egress denied; review before use.\n"
                f"HTTP:\n  enabled: true\n  bindaddr: 0.0.0.0\n  bindport: 8080\n"
                f"  log_true_and_false: true\n")
    raise ValueError("unsupported honeypot kind (ssh|http)")
