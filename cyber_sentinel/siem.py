"""Small, explainable SIEM: normalization + deterministic detection rules."""
import json
from .db import new_id, now

SUSPICIOUS_PROCS = ("mimikatz","sekurlsa","psexec","rundll32","certutil","bitsadmin","nmap","masscan","sqlmap")
RULES = [
 ("Brute-force / credential guessing burst", "high",
  lambda e, db: e["event_type"] in ("auth_failed","failed_logon")
    and db.q("SELECT COUNT(*) c FROM security_events WHERE event_type IN ('auth_failed','failed_logon') AND created_at>? AND host=?",
             (now()-600, e["host"]))[0]["c"] >= 5,
  ">=5 failed logons for the same host within 10 minutes (counted in stored events, including this one)."),
 ("Suspicious process name observed", "high",
  lambda e, db: any(p in (e["message"]+" "+json.dumps(e.get("fields") or {})).lower() for p in SUSPICIOUS_PROCS),
  "Event references a known dual-use/suspicious tool name."),
 ("PowerShell encoded command", "medium",
  lambda e, db: "powershell" in (e["message"]+" "+json.dumps(e.get("fields") or {})).lower()
    and ("-enc" in (e["message"]+" "+json.dumps(e.get("fields") or {})).lower() or "encodedcommand" in (e["message"]+" "+json.dumps(e.get("fields") or {})).lower()),
  "PowerShell with an encoded command flag."),
]

def ingest(db, actor, event):
    ev_id = new_id()
    fields = event.get("fields") or {}
    db.x("INSERT INTO security_events VALUES (?,?,?,?,?,?,?,?,?)",
         (ev_id, event.get("source","api")[:80], event.get("event_type","unknown")[:80],
          event.get("severity","info")[:20], event.get("host","")[:200], event.get("message","")[:2000],
          json.dumps(fields)[:4000], actor, now()))
    created = []
    norm = {"event_type": event.get("event_type","unknown"), "host": event.get("host",""),
            "message": event.get("message",""), "fields": fields}
    for title, sev, fn, why in RULES:
        try:
            if fn(norm, db):
                aid = new_id()
                db.x("INSERT INTO alerts VALUES (?,?,?,?,?,?,?)", (aid, title, sev, why, ev_id, "open", now()))
                db.x("INSERT INTO incidents VALUES (?,?,?,?,?,?)", (new_id(), title, sev, "open", aid, now()))
                created.append({"alert_id": aid, "title": title, "severity": sev, "reason": why})
        except Exception:
            pass
    return ev_id, created
