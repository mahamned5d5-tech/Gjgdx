"""Evidence-grounded copilot: deterministic explanations + TF-IDF retrieval over a
bundled knowledge base. No generative LLM is configured, so nothing is invented:
answers separate (a) verified evidence (findings/events) from (b) hypotheses."""
import json, math, os, re, urllib.request, urllib.error
from collections import Counter

KNOWLEDGE = {
 "sql injection": "SQL injection (CWE-89) occurs when attacker input is concatenated into SQL. Fix with parameterized queries/prepared statements, least-privilege DB accounts, and input validation. Verify with code review + authorized tests against synthetic data.",
 "xss": "Cross-site scripting (CWE-79) needs context-aware output encoding; prefer textContent, avoid innerHTML with untrusted data, sanitize HTML with a maintained library, and deploy a CSP as defense-in-depth.",
 "command injection": "Command injection (CWE-78): avoid shells entirely; use argument arrays, allowlists, and least privilege. Never build OS commands by string concatenation.",
 "secret": "Hardcoded secrets (CWE-798) must be treated as compromised: rotate them, purge from git history, and load from a vault/environment at runtime.",
 "tls": "Require TLS 1.2+ (prefer 1.3), valid certificates, HSTS on HTTPS, and Secure/HttpOnly/SameSite cookies. Disable old protocols and weak ciphers.",
 "cors": "CORS must allowlist trusted origins. '*' with credentials is unsafe (CWE-942). Match Access-Control-Allow-Origin to specific origins per environment.",
 "ssrf": "SSRF (CWE-918): validate and allowlist outbound URLs/hosts, block metadata/link-local ranges, and enforce egress controls.",
 "broken access control": "Broken access control (OWASP A01/CWE-862,863,284): enforce server-side authorization on every object/function, deny by default, and test with two test accounts.",
 "authentication": "Use MFA, Argon2/bcrypt password hashing, rate-limiting/lockout, short-lived tokens, and secure session cookies. Never roll your own crypto.",
 "path traversal": "Path traversal (CWE-22): canonicalize user-supplied paths, enforce a base-directory prefix check, and use allowlisted file ids instead of raw paths.",
 "deserialization": "Insecure deserialization (CWE-502): never unpickle/load untrusted serialized objects; use safe loaders and schema-validated JSON.",
 "mitre": "MITRE ATT&CK maps findings to tactics/techniques (e.g. T1190 Exploit Public-Facing Application, T1552 Unsecured Credentials) purely for reporting context; a mapping is not evidence of exploitation.",
}

def llm_config():
    base = os.environ.get("CS_LLM_BASE_URL", "").rstrip("/")
    model = os.environ.get("CS_LLM_MODEL", "")
    provider = os.environ.get("CS_LLM_PROVIDER", "openai-compatible").lower()
    if not base or not model: return None
    return {"provider": provider, "base_url": base, "model": model,
            "api_key": os.environ.get("CS_LLM_API_KEY", "")}

def try_llm(question, evidence_text, cfg=None):
    """Call a configured LLM with evidence-only context. Returns (text, error)."""
    cfg = cfg or llm_config()
    if not cfg: return None, "no LLM provider configured (set CS_LLM_BASE_URL and CS_LLM_MODEL)"
    prompt = ("You are a security copilot. Answer ONLY from the evidence below; "
              "clearly separate verified evidence from hypotheses. If evidence is insufficient, say so.\n\n"
              f"EVIDENCE:\n{evidence_text}\n\nQUESTION: {question}")
    try:
        if cfg["provider"] == "ollama":
            req = urllib.request.Request(cfg["base_url"] + "/api/generate",
                data=json.dumps({"model": cfg["model"], "prompt": prompt, "stream": False}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read()).get("response", ""), None
        req = urllib.request.Request(cfg["base_url"] + "/chat/completions",
            data=json.dumps({"model": cfg["model"], "messages": [{"role": "user", "content": prompt}]}).encode(),
            headers={"Content-Type": "application/json",
                     **({"Authorization": "Bearer " + cfg["api_key"]} if cfg["api_key"] else {})}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read())
            return data["choices"][0]["message"]["content"], None
    except Exception as e:
        return None, f"LLM call failed: {e}"

def _tokens(s): return re.findall(r"[a-z0-9]+", s.lower())
def _tfidf(query, docs):
    """docs: dict title->text. Returns ranked titles."""
    qt = set(_tokens(query)); scored = []
    for title, text in docs.items():
        dt = Counter(_tokens(text + " " + title))
        score = sum(dt.get(t,0) for t in qt)
        scored.append((score, title))
    return [t for s,t in sorted(scored, reverse=True) if s>0]

def answer(db, question, scan_id=""):
    q = (question or "").strip()
    low = q.lower()
    if scan_id:
        findings = db.q("SELECT * FROM findings WHERE scan_id=? ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END LIMIT 50", (scan_id,))
    else:
        findings = db.q("SELECT * FROM findings ORDER BY created_at DESC LIMIT 50")
    matched = [f for f in findings if any(t in (f["title"]+" "+f["description"]+" "+f["category"]).lower() for t in _tokens(low) if len(t)>3)]
    # IOC lookup
    iocs = []
    for kind in ("ip","domain","hash","url"):
        for row in db.q("SELECT * FROM threat_indicators WHERE kind=?", (kind,)):
            if row["value"].lower() in low: iocs.append(row)
    kb_hits = _tfidf(q, KNOWLEDGE)
    parts = []
    if matched:
        parts.append("Verified evidence (stored findings):")
        for f in matched[:10]:
            ev = f" | evidence: {f['evidence']}" if f.get("evidence") else ""
            loc = f" | {f['file_path']}:{f['line']}" if f.get("file_path") else ""
            parts.append(f"- [{f['severity']}] {f['title']}{loc}{ev} Remediation: {f.get('remediation') or 'see finding'}")
    else:
        parts.append("Verified evidence: no stored finding matched the question terms (searched findings" + (f" for scan {scan_id}." if scan_id else ".") + ")")
    if iocs:
        parts.append("Threat-intelligence matches (local store): " + "; ".join(f"{i['kind']}={i['value']} ({i.get('source','')})" for i in iocs))
    if kb_hits:
        parts.append("Knowledge base (retrieval, not a scan result):")
        for t in kb_hits[:3]: parts.append(f"- {t.title()}: {KNOWLEDGE[t]}")
    parts.append("Hypotheses: none asserted. A finding pattern is not proof of exploitation; validate in an authorized lab with synthetic data.")
    evidence_text = "\n".join(parts)
    cfg = llm_config()
    mode = "retrieval-only (no LLM provider configured)"
    if cfg:
        text, err = try_llm(q, evidence_text, cfg)
        if text:
            parts.append(f"LLM synthesis ({cfg['provider']}/{cfg['model']}, grounded on the evidence above):\n{text}")
            mode = f"llm+evidence ({cfg['provider']})"
        else:
            parts.append(f"LLM synthesis unavailable: {err}. Deterministic evidence above is complete.")
            mode = "retrieval-only (LLM configured but failed)"
    parts.append(f"Mode: {mode}.")
    return {"answer": "\n".join(parts), "matched_findings": len(matched), "mode": mode,
            "sources": [f["id"] for f in matched[:10]], "kb": kb_hits[:3]}
