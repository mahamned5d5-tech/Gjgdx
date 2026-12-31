"""Cloud/SaaS configuration assessment from uploaded JSON exports.

Static review of configuration you provide (e.g. an AWS/Azure/GCP export).
No cloud API is called with stored credentials in this build; live read-only
connectors are a roadmap item behind the integrations registry (which stores
metadata only — never tokens).
"""
import json, re
from .scanners import _finding

SENSITIVE = ("22", "3389", "3306", "5432", "6379", "27017", "9200", "1433")

def _walk(node, path, hits):
    if isinstance(node, dict):
        keys = {k.lower(): v for k, v in node.items()}
        # IAM-style statements
        actions = keys.get("action")
        effect = str(keys.get("effect", ""))
        resource = keys.get("resource")
        def _flat(x):
            return x if isinstance(x, list) else [x]
        wild_action = any(str(a).strip() in ("*", "*:*") or str(a).endswith(":*") for a in _flat(actions)) if actions is not None else False
        wild_resource = any(str(r).strip() == "*" for r in _flat(resource)) if resource is not None else False
        if effect.lower() == "allow" and wild_action and wild_resource:
            hits.append(("Wildcard admin policy (Action * on Resource *)", "critical",
                         "Allow statement grants every action on every resource.", str(actions)[:200],
                         "Scope policies to specific actions/resources (least privilege)."))
        elif effect.lower() == "allow" and wild_action:
            hits.append(("Wildcard action in policy", "high", "Policy allows `service:*`/`*` actions.",
                         str(actions)[:200], "Replace wildcard actions with the specific actions required."))
        for k, v in keys.items():
            if k in ("cidr", "cidrip", "source_range", "allowedindestinations") and str(v) in ("0.0.0.0/0", "::/0"):
                hits.append(("Open to the internet (0.0.0.0/0)", "high", f"{k}=0.0.0.0/0 found in configuration.",
                             str(v), "Restrict source ranges to known networks."))
            if k in ("blockpublicaccess", "block_public_access") and v in (False, "false", "False"):
                hits.append(("Public access not blocked", "medium", "BlockPublicAccess is disabled.", str(v),
                             "Enable block-public-access at account/bucket level."))
            if "encrypted" in k and v in (False, "false", "False") and "encrypt" in k:
                hits.append(("Encryption appears disabled", "medium", f"{k}=false.", f"{k}={v}",
                             "Enable encryption at rest for storage/databases."))
            _walk(v, path + "/" + k, hits)
    elif isinstance(node, list):
        for i, v in enumerate(node): _walk(v, f"{path}[{i}]", hits)
    elif isinstance(node, str):
        if re.search(r'(?i)"?(from_port|to_port|destination_port)"?\s*[:=]\s*(22|3389|3306|5432)\b', path):
            hits.append(("Sensitive port in security rule (review source range)", "medium",
                         "Sensitive port referenced; confirm it is not open to 0.0.0.0/0.", node[:200],
                         "Restrict sensitive ports by source and use bastions/VPN."))
        if ":" not in path and node in SENSITIVE:
            pass

def scan_cloud_config(path):
    with open(path, encoding="utf-8", errors="ignore") as fh: raw = fh.read()
    try:
        data = json.loads(raw)
    except Exception:
        return [_finding("Cloud config is not valid JSON", "low", "Cloud",
            "Only JSON exports are analysed in this build; YAML/Terraform plan review is a roadmap item.",
            raw[:200], path, None, "", "", "", None, "Export the configuration as JSON (e.g. aws cli --output json).")]
    hits = []
    _walk(data, "", hits)
    out = [_finding(t, s, "Cloud", d, ev, path, None, "CWE-276" if "Wildcard" in t else "CWE-1327", "", "", None, r)
           for (t, s, d, ev, r) in hits]
    text = raw.lower()
    provider = "AWS" if '"arn:' in text or "amazonaws" in text else ("Azure" if "azure" in text else ("GCP" if "google" in text else "unknown"))
    out.append(_finding(f"Cloud configuration provider hint: {provider}", "info", "Cloud",
        "Heuristic provider hint from the export content (confirm manually).", provider, path, None, "", "", "", None, ""))
    if "mfadevice" not in text and "mfa" not in text:
        out.append(_finding("No MFA evidence in export (review)", "low", "Cloud",
            "Export contains no MFA-related fields; human/IAM users may lack MFA.",
            "", path, None, "CWE-308", "", "", None, "Enforce MFA for human users; review the export scope."))
    # secret-like strings (values redacted in evidence)
    for m in re.finditer(r'(?i)(secret[_-]?access[_-]?key|api[_-]?key|access[_-]?token|password)\s*["\']?\s*[:=]\s*["\'][^"\']{8,}["\']', raw):
        out.append(_finding("Possible secret in cloud export", "high", "Cloud",
            "Credential-like value found in the export (redacted). Treat as exposed and rotate.",
            m.group(1) + " = [redacted]", path, None, "CWE-798", "", "T1552", None,
            "Rotate the secret; store in a vault; re-export without secrets."))
    if not hits:
        out.insert(0, _finding("No high-confidence cloud misconfigurations matched", "info", "Cloud",
            "Heuristic checks found no wildcard/open/encryption issues; this is not a full CSPM audit.",
            "", path, None, "", "", "", None, "Run provider-native CSPM (e.g. AWS Config/Prowler) for depth."))
    return out
