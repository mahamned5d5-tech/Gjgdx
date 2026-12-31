"""Minimal YARA-subset evaluator (fallback when the `yara` binary is absent).

Supported subset (documented honestly): rules with `strings:` entries of the
form `$id = "literal" [nocase]` or `$id = /regex/flags`, a `condition:` using
`any of them`, `all of them`, `N of them`, `$id`, `not $id`, and parenthesised
`any/all of ($a, $b)`. No modules, no external files, no integer/offset terms.
This is a heuristic indicator engine, not a full YARA implementation.
"""
import re

def _parse_strings(section):
    out = {}
    for m in re.finditer(r'(\$\w+)\s*=\s*("(?:[^"\\]|\\.)*"|/(?:[^/\\]|\\.)*/[a-z]*)(?:\s+(?:nocase|ascii|wide|fullword))*', section):
        sid, raw, tail = m.group(1), m.group(2), m.group(0)
        nocase = "nocase" in tail
        if raw.startswith('"'):
            val = raw[1:-1].encode().decode("unicode_escape", "ignore")
            out[sid] = ("lit", val.encode(), nocase)
        else:
            body, flags = raw[1:].rsplit("/", 1)
            fl = re.I if ("i" in flags or nocase) else 0
            out[sid] = ("regex", re.compile(body, fl), False)
    return out

def parse_rules(rules_text):
    rules = []
    for m in re.finditer(r'rule\s+(\w+)\s*\{(.*?)\}', rules_text, re.S):
        name, body = m.group(1), m.group(2)
        sm = re.search(r'strings\s*:(.*?)(?:condition\s*:|$)', body, re.S)
        cm = re.search(r'condition\s*:(.*)$', body, re.S)
        if not sm or not cm: continue
        strings = _parse_strings(sm.group(1))
        meta = {}
        mm = re.search(r'meta\s*:(.*?)(?:strings\s*:|$)', body, re.S)
        if mm:
            for km in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', mm.group(1)): meta[km.group(1)] = km.group(2)
        rules.append({"name": name, "strings": strings, "condition": cm.group(1).strip().strip(), "meta": meta})
    return rules

def _match_one(spec, data):
    kind, val, nocase = spec
    if kind == "lit":
        if nocase: return val.lower() in data.lower()
        return val in data
    return val.search(data.decode("utf-8", "ignore")) is not None

def _eval(cond, hits):
    cond = cond.strip().rstrip("}").strip()
    def ids_in(s): return re.findall(r'\$\w+', s)
    if re.fullmatch(r'any of them', cond, re.I): return any(hits.values())
    if re.fullmatch(r'all of them', cond, re.I): return bool(hits) and all(hits.values())
    m = re.fullmatch(r'(\d+) of them', cond, re.I)
    if m: return sum(hits.values()) >= int(m.group(1))
    m = re.fullmatch(r'(any|all) of\s*\(([^)]*)\)', cond, re.I)
    if m:
        vals = [hits.get(i, False) for i in ids_in(m.group(2))]
        return any(vals) if m.group(1).lower() == "any" else (bool(vals) and all(vals))
    m = re.fullmatch(r'not\s+(\$\w+)', cond, re.I)
    if m: return not hits.get(m.group(1), False)
    m = re.fullmatch(r'(\$\w+)', cond)
    if m: return hits.get(m.group(1), False)
    # default: treat any explicit $-term mention as OR of those terms
    ids = ids_in(cond)
    return any(hits.get(i, False) for i in ids) if ids else False

def evaluate(data, rules_text):
    if isinstance(data, str): data = data.encode()
    results = []
    for rule in parse_rules(rules_text):
        hits = {sid: _match_one(spec, data) for sid, spec in rule["strings"].items()}
        if _eval(rule["condition"], hits):
            results.append({"rule": rule["name"], "meta": rule["meta"],
                            "matched_strings": [s for s, h in hits.items() if h]})
    return results

BUILTIN_RULES = r'''
rule mimikatz_indicators { meta: severity = "high"
 strings: $a = "sekurlsa" nocase $b = "mimikatz" nocase $c = "lsas" nocase
 condition: 2 of them }
rule suspicious_process_injection { meta: severity = "medium"
 strings: $a = "VirtualAlloc" $b = "WriteProcessMemory" $c = "CreateRemoteThread" $d = "NtUnmapViewOfSection"
 condition: 2 of them }
rule powershell_encoded { meta: severity = "medium"
 strings: $a = "-EncodedCommand" nocase $b = "FromBase64String" $c = "IEX" nocase
 condition: any of them }
'''
