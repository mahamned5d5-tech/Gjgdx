"""SBOM (CycloneDX-json-shaped) generation + license-file detection.

License detection is by distinctive license-text markers only; it never
guesses a project's license from its name. Copyleft findings are review
prompts, not legal advice.
"""
import os, re
from .scanners import _finding

LICENSE_MARKERS = [
 ("AGPL-3.0", r"GNU AFFERO GENERAL PUBLIC LICENSE"),
 ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"),
 ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
 ("LGPL", r"GNU LESSER GENERAL PUBLIC LICENSE|GNU LIBRARY GENERAL PUBLIC LICENSE"),
 ("Apache-2.0", r"Apache License\s+Version 2\.0"),
 ("MIT", r"MIT License|Permission is hereby granted, free of charge"),
 ("BSD-3-Clause", r"Redistribution and use in source and binary forms"),
 ("MPL-2.0", r"Mozilla Public License\s+Version 2\.0"),
]
COPYLEFT = {"AGPL-3.0", "GPL-3.0", "GPL-2.0", "LGPL"}

def detect_license(text):
    for spdx, pat in LICENSE_MARKERS:
        if re.search(pat, text, re.I): return spdx
    return None

def scan_license_files(file_paths):
    """Returns (findings, {path: spdx})."""
    findings, found = [], {}
    saw_license_file = False
    for path in file_paths:
        name = os.path.basename(path).upper()
        if not (name.startswith("LICENSE") or name.startswith("LICENCE") or name == "COPYING"):
            continue
        saw_license_file = True
        try:
            if os.path.getsize(path) > 500_000: continue
            with open(path, encoding="utf-8", errors="ignore") as fh: text = fh.read()
        except OSError:
            continue
        spdx = detect_license(text)
        if spdx:
            found[path] = spdx
            if spdx in COPYLEFT:
                findings.append(_finding(f"Copyleft license detected: {spdx}", "medium", "License",
                    "Copyleft license text found. Review distribution obligations with legal counsel; this is not legal advice.",
                    spdx, path, None, "CWE-1104", "", "", None,
                    "Confirm license obligations before distributing derived works."))
            else:
                findings.append(_finding(f"License detected: {spdx}", "info", "License",
                    "License identified by its standard text markers.", spdx, path, None, "", "", "", None, ""))
        else:
            findings.append(_finding("Unrecognized license file", "low", "License",
                "LICENSE-like file present but no standard marker matched.", name, path, None, "", "", "", None,
                "Identify the license manually and record its SPDX id in the SBOM."))
    if not saw_license_file:
        findings.append(_finding("No LICENSE file found in analysed tree", "info", "License",
            "No LICENSE/LICENCE/COPYING file was present in the uploaded tree.", "", "", None, "", "", "", None,
            "Add the applicable license text; downstream users need it."))
    return findings, found

def build_sbom(deps, licenses=None):
    """deps: iterable of (name, version, file) or dicts with name/version."""
    lic = licenses or {}
    comps = []
    for d in deps:
        if isinstance(d, dict): name, ver = d.get("name",""), d.get("version","")
        else: name, ver = d[0], d[1]
        c = {"type": "library", "name": str(name), "bom-ref": f"{name}@{ver}"}
        if ver: c["version"] = str(ver)
        comps.append(c)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"tool": {"name": "CyberSentinel", "vendor": "PROJECT PHANTOM SENTINEL"},
                         "licenses": [{"license": {"id": v}} for v in sorted(set(lic.values()))]},
            "components": comps}
