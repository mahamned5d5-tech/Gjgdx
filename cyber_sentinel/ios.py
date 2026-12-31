"""iOS IPA static inspection (pure stdlib).

Parses Payload/*.app/Info.plist (XML or binary via plistlib), looks for
embedded.mobileprovision strings, URL schemes, ATS settings, frameworks and
the main executable. Static only — dynamic analysis requires a device/lab
and is never claimed from this function.
"""
import io, plistlib, re, zipfile
from .scanners import _finding, sha256_file

def _load_plist(data):
    try: return plistlib.loads(data)
    except Exception: return None

def scan_ipa(path):
    out = [_finding("IPA static fingerprint", "info", "iOS",
        f"SHA-256 {sha256_file(path)}. Static inspection only; no dynamic analysis was performed.",
        "", path, None, "", "", "", None, "Use a lab device + MobSF-type tooling for runtime tests.")]
    if not zipfile.is_zipfile(path):
        out.append(_finding("Invalid IPA (not a ZIP container)", "medium", "iOS",
            "IPA files are ZIP archives; this file could not be read as one.", "", path, None, "", "", "", None,
            "Verify the file is a genuine .ipa package."))
        return out
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        plists = [n for n in names if n.endswith(".app/Info.plist")]
        if not plists:
            out.append(_finding("No Info.plist found in IPA", "medium", "iOS",
                "Payload/*.app/Info.plist missing; package structure is unusual.", "", path, None, "", "", "", None,
                "Confirm the IPA was exported correctly (decrypted app for static review)."))
            return out
        for pname in plists:
            try: info = _load_plist(z.read(pname)) or {}
            except Exception: info = {}
            ats = info.get("NSAppTransportSecurity") or {}
            if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads"):
                out.append(_finding("ATS allows arbitrary loads (cleartext HTTP)", "high", "iOS",
                    "NSAllowsArbitraryLoads is true; the app may use unencrypted HTTP.",
                    "NSAllowsArbitraryLoads=true", pname, None, "CWE-319", "OWASP MASVS", "", None,
                    "Disable arbitrary loads; add per-domain exceptions only where required."))
            schemes = []
            for ut in info.get("CFBundleURLTypes") or []:
                if isinstance(ut, dict): schemes += [str(s) for s in (ut.get("CFBundleURLSchemes") or [])]
            if schemes:
                out.append(_finding("Custom URL schemes registered", "low", "iOS",
                    "URL schemes expand the app's attack surface (other apps can invoke them).",
                    ", ".join(schemes[:10]), pname, None, "CWE-200", "OWASP MASVS", "", None,
                    "Validate all input arriving via URL schemes; prefer universal links."))
            for key in ("NSCameraUsageDescription", "NSLocationWhenInUseUsageDescription",
                        "NSMicrophoneUsageDescription", "NSContactsUsageDescription"):
                if info.get(key):
                    out.append(_finding(f"Sensitive capability declared: {key}", "info", "iOS",
                        "Privacy-sensitive API declared in Info.plist.", key, pname, None, "CWE-359", "OWASP MASVS", "", None,
                        "Ensure the usage string matches actual behaviour (App Store review)."))
            exe = info.get("CFBundleExecutable")
            app_prefix = pname.rsplit("/", 1)[0] + "/"
            if exe:
                entry = app_prefix + str(exe)
                if entry in names:
                    blob = z.read(entry)[:4]
                    out.append(_finding("Main executable present (Mach-O static metadata only)", "info", "iOS",
                        f"Magic bytes {blob.hex()}. Binary analysis needs Mach-O tooling in a lab.", entry, pname, None, "", "", "", None, ""))
                else:
                    out.append(_finding("Configured executable missing from bundle", "low", "iOS",
                        "CFBundleExecutable entry not found in the IPA.", str(exe), pname, None, "", "", "", None, "Verify package integrity."))
            frameworks = [n for n in names if n.startswith(app_prefix + "Frameworks/") and n.endswith(".framework/")]
            if frameworks:
                out.append(_finding(f"Embedded frameworks present ({len(frameworks)})", "info", "iOS",
                    "Third-party frameworks should be inventoried in the SBOM.", frameworks[0], pname, None, "", "", "", None, ""))
            provs = [n for n in names if n.endswith("embedded.mobileprovision")]
            for prov in provs:
                try: txt = z.read(prov).decode("utf-8", "ignore")
                except Exception: txt = ""
                if "get-task-allow" in txt and re.search(r"get-task-allow[^<]*<true\s*/>|get-task-allow\s*</key>\s*<true/>", txt, re.S):
                    out.append(_finding("Provisioning profile allows get-task-allow", "medium", "iOS",
                        "Debug/task-allow entitlements in a production profile weaken protections.",
                        "get-task-allow=true", prov, None, "CWE-489", "OWASP MASVS", "", None,
                        "Use release provisioning profiles without task-allow for distribution."))
                m = re.search(r"application-identifier[^<]*<string>([^<]+)</string>", txt, re.S)
                if m:
                    out.append(_finding("Provisioning application-identifier", "info", "iOS",
                        "Bundle id from embedded.mobileprovision.", m.group(1)[:80], prov, None, "", "", "", None, ""))
            # embedded secrets in plist text
            raw = z.read(pname)
            txt = raw.decode("utf-8", "ignore")
            if re.search(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*[^\s<]{8,}", txt):
                out.append(_finding("Possible secret/config value in Info.plist", "medium", "iOS",
                    "Credential-like key/value in plist (review manually).", "plist key match", pname, None,
                    "CWE-798", "OWASP MASVS", "T1552", None, "Move secrets off-device; use short-lived tokens."))
    return out
