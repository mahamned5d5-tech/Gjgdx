"""Real, passive-first scanners. Uploaded files are never executed.

External tools (semgrep/gitleaks/trivy) are used only if already installed and
only via argument lists (no shell). Every finding carries file/line evidence
where the source allows it. Bundled CVE advisories are a small, dated snapshot
-- re-verify with an upstream feed (OSV/NVD) before relying on them.
"""
import io, json, math, os, re, shutil, socket, ssl, subprocess, tarfile, urllib.request, urllib.error, zipfile
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256

SOURCE_EXTS = {".c",".h",".cpp",".cc",".cxx",".hpp",".cs",".java",".kt",".swift",".py",".js",".ts",".tsx",".jsx",
 ".php",".go",".rs",".dart",".rb",".sql",".sh",".bash",".ps1",".html",".vue",".scala",".pl",".lua",".m",".vue"}
MAX_TEXT_FILE = 2_000_000

def sha256_bytes(b): return sha256(b).hexdigest()
def sha256_file(p):
    h = sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(1<<20), b""): h.update(chunk)
    return h.hexdigest()

def entropy(b):
    if not b: return 0.0
    c = Counter(b); n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def strings(b, minlen=4):
    return re.findall(rb"[\x20-\x7e]{%d,}" % minlen, b)

def detect_kind(name, head=b""):
    n = name.lower()
    if n.endswith((".zip",".tar",".tar.gz",".tgz",".tar.bz2",".tar.xz")): return "archive"
    if n.endswith((".apk",".aab")): return "android_app"
    if n.endswith((".ipa",)): return "ios_app"
    if n.endswith((".exe",".dll",".msi")) or head[:2]==b"MZ": return "windows_binary"
    if n.endswith((".elf",".so")) or head[:4]==b"\x7fELF": return "linux_binary"
    if n.endswith((".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",".docm",".xlsm")): return "document"
    if n.endswith((".png",".jpg",".jpeg",".webp",".svg",".gif")): return "image"
    if n.endswith((".json",".yaml",".yml",".xml")) and ("openapi" in n or "swagger" in n): return "api_spec"
    if os.path.splitext(n)[1] in SOURCE_EXTS or n in ("dockerfile",): return "source"
    return "unknown"

def _safe_join(dest, member):
    target = os.path.realpath(os.path.join(dest, member))
    root = os.path.realpath(dest)
    if target != root and not target.startswith(root + os.sep):
        raise ValueError(f"unsafe archive member path: {member}")
    return target

def safe_extract(archive_path, dest, max_files=5000, max_total=200_000_000):
    """Extract zip/tar with traversal, symlink and size-bomb guards. Returns file paths."""
    os.makedirs(dest, exist_ok=True)
    out, total = [], 0
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as z:
            infos = z.infolist()
            if len(infos) > max_files: raise ValueError("archive has too many files")
            for info in infos:
                if info.is_dir(): continue
                if oct(info.external_attr >> 16)[-3:] in ("777",) and info.create_system == 3:
                    pass  # permissions are not applied; we extract as plain files
                target = _safe_join(dest, info.filename)
                total += info.file_size
                if total > max_total: raise ValueError("archive expanded size exceeds limit")
                if info.file_size > 100_000_000: raise ValueError("archive member too large")
                os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
                with z.open(info) as src, open(target,"wb") as dst:
                    shutil.copyfileobj(src, dst, 1<<20)
                out.append(target)
    elif tarfile.is_tarfile(archive_path):
        with tarfile.open(archive_path) as t:
            members = t.getmembers()
            if len(members) > max_files: raise ValueError("archive has too many files")
            for m in members:
                if m.islnk() or m.issym(): raise ValueError(f"archive links not allowed: {m.name}")
                if not m.isfile(): continue
                target = _safe_join(dest, m.name)
                total += m.size
                if total > max_total: raise ValueError("archive expanded size exceeds limit")
                os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
                f = t.extractfile(m)
                if f is None: continue
                with open(target,"wb") as dst: shutil.copyfileobj(f, dst, 1<<20)
                out.append(target)
    else:
        raise ValueError("unsupported archive format")
    return out

# --- SAST rules: (id, regex, severity, cwe, owasp, mitre, remediation) ---
RULES = [
 ("SQL Injection pattern", r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(\+|%s|\.format\(|f['\"]|templates?\.|\$\{)", "high","CWE-89","OWASP Top10 A03:2021","T1190","Use parameterized queries/prepared statements; never concatenate input into SQL."),
 ("Possible SQL injection (execute with concatenation/format)", r"(?i)(execute|query|executemany)\s*\([^)]*(\+|\.format\(|%|f['\"])", "high","CWE-89","OWASP Top10 A03:2021","T1190","Use parameterized queries/prepared statements."),
 ("XSS sink (innerHTML/document.write)", r"(innerHTML\s*=|document\.write\s*\(|outerHTML\s*=)", "high","CWE-79","OWASP Top10 A03:2021","T1190","Encode output for its context; prefer textContent and a trusted sanitizer for HTML."),
 ("Reflected input echo ($_GET/$_POST/$_REQUEST)", r"echo\s+\$_(GET|POST|REQUEST|COOKIE)", "high","CWE-79","OWASP Top10 A03:2021","T1190","Encode/validate reflected input before output."),
 ("Command execution (os.system/subprocess shell=True/popen)", r"(os\.system\s*\(|os\.popen\s*\(|shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\()", "high","CWE-78","OWASP Top10 A03:2021","T1203","Avoid shell; use argument arrays and allowlists for commands."),
 ("Shell metacharacter execution ($ var in exec/backticks)", r"(\bexec\s*\(|\bpassthru\s*\(|\bshell_exec\s*\()[^\n]*\$", "high","CWE-78","OWASP Top10 A03:2021","T1203","Avoid shell; validate input and use argument arrays."),
 ("Path traversal pattern (file open with request/input/concat)", r"(open\s*\(|send_file\s*\(|readFile\s*\(|File\s*\()[^\n]*(request\.|req\.|input\(|argv|\$_|\+)", "medium","CWE-22","OWASP Top10 A01:2021","T1005","Canonicalize paths and enforce an allowlisted base directory."),
 ("Insecure deserialization", r"(pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Safe)|ObjectInputStream|unserialize\s*\(|Marshal\.load)", "high","CWE-502","OWASP Top10 A08:2021","T1203","Use safe loaders (e.g. yaml.safe_load) and signed/typed serialization."),
 ("Weak hash (MD5/SHA1)", r"\b(md5|sha1)\s*\(", "medium","CWE-327","OWASP:Crypto Failures","T1552","Use SHA-256+ for integrity; Argon2/bcrypt/scrypt for passwords."),
 ("Weak encryption (DES/ECB)", r"(DES|xorCipher|Cipher\.getInstance\(\"[^\"]*(ECB|DES))", "high","CWE-327","OWASP:Crypto Failures","T1556","Use AEAD (AES-GCM/ChaCha20-Poly1305) with managed keys."),
 ("Insecure randomness for security token/password", r"(Math\.random\s*\(|random\.random\s*\(|rand\s*\(\s*\))", "low","CWE-338","OWASP:Crypto Failures","T1556","Use a CSPRNG (secrets/os.urandom/SecureRandom) for tokens."),
 ("TLS verification disabled", r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|set_hostname\(False\)|CERT_NONE)", "high","CWE-295","OWASP:Crypto Failures","T1557","Enable certificate verification; pin or fix the trust store if needed."),
 ("Debug mode enabled", r"^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True", "medium","CWE-489","OWASP:Crypto Failures","T1594","Disable debug mode outside local development."),
 ("Hardcoded secret assignment", r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|client_secret)\b\s*[:=]\s*['\"][^'\"]{4,}['\"]", "high","CWE-798","OWASP Top10 A07:2021","T1552","Move secrets to a vault/env vars; rotate the exposed value."),
]
SECRET_PATTERNS = [
 ("AWS access key id", r"AKIA[0-9A-Z]{16}", "critical"),
 ("Private key block", r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "critical"),
 ("Generic bearer/token literal", r"(?i)(bearer|token)\s*[:=]\s*['\"][A-Za-z0-9_\-\.=]{12,}['\"]", "high"),
 ("Password in URL", r"(?i)[a-z][a-z0-9+.-]*://[^/\s:]+:[^/\s@]+@", "high"),
]
PLACEHOLDERS = ("changeme","example","your_","placeholder","xxxx","<","todo","redacted")

def _finding(title, sev, cat, desc, evidence, path="", line=None, cwe="", owasp="", mitre="", cvss=None, rem=""):
    return {"title":title,"severity":sev,"category":cat,"description":desc,"evidence":evidence,
            "file_path":path,"line":line,"cwe":cwe,"owasp":owasp,"mitre":mitre,"cvss":cvss,"remediation":rem}

def scan_text_rules(root_files):
    findings = []
    for path in root_files:
        name = os.path.basename(path)
        ext = os.path.splitext(path)[1].lower()
        is_docker = name.lower() == "dockerfile"
        if ext not in SOURCE_EXTS and not is_docker and name not in ("Dockerfile",):
            continue
        try:
            if os.path.getsize(path) > MAX_TEXT_FILE: continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        rel = path
        for i, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if any(p in low for p in PLACEHOLDERS) and ext != ".md":
                # still scan for non-secret rules; secret rule below skips placeholders
                pass
            for title, pat, sev, cwe, owasp, mitre, rem in RULES:
                if re.search(pat, line):
                    if "Hardcoded secret" in title and any(p in low for p in PLACEHOLDERS): continue
                    findings.append(_finding(title, sev, "SAST", title + " pattern matched.", line.strip()[:300],
                                             rel, i, cwe, owasp, mitre, None, rem))
            for title, pat, sev in SECRET_PATTERNS:
                if re.search(pat, line):
                    findings.append(_finding("Secret detected: "+title, sev, "Secret",
                        "Credential-like material found in source. Treat as compromised and rotate.",
                        line.strip()[:300], rel, i, "CWE-798","OWASP Top10 A07:2021","T1552",None,
                        "Remove from code/history, rotate, load from a secret manager."))
        if is_docker:
            for i, line in enumerate(text.splitlines(), 1):
                if re.search(r"(?i)FROM\s+\S+:latest\b", line):
                    findings.append(_finding("Docker image uses 'latest' tag","low","IaC","Unpinned base image.",line.strip(),rel,i,"CWE-1357","","T1190",None,"Pin base images by digest/version."))
                if re.search(r"(?i)^\s*USER\s+(root|0)\b", line):
                    findings.append(_finding("Docker container runs as root","medium","IaC","USER root/0 in Dockerfile.",line.strip(),rel,i,"CWE-250","","T1610",None,"Create and use a non-root user."))
                if re.search(r"(curl|wget)[^\n]*\|\s*(sudo\s+)?(sh|bash)", line):
                    findings.append(_finding("Remote script piped to shell in Dockerfile","high","IaC","curl|sh pattern.",line.strip(),rel,i,"CWE-494","","T1105",None,"Download, verify signature/hash, then install."))
            if not re.search(r"(?im)^\s*USER\s+", text):
                findings.append(_finding("Dockerfile has no USER directive","low","IaC","Container likely runs as root by default.","",rel,None,"CWE-250","","T1610",None,"Add a non-root USER."))
    return findings

def _vtuple(v):
    parts = []
    for p in re.split(r"[.\-+_]", str(v)):
        m = re.match(r"(\d+)", p)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts)

# Small bundled advisory snapshot (verify upstream). (match-substrings, fixed_in, cve, severity, title)
ADVISORIES = [
 (("log4j-core","log4j-api","org.apache.logging.log4j"), "2.17.0", "CVE-2021-44228", "critical", "Apache Log4j2 RCE (Log4Shell)"),
 (("spring-core","spring-beans"), "5.3.18", "CVE-2022-22965", "critical", "Spring Framework RCE (Spring4Shell)"),
 (("pyyaml",), "6.0", "CVE-2020-1747", "medium", "PyYAML unsafe loading <6.0 (bundled snapshot; verify)"),
 (("requests",), "2.32.0", "CVE-2024-35195", "medium", "requests: credential leak via .netrc/proxy headers (bundled snapshot)"),
 (("urllib3",), "2.0.0", "CVE-2023-43804", "medium", "urllib3 cookie handling (bundled snapshot)"),
]

def parse_dependencies(root_files):
    deps = []  # (name, version, file)
    for path in root_files:
        name = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_TEXT_FILE: continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError: continue
        if name == "requirements.txt":
            for line in text.splitlines():
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|>|<)?\s*([^\s;#]+)?", line)
                if m and m.group(1) and not line.startswith("#"):
                    deps.append((m.group(1), (m.group(3) or "") if m.group(2)=="==" else "", path))
        elif name == "package.json":
            try:
                data = json.loads(text)
                for sec in ("dependencies","devDependencies"):
                    for k,v in (data.get(sec) or {}).items():
                        deps.append((k, v.lstrip("^~>=< "), path))
            except Exception: pass
        elif name.endswith(".csproj"):
            for m in re.finditer(r'PackageReference[^>]*Include="([^"]+)"[^>]*Version="([^"]*)"', text):
                deps.append((m.group(1), m.group(2), path))
            for m in re.finditer(r'PackageReference[^>]*Version="([^"]*)"[^>]*Include="([^"]+)"', text):
                deps.append((m.group(2), m.group(1), path))
        elif name == "pom.xml":
            for m in re.finditer(r"<dependency>.*?</dependency>", text, re.S):
                block = m.group(0)
                a = re.search(r"<artifactId>([^<]+)</artifactId>", block)
                v = re.search(r"<version>([^<]+)</version>", block)
                g = re.search(r"<groupId>([^<]+)</groupId>", block)
                if a: deps.append(((g.group(1)+":" if g else "")+a.group(1), v.group(1) if v else "", path))
        elif name == "go.mod":
            for m in re.finditer(r"(?m)^\s*([A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s]*)", text):
                deps.append((m.group(1), m.group(2).lstrip("v"), path))
        elif name in ("Gemfile.lock",):
            for m in re.finditer(r"(?m)^\s{4}([A-Za-z0-9_.\-]+) \(([0-9][^)]*)\)", text):
                deps.append((m.group(1), m.group(2), path))
    return deps

def sca_findings(deps):
    out = []
    for name, ver, path in deps:
        low = name.lower()
        if not ver or ver.lower() == "latest":
            out.append(_finding(f"Unpinned dependency: {name}", "low","SCA",
                "Dependency has no pinned version; builds are not reproducible and may silently take vulnerable versions.",
                f"{name} ({ver or 'no version'})", path, None, "CWE-1357","","",None,"Pin exact versions and generate an SBOM/lockfile."))
            continue
        for keys, fixed, cve, sev, title in ADVISORIES:
            if any(k in low for k in keys) and _vtuple(ver) < _vtuple(fixed):
                out.append(_finding(f"{title}", sev, "SCA", f"{name} {ver} is below fixed version {fixed}. Bundled snapshot advisory {cve}; verify on OSV/NVD.",
                    f"{name} {ver}", path, None, "CWE-1104","OWASP Top10 A06:2021","T1190",None,f"Upgrade {name} to >={fixed} and re-test."))
    return out

def run_optional_tools(root):
    out = []
    semgrep = shutil.which("semgrep")
    if semgrep:
        try:
            r = subprocess.run([semgrep,"--config","auto","--json","--quiet",root],
                               capture_output=True, text=True, timeout=180)
            data = json.loads(r.stdout or "{}")
            for res in data.get("results", [])[:500]:
                out.append(_finding("Semgrep: "+res.get("check_id",""), "high","SAST (Semgrep)",
                    res.get("extra",{}).get("message",""), res.get("extra",{}).get("lines","")[:300],
                    res.get("path",""), res.get("start",{}).get("line"), "", res.get("extra",{}).get("metadata",{}).get("cwe","")[0] if isinstance(res.get("extra",{}).get("metadata",{}).get("cwe"), list) else "","",None))
        except Exception as e:
            out.append(_finding("Semgrep execution error","info","Tool","",str(e)[:300]))
    return out

def scan_source_dir(root):
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in (".git","node_modules","__pycache__",".venv","venv","bin","obj")]
        for fn in fns: files.append(os.path.join(dp, fn))
    findings = scan_text_rules(files)
    deps = parse_dependencies(files)
    findings += sca_findings(deps)
    from .sbom import scan_license_files  # local import: sbom imports _finding from here
    lic_findings, _lic = scan_license_files(files)
    findings += lic_findings
    findings += run_optional_tools(root)
    return findings, deps

# --- Binary / document / image / mobile ---
SUSPICIOUS_APIS = ["VirtualAlloc","VirtualProtect","CreateRemoteThread","WriteProcessMemory","IsDebuggerPresent",
 "CheckRemoteDebuggerPresent","NtUnmapViewOfSection","RegSetValueEx","ShellExecute","WinExec","URLDownloadToFile",
 "InternetOpen","HttpSendRequest","mprotect","ptrace","dlopen","execve","system","popen"]

def scan_binary(path):
    with open(path,"rb") as fh:
        data = fh.read()
    out = []
    out.append(_finding("Binary fingerprint","info","Binary",
        f"SHA-256 {sha256_file(path)}; size {len(data)}; entropy {entropy(data[:1<<20]):.2f}. Static analysis only; file was not executed.",
        f"sha256={sha256_file(path)} size={len(data)} entropy={entropy(data[:1<<20]):.2f}", path, None,"","","",None,""))
    strs = b"\n".join(strings(data)).decode("utf-8","ignore")
    for api in SUSPICIOUS_APIS:
        if api in strs:
            out.append(_finding(f"Suspicious API string: {api}","medium","Binary",
                "API name string present. This is an indicator, not proof of malicious behaviour.",
                api, path, None, "CWE-506","","T1055" if api in ("VirtualAlloc","CreateRemoteThread","WriteProcessMemory") else "",None,
                "Correlate with imports, signatures and behaviour in an isolated sandbox."))
    for m in re.finditer(r"https?://[^\s\"'<>]{4,120}", strs):
        out.append(_finding("URL string in binary","low","Binary","Embedded URL found by static strings analysis.",m.group(0)[:200],path,None,"","","",None,"Enrich the URL with threat intelligence; do not visit untrusted URLs from a hostile network."))
        break
    if data[:2]==b"MZ":
        out.append(_finding("PE/Windows executable detected","info","Binary","MZ header present; use signature verification and import analysis in a Windows lab for depth.","","","","",None,""))
    if data[:4]==b"\x7fELF":
        out.append(_finding("ELF/Linux executable detected","info","Binary","ELF header present.","",path,None,"","","",None,"Check with readelf/strings/YARA in an isolated lab."))
    return out

def scan_document(path):
    with open(path,"rb") as fh:
        data = fh.read()
    out, name = [], os.path.basename(path).lower()
    markers = [(b"/JavaScript","PDF contains /JavaScript"),(b"/OpenAction","PDF contains /OpenAction"),
               (b"/AA ","PDF contains /AA trigger"),(b"/EmbeddedFile","PDF contains embedded file"),
               (b"/Launch","PDF contains /Launch action"),(b"/RichMedia","PDF contains RichMedia")]
    for mk, title in markers:
        if mk in data:
            out.append(_finding(title,"medium","Document","Suspicious/active PDF feature present (indicator only).",mk.decode(),path,None,"CWE-506","","T1204",None,"Open only in a hardened reader/sandbox; verify sender."))
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if any("vbaProject.bin" in n for n in names):
                out.append(_finding("Office macro (vbaProject.bin) present","medium","Document","Macro-bearing Office file.","vbaProject.bin",path,None,"CWE-506","","T1204",None,"Do not enable macros for untrusted documents; scan macro code."))
            if any(n.startswith("word/embeddings/") or n.startswith("xl/embeddings/") for n in names):
                out.append(_finding("Embedded OLE object in Office file","medium","Document","Embedded objects can carry payloads.",", ".join(names)[:200],path,None,"CWE-506","","T1204",None,"Inspect embedded objects in a sandbox."))
            for n in names:
                if n.endswith(".rels"):
                    try:
                        txt = z.read(n).decode("utf-8","ignore")
                        if 'TargetMode="External"' in txt and "http" in txt:
                            out.append(_finding("External relationship in Office file","low","Document","External target reference found.",n,path,None,"","","",None,"Verify external targets are expected/safe."))
                    except Exception: pass
    if name.endswith(".svg"):
        text = data.decode("utf-8","ignore")
        if re.search(r"<script|on\w+\s*=", text, re.I):
            out.append(_finding("SVG contains script/event handler","high","Document/Image","SVG is XML and can carry script.","<script/on* found",path,None,"CWE-79","","T1204",None,"Sanitize SVG before serving; treat as HTML."))
    exif = data[:200000]
    if b"Exif" in exif:
        gps = b"GPS" in exif
        out.append(_finding("EXIF metadata present"+(" (GPS markers present)" if gps else ""),"low" if not gps else "medium","Metadata",
            "EXIF found."+(" GPS-related markers were detected; location may leak privacy." if gps else ""),"EXIF",path,None,"CWE-200","","",None,"Strip EXIF/GPS before sharing publicly."))
    return out

ANDROID_PERMISSIONS = ["READ_SMS","SEND_SMS","RECEIVE_SMS","CALL_PHONE","READ_CONTACTS","WRITE_EXTERNAL_STORAGE",
 "READ_EXTERNAL_STORAGE","MANAGE_EXTERNAL_STORAGE","SYSTEM_ALERT_WINDOW","REQUEST_INSTALL_PACKAGES",
 "BIND_ACCESSIBILITY_SERVICE","READ_CALL_LOG","RECORD_AUDIO","CAMERA","ACCESS_FINE_LOCATION","INSTALL_PACKAGES","DELETE_PACKAGES"]

def scan_apk(path):
    out = []
    if not zipfile.is_zipfile(path):
        return [_finding("Invalid APK/AAB (not a ZIP container)","medium","Mobile","File is not a readable ZIP-based package.","","","","",None,"Verify the file is a genuine APK/AAB.")]
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        manifest = next((n for n in names if n.endswith("AndroidManifest.xml")), "")
        blob = b""
        if manifest:
            try: blob = z.read(manifest)
            except Exception: pass
        text = blob.decode("utf-8","ignore")
        # Binary AXML stores strings; utf-16le decode catches many permission strings when utf-8 misses.
        text16 = blob.decode("utf-16le","ignore") if blob else ""
        hay = text + "\n" + text16
        for perm in ANDROID_PERMISSIONS:
            if perm in hay or f"android.permission.{perm}" in hay:
                sev = "high" if perm in ("SEND_SMS","READ_SMS","REQUEST_INSTALL_PACKAGES","BIND_ACCESSIBILITY_SERVICE","MANAGE_EXTERNAL_STORAGE") else "medium"
                out.append(_finding(f"Android permission: {perm}", sev,"Mobile","Sensitive permission string found in manifest (static, binary-XML best effort).",perm,path,None,"CWE-359","OWASP MASVS","",None,"Justify least-privilege; runtime-request sensitive permissions."))
        if "debuggable" in hay.lower():
            out.append(_finding("Manifest mentions debuggable","medium","Mobile","Check android:debuggable is not true in release builds.","debuggable",path,None,"CWE-489","OWASP MASVS","",None,"Set android:debuggable=false for release."))
        if any(n.endswith("network_security_config.xml") for n in names):
            out.append(_finding("Network security config present (review required)","info","Mobile","App ships a networkSecurityConfig; verify cleartext traffic is disabled and pins are correct.","network_security_config.xml",path,None,"","","",None,"Audit cleartextTrafficPermitted and trust anchors."))
        libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
        if libs:
            out.append(_finding(f"Native libraries present ({len(libs)})","info","Mobile","Native .so files increase attack surface; analyse separately.",libs[0],path,None,"","","",None,"Run binary analysis on each .so."))
        dex = b"".join(z.read(n) for n in names if n.endswith(".dex") )
        urls = re.findall(r"https?://[A-Za-z0-9._\-/]{4,120}", dex.decode("utf-8","ignore"))
        if urls:
            out.append(_finding("URLs/API endpoints in DEX strings","low","Mobile",f"{len(urls)} URL string(s) found statically.",urls[0][:200],path,None,"","","",None,"Validate endpoints use TLS and pinning where appropriate."))
    # Signing-scheme presence (static): APK Signature Scheme v2 block magic or JAR META-INF signatures.
    with open(path, "rb") as fh: _raw = fh.read()
    with zipfile.ZipFile(path) as z: _names = z.namelist()
    _jar_signed = any(re.match(r"META-INF/[^/]+\.(RSA|DSA|EC|SF)$", n, re.I) for n in _names)
    if b"APK Sig Block 42" in _raw:
        out.append(_finding("APK Signature Scheme v2 block present","info","Mobile",
            "v2 signing block magic found. Certificate contents were not parsed in this build; verify with apksigner/MobSF.",
            "APK Sig Block 42", path, None, "", "", "", None, "Verify signer certificate and digest with apksigner verify --print-certs."))
    elif _jar_signed:
        out.append(_finding("JAR signatures present (v1 only detected)","low","Mobile",
            "META-INF signature files found but no v2 block magic; v1-only signing is weaker on modern Android.",
            "META-INF/*.SF", path, None, "", "", "", None, "Sign with v2+ (and v3 where applicable)."))
    else:
        out.append(_finding("No APK signing evidence detected","medium","Mobile",
            "Neither a v2 signing block nor META-INF signatures were found statically.",
            "", path, None, "CWE-347", "", "", None, "Verify the package is properly signed before installing."))
    out.append(_finding("APK static fingerprint","info","Mobile",f"SHA-256 {sha256_file(path)}. Deep review needs MobSF/apktool/jadx in a lab; manifest is binary XML.","",path,None,"","","",None,""))
    return out

def scan_server_config_text(text, path=""):
    out = []
    checks = [
     (r"(?im)^\s*PermitRootLogin\s+yes","SSH root login enabled","high","CWE-269","Set PermitRootLogin prohibit-password/no."),
     (r"(?im)^\s*PasswordAuthentication\s+yes","SSH password authentication enabled","medium","CWE-307","Prefer key-based auth; disable passwords if policy allows."),
     (r"(?i)ssl_protocols\s+[^;]*(TLSv1\.0|TLSv1\.1)\b|SSLProtocol[^-\n]*(TLSv1[^012]|SSLv)","Old TLS protocol enabled","high","CWE-326","Require TLS 1.2+ (prefer 1.3)."),
     (r"(?im)^\s*(local_infile|allow_url_include|expose_php)\s*=\s*(On|on|1)","Dangerous PHP/server setting enabled","medium","CWE-611","Disable local_infile/allow_url_include/expose_php as applicable."),
     (r"(?im)^\s*bind-address\s*=\s*0\.0\.0\.0","Service binds all interfaces","medium","CWE-1327","Bind to intended interfaces; firewall the service."),
     (r"(?i)(0\.0\.0\.0/0|\*).*(22|3306|5432|6379|27017)","Broad source range for sensitive port (review)","medium","CWE-1327","Restrict source ranges for admin/database ports."),
    ]
    lines = text.splitlines()
    for pat, title, sev, cwe, rem in checks:
        for i, line in enumerate(lines,1):
            if re.search(pat, line):
                out.append(_finding(title,sev,"Server Config",title+".",line.strip()[:300],path,i,cwe,"","","",rem)); break
    return out

# --- Passive website scan ---
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None

def _tls_info(host, port=443):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            cert = s.getpeercert()
            return {"version": s.version(), "cipher": s.cipher(), "cert": cert}
    return {}

def passive_web_scan(url):
    findings = []
    if not re.match(r"https?://[^/\s]+", url): raise ValueError("invalid URL")
    parsed_host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].strip("[]")
    try:
        infos = socket.getaddrinfo(parsed_host, None)
        findings.append(_finding("DNS resolution","info","Website",f"Resolved to {len({i[4][0] for i in infos})} address(es).", ", ".join(sorted({i[4][0] for i in infos}))[:300], url, None,"","","",None,""))
    except Exception as e:
        findings.append(_finding("DNS resolution failed","medium","Website",str(e)[:200],"",url,None,"","","",None,"Check DNS records."))
    is_https = url.lower().startswith("https://")
    if is_https:
        try:
            tls = _tls_info(parsed_host)
            cert = tls.get("cert") or {}
            na = cert.get("notAfter")
            if na:
                exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                sev = "high" if days < 0 else ("medium" if days < 30 else "info")
                findings.append(_finding(f"TLS certificate expires in {days} day(s)", sev,"TLS",f"Issuer={cert.get('issuer')} SANs={cert.get('subjectAltName')}", f"notAfter={na} protocol={tls.get('version')}", url, None,"CWE-295","","",None,"Renew before expiry; require TLS 1.2+."))
            if tls.get("version") in ("TLSv1","TLSv1.1","SSLv3"):
                findings.append(_finding("Weak TLS protocol negotiated","high","TLS",str(tls.get("version")),str(tls.get("version")),url,None,"CWE-326","","",None,"Disable <TLS 1.2."))
        except Exception as e:
            findings.append(_finding("TLS inspection failed","medium","TLS",str(e)[:300],"",url,None,"","","",None,"Check certificate chain/protocol config."))
    else:
        findings.append(_finding("Site served over plain HTTP","medium","Website","URL uses http://; credentials/data would be unencrypted.","http://",url,None,"CWE-319","","T1557",None,"Redirect to HTTPS and add HSTS."))
    headers, status = {}, None
    try:
        opener = urllib.request.build_opener(_NoRedirect)
        req = urllib.request.Request(url, headers={"User-Agent":"CyberSentinel-PassiveScanner/1.0","Origin":"https://example.com"}, method="GET")
        try:
            resp = opener.open(req, timeout=10)
        except urllib.error.HTTPError as e:
            resp = e  # includes 3xx (no-redirect handler) and error pages
        status = getattr(resp, "status", None) or getattr(resp, "code", None)
        raw = resp.headers
        headers = {k.lower(): v for k,v in raw.items()}
        cookies = raw.get_all("Set-Cookie") or []
        if status and 300 <= int(status) < 400:
            loc = headers.get("location","")
            loc_host = re.sub(r"^https?://","",loc).split("/")[0] if loc.startswith("http") else ""
            if loc_host and loc_host != parsed_host:
                findings.append(_finding("Redirect to different host","low","Website","Passive scan does not follow off-host redirects.","Location: "+loc[:200],url,None,"","","",None,"Review redirect targets."))
        body = resp.read(65536) if hasattr(resp,"read") else b""
        if b"application/json" in (headers.get("content-type","").encode()): pass
    except Exception as e:
        findings.append(_finding("HTTP fetch failed (passive)","low","Website",str(e)[:300],"",url,None,"","","",None,"Check reachability/firewall."))
        return findings
    findings.append(_finding("HTTP status (passive fetch)","info","Website",f"Status {status}. No active exploitation was performed.",str(status),url,None,"","","",None,""))
    required = [("strict-transport-security","HSTS header missing","medium","CWE-319","Add Strict-Transport-Security on HTTPS."),
                ("content-security-policy","Content-Security-Policy missing","medium","CWE-79","Deploy a restrictive CSP."),
                ("x-content-type-options","X-Content-Type-Options missing","low","CWE-436","Add nosniff."),
                ("referrer-policy","Referrer-Policy missing","low","CWE-200","Set a strict Referrer-Policy."),
                ("permissions-policy","Permissions-Policy missing","low","CWE-200","Restrict sensors/features explicitly.")]
    for hdr, title, sev, cwe, rem in required:
        if is_https and hdr not in headers or (hdr != "strict-transport-security" and hdr not in headers):
            findings.append(_finding(title,sev,"HTTP Headers",f"{hdr} header absent in passive response.","",url,None,cwe,"","","",rem))
    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy",""):
        findings.append(_finding("Clickjacking protection missing","low","HTTP Headers","Neither X-Frame-Options nor CSP frame-ancestors present.","",url,None,"CWE-1021","","", "Add frame-ancestors 'self' / XFO DENY as appropriate."))
    if headers.get("access-control-allow-origin") in ("*",):
        findings.append(_finding("CORS allows any origin (*)","medium","CORS","Access-Control-Allow-Origin: * observed. Dangerous if credentials are allowed.","*",url,None,"CWE-942","OWASP API Top10:2023 API8","", "Allowlist trusted origins; never combine * with credentials."))
    if "server" in headers:
        sv = headers["server"]
        if re.search(r"/\d", sv):
            findings.append(_finding("Server version disclosure","low","Information Exposure",f"Server header: {sv}","",url,None,"CWE-200","","", "Suppress version banners."))
    for c in cookies:
        low = c.lower()
        if is_https and "secure" not in low:
            findings.append(_finding("Cookie without Secure flag","medium","Cookies","Set-Cookie lacks Secure on HTTPS.",c[:200],url,None,"CWE-614","","", "Add Secure; HttpOnly; SameSite."))
        if "httponly" not in low:
            findings.append(_finding("Cookie without HttpOnly flag","low","Cookies","Set-Cookie lacks HttpOnly.",c[:200],url,None,"CWE-1004","","", "Add HttpOnly unless JS legitimately needs it."))
        if "samesite" not in low:
            findings.append(_finding("Cookie without SameSite","low","Cookies","Set-Cookie lacks SameSite.",c[:200],url,None,"CWE-1275","","", "Set SameSite=Lax/Strict appropriately."))
    return findings

def scan_api_spec(path):
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        raw = fh.read()
    data = None
    try: data = json.loads(raw)
    except Exception: pass
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
        if not data.get("security"):
            out.append(_finding("No global security requirement in OpenAPI","medium","API","Top-level 'security' is empty/absent; per-operation security must be reviewed.","security absent",path,None,"CWE-306","OWASP API Top10:2023 API1","","", "Declare global security and per-operation requirements."))
        for srv in data.get("servers") or []:
            u = srv.get("url","")
            if u.startswith("http://"):
                out.append(_finding("API server uses HTTP","high","API","OpenAPI server URL is cleartext HTTP.",u,path,None,"CWE-319","OWASP API Top10:2023 API8","","", "Use HTTPS everywhere."))
        for p, ops in (data.get("paths") or {}).items():
            if isinstance(ops, dict):
                for method, op in ops.items():
                    if isinstance(op, dict) and "security" not in op and not data.get("security"):
                        out.append(_finding(f"Operation without declared security: {method.upper()} {p}","low","API","Operation inherits no global security.","",path,None,"CWE-862","OWASP API Top10:2023 API5","","", "Declare authentication/authorization per operation."))
                    if isinstance(op, dict) and op.get("deprecated"):
                        out.append(_finding(f"Deprecated operation: {method.upper()} {p}","info","API","Deprecated endpoints expand attack surface.","",path,None,"","","", "Remove or strictly gate deprecated operations."))
                if "parameters" in str(ops)[:0]: pass
        text_params = raw
    else:
        # YAML / unknown: crude but evidence-based checks only
        if re.search(r"(?im)^\s*-\s*url:\s*http://", raw):
            out.append(_finding("API server URL is HTTP (YAML)","high","API","http:// server URL in spec.","","","","",None,"Use HTTPS."))
        if not re.search(r"(?im)security:", raw):
            out.append(_finding("No 'security:' declaration found in spec text","low","API","Crude text check; confirm in parsed spec.","",path,None,"CWE-306","","", "Declare security schemes/requirements."))
        text_params = raw
    if re.search(r"(?i)(api[_-]?key|access[_-]?token)[^\n]{0,40}(query|in:\s*query)", text_params):
        out.append(_finding("API credentials may travel in query string","medium","API","API key/token appears associated with query transport; URLs leak into logs/history.","",path,None,"CWE-359","OWASP API Top10:2023 API2","","", "Use Authorization header over TLS; never put secrets in URLs."))
    return out

def tools_status():
    return {t: bool(shutil.which(t)) for t in ("semgrep","gitleaks","trivy","nmap","nuclei","zap.sh","yara")}
