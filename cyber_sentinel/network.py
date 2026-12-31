"""Authorized network assessment + classic-PCAP parsing (pure stdlib).

Port assessment is scope-gated by the caller (server.py) and limited to a
small explicit port list with short timeouts — connect/banner only, no
exploitation. PCAP parsing is passive file analysis.
"""
import socket, struct
from collections import Counter
from .scanners import _finding, strings as extract_strings

SENSITIVE_PORTS = {22, 23, 21, 3306, 5432, 6379, 27017, 9200, 3389, 5900, 1433, 1521}
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 6379, 8080, 8443, 27017, 9200]

def _service(port):
    try: return socket.getservbyport(port)
    except Exception: return "unknown"

def port_assessment(host, ports=None, timeout_s=1.5, max_ports=20):
    ports = list(ports or DEFAULT_PORTS)[:max_ports]
    out = []
    for port in ports:
        try: port = int(port)
        except Exception: continue
        if not (1 <= port <= 65535): continue
        label = f"{host}:{port}/{_service(port)}"
        try:
            with socket.create_connection((host, port), timeout=timeout_s) as s:
                s.settimeout(1.0)
                banner = b""
                try: banner = s.recv(128)
                except Exception: pass
                sev = "medium" if port in SENSITIVE_PORTS else "info"
                title = f"Open port {port} ({_service(port)})"
                desc = "Authorized connect assessment found this port open."
                if port in SENSITIVE_PORTS:
                    desc += " Sensitive service: restrict by firewall/source range."
                out.append(_finding(title, sev, "Network", desc, banner.decode("utf-8","ignore")[:200] if banner else label,
                                    label, None, "CWE-1327", "", "", None,
                                    "Confirm the service is expected; firewall it to authorized sources."))
                if banner and b"/" in banner:
                    out.append(_finding("Service banner received", "low", "Network",
                        "Banner may disclose service/version.", banner.decode("utf-8","ignore")[:200],
                        label, None, "CWE-200", "", "", None, "Suppress or genericize banners where feasible."))
        except OSError:
            continue
    if not out:
        out.append(_finding("No open ports among assessed ports", "info", "Network",
            f"No listener responded on {len(ports)} assessed port(s) of {host} (timeout/filtered also possible).",
            host, None, "", "", "", None, ""))
    return out

def _parse_dns(payload):
    names = []
    try:
        # skip header (12) + questions
        off = 12
        qd = struct.unpack(">H", payload[4:6])[0]
        for _ in range(qd):
            labels = []
            while off < len(payload) and payload[off] != 0:
                ln = payload[off]; off += 1
                labels.append(payload[off:off+ln].decode("utf-8","ignore")); off += ln
            off += 1
            if off + 4 <= len(payload): off += 4
            names.append(".".join(labels))
    except Exception:
        pass
    return names

def parse_pcap(path, max_packets=20000):
    with open(path, "rb") as fh: data = fh.read()
    if len(data) < 24: raise ValueError("pcap too short")
    magic = data[:4]
    if magic == b"\xa1\xb2\xc3\xd4": endian = ">"
    elif magic == b"\xd4\xc3\xb2\xa1": endian = "<"
    else: raise ValueError("unsupported pcap magic (pcapng not supported by this parser)")
    linktype = struct.unpack(endian+"I", data[20:24])[0]
    protos, endpoints, dns_names, cleartext = Counter(), Counter(), [], []
    off, n = 24, 0
    while off + 16 <= len(data) and n < max_packets:
        _ts, _us, incl, _orig = struct.unpack(endian+"IIII", data[off:off+16]); off += 16
        pkt = data[off:off+incl]; off += incl; n += 1
        hdr = 14 if linktype == 1 else 0
        if len(pkt) < hdr + 20: continue
        ip = pkt[hdr:]
        if (ip[0] >> 4) != 4: continue
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16]); dst = socket.inet_ntoa(ip[16:20])
        seg = ip[ihl:]
        sport = dport = None
        pname = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, f"IP{proto}")
        protos[pname] += 1
        if proto in (6, 17) and len(seg) >= 4:
            sport, dport = struct.unpack(">HH", seg[:4])
            endpoints[f"{src}:{sport}"] += 1; endpoints[f"{dst}:{dport}"] += 1
            if (sport in (21, 23)) or (dport in (21, 23)):
                cleartext.append(f"{src}:{sport} -> {dst}:{dport} ({pname})")
            if proto == 17 and (sport == 53 or dport == 53) and len(seg) >= 8:
                dns_names += _parse_dns(seg[8:])
    out = [_finding("PCAP flow summary", "info", "PCAP",
        f"Parsed {n} packet(s) (linktype {linktype}). Protocols: {dict(protos)}. "
        f"Top endpoints: {dict(endpoints.most_common(5))}.",
        ", ".join(f"{k}={v}" for k, v in protos.items()), path, None, "", "", "", None, "Correlate endpoints with threat intel.")]
    if dns_names:
        uniq = sorted(set(dns_names))
        out.append(_finding("DNS names observed in PCAP", "info", "PCAP",
            f"{len(uniq)} unique QNAME(s).", ", ".join(uniq[:20])[:500], path, None, "", "", "", None,
            "Enrich domains with reputation feeds; check for DGA-like patterns manually."))
    if cleartext:
        out.append(_finding("Cleartext protocol ports observed (FTP/Telnet)", "medium", "PCAP",
            "Traffic to/from ports 21/23 observed; credentials/data may be cleartext.",
            cleartext[0], path, None, "CWE-319", "", "", None, "Replace FTP/Telnet with SFTP/SSH; encrypt in transit."))
    hits = [s.decode("utf-8","ignore") for s in extract_strings(data[:2_000_000]) if b"password" in s.lower() or b"passwd" in s.lower()]
    if hits:
        out.append(_finding("Credential-like strings in PCAP payload", "medium", "PCAP",
            "Payload strings mention passwords (review in context; may be protocol fields).",
            hits[0][:200], path, None, "CWE-359", "", "", None, "Confirm no real credentials are sent in cleartext."))
    return out
