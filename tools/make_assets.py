#!/usr/bin/env python3
"""Generate PROJECT PHANTOM SENTINEL brand assets (original geometric mark).

Pure stdlib rasterizer -> PNG + ICO (PNG-embedded). SVG sources are written
by hand below in the same shield+optic motif. Deterministic output.
Run: python3 tools/make_assets.py   (writes ../assets/ relative to this file's project root)
"""
import os, struct, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "assets")

SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="CyberSentinel Phantom Sentinel logo">
<defs>
<linearGradient id="sheen" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#22d3ee"/><stop offset="1" stop-color="#2563eb"/></linearGradient>
<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#0b1220"/><stop offset="1" stop-color="#05070d"/></linearGradient>
</defs>
<rect width="512" height="512" rx="96" fill="url(#bg)"/>
<path d="M256 52 L420 112 V248 C420 348 352 424 256 462 C160 424 92 348 92 248 V112 Z" fill="url(#sheen)"/>
<path d="M256 84 L386 132 V246 C386 328 332 392 256 424 C180 392 126 328 126 246 V132 Z" fill="#0a0f1c"/>
<ellipse cx="256" cy="232" rx="104" ry="54" fill="#22d3ee"/>
<ellipse cx="256" cy="232" rx="82" ry="40" fill="#05070d"/>
<rect x="246" y="182" width="20" height="100" rx="10" fill="#22d3ee"/>
<path d="M176 330 H336" stroke="#22d3ee" stroke-width="10" stroke-linecap="round" opacity="0.85"/>
<path d="M206 362 H306" stroke="#2563eb" stroke-width="10" stroke-linecap="round" opacity="0.85"/>
</svg>
"""

def _in_poly(x, y, poly):
    inside = False
    n = len(poly)
    for i in range(n):
        x1, y1 = poly[i]; x2, y2 = poly[(i + 1) % n]
        if (y1 > y) != (y2 > y):
            xin = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
            if x < xin: inside = not inside
    return inside

def _shield(cx, cy, s):
    pts = [(0.50, 0.10), (0.82, 0.22), (0.82, 0.48), (0.72, 0.72), (0.50, 0.90),
           (0.28, 0.72), (0.18, 0.48), (0.18, 0.22)]
    return [(cx + (px - 0.5) * s, cy + (py - 0.5) * s) for px, py in pts]

def _mix(a, b, t): return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

def render(w, h, shield_scale=0.78):
    cx, cy = w / 2, h / 2
    size = min(w, h) * shield_scale
    outer = _shield(cx, cy, size)
    inner = _shield(cx, cy, size * 0.86)
    rows = []
    cyan, blue, bg1, bg2 = (34, 211, 238), (37, 99, 235), (11, 18, 32), (5, 7, 13)
    dark = (10, 15, 28)
    for y in range(h):
        row = bytearray(); t_y = y / max(h - 1, 1)
        for x in range(w):
            r_ = max(0.0, min(1.0, (x / max(w - 1, 1))))
            col = _mix(bg1, bg2, t_y)
            if _in_poly(x, y, outer):
                col = _mix(cyan, blue, t_y * 0.7 + r_ * 0.3)
                if _in_poly(x, y, inner): col = dark
            # sentinel optic: ellipse + vertical slit
            ex, ey, rx, ry = cx, cy - size * 0.06, size * 0.21, size * 0.11
            if ((x - ex) / rx) ** 2 + ((y - ey) / ry) ** 2 <= 1.0:
                col = cyan
                if ((x - ex) / (rx * 0.78)) ** 2 + ((y - ey) / (ry * 0.72)) ** 2 <= 1.0: col = (5, 7, 13)
                if abs(x - ex) <= size * 0.02 and abs(y - ey) <= size * 0.20: col = cyan
            # circuit accents under the optic
            for frac, ln, cc in ((0.16, 0.32, cyan), (0.23, 0.20, blue)):
                yy = cy + size * frac
                if abs(y - yy) <= max(1, size * 0.008) and cx - size * ln / 2 <= x <= cx + size * ln / 2:
                    col = _mix(cc, col, 0.15)
            row += bytes((*col, 255))
        rows.append(b"\x00" + bytes(row))
    return b"".join(rows)

def png_bytes(w, h, raw):
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")

def ico_bytes(png):
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 0, 0, 0, 0, 1, 32, len(png), 22) + png

def main():
    os.makedirs(ASSETS, exist_ok=True)
    with open(os.path.join(ASSETS, "logo.svg"), "w") as fh: fh.write(SVG)
    with open(os.path.join(ASSETS, "icon.svg"), "w") as fh: fh.write(SVG)
    for name, size in (("icon.png", 512),):
        data = png_bytes(size, size, render(size, size)); open(os.path.join(ASSETS, name), "wb").write(data)
    small = png_bytes(256, 256, render(256, 256))
    open(os.path.join(ASSETS, "icon.ico"), "wb").write(ico_bytes(small))
    open(os.path.join(ASSETS, "splash.png"), "wb").write(png_bytes(1024, 512, render(1024, 512, 0.86)))
    # dashboard copy
    static = os.path.join(ROOT, "cyber_sentinel", "static")
    os.makedirs(static, exist_ok=True)
    with open(os.path.join(static, "logo.svg"), "w") as fh: fh.write(SVG)
    print("wrote", sorted(os.listdir(ASSETS)))

if __name__ == "__main__": main()
