#!/usr/bin/env python3
"""Draw the README banner and chapter headers into ``assets/`` (pure Pillow).

These are *illustrations* in the dashboard's visual language (hexagonal stage
nodes, square check markers, a hex-dump backdrop, one teal signal colour).
They are not tool output: the real output lives in ``examples/``. The sample
labels in the banner are the measured values from a real ``notepad.exe`` run.

    python scripts/make_readme_assets.py

Needs Pillow and a monospace TrueType font (Consolas / Cascadia Mono on
Windows, DejaVu Sans Mono elsewhere).
"""
from __future__ import annotations

import math
import sys
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

OUT = Path(__file__).resolve().parent.parent / "assets"
S = 2          # supersampling factor
K = 1.6        # dashboard units -> pixels of these (larger) illustrations

BG = (7, 10, 15)
INK = (232, 238, 245)
G1 = (111, 127, 146)
G2 = (154, 171, 189)
G3 = (195, 208, 221)
ACC = (70, 227, 199)
WARN = (255, 179, 71)
BAD = (255, 92, 108)
FILL = {"done": (22, 33, 48), "pending": (13, 19, 27), "failed": (30, 15, 19), "running": (17, 26, 37)}

FONT_DIRS = [Path(r"C:\Windows\Fonts"), Path("/usr/share/fonts/truetype/dejavu"),
             Path("/Library/Fonts"), Path("/System/Library/Fonts/Supplemental")]
FONT_FILES = {False: ["consola.ttf", "CascadiaMono.ttf", "DejaVuSansMono.ttf", "Courier New.ttf"],
              True: ["consolab.ttf", "CascadiaMono.ttf", "DejaVuSansMono-Bold.ttf", "Courier New Bold.ttf"]}


@lru_cache(maxsize=None)
def mono(px: float, bold: bool = False) -> ImageFont.FreeTypeFont:
    for name in FONT_FILES[bold]:
        for d in FONT_DIRS:
            if (d / name).exists():
                return ImageFont.truetype(str(d / name), int(round(px * S)))
    sys.exit("no monospace TrueType font found (looked for Consolas, Cascadia Mono, DejaVu Sans Mono)")


def P(v: float) -> int:
    return int(round(v * S))


# ------------------------------------------------------------------ hex dump text
def _hash(n: int) -> int:
    n &= 0xFFFFFFFF
    n = ((n ^ (n >> 16)) * 0x45D9F3B) & 0xFFFFFFFF
    n = ((n ^ (n >> 16)) * 0x45D9F3B) & 0xFFFFFFFF
    return (n ^ (n >> 16)) & 0xFFFFFFFF


def hexrow(k: int, c: int) -> str:                       # same generator as the dashboard backdrop
    kk = k + c * 4096
    h, s = _hash(kk * 131 + 17), f"{(kk * 16) & 0xFFFFFF:08x} "
    for i in range(16):
        h = (h * 1664525 + 1013904223) & 0xFFFFFFFF
        b = h >> 24
        if (h >> 8) & 3 == 0:
            b = 0
        s += f" {b:02x}" + (" " if i == 7 else "")
    return s


def bez(p0, p1, p2, p3, n=70):
    out = []
    for i in range(n + 1):
        t, u = i / n, 1 - i / n
        out.append((u**3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t**3 * p3[0],
                    u**3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t**3 * p3[1]))
    return out


def hex_pts(cx, cy, r):
    return [(cx + r * math.cos(i * math.pi / 3), cy + r * math.sin(i * math.pi / 3)) for i in range(6)]


class Scene:
    def __init__(self, w: int, h: int):
        self.w, self.h = w, h
        self.im = Image.new("RGB", (w * S, h * S), BG)
        self.d = ImageDraw.Draw(self.im, "RGBA")
        self.glows: dict[tuple, list] = {}

    # ---- backdrop
    def hexdump(self, seed=0, alpha=24, boost=None, band=None):
        # Text opacity is applied through grayscale masks: Pillow ignores the alpha of text ink on RGB images.
        f, rowh, colw = mono(13), P(18), P(480)
        base_m, band_m = Image.new("L", self.im.size, 0), Image.new("L", self.im.size, 0)
        bd, bnd = ImageDraw.Draw(base_m), ImageDraw.Draw(band_m)
        for i in range(self.h * S // rowh + 2):
            y = i * rowh
            for c in range(self.w * S // colw + 1):
                x, line = P(14) + c * colw, hexrow(seed + i, c)
                bd.text((x, y), line, font=f, fill=boost[2] if boost and boost[0] <= x / S <= boost[1] else alpha)
                if band:
                    w = 1 - abs(y / S + 9 - band[0]) / band[1]
                    if w > 0:
                        bnd.text((x, y), line, font=f, fill=int(band[2] * w * w))
        self.im.paste(INK, (0, 0), base_m)
        self.im.paste(ACC, (0, 0), band_m)
        if band:
            self.d.rectangle([0, P(band[0]), self.w * S, P(band[0]) + S], fill=ACC + (60,))
        vg = Image.radial_gradient("L").resize(self.im.size, Image.BILINEAR)
        vg = vg.point(lambda v: int(255 * 0.80 * (v / 255) ** 1.7))
        self.im.paste(BG, (0, 0, self.im.width, self.im.height), vg)
        self.d = ImageDraw.Draw(self.im, "RGBA")

    def glow(self, cx, cy, r, color, alpha=95):
        self.glows.setdefault(color, []).append((cx, cy, r, alpha))

    def apply_glow(self):
        base = self.im.convert("RGBA")
        for color, items in self.glows.items():
            layer = Image.new("RGBA", base.size, color + (0,))
            ld = ImageDraw.Draw(layer)
            for cx, cy, r, a in items:
                ld.ellipse([P(cx - r), P(cy - r), P(cx + r), P(cy + r)], fill=color + (a,))
            base.alpha_composite(layer.filter(ImageFilter.GaussianBlur(P(14))))
        self.im = base.convert("RGB")
        self.d = ImageDraw.Draw(self.im, "RGBA")
        self.glows = {}

    # ---- primitives (coordinates in final pixels)
    def line(self, pts, color, alpha=255, width=1.4, dashed=None):
        pts = [(P(x), P(y)) for x, y in pts]
        if not dashed:
            self.d.line(pts, fill=color + (alpha,), width=P(width), joint="curve")
            return
        on, off, acc, drawing = P(dashed[0]), P(dashed[1]), 0.0, True
        seg = [pts[0]]
        for a, b in zip(pts, pts[1:]):
            dist = math.hypot(b[0] - a[0], b[1] - a[1])
            pos = 0.0
            while pos < dist:
                step = min((on if drawing else off) - acc, dist - pos)
                nxt = (a[0] + (b[0] - a[0]) * (pos + step) / dist, a[1] + (b[1] - a[1]) * (pos + step) / dist)
                if drawing:
                    self.d.line([seg[-1], nxt], fill=color + (alpha,), width=P(width))
                seg = [nxt]
                pos += step
                acc += step
                if acc >= (on if drawing else off) - 1e-6:
                    drawing, acc = not drawing, 0.0

    def square(self, cx, cy, h, fill=None, outline=None, alpha=255, width=1.2):
        box = [P(cx - h), P(cy - h), P(cx + h), P(cy + h)]
        self.d.rectangle(box, fill=fill + (alpha,) if fill else None,
                         outline=outline + (alpha,) if outline else None, width=P(width))

    def text(self, x, y, s, size, color=INK, bold=False, alpha=255, anchor="mm"):
        col = tuple(int(BG[i] + (color[i] - BG[i]) * alpha / 255) for i in range(3))
        self.d.text((P(x), P(y)), s, font=mono(size, bold), fill=col, anchor=anchor)

    def check(self, cx, cy, size, color=ACC, width=1.5):
        self.line([(cx - size * .45, cy), (cx - size * .1, cy + size * .38), (cx + size * .5, cy - size * .4)], color, 255, width)

    def cross(self, cx, cy, size, color, width=2.0):
        self.line([(cx - size, cy - size), (cx + size, cy + size)], color, 255, width)
        self.line([(cx + size, cy - size), (cx - size, cy + size)], color, 255, width)

    # ---- stage nodes
    def node(self, cx, cy, r, state="done", text="", outline=None, glow=True, badge=True, skip_alpha=100):
        pts = hex_pts(cx, cy, r)
        dim = state == "skipped"
        a = skip_alpha if dim else 255
        fill = FILL.get(state, FILL["pending"])
        self.d.polygon([(P(x), P(y)) for x, y in pts], fill=fill + (a,))
        if state == "running":
            for i, (rr, al) in enumerate(((r + 9, 90), (r + 20, 44))):
                self.line(hex_pts(cx, cy, rr) + [hex_pts(cx, cy, rr)[0]], ACC, al, 1.2 * K * .8)
        ring = hex_pts(cx, cy, r)
        ring = ring + [ring[0]]
        if state == "pending":
            self.line(ring, G1, 255, 1.2 * K, dashed=(5 * K, 5.4 * K))
        elif state == "running":
            self.line(ring, ACC, 255, 1.8 * K)
            seg = []                                                  # bright segment travelling around the outline
            for k in range(17):
                u = (0.6 + k / 16 * 1.5) % 6
                i0, f = int(u), u - int(u)
                p0, p1 = ring[i0], ring[i0 + 1]
                seg.append((p0[0] + (p1[0] - p0[0]) * f, p0[1] + (p1[1] - p0[1]) * f))
            self.line(seg, ACC, 255, 2.8 * K)
        elif state == "done":
            self.line(ring, outline or G2, 255, 1.4 * K)
        elif state == "failed":
            self.line(ring, BAD, 255, 2.6 * K)
        else:                                                         # skipped
            self.line(ring, G1, min(255, skip_alpha + 10), 1.2 * K)
        if state == "failed":
            self.cross(cx, cy, r * .42, BAD, 2.2 * K)
        elif text:
            self.text(cx, cy + 1, text, r * (.62 if outline else .5), INK if outline else (ACC if state == "running" else G3),
                      bold=bool(outline), alpha=a)
        if state == "done" and badge:
            tr, bx, by = max(4.5 * K, r * .3), cx + r * .5, cy - r * .866
            self.d.ellipse([P(bx - tr), P(by - tr), P(bx + tr), P(by + tr)], fill=BG + (255,), outline=ACC + (255,), width=P(1.1))
            self.check(bx, by, tr * 1.0, ACC, 1.5 * K * .8)

    def sats(self, cx, cy, r, states):
        n = len(states)
        a, b, rot = r + 20 * K + 2 * K * n * .15, r + 8 * K, -0.3
        orbit = [(cx + a * math.cos(t) * math.cos(rot) - b * math.sin(t) * math.sin(rot),
                  cy + a * math.cos(t) * math.sin(rot) + b * math.sin(t) * math.cos(rot)) for t in [i / 90 * math.tau for i in range(91)]]
        self.line(orbit, INK, 38, 1.0 * K * .7)
        for i, st in enumerate(states):
            t = i / n * math.tau + 0.7
            ex, ey = a * math.cos(t), b * math.sin(t)
            x, y = cx + ex * math.cos(rot) - ey * math.sin(rot), cy + ex * math.sin(rot) + ey * math.cos(rot)
            if st == "bad":
                self.square(x, y, 4.4 * K, fill=BAD)
                self.cross(x, y, 2.0 * K * .8, BG, 1.3 * K * .8)
            elif st == "note":
                self.square(x, y, 3.6 * K, fill=(10, 15, 22), outline=WARN, width=1.2 * K * .8)
                self.square(x, y, 1.2 * K, fill=WARN)
            elif st == "na":
                self.square(x, y, 2.8 * K, outline=G1, alpha=150, width=1.0 * K * .8)
            else:
                self.square(x, y, 2.8 * K, fill=G3)

    def label(self, cx, y, name, note="", ms="", dim=False, note_color=G2):
        a = 110 if dim else 255
        self.text(cx, y, name, 12 * K, INK if not dim else G1, bold=True, alpha=a)
        if note:
            self.text(cx, y + 14 * K, note, 11 * K, note_color, alpha=a)
        if ms:
            self.text(cx, y + 27 * K, ms, 10.5 * K, G1, alpha=a)

    # ---- edges and packets
    def edge(self, a, b, ra, rb, kind="through", flow=False):
        x0, y0, x1, y1 = a[0] + ra + 3 * K, a[1], b[0] - rb - 6 * K, b[1]
        mx = (x0 + x1) / 2
        pts = bez((x0, y0), (mx, y0), (mx, y1), (x1, y1))
        col, al, w = {"through": (INK, 108, 1.1), "active": (ACC, 166, 1.5), "armed": (INK, 66, 1.1),
                      "off": (INK, 30, 1.0), "idle": (INK, 36, 1.1)}[kind]
        self.line(pts, col, al, w * K, dashed=(2 * K, 4 * K) if kind == "off" else None)
        ang = math.atan2(pts[-1][1] - pts[-4][1], pts[-1][0] - pts[-4][0])
        tip = (x1 + math.cos(ang) * 4 * K, y1 + math.sin(ang) * 4 * K)
        tri = [tip, (x1 - math.cos(ang - .45) * 6 * K + math.cos(ang) * 0, y1 - math.sin(ang - .45) * 6 * K),
               (x1 - math.cos(ang + .45) * 6 * K, y1 - math.sin(ang + .45) * 6 * K)]
        self.d.polygon([(P(x), P(y)) for x, y in tri], fill=(col + (min(255, al + 60),)))
        if flow:
            for p in (.2, .5, .8):
                x, y = pts[int(p * 70)]
                self.square(x, y, 2 * K, fill=ACC, alpha=240)

    def packet(self, src, dst, side=1, e=.5, color=WARN, size=1.0):
        dx, dy = dst[0] - src[0], dst[1] - src[1]
        d = math.hypot(dx, dy) or 1
        cx, cy = (src[0] + dst[0]) / 2 - dy / d * d * .22 * side, (src[1] + dst[1]) / 2 + dx / d * d * .22 * side

        def at(q):
            u = 1 - q
            return u * u * src[0] + 2 * u * q * cx + q * q * dst[0], u * u * src[1] + 2 * u * q * cy + q * q * dst[1]
        for s in range(7, 0, -1):
            x, y = at(max(0, e - s * .032))
            f = 1 - s / 8
            self.square(x, y, (.8 + 2.4 * f) * K * size, fill=color, alpha=int(255 * .6 * f))
        x, y = at(e)
        self.glow(x, y, 9 * K * size, color, 70)
        return x, y, size

    def finish(self, name, quality=90):
        OUT.mkdir(exist_ok=True)
        path = OUT / name
        self.im.resize((self.w, self.h), Image.LANCZOS).save(path, quality=quality, subsampling=0, optimize=True)
        print(f"{name}: {self.w}x{self.h}, {path.stat().st_size / 1024:.0f} KB")


# ------------------------------------------------------------------ pictures
R = 34


def banner():
    s = Scene(1600, 560)
    s.hexdump(seed=3, alpha=22, band=(232, 120, 120))
    ny, nx = 372, [150, 392, 634, 876, 1148, 1148, 1450]
    lane = 86
    pos = {"detect": (nx[0], ny), "read": (nx[1], ny), "strings": (nx[2], ny), "secrets": (nx[3], ny),
           "binary": (nx[4], ny - lane), "apk": (nx[5], ny + lane), "summary": (nx[6], ny)}
    pk = [((pos["strings"]), pos["summary"], 1, .46), (pos["secrets"], pos["summary"], -1, .30), (pos["binary"], pos["summary"], 1, .62)]
    s.glow(*pos["summary"], R * 1.25, WARN, 38)
    s.apply_glow()
    for a, b, ra, rb, kind in [("detect", "read", R, R, "through"), ("read", "strings", R, R, "through"), ("strings", "secrets", R, R, "through"),
                               ("secrets", "binary", R, R, "through"), ("secrets", "apk", R, R, "off"),
                               ("binary", "summary", R, R * 1.25, "through"), ("apk", "summary", R, R * 1.25, "off")]:
        s.edge(pos[a], pos[b], ra, rb, kind)
    for i, (nm, st) in enumerate([("detect", "done"), ("read", "done"), ("strings", "done"), ("secrets", "done"), ("binary", "done"), ("apk", "skipped")]):
        s.node(*pos[nm], R, st, f"{i + 1:02d}" if st != "skipped" else "06")
    s.node(*pos["summary"], R * 1.25, "done", "3", outline=WARN)
    s.sats(*pos["strings"], R, ["bad", "note", "note", "na"])
    s.sats(*pos["secrets"], R, ["ok", "na"])
    s.sats(*pos["binary"], R, ["ok", "ok", "bad", "ok", "ok", "bad", "bad"])
    for nm, note, ms, off in [("detect", "pe", "0.36 ms", 26), ("read", "352.0 KB", "0.50 ms", 26), ("strings", "3,607 strings", "24 ms", 40), ("secrets", "0 matches", "11 ms", 40)]:
        s.label(pos[nm][0], pos[nm][1] + R + off, nm, note, ms)
    s.label(pos["binary"][0], pos["binary"][1] + R + 40, "binary", "PE AMD64", "3.0 ms")
    s.label(pos["apk"][0], pos["apk"][1] + R + 26, "apk", "skipped", dim=True)
    s.label(pos["summary"][0], pos["summary"][1] + R * 1.25 + 26, "summary", "MEDIUM 3", "0.00 ms", note_color=WARN)
    for src, dst, side, e in pk:
        x, y, size = s.packet(src, dst, side, e)[:3]
        s.square(x, y, 3.8 * K, fill=WARN)
    # wordmark
    mark = hex_pts(112, 112, 30)
    s.line(mark + [mark[0]], ACC, 255, 2.4 * K)
    s.square(112, 112, 3.2 * K, fill=ACC)
    s.text(168, 110, "re-audit", 74, INK, bold=True, anchor="lm")
    s.text(100, 178, "static triage for binaries and APKs  ·  CLI + MCP server", 22, G2, anchor="lm")
    s.finish("banner.jpg")


def ch01():                                          # why it hurts: raw bytes everywhere, nothing connected
    s = Scene(1600, 320)
    s.hexdump(seed=11, alpha=20, boost=(0, 820, 80), band=(70, 130, 110))
    s.apply_glow()
    nodes = [(900, 96, 27, "pending"), (1060, 214, 34, "pending"), (1230, 98, 26, "pending"), (1370, 214, 31, "failed"), (1510, 112, 25, "pending")]
    for (x0, y0, r0, _), (x1, y1, r1, _) in zip(nodes, nodes[1:]):
        for t0, t1 in ((.18, .36), (.62, .80)):                      # stubs that never meet
            a = (x0 + (x1 - x0) * t0, y0 + (y1 - y0) * t0)
            b = (x0 + (x1 - x0) * t1, y0 + (y1 - y0) * t1)
            s.line([a, b], G1, 120, 1.2 * K, dashed=(3 * K, 4 * K))
    for x, y, r, st in nodes:
        s.node(x, y, r, st, "?" if st == "pending" else "")
    s.finish("ch01.jpg")


def ch02():                                          # what changes: one connected, running pipeline
    s = Scene(1600, 320)
    s.hexdump(seed=29, alpha=20, band=(250, 120, 110))
    xs, y = [170, 420, 670, 920, 1170, 1430], 160
    s.glow(xs[3], y, R * 1.1, ACC, 70)
    s.apply_glow()
    kinds = ["through", "through", "through", "active", "idle"]
    for i in range(5):
        s.edge((xs[i], y), (xs[i + 1], y), R, R * (1.25 if i == 4 else 1), kinds[i], flow=(kinds[i] == "active"))
    states = ["done", "done", "done", "running", "pending"]
    for i in range(5):
        s.node(xs[i], y, R, states[i], f"{i + 1:02d}")
    s.node(xs[5], y, R * 1.25, "pending", "0")
    s.sats(xs[2], y, R, ["ok", "note", "ok", "ok"])
    p = s.packet((xs[2], y), (xs[5], y), -1, .52)
    s.apply_glow()
    s.square(p[0], p[1], 3.8 * K, fill=WARN)
    s.finish("ch02.jpg")


def ch03():                                          # trust: 83 passed, 1 skipped (as of the README's date)
    passed, skipped = 83, 1
    s = Scene(1600, 320)
    s.hexdump(seed=47, alpha=18, band=(160, 120, 110))
    s.apply_glow()
    r, gap, cols = 17, 1.32, 28
    dx, dy = 1.5 * r * gap, 1.732 * r * gap
    total, rows = passed + skipped, math.ceil((passed + skipped) / cols)
    x0, y0 = 800 - (cols - 1) * dx / 2, 160 - ((rows - 1) * dy + dy / 2) / 2
    skip_at, n = 61, 0
    for row in range(rows):
        for c in range(cols):
            if n >= total:
                break
            x, y = x0 + c * dx, y0 + row * dy + (c % 2) * dy / 2
            if n == skip_at:
                s.node(x, y, r, "skipped", badge=False, skip_alpha=200)
            else:
                s.node(x, y, r, "done", badge=False)
                s.check(x, y, r * .8, ACC, 1.5 * K * .7)
            n += 1
    s.finish("ch03.jpg")


def ch04():                                          # scope: four zeros
    s = Scene(1600, 320)
    s.hexdump(seed=61, alpha=18, band=(250, 110, 100))
    s.apply_glow()
    xs = [380, 660, 940, 1220]
    for a, b in zip(xs, xs[1:]):
        s.line([(a + 62, 160), (b - 62, 160)], G1, 110, 1.2 * K, dashed=(2 * K, 5 * K))
    for x in xs:
        s.node(x, 160, 48, "done", "0", outline=G2, badge=False)
    s.finish("ch04.jpg")


def ch05():                                          # get started: one source fans out, then back into the report
    s = Scene(1600, 320)
    s.hexdump(seed=79, alpha=20, band=(70, 110, 110))
    src, b_, a_, sm = (220, 160), (560, 92), (560, 228), (900, 160)
    s.glow(*src, R * 1.4, ACC, 80)
    s.glow(*sm, R * 1.3, WARN, 36)
    s.apply_glow()
    s.edge(src, b_, 44, R, "active", flow=True)
    s.edge(src, a_, 44, R, "off")
    s.edge(b_, sm, R, R * 1.25, "through")
    s.edge(a_, sm, R, R * 1.25, "off")
    s.node(*src, 44, "running", "01")
    s.node(*b_, R, "done", "02")
    s.node(*a_, R, "skipped", "03")
    s.node(*sm, R * 1.25, "done", "3", outline=WARN)
    outs = [(1180, 78), (1300, 160), (1420, 242)]                    # one result, three ways to look at it
    for i, (x, y) in enumerate(outs):
        s.line(bez((sm[0] + R * 1.25 + 4, sm[1]), (1010, sm[1]), (1060, y), (x - 30, y)), INK, 70, 1.1 * K)
        s.node(x, y, 25, "done", "", badge=False)
        s.square(x, y, 3 * K, fill=G3)
    s.finish("ch05.jpg")


def ch06():                                          # operations: a loop that keeps itself checked
    s = Scene(1600, 320)
    s.hexdump(seed=97, alpha=20, band=(250, 120, 110))
    cx, cy, rad, rr = 800, 160, 108, 30
    ring = [(cx + rad * 1.9 * math.cos(math.tau * i / 6 - math.pi / 2), cy + rad * math.sin(math.tau * i / 6 - math.pi / 2)) for i in range(6)]
    s.glow(*ring[2], rr * 1.2, ACC, 70)
    s.apply_glow()
    packets = []
    for i in range(6):
        a, b = ring[i], ring[(i + 1) % 6]
        mid = ((a[0] + b[0]) / 2, (a[1] + b[1]) / 2)
        pull = ((cx - mid[0]) * .12, (cy - mid[1]) * .12)
        pts = bez((a[0] + (b[0] - a[0]) * .24, a[1] + (b[1] - a[1]) * .24), (mid[0] + pull[0], mid[1] + pull[1]),
                  (mid[0] + pull[0], mid[1] + pull[1]), (a[0] + (b[0] - a[0]) * .76, a[1] + (b[1] - a[1]) * .76), 30)
        s.line(pts, ACC if i == 2 else INK, 150 if i == 2 else 70, 1.2 * K)
        ang = math.atan2(pts[-1][1] - pts[-3][1], pts[-1][0] - pts[-3][0])
        e = pts[-1]
        s.d.polygon([(P(e[0] + math.cos(ang) * 4 * K), P(e[1] + math.sin(ang) * 4 * K)),
                     (P(e[0] - math.cos(ang - .5) * 5 * K), P(e[1] - math.sin(ang - .5) * 5 * K)),
                     (P(e[0] - math.cos(ang + .5) * 5 * K), P(e[1] - math.sin(ang + .5) * 5 * K))], fill=(ACC if i == 2 else INK) + (150 if i == 2 else 90,))
    for i, p in enumerate(ring):
        s.node(p[0], p[1], rr, "running" if i == 2 else "done", "", badge=True)
    s.finish("ch06.jpg")


if __name__ == "__main__":
    for fn in (banner, ch01, ch02, ch03, ch04, ch05, ch06):
        fn()
