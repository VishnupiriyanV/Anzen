"""Generates the Anzen logo SVGs. python3 build.py"""
import math
INK, SHU, WASHI = "#1B1A19", "#E03C28", "#F6F1E7"

def bez(p, t):
    (a, b), (c, d), (e, f), (g, h) = p; u = 1 - t
    return (u**3*a + 3*u*u*t*c + 3*u*t*t*e + t**3*g, u**3*b + 3*u*u*t*d + 3*u*t*t*f + t**3*h)

def stroke(p, w, k, n=64):
    L, R = [], []
    for i in range(n + 1):
        t = i / n; x, y = bez(p, t)
        x0, y0 = bez(p, max(0, t - 1e-3)); x1, y1 = bez(p, min(1, t + 1e-3))
        dx, dy = x1 - x0, y1 - y0; m = math.hypot(dx, dy) or 1; nx, ny = -dy / m, dx / m
        a, b, c = w; ww = max(k[1], (a*(1-t)**2 + 2*b*t*(1-t) + c*t*t) * k[0])
        L.append((x + nx*ww/2, y + ny*ww/2)); R.append((x - nx*ww/2, y - ny*ww/2))
    return "M" + " L".join(f"{x:.1f} {y:.1f}" for x, y in L + R[::-1]) + " Z"

def cap(p, t, r, k):
    x, y = bez(p, t); r *= k[0]
    return f"M{x-r:.1f} {y:.1f} a{r:.1f} {r:.1f} 0 1 0 {2*r:.1f} 0 a{r:.1f} {r:.1f} 0 1 0 {-2*r:.1f} 0 Z"

DOT = (((120, 22), (132, 32), (140, 44), (134, 58)), (9, 22, 15), [(0, 4.5), (1, 7.5)])
BODY = [
 (((44, 78), (48, 94), (48, 108), (42, 122)), (20, 16, 5), [(0, 10)]),            # roof, left
 (((50, 84), (110, 80), (170, 76), (212, 70)), (16, 12, 18), [(0, 8)]),           # roof, bar
 (((210, 70), (222, 84), (212, 104), (192, 124)), (20, 14, 4), [(0, 10)]),        # roof, hook
 (((114, 108), (102, 134), (88, 158), (74, 178)), (14, 19, 18), [(0, 7)]),        # 女 く, down
 (((73, 177), (112, 192), (152, 212), (196, 238)), (18, 18, 3), [(0, 9)]),        # 女 く, sweep
 (((166, 116), (162, 162), (132, 212), (58, 240)), (18, 14, 2), [(0, 9)]),        # 女 ノ
 (((40, 172), (100, 168), (160, 163), (218, 158)), (13, 11, 16), [(0, 6.5), (1, 8)]),  # 女 horizontal
]
DY = -3  # optical centre: lift the ink slightly

def paths(group, k):
    d = []
    for p, w, cs in group:
        p = tuple((x, y + DY) for x, y in p)
        d.append(stroke(p, w, k)); d += [cap(p, t, r, k) for t, r in cs]
    return " ".join(d)

def symbol(k=(1, 0), body=INK, dot=INK, bg=None, scale=None):
    tile = f'<rect width="256" height="256" rx="56" fill="{bg}"/>' if bg else ""
    if bg:  # icon tile: shrink the ink to sit inside the tile with margin
        g0, g1 = '<g transform="translate(128 128) scale(0.7) translate(-128 -128)">', "</g>"
    elif scale:
        g0, g1 = f'<g transform="translate(128 128) scale({scale}) translate(-128 -128)">', "</g>"
    else:
        g0 = g1 = ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">{tile}{g0}'
            f'<path fill="{body}" d="{paths(BODY, k)}"/><path fill="{dot}" d="{paths([DOT], k)}"/>{g1}</svg>\n')

# wordmark "anzen": monoline geometric lowercase, stroke 18, x-height 100
SW = 18
LET = {
 "a": (100, "M91 9 V91 M91 50 A41 41 0 1 1 91 49.9"),
 "n": (88,  "M9 91 V9 M9 44 A35 35 0 0 1 79 44 V91"),
 "z": (88,  "M9 9 H79 L9 91 H79"),
 "e": (100, "M9 50 H91 A41 41 0 1 0 79 79"),
}
def wordmark_g(color, x0=0, y0=0, s=1.0, gap=24):
    out, x = [], 0
    for ch in "anzen":
        w, d = LET[ch]
        out.append(f'<path transform="translate({x} 0)" d="{d}"/>'); x += w + gap
    width = x - gap
    g = (f'<g transform="translate({x0} {y0}) scale({s})" fill="none" stroke="{color}" stroke-width="{SW}" '
         f'stroke-linecap="round" stroke-linejoin="round">{"".join(out)}</g>')
    return g, width

SEAL = (f'<g><rect x="212" y="196" width="40" height="40" rx="3" fill="{SHU}"/>'
        '<g fill="none" stroke="{bg}" stroke-width="2.6" stroke-linecap="square">'
        '<rect x="216.5" y="200.5" width="31" height="31"/>'
        '<path d="M232 205 L221 215 M232 205 L243 215 M224 219 H240 M225 224.5 H239 M222 230 H242 M232 219 V230"/></g></g>')
def seal(bg): return SEAL.replace("{bg}", bg)

def inner(svg):  # symbol svg -> inner markup
    return svg.split(">", 1)[1].rsplit("</svg>", 1)[0]

def horizontal(body, dot, word, sealbg="#FFFFFF", with_seal=False):
    g, w = wordmark_g(word, 274, 98, 0.6)
    W = 274 + w * 0.6
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="28 0 {W - 22:.0f} 256">'
            f'{inner(symbol(body=body, dot=dot))}{seal(sealbg) if with_seal else ''}{g}</svg>\n')

def stacked(body, dot, word, sealbg="#FFFFFF"):
    s = 0.5; g, w = wordmark_g(word, 0, 0, s); W = max(256, w * s) + 30
    sx = W / 2 - 128; wx = W / 2 - w * s / 2
    g, _ = wordmark_g(word, wx, 290, s)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W:.0f} 350">'
            f'<g transform="translate({sx:.1f} 0)">{inner(symbol(body=body, dot=dot))}</g>{g}</svg>\n')

def word_only(color):
    g, w = wordmark_g(color)
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} 100">{g}</svg>\n'

files = {
 "anzen-symbol-black.svg": symbol(),
 "anzen-symbol-reversed.svg": symbol(k=(0.94, 0), body=WASHI, dot=WASHI),
 "anzen-symbol-small.svg": symbol(k=(1.5, 9), scale=0.86),
 "anzen-icon.svg": symbol(k=(1.25, 6), body=INK, dot=INK, bg=WASHI),
 "anzen-icon-dark.svg": symbol(k=(1.2, 6), body=WASHI, dot=WASHI, bg=INK),
 "anzen-horizontal.svg": horizontal(INK, INK, INK),
 "anzen-horizontal-reversed.svg": horizontal(WASHI, WASHI, WASHI, sealbg=INK),
 "anzen-stacked.svg": stacked(INK, INK, INK),
 "anzen-wordmark.svg": word_only(INK),
}
import os; os.makedirs("svg", exist_ok=True)
for name, s in files.items(): open(f"svg/{name}", "w").write(s)
print("\n".join(files))
