#!/usr/bin/env python3
"""agent-door logo v2: 5 concepts. Writes SVG sources, renders PNG with headless Chrome."""
import math, os, subprocess, sys

OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(OUT, "build")
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


# ---------------------------------------------------------------- helpers
def squircle(cx=512, cy=512, a=412, n=5.0, N=360):
    pts = []
    for i in range(N):
        t = 2 * math.pi * i / N
        c, s = math.cos(t), math.sin(t)
        x = cx + a * math.copysign(abs(c) ** (2 / n), c)
        y = cy + a * math.copysign(abs(s) ** (2 / n), s)
        pts.append(f"{x:.1f} {y:.1f}")
    return "M" + " L".join(pts) + " Z"


SQ = "M285 100 H739 C841.2 100 924 182.8 924 285 V739 C924 841.2 841.2 924 739 924 H285 C182.8 924 100 841.2 100 739 V285 C100 182.8 182.8 100 285 100 Z"


def icon(body, defs="", bg="#333", gloss=0.16, rim=0.14):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
<defs>
  <clipPath id="sq"><path d="{SQ}"/></clipPath>
  <filter id="tileShadow" x="-20%" y="-20%" width="140%" height="140%">
    <feDropShadow dx="0" dy="10" stdDeviation="12" flood-color="#000" flood-opacity=".30"/>
  </filter>
  <linearGradient id="gloss" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#fff" stop-opacity="{gloss}"/>
    <stop offset=".5" stop-color="#fff" stop-opacity="0"/>
  </linearGradient>
  {defs}
</defs>
<path d="{SQ}" fill="{bg}" filter="url(#tileShadow)"/>
<g clip-path="url(#sq)">
{body}
  <rect x="0" y="0" width="1024" height="1024" fill="url(#gloss)"/>
  <path d="{SQ}" fill="none" stroke="#fff" stroke-opacity="{rim}" stroke-width="4"/>
</g>
</svg>
"""


def blur(id_, sd):
    return f'<filter id="{id_}" filterUnits="userSpaceOnUse" x="-100" y="-100" width="1224" height="1224"><feGaussianBlur stdDeviation="{sd}"/></filter>'


def menubar(body, extra_defs=""):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16">
<defs>{extra_defs}</defs>
<g fill="#000">{body}</g>
</svg>
"""


# ================================================================ A 灯の門
def concept_a():
    arch = "M330 802 V430 A182 182 0 0 1 694 430 V802 Z"
    outer = "M282 816 V430 A230 230 0 0 1 742 430 V816 Z"
    left = "330,802 500,802 509,240 330,240"
    right = "515,240 694,240 694,802 524,802"
    gap = "509,248 515,248 524,802 500,802"
    defs = f"""
  <linearGradient id="aBg" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#2a3870"/><stop offset=".62" stop-color="#151c42"/><stop offset="1" stop-color="#0b1029"/>
  </linearGradient>
  <radialGradient id="aHalo" cx="512" cy="520" r="420" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#ffb35c" stop-opacity=".30"/><stop offset=".55" stop-color="#ff9a4a" stop-opacity=".08"/><stop offset="1" stop-color="#ff9a4a" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="aFrame" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#5a6799"/><stop offset="1" stop-color="#262f5a"/>
  </linearGradient>
  <linearGradient id="aWoodL" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="#1b2348"/><stop offset=".85" stop-color="#2d3a6b"/><stop offset="1" stop-color="#7a5a52"/>
  </linearGradient>
  <linearGradient id="aWoodR" x1="1" y1="0" x2="0" y2="0">
    <stop offset="0" stop-color="#18203f"/><stop offset=".85" stop-color="#2a3665"/><stop offset="1" stop-color="#7a5a52"/>
  </linearGradient>
  <linearGradient id="aCore" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#fffaf0"/><stop offset=".5" stop-color="#ffe3a6"/><stop offset="1" stop-color="#ffb457"/>
  </linearGradient>
  <linearGradient id="aFloor" x1="0" y1="802" x2="0" y2="930" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#ffd28a" stop-opacity=".85"/><stop offset="1" stop-color="#ff9a45" stop-opacity="0"/>
  </linearGradient>
  <linearGradient id="aStep" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#6b77a8"/><stop offset="1" stop-color="#2b335c"/>
  </linearGradient>
  <clipPath id="aArch"><path d="{arch}"/></clipPath>
  {blur('aB8', 8)}{blur('aB24', 24)}{blur('aB60', 60)}
  <filter id="aDrop" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#050818" flood-opacity=".55"/></filter>
"""
    panels = ""
    for x0, x1 in ((362, 474), (552, 662)):
        for y0, y1 in ((462, 612), (642, 770)):
            panels += f'<rect x="{x0}" y="{y0}" width="{x1-x0}" height="{y1-y0}" rx="10" fill="#000" fill-opacity=".16" stroke="#0b1029" stroke-opacity=".55" stroke-width="4"/>'
            panels += f'<path d="M{x0+4} {y1-2} H{x1-4} M{x1-2} {y0+4} V{y1-4}" stroke="#8b97c8" stroke-opacity=".28" stroke-width="2.5" fill="none"/>'
    body = f"""
  <rect width="1024" height="1024" fill="url(#aBg)"/>
  <circle cx="512" cy="520" r="420" fill="url(#aHalo)"/>
  <rect x="0" y="816" width="1024" height="208" fill="#070a1d" fill-opacity=".55"/>
  <polygon points="500,802 524,802 700,940 324,940" fill="url(#aFloor)" filter="url(#aB8)"/>
  <g filter="url(#aDrop)">
    <path d="{outer}" fill="url(#aFrame)"/>
  </g>
  <path d="M286 816 V430 A226 226 0 0 1 738 430" fill="none" stroke="#b9c3ef" stroke-opacity=".35" stroke-width="3"/>
  <path d="{arch}" fill="#05081a"/>
  <g clip-path="url(#aArch)">
    <polygon points="{left}" fill="url(#aWoodL)"/>
    <polygon points="{right}" fill="url(#aWoodR)"/>
    {panels}
    <circle cx="482" cy="604" r="11" fill="#d9a560" stroke="#3a2a1c" stroke-width="3"/>
    <circle cx="542" cy="604" r="11" fill="#d9a560" stroke="#3a2a1c" stroke-width="3"/>
    <path d="M330 432 A182 182 0 0 1 694 432" fill="none" stroke="#000" stroke-opacity=".35" stroke-width="18"/>
  </g>
  <polygon points="{gap}" fill="#ffb457" filter="url(#aB60)" opacity=".9"/>
  <polygon points="{gap}" fill="#ffc874" filter="url(#aB24)"/>
  <polygon points="{gap}" fill="#ffe2a2" filter="url(#aB8)"/>
  <polygon points="{gap}" fill="url(#aCore)"/>
  <rect x="262" y="800" width="500" height="22" rx="6" fill="url(#aStep)"/>
  <rect x="262" y="800" width="500" height="3" fill="#c9d1f5" fill-opacity=".45"/>
  <polygon points="500,822 524,822 560,836 464,836" fill="#ffd28a" fill-opacity=".5" filter="url(#aB8)"/>
"""
    mb = """<clipPath id="c"><path d="M3 13V7.5a5 5 0 0 1 10 0V13z"/></clipPath>
"""
    mbody = """<g clip-path="url(#c)"><polygon points="0,0 7.3,0 6.8,13 0,13"/><polygon points="8.7,0 16,0 16,13 9.2,13"/></g>
<polygon points="6.8,14 9.2,14 11.5,15.6 4.5,15.6"/>"""
    return dict(
        id="a", name="灯の門", en="Door of Light",
        line="閉じた門の細いすき間から、灯りがこぼれる。外へ出るものは、必ずこの一筋の光の前を通る。門番は静かに見ている。",
        svg=icon(body, defs, bg="#151c42", gloss=0.10, rim=0.10),
        mb=menubar(mbody, mb))


# ================================================================ B 鍵穴の目
def concept_b():
    hole = "M512 330 A112 112 0 0 1 568 539 L602 742 Q604 756 590 756 H434 Q420 756 422 742 L456 539 A112 112 0 0 1 512 330 Z"
    rings = "".join(
        f'<circle cx="512" cy="512" r="{r}" fill="none" stroke="{"#fff" if i % 2 else "#4a300c"}" stroke-opacity="{0.07 if i % 2 else 0.06}" stroke-width="2"/>'
        for i, r in enumerate(range(24, 300, 5)))
    fibres = "".join(
        f'<line x1="{512+34*math.cos(t):.1f}" y1="{442+34*math.sin(t):.1f}" x2="{512+76*math.cos(t):.1f}" y2="{442+76*math.sin(t):.1f}" stroke="#e8fffb" stroke-opacity=".22" stroke-width="2.2"/>'
        for t in [i * math.pi / 18 for i in range(36)])
    screws = ""
    for ang in (225, 315, 45, 135):
        t = math.radians(ang)
        cx, cy = 512 + 240 * math.cos(t), 512 + 240 * math.sin(t)
        screws += f'<g transform="translate({cx:.1f} {cy:.1f})"><circle r="19" fill="#6b4a1c" fill-opacity=".55" transform="translate(0 3)"/><circle r="18" fill="url(#bScrew)"/><line x1="-12" y1="-6" x2="12" y2="6" stroke="#5a3a10" stroke-width="5" stroke-linecap="round"/><line x1="-11" y1="-3" x2="11" y2="8" stroke="#fff4d0" stroke-opacity=".5" stroke-width="2"/></g>'
    defs = f"""
  <linearGradient id="bBg" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#245a55"/><stop offset="1" stop-color="#0c2a2a"/>
  </linearGradient>
  <radialGradient id="bPlate" cx="420" cy="330" r="460" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#fff0c2"/><stop offset=".35" stop-color="#e9c477"/><stop offset=".75" stop-color="#b98638"/><stop offset="1" stop-color="#7d5420"/>
  </radialGradient>
  <linearGradient id="bBevel" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#fff4d2"/><stop offset=".5" stop-color="#c79a4c"/><stop offset="1" stop-color="#5e3d12"/>
  </linearGradient>
  <radialGradient id="bScrew" cx=".35" cy=".3" r=".8">
    <stop offset="0" stop-color="#fff2c8"/><stop offset=".6" stop-color="#c99a4a"/><stop offset="1" stop-color="#7a521c"/>
  </radialGradient>
  <radialGradient id="bHole" cx="512" cy="460" r="320" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#0c2b2d"/><stop offset="1" stop-color="#020607"/>
  </radialGradient>
  <radialGradient id="bIris" cx="512" cy="442" r="80" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#d4fff6"/><stop offset=".42" stop-color="#4fe3c9"/><stop offset=".8" stop-color="#11807c"/><stop offset="1" stop-color="#063d40"/>
  </radialGradient>
  <clipPath id="bHoleClip"><path d="{hole}"/></clipPath>
  <clipPath id="bPlateClip"><circle cx="512" cy="512" r="298"/></clipPath>
  {blur('bB6', 6)}{blur('bB30', 30)}
  <filter id="bDrop" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="18" stdDeviation="20" flood-color="#021313" flood-opacity=".6"/></filter>
"""
    body = f"""
  <rect width="1024" height="1024" fill="url(#bBg)"/>
  <circle cx="512" cy="300" r="420" fill="#5fd6c2" fill-opacity=".08"/>
  <circle cx="512" cy="512" r="312" fill="url(#bBevel)" filter="url(#bDrop)"/>
  <circle cx="512" cy="512" r="298" fill="url(#bPlate)"/>
  <g clip-path="url(#bPlateClip)">{rings}</g>
  <circle cx="512" cy="512" r="298" fill="none" stroke="#5e3d12" stroke-opacity=".5" stroke-width="3"/>
  {screws}
  <path d="{hole}" fill="#fff3cf" fill-opacity=".75" transform="translate(0 6)"/>
  <path d="{hole}" fill="#4a300c" transform="translate(0 -3)"/>
  <path d="{hole}" fill="url(#bHole)"/>
  <g clip-path="url(#bHoleClip)">
    <circle cx="512" cy="442" r="120" fill="#3fe0c4" fill-opacity=".45" filter="url(#bB30)"/>
    <ellipse cx="512" cy="760" rx="80" ry="60" fill="#3fe0c4" fill-opacity=".22" filter="url(#bB30)"/>
    <circle cx="512" cy="442" r="80" fill="url(#bIris)"/>
    {fibres}
    <circle cx="512" cy="442" r="80" fill="none" stroke="#032a2c" stroke-width="6"/>
    <circle cx="512" cy="442" r="31" fill="#021416"/>
    <ellipse cx="540" cy="414" rx="15" ry="11" fill="#fff" transform="rotate(-25 540 414)"/>
    <circle cx="490" cy="468" r="5" fill="#fff" fill-opacity=".55"/>
    <path d="{hole}" fill="none" stroke="#000" stroke-opacity=".7" stroke-width="22" filter="url(#bB6)" transform="translate(0 8)"/>
  </g>
"""
    mb = """<mask id="m"><rect width="16" height="16" fill="#fff"/><circle cx="8" cy="6" r="2.9" fill="#000"/></mask>"""
    mbody = """<g mask="url(#m)"><circle cx="8" cy="6" r="5.4"/><path d="M5.6 9 H10.4 L11.6 14.6 Q11.7 15.3 11 15.3 H5 Q4.3 15.3 4.4 14.6 Z"/></g>
<circle cx="8" cy="6" r="1.5"/>"""
    return dict(
        id="b", name="鍵穴の目", en="Keyhole Eye",
        line="真鍮の錠前の鍵穴から、澄んだ目がのぞく。鍵を持たないものは通れない。のぞく目は、あなたの側に立っている。",
        svg=icon(body, defs, bg="#123634", gloss=0.12),
        mb=menubar(mbody, mb))


# ================================================================ C 結界
def concept_c():
    def ry(x):  # rope centre line (sags in the middle)
        u = (x - 512) / 470
        return 400 + 62 * (1 - u * u)

    xs = list(range(40, 1000, 12))
    rope_d = "M" + " L".join(f"{x} {ry(x):.1f}" for x in xs)
    lenses = ""
    for x in range(30, 1010, 46):
        y = ry(x)
        slope = math.degrees(math.atan2(ry(x + 1) - ry(x - 1), 2))
        lenses += f'<ellipse cx="{x}" cy="{y:.1f}" rx="62" ry="22" transform="rotate({slope - 58:.1f} {x} {y:.1f})" fill="url(#cStraw)" stroke="#6e4b14" stroke-opacity=".75" stroke-width="5"/>'
        lenses += f'<path d="M{x-46} {y-8:.1f} q32 -12 62 -5" transform="rotate({slope - 58:.1f} {x} {y:.1f})" fill="none" stroke="#fff6d8" stroke-opacity=".55" stroke-width="5" stroke-linecap="round"/>'

    def shide(x, top, s=1.0):
        # classic zigzag paper streamer: 4 strips joined by diagonal folds
        w, h, o, f = 50 * s, 52 * s, 26 * s, 22 * s
        parts = []
        y = top
        for k in range(4):
            x0 = x - w / 2 + (o if k % 2 else 0)
            parts.append(("strip", x0, y, w, h))
            y += h
            if k < 3:
                parts.append(("fold", x0, y, k % 2))
                y += f
        faces, shadow = "", ""
        for p in parts:
            if p[0] == "strip":
                _, x0, y0, ww, hh = p
                pts = f"{x0:.1f},{y0:.1f} {x0+ww:.1f},{y0:.1f} {x0+ww:.1f},{y0+hh:.1f} {x0:.1f},{y0+hh:.1f}"
                faces += f'<polygon points="{pts}" fill="url(#cPaperFace)"/>'
            else:
                _, x0, y0, odd = p
                if not odd:   # step right
                    pts = f"{x0:.1f},{y0:.1f} {x0+w:.1f},{y0:.1f} {x0+w+o:.1f},{y0+f:.1f} {x0+o:.1f},{y0+f:.1f}"
                else:         # step left
                    pts = f"{x0:.1f},{y0:.1f} {x0+w:.1f},{y0:.1f} {x0+w-o:.1f},{y0+f:.1f} {x0-o:.1f},{y0+f:.1f}"
                faces += f'<polygon points="{pts}" fill="url(#cFold)"/>'
            shadow += f'<polygon points="{pts}"/>'
        tie = f'<rect x="{x-w/2-4:.1f}" y="{top-10:.1f}" width="{w+8:.1f}" height="14" rx="4" fill="#b68a3c"/>'
        return f'<g transform="translate(16 18)" fill="#3b2a12" opacity=".25" filter="url(#cB10)">{shadow}</g>' + faces + tie

    paper_noise = """<filter id="cPaper" x="0" y="0" width="100%" height="100%">
    <feTurbulence type="fractalNoise" baseFrequency=".85" numOctaves="3" seed="7" result="n"/>
    <feColorMatrix in="n" type="matrix" values="0 0 0 0 .45  0 0 0 0 .38  0 0 0 0 .28  0 0 0 .9 -.32"/>
  </filter>"""
    defs = f"""
  <linearGradient id="cNight" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#1d2250"/><stop offset="1" stop-color="#3b3f78"/>
  </linearGradient>
  <linearGradient id="cWashi" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#fbf6ea"/><stop offset="1" stop-color="#eadfc7"/>
  </linearGradient>
  <linearGradient id="cPaperFace" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#ebe6dc"/>
  </linearGradient>
  <linearGradient id="cFold" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#bdb3a0"/><stop offset="1" stop-color="#e2dbcd"/>
  </linearGradient>
  <radialGradient id="cWarm" cx="512" cy="760" r="420" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#ffd58f" stop-opacity=".55"/><stop offset="1" stop-color="#ffd58f" stop-opacity="0"/>
  </radialGradient>
  <radialGradient id="cMoon" cx="720" cy="210" r="200" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#9aa6ff" stop-opacity=".45"/><stop offset="1" stop-color="#9aa6ff" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="cStraw" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#f7e2a4"/><stop offset=".55" stop-color="#d8ac54"/><stop offset="1" stop-color="#9a6d25"/>
  </linearGradient>
  <clipPath id="cRope"><path d="{rope_d}" stroke="#000" stroke-width="96" fill="none"/></clipPath>
  <mask id="cRopeMask"><path d="{rope_d}" stroke="#fff" stroke-width="94" fill="none"/></mask>
  {paper_noise}
  {blur('cB10', 10)}{blur('cB18', 18)}
"""
    sky = f"M0 0 H1024 V{ry(1024):.0f} " + " L".join(f"{x} {ry(x):.1f}" for x in reversed(xs)) + " L0 400 Z"
    stars = "".join(f'<circle cx="{x}" cy="{y}" r="{r}" fill="#fff" fill-opacity="{o}"/>' for x, y, r, o in
                    [(230, 230, 3, .7), (330, 170, 2, .5), (700, 200, 3, .6), (820, 280, 2, .5), (600, 150, 2, .4), (430, 250, 2, .35), (270, 330, 2, .35)])
    body = f"""
  <rect width="1024" height="1024" fill="url(#cWashi)"/>
  <rect width="1024" height="1024" fill="url(#cWarm)"/>
  <rect width="1024" height="1024" filter="url(#cPaper)" opacity=".55"/>
  <path d="{sky}" fill="url(#cNight)"/>
  <circle cx="720" cy="210" r="200" fill="url(#cMoon)"/>
  <mask id="cCres"><rect width="1024" height="1024" fill="#fff"/><circle cx="738" cy="198" r="31" fill="#000"/></mask>
  <circle cx="720" cy="210" r="34" fill="#eef0ff" mask="url(#cCres)"/>
  {stars}
  <path d="{rope_d}" stroke="#2a1d08" stroke-opacity=".35" stroke-width="96" fill="none" transform="translate(0 22)" filter="url(#cB18)"/>
  <path d="{rope_d}" stroke="#7a5520" stroke-width="96" fill="none"/>
  <g mask="url(#cRopeMask)">{lenses}
    <path d="{rope_d}" stroke="#4d3008" stroke-opacity=".35" stroke-width="94" fill="none" transform="translate(0 30)" />
  </g>
  {shide(312, ry(312) + 40)}
  {shide(500, ry(500) + 40, 1.08)}
  {shide(700, ry(700) + 40)}
"""
    mb = '<mask id="t"><rect width="16" height="16" fill="#fff"/><path d="M4.2 2.2 L5.8 6.8 M7.4 2.8 L9 7.4 M10.6 2.2 L12.2 6.8" stroke="#000" stroke-width="1"/></mask>'
    mbody = """<path mask="url(#t)" d="M0.5 1.8 Q8 4.6 15.5 1.8 V5.4 Q8 8.2 0.5 5.4 Z"/>
<g fill="none" stroke="#000" stroke-width="1.6" stroke-linejoin="miter">
<polyline points="4,6.5 4,9 6,10.2 6,12.4 4,13.6 4,15.6"/>
<polyline points="11,6.5 11,9 13,10.2 13,12.4 11,13.6 11,15.6"/>
</g>"""
    return dict(
        id="c", name="結界", en="Shimenawa Boundary",
        line="夜の外の世界と、あなたの手元。その境目に、しめ縄が一本張られている。越えてよいものだけが、紙垂の下をくぐる。",
        svg=icon(body, defs, bg="#efe5d0", gloss=0.10, rim=0.25),
        mb=menubar(mbody, mb))


# ================================================================ D 番所の提灯
def concept_d():
    # barrel lantern outline as cubic beziers
    top, bot, cx, w = 250, 798, 512, 248
    P = [((cx, top), (cx + 200, top), (cx + w, 380), (cx + w, 524)),
         ((cx + w, 524), (cx + w, 668), (cx + 200, bot), (cx, bot))]

    def bez(p, t):
        return tuple((1-t)**3*p[0][i] + 3*(1-t)**2*t*p[1][i] + 3*(1-t)*t*t*p[2][i] + t**3*p[3][i] for i in range(2))
    samples = [bez(p, k / 200) for p in P for k in range(201)]

    def half_w(y):
        best = min(samples, key=lambda s: abs(s[1] - y))
        return best[0] - cx
    body_d = (f"M{cx} {top} C{cx+200} {top} {cx+w} 380 {cx+w} 524 C{cx+w} 668 {cx+200} {bot} {cx} {bot} "
              f"C{cx-200} {bot} {cx-w} 668 {cx-w} 524 C{cx-w} 380 {cx-200} {top} {cx} {top} Z")
    ribs = ""
    for y in range(282, 790, 30):
        hw = half_w(y)
        sag = 10 + 6 * abs(y - 524) / 270
        ribs += f'<path d="M{cx-hw:.1f} {y} Q{cx} {y+sag*2:.1f} {cx+hw:.1f} {y}" fill="none" stroke="#8c2c10" stroke-opacity=".38" stroke-width="3.5"/>'
        ribs += f'<path d="M{cx-hw:.1f} {y+4} Q{cx} {y+4+sag*2:.1f} {cx+hw:.1f} {y+4}" fill="none" stroke="#fff3cf" stroke-opacity=".18" stroke-width="2"/>'
    defs = f"""
  <linearGradient id="dBg" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#3b1e4d"/><stop offset="1" stop-color="#150a20"/>
  </linearGradient>
  <radialGradient id="dHalo" cx="512" cy="540" r="460" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#ff8f3f" stop-opacity=".55"/><stop offset=".5" stop-color="#e2543a" stop-opacity=".16"/><stop offset="1" stop-color="#e2543a" stop-opacity="0"/>
  </radialGradient>
  <radialGradient id="dPaper" cx="490" cy="470" r="330" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#fff6d6"/><stop offset=".3" stop-color="#ffd27a"/><stop offset=".7" stop-color="#f4822e"/><stop offset="1" stop-color="#b8351b"/>
  </radialGradient>
  <linearGradient id="dCyl" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0" stop-color="#5a1206" stop-opacity=".55"/><stop offset=".25" stop-color="#5a1206" stop-opacity="0"/>
    <stop offset=".75" stop-color="#5a1206" stop-opacity="0"/><stop offset="1" stop-color="#5a1206" stop-opacity=".6"/>
  </linearGradient>
  <linearGradient id="dLacq" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#4a3434"/><stop offset=".45" stop-color="#1a0e0e"/><stop offset="1" stop-color="#070303"/>
  </linearGradient>
  <clipPath id="dBody"><path d="{body_d}"/></clipPath>
  {blur('dB30', 30)}{blur('dB14', 14)}
  <filter id="dDrop" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="16" stdDeviation="18" flood-color="#0a0410" flood-opacity=".55"/></filter>
"""
    body = f"""
  <rect width="1024" height="1024" fill="url(#dBg)"/>
  <circle cx="512" cy="540" r="460" fill="url(#dHalo)"/>
  <ellipse cx="512" cy="884" rx="230" ry="34" fill="#ff8a3d" fill-opacity=".22" filter="url(#dB30)"/>
  <path d="M512 156 V214" stroke="#0d0608" stroke-width="12"/>
  <circle cx="512" cy="132" r="22" fill="none" stroke="#0d0608" stroke-width="10"/>
  <g filter="url(#dDrop)"><path d="{body_d}" fill="url(#dPaper)"/></g>
  <g clip-path="url(#dBody)">
    {ribs}
    <rect x="200" y="200" width="624" height="640" fill="url(#dCyl)"/>
    <ellipse cx="418" cy="420" rx="46" ry="120" fill="#fff" fill-opacity=".22" filter="url(#dB14)"/>
    <g opacity=".78" fill="none" stroke="#6a1a08">
      <circle cx="512" cy="534" r="104" stroke-width="18"/>
    </g>
    <path d="M458 606 V522 A54 54 0 0 1 566 522 V606 Z" fill="#6a1a08" fill-opacity=".78"/>
    <path d="M512 476 V606" stroke="#ffcf86" stroke-opacity=".7" stroke-width="6"/>
  </g>
  <rect x="384" y="210" width="256" height="58" rx="18" fill="url(#dLacq)"/>
  <rect x="396" y="216" width="232" height="6" rx="3" fill="#fff" fill-opacity=".22"/>
  <rect x="384" y="780" width="256" height="54" rx="18" fill="url(#dLacq)"/>
  <rect x="396" y="786" width="232" height="5" rx="3" fill="#fff" fill-opacity=".18"/>
"""
    mb = """<mask id="r"><rect width="16" height="16" fill="#fff"/>
<path d="M2 6.4 Q8 7.6 14 6.4 M2 9.4 Q8 10.6 14 9.4" stroke="#000" stroke-width="1" fill="none"/></mask>"""
    mbody = """<rect x="7.4" y="0" width="1.2" height="2"/>
<rect x="4.5" y="1.6" width="7" height="1.8" rx=".5"/>
<path mask="url(#r)" d="M8 3 C11.4 3 13 5.2 13 8.2 C13 11.2 11.4 13.4 8 13.4 C4.6 13.4 3 11.2 3 8.2 C3 5.2 4.6 3 8 3 Z"/>
<rect x="4.5" y="12.8" width="7" height="1.8" rx=".5"/>"""
    return dict(
        id="d", name="番所の提灯", en="Guardhouse Lantern",
        line="番所の軒先に灯る、扉の紋の提灯。夜どおし同じ明るさで、そこに居る。灯っているあいだは、安心して忘れていい。",
        svg=icon(body, defs, bg="#26132f", gloss=0.10),
        mb=menubar(mbody, mb))


# ================================================================ E 関所
def concept_e():
    L = "M486 262 A250 250 0 0 0 486 762 Z"
    R = "M538 262 A250 250 0 0 1 538 762 Z"
    defs = f"""
  <linearGradient id="eBg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#4f63ff"/><stop offset=".55" stop-color="#5b3ff0"/><stop offset="1" stop-color="#3a1fae"/>
  </linearGradient>
  <radialGradient id="eSpot" cx="300" cy="230" r="600" gradientUnits="userSpaceOnUse">
    <stop offset="0" stop-color="#fff" stop-opacity=".28"/><stop offset="1" stop-color="#fff" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="eGlassL" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#c9c4ff"/><stop offset="1" stop-color="#8f86f2"/>
  </linearGradient>
  <linearGradient id="eGlassR" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#ffffff" stop-opacity="1"/><stop offset="1" stop-color="#e6e2ff" stop-opacity=".95"/>
  </linearGradient>
  <linearGradient id="eEdgeL" gradientUnits="userSpaceOnUse" x1="400" y1="0" x2="486" y2="0">
    <stop offset="0" stop-color="#7cffd8" stop-opacity="0"/><stop offset="1" stop-color="#7cffd8" stop-opacity=".55"/>
  </linearGradient>
  <linearGradient id="eEdgeR" gradientUnits="userSpaceOnUse" x1="624" y1="0" x2="538" y2="0">
    <stop offset="0" stop-color="#2fd6a8" stop-opacity="0"/><stop offset="1" stop-color="#2fd6a8" stop-opacity=".45"/>
  </linearGradient>
  <linearGradient id="eGate" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="#eafff8"/><stop offset=".5" stop-color="#7dffd6"/><stop offset="1" stop-color="#21d3a2"/>
  </linearGradient>
  <clipPath id="eL"><path d="{L}"/></clipPath><clipPath id="eR"><path d="{R}"/></clipPath>
  {blur('eB10', 10)}{blur('eB34', 34)}
  <filter id="eDrop" x="-30%" y="-30%" width="160%" height="160%"><feDropShadow dx="0" dy="22" stdDeviation="24" flood-color="#1a0a5c" flood-opacity=".55"/></filter>
"""
    body = f"""
  <rect width="1024" height="1024" fill="url(#eBg)"/>
  <rect width="1024" height="1024" fill="url(#eSpot)"/>
  <g filter="url(#eDrop)">
    <path d="{L}" fill="#2a1a8a" fill-opacity=".45" transform="translate(0 16)"/>
    <path d="{R}" fill="#2a1a8a" fill-opacity=".55" transform="translate(0 16)"/>
    <path d="{L}" fill="url(#eGlassL)"/>
    <path d="{R}" fill="url(#eGlassR)"/>
  </g>
  <g clip-path="url(#eL)"><rect x="380" y="250" width="106" height="520" fill="url(#eEdgeL)"/>
    <path d="{L}" fill="none" stroke="#fff" stroke-opacity=".85" stroke-width="6"/></g>
  <g clip-path="url(#eR)"><rect x="538" y="250" width="106" height="520" fill="url(#eEdgeR)"/>
    <path d="M760 360 A250 250 0 0 1 700 700" fill="none" stroke="#bdb2ff" stroke-opacity=".5" stroke-width="22" filter="url(#eB10)"/>
    <path d="{R}" fill="none" stroke="#fff" stroke-width="6"/></g>
  <rect x="496" y="378" width="32" height="268" rx="16" fill="#5effd0" filter="url(#eB34)"/>
  <rect x="496" y="378" width="32" height="268" rx="16" fill="#7dffd6" filter="url(#eB10)" opacity=".9"/>
  <rect x="498" y="380" width="28" height="264" rx="14" fill="url(#eGate)"/>
  <rect x="504" y="392" width="8" height="120" rx="4" fill="#fff" fill-opacity=".8"/>
"""
    mb = ""
    mbody = """<path d="M6 2.5 A5.5 5.5 0 0 0 6 13.5 Z" fill-opacity=".5"/>
<path d="M10 2.5 A5.5 5.5 0 0 1 10 13.5 Z"/>
<rect x="7" y="5" width="2" height="6" rx="1"/>"""
    return dict(
        id="e", name="関所", en="Checkpoint",
        line="向こうの世界と、こちらの世界。二つの半円のあいだに、細い関所の灯がひとつ。通るものは必ずここで確かめられる。",
        svg=icon(body, defs, bg="#4b3ae0", gloss=0.08),
        mb=menubar(mbody, mb))


CONCEPTS = [concept_a(), concept_b(), concept_c(), concept_d(), concept_e()]


# ---------------------------------------------------------------- render
def shot(html_path, png, w, h, scale=1):
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--default-background-color=00000000", f"--window-size={w},{h}",
                    f"--force-device-scale-factor={scale}", f"--screenshot={png}",
                    "file://" + html_path], check=True, capture_output=True)


def render_svg(svg_path, png, size):
    html = os.path.join(BUILD, "_r.html")
    with open(html, "w") as f:
        inner, pad = (16, 1) if size == 18 else (size, 0)
        f.write(f'<html><body style="margin:0;background:transparent"><img src="file://{svg_path}" width="{inner}" height="{inner}" style="display:block;margin:{pad}px"></body></html>')
    shot(html, png, size, size)


def main():
    only = sys.argv[1:]
    for c in CONCEPTS:
        if only and c["id"] not in only:
            continue
        stem = f'{c["id"]}-{c["en"].lower().replace(" ", "-")}'
        c["stem"] = stem
        sp = os.path.join(OUT, f"{stem}.svg")
        open(sp, "w").write(c["svg"])
        mp = os.path.join(OUT, f"{stem}-menubar.svg")
        open(mp, "w").write(c["mb"])
        render_svg(sp, os.path.join(OUT, f"{stem}.png"), 1024)
        for s in (16, 18, 32):
            render_svg(mp, os.path.join(OUT, f"{stem}-menubar-{s}.png"), s)
        print("ok", stem)


if __name__ == "__main__":
    main()
