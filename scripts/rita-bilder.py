#!/usr/bin/env python3
"""Ritar testsidans bilder som ren SVG, på svenska och engelska.

    python3 -I scripts/rita-bilder.py             # skriver web/bilder/*.svg
    python3 -I scripts/rita-bilder.py --kontrast  # och skriver kontrasten för varje textstil

Bilderna har bara former och text med presentationsattribut (inga style-
element, inga style-attribut, inga bitmappar, inga typsnitt utifrån), så de
fungerar under serverns CSP. Varje text ritas med en känd bakgrund, och
--kontrast räknar WCAG-kontrasten för varje kombination av färg, bakgrund och
storlek som förekommer.

Bredden 560 för de förklarande bilderna och diagrammen är vald så att texten
(minst 20 px i bilden) blir minst cirka 12,8 px på en telefon som är 390 px
bred. Varje bild är också en länk till sig själv på sidorna, så att den går att
öppna och förstora.
"""

import math
import os
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "web", "bilder")

FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, 'Noto Sans', 'Liberation Sans', sans-serif"
MONO = "ui-monospace, 'DejaVu Sans Mono', 'Liberation Mono', Menlo, Consolas, monospace"

INK = "#14202b"
MUTED = "#3a4a58"
WHITE = "#ffffff"
BLUE = "#1f5fa8"
BLUE_BG = "#eef4fb"
BLUE_LINE = "#9db4cc"
GREEN = "#1d7a46"
GREEN_BG = "#eaf5ee"
BROWN = "#8a4b0f"
BROWN_BG = "#fdf6ec"
BROWN_LINE = "#c08a4a"
RED = "#9b2c2c"
GREY_BG = "#f3f4f6"
GREY_LINE = "#9aa5b1"
CELL = "#c9d1da"

# (fill, background, size, weight) for every text drawn, all pictures.
STYLES = set()


class Svg:
    def __init__(self, w, h, title):
        self.w, self.h, self.title = w, h, title
        self.parts = []
        self.rect(0, 0, w, h, WHITE)

    def rect(self, x, y, w, h, fill, stroke=None, rx=0, sw=2, dash=None):
        s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}"'
        if rx:
            s += f' rx="{rx}"'
        s += f' fill="{fill}"'
        if stroke:
            s += f' stroke="{stroke}" stroke-width="{sw}"'
        if dash:
            s += f' stroke-dasharray="{dash}"'
        self.parts.append(s + "/>")

    def head(self, x, y, w, h, color, label, bg_body, rx=16, size=30):
        """A panel with a coloured title bar 64 high."""
        self.rect(x, y, w, h, bg_body, color, rx, 3)
        self.rect(x, y, w, 64, color, None, rx)
        self.rect(x, y + 32, w, 32, color)
        self.text(x + 32, y + 44, label, size, WHITE, color, 700)

    def text(self, x, y, s, size, fill, bg, weight=400, anchor="start", mono=False):
        STYLES.add((fill, bg, size, weight))
        fam = MONO if mono else FONT
        a = f' text-anchor="{anchor}"' if anchor != "start" else ""
        wt = f' font-weight="{weight}"' if weight != 400 else ""
        famattr = f' font-family="{fam}"' if mono else ""
        self.parts.append(
            f'<text x="{x}" y="{y}" font-size="{size}"{wt} fill="{fill}"{a}{famattr}>{escape(s)}</text>'
        )
        # Rough width check (system sans: about 0.56 em, bold 0.6, mono 0.61).
        per = 0.61 if mono else (0.6 if weight >= 600 else 0.56)
        width = len(s) * size * per
        left = x - (width if anchor == "end" else width / 2 if anchor == "middle" else 0)
        if left < 0 or left + width > self.w:
            print(f"varning: {self.title}: texten kan gå utanför bilden: {s!r}", file=sys.stderr)

    def lines(self, x, y, items, size, fill, bg, lh=None, weight=400, anchor="start", mono=False):
        lh = lh or round(size * 1.35)
        for i, s in enumerate(items):
            self.text(x, y + i * lh, s, size, fill, bg, weight, anchor, mono)

    def line(self, x1, y1, x2, y2, color=INK, w=3, arrow=True, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{w}"{d}/>')
        if arrow:
            ang = math.atan2(y2 - y1, x2 - x1)
            size = 14
            pts = []
            for da in (0, 2.6, -2.6):
                r = 0 if da == 0 else size
                px = x2 + (math.cos(ang + da) * r if da else 0)
                py = y2 + (math.sin(ang + da) * r if da else 0)
                pts.append(f"{px:.1f},{py:.1f}")
            self.parts.append(f'<polygon points="{" ".join(pts)}" fill="{color}"/>')

    def circle(self, cx, cy, r, fill, label=None, bg=None):
        self.parts.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{fill}"/>')
        if label:
            self.text(cx, cy + 8, label, 22, WHITE, fill, 700, "middle")

    def check(self, x, y, color=GREEN):
        self.parts.append(
            f'<path d="M{x} {y + 10} l8 8 l16 -18" fill="none" stroke="{color}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'
        )

    def cross(self, x, y, color=RED):
        self.parts.append(
            f'<path d="M{x + 2} {y} l18 18 M{x + 20} {y} l-18 18" fill="none" stroke="{color}" stroke-width="4" stroke-linecap="round"/>'
        )

    def lock(self, x, y, color=INK):
        """A padlock 22 wide and 26 high, top left at x, y."""
        self.parts.append(
            f'<path d="M{x + 5} {y + 12} v-4 a6 6 0 0 1 12 0 v4" fill="none" stroke="{color}" stroke-width="3"/>'
        )
        self.rect(x, y + 11, 22, 15, color, None, 3)

    def grid(self, x, y, cols, rows, cw, ch, gap, fill=CELL):
        for r in range(rows):
            for c in range(cols):
                self.rect(x + c * (cw + gap), y + r * (ch + gap), cw, ch, fill, None, 3)

    def svg(self):
        body = "\n  ".join(self.parts)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
            f'viewBox="0 0 {self.w} {self.h}" font-family="{FONT}" role="img">\n'
            f"  <title>{escape(self.title)}</title>\n  {body}\n</svg>\n"
        )


# ---------------------------------------------------------------- the texts

T = {
    "sv": {
        "uppslag.title": "Ett vanligt namnuppslag",
        "dator": "Din dator",
        "uppslag.vill": "vill öppna example.se",
        "fraga": "Frågan:",
        "fraga2": "Var finns example.se?",
        "svar": "Svaret:",
        "svar2": "192.0.2.10",
        "namnserver": "Namnservern",
        "uppslag.ser": ["Ser namnet du frågade efter,", "din IP-adress och tiden.", "Den kan spara det."],
        "uppslag.fot": ["Den som svarar kan alltså se vilka", "sajter du besöker, och när."],

        "lager.title": "De tre lagren",
        "l1": "Lager 1: egen kopia",
        "l1.t": ["De vanligaste namnen finns redan", "i datorn. Ingen fråga skickas."],
        "l2": "Lager 2: blind fråga",
        "l2.t": ["Datorn frågar Blindfold-servern i", "krypterad form. Servern ser inte namnet."],
        "l3": "Lager 3: reserv",
        "l3.t": ["Två utomstående delar på frågan.", "Påslaget i klienten, inte på testsidan."],
        "l3.ej": "inte skyddat av Blindfold",
        "finnsinte": "finns inte här",

        "blind.title": "En blind fråga",
        "blind.dator1": ["Frågan låses med en nyckel", "som bara din dator har."],
        "blind.pil1": ["låst fråga,", "alltid lika stor"],
        "server": "Blindfold-servern",
        "blind.server": ["Räknar på varje ruta i hela", "databasen, varje gång. Därför", "syns det inte vilken du ville ha."],
        "blind.pil2": ["låst svar"],
        "blind.dator2": ["Bara din dator kan låsa upp", "svaret: example.se = 192.0.2.10"],

        "ser.title": "Vad Blindfold-servern ser",
        "ser.ja": "Det här ser servern",
        "ser.ja.t": ["Att en fråga kom", "När den kom", "Hur stor den var (alltid lika stor)", "Din IP-adress medan frågan pågår", "(den sparas inte)"],
        "ser.nej": "Det här ser servern inte",
        "ser.nej.t": ["Vilket namn du slog upp", "Vilket svar du fick"],

        "efter.title": "Det som syns efteråt",
        "efter.dator": ["Har fått adressen 192.0.2.10", "utan att någon såg namnet."],
        "efter.pil": ["ansluter till", "192.0.2.10"],
        "efter.natet": "Nätet",
        "efter.natet.t": ["Ser adressen och oftast", "sajtens namn, utom när", "sajten stöder ECH."],
        "sajten": "Sajten example.se",
        "efter.fot": ["Blindfold döljer uppslaget,", "inte besöket."],

        "ark.title": "Arkitekturen",
        "ark.dator": "Din dator",
        "ark.prog": "Program, till exempel webbläsaren",
        "ark.daemon": "blindfold-daemon på 127.0.0.1:53",
        "ark.c1": ["Lager 1", "lokal kopia"],
        "ark.c2": ["Lager 2", "PIR-klient"],
        "ark.c3": ["Lager 3", "reserv"],
        "ark.cf": "Caddy",
        "ark.cf.t": "webbserver, ingen logg",
        "ark.srv": "blindfold-server",
        "ark.srv.t": ["/v1/header, /v1/pir,", "lager 1 och vittnet"],
        "ark.uttag": "Unix-uttag",
        "ark.pird": "pird",
        "ark.pird.t": ["HintlessPIR, hela", "databasen i minnet"],
        "ark.bygg": "blindfold-builder",
        "ark.bygg.t": ["bygger lager 1 och 2", "varje natt, via VPN"],
        "ark.ombud": "Ombud",
        "ark.ombud.t": "ser din IP",
        "ark.resolver": "Resolver",
        "ark.resolver.t": "ser namnet",
        "ark.ej": "inte Blindfold",
        "ark.repo": ["Vittnesrepot", "på GitHub"],
        "ark.repo.t": "ser din IP",

        "l1d.title": "Lager 1: den signerade kopian",
        "l1d.bygg": "Byggaren",
        "l1d.bygg.t": "signerar med Ed25519",
        "l1d.f1": ["Ögonblicksbild (.bfs)", "hela kopian"],
        "l1d.f2": ["Delta (.bfd)", "ändringarna sedan förra versionen"],
        "l1d.f3": ["Förteckning och signatur", "kontrollsummor för filerna"],
        "l1d.alla": "ska vara samma filer för alla",
        "l1d.klient": "Klienten kontrollerar",
        "l1d.k": ["Signaturen, med nyckeln i klienten", "Kontrollsummorna i förteckningen", "Vittnet och repot: finns den där?", "Ingen äldre version än förut"],
        "l1d.vittne": ["Vittnet finns också i ett git-repo", "som servern inte styr. Versionen", "ska finnas i båda."],

        "l2d.title": "Lager 2: HintlessPIR",
        "l2d.klient": "Klienten",
        "l2d.k": ["s: hemlig vektor, 1 400 tal", "A: offentlig matris, 40 960 × 1 400", "uⱼ: 1 i kolumn j, annars 0"],
        "l2d.q": "q = A·s + e + Δ·uⱼ",
        "l2d.pil1": ["q, 40 960 tal (163 840 byte)", "och s krypterad för LinPIR", "totalt 532 624 byte"],
        "l2d.server": "Servern",
        "l2d.s": ["D: databasen, 2 048 × 40 960 byte", "räknar D·q på varje cell", "och H·s krypterat, där H = D·A"],
        "l2d.pil2": ["2 048 tal och LinPIR-svaret", "totalt 377 044 byte"],
        "l2d.k2": "Klienten",
        "l2d.f": "D·q − H·s = Δ·(kolumn j) + brus",
        "l2d.r": ["Avrundning ger kolumn j: 2 048 byte,", "32 platser om 64 byte. Rätt plats", "hittas med en tagg på 8 byte."],

        "l3d.title": "Lager 3: genom ett ombud",
        "l3d.klient": "Klienten",
        "l3d.klient.t": "krypterar frågan till resolvern",
        "l3d.ombud": "Ombudet",
        "l3d.ombud.t": ["Ser din IP-adress och en", "krypterad fråga, inte namnet."],
        "l3d.resolver": "Resolvern",
        "l3d.resolver.t": ["Ser namnet och ombudets", "adress, inte din IP-adress."],
        "l3d.dnssec": ["Klienten kontrollerar svaret", "med DNSSEC från roten."],
        "l3d.regler": "Regler för paren",
        "l3d.r": ["Aldrig Cloudflare", "Olika operatörer", "Olika nät för DNSCrypt", "Påslaget i klienten, inte på testsidan"],

        "info.title": "Så fungerar Blindfold",
    },
    "en": {
        "uppslag.title": "An ordinary name lookup",
        "dator": "Your computer",
        "uppslag.vill": "wants to open example.se",
        "fraga": "The question:",
        "fraga2": "Where is example.se?",
        "svar": "The answer:",
        "svar2": "192.0.2.10",
        "namnserver": "The name server",
        "uppslag.ser": ["Sees the name you asked for,", "your IP address and the time.", "It can keep all of it."],
        "uppslag.fot": ["So whoever answers can see which", "sites you visit, and when."],

        "lager.title": "The three layers",
        "l1": "Layer 1: own copy",
        "l1.t": ["The most common names are already", "on your computer. Nothing is sent."],
        "l2": "Layer 2: blind query",
        "l2.t": ["The computer asks the Blindfold server", "in encrypted form. It cannot see the name."],
        "l3": "Layer 3: fallback",
        "l3.t": ["Two outside parties share the question.", "On in the client, not on the test page."],
        "l3.ej": "not protected by Blindfold",
        "finnsinte": "not found here",

        "blind.title": "A blind query",
        "blind.dator1": ["The question is locked with a key", "that only your computer has."],
        "blind.pil1": ["locked question,", "always the same size"],
        "server": "The Blindfold server",
        "blind.server": ["Works on every square of the", "whole database, every time. So", "it cannot tell which one you wanted."],
        "blind.pil2": ["locked answer"],
        "blind.dator2": ["Only your computer can unlock", "the answer: example.se = 192.0.2.10"],

        "ser.title": "What the Blindfold server sees",
        "ser.ja": "What the server sees",
        "ser.ja.t": ["That a query came", "When it came", "How big it was (always the same)", "Your IP address during the query", "(it is not stored)"],
        "ser.nej": "What the server does not see",
        "ser.nej.t": ["Which name you looked up", "Which answer you got"],

        "efter.title": "What can be seen afterwards",
        "efter.dator": ["Has the address 192.0.2.10,", "and nobody saw the name."],
        "efter.pil": ["connects to", "192.0.2.10"],
        "efter.natet": "The network",
        "efter.natet.t": ["Sees the address and often", "the site's name, unless", "the site supports ECH."],
        "sajten": "The site example.se",
        "efter.fot": ["Blindfold hides the lookup,", "not the visit."],

        "ark.title": "The architecture",
        "ark.dator": "Your computer",
        "ark.prog": "Programs, such as the web browser",
        "ark.daemon": "blindfold-daemon on 127.0.0.1:53",
        "ark.c1": ["Layer 1", "local copy"],
        "ark.c2": ["Layer 2", "PIR client"],
        "ark.c3": ["Layer 3", "fallback"],
        "ark.cf": "Caddy",
        "ark.cf.t": "web server, no log",
        "ark.srv": "blindfold-server",
        "ark.srv.t": ["/v1/header, /v1/pir,", "layer 1 and the witness"],
        "ark.uttag": "Unix socket",
        "ark.pird": "pird",
        "ark.pird.t": ["HintlessPIR, the whole", "database in memory"],
        "ark.bygg": "blindfold-builder",
        "ark.bygg.t": ["builds layers 1 and 2", "every night, over VPN"],
        "ark.ombud": "Relay",
        "ark.ombud.t": "sees your IP",
        "ark.resolver": "Resolver",
        "ark.resolver.t": "sees the name",
        "ark.ej": "not Blindfold",
        "ark.repo": ["Witness repo", "on GitHub"],
        "ark.repo.t": "sees your IP",

        "l1d.title": "Layer 1: the signed copy",
        "l1d.bygg": "The builder",
        "l1d.bygg.t": "signs with Ed25519",
        "l1d.f1": ["Snapshot (.bfs)", "the whole copy"],
        "l1d.f2": ["Delta (.bfd)", "the changes since the last version"],
        "l1d.f3": ["Manifest and signature", "checksums of the files"],
        "l1d.alla": "meant to be the same for all",
        "l1d.klient": "The client checks",
        "l1d.k": ["The signature, with the built-in key", "The checksums in the manifest", "Witness and repository: listed?", "No version older than before"],
        "l1d.vittne": ["The witness is also in a git", "repository the server does not", "control. Both must list the version."],

        "l2d.title": "Layer 2: HintlessPIR",
        "l2d.klient": "The client",
        "l2d.k": ["s: secret vector, 1,400 numbers", "A: public matrix, 40,960 × 1,400", "uⱼ: 1 in column j, 0 elsewhere"],
        "l2d.q": "q = A·s + e + Δ·uⱼ",
        "l2d.pil1": ["q, 40,960 numbers (163,840 bytes)", "and s encrypted for LinPIR", "532,624 bytes in all"],
        "l2d.server": "The server",
        "l2d.s": ["D: the database, 2,048 × 40,960 bytes", "computes D·q over every cell", "and H·s encrypted, where H = D·A"],
        "l2d.pil2": ["2,048 numbers and the LinPIR answer", "377,044 bytes in all"],
        "l2d.k2": "The client",
        "l2d.f": "D·q − H·s = Δ·(column j) + noise",
        "l2d.r": ["Rounding gives column j: 2,048 bytes,", "32 slots of 64 bytes. The right slot", "is found with an 8-byte tag."],

        "l3d.title": "Layer 3: through a relay",
        "l3d.klient": "The client",
        "l3d.klient.t": "encrypts the query for the resolver",
        "l3d.ombud": "The relay",
        "l3d.ombud.t": ["Sees your IP address and an", "encrypted query, not the name."],
        "l3d.resolver": "The resolver",
        "l3d.resolver.t": ["Sees the name and the relay's", "address, not your IP address."],
        "l3d.dnssec": ["The client checks the answer", "with DNSSEC from the root."],
        "l3d.regler": "Rules for the pairs",
        "l3d.r": ["Never Cloudflare", "Different operators", "Different networks for DNSCrypt", "On in the client, not on the test page"],

        "info.title": "How Blindfold works",
    },
}


# ------------------------------------------------------------- the pictures

W = 560


def uppslag(t):
    s = Svg(W, 520, t["uppslag.title"])
    s.rect(20, 20, 520, 92, BLUE_BG, BLUE, 16, 3)
    s.text(44, 58, t["dator"], 24, INK, BLUE_BG, 700)
    s.text(44, 90, t["uppslag.vill"], 20, MUTED, BLUE_BG)
    # Question down on the left, answer up on the right.
    s.line(70, 116, 70, 236)
    s.line(490, 236, 490, 116)
    s.lines(92, 160, [t["fraga"], t["fraga2"]], 20, INK, WHITE, 28)
    s.lines(468, 160, [t["svar"], t["svar2"]], 20, INK, WHITE, 28, anchor="end")
    s.rect(20, 244, 520, 170, GREY_BG, MUTED, 16, 3)
    s.text(44, 284, t["namnserver"], 24, INK, GREY_BG, 700)
    s.rect(44, 300, 472, 100, WHITE, GREY_LINE, 10, 2)
    s.lines(64, 334, t["uppslag.ser"], 20, MUTED, WHITE, 28)
    s.lines(20, 456, t["uppslag.fot"], 21, RED, WHITE, 30, 700)
    return s


def tre_lager(t):
    s = Svg(W, 560, t["lager.title"])
    y = 20
    for key, color, bg, num in (("l1", BLUE, BLUE_BG, "1"), ("l2", GREEN, GREEN_BG, "2"), ("l3", BROWN, BROWN_BG, "3")):
        h = 132
        s.rect(20, y, 520, h, bg, color, 16, 3)
        s.circle(56, y + 38, 22, color, num)
        s.text(92, y + 46, t[key], 23, INK, bg, 700)
        s.lines(44, y + 84, t[key + ".t"], 20, MUTED, bg, 28)
        if key == "l3":
            s.rect(20, y + h + 14, 300, 36, WHITE, RED, 18, 2)
            s.text(170, y + h + 39, t["l3.ej"], 19, RED, WHITE, 700, "middle")
        else:
            s.line(90, y + h + 2, 90, y + h + 40)
            s.text(110, y + h + 28, t["finnsinte"], 19, MUTED, WHITE)
        y += h + 44
    return s


def blind_fraga(t):
    s = Svg(W, 720, t["blind.title"])
    s.rect(20, 20, 520, 104, BLUE_BG, BLUE, 16, 3)
    s.text(44, 56, t["dator"], 24, INK, BLUE_BG, 700)
    s.lock(500, 34, BLUE)
    s.lines(44, 88, t["blind.dator1"], 20, MUTED, BLUE_BG, 26)
    s.line(90, 128, 90, 208)
    s.lock(112, 150)
    s.lines(146, 160, t["blind.pil1"], 20, INK, WHITE, 26)
    s.rect(20, 214, 520, 268, GREY_BG, MUTED, 16, 3)
    s.text(44, 252, t["server"], 24, INK, GREY_BG, 700)
    s.grid(44, 272, 10, 3, 40, 24, 8, BLUE_LINE)
    s.lines(44, 404, t["blind.server"], 20, MUTED, GREY_BG, 26)
    s.line(90, 486, 90, 566)
    s.lock(112, 508)
    s.lines(146, 532, t["blind.pil2"], 20, INK, WHITE, 26)
    s.rect(20, 572, 520, 128, BLUE_BG, BLUE, 16, 3)
    s.text(44, 608, t["dator"], 24, INK, BLUE_BG, 700)
    s.lines(44, 642, t["blind.dator2"], 20, MUTED, BLUE_BG, 28)
    return s


def servern_ser(t):
    s = Svg(W, 460, t["ser.title"])
    s.rect(20, 20, 520, 270, GREY_BG, MUTED, 16, 3)
    s.text(44, 60, t["ser.ja"], 24, INK, GREY_BG, 700)
    y = 100
    for i, line in enumerate(t["ser.ja.t"]):
        if i < 4:
            s.check(44, y - 22)
            s.text(84, y, line, 20, INK, GREY_BG)
            y += 38
        else:
            s.text(84, y - 10, line, 20, MUTED, GREY_BG)
    s.rect(20, 312, 520, 128, WHITE, RED, 16, 3)
    s.text(44, 352, t["ser.nej"], 24, RED, WHITE, 700)
    y = 390
    for line in t["ser.nej.t"]:
        s.cross(46, y - 18)
        s.text(84, y, line, 21, INK, WHITE, 700)
        y += 34
    return s


def efterat(t):
    s = Svg(W, 560, t["efter.title"])
    s.rect(20, 20, 520, 104, BLUE_BG, BLUE, 16, 3)
    s.text(44, 56, t["dator"], 24, INK, BLUE_BG, 700)
    s.lines(44, 88, t["efter.dator"], 20, MUTED, BLUE_BG, 26)
    s.line(90, 128, 90, 390)
    s.lines(110, 172, t["efter.pil"], 20, INK, WHITE, 26)
    s.rect(230, 214, 310, 140, BROWN_BG, BROWN, 14, 3)
    s.text(252, 250, t["efter.natet"], 23, INK, BROWN_BG, 700)
    s.lines(252, 282, t["efter.natet.t"], 19, MUTED, BROWN_BG, 25)
    s.line(226, 284, 100, 284, BROWN, 3, True, "8 6")
    s.rect(20, 396, 520, 64, GREY_BG, MUTED, 16, 3)
    s.text(44, 436, t["sajten"], 23, INK, GREY_BG, 700)
    s.lines(20, 500, t["efter.fot"], 21, RED, WHITE, 30, 700)
    return s


def arkitektur(t):
    s = Svg(W, 868, t["ark.title"])
    s.rect(20, 20, 520, 300, BLUE_BG, BLUE, 16, 3)
    s.text(40, 54, t["ark.dator"], 23, INK, BLUE_BG, 700)
    s.rect(40, 70, 480, 44, WHITE, BLUE_LINE, 10, 2)
    s.text(60, 99, t["ark.prog"], 20, INK, WHITE)
    s.line(280, 116, 280, 146)
    s.rect(40, 150, 480, 44, WHITE, BLUE_LINE, 10, 2)
    s.text(60, 179, t["ark.daemon"], 20, INK, WHITE, mono=False)
    for i, (k, color) in enumerate((("ark.c1", BLUE), ("ark.c2", GREEN), ("ark.c3", BROWN))):
        x = 40 + i * 164
        s.line(280, 196, x + 76, 222, MUTED, 2)
        s.rect(x, 226, 152, 76, WHITE, color, 10, 3)
        s.text(x + 76, 258, t[k][0], 20, INK, WHITE, 700, "middle")
        s.text(x + 76, 286, t[k][1], 19, MUTED, WHITE, 400, "middle")
    # Layers 1 and 2 to Blindfold, layer 3 to the outside.
    s.line(116, 304, 116, 372)
    s.line(280, 304, 280, 372)
    s.line(444, 304, 444, 372, BROWN)
    s.rect(20, 376, 340, 68, GREY_BG, GREY_LINE, 12, 2)
    s.text(40, 406, t["ark.cf"], 21, INK, GREY_BG, 700)
    s.text(40, 432, t["ark.cf.t"], 19, MUTED, GREY_BG)
    s.line(190, 446, 190, 478)
    s.rect(20, 482, 340, 92, GREY_BG, MUTED, 12, 3)
    s.text(40, 512, t["ark.srv"], 21, INK, GREY_BG, 700, mono=True)
    s.lines(40, 540, t["ark.srv.t"], 19, MUTED, GREY_BG, 24)
    s.line(190, 576, 190, 616)
    s.text(206, 603, t["ark.uttag"], 19, MUTED, WHITE)
    s.rect(20, 620, 340, 92, GREY_BG, MUTED, 12, 3)
    s.text(40, 650, t["ark.pird"], 21, INK, GREY_BG, 700, mono=True)
    s.lines(40, 678, t["ark.pird.t"], 19, MUTED, GREY_BG, 24)
    s.line(190, 752, 190, 716)
    s.rect(20, 756, 340, 92, WHITE, GREY_LINE, 12, 2, "6 5")
    s.text(40, 786, t["ark.bygg"], 21, INK, WHITE, 700, mono=True)
    s.lines(40, 814, t["ark.bygg.t"], 19, MUTED, WHITE, 24)
    # The outside: relay and resolver.
    s.rect(380, 376, 160, 92, BROWN_BG, BROWN, 12, 3)
    s.text(460, 410, t["ark.ombud"], 21, INK, BROWN_BG, 700, "middle")
    s.text(460, 440, t["ark.ombud.t"], 19, MUTED, BROWN_BG, 400, "middle")
    s.line(460, 470, 460, 510, BROWN)
    s.rect(380, 514, 160, 92, BROWN_BG, BROWN, 12, 3)
    s.text(460, 548, t["ark.resolver"], 21, INK, BROWN_BG, 700, "middle")
    s.text(460, 578, t["ark.resolver.t"], 19, MUTED, BROWN_BG, 400, "middle")
    s.rect(380, 624, 160, 36, WHITE, RED, 18, 2)
    s.text(460, 648, t["ark.ej"], 18, RED, WHITE, 700, "middle")
    # The second channel: the daemon fetches the witness repository on
    # GitHub itself, past the web server and the Blindfold server.
    s.line(522, 172, 550, 172, MUTED, 2, False)
    s.line(550, 172, 550, 680, MUTED, 2, False)
    s.line(550, 680, 460, 680, MUTED, 2, False)
    s.line(460, 680, 460, 712, MUTED, 2)
    s.rect(380, 716, 160, 132, GREY_BG, MUTED, 12, 3)
    s.lines(460, 750, t["ark.repo"], 21, INK, GREY_BG, 28, 700, "middle")
    s.text(460, 820, t["ark.repo.t"], 19, MUTED, GREY_BG, 400, "middle")
    return s


def lager1(t):
    s = Svg(W, 860, t["l1d.title"])
    s.rect(20, 20, 520, 84, GREY_BG, MUTED, 16, 3)
    s.text(44, 56, t["l1d.bygg"], 23, INK, GREY_BG, 700)
    s.text(44, 86, t["l1d.bygg.t"], 20, MUTED, GREY_BG)
    s.line(90, 106, 90, 140)
    y = 144
    for k in ("l1d.f1", "l1d.f2", "l1d.f3"):
        s.rect(20, y, 520, 74, WHITE, BLUE, 10, 3)
        s.text(44, y + 32, t[k][0], 20, INK, WHITE, 700)
        s.text(44, y + 60, t[k][1], 19, MUTED, WHITE)
        y += 84
    s.line(90, 398, 90, 452)
    s.text(112, 432, t["l1d.alla"], 19, MUTED, WHITE)
    s.rect(20, 456, 520, 236, BLUE_BG, BLUE, 16, 3)
    s.text(44, 494, t["l1d.klient"], 23, INK, BLUE_BG, 700)
    y = 538
    for i, line in enumerate(t["l1d.k"]):
        s.circle(58, y - 7, 16, BLUE)
        s.text(58, y, str(i + 1), 18, WHITE, BLUE, 700, "middle")
        s.text(88, y, line, 20, INK, BLUE_BG)
        y += 42
    s.rect(20, 722, 520, 120, WHITE, GREY_LINE, 14, 3, "8 6")
    s.lines(44, 760, t["l1d.vittne"], 20, MUTED, WHITE, 28)
    s.line(280, 718, 280, 696, MUTED, 3, True, "6 5")
    return s


def lager2(t):
    s = Svg(W, 900, t["l2d.title"])
    s.rect(20, 20, 520, 196, BLUE_BG, BLUE, 16, 3)
    s.text(44, 56, t["l2d.klient"], 23, INK, BLUE_BG, 700)
    s.lines(44, 90, t["l2d.k"], 20, INK, BLUE_BG, 30)
    s.rect(44, 160, 472, 42, WHITE, BLUE_LINE, 8, 2)
    s.text(280, 189, t["l2d.q"], 21, INK, WHITE, 700, "middle", mono=True)
    s.line(90, 220, 90, 330)
    s.lines(112, 252, t["l2d.pil1"], 19, INK, WHITE, 26)
    s.rect(20, 336, 520, 260, GREY_BG, MUTED, 16, 3)
    s.text(44, 372, t["l2d.server"], 23, INK, GREY_BG, 700)
    s.grid(44, 390, 16, 5, 22, 14, 6, CELL)
    s.lines(44, 516, t["l2d.s"], 20, INK, GREY_BG, 28)
    s.line(90, 600, 90, 690)
    s.lines(112, 636, t["l2d.pil2"], 19, INK, WHITE, 26)
    s.rect(20, 696, 520, 184, BLUE_BG, BLUE, 16, 3)
    s.text(44, 732, t["l2d.k2"], 23, INK, BLUE_BG, 700)
    s.rect(44, 748, 472, 42, WHITE, BLUE_LINE, 8, 2)
    s.text(280, 777, t["l2d.f"], 19, INK, WHITE, 700, "middle", mono=True)
    s.lines(44, 818, t["l2d.r"], 19, MUTED, BLUE_BG, 26)
    return s


def lager3(t):
    s = Svg(W, 760, t["l3d.title"])
    s.rect(20, 20, 520, 84, BLUE_BG, BLUE, 16, 3)
    s.text(44, 56, t["l3d.klient"], 23, INK, BLUE_BG, 700)
    s.text(44, 86, t["l3d.klient.t"], 20, MUTED, BLUE_BG)
    s.line(90, 108, 90, 152, BROWN)
    s.rect(20, 156, 520, 110, BROWN_BG, BROWN, 14, 3)
    s.text(44, 192, t["l3d.ombud"], 23, INK, BROWN_BG, 700)
    s.lines(44, 222, t["l3d.ombud.t"], 20, MUTED, BROWN_BG, 27)
    s.line(90, 270, 90, 314, BROWN)
    s.rect(20, 318, 520, 110, BROWN_BG, BROWN, 14, 3)
    s.text(44, 354, t["l3d.resolver"], 23, INK, BROWN_BG, 700)
    s.lines(44, 384, t["l3d.resolver.t"], 20, MUTED, BROWN_BG, 27)
    s.line(470, 314, 470, 270, BROWN)
    s.line(470, 152, 470, 108, BROWN)
    s.rect(20, 450, 520, 84, GREEN_BG, GREEN, 14, 3)
    s.check(40, 474)
    s.lines(80, 484, t["l3d.dnssec"], 20, INK, GREEN_BG, 28)
    s.rect(20, 556, 520, 184, WHITE, RED, 14, 3)
    s.text(44, 592, t["l3d.regler"], 22, RED, WHITE, 700)
    s.lines(44, 628, t["l3d.r"], 20, INK, WHITE, 30)
    return s


PICTURES = {
    "uppslag": uppslag,
    "tre-lager": tre_lager,
    "blind-fraga": blind_fraga,
    "servern-ser": servern_ser,
    "efterat": efterat,
    "arkitektur": arkitektur,
    "lager1": lager1,
    "lager2": lager2,
    "lager3": lager3,
}


# ---------------------------------------------- the infographic, 1600 x 1310

INFO = {
    "sv": {
        "title": "Så fungerar Blindfold",
        "sub": "DNS där inte ens leverantören kan se vilka namn du slår upp",
        "dator": "Din dator",
        "s1": "Du slår upp example.se",
        "s1t": "Namnet lämnar aldrig datorn i klartext.",
        "l1": "Lager 1: lokal kopia",
        "l1t": ["De vanligaste namnen finns redan i datorn.", "Då svarar den direkt, utan att fråga någon."],
        "s2": "Lager 2: krypterad fråga",
        "s2t": ["Datorn räknar ut vilken kolumn namnet", "ligger i och krypterar frågan om den.", "Alla frågor är exakt lika stora."],
        "s3": "Datorn låser upp svaret",
        "s3t": "Bara din dator har nyckeln.",
        "svar": "example.se = 192.0.2.10",
        "fraga": "krypterad fråga",
        "fragat": "533 kB, lika stor för alla namn",
        "svart": "krypterat svar",
        "svartt": "377 kB, bara du kan läsa det",
        "server": "Blindfold-servern",
        "r": "Räknar på hela databasen",
        "rt": ["Varje fråga berör varje rad, så servern", "kan inte se vilken kolumn du ville ha."],
        "db": ["Formen rymmer cirka 1 miljon namn.", "Alla rutor räknas varje gång."],
        "ser": "Det här ser servern",
        "sert": ["Att en fråga kom, när, varifrån och hur stor.", "IP-adress och exakt tid sparas inte."],
        "aldrig": "Namnet ser servern aldrig.",
        "l3": "Lager 3: reserv utanför Blindfold",
        "l3ej": "inte skyddat av Blindfold",
        "l3d": ["Oftast namn som saknas", "i lager 1 och 2."],
        "l3p1": "krypterad fråga",
        "ombud": "Ombud",
        "ombudt": ["Ser din IP-adress,", "men inte namnet."],
        "l3p2": "skickas vidare",
        "resolver": "Resolver",
        "resolvert": ["Ser namnet, men inte", "din IP-adress."],
        "l3n": "Påslaget i klienten, inte på testsidan. DNSSEC kontrolleras i datorn. Blindfold-servern får inget om lager 3.",
        "l3v": "Skyddet håller bara så länge ombud och resolver inte samarbetar.",
        "f1": "Skyddet är matematiskt",
        "f1t": "Servern kan inte läsa din fråga",
        "f2": "Mätt på en dator",
        "f2t": "190 ms per uppslag, inte över nätet",
        "f3": "Ärligt om gränserna",
        "f3t": "Anslutningen efteråt syns för nätet",
    },
    "en": {
        "title": "How Blindfold works",
        "sub": "DNS where not even the provider can see which names you look up",
        "dator": "Your computer",
        "s1": "You look up example.se",
        "s1t": "The name never leaves it in plain text.",
        "l1": "Layer 1: local copy",
        "l1t": ["The most common names are already there.", "Then it answers at once, asking no one."],
        "s2": "Layer 2: encrypted query",
        "s2t": ["The computer finds the name's column", "and encrypts a query for it.", "Every query is exactly the same size."],
        "s3": "Unlocking the answer",
        "s3t": "Only your computer has the key.",
        "svar": "example.se = 192.0.2.10",
        "fraga": "encrypted query",
        "fragat": "533 kB, the same for every name",
        "svart": "encrypted answer",
        "svartt": "377 kB, only you can read it",
        "server": "The Blindfold server",
        "r": "Works on the whole database",
        "rt": ["Every query touches every row, so the server", "cannot see which column you wanted."],
        "db": ["The shape holds about 1 million names.", "Every square is computed each time."],
        "ser": "What the server sees",
        "sert": ["That a query came, when, from where", "and how big. Not kept: IP, exact time."],
        "aldrig": "The server never sees the name.",
        "l3": "Layer 3: fallback outside Blindfold",
        "l3ej": "not protected by Blindfold",
        "l3d": ["Mostly names that are", "not in layer 1 or 2."],
        "l3p1": "encrypted query",
        "ombud": "Relay",
        "ombudt": ["Sees your IP address,", "but not the name."],
        "l3p2": "passed on",
        "resolver": "Resolver",
        "resolvert": ["Sees the name, but not", "your IP address."],
        "l3n": "On in the client, not on the test page. DNSSEC is checked on the computer. The Blindfold server gets nothing of layer 3.",
        "l3v": "The protection holds only as long as relay and resolver do not work together.",
        "f1": "The protection is maths",
        "f1t": "The server cannot read your query",
        "f2": "Measured on one computer",
        "f2t": "190 ms per lookup, not over the internet",
        "f3": "Honest about the limits",
        "f3t": "The connection afterwards is visible",
    },
}


def infografik(lang):
    t = INFO[lang]
    s = Svg(1600, 1310, t["title"])
    s.text(80, 92, t["title"], 52, INK, WHITE, 700)
    s.text(80, 140, t["sub"], 26, MUTED, WHITE)

    s.head(80, 190, 520, 600, BLUE, t["dator"], BLUE_BG, 22)
    s.circle(132, 312, 24, BLUE, "1")
    s.text(172, 306, t["s1"], 25, INK, BLUE_BG, 700)
    s.text(172, 338, t["s1t"], 21, MUTED, BLUE_BG)
    s.rect(112, 372, 456, 112, WHITE, BLUE_LINE, 14, 2)
    s.text(132, 408, t["l1"], 23, INK, WHITE, 700)
    s.lines(132, 440, t["l1t"], 20, MUTED, WHITE, 28)
    s.circle(132, 536, 24, BLUE, "2")
    s.text(172, 530, t["s2"], 25, INK, BLUE_BG, 700)
    s.lines(172, 562, t["s2t"], 21, MUTED, BLUE_BG, 28)
    s.circle(132, 690, 24, GREEN, "3")
    s.text(172, 684, t["s3"], 25, INK, BLUE_BG, 700)
    s.text(172, 716, t["s3t"], 21, MUTED, BLUE_BG)
    s.text(172, 748, t["svar"], 22, GREEN, BLUE_BG, 700)

    s.line(610, 430, 990, 430, INK, 4)
    s.rect(670, 378, 260, 38, INK, None, 8)
    s.text(800, 404, t["fraga"], 20, WHITE, INK, 700, "middle")
    s.text(800, 466, t["fragat"], 19, MUTED, WHITE, 400, "middle")
    s.line(990, 640, 610, 640, INK, 4)
    s.rect(670, 588, 260, 38, INK, None, 8)
    s.text(800, 614, t["svart"], 20, WHITE, INK, 700, "middle")
    s.text(800, 676, t["svartt"], 19, MUTED, WHITE, 400, "middle")

    s.head(1000, 190, 520, 600, MUTED, t["server"], GREY_BG, 22)
    s.text(1032, 306, t["r"], 25, INK, GREY_BG, 700)
    s.lines(1032, 338, t["rt"], 21, MUTED, GREY_BG, 28)
    s.grid(1052, 396, 8, 3, 44, 30, 8)
    s.lines(1260, 544, t["db"], 19, MUTED, GREY_BG, 26, anchor="middle")
    s.rect(1032, 600, 456, 160, WHITE, GREY_LINE, 14, 2)
    s.text(1050, 636, t["ser"], 23, INK, WHITE, 700)
    s.lines(1050, 668, t["sert"], 20, MUTED, WHITE, 30)
    s.text(1050, 734, t["aldrig"], 21, RED, WHITE, 700)

    s.head(80, 830, 1440, 300, BROWN, t["l3"], BROWN_BG, 22)
    s.rect(1150, 843, 340, 38, WHITE, None, 19)
    s.text(1320, 869, t["l3ej"], 21, RED, WHITE, 700, "middle")
    for i, (k, kt) in enumerate((("dator", "l3d"), ("ombud", "ombudt"), ("resolver", "resolvert"))):
        x = 112 + i * 523
        s.rect(x, 920, 330, 110, WHITE, BROWN_LINE, 14, 2)
        s.text(x + 20, 956, t[k], 23, INK, WHITE, 700)
        s.lines(x + 20, 986, t[kt], 20, MUTED, WHITE, 26)
    s.line(446, 980, 629, 980, INK, 4)
    s.text(538, 964, t["l3p1"], 18, MUTED, BROWN_BG, 400, "middle")
    s.line(969, 980, 1152, 980, INK, 4)
    s.text(1061, 964, t["l3p2"], 18, MUTED, BROWN_BG, 400, "middle")
    s.text(112, 1068, t["l3n"], 20, MUTED, BROWN_BG)
    s.text(112, 1104, t["l3v"], 21, RED, BROWN_BG, 700)

    for i, (k, color) in enumerate((("f1", GREEN), ("f2", BLUE), ("f3", MUTED))):
        x = 80 + i * 500
        s.rect(x, 1170, 440, 100, color, None, 16)
        s.text(x + 24, 1212, t[k], 23, WHITE, color, 700)
        s.text(x + 24, 1246, t[k + "t"], 19, WHITE, color)
    return s


# ------------------------------------------------------------------ contrast

def luminance(hexcolor):
    h = hexcolor.lstrip("#")
    out = []
    for i in (0, 2, 4):
        c = int(h[i:i + 2], 16) / 255
        out.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    r, g, b = out
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


# Texts that are the same in both languages on purpose: names, numbers and
# formulas. Any other Swedish text that equals the English one is a text
# that was not translated, and stops the drawing.
NEUTRAL = {
    "192.0.2.10", "example.se = 192.0.2.10", "Cloudflare", "Caddy", "blindfold-server", "pird",
    "blindfold-builder", "Resolver", "q = A·s + e + Δ·uⱼ", "/v1/header, /v1/pir,", "Delta (.bfd)",
}


def flat(v):
    return v if isinstance(v, list) else [v]


def untranslated():
    bad = []
    for sv, en in ((T["sv"], T["en"]), (INFO["sv"], INFO["en"])):
        assert sv.keys() == en.keys(), sorted(set(sv) ^ set(en))
        for k in sv:
            for a, b in zip(flat(sv[k]), flat(en[k])):
                if a == b and a not in NEUTRAL:
                    bad.append(f"{k}: {a!r}")
    return bad


def main():
    bad = untranslated()
    if bad:
        sys.exit("samma text på svenska och engelska (inte översatt?):\n  " + "\n  ".join(bad))
    os.makedirs(OUT, exist_ok=True)
    written = []
    for lang in ("sv", "en"):
        for name, fn in PICTURES.items():
            path = os.path.join(OUT, f"{name}-{lang}.svg")
            with open(path, "w", encoding="utf-8") as f:
                f.write(fn(T[lang]).svg())
            written.append(path)
        path = os.path.join(OUT, f"sa-fungerar-blindfold-{lang}.svg")
        with open(path, "w", encoding="utf-8") as f:
            f.write(infografik(lang).svg())
        written.append(path)
    for p in written:
        print(os.path.relpath(p, ROOT))
    if "--kontrast" in sys.argv:
        print()
        print("text        bakgrund    storlek  vikt  kontrast  krav")
        worst = 99
        for fill, bg, size, weight in sorted(STYLES, key=lambda s: contrast(s[0], s[1])):
            c = contrast(fill, bg)
            # Large text: at least 24 px, or 18.66 px bold (WCAG). The pictures
            # are drawn at 1:1 on the widest screens, smaller on a phone, so
            # every text is held to 4.5:1 here.
            need = 4.5
            worst = min(worst, c)
            mark = "ok" if c >= need else "FÖR LÅG"
            print(f"{fill}  {bg}  {size:>7}  {weight:>4}  {c:8.2f}  {need}:1 {mark}")
        print(f"\nlägsta kontrasten: {worst:.2f}:1")


if __name__ == "__main__":
    main()
