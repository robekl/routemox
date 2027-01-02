"""Draws the diagrams in this folder: `make images`. Needs rsvg-convert (librsvg) and changes only the PNG files.

Everything in the pictures is made up or an example. Numbers come from the program and from the tables in the README, so
after a change there, this draws them again.
"""

import re
import subprocess
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parents[1]))
from routemox.change import CONFIRM_SECONDS  # noqa: E402

README = (HERE.parents[1] / "README.md").read_text()
WIDTH = 880
SCALE = 2
PAGE, CARD, TEXT, QUIET, LINE = "#f6f4f1", "#ffffff", "#1f1d1a", "#625d56", "#d9d4cd"
EDGE, ACCENT, GOOD, BAD, BLUE = "#87817a", "#9a3f12", "#1c6b2b", "#b3261e", "#257de0"
GOOD_BACK, ACCENT_BACK, BAD_BACK, IDLE_BACK = "#e9f4eb", "#fbeee6", "#fde9e7", "#f1efec"
FONT = "Helvetica Neue, Helvetica, Arial, Liberation Sans, sans-serif"


class Picture:
    def __init__(self, height, title):
        self.height, self.parts = height, []
        self.text(32, 44, title, size=22, weight=700)

    def add(self, name, content=None, **values):
        given = " ".join(f'{k.replace("_", "-")}="{v}"' for k, v in values.items() if v is not None)
        self.parts.append(f"<{name} {given}/>" if content is None else f"<{name} {given}>{content}</{name}>")

    def text(self, x, y, lines, size=14, color=TEXT, weight=400, anchor="start", gap=1.35):
        for i, line in enumerate(lines.split("\n")):
            at = round(y + i * size * gap, 1)
            self.add(
                "text", escape(line), x=x, y=at, font_size=size, fill=color, font_weight=weight, text_anchor=anchor
            )

    def box(self, x, y, w, h, fill=CARD, edge=LINE, width=1.5, dash=None, r=10):
        self.add(
            "rect", x=x, y=y, width=w, height=h, rx=r, fill=fill, stroke=edge, stroke_width=width, stroke_dasharray=dash
        )

    def card(self, x, y, w, h, title, note="", fill=CARD, edge=LINE, dash=None, color=TEXT):
        """A box with a bold line and quieter ones, in its middle."""
        self.box(x, y, w, h, fill, edge, dash=dash)
        lines = note.count("\n") + 1 if note else 0
        top = y + h / 2 + 5 - lines * 9
        self.text(x + w / 2, top, title, size=15, weight=700, anchor="middle", color=color)
        if note:
            self.text(x + w / 2, top + 19, note, size=13, color=QUIET, anchor="middle")

    def line(self, *points, color=EDGE, width=2, dash=None, arrow=False):
        path = "M" + " L".join(f"{x} {y}" for x, y in points)
        end = f"url(#{color.lstrip('#')})" if arrow else None
        self.add("path", d=path, fill="none", stroke=color, stroke_width=width, stroke_dasharray=dash, marker_end=end)

    def pill(self, x, y, words, color, back, w=None):
        """Centered on x."""
        w = w or 20 + len(words) * 7.2
        self.add("rect", x=x - w / 2, y=y, width=w, height=22, rx=11, fill=back, stroke=color, stroke_width=1)
        self.text(x, y + 15.5, words, size=12.5, weight=700, color=color, anchor="middle")

    def save(self, name):
        heads = "".join(
            f'<marker id="{c.lstrip("#")}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" '
            f'orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="{c}"/></marker>'
            for c in (EDGE, ACCENT, GOOD, BAD, BLUE)
        )
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{self.height}" font-family="{FONT}">'
            f'<defs>{heads}</defs><rect width="100%" height="100%" fill="{PAGE}"/>{"".join(self.parts)}</svg>'
        )
        target = HERE / f"{name}.png"
        subprocess.run(["rsvg-convert", "-z", str(SCALE), "-o", target], input=svg.encode(), check=True)
        print(target.relative_to(HERE.parents[1]))


def measured(name):
    """The cells of the README's table rows that are marked with this name."""
    rows = [line for line in README.splitlines() if f"<!-- {name} -->" in line]
    return [[re.sub(r"<!--.*?-->|\*", "", cell).strip() for cell in line.strip("|").split("|")] for line in rows]


def router(p, x, y, letter, active, w=200, h=84):
    p.box(x, y, w, h, GOOD_BACK if active else IDLE_BACK, GOOD if active else EDGE)
    p.text(x + w / 2, y + 32, f"Router {letter}", size=16, weight=700, anchor="middle")
    p.pill(x + w / 2, y + 46, "active" if active else "stands by", GOOD if active else QUIET, CARD)


def overview():
    p = Picture(640, "Two routers, one internet connection")
    p.card(60, 78, 150, 56, "Internet")
    p.card(290, 78, 150, 56, "Modem")
    p.card(520, 78, 180, 56, "Small switch")
    p.line((210, 106), (290, 106))
    p.line((440, 106), (520, 106))
    for x, host in ((60, "Proxmox host 1"), (500, "Proxmox host 2")):
        p.box(x, 196, 320, 150)
        p.text(x + 20, 224, host, size=14, weight=700, color=QUIET)
    p.line((570, 134), (570, 164), (220, 164), (220, 242), color=GOOD, width=3)
    p.line((660, 134), (660, 242), dash="6 5")
    p.text(232, 184, "WAN: up", size=12.5, color=GOOD, weight=700)
    p.text(672, 184, "WAN: down", size=12.5, color=QUIET)
    router(p, 120, 242, "A", True)
    router(p, 560, 242, "B", False)
    p.line((320, 284), (560, 284), color=BLUE, width=2.5)
    p.text(440, 312, "sync link", size=13, weight=700, anchor="middle")
    words = "a VLAN on your switch, over which the routers sync\nsettings, connection states and DHCP leases"
    p.text(440, 370, words, size=12.5, color=QUIET, anchor="middle")
    p.line((220, 326), (220, 420), color=GOOD, width=3)
    p.line((660, 326), (660, 420))
    p.card(60, 420, 760, 52, "Your switch and Wi-Fi")
    for x, name, note in (
        (60, "home", "computers, phones"),
        (320, "devices", "TV, thermostat"),
        (580, "guest", "internet only"),
    ):
        p.line((x + 120, 472), (x + 120, 508))
        p.card(x, 508, 240, 62, name, note)
    p.text(
        440, 602, "Each network has one gateway address for its devices. The active router holds these addresses.",
        size=13.5, color=QUIET, anchor="middle",
    )  # fmt: skip
    p.save("overview")


def setups():
    p = Picture(640, "Four ways to set it up")
    panels = (
        (32, 68, "1  One router", "No failover. A second router can be added later."),
        (448, 68, "2  Two routers on one host", "Covers router updates and a crashed router."),
        (32, 324, "3  Two hosts and a small switch", "Covers updates, a crashed router and a failed host."),
        (448, 324, "4  Two hosts and a managed switch", "Covers updates, a crashed router and a failed host."),
    )
    for x, y, title, note in panels:
        p.box(x, y, 400, 240 if y == 68 else 290)
        p.text(x + 20, y + 30, title, size=16, weight=700)
        p.text(x + 20, y + 52, note, size=13, color=QUIET)

    def small(x, y, w, words, active=None):
        fill, edge = {None: (CARD, EDGE), True: (GOOD_BACK, GOOD), False: (IDLE_BACK, EDGE)}[active]
        p.box(x, y, w, 36, fill, edge, r=8)
        p.text(x + w / 2, y + 23, words, size=13.5, weight=700, anchor="middle")

    def host(x, y, w, words):
        p.box(x, y, w, 88, PAGE, LINE)
        p.text(x + 12, y + 20, words, size=12.5, color=QUIET)

    x, y = 32, 68
    small(x + 140, y + 76, 120, "Modem")
    host(x + 100, y + 136, 200, "Host")
    p.line((x + 200, y + 112), (x + 200, y + 172))
    small(x + 140, y + 172, 120, "Router A", True)
    x, y = 448, 68
    small(x + 140, y + 76, 120, "Modem")
    host(x + 40, y + 136, 320, "Host")
    p.line((x + 200, y + 112), (x + 200, y + 150), (x + 125, y + 150), (x + 125, y + 172))
    p.line((x + 200, y + 150), (x + 275, y + 150), (x + 275, y + 172), dash="5 4")
    small(x + 65, y + 172, 120, "Router A", True)
    small(x + 215, y + 172, 120, "Router B", False)
    x, y = 32, 324
    small(x + 40, y + 76, 110, "Modem")
    small(x + 200, y + 76, 160, "Small switch")
    p.line((x + 150, y + 94), (x + 200, y + 94))
    host(x + 25, y + 136, 165, "Host 1")
    host(x + 210, y + 136, 165, "Host 2")
    p.line((x + 250, y + 112), (x + 250, y + 124), (x + 107, y + 124), (x + 107, y + 172))
    p.line((x + 292, y + 112), (x + 292, y + 172), dash="5 4")
    small(x + 47, y + 172, 120, "Router A", True)
    small(x + 232, y + 172, 120, "Router B", False)
    x, y = 448, 324
    small(x + 40, y + 76, 110, "Modem")
    small(x + 200, y + 76, 160, "Managed switch")
    p.line((x + 150, y + 94), (x + 200, y + 94), color=BLUE)
    host(x + 25, y + 136, 165, "Host 1")
    host(x + 210, y + 136, 165, "Host 2")
    for a, b, dash in ((250, 107, None), (292, 292, "5 4")):
        for shift, color in ((-3, BLUE), (3, EDGE)):
            p.line(
                (x + a + shift, y + 112), (x + a + shift, y + 124 + shift), (x + b + shift, y + 124 + shift),
                (x + b + shift, y + 172), color=color, dash=dash if color == BLUE else None,
            )  # fmt: skip
    small(x + 47, y + 172, 120, "Router A", True)
    small(x + 232, y + 172, 120, "Router B", False)
    p.text(
        x + 25,
        y + 254,
        "Blue: the modem’s VLAN. Gray: your internal networks,\non the same cable.",
        size=12.5,
        color=QUIET,
    )
    p.text(
        57,
        578,
        "Dashed: the WAN of the router that stands by.\nNot drawn in 1 to 3: the cable to your own switch.",
        size=12.5,
        color=QUIET,
    )
    p.save("setups")


def light():
    ((_, memory, _),) = measured("use")
    p = Picture(420, "Containers, not virtual machines")
    p.text(
        32,
        70,
        "A virtual machine brings a kernel and virtual hardware of its own. A container uses the kernel of Proxmox.",
        color=QUIET,
    )
    for x, title in ((32, "Two routers in virtual machines"), (448, "Routemox: two containers")):
        p.box(x, 92, 400, 296)
        p.text(x + 20, 122, title, size=16, weight=700)
        p.card(x + 20, 318, 360, 50, "Proxmox VE, with its Linux kernel", fill=PAGE)
    for x in (52, 240):
        for y, words in ((142, "Router programs"), (196, "System and kernel"), (250, "Virtual hardware")):
            p.card(x, y, 172, 48, words, fill=IDLE_BACK, edge=EDGE)
    for x in (468, 656):
        p.card(x, 196, 172, 48, "Router programs", fill=GOOD_BACK, edge=GOOD)
        p.card(x, 250, 172, 48, "Debian, no kernel", fill=GOOD_BACK, edge=GOOD)
        words = f"memory in use:\n{memory}"
        p.text(x + 86, 162, words, size=15, weight=700, color=GOOD, anchor="middle")
    p.save("light")


def change():
    p = Picture(400, "Every change of the settings is tried first")
    steps = (
        ("You change\nsomething", "on the web page"),
        ("Checked", "for mistakes and\nconflicts"),
        ("Tried on the\nidle router", "every service\nmust work"),
        ("Used on the\nactive router", "every service\nmust work"),
        ("“Does it still\nwork?”", f"you have\n{CONFIRM_SECONDS // 60} minutes"),
    )
    w, gap, y = 144, 24, 84
    for i, (title, note) in enumerate(steps):
        x = 32 + i * (w + gap)
        p.box(x, y, w, 116, ACCENT_BACK if i == 4 else CARD, ACCENT if i == 4 else LINE)
        lines = title.count("\n")
        p.text(x + w / 2, y + (36 if lines else 46), title, size=15, weight=700, anchor="middle")
        p.text(x + w / 2, y + (78 if lines else 68), note, size=13, color=QUIET, anchor="middle")
        if i:
            p.line((x - gap + 2, y + 58), (x - 2, y + 58), arrow=True)
    p.box(200, 262, 312, 62, IDLE_BACK, EDGE)
    p.text(356, 288, "Nothing changes for your devices", size=13.5, weight=700, anchor="middle")
    p.text(356, 308, "and you see what was wrong", size=13, color=QUIET, anchor="middle")
    for x in (272, 440):
        p.line((x, 200), (x, 260), color=BAD, arrow=True)
    p.box(536, 262, 144, 68, BAD_BACK, BAD)
    p.text(608, 284, "Routers go back", size=13.5, weight=700, anchor="middle")
    p.text(608, 301, "after a problem,\n“no” or no answer", size=13, color=QUIET, anchor="middle")
    p.line((608, 200), (608, 260), color=BAD, arrow=True)
    p.line((734, 200), (734, 230), (650, 230), (650, 260), color=BAD, arrow=True)
    p.box(704, 262, 144, 62, GOOD_BACK, GOOD)
    p.text(776, 288, "Yes: kept", size=13.5, weight=700, anchor="middle")
    p.text(776, 308, "with undo", size=13, color=QUIET, anchor="middle")
    p.line((790, 200), (790, 260), color=GOOD, arrow=True)
    p.text(
        32, 364, "A change that cuts you off is undone too: each router goes back to the old settings by itself.",
        size=13.5, color=QUIET,
    )  # fmt: skip
    p.save("change")


def update():
    p = Picture(410, "Updating both routers, one after the other")
    stages = (
        ("1  Copy and check", "Nothing in use\nchanges", ("old", True), ("old", False)),
        ("2  Idle router first", "It restarts, and its\nservices must work", ("old", True), ("new", False)),
        ("3  Hand over", "The only interruption.\nThen B must get online", ("old", False), ("new", True)),
        ("4  The other router", "Both have the\nnew version", ("new", False), ("new", True)),
    )
    w, gap = 186, 24
    for i, (title, note, *routers) in enumerate(stages):
        x = 32 + i * (w + gap)
        p.box(x, 72, w, 266)
        p.text(x + 16, 100, title, size=15, weight=700)
        p.text(x + 16, 122, note, size=13, color=QUIET)
        for j, (version, active) in enumerate(routers):
            y = 164 + j * 84
            p.box(x + 16, y, w - 32, 72, GOOD_BACK if active else IDLE_BACK, GOOD if active else EDGE, r=8)
            p.text(x + 28, y + 26, f"Router {'AB'[j]}", size=14, weight=700)
            p.text(x + 28, y + 52, "active" if active else "stands by", size=13, color=GOOD if active else QUIET)
            new = version == "new"
            p.pill(x + w - 46, y + 11, version, ACCENT if new else QUIET, ACCENT_BACK if new else CARD, w=44)
        if i:
            p.line((x - gap + 2, 205), (x - 2, 205), arrow=True)
    p.text(
        32, 374,
        "If a step fails on a router, that router gets back the version it had, and the other router does the work.",
        size=13.5, color=QUIET,
    )  # fmt: skip
    p.save("update")


def networks():
    p = Picture(430, "Networks are kept apart unless you allow it")
    p.card(330, 72, 220, 52, "Internet")
    for x, name, note in (
        (40, "home", "computers, phones, printer"),
        (330, "devices", "TV, thermostat"),
        (620, "guest", "visitors"),
    ):
        p.card(x, 236, 220, 66, name, note)
    p.line((150, 236), (150, 98), (328, 98), color=GOOD, arrow=True)
    p.line((440, 236), (440, 126), color=GOOD, arrow=True)
    p.line((730, 236), (730, 98), (552, 98), color=GOOD, arrow=True)
    p.line((260, 269), (328, 269), color=GOOD, arrow=True)
    p.line((620, 269), (556, 269), color=BAD, dash="5 4")
    p.line((562, 261), (578, 277), color=BAD, width=3)
    p.line((578, 261), (562, 277), color=BAD, width=3)
    p.line((730, 302), (730, 340), (150, 340), (150, 304), color=ACCENT, arrow=True)
    p.text(
        440,
        362,
        "an exception: guests may use the printer, and nothing else at home",
        size=13,
        color=ACCENT,
        anchor="middle",
    )
    p.text(
        32, 402,
        "An example. Replies always come back. New connections from the internet come in only where you allow them.",
        size=13.5, color=QUIET,
    )  # fmt: skip
    p.save("networks")


if __name__ == "__main__":
    for draw in (overview, light, setups, change, update, networks):
        draw()
