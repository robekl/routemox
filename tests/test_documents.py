"""Numbers that a document repeats, so that people need not look into the program. Each has a marker in front, such as
`<!-- confirm -->2 minutes`, and must be the program's own number. Two markers name a table instead, which
docs/images/draw.py reads. So a comment in a document is always a marker."""

import re

import pytest

from routemox import (
    accounts,
    alerts,
    change,
    codes,
    firewall_log,
    handover,
    history,
    keys,
    live,
    logs,
    mdns,
    monitor,
    names,
    ondemand,
    public_keys,
    release,
    seen,
    settings,
    timeline,
)
from routemox.generate import failover, firewall, network
from routemox.generate.services import GUARD_SECONDS
from routemox.installer import __main__ as install
from routemox.installer import around, plan

NUMBERS = {
    "again": install.AGAIN_MINUTES,
    "changes": history.KEEP,
    "connection_known": network.SYSCTLS["net.netfilter.nf_conntrack_udp_timeout"] / 60,
    "confirm": change.CONFIRM_SECONDS / 60,
    "cores": plan.CORES,
    "disk_gb": plan.DISK_GB,
    "events": timeline.KEEP,
    "gateway_told": failover.REFRESH_SECONDS / 60,
    "idle_list": timeline.DEVICES_SECONDS[False] / 60,
    "list_ends": monitor.LISTED_SECONDS / 60,
    "list_new": timeline.DEVICES_SECONDS[True],
    "alert_wait": alerts.COLLECT_SECONDS,
    "rsa_bits": public_keys.RSA_BITS[0],
    "alerts_an_hour": alerts.MOST_PER_HOUR,
    "most_keys": keys.MOST,
    "seen_days": seen.KEEP_SECONDS / 86400,
    "seen_most": seen.MOST_ADDRESSES,
    "log_each": int(firewall.LOG_EACH.split("/")[0]),
    "log_lines": firewall_log.LINES_AN_HOUR,
    "log_one": firewall_log.LINES_OF_ONE,
    "logs_fault": live.LOGS_FAULT_SECONDS / 60,
    "logs_wait": logs.WAITS[-1],
    "mapped_hours": settings.DEFAULTS["port_mapping.lifetime_seconds"][1] / 3600,
    "mapped_ports": settings.MAPPED_PORTS[0],
    "mdns_kb": mdns.MOST_BYTES / 1000,
    "mdns_packets": mdns.MOST_PACKETS,
    "memory_gb": plan.MEMORY_MB / 1024,
    "names_removed": names.MOST_REMOVED,
    "password": accounts.LONGEST,
    "searched": 2 ** (32 - around.LARGEST) - 2,
    "session_hours": accounts.SESSION_SECONDS / 3600,
    "session_days": accounts.LONGEST_SECONDS / 86400,
    "udp_open": network.SYSCTLS["net.netfilter.nf_conntrack_udp_timeout_stream"] / 60,
    "tries": accounts.Tries.LIMIT,
    "recovery_codes": codes.RECOVERY_CODES,
    "free_codes": codes.Guard.FREE,
    "most_codes": codes.Guard.MOST,
    "page_ends": ondemand.IDLE_SECONDS / 60,
    "online": live.ONLINE_SECONDS,
    "pause": handover.PAUSE_SECONDS,
    "proxmox": plan.OLDEST_PROXMOX,
    "restart": plan.RESTART_SECONDS,
    "trial": GUARD_SECONDS / 60,
    "trial_seconds": logs.TRIAL_SECONDS,
    "update_anyway": live.UPDATE_ANYWAY_SECONDS / 86400,
    "without_other": plan.WITHOUT_OTHER_SECONDS,
}
FILES = [plan.SOURCE / "README.md", plan.SOURCE / "SECURITY.md", *sorted((plan.SOURCE / "docs").rglob("*.md"))]
TABLES = {"use"}


def markers(text):
    """[(name, what follows it)], but not those in an example"""
    text = re.sub(r"```.*?```|`[^`\n]*\n?[^`\n]*`", "", text, flags=re.DOTALL)  # an example may go on in the next line
    return re.findall(r"<!--\s*(.*?)\s*-->([^\s|]*)", text, flags=re.DOTALL)


def number(text):
    found = re.fullmatch(r"(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)[.,;:)]?", text)
    return found and float(found[1].replace(",", ""))


MARKED = [(f.name, *m) for f in FILES for m in markers(f.read_text()) if m[0] not in TABLES]


@pytest.mark.parametrize(("file", "name", "said"), MARKED)
def test_a_number_in_a_document_is_the_one_in_the_program(file, name, said):
    assert name in NUMBERS
    assert number(said) == NUMBERS[name]


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("<!-- trial -->10 minutes", 10),
        ("<!--trial-->10.", 10),
        ("| <!-- trial -->1,000 |", 1000),
        ("<!-- trial -->4.9 GB", 4.9),
        ("<!-- trial -->**7** GB", None),
        ("<!-- trial -->\n7 GB", None),
        ("<!-- trial --> 7 GB", None),
    ],
)
def test_a_marker_without_a_number_right_after_it_is_a_mistake(text, found):
    [(name, said)] = markers(text)
    assert (name, number(said)) == ("trial", found)


def anchors(text):
    """As GitHub makes them from the headings"""
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    return [re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-") for h in re.findall(r"^#+ (.+)$", text, re.M)]


def links(text):
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    return [link for link in re.findall(r"\]\(([^)\s]+)\)", text) if not link.startswith(("https://", "http://"))]


@pytest.mark.parametrize("file", FILES, ids=lambda f: f.name)
def test_every_link_leads_somewhere(file):
    for link in links(file.read_text()):
        path, _, anchor = link.partition("#")
        target = (file.parent / path).resolve() if path else file
        assert target.exists(), link
        assert not anchor or anchor in anchors(target.read_text()), link


def test_every_document_is_linked_from_another_one():
    linked = {(f.parent / link.partition("#")[0]).resolve() for f in FILES for link in links(f.read_text())}
    assert {f.resolve() for f in FILES if f.name not in ("README.md", "SECURITY.md")} <= linked


@pytest.mark.parametrize("name", ["README.md", "docs/install.md"])
def test_the_guide_gets_the_release_and_not_what_is_being_worked_on(name):
    asked = re.findall(r"git clone (.*)https://github.com/", (plan.SOURCE / name).read_text())
    assert asked == [f"--branch {release.current()} "]


def test_a_heading_becomes_the_anchor_that_github_makes():
    text = "## Let's Encrypt\n```\n# no\n```\n### DNS, NTP & more (`x`)\n"
    assert anchors(text) == ["lets-encrypt", "dns-ntp--more-x"]


def test_a_marker_in_an_example_does_not_count():
    assert markers("`<!-- trial -->10` and\n```\n<!-- trial -->10\n```\n") == []
    assert markers("`one\ntwo` <!-- trial -->99 `three`") == [("trial", "99")]


def test_every_number_is_marked_somewhere():
    assert {name for _, name, _ in MARKED} == set(NUMBERS)


MONTH = r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
GAP = r"[\s#/*,]+"  # a date may go on in the next line, also in a comment
NTH = r"\d\d?(st|nd|rd|th)?"
DAY = re.compile(
    rf"\b20\d\d([-/])\d\d?\1\d\d?|\b\d\d?/\d\d?/20\d\d\b|\b{MONTH}{GAP}{NTH}{GAP}20\d\d\b|\b{NTH}{GAP}{MONTH}{GAP}20\d\d\b"
)
KINDS = {"", ".css", ".html", ".js", ".md", ".mjs", ".py", ".sh", ".svg", ".toml", ".txt", ".yaml", ".yml"}
SAMPLES = {"tests", "webtest"}  # the times in their code are made up, so only their comments count
OTHERS = {"build", "node_modules", "venv"}  # not ours, like everything that begins with a dot, except .github


def dated(folder):
    """The files that name a day, where a month and a year are enough"""
    found = []
    for f in sorted(folder.rglob("*")):
        parts = f.relative_to(folder).parts
        if (
            f.suffix not in KINDS
            or any(p in OTHERS or p.startswith(".") and p != ".github" for p in parts)
            or not f.is_file()
        ):
            continue
        text = re.sub(r"https?://\S+", "", f.read_text(errors="replace"))
        if parts[0] in SAMPLES:
            text = "\n".join(re.findall(r"(?:#|//|/\*|^\s*\*).*", text, flags=re.MULTILINE))
        if DAY.search(text):
            found.append("/".join(parts))
    return found


def put(folder, name, text):
    (folder / name).parent.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(text)


def test_what_we_did_has_a_month_and_a_year():
    assert dated(plan.SOURCE) == []


DAYS = [
    "2026-12-28",
    "2026-12-28T18:05",
    "2026-1-2",
    "2026/12/28",
    "12/28/2026",
    "December 28, 2026",
    "December 28 2026",
    "December 28th, 2026",
    "Dec 28, 2026",
    "Dec. 28, 2026",
    "28 December 2026",
    "28th December 2026",
    "December\n28, 2026",
    "December 28,\n# 2026",
]


@pytest.mark.parametrize("text", DAYS)
def test_a_day_is_found_however_it_is_written(tmp_path, text):
    put(tmp_path, "README.md", f"# read on {text}\n")
    assert dated(tmp_path) == ["README.md"]


@pytest.mark.parametrize(
    "name", ["install", ".github/check.yml", "lab/a.py", "tests/a.py", *(f"docs/a{k}" for k in sorted(KINDS))]
)
def test_a_day_is_found_in_every_kind_of_file(tmp_path, name):
    put(tmp_path, name, f"# read on {DAYS[0]}\n")
    assert dated(tmp_path) == [name]


def test_every_kind_of_file_is_looked_at_or_left_out_on_purpose():
    ours = (
        f
        for part in ("routemox", "lab", "docs", "tests", "webtest", ".github")
        for f in (plan.SOURCE / part).rglob("*")
    )
    top = (f for f in plan.SOURCE.iterdir() if not f.name.startswith("."))
    kinds = {f.suffix for f in (*ours, *top) if f.is_file() and "__pycache__" not in f.parts}
    assert kinds - KINDS == {".json", ".png"}


@pytest.mark.parametrize(
    "name", ["tests/a.py", "webtest/a.mjs", ".venv/a.py", "venv/a.py", "node_modules/a.js", "build/a.txt"]
)
def test_a_made_up_time_and_the_files_of_others_do_not_count(tmp_path, name):
    put(tmp_path, name, 'now = "2026-12-28T18:05"\n')
    assert dated(tmp_path) == []


def test_a_comment_behind_code_counts_and_a_web_address_does_not(tmp_path):
    put(tmp_path, "tests/a.py", f"x = 1  # read on {DAYS[0]}\n")
    put(tmp_path, "tests/b.py", 'u = "https://example.org/2026/12/28/title"\n')
    put(tmp_path, "README.md", "https://example.org/2026/12/28/title\n")
    assert dated(tmp_path) == ["tests/a.py"]


@pytest.mark.parametrize(
    "text", ["December 2026", "2026-12", "13.2026", "2026", "in December 2026, 28 tests", "1/2 of 2026"]
)
def test_a_month_and_a_year_is_fine(tmp_path, text):
    put(tmp_path, "README.md", text)
    assert dated(tmp_path) == []
