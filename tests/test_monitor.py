"""What monitoring systems may read, with which key, and what they get."""

import contextlib
import json
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from routemox import event_text, faults, handover, keys, metrics, monitor, ondemand, timeline
from routemox.monitor import Monitor, NoReport

NOW = 1_800_000_000
HEALTH, ALL = "routemox_health-only", "routemox_all-of-it"
REPORT = {
    "role": "MASTER",
    "failed": [],
    "internet": True,
    "unconfirmed": False,
    "leases": "hot-standby",
    "program": "13.2",
}


def entry(key, *reads):
    return {"hash": keys.hashed(key), "reads": [keys.STATUS, *reads], "by": "kim", "at": NOW}


@pytest.fixture
def run(tmp_path):
    """What the watch service of router a wrote down, and a file with two keys."""
    there = SimpleNamespace(folder=tmp_path, keys=tmp_path / "keys.json", kept=tmp_path / "kept", now=NOW + 1)
    there.kept.mkdir()
    there.write = lambda name, value: (tmp_path / f"{name}.json").write_text(json.dumps(value))
    there.write("keys", {"Prometheus": entry(HEALTH), "Home": entry(ALL, keys.DEVICES, keys.CONNECTIONS)})
    mine = REPORT | {"router": "a", "pair": True, "at": NOW, "container": 201, "held": False}
    there.mine, there.partner = mine, mine | {"router": "b", "role": "BACKUP", "internet": False, "container": 202}
    there.write("status", mine)
    there.write("partner", there.partner)
    values = dict.fromkeys(metrics.VALUES) | {"down": 1000.5, "up": 20.0, "delay": 12.5, "loss": 50.0}
    tins = {
        "up": {"voice": {"bytes": 7, "dropped": 1, "wait": 0.002}},
        "down": {"all": {"bytes": 9, "dropped": 0, "wait": None}},
    }
    there.write("metrics", {"now": {"at": NOW - 5, "values": values, "received": 10**12, "sent": 5, "tins": tins}})
    phone = {
        "mac": "02:00:00:00:00:01",
        "name": "phone",
        "address": "10.1.1.9",
        "network": "home",
        "here": True,
        "lease": True,
        "last_renewal": NOW,
        "ipv6": [{"address": "fd00::9", "network": "home", "last_seen": NOW}],
    }
    tv = phone | {"mac": "02:00:00:00:00:02", "name": "tv", "here": False, "lease": False, "ipv6": []}
    camera = tv | {"mac": "02:00:00:00:00:03", "name": "", "here": True}  # with a static address
    there.write("listed", {"at": NOW, "devices": [phone, tv, camera]})
    there.monitor = Monitor(tmp_path, there.keys, there.kept, lambda: there.now)
    there.ask = lambda path, key=ALL, **more: answer(there.monitor, path, key, **more)
    return there


def answer(program, path, key, **more):
    asked = {"PATH": path, "HTTPS": "on", **({"AUTHORIZATION": f"Bearer {key}"} if key else {}), **more}
    head, _, text = program.answer(asked).decode().partition("\r\n\r\n")
    headers = dict(line.split(": ", 1) for line in head.split("\r\n"))
    return SimpleNamespace(code=int(headers["Status"].split()[0]), headers=headers, text=text)


def samples(text):
    """{name: {labels: value}}, read as strictly as the format is defined"""
    found, kinds, name = {}, {}, None
    assert text.endswith("\n")
    for line in text.splitlines():
        if line.startswith("# HELP "):
            name = line.split()[2]
            assert name not in found, "the samples of one name must be together"
            found[name] = {}
        elif line.startswith("# TYPE "):
            assert line.split()[2] == name
            kinds[name] = line.split()[3]
        else:
            what, labels, value = re.fullmatch(r"([a-z_]+)(?:\{(.*)\})? (\S+)", line).groups()
            assert what == name
            pairs = dict(re.findall(r'([a-z_]+)="((?:[^"\\]|\\.)*)"', labels or ""))
            assert tuple(pairs.values()) not in found[name]
            found[name][tuple(pairs.values())] = float(value)
    assert all((kinds[n] == "counter") == n.endswith("_total") for n in found)
    return found


# ---- who may read what


def test_each_key_reads_what_it_may(run):
    for path, (reads, *_) in monitor.WAYS.items():
        assert run.ask(path, ALL).code == (400 if reads == keys.CONNECTIONS else 200)  # without a question
        assert run.ask(path, HEALTH).code == (200 if reads == keys.STATUS else 403)


@pytest.mark.parametrize("path", [*monitor.WAYS, "/api/v1/", "/api/v1/other"])
@pytest.mark.parametrize("given", [None, "Bearer wrong", "Bearer", "Bearer ", "Basic a2V5", ALL, "Bearer \xff\x00"])
def test_without_a_right_key_nothing_is_told(run, path, given):
    """Not even which addresses there are."""
    got = run.ask(path, None, **({"AUTHORIZATION": given} if given else {}))
    assert got.code == 401
    assert got.headers["WWW-Authenticate"].startswith("Bearer ")
    assert ("error=" in got.headers["WWW-Authenticate"]) == bool(given)  # RFC 6750, section 3


def test_an_address_that_is_not_there(run):
    for path in ("/api/v1/", "/api/v1/status/", "/api/v1/settings", "/metrics/", ""):
        assert run.ask(path).code == 404


def test_over_http_even_a_right_key_gets_nothing(run):
    for https in ("", "off"):
        assert run.ask("/metrics", HTTPS=https).code == 403
    assert not (run.kept / monitor.USED).exists()


def test_a_removed_key_counts_no_more_at_once(run):
    assert run.ask("/metrics", HEALTH).code == 200
    run.write("keys", {"Home": entry(ALL, keys.DEVICES)})
    assert run.ask("/metrics", HEALTH).code == 401
    assert run.ask("/metrics", ALL).code == 200


@pytest.mark.parametrize(
    "text", ["", "[]", "{", '{"x": 1}', '{"x": {"hash": 5, "reads": []}}', '{"x": {"hash": "é", "reads": []}}']
)
def test_with_a_damaged_file_no_key_counts(run, text):
    run.keys.write_text(text)
    assert run.ask("/metrics").code == 401


def test_the_word_bearer_may_be_in_any_case(run):
    assert run.ask("/metrics", None, AUTHORIZATION=f"bearer {ALL}").code == 200


def test_keys_are_long_random_and_fit_into_the_header():
    made = {keys.new_key() for _ in range(50)}
    assert len(made) == 50
    for key in made:
        assert re.fullmatch(r"[A-Za-z0-9._~+/-]{32,}=*", key)  # RFC 6750, section 2.1


def test_no_answer_is_kept_by_a_browser_or_a_proxy(run):
    for path in monitor.WAYS:
        assert run.ask(path).headers["Cache-Control"] == "no-store"


# ---- when a key was used


def test_the_last_use_is_written_down_once_an_hour(run):
    file = run.kept / monitor.USED
    run.ask("/metrics", HEALTH)
    assert json.loads(file.read_text()) == {keys.hashed(HEALTH): NOW + 1}
    run.now += 2
    run.ask("/metrics", HEALTH)
    run.ask("/metrics", "wrong")
    assert json.loads(file.read_text()) == {keys.hashed(HEALTH): NOW + 1}
    run.now += monitor.USE_SECONDS
    run.ask("/api/v1/devices", HEALTH)  # refused, but it is in use
    assert json.loads(file.read_text()) == {keys.hashed(HEALTH): run.now}


def test_keys_that_are_gone_are_forgotten(run):
    run.ask("/metrics", HEALTH)
    run.write("keys", {"Home": entry(ALL)})
    run.ask("/metrics", ALL)
    assert json.loads((run.kept / monitor.USED).read_text()).keys() == {keys.hashed(ALL)}


def test_a_full_disk_is_no_reason_to_refuse(run, capsys):
    run.kept.rmdir()
    for _ in range(3):
        assert run.ask("/metrics").code == 200
    assert len(capsys.readouterr().out.splitlines()) == 1  # the log is on the same disk


# ---- what is told


def test_the_numbers_for_prometheus(run):
    found = samples(run.ask("/metrics").text)
    assert found["routemox_info"] == {("a", "201", "13.2"): 1, ("b", "202", "13.2"): 1}
    assert found["routemox_router_active"] == {("a",): 1, ("b",): 0}
    assert found["routemox_router_answers"] == {("a",): 1, ("b",): 1}
    assert found["routemox_internet_up"] == found["routemox_leases_synced"] == {(): 1}
    assert found["routemox_wan_receive_bytes_total"] == {("a",): 1e12}
    assert found["routemox_wan_transmit_bytes_total"] == {("a",): 5}
    assert found["routemox_internet_delay_seconds"] == {(): 0.0125}
    assert found["routemox_internet_loss_ratio"] == {(): 0.5}
    assert found["routemox_cake_delay_seconds"] == {("a", "up", "voice"): 0.002}  # nothing went through the other one
    assert found["routemox_cake_arrived_bytes_total"] == {("a", "up", "voice"): 7, ("a", "down", "all"): 9}
    assert found["routemox_cake_dropped_packets_total"] == {("a", "up", "voice"): 1, ("a", "down", "all"): 0}
    assert found["routemox_devices"] == {("home",): 1}
    assert set(found["routemox_router_fault"]) == {(r, f) for r in "ab" for f in faults.ALL}
    assert set(found["routemox_router_fault"].values()) == {0}


def test_a_key_for_health_learns_nothing_about_single_devices(run):
    for path in ("/metrics", "/api/v1/status"):
        text = run.ask(path, HEALTH).text
        assert not any(private in text for private in ("02:00", "10.1.1.9", "phone"))


def test_what_is_wrong(run):
    run.write("status", run.mine | {"failed": ["dns"], "backup": "no-answer", "held": True, "unconfirmed": True})
    run.write("partner", run.partner | {"failed": ["dhcp", "inside-network"]})
    found = samples(run.ask("/metrics").text)
    wrong = {labels for labels, value in found["routemox_router_fault"].items() if value}
    assert wrong == {("a", "dns"), ("a", "backup"), ("b", "inside-network")}
    assert found["routemox_router_maintenance"] == {("a",): 1, ("b",): 0}
    assert found["routemox_settings_waiting"] == {(): 1}
    told = json.loads(run.ask("/api/v1/status").text)
    assert told["routers"]["a"]["faults"] == ["dns", "backup"]
    assert told["routers"]["a"]["maintenance"] is told["settings_waiting"] is True


def test_the_other_router_is_silent(run):
    """What it said last counts no more: it may have been the active one."""
    run.write("status", run.mine | {"role": "BACKUP", "internet": False})
    run.write("partner", run.partner | {"role": "MASTER", "internet": True, "at": NOW - 60, "failed": ["dns"]})
    found = samples(run.ask("/metrics").text)
    assert found["routemox_router_answers"] == {("a",): 1, ("b",): 0}
    assert found["routemox_router_active"] == {("a",): 0, ("b",): 0}
    assert found["routemox_internet_up"] == {(): 0}
    assert {labels[0] for labels in found["routemox_router_fault"]} == {"a"}
    told = json.loads(run.ask("/api/v1/status").text)
    assert told["active"] is None and told["internet"]["up"] is False
    assert told["routers"]["b"]["faults"] is told["routers"]["b"]["maintenance"] is None


def test_the_other_router_was_never_heard(run):
    (run.folder / "partner.json").unlink()
    assert samples(run.ask("/metrics").text)["routemox_router_answers"] == {("a",): 1, ("b",): 0}
    assert json.loads(run.ask("/api/v1/status").text)["routers"]["b"]["answers"] is False


def test_the_idle_router_tells_nothing_of_the_traffic(run):
    """Its own WAN card is off, and its counters are not those of the internet connection."""
    run.write("status", run.mine | {"role": "BACKUP", "internet": False})
    run.write("partner", run.partner | {"role": "MASTER", "internet": True})
    found = samples(run.ask("/metrics").text)
    assert found["routemox_internet_up"] == {(): 1}
    assert not [n for n in found if "wan" in n or "cake" in n or "delay" in n]
    told = json.loads(run.ask("/api/v1/status").text)
    assert told["active"] == "b" and told["internet"]["download_bits_per_second"] is None


def test_a_router_on_its_own(run):
    (run.folder / "partner.json").unlink()
    run.write("status", run.mine | {"pair": False, "leases": None})
    found = samples(run.ask("/metrics").text)
    assert found["routemox_router_answers"] == {("a",): 1}
    assert "routemox_leases_synced" not in found
    assert json.loads(run.ask("/api/v1/status").text)["leases_synced"] is None


def test_traffic_that_was_measured_long_ago_is_not_told(run):
    run.now = NOW - 5 + monitor.TRAFFIC_SECONDS + 1
    run.write("status", run.mine | {"at": run.now})
    assert "routemox_wan_receive_bytes_total" not in samples(run.ask("/metrics").text)


@pytest.mark.parametrize("path", monitor.WAYS)
def test_while_the_watch_service_does_not_run_nothing_old_is_told(run, path):
    run.now = NOW + monitor.FRESH_SECONDS + 1
    query = "protocol=tcp&outside=192.0.2.7&outside_port=443&wan_port=41003"
    assert run.ask(path, QUERY=query).code == 503
    (run.folder / "status.json").unlink()
    assert run.ask(path, QUERY=query).code == 503


def test_while_dhcp_does_not_answer_nobody_is_said_to_be_here(run):
    """The timeline keeps the last list then, which soon says nothing any more."""
    run.now = NOW + monitor.LISTED_SECONDS + 1
    run.write("status", run.mine | {"at": run.now})
    assert run.ask("/api/v1/devices").code == 503
    assert "routemox_devices" not in samples(run.ask("/metrics").text)
    assert monitor.LISTED_SECONDS > 2 * max(timeline.DEVICES_SECONDS.values())


def test_after_a_failover_the_traffic_is_another_counter(run):
    """Each router goes on from its own number. As one counter, both would jump by the difference."""
    before = samples(run.ask("/metrics").text)["routemox_wan_receive_bytes_total"]
    run.write("status", run.mine | {"router": "b"})
    run.write("partner", run.partner | {"router": "a"})
    after = samples(run.ask("/metrics").text)["routemox_wan_receive_bytes_total"]
    assert before.keys() == {("a",)} and after.keys() == {("b",)}


@pytest.mark.parametrize("text", ["[" * 5000, json.dumps({keys.hashed(ALL): "x"}), json.dumps({"x": [1]}), "7"])
def test_a_damaged_list_of_uses_does_no_harm(run, text):
    (run.kept / monitor.USED).write_text(text)
    assert monitor.uses(run.kept) == {}
    assert run.ask("/metrics").code == 200
    assert monitor.uses(run.kept) == {keys.hashed(ALL): int(run.now)}


def test_a_mistake_in_one_answer_ends_nothing(run, monkeypatch):
    monkeypatch.setitem(monitor.WAYS, "/metrics", (keys.STATUS, lambda *_: 1 / 0, "text/plain"))
    asked = {"PATH": "/metrics", "HTTPS": "on", "AUTHORIZATION": f"Bearer {ALL}"}
    assert monitor.safely(run.monitor, asked).startswith(b"Status: 500 ")


def test_right_after_the_start_there_is_no_list_of_devices_yet(run):
    (run.folder / monitor.LISTED).unlink()
    assert run.ask("/api/v1/devices").code == 503
    assert run.ask("/metrics").code == 200


def test_units_in_json(run):
    told = json.loads(run.ask("/api/v1/status").text)["internet"]
    assert told == {
        "up": True,
        "download_bits_per_second": 1_000_500,
        "upload_bits_per_second": 20_000,
        "delay_ms": 12.5,
        "loss_percent": 50.0,
    }


def test_devices(run):
    got = run.ask("/api/v1/devices")
    assert got.headers["Content-Type"] == "application/json"
    assert [(d["name"], d["here"]) for d in json.loads(got.text)["devices"]] == [
        ("phone", True),
        ("tv", False),
        ("", True),
    ]


def test_the_list_that_an_older_version_wrote_counts_until_there_is_a_new_one(run):
    run.write("listed", {"at": NOW, "devices": [{"mac": "02:00:00:00:00:01", "network": "home", "here": True}]})
    assert samples(run.ask("/metrics").text)["routemox_devices"] == {("home",): 1}


def test_the_document_names_everything_that_is_told(run):
    text = (Path(__file__).parents[1] / "docs/reference/monitoring.md").read_text()
    rows = re.findall(r"^\| `(routemox_[a-z_]+)` \| ([^|]*)\| (.*) \|$", text, re.M)
    told = {}
    for line in run.ask("/metrics").text.splitlines():
        if not line.startswith("#"):
            name, labels = re.match(r"([a-z_]+)(?:\{(.*)\})?", line).groups()
            told[name] = re.findall(r'([a-z_]+)="', labels or "")
    assert {name: sorted(re.findall(r"`(\w+)`", labels)) for name, labels, _ in rows} == {
        n: sorted(x) for n, x in told.items()
    }
    [wrong] = [about for name, _, about in rows if name == "routemox_router_fault"]
    assert set(re.findall(r"`([a-z-]+)`", wrong)) == set(faults.ALL)
    for path, fields in (("status", "/api/v1/status"), ("devices", "/api/v1/devices")):
        assert fields in text, path
    table = text.partition("`/api/v1/devices` has")[2]
    [device, *_] = json.loads(run.ask("/api/v1/devices").text)["devices"]
    assert set(re.findall(r"`(\w+)`", "".join(re.findall(r"^\| (`.*?`) \|", table, re.M)))) == set(device)


def test_a_label_cannot_break_out(run):
    run.write("status", run.mine | {"program": 'x"} 1\nroutemox_internet_up 0\\'})
    assert samples(run.ask("/metrics").text)["routemox_internet_up"] == {(): 1}


# ---- what it is told by the others


def test_the_same_values_as_elsewhere():
    """This program does not import them, to stay small."""
    assert (monitor.ACTIVE, monitor.FRESH_SECONDS) == (handover.ACTIVE, handover.FRESH_SECONDS)


def test_every_fault_has_words():
    assert set(event_text.FAILED) == set(faults.ALL)


def test_it_stays_small():
    """Each of these needs more memory than the program itself."""
    said = "import sys, json, routemox.monitor; print(json.dumps(list(sys.modules)))"
    loaded = subprocess.run([sys.executable, "-c", said], capture_output=True, text=True, check=True).stdout  # noqa: S603
    assert not {"subprocess", "threading", "yaml", "email", "http.client", "routemox.settings"} & set(
        json.loads(loaded)
    )


def test_the_meter_gives_every_number(run):
    meter = metrics.Meter()
    assert meter.now() is None
    for t in range(NOW - 60, NOW):
        n = t - NOW + 60
        tins = [(10 * n, n, 3000, 11 * n, 1000 * n)] * 4
        meter.step(t, (125 * n, 250 * n), [(t, 0.01)], True, lambda q=tins: {"up": q, "down": q[:1]})
    told = meter.keep()["now"]
    assert told["values"].keys() == set(metrics.VALUES)
    assert told["tins"]["up"].keys() == set(metrics.TINS) and told["tins"]["down"].keys() == {"all"}
    assert told["tins"]["down"]["all"] == {
        "bytes": told["received"] * 8,
        "dropped": told["received"] / 125,
        "wait": 0.003,
    }
    assert NOW - told["at"] <= 2 * metrics.FINE
    run.write("metrics", meter.keep())
    found = samples(run.ask("/metrics").text)
    assert found["routemox_wan_transmit_bytes_total"] == {("a",): told["sent"]}
    assert len(found["routemox_cake_delay_seconds"]) == 5
    assert metrics.Meter(meter.keep()).now() is None  # after a restart, nothing is counted yet


@pytest.mark.parametrize("queue", [{}, {"up": [(1, 1, 1, 1, 1)] * 3}, {"down": [(1, 1, 1, 1, 1)] * 4}])
def test_the_meter_with_queues_it_does_not_know(queue):
    meter = metrics.Meter()
    for t in range(NOW - 30, NOW):
        meter.step(t, None, [], True, lambda: queue)
        meter.newest = meter.newest or [t, *[None] * len(metrics.VALUES)]
    assert not any(meter.now()["tins"].values())
    assert meter.now()["received"] is None


# ---- SCGI


def scgi(**values):
    inside = b"".join(f"{k}\0{v}\0".encode("latin-1") for k, v in values.items())
    return b"%d:%s," % (len(inside), inside)


def given(data):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.settimeout(1)
        theirs.sendall(data)
        theirs.shutdown(socket.SHUT_WR)
        return monitor.request(ours)


def test_a_request_of_nginx():
    asked = {"CONTENT_LENGTH": "0", "SCGI": "1", "PATH": "/metrics", "HTTPS": "", "AUTHORIZATION": "Bearer \xe4"}
    assert given(scgi(**asked)) == asked


@pytest.mark.parametrize(
    "data",
    [
        *(
            b"",
            b":",
            b"5",
            b"x:",
            b"-1:,",
            b"5:a\0b\0,",
            b"4:a\0b\0",
            b"4:a\0b\0;",
            b"6:a\0b\0c\0,",
            b"3:a\0b,",
            b"0:,",
        ),
        *(
            b"99999999999:",
            b"%d:" % (monitor.LONGEST + 1),
            b"GET / HTTP/1.1\r\n\r\n",
            b" 4:a\0b\0,",
            "٤:a\0b\0,".encode(),
        ),
    ],
)
def test_what_is_no_request_is_dropped(data):
    assert given(data) is None


@pytest.fixture
def served(run, monkeypatch):
    """The program behind a real socket."""
    monkeypatch.setattr(monitor, "ANSWER_SECONDS", 0.2)
    path = f"/tmp/routemox-monitor-{time.monotonic_ns()}.sock"  # noqa: S108
    opened = socket.socket(socket.AF_UNIX)
    opened.bind(path)
    opened.listen()
    quiet = ondemand.Quiet(0.5)
    thread = threading.Thread(target=monitor.serve, args=(opened, run.monitor, quiet))
    thread.start()
    yield SimpleNamespace(path=path, thread=thread)
    thread.join(10)
    opened.close()
    with contextlib.suppress(OSError):
        monitor.Path(path).unlink()


def ask(path, data):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(path)
        with contextlib.suppress(OSError):
            s.sendall(data)
        answer = b""
        while part := s.recv(65536):
            answer += part
    return answer


def test_it_answers_and_ends_when_nobody_asks(served, monkeypatch):
    asked = scgi(PATH="/metrics", HTTPS="on", AUTHORIZATION=f"Bearer {ALL}")
    monkeypatch.setitem(monitor.WAYS, "/api/v1/status", (keys.STATUS, lambda *_: 1 / 0, "text/plain"))
    broken = scgi(PATH="/api/v1/status", HTTPS="on", AUTHORIZATION=f"Bearer {ALL}")
    assert ask(served.path, broken).startswith(b"Status: 500")
    for data in (asked, b"nonsense", b"", asked):  # one bad request must not end it
        assert ask(served.path, data).startswith(b"Status: 200" if data == asked else b"")
    served.thread.join(5)
    assert not served.thread.is_alive()


def test_no_report_is_an_error_only_for_this_program():
    assert not issubclass(NoReport, OSError | ValueError)


def test_kinds_of_keys_are_in_the_timeline():
    assert {"key-new", "key-gone"} <= set(timeline.GROUPS["account"]) & set(event_text.EVENTS)
