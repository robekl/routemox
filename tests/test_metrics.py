"""Points for the graphs, measured by one router and joined with the other one's."""

import json
from types import SimpleNamespace

import pytest

from routemox import metrics
from routemox.metrics import COARSE_POINTS, FINE, FINE_POINTS, Meter

UNSHAPED = [None] * 16


def run(meter, seconds, start=1200, rate=1000, answers=lambda t: 0.01, active=True, other=None, base=0):
    """rate: bytes a second in both directions. Returns the time after the last step."""
    pings = []
    for t in range(start, start + seconds):
        pings.append((t, answers(t)))
        meter.step(t, (base + rate * t, base + rate * t), pings[-300:], active)
        if other:
            meter.hear(other.newest)
    return start + seconds


def test_a_point_every_six_seconds():
    meter = Meter()
    run(meter, 60)
    fine = meter.fine()
    assert [b[0] - a[0] for a, b in zip(fine, fine[1:], strict=False)] == [FINE] * (len(fine) - 1)
    assert fine[0][1:] == [8.0, 8.0, 10.0, 0.0, *UNSHAPED]


def test_loss_and_delay():
    meter = Meter()
    run(meter, 30, answers=lambda t: None if t % 2 else 0.02)
    assert meter.newest[3:5] == [20.0, 50.0]


def test_no_answer_at_all_has_no_delay():
    meter = Meter()
    run(meter, 30, answers=lambda t: None)
    assert meter.newest[3:5] == [None, 100.0]


def test_the_idle_router_measures_no_delay():
    meter = Meter()
    run(meter, 30, active=False)
    assert meter.newest[3:] == [None, None, *UNSHAPED]


def test_a_card_that_was_made_anew_gives_no_nonsense():
    meter = Meter()
    end = run(meter, 30, base=10**9)
    run(meter, 30, start=end)
    values = [p[1] for p in meter.fine()]
    assert None in values
    assert all(v is None or 0 <= v < 100 for v in values)


def test_the_graph_carries_on_after_a_failover():
    a, b = Meter(), Meter()
    end = 1200
    while end < 1260:  # b is idle and listens
        b.step(end, (0, 0), [], False)
        end = run(a, 1, start=end)
        b.hear(a.newest)
    run(b, 60, start=end)
    fine = b.fine()
    assert fine[0][0] <= 1206
    assert len(fine) >= 18
    assert all(p[1] == 8.0 for p in fine if p[0] < end - 2 * FINE)
    assert fine[-1][1] == 8.0


def test_minutes_and_lengths():
    meter = Meter()
    run(meter, 3 * 3600)
    kept = meter.keep()
    assert len(kept["fine"]) == FINE_POINTS
    assert COARSE_POINTS - 1 <= len(kept["coarse"]) <= COARSE_POINTS
    assert {p[0] % 60 for p in kept["coarse"]} == {0}
    assert kept["coarse"][-1][1:] == [8.0, 8.0, 10.0, 0.0, *UNSHAPED]


def test_a_restart_keeps_the_points():
    meter = Meter()
    end = run(meter, 600)
    again = Meter(meter.keep())
    assert again.fine() == meter.fine()
    run(again, 30, start=end)
    assert len(again.fine()) >= FINE_POINTS - 1  # the one that was being measured


# ---- traffic shaping


def cake(dev, *tins, waiting=0):
    """As `tc` shows it: (packets, dropped, average wait in microseconds, ACKs left out, bytes that wait) for each
    priority class, and how many packets wait in all of them. Each packet has 1,000 bytes."""
    names = ("sent_packets", "drops", "avg_delay_us", "ack_drops", "backlog_bytes")
    return {
        "kind": "cake",
        "dev": dev,
        "qlen": waiting,
        "tins": [{**dict(zip(names, (*t, 0, 0)[:5], strict=True)), "sent_bytes": 1000 * t[0]} for t in tins],
    }


# two looks, 4 seconds apart, during a large download and a large upload in the lab
BEFORE = [cake("wan", (0, 0, 0), (6166, 0, 1), (0, 0, 0), (1, 0, 0)), cake("ifb4wan", (10817, 14, 5603))]
AFTER = [cake("wan", (0, 0, 0), (12280, 18, 5871), (0, 0, 0), (1, 0, 0)), cake("ifb4wan", (20865, 27, 761))]


def look(monkeypatch, shown):
    asked = []
    monkeypatch.setattr(metrics, "run", lambda *a, **more: asked.append((a, more)) or SimpleNamespace(stdout=shown))
    found = metrics.queues()
    [(command, more)] = asked
    # without -statistics there are no numbers, and the other router waits for the report of this one meanwhile
    assert {"-json", "-statistics"} <= set(command) and more["seconds"] <= 1
    return found


def test_the_queues_as_tc_shows_them(monkeypatch):
    other = {"kind": "noqueue", "dev": "inside", "options": {}}
    found = look(monkeypatch, json.dumps([other, *BEFORE, cake("eth9", (1, 1, 1))]))
    assert found == {
        "up": [(0, 0, 0, 0, 0), (6166, 0, 1, 6166, 6_166_000), (0, 0, 0, 0, 0), (1, 0, 0, 1, 1000)],
        "down": [(10803, 14, 5603, 10817, 10_817_000)],
    }


def test_what_did_not_leave_the_queue_does_not_count(monkeypatch):
    shown = json.dumps([cake("wan", (300, 10, 7, 20, 6000), (40, 0, 7, 0, 2000), (5, 0, 7), waiting=100)])
    assert look(monkeypatch, shown) == {"up": [(195, 10, 7, 300, 300_000), (15, 0, 7, 40, 40_000), (5, 0, 7, 5, 5000)]}


def shaped(before, after):
    """With (left, dropped, wait) for each class. What came is the two together."""
    return metrics.shaped(*(q and [(*t, t[0] + t[1])[:4] for t in q] for q in (before, after)))


@pytest.mark.parametrize(
    "shown",
    [
        *("", "x", "{}", "[1]", "5", '[{"kind": "cake", "dev": "wan"}]', '[{"kind": "cake", "dev": "wan", "tins": 5}]'),
        json.dumps([cake("wan", (1, 0, None))]),
    ],
)
def test_something_else_than_expected_is_no_queue(monkeypatch, shown):
    assert look(monkeypatch, shown) == {}


def test_wait_and_drops_of_the_packets_in_between(monkeypatch):
    before, after = (look(monkeypatch, json.dumps(q)) for q in (BEFORE, AFTER))
    assert metrics.shaped(before["down"], after["down"]) == (0.8, 0.1)
    assert metrics.shaped(before["up"], after["up"]) == (5.9, 0.3)


def average(before, waits):
    """CAKE's running average after these packets, in microseconds."""
    for wait in waits:
        before += (wait - before) / 256
    return before


@pytest.mark.parametrize(
    ("before", "waits"), [(4700, [30] * 6), (0, [9000] * 5), (100, [50, 60, 70]), (0, [4000] * 5000)]
)
def test_the_wait_is_that_of_the_new_packets_and_not_of_the_ones_before(before, waits):
    [wait, _] = shaped([(0, 0, before)], [(len(waits), 0, int(average(before, waits)))])
    assert wait == pytest.approx(sum(waits) / len(waits) / 1000, abs=0.3)  # CAKE shows whole microseconds


def test_a_quiet_line_after_a_large_transfer_has_no_wait():
    """In the lab, the average was still 4.6 ms after 6 seconds with less than 1 kbit/s."""
    [wait, _] = shaped([(9000, 20, 4700)], [(9006, 20, 4592)])
    assert wait < 1


def test_a_wait_is_never_below_zero():
    """What leaves the queue is known only roughly, so the calculation may end up a little too low."""
    assert shaped([(0, 0, 5000)], [(3, 0, 4800)])[0] == 0


def test_drops_are_never_more_than_everything():
    # more were dropped than came: they had waited since before the first look
    assert metrics.shaped([(100, 0, 0, 200)], [(96, 7, 0, 203)]) == (None, 100.0)
    assert shaped([(100, 0, 0)], [(103, 7, 0)])[1] == 70.0


def test_a_minute_counts_waits_and_drops_by_the_traffic():
    names = metrics.VALUES
    busy = [0, *({"up": 9000.0, "down": 1.0, "up-wait": 5.0}.get(n, 0.0) for n in names)]
    quiet = [6, *({"up": 1.0, "down": 9000.0, "up-drops": 25.0, "loss": 10.0}.get(n, 0.0) for n in names)]
    minute = dict(zip(names, metrics.minute([busy, quiet]), strict=True))
    assert (minute["up-drops"], minute["up-wait"], minute["loss"]) == (0.0, 5.0, 5.0)
    assert minute["up"] == 4500.5  # traffic itself is a plain mean
    assert metrics.mean([4.0, None, 2.0], [0, 5, 0]) == 3.0  # without any traffic they are equal
    assert metrics.mean([4.0, 2.0], [None, 5]) == 2.0  # it is not known how much there was


def test_a_class_counts_by_its_packets_and_not_at_all_without_any():
    assert shaped([(0, 0, 0), (0, 0, 0)], [(1000, 0, 981), (3000, 0, 5000)]) == (4.0, 0.0)
    assert shaped([(9, 0, 90000), (0, 0, 0)], [(9, 0, 90000), (3000, 0, 5000)]) == (5.0, 0.0)  # an old value


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (None, [(1, 0, 0)]),
        ([(1, 0, 0)], None),
        ([(5, 0, 0)], [(5, 0, 9)]),  # nothing came
        ([(5, 9, 0)], [(3, 0, 9)]),  # set up anew
        ([(5, 0, 0)], [(3, 0, 9), (4, 0, 0)]),  # with other classes
        ([(5, 9, 0)], [(8, 0, 9)]),
        ([(5000, 2, 0)], [(300, 5, 9)]),  # and more was dropped since then than before
        ([(5, 1, 0), (5, 0, 0)], [(3, 0, 9), (50, 0, 0)]),
    ],
)
def test_what_cannot_be_compared_is_unknown(before, after):
    assert shaped(before, after) == (None, None)


@pytest.mark.parametrize("after", [(90, 0, 9, 90), (3, 9, 9, 12)])
def test_either_counter_going_back_means_a_new_start(after):
    assert metrics.shaped([(5, 9, 0, 14)], [after]) == (None, None)


def test_a_point_has_waits_and_drops_and_the_minutes_too():
    meter = Meter()
    for t in range(
        1200, 1400
    ):  # 1000 packets a second leave, and 2 percent are dropped; 4 ms of wait for downloads, 9 for uploads
        n = 1000 * (t - 1200)
        queues = {"down": [(n, n // 49, 4000, 2 * n, 9 * n)], "up": [(n, n // 49, 9000, 2 * n, 9 * n)]}
        meter.step(t, (t, t), [(t, 0.01)], True, lambda q=queues: q)
    for point in (meter.newest, meter.keep()["coarse"][-1]):
        assert point[5:] == [4.0, 9.0, 2.0, 2.0, *[None] * 12]  # not the four tins of uploads


def test_each_tin_of_uploads_has_its_own_values():
    """A minute of them too, where a tin with little traffic counts little, and nothing if the tins are others."""
    meter, names = Meter(), metrics.VALUES
    for t in range(1200, 1400):
        n = t - 1200
        # packets that left, dropped, average wait, packets that came, bytes that came
        tins = [
            (100 * n, 0, 9000, 100 * n, 12500 * n),
            (0, 0, 0, 0, 0),
            (900 * n, 100 * n, 2000, 1000 * n, 125_000 * n),
        ]
        meter.step(t, (t, t), [(t, 0.01)], True, lambda q=[*tins, (0, 0, 70, 0, 0)]: {"up": q, "down": q})
    for point in (meter.newest, meter.keep()["coarse"][-1]):
        told = dict(zip(names, point[1:], strict=True))
        assert [told[f"up-{t}"] for t in metrics.TINS] == [100.0, 0.0, 1000.0, 0.0]
        assert [told[f"up-{t}-wait"] for t in metrics.TINS] == [9.0, None, 2.0, None]
        assert [told[f"up-{t}-drops"] for t in metrics.TINS] == [0.0, None, 10.0, None]


def test_tins_of_a_queue_that_was_made_anew_have_no_values():
    before = [(5, 0, 9, 5, 5000)] * 4
    after = [(9, 0, 9, 9, 9000)] * 3
    assert metrics.by_tin(before, [*after, (1, 0, 9, 1, 1000)], 6) == [None] * 12
    assert metrics.by_tin(before, [*after, (9, 0, 9, 9, 400)], 6) == [None] * 12  # more packets than before, but small
    assert metrics.by_tin(before, after, 6) == metrics.by_tin(None, before, 6) == [None] * 12


def test_the_queues_are_read_only_once_for_each_point():
    meter, looks = Meter(), []
    for t in range(1200, 1260):
        meter.step(t, (t, t), [], True, lambda: looks.append(1) or {})
    assert len(looks) == 60 / FINE


def test_shaping_is_no_sum_of_both_routers():
    one, two = [6, 1, 1, 1, 1, 4.0, 4.0, 0.0, 1.0], [6, 1, 1, 1, 1, 2.0, None, 1.0, None]
    one, two = [*one, *[1.0] * 4, *[2.0] * 8], metrics.whole(two)  # the other one has an older version
    assert metrics.join([one, two])[1:] == [2, 2, 1.0, 1.0, 3.0, 4.0, 0.5, 1.0, *[1.0] * 4, *[2.0] * 8]


def test_points_of_a_version_without_shaping():
    old = [1200, 8.0, 8.0, 10.0, 0.0]
    meter = Meter({"own": [old], "coarse": [old]})
    meter.hear([1206, *old[1:]])
    assert [p[1:] for p in (*meter.fine(), *meter.keep()["coarse"])] == [[*old[1:], *UNSHAPED]] * 3
