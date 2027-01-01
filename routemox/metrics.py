"""Internet traffic, delay, loss and shaping for the graphs: every 6 seconds for 5 minutes, every minute for 2 hours.

Each router measures its own internet side and tells the other one, so both have the whole picture after a failover.
A point is a list: the time when it begins, and then VALUES. None: unknown, or there is no shaping.
"""

import json
from pathlib import Path

from routemox.generate.common import WAN, WAN_IFB
from routemox.machine import run

FINE, FINE_POINTS = 6, 50
COARSE, COARSE_POINTS = 60, 120
LATE = 3  # an answer may take 2 seconds before it counts as lost
COUNTERS = Path("/sys/class/net/wan/statistics")
# What a point holds after its time, in this order. The web page gets the names from here. Rates are in kbit/s, delays
# and waits in milliseconds, loss and drops in percent. Waits and drops are those of CAKE's queues. A later version may
# only add names at the end: an older one on the other router leaves out what it does not know.
TINS = ("bulk", "best", "video", "voice")  # of uploads (diffserv4), as `tc` orders them (measured: their shares)
TIN_RATES = tuple(f"up-{t}" for t in TINS)
VALUES = ("down", "up", "delay", "loss", "down-wait", "up-wait", "down-drops", "up-drops")
VALUES += (*TIN_RATES, *(f"{r}-wait" for r in TIN_RATES), *(f"{r}-drops" for r in TIN_RATES))
RATES = ("down", "up", *TIN_RATES)  # both routers' traffic adds up, everything else is a mean
QUEUES = {WAN_IFB: "down", WAN: "up"}
QUEUE_SECONDS = 0.5  # the report to the other router waits meanwhile, and must not be late
KEPT = 255 / 256  # how much of CAKE's average stays with each packet that leaves (Linux 7.0, sch_cake.c, avge_delay)


def counters(folder=COUNTERS):
    try:
        return tuple(int((folder / f"{way}_bytes").read_text()) for way in ("rx", "tx"))
    except (OSError, ValueError):
        return None


def queues():
    """What CAKE counted since it was set up: {"down" or "up": [(packets that left, dropped, average wait in
    microseconds, packets that came, bytes that came)]}, one for each of its priority classes (tins). tc-cake(8) does
    not explain the numbers of `tc`. In Linux 7.0 (sch_cake.c), `sent_packets` and `sent_bytes` are all that came, also
    those that were dropped or still wait."""
    found = {}
    try:
        for q in json.loads(run("tc", "-json", "-statistics", "qdisc", "show", seconds=QUEUE_SECONDS).stdout or "[]"):
            if q.get("kind") == "cake" and q.get("dev") in QUEUES:
                found[QUEUES[q["dev"]]] = tins(q["tins"], q["qlen"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}
    return found


def tins(classes, waiting):
    """waiting: packets in the whole queue. How many of them are in each class is estimated from its bytes."""
    found, every = [], sum(t["backlog_bytes"] for t in classes)
    for t in classes:
        came, dropped, acks, wait = (int(t[k]) for k in ("sent_packets", "drops", "ack_drops", "avg_delay_us"))
        here = round(waiting * t["backlog_bytes"] / every) if every else 0
        found.append((came - dropped - acks - here, dropped, wait, came, int(t["sent_bytes"])))
    return found


def by_tin(before, after, took):
    """The values of each of the TINS between two looks at uploads, `took` seconds apart: first all rates, then all
    waits, then all drops."""
    if not before or not after or not len(before) == len(after) == len(TINS) or anew(before, after):
        return [None] * 3 * len(TINS)
    rates = [round((b[4] - a[4]) * 8 / took / 1000, 1) for a, b in zip(before, after, strict=True)]
    waits, drops = zip(*(shaped([a], [b]) for a, b in zip(before, after, strict=True)), strict=True)
    return [*rates, *waits, *drops]


def anew(before, after):
    """Was CAKE set up again in between? Then its counters began at zero."""
    return any(b[i] < a[i] for a, b in zip(before, after, strict=True) for i in (1, *range(3, len(a))))


def shaped(before, after):
    """(wait in milliseconds, dropped in percent) of the packets that left the same queue between two looks at it.

    CAKE shows only a running average, which a few packets hardly move: after a large transfer it stays high for as long
    as little happens. What the new packets added to it says how long they waited themselves. Of many packets, only the
    last few hundred count: CAKE has forgotten the others."""
    if not before or not after or len(before) != len(after):
        return None, None
    new = [(b[0] - a[0], b[1] - a[1], a[2], b[2]) for a, b in zip(before, after, strict=True)]
    if anew(before, after):
        return None, None
    waits = []
    for left, _, old, now in new:
        if left > 0:
            stays = KEPT**left
            waits.append((max(0, now - old * stays) / (1 - stays) / 1000, left))
    left, dropped = sum(n for _, n in waits), sum(d for _, d, _, _ in new)
    return (
        round(sum(w * n for w, n in waits) / left, 1) if left else None,
        round(100 * dropped / (left + dropped), 1) if left + dropped else None,
    )


def whole(point):
    """A point from a version that knew fewer values."""
    return [*point, *[None] * (1 + len(VALUES) - len(point))][: 1 + len(VALUES)]


def mean(values, weights=None):
    """Of those that are known. weights: how much each one counts. If none counts at all, they are equal."""
    values = list(values)
    known = [(v, w or 0) for v, w in zip(values, weights or [1] * len(values), strict=True) if v is not None]
    if not any(w for _, w in known):
        known = [(v, 1) for v, _ in known]
    return round(sum(v * w for v, w in known) / sum(w for _, w in known), 1) if known else None


def total(values):
    known = [v for v in values if v is not None]
    return round(sum(known), 1) if known else None


def join(points):
    """One point out of both routers' points for the same time. Only one of them can be active."""
    values = ((total if name in RATES else mean)(p[i] for p in points) for i, name in enumerate(VALUES, 1))
    return [points[0][0], *values]


def minute(points):
    """The mean of each value. Waits and drops count by the traffic that they belong to: one lost packet in an almost
    empty queue is a large share of very little."""
    values = []
    for i, name in enumerate(VALUES, 1):
        way = name.rsplit("-", 1)[0] if name.endswith(("-wait", "-drops")) else None
        weights = [p[1 + VALUES.index(way)] for p in points] if way else None
        values.append(mean((p[i] for p in points), weights))
    return values


def seconds(milliseconds):
    return None if milliseconds is None else round(milliseconds / 1000, 6)


class Meter:
    def __init__(self, kept=None):
        """kept: what `keep` returned before a restart."""
        kept = kept or {}
        self.own, self.theirs, self.coarse = (
            {p[0]: whole(p) for p in kept.get(name, [])} for name in ("own", "theirs", "coarse")
        )
        self.mark = None  # (begin, when, counters, queues) at the last boundary
        self.rates = {}
        self.newest = None  # what the other router is told

    def step(self, now, count, pings, active, look=dict):
        """Called every second. pings: (when, seconds or None). look: `queues`, or something that finds none. Returns
        True when there is a new point."""
        start = int(now // FINE) * FINE
        if self.mark is None or start > self.mark[0]:
            queue = look()
            if self.mark and count and self.mark[2]:
                took = now - self.mark[1]
                rates = [round((b - a) * 8 / took / 1000, 1) for a, b in zip(self.mark[2], count, strict=True)]
                # a counter that went back belongs to a card that was made anew
                waits, drops = zip(*(shaped(self.mark[3].get(w), queue.get(w)) for w in ("down", "up")), strict=True)
                self.rates[self.mark[0]] = (
                    (rates if min(rates) >= 0 else [None, None]),
                    [
                        *(*waits, *drops),
                        *by_tin(self.mark[3].get("up"), queue.get("up"), took),
                    ],
                )
            self.mark = (start, now, count, queue)
        ready = [t for t in self.rates if now >= t + FINE + LATE]
        for t in ready:
            seen = [taken for when, taken in pings if t <= when < t + FINE] if active else []
            delay = mean(None if s is None else s * 1000 for s in seen)
            loss = round(100 * sum(s is None for s in seen) / len(seen), 1) if seen else None
            rates, shaping = self.rates.pop(t)
            self.newest = [t, *rates, delay, loss, *shaping]
            self.own[t] = self.newest
            self.finish(t)
        return bool(ready)

    def hear(self, point):
        """A point of the other router. It repeats the newest one every second."""
        if point and point[0] not in self.theirs:
            self.theirs[point[0]] = whole(point)

    def finish(self, t):
        """One minute ends when the first point of the next is there, which leaves the other router time to tell its."""
        begin = t // COARSE * COARSE - COARSE
        if begin not in self.coarse and (points := [p for p in self.fine() if begin <= p[0] < begin + COARSE]):
            self.coarse[begin] = [begin, *minute(points)]
        for points, step, most in (
            (self.own, FINE, FINE_POINTS),
            (self.theirs, FINE, FINE_POINTS),
            (self.coarse, COARSE, COARSE_POINTS),
        ):
            for old in [k for k in points if k <= t - step * most]:
                del points[old]

    def fine(self):
        times = sorted({*self.own, *self.theirs})
        return [join([p[t] for p in (self.own, self.theirs) if t in p]) for t in times]

    def now(self):
        """The newest numbers by name, for monitor.py, which imports nothing from here. Counters began at zero when the
        card or CAKE was set up."""
        if not self.mark or not self.newest:
            return None
        _, at, count, queue = self.mark
        values, tins = dict(zip(VALUES, self.newest[1:], strict=True)), {}
        for way, every in queue.items():
            if len(every) == 1:  # downloads are not sorted
                parts = [("all", way, every[0])]
            else:
                parts = zip(TINS, TIN_RATES, every, strict=True) if (way, len(every)) == ("up", len(TINS)) else ()
            tins[way] = {
                tin: {"bytes": counted[4], "dropped": counted[1], "wait": seconds(values[f"{name}-wait"])}
                for tin, name, counted in parts
            }
        received, sent = count or (None, None)
        return {"at": at, "values": values, "received": received, "sent": sent, "tins": tins}

    def keep(self):
        own, theirs, coarse = (sorted(p.values()) for p in (self.own, self.theirs, self.coarse))
        return {"own": own, "theirs": theirs, "coarse": coarse, "fine": self.fine(), "now": self.now()}
