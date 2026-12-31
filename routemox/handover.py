"""When the active role may move to the other router: someone asks, or only this one lost internet access.

Both use what the two routers tell each other every second. Nothing here runs a command.
"""

from dataclasses import dataclass

from routemox import maintenance
from routemox.settings import other

ACTIVE, IDLE = "MASTER", "BACKUP"
FRESH_SECONDS = 3
PAUSE_SECONDS = 4  # the longest that a handover was measured to take, rounded up (docs/reference/measurements.md)
# Several seconds of traffic may not be copied yet, and short connections come and go.
FEW_CONNECTIONS = 20
FORCE_SECONDS = 12  # until this router is active again if the other one does not take over
# without a firewall, or without its LAN cable, the other router would do more harm than good
NEVER_FORCED = {"firewall", "inside-network"}

SILENT_SECONDS = 20  # without the internet and the modem, before the other router is tried
RETRY_SECONDS = 1800


@dataclass(frozen=True)
class Refusal:
    code: str
    detail: str = ""
    final: bool = True  # False: may be overridden
    forceable: bool = False  # by somebody who insists, but never by the routers themselves


WORDS = {
    "no-other-router": "There is no second router.",
    "not-active": "This router is not the active one. Ask the other one.",
    "silent": "The other router does not answer.",
    "not-ready": "The other router is not ready to take over.",
    "in-maintenance": "The other router is in maintenance.",
    "one-in-maintenance": "One router is in maintenance already. End that first.",
    "not-here": "Only the active router can hand over. Open its page.",
    "moving": "A handover is under way. Try again in a few seconds.",
    "moved-meanwhile": "The routers have changed roles, or someone else has changed maintenance mode. Look again.",
    "no-internet-there": "The other router took over but had no internet access, so it handed back. "
    "Check its cable to the modem.",
    "came-back": "The other router took over, but this one became active again before the other one had internet "
    "access.",
    "moved": "The other router has taken over all the same and is active now.",
    "not-returned": "The other router took over but has no internet connection, and this one could not become active "
    "again. Check both routers.",
    "not-saved": "This could not be saved. Is the disk full?",
    "failing": "The other router has a problem: {}.",
    "nobody-active": "The other router did not take over, and this one is not active yet. If there is still no "
    "internet access in a minute, restart one of the routers.",
    "not-forced": "The other router did not accept that. It may have an older version of Routemox.",
    "unconfirmed": "A settings change is still waiting to be confirmed.",
    "other-settings": "The other router has different settings.",
    "connections-not-copied": "The other router does not know the open connections yet. They would break.",
    "leases-not-copied": "The routers' DHCP servers are not in step. Devices could get a wrong address.",
}


def refusals(mine, partner, now):
    """Why the other router should not take over now. Its internet side cannot be checked: it is off while idle."""
    if mine.get("role") != ACTIVE:
        return [Refusal("not-active")]
    if not partner or now - partner["at"] > FRESH_SECONDS:
        return [Refusal("silent", forceable=True)]
    found, failed = [], partner.get("failed") or []
    # with a fault, it is not even idle: keepalived says that it has one
    forceable = bool(failed) and not NEVER_FORCED & set(failed)
    if partner.get("role") != IDLE:
        found.append(Refusal("not-ready", forceable=forceable))
    if failed:
        found.append(Refusal("failing", ", ".join(failed), forceable=forceable))
    if maintenance.newest(mine.get("maintenance"), partner.get("maintenance"))["router"] == other(mine["router"]):
        found.append(Refusal("in-maintenance", final=False))
    if mine.get("unconfirmed") or partner.get("unconfirmed"):
        found.append(Refusal("unconfirmed", final=False))
    if mine.get("settings") != partner.get("settings"):
        found.append(Refusal("other-settings", final=False))
    if partner.get("copied") is None or partner["copied"] < (mine.get("connections") or 0) / 2 - FEW_CONNECTIONS:
        found.append(Refusal("connections-not-copied", final=False))
    if {mine.get("leases"), partner.get("leases")} != {"hot-standby"}:
        found.append(Refusal("leases-not-copied", final=False))
    return found


def one_try(silent_since, seen, now):
    """Decide whether to try the other router because this one has no internet.

    seen: active, internet, modem (it answers), ready (the other one could take over), tried (when either router last
    did this, or None). Returns (since when it has been silent, what was decided)."""
    if not seen["active"]:
        return None, "idle"
    if seen["internet"]:
        return None, "ok"
    if seen["modem"]:
        return None, "provider"  # the fault is beyond the modem, where the other router would find the same
    since = silent_since or now
    if now - since < SILENT_SECONDS:
        return since, "waiting"
    if not seen["ready"]:
        return since, "not-ready"
    if seen["tried"] and 0 <= now - seen["tried"] < RETRY_SECONDS:
        return since, "tried"
    return since, "try"


def text(refusal, router):
    return WORDS[refusal.code].format(refusal.detail).replace("The other router", f"Router {other(router).upper()}")
