"""The names of everything that can be wrong with a router, and where its report says so.

This file imports nothing of the rest: the program that answers monitoring systems needs it, and has to stay small."""

CHECKS = ("firewall", "dhcp", "dns")  # see `failures` in health.py
GAVE_UP = "inside-network"  # among the failed checks: this router reaches too few devices (apart.py)
# {the name of a fault: the part of the report that says it}
OTHERS = {
    "settings": "behind",
    "backup": "backup",
    "public-name": "public_name",
    "wireguard": "wireguard",
    "certificate": "certificate",
    "logs": "logs",
}
ALL = (*CHECKS, GAVE_UP, *OTHERS)


def current(report):
    """What is wrong now, by name. A router that gave up because of its inside cable stops its DHCP server itself."""
    failed = report.get("failed") or []
    failed = [GAVE_UP] if GAVE_UP in failed else list(failed)
    return [*failed, *(name for name, part in OTHERS.items() if report.get(part))]
