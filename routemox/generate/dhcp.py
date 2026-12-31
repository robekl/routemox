"""Kea, the DHCP server. Both routers know every lease; router b answers when router a's Kea stops."""

import json

from routemox.generate.common import DHCP_COPY_PORT, hostname
from routemox.settings import ROUTERS

UNTAGGED_ID = 4095  # Kea's number for the untagged network; a VLAN's is its own number. Leases are stored under it.


def files(settings, router):
    return {"/etc/kea/kea-dhcp4.conf": json.dumps(kea(settings, router), indent=2) + "\n"}


def kea(settings, router):
    copy = {"library": "libdhcp_ha.so", "parameters": {"high-availability": [copying(settings, router)]}}
    return {
        "Dhcp4": {
            "interfaces-config": {
                "interfaces": [n.interface for n in settings.networks.values()],
                "dhcp-socket-type": "raw",
                # Without these, Kea runs but never answers on a card that was not up when it started (measured).
                "service-sockets-max-retries": 100000,
                "service-sockets-retry-wait-time": 2000,
            },
            "control-sockets": [{"socket-type": "unix", "socket-name": "kea4-ctrl-socket"}],
            "lease-database": {"type": "memfile", "persist": True, "lfc-interval": 3600},
            "authoritative": True,
            "host-reservation-identifiers": ["hw-address", "client-id"],  # looked for in this order
            "option-data": [{"name": "domain-name", "data": settings.domain}],
            # "Kim's laptop" becomes "Kim-s-laptop". Without this, Kea leaves such characters out.
            "hostname-char-replacement": "-",
            "hooks-libraries": [
                {"library": "libdhcp_lease_cmds.so"},
                *([copy] if settings.pair else []),
                {
                    "library": "libdhcp_ping_check.so",
                    "parameters": {"enable-ping-check": True, "min-ping-requests": 1, "reply-timeout": 100},
                },
            ],
            # Kea looks first at the network that a device names, by option 118 or by the address it says it has, and
            # only then at the card (Kea 3.0 manual, "How the DHCPv4 Server Selects a Subnet"). Without these classes, a
            # guest was offered an address of the home network (measured in December 2026).
            "client-classes": [
                {"name": came_in(n), "test": f"pkt.iface == '{n.interface}'"} for n in settings.networks.values()
            ],
            "subnet4": [subnet(settings, n) for n in settings.networks.values()],
            "loggers": [
                {"name": "kea-dhcp4", "severity": "INFO", "output-options": [{"output": "stdout"}]},
                # at INFO this one writes a line for every check between the routers
                {"name": "kea-dhcp4.commands", "severity": "WARN", "output-options": [{"output": "stdout"}]},
            ],
        }
    }


def copying(settings, router):
    """The standby answers about 9 seconds after the other stops (measured)."""
    return {
        "this-server-name": hostname(router),
        "mode": "hot-standby",
        "heartbeat-delay": 2000,
        "max-response-delay": 6000,
        "max-ack-delay": 5000,
        "max-unacked-clients": 0,
        "peers": [
            {
                "name": hostname(r),
                "url": f"http://{settings.sync_address(r)}:{DHCP_COPY_PORT}/",
                "role": role,
            }
            for r, role in zip(ROUTERS, ("primary", "standby"), strict=True)
        ],
    }


def came_in(n):
    """The class of the requests that arrive in this network"""
    return f"in-{n.interface}"


def subnet(settings, n):
    gateway = str(n.gateway)
    return {
        "id": n.vlan or UNTAGGED_ID,
        "subnet": str(n.subnet),
        "interface": n.interface,
        "client-classes": [came_in(n)],
        # no shortest and no longest one, so what a client asks for changes nothing
        "valid-lifetime": n.lease_minutes * 60,
        "pools": [{"pool": f"{n.pool[0]} - {n.pool[1]}"}],
        "option-data": [{"name": o, "data": gateway} for o in ("routers", "domain-name-servers", "ntp-servers")],
        "reservations": [
            {
                **({"hw-address": r.mac} if r.mac else {"client-id": r.client_id}),
                **({"ip-address": str(r.address)} if r.address else {}),
                "hostname": r.name,
            }
            for r in settings.reservations
            if r.network == n.name
        ],
    }
