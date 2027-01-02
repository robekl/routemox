"""keepalived, which decides the active router, and conntrackd, which copies open connections to the idle one."""

import json

from routemox.generate.common import (
    CONNECTION_COPY_PORT,
    GATEWAY_LINK_LOCAL,
    HEADER,
    INSIDE,
    SYNC,
    hostname,
    lines,
    link_local,
)
from routemox.machine import COMMAND
from routemox.settings import other

CHECK = f"{COMMAND}-check"
NOTIFY = f"{COMMAND}-notify"
# Only ARP answers and announcements come from the gateway's virtual MAC address; packets come from the router's own. So
# a switch would forget it, and then send what goes to the gateway to every port. Many forget after 5
# minutes, as a Linux bridge does (measured in January 2027). With 2 minutes, one of these packets may get lost
REFRESH_SECONDS = 120
ASIDE = -26  # with the weight of 10 below -253, which means "must not be active" (keepalived.conf(5), track_file)
ALONE = -1  # nothing inside answers: give way as soon as the other router can be heard again
STAY = 1
# Different, so that two active routers that hear each other again agree at once on which one stays. If they were equal,
# each address family could decide differently, and both would give up (RFC 9568, section 6.4.3).
PRIORITY = {"a": 101, "b": 100}
HOLD_FILE = "/run/routemox-hold"  # directly in /run: keepalived may start before a folder of ours exists

WATCH_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: internet connection, IPv6 announcements and the other router",
    "After=network-online.target keepalived.service",
    "Wants=network-online.target",
    "",
    "[Service]",
    f"ExecStart={COMMAND} watch",
    "Restart=always",
    "RestartSec=2",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)

# A group is not told when keepalived stops (keepalived.conf(5)), and the internet side must not stay up then.
KEEPALIVED_UNIT = HEADER + lines("[Service]", f"ExecStopPost={NOTIFY} GROUP ROUTER STOP 0")


def files(settings, router):
    # for the health check, which must start quickly and so does not read the settings
    facts = {"router": router, "name": f"{hostname(router)}.{settings.domain}"}
    result = {
        "/etc/keepalived/keepalived.conf": keepalived(settings, router),
        "/etc/routemox/live.json": json.dumps(facts) + "\n",
        "/etc/systemd/system/routemox-watch.service": WATCH_UNIT,
        "/etc/systemd/system/keepalived.service.d/routemox.conf": KEEPALIVED_UNIT,
    }
    if settings.pair:
        result["/etc/conntrackd/conntrackd.conf"] = conntrackd(settings, router)
    return result


WATCHED = (
    "vrrp_script health {",
    f'  script "{CHECK}"',
    "  interval 2",
    "  timeout 3",
    "  fall 2",
    "  rise 2",
    "}",
    "# While settings change, the active router writes 1 here so it wins any tie.",
    "# To hand over, it writes a number far below zero.",
    "track_file hold {",
    f'  file "{HOLD_FILE}"',
    "  weight 10",
    "  init_file 0 overwrite",
    "}",
)


def instance(name, interface, own_interface, vrrp_id, source, addresses, pair, first, router):
    # In a pair, a router that fails its check gives up the gateway addresses. A router on its own must keep them: with
    # nobody to take over, a DNS fault would otherwise cut off the internet and every network as well.
    check = ["  track_script {", "    health", "  }", "  track_file {", "    hold", "  }"] if pair else []
    # A router on its own has the highest priority, 255. keepalived then does not first listen for another router, which
    # takes almost 4 seconds; "state MASTER" alone does not change that (measured). RFC 9568 (section 6.1) reserves 255
    # for the router that owns the address, and that is what it is while there is no other one.
    start = (
        ["  state MASTER", "  priority 255"]
        if first
        else ["  state BACKUP", "  nopreempt", f"  priority {PRIORITY[router]}"]
    )
    return [
        f"vrrp_instance {name} {{",
        *start,
        f"  interface {interface}",
        f"  virtual_router_id {vrrp_id}",
        "  advert_int 1",
        f"  mcast_src_ip {source}",  # the one the other router's firewall expects
        f"  use_vmac {own_interface}",
        "  vmac_xmit_base",
        "  virtual_ipaddress {",
        *(f"    {a}" for a in addresses),
        "  }",
        *check,
        "}",
    ]


def keepalived(settings, router, first=False):
    """first: this router is the active one, without waiting. Always so for a router on its own. In a pair, only for the
    moment when the active router gets a new network (see apply.py)."""
    names, instances = [], []
    how = settings.pair, first or not settings.pair, router
    for n in settings.networks.values():
        name = n.name.upper().replace("-", "_")
        names.append(f"{name}_4")
        address = f"{n.gateway}/{n.subnet.prefixlen}"
        instances += instance(names[-1], n.interface, n.gateway_interface, n.vrrp_id, n.router(router), [address], *how)
        if n.ipv6_subnet is not None:
            names.append(f"{name}_6")
            # the shared link-local address must come first (RFC 9568, section 5.2.9)
            addresses = [f"{GATEWAY_LINK_LOCAL}/64", f"{n.gateway_ipv6}/64"]
            # The untagged network's card is a macvlan. keepalived sends IPv6 from the card below that one, and fails if
            # it has no address (measured), so it uses that card from the start.
            card, own = n.interface if n.vlan else INSIDE, link_local(router)
            instances += instance(names[-1], card, n.gateway_interface_ipv6, n.vrrp_id, own, addresses, *how)
    if len(names) > 1:
        group = [
            "vrrp_sync_group ROUTER {",
            "  group {",
            *(f"    {n}" for n in names),
            "  }",
            f"  notify {NOTIFY}",
            "  sync_group_tracking_weight",
            "}",
        ]
    else:
        # keepalived warns about a group of one, so a lone instance reports its own changes
        group = []
        instances.insert(1, f"  notify {NOTIFY}")
    return HEADER + lines(
        "# The active router stays active, whichever it is: state BACKUP, nopreempt.",
        "global_defs {",
        f"  router_id {hostname(router)}",
        "  enable_script_security",
        "  script_user root",
        "  vrrp_version 3",
        f"  vrrp_garp_master_refresh {REFRESH_SECONDS}",  # and neighbor advertisements (measured in January 2027)
        "}",
        *(WATCHED if settings.pair else ()),
        *group,
        *instances,
    )


def conntrackd(settings, router):
    """Fault-tolerant mode over the sync link. Connections to the routers themselves are not copied. No socket buffer
    sizes: with them conntrackd cannot open its socket in an unprivileged container (measured)."""
    ignored = ["IPv4_address 127.0.0.1", "IPv6_address ::1", f"IPv6_address {GATEWAY_LINK_LOCAL}"]
    ignored += [f"IPv4_address {settings.sync_address(r)}" for r in ("a", "b")]
    for n in settings.networks.values():
        ignored += [f"IPv4_address {a}" for a in (n.gateway, n.router("a"), n.router("b"))]
        if n.ipv6_subnet is not None:
            ignored += [f"IPv6_address {a}" for a in (n.gateway_ipv6, n.router_ipv6("a"), n.router_ipv6("b"))]
    if settings.vpn:
        ignored.append(f"IPv4_address {settings.vpn.gateway}")
        ignored += [f"IPv6_address {settings.vpn.gateway_ipv6}"] if settings.vpn.local_ipv6 else []
    return HEADER + lines(
        "Sync {",
        "  Mode FTFW {",
        "    DisableExternalCache Off",
        "  }",
        "  UDP {",
        f"    IPv4_address {settings.sync_address(router)}",
        f"    IPv4_Destination_Address {settings.sync_address(other(router))}",
        f"    Port {CONNECTION_COPY_PORT}",
        f"    Interface {SYNC}",
        "    Checksum on",
        "  }",
        "}",
        "General {",
        "  HashSize 32768",
        "  HashLimit 131072",
        "  Syslog on",
        "  LockFile /var/lock/conntrack.lock",
        "  UNIX {",
        "    Path /var/run/conntrackd.ctl",
        "  }",
        "  NetlinkBufferSize 2097152",
        "  NetlinkBufferSizeMaxGrowth 8388608",
        "  Filter From Userspace {",
        "    Protocol Accept {",
        "      TCP",
        "      UDP",
        "      ICMP",
        "      IPv6-ICMP",
        "    }",
        "    Address Ignore {",
        *(f"      {i}" for i in ignored),
        "    }",
        "  }",
        "}",
    )
