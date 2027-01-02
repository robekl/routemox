"""Addresses, VLANs, the internet connection, traffic shaping and kernel settings (systemd-networkd, sysctl, tc)."""

from routemox.generate.common import HEADER, INSIDE, SYNC, WAN, WAN_IFB, lines, link_local

# The idle router reaches the internet through the active one, for its own traffic only (updates, DNS, time). The route
# sits in its own table, used only for packets this machine creates (ip-rule(8), "iif lo"), after the main table.
# Traffic from devices never uses it, so a router that has just become active cannot send their packets back to itself.
OWN_TRAFFIC_TABLE = 100
OWN_TRAFFIC_PRIORITY = 32800

# The same number on both routers. With the MAC-based client ID below, the provider sees one customer.
IPV6_REQUEST_ID = 1
ROUTE_METRIC = 100

NO_IPV6 = ("LinkLocalAddressing=no", "IPv6AcceptRA=no")

SYSCTLS = {
    "net.ipv4.ip_forward": 1,
    "net.ipv6.conf.all.forwarding": 1,
    # carry on with open connections the other router was handling
    "net.netfilter.nf_conntrack_tcp_loose": 1,
    # A connection that was reset, and UDP with only a few packets, can be looked up for 2 minutes like all others. The
    # kernel forgets them after 10 and 30 seconds, UDP also if it was answered within 2 seconds, as most DNS queries
    # are (nf_conntrack_proto_udp.c). For UDP, RFC 4787 demands at least 2 minutes (REQ-5)
    "net.netfilter.nf_conntrack_tcp_timeout_close": 120,
    "net.netfilter.nf_conntrack_udp_timeout": 120,
    # UDP with packets both ways for more than 2 seconds. RFC 4787 recommends 5 minutes or more (REQ-5), and the kernel
    # has 2. Calls, VPNs and devices that sleep between two packets stay connected
    "net.netfilter.nf_conntrack_udp_timeout_stream": 300,
    # ask for devices' MACs from the router's own address, never the shared one: otherwise devices learn the wrong MAC
    # for the gateway and keep sending to a router that has gone idle (measured)
    "net.ipv4.conf.all.arp_announce": 2,
    # Answer for an address only on the card that has it. The gateway's card answers with the virtual MAC address, and
    # the card `untagged`, which gets the same question, must not answer with its own (RFC 9568, section 8.1.2;
    # measured in January 2027)
    "net.ipv4.conf.all.arp_ignore": 1,
}

# At boot, services wait for the network: by default until every card is fully set up, or 120 seconds
# (systemd-networkd-wait-online(8)). The idle router never gets IPv6 from the provider, so a card may never count as
# complete. Everything here copes with an address that comes later, so a short wait is enough.
WAIT_ONLINE = HEADER + lines(
    "[Service]", "ExecStart=", "ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --timeout=10"
)


def files(settings, router):
    result = {
        "/etc/sysctl.d/60-routemox.conf": HEADER + lines(*(f"{k} = {v}" for k, v in SYSCTLS.items())),
        "/etc/systemd/network/10-wan.network": wan(settings),
        "/etc/systemd/network/10-sync.network": HEADER
        + lines(
            "[Match]",
            f"Name={SYNC}",
            "",
            "[Network]",
            f"Address={settings.sync_address(router)}/{settings.sync.prefixlen}",
            *NO_IPV6,
            # conntrackd and Kea need the address to start, also while the link is still disconnected (`create` in
            # installer/plan.py) or its cable is out (systemd.network(5), whose default is to wait for the cable)
            "ConfigureWithoutCarrier=yes",
        ),
        "/etc/systemd/system/systemd-networkd-wait-online.service.d/routemox.conf": WAIT_ONLINE,
        "/etc/routemox/shaping.tc": shaping(settings.wan.shaping),
    }
    way_out = next(n for n in settings.networks.values() if n.internet)
    parts = []
    for n in settings.networks.values():
        # A macvlan gets only frames without a VLAN tag, because the kernel hands out tagged ones first.
        kind = ("Kind=macvlan", "", "[MACVLAN]", "Mode=private") if n.vlan is None else ("Kind=vlan", "", "[VLAN]")
        parts.append(f"{'MACVLAN' if n.vlan is None else 'VLAN'}={n.interface}")
        result[f"/etc/systemd/network/10-{n.interface}.netdev"] = HEADER + lines(
            "[NetDev]", f"Name={n.interface}", *kind, *([f"Id={n.vlan}"] if n.vlan is not None else [])
        )
        result[f"/etc/systemd/network/20-{n.interface}.network"] = HEADER + lines(
            "[Match]", f"Name={n.interface}", "", *inside(n, router, n is way_out)
        )
    # only for VRRP of the untagged network, see failover.py
    own = [f"Address={link_local(router)}/64" for n in settings.ipv6_networks if n.vlan is None]
    result["/etc/systemd/network/10-inside.network"] = HEADER + lines(
        "[Match]", f"Name={INSIDE}", "", "[Network]", *own, *NO_IPV6, *parts
    )
    if settings.wan.shaping.enabled:
        result["/etc/systemd/network/10-ifb4wan.netdev"] = HEADER + lines("[NetDev]", f"Name={WAN_IFB}", "Kind=ifb")
        result["/etc/systemd/network/10-ifb4wan.network"] = HEADER + lines(
            "[Match]", f"Name={WAN_IFB}", "", "[Link]", "ActivationPolicy=always-up", "", "[Network]", *NO_IPV6
        )
    return result


def inside(n, router, way_out):
    out = ["[Network]", f"Address={n.router(router)}/{n.subnet.prefixlen}"]
    if n.ipv6_subnet is None:
        out += NO_IPV6
    else:
        out += [
            f"Address={n.router_ipv6(router)}/64",
            # a fixed one, so the firewall can tell the other router's VRRP from anyone else's
            f"Address={link_local(router)}/64",
            "LinkLocalAddressing=no",
            "IPv6AcceptRA=no",
            "DHCPPrefixDelegation=yes",
            "",
            "[DHCPPrefixDelegation]",
            f"UplinkInterface={WAN}",
            f"SubnetId=0x{n.ipv6_subnet:x}",
            "Token=static:::1",
            # radvd announces the network, from the address both routers share
            "Announce=no",
        ]
    if way_out:
        out += [
            "",
            "[Route]",
            f"Gateway={n.gateway}",
            f"Table={OWN_TRAFFIC_TABLE}",
            "",
            "[RoutingPolicyRule]",
            "IncomingInterface=lo",
            f"Table={OWN_TRAFFIC_TABLE}",
            f"Priority={OWN_TRAFFIC_PRIORITY}",
        ]
    return out


def wan(settings):
    """The internet side stays down until this router becomes active. The address is never handed back, so the other
    router can ask for the same one."""
    out = ["[Match]", f"Name={WAN}", "", "[Link]", f"MACAddress={settings.wan.mac}", "ActivationPolicy=manual", ""]
    fixed = settings.wan.address
    if fixed:
        network = [f"Address={fixed}"]
        v4 = ["[Route]", f"Gateway={settings.wan.gateway}", f"Metric={ROUTE_METRIC}"]
    else:
        network = []
        v4 = ["[DHCPv4]", "ClientIdentifier=mac", "SendRelease=no", "SendHostname=no", "UseDNS=no", "UseNTP=no"]
        v4.append(f"RouteMetric={ROUTE_METRIC}")
    if not settings.wan.ipv6:
        return HEADER + lines(*out, "[Network]", *network, f"DHCP={'no' if fixed else 'ipv4'}", *NO_IPV6, "", *v4)
    return HEADER + lines(
        *out,
        "[Network]",
        *network,
        f"DHCP={'ipv6' if fixed else 'yes'}",
        "LinkLocalAddressing=ipv6",
        "IPv6AcceptRA=yes",
        # Both routers have the same address here, one at a time. Looking for a second user of it takes a second or
        # more, and would switch the address off if the other router were still going down.
        "IPv6DuplicateAddressDetection=0",
        "",
        *v4,
        "",
        "[DHCPv6]",
        "DUIDType=link-layer",
        f"IAID={IPV6_REQUEST_ID}",
        "SendRelease=no",
        f"PrefixDelegationHint=::/{settings.wan.ask_for_prefix}",
        "WithoutRA=solicit",
        "UseDNS=no",
        "UseNTP=no",
        "",
        "[IPv6AcceptRA]",
        "UseDNS=no",
    )


def shaping(s):
    """Commands for `tc -batch`. Empty when shaping is off. `nat` makes CAKE share fairly between inside devices, by
    looking up each connection's inside address (tc-cake(8))."""
    if not s.enabled:
        return HEADER
    return HEADER + lines(
        f"qdisc replace dev {WAN} root cake bandwidth {s.upload_kbit}kbit "
        f"diffserv4 dual-srchost nat ack-filter {s.line}",
        f"qdisc replace dev {WAN} handle ffff: ingress",
        f"filter replace dev {WAN} parent ffff: protocol all matchall action mirred egress redirect dev {WAN_IFB}",
        f"qdisc replace dev {WAN_IFB} root cake bandwidth {s.download_kbit}kbit "
        f"besteffort dual-dsthost nat ingress wash {s.line}",
    )
