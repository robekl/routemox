"""Time, email, the web page's front end, IPv6 announcements, automatic port mapping, mDNS, updates, and SSH."""

import json
from dataclasses import dataclass

from routemox import firewall_log, logs, mdns, monitor
from routemox.generate.common import GATEWAY_LINK_LOCAL, HEADER, WAN, hostname, lines, link_local
from routemox.machine import COMMAND
from routemox.ondemand import CONNECTION_SOCKET, CONTROL_SOCKET, MONITOR_SOCKET, WEB_SOCKET
from routemox.settings import ROUTERS, other

MAPPING_TABLE = "routemox_mapping"
EMAIL_LOGIN = "/etc/routemox/secrets/email-login"


def files(settings, router):
    result = {
        "/etc/chrony/chrony.conf": chrony(settings),
        "/etc/systemd/system/chrony.service.d/routemox.conf": CHRONY_UNIT,
        "/etc/nginx/conf.d/routemox.conf": nginx(settings),
        "/etc/systemd/system/ssh.socket.d/routemox.conf": ssh(settings, router),
        "/etc/systemd/system/routemox-control.socket": CONTROL_SOCKET_UNIT,
        "/etc/systemd/system/routemox-control.service": CONTROL_UNIT,
        "/etc/systemd/system/routemox-web.socket": WEB_SOCKET_UNIT,
        "/etc/systemd/system/routemox-web.service": WEB_UNIT,
        "/etc/systemd/system/routemox-monitor.socket": MONITOR_SOCKET_UNIT,
        "/etc/systemd/system/routemox-monitor.service": MONITOR_UNIT,
        "/etc/systemd/system/routemox-connection.socket": CONNECTION_SOCKET_UNIT,
        "/etc/systemd/system/routemox-connection.service": CONNECTION_UNIT,
        str(monitor.PLACES): json.dumps(places(settings), indent=2) + "\n",
        "/etc/systemd/system/routemox-guard.service": GUARD_UNIT,
        "/etc/systemd/system/routemox-mdns.service": MDNS_UNIT,
        f"/etc/systemd/system/{logs.UNIT}.service": LOGS_UNIT,
        f"/etc/systemd/system/{firewall_log.UNIT}.service": FIREWALL_LOG_UNIT,
        "/etc/apt/apt.conf.d/90routemox": UPDATES,
        "/etc/systemd/system/apt-daily-upgrade.timer.d/routemox.conf": updates(router),
        "/etc/systemd/system/apt-daily-upgrade.service.d/routemox.conf": UPDATE_ONLY_IF_SAFE,
        "/etc/systemd/system/unattended-upgrades.service.d/routemox.conf": WHEN_IT_STOPS,
    }
    if settings.pair:
        result["/etc/ssh/sshd_config.d/routemox.conf"] = SSHD
    if settings.ssh_keys:
        result |= people(settings, router)
    if settings.email:
        result["/etc/postfix/main.cf"] = postfix(settings, router)
    if settings.ipv6_networks:
        # the provider's block is only known once the router is active; until then only local addresses are announced
        result["/etc/radvd.conf"] = radvd(settings)
    if settings.port_mapping.enabled:
        result |= mapping(settings)
    if settings.logs:
        result[str(logs.CONFIG)] = json.dumps(sending(settings, router), indent=2) + "\n"
    if settings.firewall_log:
        cards = {i: n.name for n in settings.places.values() for i in n.interfaces}
        about = {"cards": cards, "wan": WAN, "internet": settings.firewall_log.internet}
        result[str(firewall_log.CONFIG)] = json.dumps(about, indent=2) + "\n"
    if settings.mdns.enabled:
        result[str(mdns.CONFIG)] = json.dumps(passing(settings, router), indent=2) + "\n"
    return result


# ---- time

# Debian starts chrony only where it may set the clock ("ConditionCapability=CAP_SYS_TIME", chrony 4.6.1-3+deb13u2),
# which a container may not. -x serves time without setting the clock (chronyd(8)). "-F 1" is Debian's own default.
CHRONY_UNIT = HEADER + lines(
    "[Unit]", "ConditionCapability=", "", "[Service]", "ExecStart=", "ExecStart=!/usr/sbin/chronyd -x -F 1"
)


# Routemox's own name in the NTP Pool, which asks software to use only names it was given (ntppool.org/en/vendors.html).
# It leads to servers near the asker.
POOL = "routemox.pool.ntp.org"
# Three, so that one wrong clock is outvoted. chronyd looks for others until three answer (chrony.conf(5), "pool")
POOL_SERVERS = 3


def time_sources(settings):
    if settings.time_servers:
        return [f"pool {s} iburst maxsources 4" for s in settings.time_servers]
    return [f"pool {POOL} iburst maxsources {POOL_SERVERS}"]


def chrony(settings):
    allowed = [n.subnet for n in settings.places.values()]
    if settings.ipv6_networks:
        allowed.append("::/0")  # as for DNS: the firewall lets only inside networks reach it
    return HEADER + lines(
        *time_sources(settings),
        "driftfile /var/lib/chrony/chrony.drift",
        *(f"allow {a}" for a in allowed),
        "cmdport 0",
    )


# ---- email


def postfix(settings, router):
    host, port = settings.email_provider
    senders = []  # not the router itself: what comes through Tailscale can look like that, and Routemox needs no relay
    for n in settings.networks.values():
        if n.email:
            senders.append(str(n.subnet))
            if n.local_ipv6:
                senders.append(f"[{n.local_ipv6.network_address}]/64")
    return HEADER + lines(
        "compatibility_level = 3.6",
        f"myhostname = {hostname(router)}.{settings.domain}",
        "inet_interfaces = all",
        "inet_protocols = all",
        # nothing is delivered here: everything goes to the provider
        "mydestination =",
        "local_transport = error:no mailboxes here",
        "alias_maps =",
        "alias_database =",
        f"mynetworks = {', '.join(senders)}",
        "smtpd_relay_restrictions = permit_mynetworks, reject",
        "smtpd_recipient_restrictions = permit_mynetworks, reject",
        "disable_vrfy_command = yes",
        f"relayhost = [{host}]:{port}",
        # refuse to send, rather than send in the clear or to a server that cannot prove its name
        "smtp_tls_security_level = secure",
        "smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt",
        f"smtp_tls_wrappermode = {'yes' if port == 465 else 'no'}",
        "smtp_sasl_auth_enable = yes",
        f"smtp_sasl_password_maps = texthash:{EMAIL_LOGIN}",
        "smtp_sasl_security_options = noanonymous",
    )


# ---- web page


FIND = "Environment=PYTHONPATH=/opt/routemox PYTHONDONTWRITEBYTECODE=1"
PYTHON = (FIND, "Restart=always", "RestartSec=2")


def held_socket(title, path, *more):
    """systemd listens, and starts the service of the same name with the first request. See ondemand.py."""
    return HEADER + lines(
        *("[Unit]", f"Description={title}", "", "[Socket]", f"ListenStream={path}", *more),
        # Its limit would turn the page off until someone starts it again. PollLimitIntervalSec= only slows a loop down.
        *("TriggerLimitIntervalSec=0", "", "[Install]", "WantedBy=sockets.target"),
    )


# For the programs that read what others send: a user that exists only while it runs, and nothing it may do beyond its
# own work (systemd.exec(5)). DynamicUser= also brings NoNewPrivileges=, PrivateTmp= and a read-only system.
NO_RIGHTS = (
    "DynamicUser=yes",
    "CapabilityBoundingSet=",
    "ProtectHome=yes",
    "PrivateDevices=yes",
    "ProtectClock=yes",
    "ProtectControlGroups=yes",
    "ProtectHostname=yes",
    "ProtectKernelLogs=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelTunables=yes",
    "ProtectProc=invisible",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallErrorNumber=EPERM",
)
# The same, for what has to ask the kernel about its connections or packets
ONE_RIGHT = (
    *(line for line in NO_RIGHTS if line != "CapabilityBoundingSet="),
    "CapabilityBoundingSet=CAP_NET_ADMIN",
    "AmbientCapabilities=CAP_NET_ADMIN",
)
# They end by themselves when nobody uses the page, and start again after a fault. Their units have no limit for starts:
# it would turn the socket off too.
ON_DEMAND = (FIND, "Restart=on-failure", "RestartSec=2")
CONTROL_SOCKET_UNIT = held_socket(
    "Routemox: requests of the web page", CONTROL_SOCKET, "SocketMode=0660", "SocketGroup=www-data"
)
CONTROL_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: carries out what the web page asks for",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.control",
    "SyslogIdentifier=routemox-control",
    *ON_DEMAND,
)
# Only for nginx, which runs as www-data: it says from which address a visitor comes, and limits how often they try.
WEB_SOCKET_UNIT = held_socket("Routemox: web page", WEB_SOCKET, "SocketGroup=www-data", "SocketMode=0660")
# The part that reads requests from the network has no rights of its own: a user that exists only while it runs, no
# network, and nothing it can write to (systemd.exec(5)). The group lets it reach the service above.
WEB_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: web page",
    "Wants=routemox-control.service",  # at the same time, because the first request needs both
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.web",
    "SyslogIdentifier=routemox-web",
    *ON_DEMAND,
    *NO_RIGHTS,
    "SupplementaryGroups=www-data",
    "RestrictAddressFamilies=AF_UNIX",
    "PrivateNetwork=yes",
)
# As little as the one for the web page. Its only own folder is for the last use of each key. With DynamicUser=, systemd
# keeps that below /var/lib/private and makes a link to it (systemd.exec(5), StateDirectory=).
MONITOR_STATE = "var/lib/routemox-monitor"
MONITOR_SOCKET_UNIT = held_socket("Routemox: monitoring", MONITOR_SOCKET, "SocketGroup=www-data", "SocketMode=0660")
# For the two programs below, and nobody else: with www-data, nginx and the web page could ask too. systemd makes the
# group each time before it opens the socket, which changes nothing if it is there (systemd-sysusers(8)).
# It must not have the name of a unit with DynamicUser=: systemd then refuses to start that one (systemd.exec(5)).
CONNECTION_GROUP = "routemox-lookup"
CONNECTION_SOCKET_UNIT = held_socket(
    "Routemox: looking up connections",
    CONNECTION_SOCKET,
    f'ExecStartPre=/usr/bin/systemd-sysusers --inline "g {CONNECTION_GROUP} -"',
    f"SocketGroup={CONNECTION_GROUP}",
    "SocketMode=0660",
)
MONITOR_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: answers monitoring systems",
    "Wants=routemox-connection.socket",  # which makes the group
    "After=routemox-connection.socket",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.monitor",
    "SyslogIdentifier=routemox-monitor",
    *ON_DEMAND,
    *NO_RIGHTS,
    f"StateDirectory={MONITOR_STATE.rpartition('/')[2]}",
    f"SupplementaryGroups={CONNECTION_GROUP}",
    "RestrictAddressFamilies=AF_UNIX",
    "PrivateNetwork=yes",
)
# The kernel shows its connections to nobody without this right (nfnetlink_rcv in nfnetlink.c), and has no smaller one
# for reading. So the program that has it reads nothing from the network, and can open no connection of its own.
CONNECTION_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: looks up a connection in the kernel's table",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.connection",
    "SyslogIdentifier=routemox-connection",
    *ON_DEMAND,
    *ONE_RIGHT,
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
)


def places(settings):
    """For monitor.py, which does not read the settings: which network an address is in, and whose it is if it belongs
    to no device in the list"""
    every, vpn = settings.places.values(), settings.vpn
    routers = {str(n.router(r)): r for r in settings.routers for n in settings.networks.values()}
    routers |= {str(n.router_ipv6(r)): r for r in settings.routers for n in settings.ipv6_networks}
    routers |= {str(settings.sync_address(r)): r for r in settings.routers}
    return {
        "networks": [
            [str(block.network_address), block.prefixlen, n.name]
            for n in every
            for block in (n.subnet, n.local_ipv6)
            if block
        ],
        "routers": routers,
        "vpn": {str(a): d.name for d in (vpn.devices if vpn else ()) for a in vpn.addresses(d)},
    }


# What nginx passes on (ngx_http_scgi_module), and nothing else of the request. A key cannot be guessed, so the limit is
# only for the work. Without the log, a monitoring system would fill it.
def reading(what, zone, burst):
    return (
        f"  location {what} {{",
        "    limit_except GET { deny all; }",
        f"    limit_req zone={zone} burst={burst} nodelay;",
        "    limit_req_status 429;",
        "    access_log off;",
        "    scgi_pass_request_headers off;",
        "    scgi_pass_request_body off;",
        "    scgi_param CONTENT_LENGTH 0;",
        "    scgi_param SCGI 1;",
        "    scgi_param PATH $uri;",
        "    scgi_param QUERY $args;",
        "    scgi_param HTTPS $https;",
        "    scgi_param AUTHORIZATION $http_authorization;",
        f"    scgi_pass unix:{MONITOR_SOCKET};",
        "  }",
    )


# A sensor asks about each alert, and many can come at once. "=" comes before "~" (ngx_http_core_module, "location").
MONITORING = (
    *reading("~ ^(/metrics$|/api/v1/)", "monitoring", 20),
    *reading("= /api/v1/connection", "connections", 100),
)


def page_names(settings):
    """Under which names the page answers over HTTP, as nginx's server_name takes them. A web page somewhere else can
    give its own name the address of this router (DNS rebinding), and the browser then lets it read what the router
    answers. An address, a name without a dot, and a name in the local domain cannot be such a name.

    Over HTTPS, the browser itself stops that: the certificate must be for the name (RFC 9110, section 4.3.4)."""
    routers = {str(a) for n in settings.places.values() for a in (n.gateway, *map(n.router, ROUTERS))}
    routers |= {str(a) for n in settings.ipv6_networks for a in (n.gateway_ipv6, *map(n.router_ipv6, ROUTERS))}
    # a local record of one's own that leads here. The page with a certificate of its own has a server of its own, below
    own = [name.removeprefix("*") for name, a in settings.dns_names if "." in name and str(a) in routers]
    # Tailscale gives a name below ts.net only to its own addresses
    known = ('"~^[0-9.]+$"', '"~^\\[[0-9a-f:.]+\\]$"', '"~^[a-z0-9-]+$"', f".{settings.domain}", ".ts.net", *own)
    # that name has a server of its own. ".a" is "a" and "*.a" together
    known = (f"*{name}" if name == f".{settings.page_name}" else name for name in known)
    return tuple(dict.fromkeys(name for name in known if name != settings.page_name))


def nginx(settings):
    """nginx answers devices and passes requests to the Python server over a socket. The firewall decides which networks
    can reach it."""
    out = [
        # Checking a password takes time and memory, so each device may ask for only so many. All together may too,
        # because one device can have any number of IPv6 addresses.
        "limit_req_zone $binary_remote_addr zone=sign_in:1m rate=30r/m;",
        "limit_req_zone everyone zone=sign_in_all:1m rate=120r/m;",
        "limit_req_zone $binary_remote_addr zone=monitoring:1m rate=120r/m;",
        "limit_req_zone $binary_remote_addr zone=connections:1m rate=20r/s;",
        # A name has up to 253 characters, and nginx needs up to 19 bytes more for each (ngx_hash.h). What it takes by
        # itself depends on the processor, and with less it does not start
        "server_names_hash_bucket_size 512;",
    ]
    own = settings.certificate if settings.certificate == "custom" else "built-in"

    everywhere = ("", "[::]:")
    if settings.http:
        # For every other name: 421, "Misdirected Request" (RFC 9110, section 15.5.20)
        out += ["server {", *(f"  listen {at}80 default_server;" for at in everywhere), "  default_type text/plain;"]
        out += ['  return 421 "This is not a name of this router. Use its address, or a local DNS record.\\n";', "}"]
    out += ["server {"]
    if settings.http:
        out += [*(f"  listen {at}80;" for at in everywhere), *(f"  server_name {n};" for n in page_names(settings))]
    if settings.https:
        out += [f"  listen {at}443 ssl default_server;" for at in everywhere]
        out += [
            f"  ssl_certificate{end} /etc/routemox/tls/{own}.{kind};" for end, kind in (("", "crt"), ("_key", "key"))
        ]
    passes = [
        "  client_max_body_size 1m;",
        "  proxy_set_header Host $http_host;",
        "  proxy_set_header X-Forwarded-For $remote_addr;",
        "  proxy_set_header X-Forwarded-Proto $scheme;",
        "  location / {",
        f"    proxy_pass http://unix:{WEB_SOCKET}:;",
        "  }",
        "  location = /api/sign-in {",
        "    limit_req zone=sign_in burst=10 nodelay;",
        "    limit_req zone=sign_in_all burst=20 nodelay;",
        "    limit_req_status 429;",
        "    client_max_body_size 8k;",
        f"    proxy_pass http://unix:{WEB_SOCKET}:;",
        "  }",
        *MONITORING,
        "}",
    ]
    out += passes
    if settings.page_name:
        # Only for this name. At an address or a name inside, the built-in one stays: browsers may trust it already.
        # nginx takes both from one file, so they always fit (ngx_http_ssl_module, "ssl_certificate")
        out += [
            "server {",
            f"  server_name {settings.page_name};",
            *(["  listen 80;", "  listen [::]:80;"] if settings.http else []),
            "  listen 443 ssl;",
            "  listen [::]:443 ssl;",
            f"  ssl_certificate /etc/routemox/{LETS_ENCRYPT_FILE};",
            f"  ssl_certificate_key /etc/routemox/{LETS_ENCRYPT_FILE};",
            *passes,
        ]
    return HEADER + lines(*out)


# ---- IPv6 announcements


@dataclass(frozen=True)
class Announced:
    """One /64 of the provider's block on one network. When the provider replaces it, `current` becomes False and
    devices are told to stop using it (RFC 9096, section 3.5)."""

    network: str
    prefix: object
    current: bool = True


# How long a device may go on using an address without hearing from a router, and prefer it for new connections. Short,
# so that a device which missed the end of a block does not keep it for long (RFC 9096, section 4). If less is left of
# the provider's lease, radvd announces that by itself: it reads it from the addresses (2.20, send.c; RFC 9096, 3.3)
VALID_SECONDS, PREFERRED_SECONDS = 5400, 2700
# Each of these messages wakes every phone in the network. At about 7 an hour, they take 2 percent of what a phone needs
# while it sleeps (RFC 7772, section 4). Devices that ask get an answer at once, and so does everyone after a change.
ANNOUNCE_SECONDS = 450, 600
# How long the end of a block is announced: at least as long as devices may keep it. 13.1 gives a block for a
# day, and a device may have one from it
OLD_BLOCK_SECONDS = 86400
MOST_OLD_BLOCKS = 8  # of one network: a provider may give another block at every connection


def radvd(settings, provider=()):
    """Runs on the active router only. RemoveAdvOnExit is off, as radvd.conf(5) suggests for VRRP: the gateway's address
    lives on at the other router, so devices must keep it."""
    out = []
    for n in settings.ipv6_networks:
        mine = [a for a in provider if a.network == n.name]
        # without a block from the provider this router is not a way to the IPv6 internet, and says so
        lifetime = PREFERRED_SECONDS if n.internet and any(a.current for a in mine) else 0
        out += [
            f"interface {n.gateway_interface_ipv6} {{",
            "  AdvSendAdvert on;",
            "  IgnoreIfMissing on;",
            "  RemoveAdvOnExit off;",
            f"  AdvRASrcAddress {{ {GATEWAY_LINK_LOCAL}; }};",
            f"  AdvDefaultLifetime {lifetime};",
            f"  MinRtrAdvInterval {ANNOUNCE_SECONDS[0]};",
            f"  MaxRtrAdvInterval {ANNOUNCE_SECONDS[1]};",
            *_prefix(n.local_ipv6, 86400, 14400),  # this one never changes
        ]
        for a in mine:
            out += _prefix(a.prefix, *((VALID_SECONDS, PREFERRED_SECONDS) if a.current else (0, 0)))
        out += [
            f"  route {settings.local_ipv6} {{",
            "    RemoveRoute off;",
            "  };",
            f"  RDNSS {n.gateway_ipv6} {{",
            "  };",
            f"  DNSSL {settings.domain} {{",
            "  };",
            "};",
        ]
    return HEADER + lines(*out)


def _prefix(prefix, valid, preferred):
    return [
        f"  prefix {prefix} {{",
        f"    AdvValidLifetime {valid};",
        f"    AdvPreferredLifetime {preferred};",
        "  };",
    ]


# ---- automatic port mapping


def mapping(settings):
    """NAT-PMP and PCP for listed devices, each for itself only; never UPnP. miniupnpd runs on the active router only
    and keeps its rules in its own table, so changing the firewall does not drop live mappings."""
    m = settings.port_mapping
    first, last = m.ports
    networks = {d.network: settings.networks[d.network] for d in m.devices}
    conf = [
        f"ext_ifname={WAN}",
        # of every listed device: without any, miniupnpd does not start
        *(f"listening_ip={n.gateway_interface}" for n in networks.values()),
        "enable_upnp=no",
        "enable_pcp_pmp=yes",
        "ipv6_disable=yes",
        "secure_mode=yes",
        "pcp_allow_thirdparty=no",
        f"min_lifetime={m.seconds[0]}",
        f"max_lifetime={m.seconds[1]}",
        "system_uptime=yes",
        # miniupnpd goes on with what is in this file. 13.2 and older have another name for theirs, without a limit for
        # NAT-PMP, and those ports close at the update
        "lease_file=/var/lib/routemox/open-ports",
        f"upnp_table_name={MAPPING_TABLE}",
        f"upnp_nat_table_name={MAPPING_TABLE}",
        "upnp_forward_chain=forward_mapped",
        "upnp_nat_chain=prerouting_mapped",
        "upnp_nat_postrouting_chain=postrouting_mapped",
        *([f"deny {settings.vpn.port} 0.0.0.0/0 0-65535"] if settings.vpn else []),  # the first line that fits counts
        *(f"allow {first}-{last} {d.address}/32 {first}-{last}" for d in m.allowed(settings.networks)),
        "deny 0-65535 0.0.0.0/0 0-65535",
    ]
    clear = [f"table inet {MAPPING_TABLE}", f"delete table inet {MAPPING_TABLE}"]
    start = [
        *clear,
        f"table inet {MAPPING_TABLE} {{",
        "  chain forward_mapped {",
        "  }",
        "  chain prerouting {",
        # one step after the port forwards that somebody chose, so those come first
        "    type nat hook prerouting priority dstnat + 1; policy accept;",
        "    jump prerouting_mapped",
        "  }",
        "  chain postrouting {",
        # one step before the general translation, so a mapped connection keeps its own port
        "    type nat hook postrouting priority srcnat - 1; policy accept;",
        "    jump postrouting_mapped",
        "  }",
        "  chain prerouting_mapped {",
        "  }",
        "  chain postrouting_mapped {",
        "  }",
        "}",
    ]
    # Debian's start helper is replaced: it adds a chain that drops everything else (measured)
    unit = [
        "[Service]",
        "ExecStartPre=",
        "ExecStartPre=/usr/sbin/nft -f /etc/routemox/mapping-start.nft",
        "ExecStart=",
        "ExecStart=/usr/sbin/miniupnpd -f /etc/routemox/miniupnpd.conf",
        "ExecStopPost=",
        "ExecStopPost=/usr/sbin/nft -f /etc/routemox/mapping-stop.nft",
    ]
    return {
        "/etc/routemox/miniupnpd.conf": HEADER + lines(*conf),
        "/etc/routemox/mapping-start.nft": HEADER + lines(*start),
        "/etc/routemox/mapping-stop.nft": HEADER + lines(*clear),
        "/etc/systemd/system/miniupnpd.service.d/routemox.conf": HEADER + lines(*unit),
    }


# ---- mDNS

# It reads what any device sends, so it has no rights of its own either.
MDNS_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: passes mDNS on between networks",
    "After=systemd-networkd-wait-online.service",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.mdns",
    "SyslogIdentifier=routemox-mdns",
    *PYTHON,
    *NO_RIGHTS,
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)


def passing(settings, router):
    """What mdns.py must know: the cards, who may reach whom (see firewall.between), and the other router."""
    chosen, peer = settings.mdns.networks, other(router)
    return {
        "networks": {
            n: {"card": settings.networks[n].interface, "ipv6": settings.networks[n].ipv6_subnet is not None}
            for n in chosen
        },
        "reach": [[n, to] for n in chosen for to in settings.networks[n].can_reach],
        "partner": [link_local(peer), *(str(settings.networks[n].router(peer)) for n in chosen)]
        if settings.pair
        else [],
        "devices": [
            [e.source, e.target.network, str(e.target.address)]
            for e in settings.exceptions
            if e.source in chosen and e.target.network in chosen
        ],
    }


# ---- logs

# It keeps its right only until the kernel has agreed to hand over the packets, see `without_rights`. Its folder is in
# memory, and stays when the program starts again.
FIREWALL_LOG_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: writes down what the firewall blocks",
    "After=nftables.service",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.firewall_log",
    f"SyslogIdentifier={firewall_log.UNIT}",
    FIND,
    "Restart=always",
    "RestartSec=30",  # each start that fails leaves lines in the journal
    *ONE_RIGHT,
    f"RuntimeDirectory={firewall_log.UNIT}",
    "RuntimeDirectoryPreserve=yes",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)

# It reads what everything on the router writes, and talks to another machine, so it may do nothing else.
LOGS_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: sends the journal to a syslog server",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "ExecStart=/usr/bin/python3 -m routemox.logs",
    "SyslogIdentifier=routemox-logs",
    *PYTHON,
    *NO_RIGHTS,
    "SupplementaryGroups=systemd-journal",
    f"StateDirectory={logs.UNIT}",
    f"RuntimeDirectory={logs.UNIT}",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)


def sending(settings, router):
    """What logs.py must know. host: how the server tells the two routers apart"""
    return {**vars(settings.logs), "host": f"{hostname(router)}.{settings.domain}"}


# ---- updates

# Debian's security and stable updates, by themselves. Debian's own settings leave out backports, where Kea comes from,
# and Tailscale's packages.
# Without the last two options, a package whose settings file Routemox replaced would be skipped, because dpkg would
# have to ask which one to keep (unattended-upgrades, README).
UPDATES = HEADER.replace("#", "//", 1) + lines(
    'APT::Periodic::Update-Package-Lists "1";',
    'APT::Periodic::Unattended-Upgrade "1";',
    'Unattended-Upgrade::Origins-Pattern:: "origin=Debian Backports,codename=${distro_codename}-backports";',
    'Unattended-Upgrade::Origins-Pattern:: "origin=Tailscale,codename=${distro_codename}";',  # there while it is on
    'Unattended-Upgrade::Remove-Unused-Dependencies "true";',
    'Dpkg::Options:: "--force-confdef";',
    'Dpkg::Options:: "--force-confold";',
)


# Debian's service waits for a shutdown all the time, with 8 MB of memory (December 2026). Then it should tell a running
# update to end after the current package, and wait for that. Without the package python3-gi it does not wait: its loop
# ends after the first round (its code, unattended-upgrades 2.12, and seen in the lab). So this does the same without
# that program. An update holds the lock while it runs.
# Only when the whole container stops: version 2.14 of the package restarts this service while it is being installed.
# Then the update would wait for this, and this for the update (tried).
# Before that, it leaves a note for the timeline. The watch service writes the stop down too, but it has only a second,
# and systemd can be too busy then to say that the container is stopping (seen in the lab).
UPDATE_LOCK, UPDATE_PID = "/run/unattended-upgrades.lock", "/run/unattended-upgrades.pid"
ORDERLY = "/var/lib/routemox/orderly"
WHEN_IT_STOPS = HEADER + lines(
    "[Service]",
    "Type=oneshot",
    "RemainAfterExit=yes",
    "ExecStart=",
    "ExecStart=/bin/true",
    'ExecStop=/bin/sh -c \'[ "$$(systemctl is-system-running)" = stopping ] || exit 0; '
    f"touch {ORDERLY}; "
    f"flock --fcntl --nonblock {UPDATE_LOCK} true "
    f"|| {{ kill $$(cat {UPDATE_PID}); flock --fcntl {UPDATE_LOCK} true; }}'",
)


def updates(router):
    """Never both on one day: an update that breaks something then meets a working router. Nothing is caught up after a
    time switched off, because both could start at once."""
    days = {"a": "Mon,Wed,Fri", "b": "Tue,Thu,Sat"}[router]
    return HEADER + lines(
        "[Timer]", "OnCalendar=", f"OnCalendar={days} 04:00", "RandomizedDelaySec=30m", "Persistent=no"
    )


# While one router is off or broken, the other one must not risk an update. It is skipped until the next time: exit code
# 1 means that, and is not a failure (systemd.service(5), ExecCondition).
UPDATE_ONLY_IF_SAFE = HEADER + lines("[Service]", f"ExecCondition={COMMAND} safe-to-update")


# A new version of Routemox is on trial until ./install update says that it works. The old one's own script watches over
# that, because the new one may be the problem. The link is there only during a trial. So this unit and the script it
# starts are of different versions: what one gives and the other expects must stay the same, or be optional.
GUARD_SECONDS = 600  # an update that nobody finished goes back after this
GUARD_UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: go back to the old version unless the update is finished",
    "ConditionPathExists=/opt/routemox-old",
    "",
    "[Service]",
    f"Environment=ROUTEMOX_GUARD_SECONDS={GUARD_SECONDS}",
    "ExecStart=/bin/sh /opt/routemox-old/routemox/installer/update.sh guard",
    # if going back fails, for example because the disk is full: again, after another wait
    "Restart=on-failure",
    "RestartSec=5",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)


# ---- between the routers


# Read before Debian's own settings, and the first value counts (sshd_config(5)). Only the other router's key is
# accepted, and only for the one command written next to it. `routemox setup` writes that file.
SSHD = HEADER + lines(
    "HostKey /etc/routemox/link/key",
    "AuthorizedKeysFile /etc/routemox/link/authorized_keys",
    "AuthenticationMethods publickey",
    "PermitRootLogin forced-commands-only",
    "AllowUsers root",
)


def ssh(settings, router):
    """SSH answers only on the link between the routers. systemd holds the socket in Debian 13."""
    return HEADER + lines(
        "[Socket]", "ListenStream=", f"ListenStream={settings.sync_address(router)}:22", "FreeBind=yes"
    )


# ---- for people


# A program and a file of its own, so that nothing chosen here can open the link between the routers to anyone.
PEOPLE = "/etc/routemox/ssh"
LETS_ENCRYPT_FILE = "tls/lets-encrypt.pem"  # see acme.py
HOST_KEY = f"{PEOPLE}/host-key"
PEOPLE_SSHD = HEADER + lines(
    f"HostKey {HOST_KEY}",
    f"AuthorizedKeysFile {PEOPLE}/authorized_keys",
    "AuthenticationMethods publickey",
    "PermitRootLogin prohibit-password",
    "AllowUsers root",
    # Without PAM, a session stays part of the service that began it, and systemd starts no manager for the user.
    "UsePAM no",
    "LoginGraceTime 30",
    # a session with a router that is no longer the active one ends
    "ClientAliveInterval 60",
    "AcceptEnv LANG LC_*",
    "Subsystem sftp internal-sftp",
)
# One process for each connection, and none while nobody is connected (sshd(8), -i; systemd.socket(5), Accept=).
PEOPLE_SERVICE = HEADER + lines(
    "[Unit]",
    "Description=SSH session with a router",
    "CollectMode=inactive-or-failed",  # as systemd.socket(5) advises, so that failed ones do not pile up
    "",
    "[Service]",
    # a refused key is no fault of the service
    "ExecStart=-/usr/sbin/sshd -i -f /etc/routemox/ssh/config",
    "StandardInput=socket",
    "StandardError=journal",
    # As in Debian's own ssh.service: what someone started with tmux or nohup goes on after the connection is lost.
    "KillMode=process",
    # sshd needs this folder, and the one for the link between the routers uses it too
    "RuntimeDirectory=sshd",
    "RuntimeDirectoryMode=0755",
    "RuntimeDirectoryPreserve=yes",
)


def people(settings, router):
    listen = []
    for n in settings.places.values():
        if n.ssh or (settings.tailscale.enabled and n is settings.way_in):  # the firewall knows the difference
            listen += [str(n.gateway), str(n.router(router))]
            if n.ipv6_subnet is not None:
                listen += [f"[{n.gateway_ipv6}]", f"[{n.router_ipv6(router)}]"]
            if n is settings.vpn:  # from there, the router's name leads to its address in the first network
                first = next(iter(settings.networks.values()))
                listen += [str(first.gateway), *([f"[{first.gateway_ipv6}]"] if first.ipv6_subnet is not None else [])]
    return {
        f"{PEOPLE}/config": PEOPLE_SSHD,
        f"{PEOPLE}/authorized_keys": lines(*settings.ssh_keys),
        "/etc/systemd/system/routemox-ssh@.service": PEOPLE_SERVICE,
        "/etc/systemd/system/routemox-ssh.socket": HEADER
        + lines(
            "[Unit]",
            "Description=SSH for people",
            "",
            "[Socket]",
            *(f"ListenStream={address}:22" for address in dict.fromkeys(listen)),
            "FreeBind=yes",
            "Accept=yes",
            "MaxConnectionsPerSource=10",
            # Its limit would turn SSH off until someone starts it again. PollLimitIntervalSec= only slows a flood down.
            "TriggerLimitIntervalSec=0",
            "",
            "[Install]",
            "WantedBy=sockets.target",
        ),
    }
