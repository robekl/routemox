"""Unbound, the DNS server, on both routers."""

import ipaddress
from urllib.parse import urlsplit

from routemox.generate.common import HEADER, hostname, lines
from routemox.settings import BLOCKABLE, DNS_SERVICES, LIST_URL

DNS_OVER_TLS_PORT = 853  # RFC 7858, section 3.1
NEGATIVE_SECONDS = 30  # how long a device remembers that a local name does not exist
# For the names of DHCP clients, whose address may change. names.py also knows its own records by this number, so no
# other local record may have it.
DHCP_NAME_SECONDS = 60

# The blacklist, in this order: an allowed name ends the search, so nothing after it counts (Unbound's documentation,
# Response Policy Zones). A file that is not there is only a warning (measured, 1.26.3).
ALLOW_ZONE, BLOCK_ZONE, LIST_ZONE = "allow.rpz.", "block.rpz.", "list.rpz."
ALLOW_FILE, BLOCK_FILE = "/etc/unbound/routemox-allow.zone", "/etc/unbound/routemox-block.zone"
LIST_FILE = "/var/lib/unbound/routemox-list.zone"  # blocklist.py makes it
ZONES = {ALLOW_FILE: ALLOW_ZONE, BLOCK_FILE: BLOCK_ZONE}

# Outside answers pointing at these are dropped, so a website cannot use DNS to reach devices inside.
PRIVATE = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::/127",  # nothing, and the device itself
    "::ffff:0:0/96",
    "fc00::/7",
    "fe80::/10",
)


def files(settings, router):
    return {
        "/etc/unbound/unbound.conf.d/routemox.conf": server(settings, router),
        "/etc/unbound/unbound.conf.d/routemox-names.conf": names(settings),
        **(blocking(settings) if settings.blocking.any else {}),
    }


def always_allowed(settings):
    """Without these, a mistake in the list could take away the names of devices inside, or what the router itself needs
    from the internet: a better list, the time, updates, and what is turned on."""
    return (*(z.removesuffix(".") for z in zones(settings)), *needed(settings))


def needed(settings):
    """The hosts on the internet that this router asks. Each module knows its own, and they are imported here because
    some of them need this one."""
    from routemox import attackers, providers
    from routemox.generate import services, tailscale

    links = [LIST_URL, *(link for found in attackers.wanted(settings).values() for link in found)]
    if settings.dns_provider:
        kind = providers.PROVIDERS[settings.dns_provider.service]
        links += [link for name in ("API", "UPDATE") if (link := getattr(kind, name, None))]
    hosts = [urlsplit(link).hostname for link in links]
    hosts += ["deb.debian.org", "security.debian.org", *(settings.time_servers or services.SIGNED + services.UNSIGNED)]
    if settings.dns_provider and settings.dns_provider.server:
        hosts.append(settings.dns_provider.server)
    if settings.email_provider:
        hosts.append(settings.email_provider[0])
    if settings.backup:
        hosts.append(settings.backup.host)
    if settings.page_name:
        hosts.append("api.letsencrypt.org")  # the test server too: every name of theirs is below this one
    if settings.tailscale.enabled:
        hosts += [urlsplit(tailscale.SOURCE).hostname, "tailscale.com"]
    # One without a dot is a machine inside. Allowing it would allow every name that ends with it
    return tuple(dict.fromkeys(h.lower() for h in hosts if h and "." in h and BLOCKABLE.fullmatch(h.lower())))


def parents(name):
    """a.b.c, b.c and c"""
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def topmost(names):
    """Without those below another one, which counts for them anyway. They must not stay: "*.a" does not count for what
    is below "b.a" if that is in the zone too (RFC 4592, section 2.2.1)."""
    all_of_them = set(names)
    return [n for n in dict.fromkeys(names) if all_of_them.isdisjoint(parents(n)[1:])]


def blocking(settings):
    b = settings.blocking
    return {
        ALLOW_FILE: zone((*always_allowed(settings), *b.allow), 1, "rpz-passthru."),
        BLOCK_FILE: zone(b.block, 1),
    }


def zone(names, serial, action="."):
    """A policy zone. "." answers that the name does not exist, "rpz-passthru." leaves it alone."""
    out = [f"$TTL {NEGATIVE_SECONDS}", f"@ SOA localhost. nobody.invalid. {serial} 3600 1200 604800 {NEGATIVE_SECONDS}"]
    out += ["@ NS localhost.", *(f"{prefix}{name} CNAME {action}" for name in topmost(names) for prefix in ("", "*."))]
    return lines(*out)


def server(settings, router):
    listen = ["127.0.0.1", "::1"]
    allowed = ["127.0.0.0/8", "::1/128"]
    for n in settings.places.values():
        listen += [n.router(router), n.gateway]
        allowed.append(n.subnet)
        if n.ipv6_subnet is not None:
            listen += [n.router_ipv6(router), n.gateway_ipv6]
    if settings.ipv6_networks:
        # A device may ask from its internet address, which changes with the provider's block. Unbound listens only on
        # inside addresses, and the firewall lets only inside networks reach them.
        allowed.append("::/0")
    # the name after # is the one the server's certificate must have
    services = (DNS_SERVICES[name] for name in settings.dns_upstream)
    forward = [f"  forward-addr: {a}@{DNS_OVER_TLS_PORT}#{s.hostname}" for s in services for a in s.addresses]
    return HEADER + lines(
        "server:",
        # respip is what reads policy zones. It is there even without any: Unbound 1.26.3 stops with "RPZ requires the
        # respip module" when a reload takes away the zones and the module (measured)
        '  module-config: "respip validator iterator"',
        *(f"  interface: {a}" for a in dict.fromkeys(listen)),
        # the shared addresses are missing while this router is idle
        "  ip-freebind: yes",
        *(f"  access-control: {a} allow" for a in allowed),
        "  num-threads: 2",
        "  prefetch: yes",
        "  prefetch-key: yes",
        "  tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt",
        *(f"  private-address: {a}" for a in PRIVATE),
        *(f'  private-domain: "{name}"' for name in settings.private_domains),
        "",
        "forward-zone:",
        '  name: "."',
        "  forward-tls-upstream: yes",
        *forward,
        *(policies(settings.blocking.enabled) if settings.blocking.any else []),
    )


def policies(with_list):
    """The override: whatever is in the files, a name can only be answered as not existing, never sent elsewhere."""
    out = []
    for file, name in {**ZONES, **({LIST_FILE: LIST_ZONE} if with_list else {})}.items():
        out += ["", "rpz:", f"  name: {name}", f'  zonefile: "{file}"']
        out += [] if name == ALLOW_ZONE else ["  rpz-action-override: nxdomain"]
    return out


def records(settings):
    """(name, address) for everything with a fixed name. The bare name and the routers are on the first network."""
    first = next(iter(settings.networks.values()))
    result = [("routemox", first.gateway), *((hostname(r), first.router(r)) for r in settings.routers)]
    if first.ipv6_subnet is not None:
        result.append(("routemox", first.gateway_ipv6))
    for r in settings.reservations:
        if r.address is None:
            continue  # its record follows its lease (names.py)
        result.append((r.name, r.address))
        local = settings.networks[r.network].local_ipv6
        if r.ipv6_suffix and local:
            result.append((r.name, local.network_address + int(r.ipv6_suffix)))
    if settings.vpn:
        result += [(d.name, a) for d in settings.vpn.devices for a in settings.vpn.addresses(d)]
    return [*result, *(r for r in settings.dns_names if "." not in r[0])]


def own_domains(settings):
    """{name: (everything below it too?, addresses)} for records with a complete name"""
    found = {}
    for name, address in settings.dns_names:
        if "." in name:
            found.setdefault(name.removeprefix("*."), (name.startswith("*."), []))[1].append(address)
    if settings.page_name:  # nobody outside has to know it: the certificate needs no public address
        found[settings.page_name] = (False, [settings.way_in.gateway])
    return found


def decides(settings, name):
    """The record that answers for this name, as it is in the settings, or None. Also when the answer is that the name
    does not exist."""
    known = own_domains(settings)
    nearest = next((p for p in parents(name) if p in known or p == settings.domain), None)
    if nearest not in known or (nearest != name and way(settings, nearest) == "transparent"):
        return None
    return f"*.{nearest}" if known[nearest][0] else nearest


def local_names(settings):
    """Every name directly below the local domain that the settings give to something"""
    below = (name.removesuffix(f".{settings.domain}") for name in own_domains(settings))
    reserved = (r.name for r in settings.reservations)
    return {*(name for name, _ in records(settings)), *reserved, *(name for name in below if "." not in name)}


def way(settings, name):
    """How Unbound treats an own name and what is below it (unbound.conf(5), local-zone)."""
    known = own_domains(settings)
    if known[name][0]:
        return "redirect"  # the same answer for all below it
    above = parents(name)[1:]
    if settings.domain in above or any(known[p][0] for p in above if p in known):
        return "static"  # nothing is below it, and nobody upstream is asked
    # Names below it are asked for upstream, but not other types of this one: otherwise a public IPv6 address would
    # lead around the address given here.
    return "transparent"


def zones(settings):
    """The site's own domain, and the reverse zone of each inside /24."""
    reverse = []
    for n in settings.places.values():
        for part in n.subnet.subnets(new_prefix=24):
            reverse.append(".".join(reversed(str(part.network_address).split(".")[:3])) + ".in-addr.arpa.")
    if settings.local_ipv6:
        digits = settings.local_ipv6.network_address.exploded.replace(":", "")[:12]
        reverse.append(".".join(reversed(digits)) + ".ip6.arpa.")
    return [f"{settings.domain}.", *reverse]


def kind(address):
    return "A" if isinstance(address, ipaddress.IPv4Address) else "AAAA"


def names(settings):
    out = ["server:"]
    for zone in zones(settings):
        soa = f"localhost. nobody.invalid. 1 3600 1200 604800 {NEGATIVE_SECONDS}"
        out += [f'  local-zone: "{zone}" static', f'  local-data: "{zone} {NEGATIVE_SECONDS} IN SOA {soa}"']
    for name, address in records(settings):
        full = f"{name}.{settings.domain}."
        out += [f'  local-data: "{full} {kind(address)} {address}"', f'  local-data-ptr: "{address} {full}"']
    for name, (_, addresses) in own_domains(settings).items():
        out += [f'  local-zone: "{name}." {way(settings, name)}']
        out += [f'  local-data: "{name}. {kind(a)} {a}"' for a in addresses]
    return HEADER + lines(*out)
