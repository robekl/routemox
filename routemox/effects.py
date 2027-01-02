"""What a change of the settings does besides the change itself: what restarts, and what people or devices will notice.

For the preview on the page. It is worked out from the same list of steps that carries the change out (apply.py), so the
two cannot differ, and from the settings themselves. It says nothing about whether the programs accept their new files:
only trying does.
"""

import re

from routemox import apply, generate

# The first pattern that fits a step counts. None: nobody notices. The words for each code are in static/words.js.
STEPS = (
    (r"networkctl (down|up) wan", "internet"),
    (r"systemctl restart unbound", "restart-dns"),
    (r"ACTION restart-dhcp", "restart-dhcp"),
    (r"systemctl restart chrony", "restart-ntp"),
    (r"systemctl restart conntrackd", "restart-sync"),
    (r"systemctl restart miniupnpd", "restart-mapping"),
    (r"systemctl restart --no-block \S*tailscale\S*", "restart-tailscale"),
    # measured: no packet is lost, and open connections go on (docs/reference/measurements.md)
    (r"systemctl restart routemox-(mdns|logs|firewall-log|ssh\.socket)", None),
    (r"systemctl (reload|start|daemon-reload|enable|disable|stop)\b.*", None),
    (r"(TEST|sysctl|nft|tc|conntrackd|unbound-control|ip link delete|networkctl reload)\b.*", None),
    (
        r"ACTION (note-attackers|load-attackers|load-blocked|load-log|wait-for-networks|stay-active|remove-old-files|"
        r"stop-tailscale|stop-shaping|reload-dhcp|forget-logs)",
        None,
    ),
)
# What somebody turns off, for everyone and for one network: (what it is for them, does it work with these settings?)
OFF = (
    ("https-off", lambda s: s.https),
    ("http-off", lambda s: s.http),
    ("ssh-off", lambda s: bool(s.ssh_keys)),
    ("tailscale-off", lambda s: s.tailscale.enabled),
    ("mapping-off", lambda s: s.port_mapping.enabled),
    ("mail-off", lambda s: s.email),
    ("discovery-off", lambda s: s.mdns.enabled),
    ("logs-off", lambda s: s.logs is not None),
    ("vpn-off", lambda s: s.vpn is not None),
)
OFF_HERE = (
    ("page-closed", lambda s, n: n.web_page),
    ("ssh-closed", lambda s, n: n.ssh and bool(s.ssh_keys)),
    ("no-internet", lambda s, n: n.internet),
    ("no-ipv6", lambda s, n: n.ipv6_subnet is not None),
    ("mail-closed", lambda s, n: n.email and s.email),
)
# the most important first
ORDER = (
    *(
        "internet",
        "modem",
        "page-moves",
        "page-closed",
        "https-off",
        "http-off",
        "tailscale-off",
        "vpn-off",
        "vpn-moves",
        "vpn-device-gone",
        "ssh-off",
        "ssh-closed",
    ),
    *("other-addresses", "other-vlan", "network-gone", "no-internet", "no-ipv6", "certificate"),
    *("mapping-off", "mail-off", "mail-closed", "discovery-off", "logs-off"),
    *("restart-dns", "restart-dhcp", "restart-sync", "restart-mapping", "restart-tailscale", "restart-ntp"),
)


def of_step(command):
    words = " ".join(command)
    return next(code for pattern, code in STEPS if re.fullmatch(pattern, words))


def page(site):
    """The address where the web page is found."""
    return next(n for n in site.networks.values() if n.web_page).gateway


def of(was, now, router, files=()):
    """[(code, what it is about)]. was, now: settings. files: the names of the private files that get another content"""
    old, new = (generate.files(site, router) for site in (was, now))
    found = [(of_step(step), "") for step in apply.steps(old, new, was, now, True, router)]
    if was.wan.mac != now.wan.mac:
        found.append(("modem", ""))
    if was.vpn and now.vpn and (was.vpn.port, was.vpn.subnet) != (now.vpn.port, now.vpn.subnet):
        found.append(("vpn-moves", ""))
    if was.vpn and now.vpn:
        found += [(code, "WireGuard") for code, works in OFF_HERE if works(was, was.vpn) and not works(now, now.vpn)]
        still = {d.public_key for d in now.vpn.devices}
        found += [("vpn-device-gone", d.name) for d in was.vpn.devices if d.public_key not in still]
    if page(was) != page(now):
        found.append(("page-moves", str(page(now))))
    if was.certificate != now.certificate or (now.certificate == "custom" and any("tls/custom" in f for f in files)):
        found.append(("certificate", ""))
    found += [(code, "") for code, works in OFF if works(was) and not works(now)]
    fresh = {n.interface: n for name, n in now.networks.items() if name not in was.networks}
    for name, before in was.networks.items():
        after = now.networks.get(name) or fresh.get(before.interface)  # it may only have another name
        if after is None:
            found.append(("network-gone", name))
            continue
        found += [(code, name) for code, works in OFF_HERE if works(was, before) and not works(now, after)]
        if before.vlan != after.vlan:
            found.append(("other-vlan", name))
        if before.subnet != after.subnet:
            found.append(("other-addresses", name))
    return sorted(dict.fromkeys(one for one in found if one[0]), key=lambda one: ORDER.index(one[0]))
