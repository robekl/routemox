"""What Tailscale needs on a router: where its package comes from, how it runs, and what it offers. See "Tailscale" in
docs/reference/remote-access.md."""

import json

from routemox.generate.common import HEADER, lines
from routemox.machine import COMMAND

TAG = "tag:router"  # only a device with a tag may offer a service (tailscale.com/docs/features/tailscale-services)
# Both are always offered: "Only hosts advertising all listed ports will be eligible" (Tailscale's admin console).
PORTS = SSH_PORT, PAGE_PORT = 22, 443
SERVICE = "routemox-tailscale.service"
DAEMON_SERVICE = "tailscaled.service"
TROUBLE = "/run/routemox/tailscale.json"  # what does not work at the moment, for the web page
SERVED = "/etc/routemox/tailscale.json"
SOURCE = "https://pkgs.tailscale.com/stable/debian"
PACKAGES = ("tailscale", "tailscale-archive-keyring")
KEYRING = "/usr/share/keyrings/tailscale-archive-keyring.gpg"  # the second package keeps it up to date
SOURCES = "/etc/apt/sources.list.d/tailscale.sources"

# The condition keeps the daemon off while Tailscale is turned off, also when the package has just been installed or
# updated. It counts only at a start, so whoever turns Tailscale off also has to stop the daemon.
# It needs no rights of its own: a user that exists only while it runs, and no device for a tunnel ("--tun=" below).
DAEMON = HEADER + lines(
    "[Unit]",
    f"ConditionPathExists={SERVED}",
    "",
    "[Service]",
    "ExecStopPost=",  # it would tidy up a tunnel and firewall rules, which there are not
    "DynamicUser=yes",
    "CapabilityBoundingSet=",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    "ProtectHome=yes",
    "ProtectKernelTunables=yes",
    "ProtectControlGroups=yes",
)

# As a program among others, without a network card or firewall rules (tailscale.com/kb/1112/userspace-networking), and
# without sending logs to Tailscale (tailscale.com/kb/1011/log-mesh-traffic).
OPTIONS = HEADER + lines('PORT="41641"', 'FLAGS="--tun=userspace-networking"', "TS_NO_LOGS_NO_SUPPORT=true")

# tailscale.py puts it in place as soon as its key is there: without the key, every "apt-get update" fails (measured).
APT_SOURCE = HEADER + lines(
    "Types: deb", f"URIs: {SOURCE}", "Suites: trixie", "Components: main", f"Signed-By: {KEYRING}"
)
# Nothing else may come from there, whatever it offers (apt_preferences(5)).
APT_PREFERENCES = HEADER + lines(
    "Package: *",
    "Pin: origin pkgs.tailscale.com",
    "Pin-Priority: -1",
    "",
    f"Package: {' '.join(PACKAGES)}",
    "Pin: origin pkgs.tailscale.com",
    "Pin-Priority: 500",
)

# It installs the package, waits until someone has signed the router in, and ends. Type=exec, because nothing may wait
# for it. KillMode=process: an installation that has begun goes on to its end. The daemon is a service of its own, which
# this one starts and never stops.
UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox: sets up Tailscale",
    # An open page asks for this service when the daemon does not answer (`again`), also while it is being turned off.
    f"ConditionPathExists={SERVED}",
    "After=network-online.target",
    "StartLimitIntervalSec=0",
    "",
    "[Service]",
    "Type=exec",
    f"ExecStart={COMMAND} tailscale",
    "RemainAfterExit=yes",
    "KillMode=process",
    "Restart=on-failure",
    "RestartSec=60",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
)


def files(settings, router):
    # these two are always there: the first keeps the daemon off
    result = {
        f"/etc/systemd/system/{DAEMON_SERVICE}.d/routemox.conf": DAEMON,
        f"/etc/systemd/system/{SERVICE}": UNIT,
    }
    if settings.tailscale.enabled:
        result |= {
            SERVED: served(settings),
            "/etc/default/tailscaled": OPTIONS,
            "/etc/apt/preferences.d/routemox-tailscale": APT_PREFERENCES,
        }
    return result


def served(settings):
    """The same on both routers, at all times: each of them leads to the gateway address, and so to the active one
    (tailscale.com/docs/reference/tailscale-services-configuration-file)."""
    ends = {f"tcp:{port}": f"tcp://{settings.way_in.gateway}:{port}" for port in PORTS}
    services = {f"svc:{settings.tailscale.name}": {"endpoints": ends}}
    return json.dumps({"version": "0.0.1", "services": services}, indent=2) + "\n"
