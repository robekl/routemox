"""WireGuard: the VPN server for phones and laptops. See "WireGuard" in docs/reference/remote-access.md.

systemd-networkd does not make this interface: it refuses a file without the private key, and with every restart it
would replace the list of devices. routemox/wireguard.py makes it, on the active router only."""

from routemox.generate.common import HEADER, lines
from routemox.machine import COMMAND

SERVICE = "routemox-wireguard.service"
FILE = "/etc/routemox/wireguard.conf"  # everything but the private key
# 1500 less the 80 bytes that WireGuard adds over IPv6. Over IPv4 it adds 60 (the WireGuard mailing list, December 2017,
# "Header / MTU sizes for Wireguard")
MTU = 1420
ADDRESSES = "# addresses: "
MSS = MTU - 60  # less the headers of IPv6 and TCP

UNIT = HEADER + lines(
    "[Unit]",
    "Description=Routemox WireGuard",
    f"ConditionPathExists={FILE}",
    "",
    "[Service]",
    "Type=oneshot",
    "RemainAfterExit=yes",
    f"ExecStart={COMMAND} wireguard up",
    f"ExecReload={COMMAND} wireguard up",
    # also after a start that was cut off: the idle router must not have it (systemd.service(5), "ExecStopPost=")
    f"ExecStopPost={COMMAND} wireguard down",
)


def files(settings, router):
    return {
        f"/etc/systemd/system/{SERVICE}": UNIT,
        **({FILE: server(settings.vpn)} if settings.vpn else {}),
    }


def own(vpn):
    """The router's addresses in the tunnel"""
    six = [f"{vpn.gateway_ipv6}/{vpn.local_ipv6.prefixlen}"] if vpn.local_ipv6 else []
    return [f"{vpn.gateway}/{vpn.subnet.prefixlen}", *six]


def server(vpn):
    """In the form of wg(8). A device may send only from its own addresses."""
    # The addresses are no part of wg's form. wireguard.py reads them here, and not in the settings: those are written
    # last at a change, and the interface could get the old ones
    out = [ADDRESSES + " ".join(own(vpn)), "[Interface]", f"ListenPort = {vpn.port}"]
    for d in vpn.devices:
        allowed = ", ".join(f"{a}/{a.max_prefixlen}" for a in vpn.addresses(d))
        out += ["", f"# {d.name}", "[Peer]", f"PublicKey = {d.public_key}", f"AllowedIPs = {allowed}"]
    return HEADER + lines(*out)
