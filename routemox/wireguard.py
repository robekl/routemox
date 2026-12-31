"""WireGuard on a router: its interface, its key, and what a new device needs."""

import ipaddress
import time

from routemox import public_name, settings
from routemox.generate.wireguard import ADDRESSES, FILE, MTU, own
from routemox.machine import write_private
from routemox.settings import VPN_CARD

KEY = "wireguard/key"  # below /etc/routemox
CARDS = "/sys/class/net"
SEEN_SECONDS = 180  # after so long without a handshake, no session is left (wireguard.com/protocol, REJECT_AFTER_TIME)


def there(root):
    return (root / CARDS.lstrip("/") / VPN_CARD).exists()


def right(site, root, run):
    """Is the interface as the settings say: its devices, its port and its addresses? A device that was removed must not
    stay."""
    if not there(root):
        return False
    peers, port = (run("wg", "show", VPN_CARD, what) for what in ("peers", "listen-port"))
    return (
        peers.returncode == port.returncode == 0
        and set(peers.stdout.split()) == {d.public_key for d in site.vpn.devices}
        and port.stdout.strip() == str(site.vpn.port)
        and set(addresses(run)) == set(own(site.vpn))
    )


def make_key(root, run, name=None):
    """What both routers prove their identity with to the devices, made once."""
    file = root / "etc/routemox" / KEY
    if not (file.is_file() and file.stat().st_size):
        done = run("wg", "genkey")
        if done.returncode == 0:
            file.parent.mkdir(parents=True, exist_ok=True)
            write_private(file, done.stdout.encode())


def up(root, run):
    """Make the interface, or change the one that is there. Devices that stay are not disturbed (wg(8), "syncconf").
    Returns what did not work, or None."""
    memory, text = root / "run/routemox/wireguard.conf", (root / FILE.lstrip("/")).read_text()
    wanted = next(line for line in text.splitlines() if line.startswith(ADDRESSES)).removeprefix(ADDRESSES).split()
    key = (root / "etc/routemox" / KEY).read_text().strip()
    was_there = there(root)
    if not was_there and run("ip", "link", "add", VPN_CARD, "type", "wireguard").returncode != 0:
        return "no-interface"  # the host did not load the module
    # with the key, or this would take it away. In a file in memory, because arguments can be seen by others
    text = text.replace("[Interface]\n", f"[Interface]\nPrivateKey = {key}\n", 1)
    write_private(memory, text.encode())
    try:
        steps = [("wg", "syncconf", VPN_CARD, str(memory))]
        steps += [("ip", "address", "delete", a, "dev", VPN_CARD) for a in addresses(run) if a not in wanted]
        steps += [("ip", "address", "replace", a, "dev", VPN_CARD) for a in wanted]
        steps.append(("ip", "link", "set", VPN_CARD, "mtu", str(MTU), "up"))
        if any(run(*step).returncode != 0 for step in steps):
            if not was_there:
                down(run)
            return "not-set-up"
        return None
    finally:
        memory.unlink(missing_ok=True)


def addresses(run):
    """The global ones that the interface has now, as "address/length\""""
    words = run("ip", "-o", "address", "show", "dev", VPN_CARD, "scope", "global").stdout.split()
    return [words[i + 1] for i, word in enumerate(words) if word in ("inet", "inet6")]


def down(run):
    run("ip", "link", "delete", VPN_CARD)


# ---- devices


def free_host(vpn):
    taken = {d.host for d in vpn.devices}
    return next((h for h in range(settings.GATEWAY_HOST + 1, 255) if h not in taken), None)


def endpoint(site, run):
    """Where a device finds this home: the name, or else the public address, or None. An address may change."""
    if site.public_name.name:
        return site.public_name.name
    return public_name.addresses(site, run)[0].get("A")


def new_device(site, server, everything, where, run):
    """(public key, its last number, its configuration). The private key is in the configuration and nowhere else."""
    vpn, host = site.vpn, free_host(site.vpn)
    private = run("wg", "genkey").stdout.strip()
    public, ours = (run("wg", "pubkey", given=key + "\n").stdout.strip() for key in (private, server))
    if not all(map(settings.WIREGUARD_KEY.fullmatch, (private, public, ours))):
        raise OSError("wg made no key")
    device = settings.VpnDevice("new", public, host, everything)
    # Through the tunnel or not at all: IPv6 too, or a device would go around it
    home = [site.inside, *([ipaddress.ip_network(f"{site.local_ipv6}")] if vpn.local_ipv6 else [])]
    through = "0.0.0.0/0, ::/0" if everything else ", ".join(map(str, home))
    return (
        public,
        host,
        "\n".join(
            (
                "[Interface]",
                f"PrivateKey = {private}",
                f"Address = {', '.join(f'{a}/{a.max_prefixlen}' for a in vpn.addresses(device))}",
                f"DNS = {vpn.gateway}, {site.domain}",
                "",
                "[Peer]",
                f"PublicKey = {ours}",
                f"Endpoint = {where}:{vpn.port}",
                f"AllowedIPs = {through}",
                "",
            )
        ),
    )


def seen(run, clock=time.time):
    """{public key: {"at": the last handshake, "now": is it connected?, "received", "sent"}} on the active router.
    Without the addresses from which people connect."""
    found = {}
    for line in run("wg", "show", VPN_CARD, "dump").stdout.splitlines()[1:]:  # the first one is about the router
        words = line.split("\t")
        if len(words) == 8 and words[4].isdigit() and words[4] != "0":
            at = int(words[4])
            connected = 0 <= clock() - at < SEEN_SECONDS
            found[words[0]] = {"at": at, "now": connected, "received": int(words[5]), "sent": int(words[6])}
    return found
