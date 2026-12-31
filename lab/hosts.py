"""Join the lab networks of two Proxmox hosts, as if one switch connected them.

  python3 -B lab/hosts.py join OTHER     make the networks on the other host too, and connect them
  python3 -B lab/hosts.py part OTHER     disconnect them, and remove the networks on the other host

Run on the Proxmox host that has the pretend provider. The networks still have no network port. Tunnels (VXLAN) carry
them inside ordinary packets between the two hosts, so nothing of the lab appears on the real network. A tunnel turned
off is a cable pulled out. Nothing is written to a file, so all of it is gone after a restart. `join` may be repeated.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab import INSIDE, SYNC, WAN, networks  # noqa: E402
from routemox.installer.__main__ import carry_out  # noqa: E402
from routemox.installer.plan import Step  # noqa: E402
from routemox.installer.run import Hosts  # noqa: E402

PORT = 14789  # not the usual one, so it cannot meet a tunnel that is really in use
TUNNELS = {WAN: 7701, INSIDE: 7702, SYNC: 7703}


def tunnel(network):
    return f"{network}-x"


def tunnels(host, mine, theirs):
    """Without `dev`, a tunnel's card takes packets of full size, and the kernel splits the outer ones if needed."""
    out = []
    for network, number in TUNNELS.items():
        name = tunnel(network)
        ends = ("local", mine, "remote", theirs, "dstport", str(PORT))
        out += [
            Step(
                host,
                f"{name}: make",
                ("ip", "link", "add", name, "mtu", "1500", "type", "vxlan", "id", str(number), *ends),
            ),
            Step(host, f"{name}: no address", ("sysctl", "-qw", f"net.ipv6.conf.{name}.disable_ipv6=1")),
            Step(host, f"{name}: connect", ("ip", "link", "set", name, "master", network)),
            *tags(host, network),
        ]
        if network == INSIDE:
            every = ("bridge", "vlan", "add", "dev", name, "vid", "2-4094")
            out.append(Step(host, f"{name}: every VLAN", every))
        out.append(Step(host, f"{name}: on", ("ip", "link", "set", name, "up")))
    return out


def tags(host, network):
    """What has no VLAN tag gets one for the way through the tunnel. Without a tag, the kernel answers a packet of full
    size that must not be split with "too big" (skb_tunnel_check_pmtu), and some servers on the internet seem to ignore
    that, so downloads stop (seen in December 2026). With a cable between the hosts, there is no such answer."""
    name = tunnel(network)
    return [
        Step(host, f"{network}: VLANs", ("ip", "link", "set", network, "type", "bridge", "vlan_filtering", "1")),
        Step(host, f"{name}: a tag for what has none", ("bridge", "vlan", "add", "dev", name, "vid", "1", "pvid")),
    ]


def there(hosts, host):
    return set(hosts.output(host, ("ls", "/sys/class/net")).split())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=("join", "part"))
    parser.add_argument("other")
    args = parser.parse_args()
    hosts = Hosts()
    here, other = hosts.here, hosts.add(args.other)
    address = hosts.facts[here]["cluster"]
    steps = []
    for host, partner in ((here, other), (other, here)):
        found = there(hosts, host)
        if args.command == "join":
            if WAN not in found:
                steps += networks(host)
            if tunnel(WAN) not in found:
                steps += tunnels(host, address[host], address[partner])
            else:  # the tunnels are there already, but perhaps not their tags
                steps += [step for network in TUNNELS for step in tags(host, network)]
        else:
            gone = [tunnel(n) for n in TUNNELS] + (list(TUNNELS) if host == other else [])
            steps += [Step(host, f"{n}: remove", ("ip", "link", "delete", n)) for n in gone if n in found]
    return 0 if carry_out(steps, hosts) else 1


if __name__ == "__main__":
    sys.exit(main())
