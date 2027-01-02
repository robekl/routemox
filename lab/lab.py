"""The lab: a pretend internet provider and two test devices around a pair of routers, on one Proxmox host.

  python3 -B lab/lab.py up --dry-run     list every command and change nothing
  python3 -B lab/lab.py up               make the networks, the provider and the devices
  python3 -B lab/lab.py networks         make only the networks again (they are gone after the host restarts)
  python3 -B lab/lab.py update           copy this program into both routers and set them up again
  python3 -B lab/lab.py down             remove everything, routers included

The routers themselves are installed as usual: ./install --answers <(python3 -B lab/names.py answers 2)
Names of the host's bridge and storage: see names.py.

The networks have no network port, so nothing reaches the real network through them. Only the provider has a second
card, on the host's own bridge, for real internet over IPv4. Its firewall lets no DHCP server or IPv6 router traffic
out there.
"""

import argparse
import io
import json
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import names  # noqa: E402
from names import GUEST, HOME, INSIDE, PROVIDER, ROUTERS, SYNC, WAN, WAN_MAC  # noqa: E402

from routemox.installer.__main__ import carry_out, list_commands  # noqa: E402
from routemox.installer.plan import Step, bundle, from_json, template  # noqa: E402
from routemox.installer.run import Hosts  # noqa: E402

BLOCKS = "2001:db8:7700::/48"  # what the provider may hand out; documentation addresses (RFC 3849)
BLOCK = "2001:db8:7700:100::/56"  # what it hands out to the routers, unless a test changes that


# as on the routers: Kea otherwise never listens on a card that was not ready when it started
KEEP_TRYING = {"service-sockets-max-retries": 100000, "service-sockets-retry-wait-time": 2000}


def link_local(mac):
    """The address the router's internet card gives itself (RFC 4291, appendix A)."""
    b = bytes.fromhex(mac.replace(":", ""))
    return f"fe80::{b[0] ^ 2:x}{b[1]:02x}:{b[2]:x}ff:fe{b[3]:02x}:{b[4]:x}{b[5]:02x}"


PROVIDER_FILES = {
    "/etc/kea/kea-dhcp4.conf": json.dumps(
        {
            "Dhcp4": {
                "interfaces-config": {"interfaces": ["customers"], **KEEP_TRYING},
                "lease-database": {"type": "memfile", "persist": True},
                "authoritative": True,
                "valid-lifetime": 600,
                "subnet4": [
                    {
                        "id": 1,
                        "subnet": "203.0.113.0/24",
                        "interface": "customers",
                        "pools": [{"pool": "203.0.113.100 - 203.0.113.150"}],
                        "option-data": [{"name": "routers", "data": "203.0.113.1"}],
                    }
                ],
            }
        },
        indent=2,
    ),
    "/etc/kea/kea-dhcp6.conf": json.dumps(
        {
            "Dhcp6": {
                "interfaces-config": {"interfaces": ["customers"], **KEEP_TRYING},
                "lease-database": {"type": "memfile", "persist": True},
                "preferred-lifetime": 600,
                "valid-lifetime": 1200,
                "host-reservation-identifiers": ["duid"],
                "subnet6": [
                    {
                        "id": 1,
                        "subnet": "2001:db8:77::/64",
                        "interface": "customers",
                        "pools": [{"pool": "2001:db8:77::100 - 2001:db8:77::1ff"}],
                        "pd-pools": [{"prefix": BLOCKS.split("/")[0], "prefix-len": 48, "delegated-len": 56}],
                        # a DUID made from the MAC (RFC 8415, section 11.4)
                        "reservations": [{"duid": f"00:03:00:01:{WAN_MAC}", "prefixes": [BLOCK]}],
                    }
                ],
            }
        },
        indent=2,
    ),
    "/etc/radvd.conf": """interface customers {
  AdvSendAdvert on;
  AdvManagedFlag on;
  AdvOtherConfigFlag on;
  MaxRtrAdvInterval 30;
  prefix 2001:db8:77::/64 { AdvAutonomous off; };
};
""",
    "/etc/sysctl.d/60-lab.conf": "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n",
    "/etc/nftables.conf": """#!/usr/sbin/nft -f
flush ruleset
table inet lab {
  chain uplink {
    type filter hook output priority filter;
    # never act as a DHCP server or a router on the real network
    oifname "uplink" udp sport { 67, 547 } drop
    oifname "uplink" icmpv6 type { nd-router-advert } drop
  }
  chain forward {
    type filter hook forward priority filter;
    # real internet only: the lab must not reach devices at home
    oifname "uplink" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } drop
    oifname "uplink" meta nfproto ipv6 drop
    iifname "uplink" ct state new drop
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "uplink" meta nfproto ipv4 masquerade
  }
}
""",
    # Debian's ifupdown2 does not make "network is online" wait for it, so services start before their cards are up
    "/etc/systemd/system/networking.service.d/lab.conf": "[Unit]\nBefore=network-online.target\n",
    # two made-up internet servers, and the way to whatever IPv6 block the customer has
    "/etc/systemd/system/lab.service": f"""[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/sysctl -p /etc/sysctl.d/60-lab.conf
ExecStart=/usr/sbin/ip address replace 198.51.100.1/32 dev lo
ExecStart=/usr/sbin/ip address replace 2001:db8:ffff::1/128 dev lo
ExecStart=/usr/sbin/ip route replace {BLOCKS} via {link_local(WAN_MAC)} dev customers
[Install]
WantedBy=multi-user.target
""",
}

UPGRADE = (  # the files that the lab changed stay as they are, and nothing asks
    "export DEBIAN_FRONTEND=noninteractive; apt-get -q update && "
    "apt-get -qy -o Dpkg::Options::=--force-confold full-upgrade"
)
WAIT = "for i in $(seq 60); do getent hosts deb.debian.org >/dev/null && exit 0; sleep 1; done; exit 1"


def networks(host):
    """Made with ip(8) and written nowhere, so the host's own network settings stay as they are."""
    made = []
    for name, options in ((WAN, ()), (INSIDE, ("vlan_filtering", "1")), (SYNC, ())):
        made.append(Step(host, f"network {name}", ("ip", "link", "add", name, "type", "bridge", *options)))
        # no address on the host, not even an automatic one: the lab must not reach the host
        made.append(
            Step(host, f"network {name}: no address", ("sysctl", "-qw", f"net.ipv6.conf.{name}.disable_ipv6=1"))
        )
        made.append(Step(host, f"network {name}: on", ("ip", "link", "set", name, "up")))
    return made


def container(host, chosen, number, name, *cards, dns=None):
    return [
        Step(
            host,
            f"{name}: create",
            (
                *("pct", "create", str(number), chosen, "--hostname", name, "--tags", "routemox-lab"),
                *("--ostype", "debian", "--unprivileged", "1", "--features", "nesting=1", "--onboot", "0"),
                *("--cores", "1", "--memory", "512", "--swap", "0", "--rootfs", f"{names.mine()['storage']}:4"),
                *(("--nameserver", dns) if dns else ()),
                *(word for i, card in enumerate(cards) for word in (f"--net{i}", card)),
            ),
        ),
        Step(host, f"{name}: start", ("pct", "start", str(number))),
    ]


def inside(host, number, title, *command, stdin=None):
    return Step(host, title, ("pct", "exec", str(number), "--", *command), stdin)


def tar(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for path, text in files.items():
            info = tarfile.TarInfo(path.lstrip("/"))
            info.size, info.mode = len(text.encode()), 0o644
            archive.addfile(info, io.BytesIO(text.encode()))
    return data.getvalue()


PROVIDER_SERVICES = ("nftables", "lab", "radvd", "kea-dhcp4-server", "kea-dhcp6-server")


def provider_settings(host):
    return inside(host, PROVIDER, "rmx-provider: settings", "tar", "-xf", "-", "-C", "/", stdin=tar(PROVIDER_FILES))


def provider(host, chosen):
    install = (
        "printf '#!/bin/sh\\nexit 101\\n' >/usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; "
        f"{UPGRADE} && apt-get -qy install --no-install-recommends "
        "kea-dhcp4-server kea-dhcp6-server radvd nftables tcpdump iperf3 && rm -f /usr/sbin/policy-rc.d"
    )
    return [
        *container(
            *(host, chosen, PROVIDER, "rmx-provider"),
            f"name=uplink,bridge={names.mine()['bridge']},ip=dhcp,type=veth",
            f"name=customers,bridge={WAN},ip=203.0.113.1/24,ip6=2001:db8:77::1/64,type=veth",
        ),
        inside(host, PROVIDER, "rmx-provider: wait for the internet", "sh", "-c", WAIT),
        inside(host, PROVIDER, "rmx-provider: packages", "sh", "-c", install),
        provider_settings(host),
        inside(host, PROVIDER, "rmx-provider: services", "systemctl", "enable", *PROVIDER_SERVICES),
        Step(host, "rmx-provider: restart", ("pct", "reboot", str(PROVIDER), "--timeout", "60")),
    ]


def up(host, chosen, here):
    """here: the templates that are on this host already"""
    storage, name = chosen.split(":vztmpl/")
    return [
        *([] if chosen in here else [Step(host, "Debian 13 template", ("pveam", "download", storage, name))]),
        *networks(host),
        *provider(host, chosen),
        *container(
            host,
            chosen,
            HOME,
            "rmx-home",
            f"name=eth0,bridge={INSIDE},ip=dhcp,ip6=auto,type=veth",
            dns=names.HOME_GATEWAY,
        ),
        *container(
            host,
            chosen,
            GUEST,
            "rmx-guest",
            f"name=eth0,bridge={INSIDE},tag={names.GUEST_VLAN},ip=dhcp,ip6=auto,type=veth",
            dns=names.GUEST_GATEWAY,
        ),
    ]


def update(host):
    """Router b first, then router a, so one of them is always there."""
    answers = from_json(json.dumps(names.answers(2, names.mine())))
    out = []
    for router, number in reversed(ROUTERS.items()):
        out += [
            inside(host, number, f"{router}: copy", "tar", "-xf", "-", "-C", "/", stdin=bundle(answers)),
            inside(host, number, f"{router}: set up", names.COMMAND, "setup", "--router", router),
            Step(host, f"{router}: restart", ("pct", "reboot", str(number), "--timeout", "60")),
        ]
    return out


def down(host, guests):
    """Only containers with one of these numbers and a name or tag of ours."""
    out = []
    ours = {
        PROVIDER: "rmx-provider",
        **{number: f"routemox-{router}" for router, number in ROUTERS.items()},
        HOME: "rmx-home",
        GUEST: "rmx-guest",
    }
    for g in guests:
        if g["node"] == host and ours.get(g["id"]) == g["name"]:
            out.append(Step(host, f"{g['name']}: remove", ("pct", "destroy", str(g["id"]), "--force", "1")))
    return out + [Step(host, f"network {n}: remove", ("ip", "link", "delete", n)) for n in (WAN, INSIDE, SYNC)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=("up", "networks", "update", "down"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    hosts = Hosts()
    facts = hosts.facts[hosts.here]
    if args.command == "up":
        chosen = template(facts) or sys.exit("There is no Debian 13 template. Run: pveam update")
        steps = up(hosts.here, chosen, facts["templates"]["here"])
        used = {g["id"] for g in facts["guests"]} & {PROVIDER, HOME, GUEST}
        if used:
            sys.exit(f"Already used: {sorted(used)}")
    elif args.command == "update":
        steps = update(hosts.here)
    else:
        steps = networks(hosts.here) if args.command == "networks" else down(hosts.here, facts["guests"])
    if args.dry_run:
        list_commands(steps)
        return 0
    return 0 if carry_out(steps, hosts) else 1


if __name__ == "__main__":
    sys.exit(main())
