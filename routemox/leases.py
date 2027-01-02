"""Which devices are there, from what the DHCP server knows, and what it is told about those from before it."""

import collections
import ipaddress

from routemox.generate.dhcp import UNTAGGED_ID


def valid(site, leases, now):
    """Every lease that counts, as a device. A device that was in two networks has two for a while. seen: when it last
    asked for its address."""
    networks = {n.vlan or UNTAGGED_ID: n.name for n in site.networks.values()}
    return [
        {
            "mac": lease["hw-address"].lower(),
            "client_id": lease.get("client-id", "").lower(),
            "address": lease["ip-address"],
            "name": lease.get("hostname", "").split(".")[0],
            "network": networks.get(lease["subnet-id"]),
            "seen": lease["cltt"],
            "until": lease["cltt"] + lease["valid-lft"],
            "reserved": None,
        }
        for lease in leases
        if lease.get("state", 0) == 0 and lease["cltt"] + lease["valid-lft"] > now
    ]


def owner(site, device):
    """The reservation that this device has, or None. The one of its own network counts first, then one by MAC address,
    as in the DHCP server. In another network, a client ID says nothing: any guest can send one."""
    fits = [
        r
        for r in site.reservations
        if r.mac == device["mac"] or (r.client_id == device["client_id"] and r.network == device["network"])
    ]
    return min(fits, key=lambda r: (r.network != device["network"], r.mac is None), default=None)


def devices(site, leases, now):
    """Leases and reservations in one list, with each device once, where it was seen last. One MAC address can have
    several reservations by client ID, such as two systems on one computer."""
    found = {}
    for d in sorted(valid(site, leases, now), key=lambda d: d["seen"]):
        r = owner(site, d)
        found[d["mac"], r and r.name] = {**d, **about(r)}
    result = list(found.values())
    for r in site.reservations:
        if r.name not in (d["reserved"] for d in result):
            place = {"address": r.address and str(r.address), "name": r.name, "network": r.network}
            result.append({"mac": r.mac, "client_id": r.client_id, **place, "seen": None, "until": None, **about(r)})
    return result


def about(r):
    return {"reserved": r and r.name, "wanted": r and r.address and str(r.address), "note": r.note if r else ""}


# ---- when Routemox takes the place of another router


# Devices do not notice the change. They renew after half of the time that the existing router gave them, which can be a
# week and more. From then on, the usual time counts
KEEP_SECONDS = 7 * 86400
FEW = 4  # addresses of one device. Somebody who answers for more than these answers for others (proxy ARP)
DECLINED = 1  # Kea's state for an address that somebody uses whom it does not know


def to_keep(site, found):
    """({address: a lease for the device that has it}, {address: one that only holds it}, how many were left out because
    one device answers for all of them), as Kea's lease4-update takes them. found: [(MAC address, address)]

    Kea refuses an address that it does not know, and the device then gets another one. It could also give an address
    that is in use to somebody else: a device that answers no ping looks as if it were not there."""
    answers = collections.Counter(mac for mac, _ in found)  # everything counts, also what nobody gets a lease for
    fixed = {str(r.address) for r in site.reservations if r.address}
    own, held, left_out = {}, {}, 0
    for mac, text in found:
        address = ipaddress.ip_address(text)
        n = next((n for n in site.networks.values() if address in n.subnet), None)
        if n is None or not n.pool[0] <= address <= n.pool[1] or text in fixed:
            continue
        lease = {
            "ip-address": text,
            "subnet-id": n.vlan or UNTAGGED_ID,
            "valid-lft": KEEP_SECONDS,
            "force-create": True,
        }
        if answers[mac] > FEW:
            left_out += 1
        elif answers[mac] > 1:
            # Nobody knows which one is its own: a media player answers for a sleeping computer, for example. Kea would
            # give the device any of them. So nobody gets these
            held[text] = {**lease, "hw-address": made_up(address), "state": DECLINED}
        elif not any(r.mac == mac and r.network == n.name and r.address for r in site.reservations):
            own[text] = {**lease, "hw-address": mac}  # unless it is to get the reserved one
    return own, held, left_out


def made_up(address):
    """A MAC address that no device has, for an address that is only held"""
    return f"02:00:{address.packed.hex(':')}"


def keep(site, found, kea):
    """What became of it, for whoever connects the routers. kea: asks the DHCP server. Older leases count less: the
    routers may have been connected before, and the old one again since then."""
    own, held, left_out = to_keep(site, found)
    good, bad = 0, 0
    for address, lease in (own | held).items():
        done = kea("lease4-update", **lease)["result"] == 0
        good += done and address in own
        bad += not done
    said = f"{good} devices keep their address"
    said += f". The DHCP server refused {bad} addresses" if bad else ""
    return said + (f". {left_out} addresses were left out: one device answers for all of them" if left_out else "")
