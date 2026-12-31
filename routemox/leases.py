"""Which devices are there, from what the DHCP server knows."""


def valid(site, leases, now):
    """Every lease that counts, as a device. A device that was in two networks has two for a while. seen: when it last
    asked for its address."""
    networks = {n.vlan or 4095: n.name for n in site.networks.values()}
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
