"""Turn the settings into every configuration file one router needs.

Nothing here reads or changes the machine it runs on: the result is a dictionary of paths and contents.
"""

from routemox.generate import dhcp, dns, failover, firewall, network, services, tailscale, wireguard

PARTS = (network, firewall, failover, dhcp, dns, services, tailscale, wireguard)


def files(settings, router):
    """{absolute path: contents} for router "a" or "b".

    A router on its own gets the same addresses, virtual MACs and lease numbers as one in a pair, so devices notice
    nothing when the second router is added."""
    if router not in settings.routers:
        raise ValueError(router)
    result = {}
    for part in PARTS:
        for path, text in part.files(settings, router).items():
            if path in result:
                raise ValueError(path)
            result[path] = text
    return result
