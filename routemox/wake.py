"""Wake a computer that is asleep or off: Wake-on-LAN.

Its network card waits for a "magic packet", as AMD called it: six bytes ff and then its own MAC address sixteen times.
A switch no longer knows where a sleeping device is, so the packet goes to everyone in the device's network. If nobody
knows which one that is, it goes into every network. All other devices ignore it.
"""

import contextlib
import socket

PORT = 9  # "discard": whoever is awake throws it away
TIMES = 3  # a packet can get lost, and nobody answers


def packet(mac):
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def wake(site, mac, network=None, make=socket.socket):
    """network: where the device is, or None. Returns the names of the networks into which it was sent."""
    sent = []
    for n in [site.networks[network]] if network in site.networks else site.networks.values():
        with contextlib.suppress(OSError), make(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # otherwise it would go out where the router's own packets go, which is one network only
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, n.interface.encode())
            for _ in range(TIMES):
                s.sendto(packet(mac), ("255.255.255.255", PORT))
            sent.append(n.name)
    return sent
