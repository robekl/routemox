"""Is the internet there, how quick is it, and does the modem answer?"""

import os
import socket
import time
from collections import deque

WAN = "wan"
REPLY_SECONDS = 6  # the internet counts as there when anything was answered this recently


def checksum(data):
    """The internet checksum (RFC 1071)."""
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data) - len(data) % 2, 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def echo(number, sequence):
    """An ICMP echo request (RFC 792)."""
    head = b"\x08\0" + b"\0\0" + number.to_bytes(2, "big") + sequence.to_bytes(2, "big")
    return head[:2] + checksum(head).to_bytes(2, "big") + head[4:]


def answered(packet, number):
    """The sequence number if this IPv4 packet is the reply to one of our requests, else None."""
    icmp = packet[(packet[0] & 15) * 4 :]
    if len(icmp) >= 8 and icmp[0] == 0 and icmp[4:6] == number.to_bytes(2, "big"):
        return int.from_bytes(icmp[6:8], "big")
    return None


class Pings:
    """One request a second, to each address in turn. Keeps the last 5 minutes: (when, seconds taken or None)."""

    def __init__(self, targets):
        self.targets = targets
        self.number = os.getpid() & 0xFFFF
        self.sequence = 0
        self.waiting = {}
        self.history = deque(maxlen=300)
        self.last_answer = None
        self.socket = None

    def open(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        # through the internet side only: an idle router would otherwise reach it through the active one
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, WAN.encode())
        s.setblocking(False)
        self.socket = s

    def collect(self, now):
        while True:
            try:
                packet = self.socket.recv(200)
            except OSError:
                break
            sent = self.waiting.pop(answered(packet, self.number), None)
            if sent is not None:
                self.last_answer = now
                self.history.append((sent[0], now - sent[1]))
        for sequence, (when, clock) in list(self.waiting.items()):
            if now - clock > 2:
                del self.waiting[sequence]
                self.history.append((when, None))

    def tick(self):
        """Collect answers for a moment after sending, so the time taken is right."""
        self.sequence = (self.sequence + 1) & 0xFFFF
        target = self.targets[self.sequence % len(self.targets)]
        self.waiting[self.sequence] = (time.time(), time.monotonic())
        try:
            self.socket.sendto(echo(self.number, self.sequence), (target, 0))
        except OSError:
            pass  # no way out: counts as lost
        until = time.monotonic() + 0.3
        while time.monotonic() < until:
            self.collect(time.monotonic())
            if self.sequence not in self.waiting:
                break
            time.sleep(0.005)

    def there(self):
        return self.last_answer is not None and time.monotonic() - self.last_answer < REPLY_SECONDS


def arp_question(mac, address):
    """Who has this address? The sender is 0.0.0.0, so it needs no address of its own (RFC 5227, section 1.1)."""
    head = b"\xff" * 6 + mac + b"\x08\x06" + b"\0\1\x08\0\6\4\0\1"
    return head + mac + bytes(4) + bytes(6) + socket.inet_aton(address)


def arp_answer(frame, addresses):
    known = {socket.inet_aton(a) for a in addresses}
    return frame[12:14] == b"\x08\x06" and frame[20:22] == b"\0\2" and frame[28:32] in known


def modem_answers(addresses, seconds=0.5):
    """Does the modem, or the provider's router, answer on the cable? This works without an internet address."""
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
            s.bind((WAN, 0))
            for address in addresses:
                s.send(arp_question(s.getsockname()[4], address))
            until = time.monotonic() + seconds
            while (left := until - time.monotonic()) > 0:
                s.settimeout(left)
                if arp_answer(s.recv(128), addresses):
                    return True
    except OSError:  # includes a timeout, and a cable that is out
        pass
    return False
