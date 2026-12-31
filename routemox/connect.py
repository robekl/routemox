"""A TCP connection to a server with several addresses, although some of them may lead nowhere.

If IPv6 is there and broken, Python's own way waits for each IPv6 address in turn, and a server can have six of them:
measured, a request then took 6 seconds (December 2026). This one begins with the next address after a moment, IPv6 and
IPv4 in turn, and takes the first that answers (RFC 8305, "Happy Eyeballs").
"""

import errno
import itertools
import os
import selectors
import socket
import time

NEXT_SECONDS = 0.25  # "Connection Attempt Delay" (RFC 8305, section 5)


def in_turn(found):
    """The addresses, one of each kind in turn. The system's order says which kind comes first."""
    kinds = {}
    for one in found:
        kinds.setdefault(one[0], []).append(one)
    return [one for row in itertools.zip_longest(*kinds.values()) for one in row if one]


def begin(family, kind, protocol, where):
    """A connection on its way."""
    s = socket.socket(family, kind, protocol)
    s.setblocking(False)
    code = s.connect_ex(where)
    if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
        s.close()
        raise OSError(code, os.strerror(code))
    return s


def connect(address, timeout=None, source_address=None, *, begin=begin):
    """Like `socket.create_connection`. source_address: not used here, but http.client gives it."""
    end = time.monotonic() + (timeout or 60)
    waiting = in_turn(socket.getaddrinfo(*address, type=socket.SOCK_STREAM))
    error, going = OSError("no address"), set()
    with selectors.DefaultSelector() as look:
        try:
            while waiting or going:
                if waiting:
                    family, kind, protocol, _, where = waiting.pop(0)
                    try:
                        s = begin(family, kind, protocol, where)
                    except OSError as wrong:  # no way there, or this system has no IPv6
                        error = wrong
                        continue
                    going.add(s)
                    look.register(s, selectors.EVENT_WRITE)
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError("timed out")
                for key, _ in look.select(min(NEXT_SECONDS, left) if waiting else left):
                    s = key.fileobj
                    look.unregister(s)
                    going.discard(s)
                    code = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if not code:
                        s.settimeout(timeout)
                        return s
                    s.close()
                    error = OSError(code, os.strerror(code))
            raise error
        finally:
            for s in going:
                s.close()


def handler():
    """For `urllib.request.build_opener`. Made only when it is needed: what it imports takes several megabytes."""
    import http.client
    import urllib.request

    class Connection(http.client.HTTPSConnection):
        def __init__(self, *args, **more):
            super().__init__(*args, **more)
            self._create_connection = connect  # http.client has no other way in (Python 3.13)

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, request):
            return self.do_open(Connection, request, context=self._context)

    return Handler
