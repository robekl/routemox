"""The two programs behind the web page run only while someone uses it, because each takes more memory than most others.
The one that answers monitoring systems and the one that looks up connections do the same.

systemd holds their sockets and starts them with the first request (systemd.socket(5)). Without requests for a while,
they end by themselves. A request that comes at that moment waits in the socket, and starts the program again.

This file imports nothing of the rest, or the web program would need the memory for that too."""

import os
import socket
import sys
import time

WEB_SOCKET = "/run/routemox-web/web.sock"
CONTROL_SOCKET = "/run/routemox/control.sock"
MONITOR_SOCKET = "/run/routemox-monitor/monitor.sock"
CONNECTION_SOCKET = "/run/routemox-connection/ask.sock"
IDLE_SECONDS = 600
PAGE_SECONDS = 15  # both may have to start first
FIRST = 3  # the number of the first socket that systemd passes on (sd_listen_fds(3))


def given_socket():
    """The one that systemd opened for this program."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("This is started by systemd, with a socket")
    os.set_inheritable(FIRST, False)  # not for the commands that this program runs
    return socket.socket(fileno=FIRST)


def page_answers():
    """Does the web page answer? That needs both programs, and starts them if they do not run."""
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(PAGE_SECONDS)
            s.connect(WEB_SOCKET)
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return s.recv(64).split(b" ")[1:2] == [b"200"]
    except OSError:
        return False


class Quiet:
    """How long was there nothing to do?"""

    def __init__(self, seconds=IDLE_SECONDS, clock=time.monotonic):
        self.seconds, self.clock = seconds, clock
        self.busy()

    def busy(self):
        self.since = self.clock()

    def over(self):
        return self.clock() - self.since >= self.seconds


def answer_each(opened, answer, quiet=None):
    """One request after the other, for programs whose answers take only a moment. Whatever is wrong with one, the next
    one is answered."""
    quiet = quiet or Quiet()
    opened.settimeout(min(5, quiet.seconds))
    while not quiet.over():
        try:
            connection, _ = opened.accept()
        except TimeoutError:
            continue
        with connection:
            try:
                answer(connection)
            except OSError:
                pass  # who asked gave up
            except Exception as error:  # noqa: BLE001
                print(f"{type(error).__name__} {error}", file=sys.stderr, flush=True)
        quiet.busy()
