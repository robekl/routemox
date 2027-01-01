"""Try port forwards, automatic port mapping, shaping, time and email with real traffic. About 60 s.

  python3 -B lab/services.py          on the Proxmox host. OTHER=HOST before it if router b is on another host

It changes the lab's settings, checks each service from the pretend internet or from a device inside, and
goes back to the settings it found. Each line starts with OK or FAILED.
"""

import json
import subprocess
import sys
import threading
import time

from drill import pct
from names import ACTIVE, COMMAND, GUEST, GUEST_GATEWAY, HOME, HOME_GATEWAY, PROVIDER, ROUTERS

import lab

OUTSIDE = "198.51.100.1"  # the provider's own server
CA = "/etc/ssl/certs/ca-certificates.crt"
failed = False

SERVER = """
import socket, sys, threading
s = socket.create_server(("0.0.0.0", int(sys.argv[1])))
s.settimeout(float(sys.argv[2]))
while True:
    c, a = s.accept()
    c.sendall(f"{sys.argv[3]} {a[0]}".encode()); c.close()
"""
FETCH = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), 3) as c: print(c.recv(100).decode())
except OSError as e: print("ERROR", type(e).__name__)
"""
# NAT-PMP: map TCP port argv[2] for 120 seconds (RFC 6886, section 3.3). Prints the result code and the outside port.
MAP = """
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(struct.pack("!BBHHHI", 0, 2, 0, int(sys.argv[2]), int(sys.argv[2]), 120), (sys.argv[1], 5351))
try:
    a = s.recv(50); print(struct.unpack("!H", a[2:4])[0], struct.unpack("!H", a[10:12])[0] if len(a) >= 12 else "")
except OSError as e: print("ERROR", type(e).__name__)
"""
# The same for argv[3] seconds, with PCP if there is an argv[4] (RFC 6887, section 11.1): for how long it got the port
LONGER = """
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect((sys.argv[1], 5351))
port, seconds = int(sys.argv[2]), int(sys.argv[3])
if sys.argv[4:]:
    me = bytes(10) + b"\\xff\\xff" + socket.inet_aton(s.getsockname()[0])
    s.send(struct.pack("!BBHI", 2, 1, 0, seconds) + me + bytes(12) + struct.pack("!B3xHH", 6, port, port) + bytes(16))
else:
    for asked in (120, seconds):  # the second one belongs to a known connection
        s.send(struct.pack("!BBHHHI", 0, 2, 0, port, port, asked))
        if asked == 120: s.recv(100)
try:
    a = s.recv(100); print(struct.unpack("!I", a[4:8] if a[0] == 2 else a[12:16])[0])
except OSError as e: print("ERROR", type(e).__name__)
"""
# Three places outside. Each tells whoever writes to it from which port that came. A fourth, to which nobody has
# written, then writes there too.
PLACES = (("198.51.100.1", 7021), ("203.0.113.1", 7022), ("198.51.100.1", 7024))
MEET = """
import json, selectors, socket, sys, time
pick, end = selectors.DefaultSelector(), time.time() + float(sys.argv[1])
def at(address, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((address, port)); return s
stranger = at("198.51.100.1", 7023)
for address, port in json.loads(sys.argv[2]):
    pick.register(at(address, port), selectors.EVENT_READ)
while time.time() < end:
    for key, _ in pick.select(1):
        _, sender = key.fileobj.recvfrom(100)
        key.fileobj.sendto(f"port {sender[1]}".encode(), sender); stranger.sendto(b"stranger", sender)
"""
# From one port to several of them, one after the other: [the outside port that each saw], and if the stranger came
ASK = """
import json, socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("", int(sys.argv[1]))); s.settimeout(0.3)
found, stranger = [], False
for to in json.loads(sys.argv[2]):
    s.sendto(b"x", tuple(to)); found.append(None); end = time.time() + 1
    while time.time() < end:
        try: data, sender = s.recvfrom(100)
        except TimeoutError: continue
        if data == b"stranger": stranger = True
        elif sender == tuple(to): found[-1] = int(data.split()[1])
print(json.dumps([found, stranger]))
"""
# SNTP (RFC 5905): stratum, and how far the answer is from this clock in seconds
TIME = """
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
before = time.time(); s.sendto(b"\\x23" + bytes(47), (sys.argv[1], 123)); a = s.recv(100); after = time.time()
seconds, part = struct.unpack("!II", a[40:48])
print(a[1], round(seconds - 2208988800 + part / 2**32 - (before + after) / 2, 4))
"""
FLOOD = """
import socket, sys, time
s = socket.create_server(("0.0.0.0", 7010)); s.settimeout(40)
for way in ("down", "up"):
    c, _ = s.accept(); end = time.time() + 6
    try:
        while time.time() < end:
            c.sendall(bytes(65536)) if way == "down" else c.recv(65536) or (_ for _ in ()).throw(OSError)
    except OSError: pass
    c.close()
"""
SPEED = """
import socket, sys, time
for way in ("down", "up"):
    c = socket.create_connection((sys.argv[1], 7010), 5); n = 0; start = time.time(); mark = None
    try:
        while time.time() - start < 5.5:
            got = len(c.recv(65536)) if way == "down" else c.send(bytes(16384))
            if not got: break
            if time.time() - start > 1.5:
                mark = mark or time.time(); n += got
    except OSError: pass
    print(way, round(n * 8 / (time.time() - mark) / 1e6, 1)); c.close(); time.sleep(0.5)
"""
# A mail provider: STARTTLS, then a login, then one message, which it prints.
MAIL = """
import base64, socket, ssl
s = socket.create_server(("0.0.0.0", 587)); s.settimeout(45)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain("/root/mail.crt", "/root/mail.key")
while True:
    c, _ = s.accept(); f = c.makefile("rwb", 0); tls = login = False
    def say(t): f.write(t.encode() + b"\\r\\n")
    say("220 lab")
    while line := f.readline().decode().strip():
        word = line.split()[0].upper()
        if word == "EHLO": say("250-lab"); say("250 AUTH PLAIN" if tls else "250 STARTTLS")
        elif word == "STARTTLS":
            say("220 go"); c = context.wrap_socket(c, server_side=True); f = c.makefile("rwb", 0); tls = True
        elif word == "AUTH":
            login = base64.b64decode(line.split()[2]).split(b"\\0")[1:] == [b"lab", b"lab secret"]
            say("235 ok" if login else "535 no")
        elif word == "DATA":
            say("354 go"); body = b""
            while not body.endswith(b"\\r\\n.\\r\\n"): body += f.readline()
            say("250 ok")
            print("TLS" if tls else "PLAIN", "LOGIN" if login else "NOBODY", b"lab-message" in body, flush=True)
        elif word == "QUIT": say("221 bye"); break
        else: say("250 ok")
"""
SEND = """
import smtplib, sys
try:
    with smtplib.SMTP(sys.argv[1], 25, timeout=5) as m:
        m.sendmail("a@example.com", "b@example.com", "Subject: x\\n\\nlab-message"); print("TAKEN")
except OSError as e: print("ERROR", type(e).__name__)
"""


def inside(container, *command, stdin=None):
    done = subprocess.run(pct("exec", container, *command), input=stdin, capture_output=True, text=True, check=False)
    return (done.stdout + done.stderr).strip()


def python(container, code, *words):
    return inside(container, "python3", "-c", code, *map(str, words))


def in_background(container, code, *words):
    command = pct("exec", container, "python3", "-c", code, *map(str, words))
    return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def say(ok, what):
    global failed
    failed |= not ok
    print(f"{'OK' if ok else 'FAILED'} {what}", flush=True)


def certificates():
    """A certificate for the pretend mail provider, which the lab's routers trust until the end of this script."""
    script = """cd /root
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=mail.home.arpa \
  -addext subjectAltName=DNS:mail.home.arpa -keyout mail.key -out mail.crt 2>/dev/null; cat mail.crt"""
    pem = inside(PROVIDER, "sh", "-c", script)
    for r in ROUTERS.values():
        inside(r, "sh", "-c", f"cp {CA} /root/ca.before; cat >>{CA}", stdin=f"\n{pem}\n")


def tidy():
    for r in ROUTERS.values():
        inside(r, "sh", "-c", f"[ -f /root/ca.before ] && cat /root/ca.before >{CA} && rm /root/ca.before")
    inside(PROVIDER, "rm", "-f", "/root/mail.key", "/root/mail.crt")


def change(router, new):
    """Settings and the mail login, as the web page's service would do it."""
    code = f"""
import base64, json, sys
sys.path.insert(0, "/opt/routemox")
from routemox import change, settings
c = change.Changes({next(n for n, ct in ROUTERS.items() if ct == router)!r})
raw = json.load(sys.stdin)
login = base64.b64encode(b"[mail.home.arpa]:587 lab:lab secret\\n").decode()
try:
    e = c.propose({{**settings.read(c.text()), **raw}}, "lab", label="Services", files={{change.EMAIL_LOGIN: login}})
    c.confirm(); print("KEPT", e.number)
except change.Refused as error: print(error)
except settings.SettingsError as error: print(error)
"""
    return inside(router, "python3", "-c", code, stdin=json.dumps(new))


def pings_home():
    """Does the pretend internet reach the device at home with ping over IPv6?"""
    start = lab.BLOCKS.split("::")[0]
    shown = inside(HOME, "ip", "-6", "-o", "address", "show", "dev", "eth0", "scope", "global").split()
    address = next(a.split("/")[0] for a in shown if a.startswith(start))
    return " 0% packet loss" in inside(PROVIDER, "ping", "-6", "-n", "-c", "3", "-i", "0.3", "-W", "2", address)


def translation():
    """What docs/faq.md says about the NAT type"""
    one, two, three = PLACES
    meet = in_background(PROVIDER, MEET, 20, json.dumps(PLACES))
    time.sleep(1)

    def seen(device, port, *places):
        return json.loads(python(device, ASK, port, json.dumps(places)))

    ports, stranger = seen(HOME, 40123, one, two)
    say(ports == [40123, 40123], f"NAT: a device keeps its port, for every destination the same: {ports}")
    say(not stranger, "NAT: only those that it wrote to can answer, not another port of the same host")
    first, second = seen(GUEST, 40123, three, one)[0]
    say(first == 40123 and second not in (None, 40123), f"NAT: a second device with the same port: {first}, {second}")
    meet.terminate()


def main():
    translation()
    active = next(
        r for r in ROUTERS.values() if json.loads(inside(r, "cat", "/run/routemox/status.json"))["role"] == ACTIVE
    )
    before = inside(active, COMMAND, "history").splitlines()[-1].split()[0]
    mac = inside(HOME, "cat", "/sys/class/net/eth0/address")
    now = json.loads(inside(active, COMMAND, "settings"))
    home, guest = (inside(c, "sh", "-c", "ip -4 -o a show eth0").split()[3].split("/")[0] for c in (HOME, GUEST))
    networks = {**now["networks"], "home": {**now["networks"]["home"], "email": True}}
    certificates()
    shaping = {"enabled": True, "download_kbit": 50000, "upload_kbit": 10000}
    say(not pings_home(), "the internet does not reach a device with ping over IPv6")
    connection = {**now["connections"]["main"], "shaping": shaping}
    connection["ipv6"] = {**connection.get("ipv6", {}), "ping_devices": True}
    said = change(
        active,
        {
            "connections": {"main": connection},
            "networks": networks,
            "reservations": [{"name": "box", "mac": mac, "address": home}],
            "port_forwards": [{"name": "web", "port": 8080, "to": "box", "to_port": 80}],
            "port_mapping": {"enabled": True, "devices": ["box"]},
            "dns": {"names": [{"name": "mail", "address": OUTSIDE}]},
            "email": {"enabled": True, "provider": "mail.home.arpa:587"},
        },
    )
    say(said.startswith("KEPT"), f"every service is switched on: {said}")
    if failed:
        return
    say(pings_home(), "now it does")
    # The pretend provider uses addresses set aside for examples (RFC 5737). miniupnpd rightly takes those for ones that
    # nobody can reach, so it is told to go on here.
    allow = "echo ext_allow_private_ipv4=yes >>/etc/routemox/miniupnpd.conf && systemctl restart miniupnpd"
    inside(active, "sh", "-c", allow)
    outside = inside(active, "sh", "-c", "ip -4 -o a show wan").split()[3].split("/")[0]
    servers = [in_background(HOME, SERVER, port, 25, name) for port, name in ((80, "forwarded"), (6000, "mapped"))]
    mail = in_background(PROVIDER, MAIL)
    time.sleep(1.5)

    def forwards():
        say(python(PROVIDER, FETCH, outside, 8080).startswith("forwarded 203.0.113.1"), "port 8080 reaches the device")
        say("ERROR" in python(PROVIDER, FETCH, outside, 6000), "port 6000 is closed")
        code, port = (python(HOME, MAP, HOME_GATEWAY, 6000).split() + [""])[:2]
        say(code == "0", f"the listed device may open a port: result {code}, port {port}")
        say(python(PROVIDER, FETCH, outside, 6000).startswith("mapped"), "port 6000 is open now")
        got = python(HOME, LONGER, HOME_GATEWAY, 6002, 86400)
        say("ERROR" in got, f"NAT-PMP gets no port for a day: {got}")
        got = python(HOME, LONGER, HOME_GATEWAY, 6003, 86400, "pcp")
        say(got == "7200", f"PCP asks for a day and gets {got} seconds")
        answer = python(GUEST, MAP, GUEST_GATEWAY, 6001).split()  # 0: mapped, to whatever port
        say(bool(answer) and answer[0] != "0", f"a device that is not listed may not: {answer}")

    def clock():
        for _ in range(15):
            stratum, off = (python(HOME, TIME, HOME_GATEWAY).split() + ["99"])[:2]
            if stratum.isdigit() and 0 < int(stratum) < 16:
                break
            time.sleep(1)
        say(
            stratum.isdigit() and 0 < int(stratum) < 16 and abs(float(off)) < 0.1,
            f"time: stratum {stratum}, {off} s off",
        )

    def letters():
        say(python(HOME, SEND, HOME_GATEWAY) == "TAKEN", "the router takes mail from a device")
        say("ERROR" in python(GUEST, SEND, GUEST_GATEWAY), "but not from the guest network")
        line = mail.stdout.readline().strip()
        say(line == "TLS LOGIN True", f"the provider got it, encrypted and with the login: {line}")

    finished = []
    parts = [threading.Thread(target=lambda t=t: finished.append(t())) for t in (forwards, clock, letters)]
    for t in parts:
        t.start()
    for t in parts:
        t.join(40)
    say(len(finished) == len(parts), "all of these checks came to their end")
    flood = in_background(PROVIDER, FLOOD)
    time.sleep(1)
    speeds = dict(line.split() for line in python(HOME, SPEED, OUTSIDE).splitlines() if line.count(" ") == 1)
    for way, limit in (("down", 50), ("up", 10)):
        got = float(speeds.get(way, 0))
        say(0.8 * limit <= got <= limit, f"shaping {way}: {got} of {limit} Mbit/s")
    for p in (*servers, mail, flood):
        p.terminate()
    said = inside(active, COMMAND, "back", before)
    inside(active, COMMAND, "confirm")
    say(said.startswith("WAITING"), "back to the settings from before")


if __name__ == "__main__":
    try:
        main()
    finally:
        tidy()
    sys.exit(1 if failed else 0)
