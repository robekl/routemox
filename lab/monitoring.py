"""What Prometheus, Home Assistant and scripts can read, and who can. About 1 minute.

  python3 -B lab/monitoring.py              OTHER=HOST before it if router b is on another host
  python3 -B lab/monitoring.py prometheus   also with Prometheus itself, which it installs on the device at home

Run on the Proxmox host. It makes an account and two keys only for this, and removes them. Each line starts with OK or
FAILED.
"""

import json
import re
import secrets
import sys
import time

import changes
from changes import inside, say, state, until
from names import ACTIVE, COMMAND, GUEST, GUEST_GATEWAY, HOME, HOME_GATEWAY, HOME_NET, ROUTERS

NAME, UNIT = "lab-monitoring", "routemox-monitor"
MOST_MB = 20  # the page's two programs take about 30
# Runs on a device. Each request is [address, headers, body or None], each answer [code, headers, text]
CLIENT = """
import http.cookiejar, json, ssl, sys, urllib.error, urllib.request
trust = ssl.create_default_context()
trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE
cookies = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
browser = urllib.request.build_opener(cookies, urllib.request.HTTPSHandler(context=trust))
found = []
for url, headers, body in json.load(sys.stdin):
    try:
        with browser.open(urllib.request.Request(url, body and body.encode(), headers), timeout=5) as a:
            found.append([a.status, dict(a.headers), a.read().decode()])
    except urllib.error.HTTPError as a:
        found.append([a.code, dict(a.headers), a.read().decode()])
    except OSError as error:
        found.append([0, {}, str(error)])
print(json.dumps(found))
"""
# Runs on the active router: the page removes no account whose owner asks for it
REMOVE = """
import sys
sys.path.insert(0, "/opt/routemox")
from routemox.control import Control
Control(sys.argv[1]).change_people(lambda everyone: everyone.pop(sys.argv[2], None))
"""
PROMETHEUS = """
scrape_configs:
  - job_name: routemox
    scrape_interval: 2s
    scheme: https
    authorization: {{credentials: {key}}}
    tls_config: {{ca_file: /root/rmx-monitoring/routemox.crt}}
    static_configs: [{{targets: ["{address}:443"]}}]
"""


def ask(requests, device=HOME):
    said = inside(device, "python3", "-c", CLIENT, stdin=json.dumps(requests))
    try:
        return json.loads(said)
    except ValueError:
        sys.exit(f"the device could not ask: {said}")


def read(path, key=None, at=HOME_GATEWAY, device=HOME, scheme="https"):
    """(code, headers, text)"""
    return ask([[f"{scheme}://{at}{path}", {"Authorization": f"Bearer {key}"} if key else {}, None]], device)[0]


def on_page(once, password, *actions):
    """Sign in on the page and do these, as [(action, what is given)]. Returns the answers."""
    first = [("sign-in", {"name": NAME, "password": once or password})]
    first += [("own-password", {"old": once, "new": password})] if once else []
    headers = {"Content-Type": "application/json", "X-Routemox": "1"}
    asked = [[f"https://{HOME_GATEWAY}/api/{a}", headers, json.dumps(given)] for a, given in (*first, *actions)]
    return [json.loads(text) if code == 200 else {"code": code} for code, _, text in ask(asked)][len(first) :]


def number(text, name, labels=""):
    found = re.search(rf"^{name}{re.escape(labels)} (\S+)$", text, re.M)
    return found and float(found[1])


def traffic(text, router):
    return number(text, "routemox_wan_receive_bytes_total", f'{{router="{router}"}}')


def who():
    return next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)


def here_now(key):
    """The networks of the devices that are here"""
    code, _, text = read("/api/v1/devices", key)
    return {d["network"] for d in json.loads(text)["devices"] if d["here"]} if code == 200 else set()


def megabytes(ct):
    used = inside(ct, "systemctl", "show", "--value", "-p", "MemoryCurrent", UNIT).strip()
    return round(int(used) / 1048576, 1) if used.isdigit() else None


def with_prometheus(key):
    folder = "/root/rmx-monitoring"
    install = (
        "command -v prometheus || { apt-get -qy update && apt-get -qy install --no-install-recommends prometheus; }"
    )
    inside(HOME, "sh", "-c", f"mkdir -p {folder}; {install}; systemctl disable --now prometheus")
    fetch = f"openssl s_client -connect {HOME_GATEWAY}:443 </dev/null | openssl x509 >{folder}/routemox.crt"
    inside(HOME, "sh", "-c", fetch)
    said = inside(HOME, "sh", "-c", "promtool check metrics; echo $?", stdin=read("/metrics", key)[2]).split("\n")
    say([line for line in said if line] == ["0"], f"promtool has nothing to say about the format {' '.join(said)}")
    inside(HOME, "sh", "-c", f"cat >{folder}/all.yml", stdin=PROMETHEUS.format(key=key, address=HOME_GATEWAY))
    command = ("prometheus", "--web.listen-address=127.0.0.1:9099", f"--config.file={folder}/all.yml")
    inside(HOME, "systemd-run", "--unit=rmx-prometheus", "--collect", *command, f"--storage.tsdb.path={folder}/data")

    def known(query):
        code, _, text = ask([[f"http://127.0.0.1:9099/api/v1/query?query={query}", {}, None]])[0]
        return [float(r["value"][1]) for r in json.loads(text)["data"]["result"]] if code == 200 else []

    try:
        good = until(20, lambda: known("up") == [1.0])
        say(good, "Prometheus checks the built-in certificate and reads the numbers")
        say(until(15, lambda: known("rate(routemox_wan_receive_bytes_total[15s])")), "and calculates a rate from them")
    finally:
        inside(HOME, "systemctl", "stop", "rmx-prometheus")


def refusals(health, everything):
    for what, got in {
        "without a key": read("/metrics"),
        "with a wrong key": read("/metrics", "routemox_wrong"),
        "at an address that is not there, without a key": read("/api/v1/nothing"),
    }.items():
        say(got[0] == 401 and "Bearer" in got[1].get("WWW-Authenticate", ""), f"{what}: refused")
    say(read("/api/v1/devices", health)[0] == 403, "a key without that right does not read the devices")
    say(read("/api/v1/state", everything)[0] == 404, "a key does not open the page's own addresses")
    code = ask([[f"https://{HOME_GATEWAY}/metrics", {"Authorization": f"Bearer {health}"}, "x"]])[0][0]
    say(code in (403, 405), f"nothing can be sent there: {code}")
    code = read("/metrics", health, GUEST_GATEWAY, GUEST)[0]
    say(code == 0, f"the guest network does not get that far, also with a right key: {code}")
    code = read("/metrics", health, scheme="http")[0]
    say(code in (0, 403), f"nor does anybody over HTTP: {code}")
    flood = ask([[f"https://{HOME_GATEWAY}/metrics", {"Authorization": "Bearer x"}, None]] * 60)
    say({a[0] for a in flood} == {401, 429}, "many tries at once are slowed down")
    time.sleep(3)


def main():
    here = who()
    say(here is not None, f"router {here} is active")
    idle = "b" if here == "a" else "a"
    once, password = inside(ROUTERS[here], COMMAND, "account", NAME).strip(), secrets.token_urlsafe(20)
    try:
        new = {"name": "lab health", "password": password}, {"name": "lab all", "devices": True, "password": password}
        made = on_page(once, password, *(("key-new", given) for given in new))
        if not say(all("ok" in a for a in made), "two keys were made on the page"):
            sys.exit(str(made))
        health, everything = (a["ok"] for a in made)

        code, _, text = read("/metrics", health)
        active = number(text, "routemox_router_active", f'{{router="{here}"}}')
        say(code == 200 and active == 1, "/metrics names the active router")
        say(number(text, "routemox_router_answers", f'{{router="{idle}"}}') == 1, "and knows the other one")
        say(traffic(text, here) is not None, "it counts the traffic")
        code, _, text = read("/api/v1/status", health)
        say(code == 200 and json.loads(text)["active"] == here, "the state as JSON")
        say(here_now(everything) >= {"home", "guest"}, "and the devices of both networks")
        refusals(health, everything)

        for router, n in (("a", 2), ("b", 3)):
            code, _, text = read("/api/v1/status", health, f"{HOME_NET}.{n}")
            say(code == 200 and json.loads(text)["active"] == here, f"router {router} answers at its own address")
            used = megabytes(ROUTERS[router])
            say(used is not None and used < MOST_MB, f"the program on router {router} uses {used} MB")
        if sys.argv[1:] == ["prometheus"]:
            with_prometheus(health)

        said = inside(ROUTERS[here], COMMAND, "handover").split()[:1]
        say(until(15, lambda: who() == idle and read("/metrics", health)[0] == 200), f"a handover: {said}")
        text = read("/metrics", health)[2]
        active = number(text, "routemox_router_active", f'{{router="{idle}"}}')
        say(active == 1, "the same key at the same address, and the other router answers")
        counts = until(20, lambda: traffic(read("/metrics", health)[2], idle) is not None)
        say(counts, "it counts the traffic now, as a counter of its own")
        say(until(40, lambda: here_now(everything) >= {"home", "guest"}), "and knows the devices")

        known, gone = on_page(None, password, ("keys", {}), ("key-remove", {"name": "lab health"}))
        used = {k["name"]: k["used"] for k in known["ok"]}
        say(all(used.get(f"lab {n}") for n in ("health", "all")), "the page knows when each key was used")
        say("ok" in gone, "one key was removed")
        codes = [read("/metrics", health, f"{HOME_NET}.{n}")[0] for n in (2, 3)]
        say(codes == [401, 401], f"and counts no more on either router: {codes}")
        say(read("/metrics", everything)[0] == 200, "the other one still does")
    finally:
        put_back(here, password)
    say(not any(state(r).get("failed", True) for r in ROUTERS), "both routers are well")
    return 1 if changes.failed else 0


def put_back(router, password):
    """The keys, the account, and who is active"""
    on_page(None, password, *(("key-remove", {"name": n}) for n in ("lab health", "lab all")))
    said = inside(ROUTERS[who() or router], "python3", "-B", "-c", REMOVE, who() or router, NAME)
    say(not said, f"the account is gone {said}")
    if who() != router:
        until(30, lambda: "MOVED" in inside(ROUTERS[who() or router], COMMAND, "handover") or who() == router)


if __name__ == "__main__":
    sys.exit(main())
