"""Upload a certificate and turn on HTTP through the real page, from your own computer. About 60 s.

  python3 -B lab/certificate.py root@HOST [OTHER]       OTHER: the host of router b, if it is another one

It makes an account and a certificate only for this, checks what the page then shows on both routers, and puts
everything back. Each line starts with OK or FAILED.
"""

import http.cookiejar
import json
import secrets
import shlex
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from names import ACTIVE, COMMAND, HOME, HOME_GATEWAY, ROUTERS

PAGE, NAME = ("127.0.0.1", 8443), "lab-certificate"
failed = False


def say(ok, what):
    global failed
    failed |= not ok
    print(f"{'OK' if ok else 'FAILED'} {what}", flush=True)
    return ok


def main():
    host, other = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None
    ssh = ("ssh", "-o", "BatchMode=yes", host)

    def inside(container, *command):
        words = shlex.join(("pct", "exec", str(container), "--", *command))
        if container == ROUTERS["b"] and other:
            words = shlex.join(("ssh", "-o", "BatchMode=yes", f"root@{other}", words))
        return subprocess.run((*ssh, words), capture_output=True, text=True, check=False).stdout.strip()

    def shown():
        """The certificate the page uses now."""
        return ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(PAGE))

    cookies = urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    trust = ssl.create_default_context()
    trust.check_hostname, trust.verify_mode = False, ssl.CERT_NONE  # it is what this test replaces
    browser = urllib.request.build_opener(cookies, urllib.request.HTTPSHandler(context=trust))

    def call(action, **given):
        headers = {"Content-Type": "application/json", "X-Routemox": "1"}
        url = f"https://{PAGE[0]}:{PAGE[1]}/api/{action}"
        for _ in range(5):
            try:
                with browser.open(urllib.request.Request(url, json.dumps(given).encode(), headers), timeout=20) as a:  # noqa: S310
                    return json.load(a)
            except OSError:
                time.sleep(1)  # nginx is taking up its new settings
        return {"refused": [{"code": "no-answer"}]}

    def change(alter, **more):
        """Change the settings as the page does, and keep them. Returns the refusals."""
        for _ in range(4):
            now = call("settings")["ok"]
            alter(now["settings"])
            answer = call("change", settings=now["settings"], version=now["version"], **more)
            if [r["code"] for r in answer.get("refused", [])] != ["waiting"]:
                break
            time.sleep(1)  # the other router says once a second whether it still waits for the last one
        for _ in range(60):
            state = call("state").get("ok")
            if answer.get("refused") or not state:
                return answer.get("refused")
            if not state["job"].get("running"):
                if not state["waiting"]:
                    return state["job"].get("refused") or [{"code": "nothing-waiting"}]
                return call("confirm", id=state["waiting"]["id"]).get("refused")
            time.sleep(1)
        return [{"code": "too-slow"}]

    active = next(r for r, n in ROUTERS.items() if inside(n, "cat", "/run/routemox/role") == ACTIVE)
    idle = "b" if active == "a" else "a"
    once = inside(ROUTERS[active], COMMAND, "account", NAME)
    tunnel = ("ssh", "-o", "BatchMode=yes", "-L", f"{PAGE[1]}:/run/routemox-lab.sock", host)
    page = subprocess.Popen((*tunnel, "exec python3 -B /root/routemox-lab/lab/page.py"), stdout=subprocess.PIPE)
    try:
        page.stdout.readline()
        built_in = shown()
        password = secrets.token_urlsafe(20)
        signed_in = call("sign-in", name=NAME, password=once), call("own-password", old=once, new=password)
        say(all("ok" in a for a in signed_in), "signed in with a one-time password, and chose another")

        with tempfile.TemporaryDirectory() as folder:
            key, crt = Path(folder) / "key", Path(folder) / "crt"
            command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
            command += ["-days", "30", "-subj", "/CN=lab", "-addext", f"subjectAltName=IP:{HOME_GATEWAY}"]
            subprocess.run((*command, "-keyout", str(key), "-out", str(crt)), check=True, capture_output=True)
            files = {"certificate": crt.read_text(), "key": key.read_text()}
        mine = ssl.PEM_cert_to_DER_cert(files["certificate"])

        def custom(s):
            s["web_page"] = {"https": {"enabled": True, "certificate": "custom"}, "http": {"enabled": False}}

        def with_http(s):
            s["web_page"]["http"] = {"enabled": True}

        def as_before(s):
            s["web_page"] = {"https": {"enabled": True, "certificate": "built-in"}, "http": {"enabled": False}}

        fetch = f"import urllib.request as u; print(u.urlopen('http://{HOME_GATEWAY}/', timeout=3).status)"
        say(inside(HOME, "python3", "-c", fetch) != "200", "HTTP is off")
        refused = change(custom, certificate=files["certificate"], key=built_in.hex())
        say([r["code"] for r in refused or []] == ["not-a-key"], "a key that is not one is refused")
        say(not change(custom, **files), "the certificate is accepted")
        say(shown() == mine, "the page uses it")
        refused = change(with_http)
        say(not refused, f"HTTP is turned on {refused or ''}".rstrip())
        say(inside(HOME, "python3", "-c", fetch) == "200", "HTTP answers")
        for _ in range(20):
            moved = call("hand-over", anyway=False)
            if not moved.get("refused"):
                break
            time.sleep(1)
        for _ in range(20):
            time.sleep(0.5)
            if inside(ROUTERS[idle], "cat", "/run/routemox/role") == ACTIVE:
                break
        say(shown() == mine and "ok" in call("state"), "after a handover the other router uses it too, still signed in")
        time.sleep(3)
        say(not change(as_before), "back to the built-in certificate, without HTTP")
        say(shown() == built_in, "the page uses the built-in one again, the same on both routers")
        say(inside(HOME, "python3", "-c", fetch) != "200", "HTTP is off again")
        gone = call("remove-person", name=NAME)
        say(not gone.get("refused"), "the account is gone again")
    finally:
        page.terminate()
        page.wait()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
