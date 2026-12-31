"""The web page: static files, and one address for each action. It has no rights: every action goes to control.py."""

import contextlib
import json
import socket
from pathlib import Path

import bottle
import waitress
import waitress.wasyncore

from routemox.ondemand import CONTROL_SOCKET, Quiet

STATIC = Path(__file__).parent / "static"
LONGEST = 1_000_000  # bytes in a request
HEADERS = {
    # only our own files, and no page of anyone else around this one
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-cache",
}


# Waitress drops what nginx says about the connection unless told to trust it; "localhost" means a Unix socket
# (Waitress, "Arguments").
SERVER = {
    "trusted_proxy": "localhost",
    "trusted_proxy_headers": {"x-forwarded-proto", "x-forwarded-for"},
    "threads": 8,
    "ident": None,
}


def ask(request, path=CONTROL_SOCKET):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(path)
        with s.makefile("rwb") as file:
            # as UTF-8: with \u escapes, text in other languages would grow to several times its size
            file.write(json.dumps(request, ensure_ascii=False).encode(errors="surrogatepass") + b"\n")
            file.flush()
            return json.loads(file.readline())


def cookie(https):
    """The browser accepts a __Host- cookie only over HTTPS, and never lets another host set it (RFC 6265bis)."""
    return "__Host-routemox" if https else "routemox"


def index(facts):
    """The one page, with what it must know about the program (facts.js). "<" could end the element it stands in."""
    return (STATIC / "index.html").read_text().replace("FACTS", json.dumps(facts).replace("<", "\\u003c"))


def serve(app, opened, quiet=None):
    """Answers on a socket that is open already, and returns once nobody used it for a while."""
    quiet, connections = quiet or Quiet(), {}
    server = waitress.create_server(app, map=connections, sockets=[opened], **SERVER)
    waiting = len(connections)  # the server's own: the socket for new ones, and what wakes it up
    while not quiet.over():
        waitress.wasyncore.loop(timeout=min(5, quiet.seconds), map=connections, count=1)
        if len(connections) > waiting:
            quiet.busy()
    server.task_dispatcher.shutdown()
    server.close()


def make(ask=ask):
    app = bottle.Bottle()
    facts = {}
    bottle.BaseRequest.MEMFILE_MAX = LONGEST

    @app.hook("after_request")
    def headers():
        for name, value in HEADERS.items():
            bottle.response.set_header(name, value)

    @app.get("/")
    @app.get("/<page:re:[a-z-]+>")
    def page(page=""):
        if not facts:  # from the program that knows them: to import them, this one would need half as much memory again
            facts.update(ask({"action": "facts"})["ok"])
        return index(facts)

    @app.get("/static/<name:path>")
    def static(name):
        # Always the whole file, never "304 Not Modified". For Bottle 0.13, a file's date is enough to say that, and the
        # install script packs every version with the same one: after an update, a browser would keep the old scripts.
        bottle.request.environ.pop("HTTP_IF_MODIFIED_SINCE", None)
        return bottle.static_file(name, STATIC, etag=False)

    @app.post("/api/<action>")
    def api(action):
        request, response = bottle.request, bottle.response
        # A page elsewhere cannot send this header without asking first, and nobody here says yes (Fetch standard,
        # "CORS-safelisted request-header"). With SameSite cookies, other sites cannot use a signed-in browser.
        if request.get_header("X-Routemox") != "1":
            bottle.abort(403)
        https = request.urlparts.scheme == "https"
        about = {"token": request.get_cookie(cookie(https)), "https": https, "address": request.environ["REMOTE_ADDR"]}
        if action == "sign-out":
            answer = {}
            with contextlib.suppress(OSError, ValueError):  # the browser forgets it, whatever happens here
                answer = ask({"action": action, **about})
            response.delete_cookie(cookie(https), path="/", secure=https)
            over = any(r["code"] == "sign-in" for r in answer.get("refused", []))  # it had ended already
            return {"ok": {"everywhere": over or answer.get("ok") is True}}
        answer = ask({"action": action, "given": request.json, **about})
        token = answer.pop("token", None)
        if token:
            response.set_cookie(cookie(https), token, path="/", secure=https, httponly=True, samesite="strict")
        return answer

    return app
