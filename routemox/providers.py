"""DNS providers: where somebody's own name is kept, and how the router changes its records.

  cloudflare   its API, version 4 (developers.cloudflare.com/api)
  desec        deSEC, a free provider run by a non-profit (desec.readthedocs.io)
  duckdns      free names below duckdns.org (duckdns.org/spec.jsp)
  dyndns2      the protocol that most other providers understand

What a provider answers is never shown or logged, only which of the codes below it means: the address of a request can
have the token in it. No request follows a redirect, because it would take the token along.
"""

import base64
import functools
import ipaddress
import json
import urllib.parse

from routemox import connect, release

SECONDS = 10
LONGEST = 1_000_000  # bytes of an answer
TTL = 60  # seconds that others may remember an address: it can change at any time
TEXT_TTL = 3600  # deSEC accepts less only for its own update address

WORDS = {
    "no-answer": "The DNS provider does not answer.",
    "wait": "The DNS provider asks to wait. The router tries again later.",
    "login": "The DNS provider refuses the token or password. It may also lack a permission for this name.",
    "no-name": "The DNS provider does not have this name in your account.",
    "stopped": "The DNS provider refuses these updates. Look at your account there.",
    "several": "This name has more than one address record at the DNS provider, and Routemox did not make them. "
    "Delete them there, or choose another name.",
    "taken": "This name already leads to {}, and Routemox did not set that.",
    "strange": "The DNS provider gave an answer that Routemox does not know. The router tries again every few hours.",
}
# Trying again changes nothing until a person has done something: the router waits for other settings or another token.
FINAL = {"login", "no-name", "stopped", "several", "taken"}
STRANGE_SECONDS = 6 * 3600  # it may be a page about maintenance, and no longer be there later
MOST_SECONDS = 86400  # however long a provider asks to wait


class Failed(Exception):
    """after: at least so many seconds until the next try. taken: {kind: the address that is there}"""

    def __init__(self, code, after=0, taken=None):
        self.code, self.taken = code, taken or {}
        self.after = min(STRANGE_SECONDS if code == "strange" else after, MOST_SECONDS)
        super().__init__(code)


@functools.cache
def opener():
    """Made only when a request is sent: what it needs takes several megabytes, and every program reads the settings."""
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            return None  # it is then an error with its status

    # Without the proxies of the environment. The server's certificate is always checked (ssl, "create_default_context")
    return urllib.request.build_opener(NoRedirect, connect.handler(), urllib.request.ProxyHandler({}))


def fetch(url, headers=None, body=None, method=None):
    """(status, content, headers). Raises Failed only if there is no answer."""
    import http.client
    import urllib.error
    import urllib.request

    if not url.startswith("https://"):
        raise ValueError("not https")
    data = None if body is None else json.dumps(body).encode()
    headers = {"User-Agent": f"Routemox/{release.known() or 'unknown'}", **(headers or {})}
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        request = urllib.request.Request(url, data, headers, method=method)  # noqa: S310 - https, see above
        with opener().open(request, timeout=SECONDS) as answer:
            return answer.status, answer.read(LONGEST), answer.headers
    except urllib.error.HTTPError as error:
        try:
            with error:
                return error.code, error.read(LONGEST), error.headers
        except (OSError, http.client.HTTPException):  # cut off
            return error.code, b"", error.headers
    except (OSError, ValueError, http.client.HTTPException):  # no name, no way there, a wrong certificate, or not HTTP
        raise Failed("no-answer") from None


def common(status, headers):
    """What a status means with every provider"""
    if status == 429:
        after = headers.get("Retry-After") or ""
        raise Failed("wait", int(after) if after.isascii() and after.isdigit() and len(after) < 7 else 0)
    if status >= 500:
        raise Failed("no-answer")
    if status in (401, 403):
        raise Failed("login")


class Provider:
    texts = False  # can it keep the text that proves a name to Let's Encrypt?
    ipv6 = True

    def __init__(self, access, secret, fetch=fetch):
        """access: the settings `dns_provider`. secret: the token or the password"""
        self.access, self.secret, self.fetch = access, secret, fetch


class Cloudflare(Provider):
    texts = True
    API = "https://api.cloudflare.com/client/v4"

    def ask(self, path, body=None, method=None):
        status, content, headers = self.fetch(
            f"{self.API}{path}", {"Authorization": f"Bearer {self.secret}"}, body, method
        )
        common(status, headers)
        try:
            answer = json.loads(content)
            if not answer["success"]:
                # a token that is no token gets 400, with a code of its own
                raise Failed("login" if status == 400 and path.startswith("/zones?") else "strange")
            return answer["result"]
        except (ValueError, KeyError, TypeError):
            raise Failed("strange") from None

    def zone(self, name):
        """The id of the domain that this name is in: the longest one in the account"""
        parts = name.split(".")
        for i in range(len(parts) - 1):
            found = self.ask(f"/zones?{urllib.parse.urlencode({'name': '.'.join(parts[i:])})}")
            if found:
                return urllib.parse.quote(found[0]["id"], safe="")
        raise Failed("no-name")

    def records(self, zone, kind, name):
        query = urllib.parse.urlencode({"type": kind, "name": name, "per_page": 100})
        return self.ask(f"/zones/{zone}/dns_records?{query}")

    def set_addresses(self, name, addresses, ours=None, replace=None):
        """addresses: {"A": text, "AAAA": text or None}. None takes the record away that the router made. A kind that is
        missing is left. ours: {kind: [addresses that the router set, or tried to]}. Any other record is somebody's own:
        it is never deleted. replace: {kind: address}, the ones that a person has seen and wants replaced."""
        zone, ours, replace = self.zone(name), ours or {}, replace or {}
        found = {kind: self.records(zone, kind, name) for kind in addresses}
        # all of them first, so that nothing is changed halfway
        wanted = {kind: there for kind, there in found.items() if addresses[kind]}
        if any(len(there) > 1 for there in wanted.values()):
            raise Failed("several")
        contents = {kind: str(there[0]["content"]) for kind, there in wanted.items() if there}
        taken = {
            kind: content
            for kind, content in contents.items()
            if content not in (addresses[kind], replace.get(kind), *ours.get(kind, ()))
        }
        if taken:
            raise Failed("taken", taken={k: c if is_address(c) else "another address" for k, c in taken.items()})
        for kind, address in addresses.items():
            there = found[kind]
            if not address:
                for record in there:
                    if record["content"] in ours.get(kind, ()):
                        self.change(zone, record, method="DELETE")
            elif not there:
                self.ask(f"/zones/{zone}/dns_records", {"type": kind, "name": name, "content": address, "ttl": TTL})
            elif there[0]["content"] != address:
                # only the address: whatever else somebody chose for this record stays
                self.change(zone, there[0], {"content": address}, "PATCH")

    def change(self, zone, record, body=None, method=None):
        self.ask(f"/zones/{zone}/dns_records/{urllib.parse.quote(record['id'], safe='')}", body, method)

    def set_text(self, name, value):
        zone = self.zone(name)
        if not any(r["content"].strip('"') == value for r in self.records(zone, "TXT", name)):
            self.ask(f"/zones/{zone}/dns_records", {"type": "TXT", "name": name, "content": f'"{value}"', "ttl": TTL})

    def remove_text(self, name, value):
        """Only this one: another program may have put one there too"""
        zone = self.zone(name)
        for record in self.records(zone, "TXT", name):
            if record["content"].strip('"') == value:
                self.change(zone, record, method="DELETE")


class Desec(Provider):
    texts = True
    UPDATE, API = "https://update.dedyn.io/", "https://desec.io/api/v1"

    def headers(self):
        return {"Authorization": f"Token {self.secret}"}

    def set_addresses(self, name, addresses, ours=None, replace=None):
        # Both kinds are always named. If one were missing, deSEC would take the address that the request comes from.
        # An empty one deletes the record, so only for one that the router made
        names = {"A": "myipv4", "AAAA": "myipv6"}
        given = {
            word: addresses.get(kind) or ("" if kind in addresses and (ours or {}).get(kind) else "preserve")
            for kind, word in names.items()
        }
        status, content, headers = self.fetch(
            f"{self.UPDATE}?{urllib.parse.urlencode({'hostname': name, **given})}", self.headers()
        )
        common(status, headers)
        if status == 404:
            raise Failed("no-name")
        if status != 200 or content.strip() != b"good":
            raise Failed("strange")

    def rrset(self, name):
        """The address of the text records of this name"""
        status, content, headers = self.fetch(
            f"{self.API}/domains/?{urllib.parse.urlencode({'owns_qname': name})}", self.headers()
        )
        common(status, headers)
        try:
            found = json.loads(content)
            domain = found[0]["name"] if found else None
        except (ValueError, KeyError, TypeError, IndexError):
            raise Failed("strange") from None
        if not domain or not f".{name}".endswith(f".{domain}"):
            raise Failed("no-name")
        below = name.removesuffix(domain).removesuffix(".") or "@"
        return f"{self.API}/domains/{urllib.parse.quote(domain)}/rrsets/{urllib.parse.quote(below, safe='@')}/TXT/"

    def change_texts(self, name, change):
        at = self.rrset(name)
        status, content, headers = self.fetch(at, self.headers())
        common(status, headers)
        try:
            before = json.loads(content)["records"] if status == 200 else []
        except (ValueError, KeyError, TypeError):
            raise Failed("strange") from None
        after = change(list(before))
        if after == before:
            return
        # an empty list takes the whole set away
        body = {"subname": at.split("/")[-3].replace("@", ""), "type": "TXT", "ttl": TEXT_TTL, "records": after}
        status, _, headers = self.fetch(at, self.headers(), body, "PUT")
        common(status, headers)
        if status not in (200, 201, 204):
            raise Failed("strange")

    def set_text(self, name, value):
        self.change_texts(name, lambda there: there if f'"{value}"' in there else [*there, f'"{value}"'])

    def remove_text(self, name, value):
        self.change_texts(name, lambda there: [t for t in there if t != f'"{value}"'])


class DuckDns(Provider):
    UPDATE, END = "https://www.duckdns.org/update", ".duckdns.org"

    def set_addresses(self, name, addresses, ours=None, replace=None):
        label = name.removesuffix(self.END)
        if not name.endswith(self.END) or "." in label:
            raise Failed("no-name")
        if any(address is None and (ours or {}).get(kind) for kind, address in addresses.items()):
            if "A" not in addresses:
                raise Failed("no-answer")  # this removes both, and the other one is not known now
            self.tell(label, clear="true")  # leaving an address out does not remove it
        given = {word: addresses[kind] for kind, word in (("A", "ip"), ("AAAA", "ipv6")) if addresses.get(kind)}
        if given:
            if "ip" not in given:  # the first one may be of either kind, and without it DuckDNS takes the sender's
                given = {"ip": given["ipv6"]}
            self.tell(label, **given)

    def tell(self, label, **given):
        query = urllib.parse.urlencode({"domains": label, "token": self.secret, **given})
        status, content, headers = self.fetch(f"{self.UPDATE}?{query}")
        common(status, headers)
        if content.strip() == b"KO":  # it does not say why
            raise Failed("login")
        if status != 200 or content.strip() != b"OK":
            raise Failed("strange")


class DynDns2(Provider):
    ipv6 = False  # each provider wants it in another way
    WAIT_SECONDS = 1800  # after "911" or an error of the server (No-IP, "Response Codes")
    MEANS = {"badauth": "login", "nohost": "no-name", "notfqdn": "no-name"}
    MEANS |= dict.fromkeys(("badagent", "abuse", "!donator", "numhost"), "stopped")

    def set_addresses(self, name, addresses, ours=None, replace=None):
        address = addresses.get("A")
        if not address:
            return  # there is no request for taking a record away
        login = base64.b64encode(f"{self.access.user}:{self.secret}".encode()).decode()
        url = f"https://{self.access.server}/nic/update?{urllib.parse.urlencode({'hostname': name, 'myip': address})}"
        status, content, headers = self.fetch(url, {"Authorization": f"Basic {login}"})
        if status >= 500:
            raise Failed("wait", self.WAIT_SECONDS)
        common(status, headers)
        words = content[:100].decode(errors="replace").lower().split()
        code = words[0] if words else ""
        if code in ("911", "dnserr"):
            raise Failed("wait", self.WAIT_SECONDS)
        if status != 200 or code not in ("good", "nochg"):
            raise Failed(self.MEANS.get(code, "strange"))
        if len(words) > 1 and is_address(words[1]) and words[1] != address:
            raise Failed("strange")  # "good 127.0.0.1": it did not do it (Dyn, "Return Codes")


PROVIDERS = {"cloudflare": Cloudflare, "desec": Desec, "duckdns": DuckDns, "dyndns2": DynDns2}


def reachable(address):
    """Can somebody on the internet reach this address? Not one that the provider shares among customers (CGNAT, RFC
    6598), or one behind another router."""
    return ipaddress.ip_address(address).is_global


def is_address(text):
    try:
        return bool(ipaddress.ip_address(text))
    except ValueError:
        return False
