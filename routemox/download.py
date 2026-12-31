"""Getting a list that somebody publishes on the internet."""

import http.client
import time
import urllib.request

from routemox.connect import handler

FETCH_SECONDS = 120  # for the whole download


class Useless(ValueError):
    """A code that says why a list is not used."""


class OnlyPrivate(urllib.request.HTTPRedirectHandler):
    """A server may send the request on to another address, but never to one without HTTPS: urllib would follow it, and
    whoever sits on the way could then choose the next address."""

    def redirect_request(self, request, answer, code, words, headers, url):
        if not url.startswith("https://"):
            raise Useless("not-private")
        return super().redirect_request(request, answer, code, words, headers, url)


def opened(request):
    return urllib.request.build_opener(OnlyPrivate, handler()).open(request, timeout=30)


def fetch(url, largest, clock=time.monotonic):
    """The text at this address, at most so many bytes long."""
    return fetch_bytes(url, largest, clock).decode("ascii", "replace")


def fetch_bytes(url, largest, clock=time.monotonic):
    if not url.startswith("https://"):
        raise Useless("not-private")
    request = urllib.request.Request(url, headers={"User-Agent": "Routemox"})  # noqa: S310 - https only, see above
    data, end = bytearray(), clock() + FETCH_SECONDS
    try:
        with opened(request) as answer:
            while part := answer.read1(65536):  # what is there now; read() waits for all of it, however slowly it comes
                data += part
                if len(data) > largest:
                    raise Useless("too-large")
                if clock() > end:
                    raise Useless("no-answer")
            announced = answer.headers.get("Content-Length")
    except Useless:
        raise
    except (OSError, http.client.HTTPException, ValueError) as error:  # ValueError: sent on to a link that is none
        raise Useless("no-answer") from error
    if announced and announced.strip() != str(len(data)):  # read1() does not say so
        raise Useless("cut-off")
    return bytes(data)
