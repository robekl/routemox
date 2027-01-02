"""Keys for programs that may read what the routers know, and nothing else: Prometheus, Home Assistant, scripts.

A key is a long random text, so its hash needs no salt and no slow function: nobody can guess what it was made from.
Both routers have the same file. It holds only hashes, and the program that checks the keys has no rights, so everyone
on the router may read it.

This file imports nothing of the rest, like faults.py."""

import hashlib
import hmac
import json
import secrets

FILE = "keys.json"  # in /etc/routemox
# What a key may read. All may read the first
STATUS, DEVICES, CONNECTIONS = "status", "devices", "connections"
MOST = 20
LONGEST_NAME = 40
START = "routemox_"  # so that a key that was published by mistake can be recognized


def new_key():
    return START + secrets.token_urlsafe(24)  # 192 bits, in letters that a Bearer token may have (RFC 6750, 2.1)


def hashed(key):
    return hashlib.sha256(key.encode()).hexdigest()


def read(file):
    """{name: {"hash", "reads", "by", "at"}}. Nothing if the file is damaged: then no key counts."""
    try:
        known = json.loads(file.read_text())
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(known, dict):
        return {}
    return {
        name: k
        for name, k in known.items()
        if isinstance(k, dict) and isinstance(k.get("hash"), str) and isinstance(k.get("reads"), list)
    }


def whose(known, authorization):
    """The entry of the key in this header, or None. "Bearer" may be in any case (RFC 9110, section 11.1)."""
    scheme, _, key = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    given, found = hashed(key.strip()).encode(), None
    for entry in known.values():
        if hmac.compare_digest(given, entry["hash"].encode(errors="replace")):
            found = entry
    return found
