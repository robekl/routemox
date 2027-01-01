"""Check a certificate and key before the web page uses them. Everything is read by openssl."""

import datetime
import hashlib
import re
import ssl
import subprocess
import tempfile
from pathlib import Path

PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
LARGEST = 100_000  # characters


class BadCertificate(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def openssl(*command, text=""):
    done = subprocess.run(  # noqa: S603
        ("openssl", *command),  # noqa: S607
        input=text,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    return done.stdout if done.returncode == 0 else None


def describe(certificate):
    """{"names", "until", "since", "subject", "issuer"} of the first certificate in a PEM text."""
    out = openssl(
        *("x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "subjectAltName", "-nameopt", "RFC2253"),
        *("-dateopt", "iso_8601"),
        text=certificate,
    )
    if out is None:
        raise BadCertificate("not-a-certificate")
    found = dict(re.findall(r"^(subject|issuer|notBefore|notAfter)=(.*)$", out, re.M))
    since, until = (
        datetime.datetime.fromisoformat(found[k].strip().replace(" ", "T")).timestamp()
        for k in ("notBefore", "notAfter")
    )
    names = re.findall(r"(?:DNS|IP Address):([^,\s]+)", out)
    return {"names": names, "since": since, "until": until, "subject": found["subject"], "issuer": found["issuer"]}


def fingerprint(certificate):
    """SHA-256 of the first one, as `openssl x509 -fingerprint -sha256` shows it"""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(PEM.search(certificate)[0])).digest().hex(":").upper()


def check(certificate, key, now):
    """Raises BadCertificate, or returns the description. The certificate may be followed by those that signed it."""
    if len(certificate) > LARGEST or len(key) > LARGEST:
        raise BadCertificate("too-large")
    chain = PEM.findall(certificate)
    if not chain:
        raise BadCertificate("not-a-certificate")
    described = [describe(c) for c in chain]
    first = described[0]
    if first["until"] <= now:
        raise BadCertificate("expired")
    if first["since"] > now:
        raise BadCertificate("not-valid-yet")
    if any(one["issuer"] != two["subject"] for one, two in zip(described, described[1:], strict=False)):
        raise BadCertificate("wrong-order")
    with tempfile.TemporaryDirectory(prefix="routemox-") as folder:  # readable only by this user
        file = Path(folder) / "key"
        file.write_text(key)
        # an empty password: one with a password is refused instead of asked for
        public = openssl("pkey", "-in", str(file), "-passin", "pass:", "-pubout")
    if public is None:
        raise BadCertificate("not-a-key")
    if public != openssl("x509", "-noout", "-pubkey", text=chain[0]):
        raise BadCertificate("key-does-not-fit")
    load("\n".join(chain), key)
    return first


def load(certificate, key):
    """Load both as nginx will. It refuses keys that are too short, and Debian's OpenSSL sets the limit at level 2: RSA
    from 2048 bits, ECDSA from 224 (SSL_CTX_set_security_level(3))."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("DEFAULT:@SECLEVEL=2")
    asked = []
    with tempfile.TemporaryDirectory(prefix="routemox-") as folder:
        files = [Path(folder) / name for name in ("certificate", "key")]
        for file, text in zip(files, (certificate, key), strict=True):
            file.write_text(text)
        try:
            context.load_cert_chain(*files, password=lambda: asked.append(True) or "")
        except ssl.SSLError:
            raise BadCertificate("not-a-key" if asked else "too-weak") from None
    if asked:  # an empty password is still one, and nginx has nobody to ask
        raise BadCertificate("not-a-key")
