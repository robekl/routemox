"""Public SSH keys, as they stand in a `.pub` file: a type, the key in base64, and usually a comment."""

import base64
import hashlib

# How many parts each type has after its name (RFC 4253, section 6.6; RFC 5656, section 3.1; RFC 8709, section 4;
# PROTOCOL.u2f in OpenSSH). OpenSSH 10 has no DSA any more.
PARTS = {
    "ssh-ed25519": 1,
    "ecdsa-sha2-nistp256": 2,
    "ecdsa-sha2-nistp384": 2,
    "ecdsa-sha2-nistp521": 2,
    "ssh-rsa": 2,
    "sk-ssh-ed25519@openssh.com": 2,
    "sk-ecdsa-sha2-nistp256@openssh.com": 3,
}
ED25519_BYTES = 32
# The bytes of a number on each curve. A point is written as 4 and two of them (SEC 1, section 2.3.3).
CURVES = {"nistp256": 32, "nistp384": 48, "nistp521": 66}
RSA_BITS = 2048, 16384  # shorter: no longer allowed for signatures (NIST SP 800-131A). Longer: OpenSSH refuses it
LONGEST_COMMENT = 200


class NotAKey(ValueError):
    """code: which of the problems of the settings it is."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def read(line):
    """(type, key, comment). Options before the type, such as `command=`, are not supported."""
    if line.lstrip().startswith("-----BEGIN") and "PRIVATE KEY" in line:
        raise NotAKey("private-key")
    kind, _, rest = line.strip().partition(" ")
    data, _, comment = rest.strip().partition(" ")
    comment = comment.strip()
    if kind not in PARTS or len(comment) > LONGEST_COMMENT or not comment.isprintable():
        raise NotAKey("not-a-key")
    try:
        name, *parts = split(base64.b64decode(data, validate=True))
    except ValueError as error:
        raise NotAKey("not-a-key") from error
    if name != kind.encode() or len(parts) != PARTS[kind]:
        raise NotAKey("not-a-key")
    if "ed25519" in kind and len(parts[0]) != ED25519_BYTES:
        raise NotAKey("not-a-key")
    curve = next((c for c in CURVES if c in kind), None)
    if curve and (parts[0] != curve.encode() or parts[1][:1] != b"\4" or len(parts[1]) != 1 + 2 * CURVES[curve]):
        raise NotAKey("not-a-key")
    if kind == "ssh-rsa":
        bits = int.from_bytes(parts[1], "big").bit_length()
        if bits < RSA_BITS[0]:
            raise NotAKey("weak-key")
        if bits > RSA_BITS[1]:
            raise NotAKey("not-a-key")
    return kind, data, comment


def identity(line):
    """What makes it the same key, whatever its comment says. None if it is not a key."""
    try:
        return read(line)[1]
    except (NotAKey, AttributeError):  # AttributeError: not even text
        return None


def split(blob):
    """Each part begins with its length in four bytes (RFC 4251, section 5, "string")."""
    parts = []
    while blob:
        size = int.from_bytes(blob[:4], "big")
        if len(blob) < 4 + size:
            raise ValueError(size)
        parts.append(blob[4 : 4 + size])
        blob = blob[4 + size :]
    if not parts:
        raise ValueError(0)
    return parts


def fingerprint(line):
    """As ssh shows it when it asks whether the host is the right one (ssh-keygen(1), -l)."""
    _, data, _ = read(line)
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(data)).digest()).decode().rstrip("=")
