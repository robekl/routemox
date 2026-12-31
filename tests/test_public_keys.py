"""Public SSH keys, compared with what ssh-keygen makes and says."""

import base64
import subprocess

import pytest

from routemox import machine, public_keys, setup


def blob(*parts):
    return base64.b64encode(b"".join(len(p).to_bytes(4, "big") + p for p in parts)).decode()


def made(folder, *how):
    """A new key: (the line of its .pub file, the fingerprint that ssh-keygen shows)"""
    file = folder / "key"
    subprocess.run(("ssh-keygen", "-q", "-N", "", "-C", "one of mine", "-f", str(file), *how), check=True)  # noqa: S603, S607
    shown = subprocess.check_output(("ssh-keygen", "-l", "-f", str(file)), text=True)  # noqa: S603, S607
    return file.with_suffix(".pub").read_text(), shown.split()[1]


@pytest.mark.parametrize(
    "how",
    [
        ("-t", "ed25519"),
        *(("-t", "ecdsa", "-b", bits) for bits in ("256", "384", "521")),
        ("-t", "rsa", "-b", "2048"),
    ],
)
def test_a_key_as_ssh_keygen_makes_it(tmp_path, how):
    line, fingerprint = made(tmp_path, *how)
    kind, data, comment = public_keys.read(line)
    assert (kind, data, comment) == tuple(line.strip().split(" ", 2))
    assert public_keys.fingerprint(line) == fingerprint


def test_a_short_rsa_key_and_a_private_key_are_recognized(tmp_path):
    line, _ = made(tmp_path, "-t", "rsa", "-b", "1024")
    assert refused(line) == "weak-key"
    assert refused((tmp_path / "key").read_text().splitlines()[0]) == "private-key"
    assert public_keys.read(f"ssh-ed25519 {GOOD} for my PRIVATE KEY box")


def test_a_key_in_a_security_key():
    app, key = b"ssh:", b"k" * 32
    kind = "sk-ssh-ed25519@openssh.com"
    assert public_keys.read(f"{kind} {blob(kind.encode(), key, app)}")[2] == ""
    point = bytes([4]) + b"k" * 64
    assert public_keys.read(f"{SK_ECDSA} {blob(SK_ECDSA.encode(), b'nistp256', point, app)}")[0] == SK_ECDSA


def test_the_public_file_can_be_made_again_from_the_private_one(tmp_path):
    (tmp_path / "etc/routemox/ssh").mkdir(parents=True)
    setup.host_key(tmp_path, machine.run)
    file = tmp_path / "etc/routemox/ssh/host-key.pub"
    before = public_keys.fingerprint(file.read_text())
    file.unlink()
    setup.host_key(tmp_path, machine.run)
    assert public_keys.fingerprint(file.read_text()) == before
    for left in ("", "half a key"):  # nobody can use such a private key, so a new pair is made
        file.with_suffix("").write_text(left)
        file.write_text("")
        setup.host_key(tmp_path, machine.run)
        assert public_keys.fingerprint(file.read_text()) != before
        assert len(list(file.parent.iterdir())) == 2


def refused(line):
    with pytest.raises(public_keys.NotAKey) as caught:
        public_keys.read(line)
    return caught.value.code


SK, ECDSA = "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp"
SK_ECDSA = f"sk-{ECDSA}256@openssh.com"
GOOD = blob(b"ssh-ed25519", b"k" * 32)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "ssh-ed25519",
        "ssh-ed25519 ",
        "ssh-ed25519 !!!",
        f"ssh-rsa {GOOD}",
        f"ssh-dss {blob(b'ssh-dss', b'1', b'2', b'3', b'4')}",
        f"ssh-ed25519 {GOOD[:-8]}",
        f"ssh-ed25519 {blob(b'ssh-ed25519', b'k' * 31)}",
        f"ssh-ed25519 {blob(b'ssh-ed25519', b'k' * 32, b'more')}",
        f'command="uptime" ssh-ed25519 {GOOD}',
        f"ssh-ed25519 {GOOD} laptop\nssh-ed25519 {GOOD}",  # it would add a line of its own to the file
        f"ssh-ed25519 {GOOD} a\rb",
        f"ssh-ed25519 {GOOD} {'x' * 201}",
        f"ssh-ed25519\t{GOOD}",
        f"{SK} {blob(SK.encode(), b'k' * 31, b'ssh:')}",
        f"{ECDSA}256 {blob(ECDSA.encode() + b'256', b'nistp384', bytes([4]) + b'k' * 64)}",  # another curve
        f"{ECDSA}256 {blob(ECDSA.encode() + b'256', b'nistp256', bytes([4]) + b'k' * 63)}",
        f"{ECDSA}256 {blob(ECDSA.encode() + b'256', b'nistp256', bytes([2]) + b'k' * 64)}",
        f"{ECDSA}256 {blob(ECDSA.encode() + b'384', b'nistp256', bytes([4]) + b'k' * 64)}",  # another type inside
        f"{SK_ECDSA} {blob(SK_ECDSA.encode(), b'nistp256', bytes([4]) + b'k' * 64)}",  # a part is missing
        f"ssh-rsa {blob(b'ssh-rsa', b'e', bytes([1]) + bytes(2048))}",  # one bit more than OpenSSH takes
    ],
)
def test_what_is_not_a_public_key(line):
    assert refused(line) == "not-a-key"
