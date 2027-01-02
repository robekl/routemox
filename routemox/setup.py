"""Turn a fresh Debian 13 container into a router: put the generated files in place and choose which services start.

Runs inside the container. The router works after the restart that follows.
"""

import contextlib
import json
import os
import subprocess
from pathlib import Path

from routemox import accounts, acme, firewall_log, generate, link, logs, settings
from routemox.generate import tailscale, wireguard
from routemox.generate.services import HOST_KEY
from routemox.history import History
from routemox.machine import forget_times, read_json, remove, write, write_private

SITE = "etc/routemox/site.yaml"
WRITTEN = "var/lib/routemox/files.json"  # what was generated last time, so files no longer wanted can be removed
KNOWN = "var/lib/routemox/services.json"  # the services that the last `setup` turned on or off

# Started by the failover steps on the active router only.
ACTIVE_ONLY = ("radvd.service", "miniupnpd.service", wireguard.SERVICE)
# networking.service would bring `wan` up on both routers at every boot: Proxmox writes "auto wan" for it.
MASKED = ("networking.service",)
# Not among the services that should run: it does nothing unless an update is on trial.
GUARD = "routemox-guard.service"
# The router works without these. The first may wait for hours until someone signs in, or fail with Tailscale. The
# others only send and write logs: a fault in them must not keep anybody from changing the settings.
NOT_NEEDED = (tailscale.SERVICE, f"{logs.UNIT}.service", f"{firewall_log.UNIT}.service")
CERTIFICATE_DAYS = 825


def services(site):
    """(those that start at boot, those that do not)"""
    wanted = {
        "nftables.service": True,
        "systemd-networkd.service": True,
        "keepalived.service": True,
        "conntrackd.service": site.pair,
        "kea-dhcp4-server.service": True,
        "unbound.service": True,
        "chrony.service": True,
        "nginx.service": True,
        "postfix.service": site.email,
        "routemox-mdns.service": site.mdns.enabled,
        f"{logs.UNIT}.service": site.logs is not None,
        f"{firewall_log.UNIT}.service": site.firewall_log is not None,
        "ssh.socket": True,
        "routemox-ssh.socket": bool(site.ssh_keys),
        tailscale.SERVICE: site.tailscale.enabled,
        "routemox-watch.service": True,
        "routemox-control.socket": True,
        "routemox-web.socket": True,
        "routemox-monitor.socket": True,
        "routemox-connection.socket": True,
        "apt-daily-upgrade.timer": True,
        "ssh.service": False,  # the socket starts it, on the link between the routers only
        **dict.fromkeys(ACTIVE_ONLY, False),
    }
    return [s for s, on in wanted.items() if on], [s for s, on in wanted.items() if not on]


def write_files(files, root, only=None, keep=()):
    """Put them in place, or `only` some of them, and remove those from last time that are neither here nor in `keep`.

    One that is already right is left alone: `networkctl reload` sets up a card again when its file has a new date."""
    record = root / WRITTEN
    before = read_json(record, [])
    # first, so that a file is never there without being on the list
    write(record, json.dumps(sorted({*files, *before})).encode())
    for path in set(before) - set(files) - set(keep):
        (root / path.lstrip("/")).unlink(missing_ok=True)
    for path in files if only is None else only:
        target, data = root / path.lstrip("/"), files[path].encode()
        if not target.is_file() or target.read_bytes() != data:
            write(target, data)
    write(record, json.dumps(sorted({*files, *(set(before) & set(keep))})).encode())


def write_site(text, root):
    write_private(root / SITE, text.encode())


def there(file):
    """After a crash, a file may be missing or empty."""
    return file.is_file() and file.stat().st_size > 0


def certificate(site, root, run):
    """What nginx needs to start. One of somebody's own comes from the other router, but only after a new router has
    started: until then, the built-in one takes its place."""
    built_in_certificate(site, root, run)
    if site.page_name and all(there(root / f"etc/routemox/tls/built-in.{end}") for end in ("crt", "key")):
        acme.seed(root, run)
    built_in, custom = (
        [root / f"etc/routemox/tls/{name}.{end}" for end in ("crt", "key")] for name in ("built-in", "custom")
    )
    if site.https and site.certificate == "custom" and all(map(there, built_in)) and not all(map(there, custom)):
        forget_times(root, "tls/custom.")
        for file, instead in zip(custom, built_in, strict=True):
            write_private(file, instead.read_bytes())


def built_in_certificate(site, root, run):
    """The built-in certificate for the web page, signed by itself. An existing one is kept."""
    folder = root / "etc/routemox/tls"
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    if there(folder / "built-in.crt") and there(folder / "built-in.key"):
        return
    names = [f"DNS:routemox.{site.domain}", *(f"IP:{n.gateway}" for n in site.networks.values() if n.web_page)]
    run(
        *("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"),
        *("-days", str(CERTIFICATE_DAYS), "-subj", f"/CN=routemox.{site.domain}"),
        *("-addext", f"subjectAltName={','.join(names)}"),
        *("-keyout", str(folder / "built-in.key"), "-out", str(folder / "built-in.crt")),
    )


def host_key(root, run, name=HOST_KEY):
    """What both routers prove their identity with to people over SSH, made once. The other router then gets the same
    one, see `PRIVATE` in change.py: ssh would warn after each failover otherwise. name: or another key of both."""
    file = root / name.lstrip("/")
    file.parent.mkdir(parents=True, exist_ok=True)
    public = file.with_suffix(".pub")
    if there(file) and not there(public):  # the key itself stays if it can be read, because people know it already
        run("sh", "-c", 'ssh-keygen -y -f "$0" >"$0.new" && mv "$0.new" "$0.pub" || rm -f "$0.new"', str(file))
    if not (there(file) and there(public)):
        file.unlink(missing_ok=True)
        public.unlink(missing_ok=True)
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "routemox", "-f", str(file))


def record(root, chosen=False):
    """Settings from the install script, or edited by hand, go into the history too. The first entry is made later, by
    whichever router is active, so that a new router does not start a history of its own.

    Settings that are in the history already are no new change: this router could not use the newest ones yet. A new
    entry would make its old settings count on both routers. chosen: unless somebody has just chosen them."""
    text, kept = (root / SITE).read_text(), root / "var/lib/routemox"
    history = History(kept / "history")
    waiting = read_json(kept / "pending.json", None)
    if waiting and waiting["entry"]["settings"] == text:
        return  # not confirmed yet, so not part of the history yet
    known, newest = {e.settings for e in history.entries()}, history.newest()
    if known and (text not in known or (chosen and newest and text != newest.settings)):
        history.add(history.next(text, "install script", "setup"))
    if waiting:
        remove(kept / "pending.json")


def run(*command):
    subprocess.run(command, check=True)  # noqa: S603


def turn_off_without_file(names, run):
    """For a service without a file, systemctl turns off what is left of it and then reports an error, which is no
    reason to stop here (systemd 257, do_unit_file_disable in install.c; its manual does not say)."""
    if names:
        with contextlib.suppress(subprocess.CalledProcessError):
            run("systemctl", "disable", *names)


def turn_off_unknown(known, root, run):
    """What only the version before this one knows, for example because this is an older one again."""
    before = read_json(root / KNOWN, [])
    # first, so that a service is never on without being on the list
    write(root / KNOWN, json.dumps(sorted({*before, *known})).encode())
    turn_off_without_file(sorted(set(before) - set(known)), run)


def setup(router, root=Path("/"), run=run, chosen=False):
    site = settings.load((root / SITE).read_text())
    if router not in site.routers:
        raise ValueError(router)
    secrets = root / "etc/routemox/secrets"
    secrets.mkdir(parents=True, exist_ok=True)
    secrets.chmod(0o700)
    on, off = services(site)
    turn_off_unknown((*on, *off), root, run)
    files = generate.files(site, router)
    write_files(files, root)
    if not site.tailscale.enabled:
        (root / tailscale.SOURCES.lstrip("/")).unlink(missing_ok=True)  # the rule for what may come from it is gone too
    link.set_up(root)
    certificate(site, root, run)
    host_key(root, run)
    key = root / "etc/routemox" / accounts.KEY
    if not key.exists():
        write_private(key, os.urandom(32))
    record(root, chosen)
    (root / "etc/nginx/sites-enabled/default").unlink(missing_ok=True)
    run("systemctl", "mask", *MASKED)
    unused = [s for s in off if s.startswith("routemox-") and f"/etc/systemd/system/{s}" not in files]
    turn_off_without_file(unused, run)
    run("systemctl", "disable", *(s for s in off if s not in unused))
    run("systemctl", "enable", *on, GUARD)
    write(root / KNOWN, json.dumps([*on, *off]).encode())


def not_running(site):
    """Services that should be running and are not."""
    on, _ = services(site)
    command = ("systemctl", "is-active", "--quiet")
    # nftables.service only loads the rules and then counts as active (RemainAfterExit)
    needed = [s for s in on if s not in NOT_NEEDED]
    return [s for s in needed if subprocess.run((*command, s), check=False).returncode != 0]  # noqa: S603
