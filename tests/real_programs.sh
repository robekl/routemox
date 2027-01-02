#!/bin/bash
# Loads every generated file into the program that will read it, on Debian 13. Run it only in a throwaway container: it
# installs packages and overwrites /etc.
#
#   docker run --rm --privileged -v "$PWD:/src:ro" debian:trixie /src/tests/real_programs.sh
#
# Each line starts with OK, FAILED or SKIPPED. A pass means the program accepts its file, not that failover works.
set -uo pipefail
[ -f /.dockerenv ] || { echo "FAILED not in a container"; exit 1; }
export DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
failed=0
work=$(mktemp -d)

check() { # label, command...
  local label=$1 code
  shift
  "$@" >"$work/log" 2>&1
  code=$?
  if [ $code = 0 ]; then
    echo "OK $label"
  else
    echo "FAILED $label (exit $code)"
    tail -25 "$work/log" | sed 's/^/    /'
    failed=1
  fi
}

# For programs with no test mode: accepted if it is still running after three seconds.
starts() {
  timeout 3 "$@"
  [ $? = 124 ]
}

nothing_missing() { # an update of Routemox asks for this. Debian's services must be able to start again afterward
  local said
  said=$(sh /src/routemox/installer/packages.sh missing) && [ -z "$said" ] && [ ! -e /usr/sbin/policy-rc.d ]
}

install_packages() { # exactly what the install script runs, and what only the tests need
  sh /src/routemox/installer/packages.sh && apt-get -qy install --no-install-recommends python3-pytest python3-pytest-xdist
}

all_enabled() { # one by one: with several names, one that is enabled is enough for systemctl (systemctl(1), is-enabled)
  local name
  for name in "$@"; do systemctl is-enabled "$name" || return; done
}

# What the install script runs inside a new container. systemctl can switch services on and off without systemd running.
set_up() {
  mkdir -p /etc/routemox && cp "$work/pair.yaml" /etc/routemox/site.yaml && (cd /src && python3 -m routemox setup --router a) &&
    all_enabled nftables systemd-networkd keepalived conntrackd kea-dhcp4-server unbound chrony nginx ssh.socket routemox-ssh.socket \
      routemox-watch routemox-control.socket routemox-web.socket routemox-monitor.socket routemox-connection.socket routemox-guard &&
    [ "$(systemctl is-enabled networking)" = masked ] && [ "$(systemctl is-enabled radvd)" = disabled ] &&
    [ "$(systemctl is-enabled ssh.service)" = disabled ]
}

make_network() { # the cards a router has, with every VLAN in the test settings
  local card vlan
  for card in wan inside sync; do
    # one end of a cable, as in a container: keepalived refuses a dummy card, which has no multicast
    ip link add "$card" type veth peer name "far-$card" && ip link set "far-$card" up && ip link set "$card" up || return
  done
  for vlan in 20 300 40; do
    ip link add link inside name "vlan$vlan" type vlan id "$vlan" && ip link set "vlan$vlan" up || return
  done
  ip link add link inside name untagged type macvlan mode private && ip link set untagged up || return
  ip address add 198.51.100.7/24 dev wan && ip address add 10.255.255.1/30 dev sync
}

port_mapping_starts() { # it listens on the gateway's own card, which keepalived makes on the active router
  ip link add gw20 link vlan20 type macvlan && ip link set gw20 up && ip address add 10.10.20.1/22 dev gw20 || return
  starts miniupnpd -d -f /etc/routemox/miniupnpd.conf
  local result=$?
  ip link delete gw20
  return $result
}

networkd_accepts() { # it has no test mode, but names every line it does not understand
  mkdir -p /run/systemd/netif
  SYSTEMD_LOG_LEVEL=info SYSTEMD_LOG_TARGET=console timeout 3 /usr/lib/systemd/systemd-networkd >"$work/networkd" 2>&1
  cat "$work/networkd"
  ! grep -E '\.(network|netdev)(:[0-9]+)?: ' "$work/networkd"
}

waits_for_an_update() { # what the unit runs at a shutdown must see the lock that apt takes
  local lock=/run/unattended-upgrades.lock
  grep -qF "flock --fcntl $lock true" /etc/systemd/system/unattended-upgrades.service.d/routemox.conf || return
  python3 -c "
import apt_pkg, subprocess
free = ['flock', '--fcntl', '--nonblock', '$lock', 'true']
lock = apt_pkg.get_lock('$lock')
assert lock > 0 and subprocess.run(free).returncode != 0
import os; os.close(lock)
assert subprocess.run(free).returncode == 0"
}

updates_accept() { # router. Kea must be included, and the days must be right
  local timer=/etc/systemd/system/apt-daily-upgrade.timer.d/routemox.conf days
  days=$(sed -n 's/^OnCalendar=\(.\+\)/\1/p' $timer)
  python3 -c 'import apt_pkg; apt_pkg.init(); assert "--force-confold" in apt_pkg.config.value_list("Dpkg::Options")' || return
  unattended-upgrade --dry-run --debug >"$work/updates" 2>&1
  grep 'Allowed origins' "$work/updates" | grep 'Debian Backports' || { cat "$work/updates"; return 1; }
  systemd-analyze verify --man=no apt-daily-upgrade.timer && systemd-analyze calendar "$days" || return
  [[ $days = "$([ "$1" = a ] && echo Mon || echo Tue)"* ]]
}

only_tailscale() { # apt reads the source, and would take one package from there but no other
  mkdir -p /usr/share/keyrings
  python3 - <<'PYTHON' || return
import sys
from pathlib import Path
sys.path.insert(0, "/src")
from routemox.download import fetch_bytes
from routemox.generate.tailscale import APT_SOURCE, KEYRING, SOURCE, SOURCES
Path(KEYRING).write_bytes(fetch_bytes(f"{SOURCE}/trixie.noarmor.gpg", 100000))
Path(SOURCES).write_text(APT_SOURCE)
PYTHON
  apt-get -q update 2>&1 | tee "$work/apt"
  ! grep -E '^(W|E):' "$work/apt" || return
  apt-get -s install --no-install-recommends tailscale tailscale-archive-keyring | grep '^Inst tailscale ' || return
  python3 -c "
import apt, sys
from pathlib import Path
cache = apt.Cache()
named = {o.origin for p in cache for v in p.versions for o in v.origins if o.site == 'pkgs.tailscale.com'}
assert named == {'Tailscale'}, named  # what the pattern for automatic updates says
theirs = {p.name for p in cache if any(o.site == 'pkgs.tailscale.com' for v in p.versions for o in v.origins)}
wanted = {p.name for p in cache if p.name in theirs and p.candidate}
print(sorted(theirs), sorted(wanted))
sys.exit(wanted != {'tailscale', 'tailscale-archive-keyring'})" || return
  unattended-upgrade --dry-run --debug 2>&1 | grep 'Allowed origins' | grep Tailscale
}

postfix_accepts() {
  postconf -n >"$work/postconf" 2>&1
  cat "$work/postconf"
  ! grep -E 'warning|fatal' "$work/postconf" && postfix check
}

blocks_names() { # the real Unbound, with a small list, and then with one that someone tampered with
  local result
  (cd /src && python3 -c "
from routemox import blocklist
from routemox.generate import dns
from pathlib import Path
Path(dns.LIST_FILE).write_text(dns.zone(['ads.example', 'small.oisd.nl'], 1))")
  unbound -d &
  sleep 2
  (cd /src && python3 - <<'PYTHON'
import socket, subprocess, sys, time
from pathlib import Path
from routemox import health
from routemox.generate import dns

def answer(name):
    """The code, and how many records."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(15)
        s.sendto(health.question(name), ("127.0.0.1", 53))
        got = s.recv(4096)
    return got[3] & 15, int.from_bytes(got[6:8], "big")

def reload(zone=dns.LIST_ZONE):
    return subprocess.run(("unbound-control", "auth_zone_reload", zone), check=False).returncode

NOT_THERE = (3, 0)
wrong = [n for n in ("ads.example", "x.ads.example") if answer(n) != NOT_THERE]
if answer("small.oisd.nl")[0] == 3:  # Routemox needs it, whatever the list says. Without internet it is another error
    wrong.append("small.oisd.nl")
Path(dns.LIST_FILE).write_text("$TTL 30\n@ SOA a. b. 2 1 1 1 1\n@ NS a.\nbank.example A 192.0.2.1\nads.example CNAME evil.example.\n")
if reload():
    wrong.append("reload")
wrong += [n for n in ("bank.example", "ads.example") if answer(n)[1]]  # never sent to another address
Path(dns.LIST_FILE).write_text("damaged ??? (\n")
if not reload():
    wrong.append("a damaged list goes unnoticed")
# off and on again: it stops if the module for policy zones goes away with them
conf = Path("/etc/unbound/unbound.conf.d/routemox.conf")
on = conf.read_text()
for text in (on.split("\nrpz:")[0] + "\n", on):
    conf.write_text(text)
    if subprocess.run(("unbound-control", "reload_keep_cache"), check=False).returncode:
        wrong.append("reload_keep_cache")
    time.sleep(2)
    if subprocess.run(("unbound-control", "status"), check=False).returncode:
        wrong.append("it has stopped")
# records of a domain of one's own: the code, and the addresses
def addresses(name, kind=1):
    asked = health.question(name)[:-4] + bytes([0, kind, 0, 1])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(15)
        s.sendto(asked, ("127.0.0.1", 53))
        got = s.recv(4096)
    size, rest, found = {1: 4, 28: 16}[kind], got[len(asked):], []
    for _ in range(int.from_bytes(got[6:8], "big")):  # each with a pointer to the name, which has 2 bytes
        found.append(socket.inet_ntop({1: socket.AF_INET, 28: socket.AF_INET6}[kind], rest[12 : 12 + size]))
        rest = rest[12 + size :]
    return got[3] & 15, found

for name, kind, wanted in (
    ("home.example.com", 1, (0, ["10.10.10.50"])),
    ("a.b.home.example.com", 1, (0, ["10.10.10.50"])),
    ("a.b.home.example.com", 28, (0, ["fd12:3456:789a::50"])),
    ("vault.home.example.com", 1, (0, ["10.10.10.51"])),
    ("vault.home.example.com", 28, (0, [])),
    ("x.vault.home.example.com", 1, (3, [])),
    ("www.example.com", 1, (0, ["10.10.10.50"])),
    ("www.example.com", 28, (0, [])),  # and nothing from upstream
):
    if addresses(name, kind) != wanted:
        wrong.append(f"{name} {kind}: {addresses(name, kind)}")
# names of DHCP clients go in and out, and a reload forgets them
from routemox import names, settings
site = settings.load(Path("/src/tests/data/site.yaml").read_text())
clients = names.Names(site, list)
def there():
    return names.parse(clients.unbound("list_local_data"))
before, client = there(), "10.10.10.120"
lease = {"hostname": "tv", "ip-address": client, "subnet-id": 4095, "hw-address": "02:00:00:00:99:01"}
lease |= {"cltt": int(time.time()), "valid-lft": 3600, "state": 0}
clients.ask = lambda: [lease]
clients.look()
new = {r: s for r, s in there().items() if r not in before}
if new != {(f"tv.{site.domain}.", "A", client): names.TTL, (names.backwards(client), "PTR", f"tv.{site.domain}."): names.TTL}:
    wrong.append(f"names: {new}")
if answer(f"tv.{site.domain}") != (0, 1):
    wrong.append("the client's name is not answered")
subprocess.run(("unbound-control", "reload_keep_cache"), check=False)
if there() != before:
    wrong.append("a reload keeps the names")
clients.look()
if len(there()) != len(before) + 2:
    wrong.append("the names are not back after a reload")
# beside a record from the settings, only the one record goes
own = f"routemox.{site.domain}."
clients.unbound("local_datas", [names.line((own, "A", client))])
clients.at = 0
clients.look()
if [v for (o, k, v) in there() if o == own and k == "A"] != [v for (o, k, v) in before if o == own and k == "A"]:
    wrong.append("a record beside one from the settings")
clients.ask = list
clients.at = 0
clients.look()
if there() != before or answer(f"tv.{site.domain}") != NOT_THERE:
    wrong.append("the name stays after the lease")
print(wrong)
sys.exit(bool(wrong))
PYTHON
  )
  result=$?
  kill %% && wait
  rm /var/lib/unbound/routemox-list.zone
  return $result
}

shape() {
  ip link show ifb4wan >/dev/null 2>&1 || ip link add ifb4wan type ifb || return 77
  ip link set ifb4wan up
  tc qdisc replace dev wan root cake || return 77 # this kernel has no CAKE
  tc -batch /etc/routemox/shaping.tc || return 1
  # Are the tins of uploads in the order of metrics.TINS? Each has its own share of the speed (tc-cake(8), diffserv4)
  (cd /src && tc -json -statistics qdisc show dev wan | python3 -c '
import json, sys
from routemox import metrics
[cake] = [q for q in json.load(sys.stdin) if q["kind"] == "cake"]
rates = [t["threshold_rate"] for t in cake["tins"]]
parts = {"bulk": 1 / 16, "best": 1, "video": 1 / 2, "voice": 1 / 4}
print("the share of each tin:", [round(r / max(rates), 3) for r in rates])
sys.exit([round(r / max(rates), 2) for r in rates] != [round(parts[t], 2) for t in metrics.TINS])')
}

stands_by() { # what live.py tells nft, on a firewall that was just loaded, and again
  (cd /src && python3 - "$1" <<'PYTHON'
import json, subprocess, sys
from pathlib import Path
from routemox import settings
from routemox.generate import firewall

site = settings.load(Path(sys.argv[1]).read_text())

def there():
    done = subprocess.run(("nft", "--json", "list", "set", "inet", "routemox", firewall.STANDBY), capture_output=True, text=True, check=True)
    return set(next(p["set"] for p in json.loads(done.stdout)["nftables"] if "set" in p).get("elem", []))

assert there() == set()
for active in (False, False, True, True):
    subprocess.run(("nft", firewall.standby(site, active)), check=True)
    assert there() == (set() if active else firewall.gateway_cards(site)), there()
PYTHON
  )
}

blocks_devices() { # what blocked.py tells nft: twice, with a pause, a block for good, and an address
  (cd /src && python3 - "$1" <<'PYTHON'
import json, subprocess, sys, tempfile, time
from pathlib import Path
from routemox import blocked, settings

site, now = settings.load(Path(sys.argv[1]).read_text()), time.time()
folder, memory = (Path(tempfile.mkdtemp()) for _ in range(2))
known = next(r for r in site.reservations if r.mac and r.address)
entry = {"n": 1, "at": now * 1000, "minutes": None, "until": None, "allowed": False, "by": "x", "on": "a"}
pause = {**entry, "minutes": 30, "until": now + 1800}
(folder / blocked.NAME).write_text(json.dumps({known.mac: entry, "02:00:00:00:00:99": pause}))

def there(name):
    done = subprocess.run(("nft", "--json", "list", "set", "inet", "routemox", name), capture_output=True, text=True, check=True)
    elements = next(p["set"] for p in json.loads(done.stdout)["nftables"] if "set" in p).get("elem", [])
    return {e["elem"]["val"] if isinstance(e, dict) else e: isinstance(e, dict) for e in elements}  # has it an end?

for _ in range(2):
    assert blocked.load(site, folder, memory, leases=lambda: [])
    assert there("blocked") == {known.mac: False, "02:00:00:00:00:99": True}, there("blocked")
    assert there("blocked4") == {str(known.address): True}, there("blocked4")
(folder / blocked.NAME).unlink()
assert blocked.load(site, folder, memory, leases=lambda: [])
assert there("blocked") == there("blocked4") == {}
PYTHON
  )
}

backs_up() { # the real sftp and SSH server, with the line for authorized_keys that the page shows
  local home=/home/keeper
  id keeper >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin keeper
  mkdir -p /run/sshd "$home/.ssh" /etc/routemox/backup
  ssh-keygen -q -t ed25519 -N '' -f "$work/theirs"
  printf '%s\n' "Port 2222" "ListenAddress 127.0.0.1" "HostKey $work/theirs" "PidFile $work/sshd.pid" "Subsystem sftp internal-sftp" \
    "PasswordAuthentication no" "UsePAM yes" >"$work/sshd_config" # as in Debian: without PAM, an account needs a password
  /usr/sbin/sshd -f "$work/sshd_config" || return
  sleep 1
  (cd /src && python3 - "$home" <<'PYTHON'
import subprocess, sys
from pathlib import Path
from routemox import offsite, setup
from routemox.history import Entry
from routemox.machine import run
from routemox.settings import Backup

home, folder = Path(sys.argv[1]), Path("/etc/routemox")
key = offsite.scan("127.0.0.1", 2222)
assert key and key.startswith("ssh-ed25519 "), key
place = Backup("127.0.0.1", 2222, "keeper", "a/routemox", key)
setup.host_key(Path("/"), run, f"/etc/routemox/{offsite.KEY}")
one, two = (Entry(n, f"2026-12-30T00:00:0{n}.000Z", "x", "change", f"domain: d{n}\n") for n in (1, 2))
problem, said = offsite.send(place, folder, [one])
assert problem == "refused", (problem, said)  # its key is not there yet
allowed = home / ".ssh/authorized_keys"
allowed.write_text(offsite.authorized((folder / f"{offsite.KEY}.pub").read_text()) + "\n")
assert allowed.owner() == allowed.parent.owner() == "root"  # as the guide says
for _ in range(2):  # the second time, the folder and the files are there already
    assert offsite.send(place, folder, [one, two]) == (None, ""), offsite.send(place, folder, [one, two])
there = {p.name: p.read_text() for p in (home / "a/routemox").iterdir()}
assert there == {offsite.file_name(e): offsite.content(e) for e in (one, two)}, there
other = Path("/etc/ssh/ssh_host_ed25519_key.pub")
if not other.exists():
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other.with_suffix("")))
wrong = Backup("127.0.0.1", 2222, "keeper", "a", " ".join(other.read_text().split()[:2]))
problem, said = offsite.send(wrong, folder, [one])
assert problem == "other-key", (problem, said)
problem, said = offsite.send(Backup("127.0.0.1", 2222, "keeper", "/root/x", key), folder, [one])
assert problem == "not-written", (problem, said)
problem, said = offsite.send(Backup("127.0.0.1", 2223, "keeper", "a", key), folder, [one])
assert problem == "no-answer", (problem, said)
# what the key must not be able to do
at = ("-P", "2222", "-i", str(folder / offsite.KEY), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null")
name = f"a/routemox/{offsite.file_name(one)}"
for command in (f"rm {name}", f"rename {name} b", f"get {name} /tmp/x", f"rmdir a/routemox", f"ls a"):
    done = subprocess.run(("sftp", "-b", "-", *at, "keeper@127.0.0.1"), input=command + "\n", capture_output=True, text=True, check=False)
    assert done.returncode, command
done = subprocess.run(("ssh", "-p", "2222", *at[2:], "keeper@127.0.0.1", "id"), capture_output=True, text=True, check=False)
assert "uid" not in done.stdout, done.stdout
assert len(list((home / "a/routemox").iterdir())) == 2
# whoever has the key must not be able to allow more with it
more = Path("/tmp/more")
more.write_text(allowed.read_text().split('" ', 1)[1])
def replace():
    return subprocess.run(("sftp", "-b", "-", *at, "keeper@127.0.0.1"), input=f"put {more} .ssh/authorized_keys\n", capture_output=True, text=True, check=False).returncode
before = allowed.read_text()
assert replace() and allowed.read_text() == before
subprocess.run(("chown", "-R", "keeper:", str(allowed.parent)), check=True)
assert replace() == 0 and allowed.read_text() != before  # without root as the owner, it works: that is why
PYTHON
  )
  local result=$?
  kill "$(cat "$work/sshd.pid")"
  return "$result"
}

asks_for_a_certificate() { # does the real uacme know the options of acme.py? Without a server, it must end with an error
  mkdir -p "$work/acme/private" && openssl ecparam -genkey -name prime256v1 -noout -out "$work/acme/private/key.pem" || return
  local said
  said=$(uacme -c "$work/acme" -a https://127.0.0.1:1/ -h /bin/true -d 30 -t EC issue router.example.com 2>&1)
  [ $? = 2 ] && ! grep -qi "usage\|unrecognized\|invalid" <<<"$said" && return
  echo "$said"
  return 1
}

load() { # settings, router
  local name=$1 router=$2 out label
  label="$name/$router"
  out=$(mktemp -d)
  if ! (cd /src && python3 -m routemox generate "$work/$name.yaml" --router "$router" --out "$out"); then
    echo "FAILED $label generate"
    failed=1
    return
  fi
  rm -f /etc/systemd/network/*
  cp -R "$out/etc/." /etc/
  check "$label nftables" nft -f /etc/routemox/firewall.nft
  check "$label nftables again, as at boot" nft -f /etc/nftables.conf
  [ ! -e /etc/routemox/firewall-log.nft ] || check "$label nftables: firewall log" nft --check -f /etc/routemox/firewall-log.nft
  [ "$label" != pair/a ] || check "$label stands by" stands_by "$work/$name.yaml"
  [ "$label" != pair/a ] || check "$label blocks devices" blocks_devices "$work/$name.yaml"
  [ "$label" != pair/a ] || check "$label backs up to another machine" backs_up
  [ "$label" != pair/a ] || check "$label asks for a certificate" asks_for_a_certificate
  check "$label keepalived" keepalived --config-test --use-file /etc/keepalived/keepalived.conf
  check "$label kea" kea-dhcp4 -T /etc/kea/kea-dhcp4.conf
  check "$label unbound" unbound-checkconf
  [ "$label" != pair/a ] || check "$label blocks names" blocks_names
  check "$label chrony" chronyd -p -f /etc/chrony/chrony.conf
  check "$label nginx" nginx -t
  check "$label networkd" networkd_accepts
  check "$label units" systemd-analyze verify --man=no chrony.service ssh.socket routemox-control.socket \
    routemox-web.socket routemox-control.service routemox-web.service routemox-watch.service routemox-mdns.service \
    routemox-monitor.socket routemox-monitor.service routemox-logs.service \
    routemox-connection.socket routemox-connection.service routemox-firewall-log.service \
    systemd-networkd-wait-online.service unattended-upgrades.service routemox-tailscale.service
  if [ -f "$out/etc/apt/preferences.d/routemox-tailscale" ]; then
    check "$label only Tailscale comes from its source" only_tailscale
    rm /etc/apt/sources.list.d/tailscale.sources /etc/apt/preferences.d/routemox-tailscale
  fi
  check "$label updates" updates_accept "$router"
  check "$label a shutdown during an update" waits_for_an_update
  check "$label sysctl" sysctl -e -p /etc/sysctl.d/60-routemox.conf
  [ -f "$out/etc/ssh/sshd_config.d/routemox.conf" ] && check "$label sshd" sshd -t
  if [ -f "$out/etc/routemox/ssh/config" ]; then
    check "$label sshd for people" sshd -t -f /etc/routemox/ssh/config
    check "$label sshd units" systemd-analyze verify --man=no routemox-ssh.socket routemox-ssh@.service
    check "$label keys for sshd" ssh-keygen -l -f /etc/routemox/ssh/authorized_keys
  fi
  [ -f "$out/etc/radvd.conf" ] && check "$label radvd" radvd --configtest -C /etc/radvd.conf
  [ -f "$out/etc/postfix/main.cf" ] && check "$label postfix" postfix_accepts
  if [ -f "$out/etc/conntrackd/conntrackd.conf" ] && [ "$router" = a ]; then
    check "$label conntrackd" starts conntrackd -C /etc/conntrackd/conntrackd.conf
  fi
  if [ -f "$out/etc/routemox/miniupnpd.conf" ]; then
    check "$label mapping table" nft -f /etc/routemox/mapping-start.nft
    check "$label miniupnpd" port_mapping_starts
    check "$label mapping table removed" nft -f /etc/routemox/mapping-stop.nft
    check "$label miniupnpd unit" systemd-analyze verify --man=no miniupnpd.service
  fi
  if grep -q '^qdisc' /etc/routemox/shaping.tc; then
    shape >"$work/log" 2>&1
    case $? in
      0) echo "OK $label shaping" ;;
      77) echo "SKIPPED $label shaping: not in this kernel" ;;
      *) echo "FAILED $label shaping"; sed 's/^/    /' "$work/log"; failed=1 ;;
    esac
  fi
}

check "packages" install_packages
check "no package is missing afterward" nothing_missing
[ $failed = 0 ] || exit 1
dpkg-query -W -f '    ${Package} ${Version}\n' nftables keepalived conntrackd kea-dhcp4-server unbound chrony radvd \
  nginx postfix miniupnpd-nftables systemd
check "test network" make_network

cp /src/tests/data/site.yaml "$work/pair.yaml"
sed '1i routers: 1' "$work/pair.yaml" >"$work/alone.yaml"
python3 - "$work" <<'PYTHON'
import sys
from pathlib import Path

import yaml

work = Path(sys.argv[1])
site = yaml.safe_load((work / "pair.yaml").read_text())
wan = site["connections"]["main"]
# as little as possible: one router, one untagged network, IPv4 only, plain HTTP
small = {
    "routers": 1,
    "connections": {"main": {"mac": wan["mac"], "ipv6": {"enabled": False}}},
    "networks": {"home": {"vlan": "untagged", "third_octet": 0, "size": 16, "web_page": True}},
    "web_page": {"https": {"enabled": False}, "http": {"enabled": True}},
}
(work / "small.yaml").write_text(yaml.safe_dump(small, sort_keys=False))
# the other choices: a custom certificate, HTTP and HTTPS, the other mail port, ping answered, DNS intercepted
site["web_page"] = {"https": {"enabled": True, "certificate": "custom"}, "http": {"enabled": True}}
site["email"]["provider"] = "smtp.example.com:465"
wan["answer_ping"], wan["drop_private_sources"] = True, False
wan["address"], wan["gateway"] = "203.0.113.5/29", "203.0.113.1"
site["time"] = {"servers": ["ntp1.example.com", "ntp2.example.com"]}
site["mdns"] = {"enabled": True, "networks": list(site["networks"])}
site["firewall_log"] = {"enabled": True, "internet": True}
site["dns"]["intercept"] = {"enabled": True, "networks_left_out": ["guest"], "devices_left_out": ["server", "printer"]}
site["reservations"] += [
    {"name": "by-id", "client_id": "ff:00:00:00:01:02:03", "network": "guest", "note": "only its name"},
    {"name": "by-id-too", "client_id": "01:02", "address": "10.10.10.79"},
    {"name": "only-named", "mac": "02:00:00:00:00:79", "network": "guest"},
]
site["networks"]["guest"]["lease_minutes"] = 5
site["tailscale"] = {"enabled": True, "name": "house"}
site["dns_provider"] = {"service": "cloudflare"}
site["wireguard"] = {
    "enabled": True,
    "third_octet": 77,
    "can_reach": ["home"],
    "web_page": True,
    "devices": [{"name": "phone", "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "host": 2}],
}
(work / "other.yaml").write_text(yaml.safe_dump(site, sort_keys=False))
site["web_page"]["https"] |= {"certificate": "lets-encrypt", "name": "router.example.com", "terms_accepted": True}
(work / "named.yaml").write_text(yaml.safe_dump(site, sort_keys=False))
PYTHON

# What a site adds later: a certificate and an email login.
mkdir -p /etc/routemox/tls /etc/routemox/secrets /etc/routemox/link /run/chrony /run/sshd
ssh-keygen -q -t ed25519 -N "" -f /etc/routemox/link/key
# What systemd and Debian's own start scripts do when the services start.
install -d -m 750 /run/kea /var/lib/kea
cp /usr/share/dns/root.key /var/lib/unbound/root.key
echo '[smtp.example.com]:587 user:made-up' >/etc/routemox/secrets/email-login
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=custom" -keyout /etc/routemox/tls/custom.key \
  -out /etc/routemox/tls/custom.crt 2>/dev/null
cat /etc/routemox/tls/custom.crt /etc/routemox/tls/custom.key >/etc/routemox/tls/lets-encrypt.pem
for script in routemox routemox-check routemox-notify; do
  printf '#!/bin/sh\nexit 0\n' >"/usr/local/sbin/$script"
  chmod 755 "/usr/local/sbin/$script"
done

# These two are judged by the messages they print, so make sure a mistake is noticed.
mkdir -p /etc/systemd/network
printf '[Match]\nName=wan\n\n[Network]\nNoSuchSetting=yes\n' >/etc/systemd/network/99-broken.network
if networkd_accepts >/dev/null; then echo "FAILED networkd mistakes go unnoticed"; failed=1; else echo "OK networkd mistakes are noticed"; fi
printf 'compatibility_level = 3.6\nno_such_setting = yes\n' >/etc/postfix/main.cf
if postfix_accepts >/dev/null 2>&1; then echo "FAILED postfix mistakes go unnoticed"; failed=1; else echo "OK postfix mistakes are noticed"; fi

check "set up" set_up
load pair a
load pair b
load alone a
load small a
load other a
load named a

cp -R /src "$work/src"
check "tests" sh -c "cd $work/src && python3 -m pytest -q -n auto -p no:cacheprovider tests"
exit $failed
