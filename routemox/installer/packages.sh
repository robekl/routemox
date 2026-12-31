#!/bin/sh
# Installs what a router needs on Debian 13. Kea and uacme come from backports: Debian 13 itself has older versions.
# uacme 1.7.6 stops when Let's Encrypt offers a kind of proof that it does not know (its source, read in December 2026).
#   packages.sh missing    only what is not there yet, and no newer versions: the routers update those by themselves
set -eu
export DEBIAN_FRONTEND=noninteractive
# libsasl2-modules: without it Postfix cannot log in at a mail provider ("No worthy mechs found", measured).
needed="python3-yaml iproute2 iputils-ping nftables keepalived conntrackd unbound dns-root-data ca-certificates
  python3-bottle python3-waitress python3-segno wireguard-tools chrony radvd nginx postfix libsasl2-modules miniupnpd-nftables openssh-server openssl
  procps kmod unattended-upgrades"
backports="kea-dhcp4-server uacme"
keep=
if [ "${1:-}" = missing ]; then
  keep=--no-upgrade
  complete=1
  for name in $needed $backports; do
    [ "$(dpkg-query -W -f '${db:Status-Status}' "$name" 2>/dev/null)" = installed ] || complete=
  done
  rm -f /usr/sbin/policy-rc.d # from one that was cut off
  [ -z "$complete" ] || exit 0
fi
# Nothing may start yet: conntrackd and others would run with Debian's example settings (policy-rc.d, invoke-rc.d(8)).
trap 'rm -f /usr/sbin/policy-rc.d' EXIT
trap 'exit 1' HUP INT TERM # dash does not run the one above when a signal ends it (measured)
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
echo "deb http://deb.debian.org/debian trixie-backports main" >/etc/apt/sources.list.d/backports.list
apt-get -q update
[ -n "$keep" ] || apt-get -qy full-upgrade
# shellcheck disable=SC2086  # lists of words
apt-get -qy install --no-install-recommends $keep $needed
# shellcheck disable=SC2086
apt-get -qy install --no-install-recommends $keep -t trixie-backports $backports
apt-get -q clean
