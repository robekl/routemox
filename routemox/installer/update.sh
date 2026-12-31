#!/bin/sh
# Runs inside a router, for `./install update`. Every version has a folder of its own, and /opt/routemox is a link to the
# one in use, so changing it is one step that either happened or did not (rename(2)).
#   use FOLDER ROUTER   put a new version in place, on trial: /opt/routemox-old is a link to the old one until `finish`
#   back                put the old one in place again. Still a trial, until it runs
#   finish [FOLDER]     end the trial: the one in place stays. With FOLDER, only if that one is in place and on trial
#   guard               a service runs this while there is a trial: without `finish`, the router goes back by itself
# The router must be restarted after `use` and `back`.
# The version that was replaced stays, for `./install back`: /opt/routemox-previous is a link to it, and site.yaml in its
# folder has the settings of that moment.
set -eu
here=${ROUTEMOX_FOLDER:-/opt/routemox}
commands=${ROUTEMOX_COMMANDS:-/usr/local/sbin}
settings=${ROUTEMOX_SETTINGS:-/etc/routemox/site.yaml}
old=$here-old
previous=$here-previous

# point_to FOLDER [LINK]
point_to() {
  ln -sfn "$1" "$here.next"
  mv -T "$here.next" "${2:-$here}"
}

set_up() {
  if [ -d "$here/sbin" ]; then install -m 755 "$here"/sbin/* "$commands/"; fi
  "$commands/routemox" setup --router "$(cat "$here-router")"
}

# Folders are named after what is in them, so their names begin with a hexadecimal digit.
remove_others() {
  for folder in "$here"-[0-9a-f]*; do
    if [ -d "$folder" ] && [ ! -L "$folder" ] && [ "$folder" != "$(readlink "$here")" ] &&
      [ "$folder" != "$(readlink "$previous")" ]; then rm -r "$folder"; fi
  done
}

case $1 in
use)
  if [ -L "$old" ]; then
    echo "an earlier update is still on trial"
    exit 1
  fi
  echo "$3" >"$here-router"
  cp -p "$settings" "$(readlink "$here")/site.yaml"
  sync -f "$2" # or a power cut could leave empty files
  ln -s "$(readlink "$here")" "$old"
  systemctl start --no-block routemox-guard.service
  point_to "$2"
  set_up
  ;;
finish)
  if [ -n "${2:-}" ]; then
    if [ ! -L "$old" ] || [ "$(readlink "$here")" != "$2" ]; then
      echo "this router has gone back already"
      exit 1
    fi
  fi
  # First, because after a power cut in between, the guard still goes back. If it is impossible, for example because the
  # disk is full, no version is kept rather than a wrong one.
  if [ -L "$old" ] && [ "$(readlink "$old")" != "$(readlink "$here")" ]; then
    point_to "$(readlink "$old")" "$previous" || rm -f "$previous"
  fi
  rm -f "$old"
  # From here on it is decided. The rest is tidying up, and may fail.
  systemctl stop --no-block routemox-guard.service || true
  remove_others || true
  ;;
back)
  if [ -L "$old" ]; then
    point_to "$(readlink "$old")"
    set_up
  fi
  ;;
guard)
  # The service says how long (generate/services.py). During a trial it comes from the other version, which may not say it.
  sleep "${ROUTEMOX_GUARD_SECONDS:-600}"
  if [ -L "$old" ]; then
    echo "the update was not finished: going back"
    sh "$0" back
    rm "$old"
    systemctl reboot
  fi
  ;;
*) exit 2 ;;
esac
