#!/bin/bash
# Run on the Proxmox host: put this program on both lab routers and restart them, at the same time.
#   lab/quick.sh           both are on this host
#   lab/quick.sh OTHER     router b is on the host OTHER
cd "$(dirname "$0")/.." || exit 1
there() { if [ -n "$1" ]; then ssh -o BatchMode=yes "root@$1" "$(printf '%q ' "${@:2}")"; else "${@:2}"; fi; }
one() {
  tar -cf - routemox VERSION | there "$3" pct exec "$2" -- tar -xf - -C /opt/routemox &&
    { said=$(there "$3" pct exec "$2" -- "$command" setup --router "$1" 2>&1) || { tail -3 <<<"$said"; false; }; } &&
    there "$3" pct reboot "$2" --timeout 30 &&
    there "$3" pct exec "$2" -- sh -c 'for i in $(seq 40); do "$0" services >/dev/null && exit 0; sleep 0.5; done; exit 1' "$command"
}
command=$(python3 -B lab/names.py command)
read -r a b < <(python3 -B lab/names.py routers)
one a "$a" "" & first=$!
one b "$b" "$1" & second=$!
failed=0
wait "$first" || { failed=1; echo "FAILED: router a"; }
wait "$second" || { failed=1; echo "FAILED: router b"; }
exit "$failed"
