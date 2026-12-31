#!/bin/bash
# Run on your computer: send this folder to the Proxmox host in the lab.
#   lab/push.sh root@HOST
cd "$(dirname "$0")/.." || exit 1
mine=.config/routemox/lab.json
[ -f ~/$mine ] || { echo "$HOME/$mine is missing; see the top of lab/names.py"; exit 1; }
ssh -o BatchMode=yes "$1" "mkdir -p ~/${mine%/*} && cat >~/$mine" <~/$mine &&
  git ls-files -co --exclude-standard -z | COPYFILE_DISABLE=1 tar --no-xattrs -cf - --null -T - | ssh -o BatchMode=yes "$1" 'mkdir -p /root/routemox-lab && tar -xf - -C /root/routemox-lab'
