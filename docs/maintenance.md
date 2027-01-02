# Looking after the routers

Updates, backups, a lost router, and moving one to another host.

## Update Routemox

On the Proxmox host, in the folder you installed from:

```sh
git fetch --tags
git checkout "$(git tag --sort=-version:refname | head -n 1)"
./install update
```

The second line takes the newest release. To take another one, write its number there, such as `git checkout 13.3`. If you use the branch `main`, run `git pull` instead: it can be ahead of the newest release.

![The four steps: copy and check the new version, update the idle router, hand over to it, update the other one.](images/update.png)

- **With two routers,** internet access is interrupted once, for up to <!-- pause -->4 seconds.
- **With one router,** the router restarts. For about <!-- restart -->10 seconds there is no internet access, no DNS, no
  DHCP and no traffic between your networks.
- **Look first:** `./install update --dry-run` lists every command and changes nothing.
- **If your way to the Proxmox host is SSH through the router** (`ssh -J`), start the update in `tmux` on the host (`apt install tmux`). Your session ends when the
  routers change over, and without `tmux` the update stops with it.
- **Defaults that change** are listed before it asks for your yes. What you set to something else stays as it is.
- **A second host outside the cluster** must be named: `./install update --host ADDRESS`.

**If something fails** on a router, that router gets back the version it had. If the new version turns out to have no internet access, the
interruption can last a little over a minute. If the update is cut off, for example because the power fails, the router goes
back by itself after <!-- trial -->10 minutes. At the end, the script says how it went:

| It says | It means |
|---|---|
| The version is in use now | Every router has the new version |
| The version is not in use | Every router has the version it had before |
| One router has the new version, the other one not yet | Both work. Run the command again that you ran: `./install update` or `./install back` |
| One router did not get its version back | That router tries again by itself within <!-- trial -->10 minutes |

**An update is refused** while one of the two routers is off (see below) or in maintenance, while a change of the settings waits to be confirmed, for
about <!-- again -->15 minutes after an update that was cut off, or while another `./install` runs for the same hosts.

### While one of two routers is off

If one router stays off for longer, for example because its host is broken, you can update the other one alone:

```sh
./install update --alone
```

- **The router restarts,** and no other one can take over. For about <!-- without_other -->17 seconds there is no internet access, no DNS, no
  DHCP and no traffic between your networks.
- **If something fails,** the router gets back the version it had, as in any update.
- **When the other router runs again,** run `./install update`. Until then, the two have different versions. Both work, but settings that
  only the newer version knows do not count on the older one, so do not use new functions before both are updated.
- **It is refused** if the router hears the other one over the sync link, because then that one is not off.
- **Proxmox needs its quorum** to start a router. In a cluster of two hosts, run `pvecm expected 1` first on the one that is left.
- `./install back --alone` works the same way.

If the other router is gone for good, [make it again](#replace-a-lost-router). The router that is left gets the new version then too.

## Going back to the version before

If a new version turns out to be worse for you, even weeks later:

```sh
./install back
```

- **A second host outside the cluster** must be named: `./install back --host ADDRESS`.
- **It works like an update:** one router after the other. Internet access is interrupted once: for up to <!-- pause -->4 seconds with two routers, and for
  about <!-- restart -->10 seconds with one. With one router, there is no DNS, no DHCP and no traffic between your networks either.
- **If something fails** on a router, that router gets back the newer version, and the script says how it went, as after an
  update. If the settings from before had to be put back first, those stay in
  use; the script says so, and how to undo that.
- **Your settings stay** if the older version understands them. If you use something that it does not have yet, every router gets
  the settings from when the older version was replaced. The script first lists what that changes, and asks. To get the newer
  settings back later, return to the newer version, and then undo the change "Back to version ..." on the page "History". If
  SSH access was on and the older settings had none, set it up again under "Access" and "Networks".
- **Defaults** become those of the older version again, and what it does not have is no longer there. The script lists both.
- **Only one version is kept,** the one that the last update replaced. `./install back` again, or `./install update`, returns to the
  newer one.
- **What stays as it is:** Debian's packages, the history, the accounts and the certificate.

## Debian and its packages

Debian's packages update themselves at night: router A on Monday, Wednesday and Friday, and router B on Tuesday, Thursday and Saturday. A
night is skipped if the other router is off or has a problem, or if one of them is in maintenance. Once <!-- update_anyway -->14 days have passed
since the first skipped night, updates install all the same. The count starts anew after a night when both
routers were well and none was in maintenance, and whenever maintenance begins. The timeline on the web page lists what was installed.

Kea and uacme, which come from Debian's backports, are updated in the same nights. While Tailscale is on, so is its package, which comes
from Tailscale's own package source.

If a router is restarted while Debian updates are being installed, the restart first waits until the current package is
finished.

Some updates replace a library that running services use. The router that stands by then restarts by itself. If the active router needs a
restart, the page "Overview" says so: hand over, and that router restarts by itself a few minutes later. A single router has the
button "Restart now"; for about <!-- restart -->10 seconds there is then no internet access, no DNS, no DHCP
and no traffic between your networks.

## Release numbers

`13.1` means: based on Debian 13, first release. The second part only goes up, so `13.10` comes after `13.9`. The first
release for Debian 14 will be `14.1`.

The branch `main` can be ahead of the last release and still have its number. To try what is there, use `git checkout main` and `git pull`. `./install update`
notices the difference all the same, because it compares the files.

## Automatic backup

After each change, the active router can copy the settings to a NAS or any Linux machine over SFTP. Everyone who can read the files
there sees the names and MAC addresses of your devices and your notes.

1. **Show the key:** on the page "History", under "Automatic backup", press "Show the routers' key". It is one line that begins with
   `restrict`.
2. **Make a user for this alone** on the other machine, as root. Put the line between the single quotes:

   ```bash
   useradd --create-home routemox
   mkdir -p /home/routemox/.ssh
   echo 'restrict,command="internal-sftp ..." ssh-ed25519 AAAA... routemox' >/home/routemox/.ssh/authorized_keys
   chown -R root: /home/routemox/.ssh
   chmod -R u=rwX,go=rX /home/routemox/.ssh
   ```

   The file must belong to root. Otherwise somebody who controls a router could replace the line, and then do everything that this user
   may do. On a NAS, make the user on its own page, and then set the owner on its command line.
3. **Enter the host and the user** on the page, and press "Show its fingerprint". Compare it with
   `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the other machine, and then press "It is the same: use it".
4. **Turn the backup on and save.** The first copy follows within a minute.

The routers cannot read, delete or rename files there, but someone who controls a router could empty older copies. Snapshots on the other
machine protect them.

## Backups by Proxmox

**With two routers, no backup of the containers is necessary:** the other router has everything.

**With a single router,** a backup of the container saves work after a loss. The automatic backup and a downloaded backup hold the settings, but no passwords, private keys or certificates. A backup of the container
holds those too, so keep it where nobody else can read it.

If your backup job includes the routers:

- **Choose the mode "snapshot",** on a storage that supports snapshots. Proxmox freezes the router for a moment, which did not interrupt the traffic of devices in the lab (see ["Frozen by Proxmox"](reference/measurements.md#frozen-by-proxmox)). A
  snapshot by hand and storage replication freeze the router in the same way.
- **Avoid the mode "stop":** it turns the router off for the whole backup. In a pair, the other router takes over. With a single router, there is no internet access in that time.
- **With two routers, choose different times,** so that one router is always outside the backup.

## Replace a lost router

If you lose one of two routers for good, for example because its host is broken, the other one keeps your home online. You can make the
lost router again beside it, router A as well as router B. This is also how you move a router to another host without a Proxmox cluster:
make the other router active with "Hand over", and then treat this one as lost.

1. **Give Proxmox its quorum back, if it is missing.** In a cluster of two hosts, the one that is left cannot start or change a container
   alone. This command on that host allows it:

   ```sh
   pvecm expected 1
   ```

2. **Remove what is left of the lost router:**
   - **Its host works:** `pct destroy NUMBER --force` on that host.
   - **Its host is gone, and was in the same Proxmox cluster:** delete `/etc/pve/nodes/OLDHOST/lxc/NUMBER.conf` on another host.
   - **Its host is gone, and was not in the same cluster:** there is nothing to remove now. But if you ever repair that host, start it
     without its network cables and remove the router on it before you connect them. Otherwise two routers have the same addresses.
3. **Prepare the host for the new router** as ["Requirements"](install.md#requirements) describes.
4. **Run `./install`** on the host with the router that is left. The script asks whether the other router is gone for good. Answer yes.
   The new router downloads its packages through the one that is left, which then restarts once: for about
   <!-- without_other -->17 seconds there is no internet access, no DNS, no DHCP and no traffic between your networks. A device that asks
   for an address in that time may wait about 30 seconds.
5. **Run the `./install connect` command** that it prints. Leave the other router on.
6. **Look at the overview:** both routers should say that every service works.

The new router gets the settings, their history, the accounts, the certificate and the passwords from the other one. Only Tailscale needs
you: remove the lost router under Machines in Tailscale's admin console, and sign the new one in on the page "Access".

**If somebody else may have the lost router's disk,** for example because its host was stolen, replace the secrets that were on it.
Begin with Tailscale: until you remove the lost router there, it can still take connections in the name of your routers.

- **Passwords of the web page:** everybody chooses a new one on the page "Access". Anyone who uses two-factor sign-in turns it off and on
  again, which makes a new key for the app.
- **Password for email, and token for DNS:** end them at your provider, and enter new ones on the page.
- **A certificate of your own:** revoke it, and paste a new one with a new key.
- **The routers' own keys** are the same on both routers, and the page cannot replace them: those for SSH, WireGuard, the automatic backup
  and the built-in certificate, and the certificate from Let's Encrypt with its key. A new pair makes new ones:
  1. On the page "History", download a backup of the settings. The new installation needs internet access that does not come from these
     routers, for example from the router that you had before Routemox: connect it as "To go back to your existing router"
     under [Connect](install.md#connect) says. Then remove both routers and
     install again.
  2. On the new pair, save the logins that the backup needs, if you use them: the provider and password for email, the DNS provider and its
     token, and your own certificate. Without them the page refuses the backup.
  3. Restore the backup on the page "History".
  4. Turn on SSH again with your keys and networks, and add each WireGuard device again. Put the new line into `authorized_keys` on the
     machine with your backups. If you use Tailscale, remove the other router of the first pair there too, and sign both new ones in on the page
     "Access".

## Move a router to another Proxmox host

Within a Proxmox cluster, a router can move to any host, also to one that joined the cluster after the installation. The kernel modules
are loaded there by themselves: the router's own file in `/etc/pve` tells each host what to do. Without a cluster, make the
router again on the new host, see [Replace a lost router](#replace-a-lost-router).

**From setup 2 to setup 3 or 4,** with both routers on one host now: do not move router B. Its sync link usually reaches only that host.
Instead, connect the modem and the first host to the switch as [Add the second router later](install.md#add-the-second-router-later)
describes. Make router A active with "Hand over", and then make router B again on the second host as under
[Replace a lost router](#replace-a-lost-router). When the script asks for the sync link, it suggests the present one for router A.
Do not accept that if its bridge has no network port: choose a bridge and VLAN ID that reach both hosts. Devices keep their addresses and
their gateway.

1. **Prepare the new host** as ["Requirements"](install.md#requirements) describes. Its bridges need the same names as on the present host, and the same networks behind
   them. The host must not have an address on the WAN bridge: the install script would stop then, but a move does not check it. In
   setup 4, if a host has a network card of its own on the modem's VLAN, that card needs the same name on both hosts.
2. **Copy the file that keeps the host's own IPv6 off the WAN,** if the present host has it:

   ```sh
   scp /etc/sysctl.d/60-routemox-BRIDGE.conf NEWHOST:/etc/sysctl.d/
   ```

3. **If the router is active and there is a second one,** press "Hand over" on the page.
4. **Move the container,** on the present host:

   ```sh
   pct migrate NUMBER NEWHOST --restart
   ```

   - The router is off while Proxmox copies its disk. With a single router, there is no internet access, no DNS, no DHCP and no traffic
     between your networks until the router runs again.
   - If the new host has no storage with the same name, add `--target-storage NAME`.
   - Remove the container's snapshots first, unless its disk is on ZFS, Btrfs or shared storage. Proxmox refuses the move otherwise.
5. **Look at the overview:** every service of the router should work.

Keep the two routers on different hosts, so that one of them survives a crash of a host.
