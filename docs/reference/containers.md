# Containers, installation and updates

What a router consists of, and what the install script does on the Proxmox host.

## Containers

Each router is an unprivileged Debian 13 container with the network cards `wan` and `inside`, which carries every VLAN. In a pair it also has
`sync`, the link between the two routers.

- **The containers share the kernel of their Proxmox host.** The README compares that with a virtual machine under
  ["What sharing the kernel means"](../../README.md#what-sharing-the-kernel-means). Proxmox says about unprivileged containers: "most
  security issues (container escape, resource abuse, etc.) in these containers will affect a random unprivileged user, and would be a
  generic kernel security bug rather than an LXC issue" (pct(1), Proxmox VE 9.3.1).
- **The Proxmox feature `nesting=1` is on,** because systemd needs it to isolate services. It "will expose procfs and sysfs contents of the
  host to the guest" (pct(1)).
- **systemd-networkd sets up all network cards.** Debian's `networking.service` (ifupdown) is masked, because it would bring the WAN up on
  both routers at boot: Proxmox writes `auto wan` into its configuration (measured).
- **Cores, memory and disk space** are set in `routemox/installer/plan.py`. ["Measured in the lab"](measurements.md#measured-in-the-lab) says
  how much a router really uses.
- **Proxmox HA is not needed,** because the other router takes over. A container stays on its host until
  [you move it](../maintenance.md#move-a-router-to-another-proxmox-host).
- **A router starts first on its host and stops last** (`startup: order=1`), so other guests find DHCP, DNS and the internet sooner. Proxmox starts
  guests without an order after those that have one (pct(1)), but does not wait until the router works. `./install update` sets this only if nobody has set a start order or a delay for the router.
- **The container's notes in Proxmox** name the router and the address of its web page. `./install update` keeps the notes up to date, unless somebody
  has changed them.

### What the host does at each start

Two LXC hooks in the container's own file, `/etc/pve/lxc/NUMBER.conf`, run on whichever host starts the router, also on one that joined the
cluster later (lxc.container.conf(5), "Container hooks"):

- **`lxc.hook.pre-start`** loads the kernel modules `macvlan`, `sch_cake`, `ifb`, `act_mirred`, `wireguard` and `nfnetlink_log`, which a container cannot load
  itself. A host may lack the last two: then only WireGuard or the firewall log does not work. If the host had a network card on the WAN when the router was installed, the
  hook also turns off IPv6 for the host itself on the card of that name.
- **`lxc.hook.autodev`** tells the router its container number, which the overview, `routemox status` and the log show.

**These lines can get lost:** Proxmox leaves out `lxc.` lines when someone other than `root@pam` restores a backup, and at
`pct remote-migrate` (pve-container 6.1.29). Such a router shows no number, and its host does neither of the two things above. Add the lines
again, from the other router's file or from a new installation, and correct the name of the WAN card in them if this host uses another one.

## Services

[Design](../design.md#the-parts) lists the programs in each router. Most of them have a section of their own in the files here. The others:

- **DHCP:** Kea, as a pair in hot standby. Both routers know every lease. Router A normally answers, also while router B is the active router.
  When router A stops, router B answers after about 9 seconds (measured).
- **Upstream DNS:** Unbound forwards queries to Cloudflare, Quad9 or Google (`dns.upstream`), always with DNS over TLS.
- **NTP:** chrony serves the time without setting the clock of the Proxmox host. See [NTP servers](settings.md#ntp-servers).
- **Traffic shaping:** CAKE on `wan` for uploads, and on an `ifb` device for downloads. It shares the bandwidth fairly between devices, not only
  between connections. Uploads have four priority classes by DSCP (`diffserv4`), and TCP acknowledgments that a later one replaces are left out
  (`ack-filter`). Downloads have one class (`besteffort`), and their DSCP marks are cleared (`wash`).
- **Email from devices:** Postfix accepts mail from the networks you choose and hands it to your email provider over TLS, with your login.

## Installing

[`install.md`](../install.md) says how to install Routemox; this section explains how the install script works. `./install` runs as root on a
Proxmox host and needs only the Python that every Proxmox host has. It:

1. looks at the host, and at the second host over SSH, without changing anything;
2. asks its questions, almost all with a suggested answer;
3. checks the answers against what it found, shows what it will make, and waits for a yes. With `--dry-run`, it lists every command instead;
4. creates the containers and installs the packages over a temporary network interface, which it then removes. A router that still has this
   interface was cut off halfway. `./install`, `connect`, `update` and `back` then say so, and how to remove it;
5. waits until every service runs and the two routers reach each other.

### What it checks first

- **It stops before the yes** if a bridge or the storage is missing, if the WAN is not separate from your networks, or if a Proxmox host has
  an address on the WAN bridge, or the address of the gateway or of a router. A guest with one of these addresses, or on the WAN bridge, may
  be your existing router, so the script only points it out.
- **Other devices:** the script asks by ARP whether a device has one of the addresses that the new routers need, before the yes and again
  before it connects them. Then nothing may have the gateway's address either. It cannot find a device that is off, or one in a network in
  which the host has no address.
- **Quorum:** without a majority of the votes in its Proxmox cluster, a host starts no container and changes none. The script would turn a
  router off and not get it on again, so it stops before it begins. In a cluster of two hosts, that is so as soon as one is gone.
  `pvecm expected 1` on the host that is left allows it again.
- **Proxmox's firewall:** `connect`, `update` and `back` point out a router's network card that has `firewall=1`. They go on, because this does nothing
  unless the firewall is also on for the datacenter and for the container.
- **One at a time:** a second `./install` for the same host stops at once and says where the first one runs. If the host that runs the script
  crashes, the other host lets go after a minute. After Ctrl+C, a step that turns a router off and on again still runs to its end.

`./install disconnect` only points out a missing quorum or another `./install` and tries each router all the same, because going back to the
existing router must always be possible. Without quorum, it can only disconnect a router on a host outside that cluster.

### What it changes for the host and your networks

- **The Proxmox host gets no IPv6 on the WAN bridge,** at once and at every boot (`/etc/sysctl.d/60-routemox-BRIDGE.conf`). Otherwise the host
  would give itself a global IPv6 address (SLAAC) and be outside the firewall. The routers' own IPv6 is not affected. If the modem is on a
  VLAN of a shared bridge, only a host with a network card of its own on that VLAN needs this file.
- **Reserved VLANs:** the VLANs for the modem and for the sync link go into `reserved_vlans`, so none of your networks can use them later.

### Connecting

The network cards `wan` and `inside` of a new router start disconnected. On a network in use, the router would otherwise claim the gateway
address and answer DHCP requests next to the router that is already there. `./install connect` connects them when your existing router
is off, and `./install disconnect` disconnects them again.

- The script turns each router off while it connects it, because Kea only listens on network cards that were up when it started.
- `./install connect` also checks that no host has an address on the WAN bridge, that both routers answer, and that neither is a copy of the
  other. Name a host outside the Proxmox cluster with `--host`.
- Only after `./install connect` do you see whether the modem really answers.

### A list of devices

`./install --devices FILE` turns a list of devices into reservations in a new installation.
["Choose the devices that keep their address"](../switching.md#3-choose-the-devices-that-keep-their-address) says how to make the list. A
device whose address does not fit into the first network keeps only its name.

`./install devices` lists the devices in the host's network. It puts a `#` before devices with a "locally administered" MAC address, as phones make them up for each Wi-Fi network. They
get no reservation unless you remove the `#`. The host's own guests are left out of that, because older versions of Proxmox made up their MAC
addresses in the same way.

### Adding the second router, or replacing a lost one

The install script finds out whether the router that is there is A or B, and makes the other one. If the settings already say `routers: 2`, it
asks you whether the other router is gone for good.

- **Version:** the router that was there gets the same version of Routemox as the new one. So the script refuses in the same cases as an
  update, for example while a change of settings waits to be confirmed.
- **New key:** both routers get a new key for the sync link, so a lost router that comes back cannot change the settings of the pair. If the
  script is cut off before the last step, the next command says that the new router has to be removed and made again.
- **What the new router takes over:** the history, the accounts, the certificate, the other private files and all leases. `./install connect`
  waits until the new router could take over.
- **If someone changes the settings meanwhile,** the script stops before it hands out its own, so that change is not lost.
- **The new router's sync link stays disconnected until `./install connect`.** Kea on router B does not answer devices while it hears Kea on
  router A (Kea 3.0 manual, hot-standby). A new router A that no device can reach yet would leave the whole home without DHCP.

### Devices keep their addresses

Kea refuses an address that it does not know (it is `authoritative`), and it could give one that is in use to somebody else, because a device that answers no ping looks as if
it were not there. So `./install connect` asks by ARP which device has which address, before and after the existing router is off, and gives the routers a lease for each while they
are still disconnected (`routemox keep-leases`).

- **These leases last a week,** because devices do not notice the change: they renew only after half of the time that the existing router gave them. From then on, the lease
  time of the network counts. Until then, a device that left is still listed as here.
- **A device that answers for two to four addresses** gets none of them, and nobody else does: a media player, for example, answers for a computer that sleeps. Such a device
  gets another address when it asks the next time. **If it answers for more,** these addresses are left out, and the script says so.
- **Left out** are the addresses that the existing router answers for, those outside the DHCP range, and those with a reservation. Networks larger than a /22 are not asked.

## Updating Routemox

[`maintenance.md`](../maintenance.md) says how to update Routemox and when that is refused; this section explains how an update works.
`./install update` updates Routemox only; Debian's packages update themselves.

1. The install script copies the new version next to the one in use on both routers, installs packages that are missing, and asks the new
   version whether it understands the settings. If anything fails here, both routers go on with the version in use.
2. The idle router switches to the new version and restarts. Its services must run for 8 seconds without a break.
3. The active router hands over, with the same checks as for a handover by hand. If it had internet access before, and the updated router
   does not get it within 30 seconds, the active role goes back.
4. The router that was active before switches to the new version and restarts. In the end, the router that was updated first is active.

- **If anything fails on a router,** that router gets back the version that it had, and restarts. In a pair, the other router does the work meanwhile.
  If a single router gets no internet access with the new version, internet access is interrupted for about a minute.
- **On trial:** a router keeps a new version only once the install script says that it works. If the script is cut off, the router goes back
  by itself <!-- trial -->10 minutes after it started with the new version, and restarts (`routemox-guard.service`).
- **Switching versions is one step:** each version has a folder of its own, and `/opt/routemox` is a link to the one in use. Whatever moment
  the power fails, a complete version is in place.
- **`./install update` refuses to install an older version,** which may not understand the settings. `./install back` checks that.
- **With `--alone`,** the router must be the active one and must not hear the other router. That one would take over during the restart, and
  nobody could tell whether the updated router has internet access.
- **Changed defaults:** the script first lists the defaults that differ between the versions and count for your settings. If you chose a value
  that equals the default, the router does not store your choice, so the value changes with the default. `routemox defaults` prints the
  defaults of the version in use.

### Going back

`./install back` takes the same steps with the version that the last update replaced. Each router keeps only that one, with a copy of the
settings from that moment (`/opt/routemox-previous`).

- **Settings:** if the older version does not understand today's settings, both routers first get the copied ones. This happens while the
  newer version still runs, because it can read both. It is a change like any other and is in the history.
- **If an earlier switch stopped halfway,** the script says so and finishes it: every router gets the version of the active router, which
  switched first. Run `./install back` once more for the other version.

## Rules for new versions

The two routers run different versions for a while during an update, and longer if one of them is off. People can skip versions, and go back.
So every new version of Routemox must work beside each version that was released before it:

- **Settings:** it reads the settings of older versions. The defaults of the settings in `ALWAYS_KEPT` (`settings.py`) never change, because they
  decide which addresses devices have.
- **Between the routers:** it talks to a router with an older version. The older version can work with what the new one wrote to
  `/var/lib/routemox`.
- **Commands:** `routemox` keeps `check`, `confirm`, `defaults`, `handover`, `keep-leases`, `restore`, `services`, `settings`, `setup`, `status` and `wait`,
  with their options, the codes they print and their exit status. `routemox status` keeps `role`, `internet`, `failed`, `unconfirmed`, `held`
  and `at`.
- **Scripts of two versions work together** during an update and when going back. So these stay: the paths of `update.sh` and `packages.sh`,
  the commands of `update.sh`, the option `missing` of `packages.sh`, `ROUTEMOX_GUARD_SECONDS`, the files `VERSION` and `BUILD`, the links
  `/opt/routemox`, `/opt/routemox-old` and `/opt/routemox-previous`, `router` in `/etc/routemox/live.json`,
  `/etc/routemox/link/key.pub`, the folder `/var/lib/routemox/history`, and the copy of the settings, `site.yaml`, in the folder of a
  replaced version.
- **What it knows:** `routemox setup` goes on writing down its services (`services.json`) and its generated files (`files.json`). The other
  version turns off or removes what it does not know.
- **A new private file** counts in `Changes.private` only while a setting is on that older versions refuse. Otherwise the fingerprints of the
  two routers differ, and the older one tries to catch up again and again. If there is no such setting, as for the keys of monitoring systems,
  the file is named in `LATER` in `routemox/change.py`: it then counts only once the other router says in its report that it knows the file.

**What an older router keeps although it does not know it:** new facts in an entry of the history, in a block of a device, in an account and in the
report that the routers send each other every second, and new kinds of changes and events. So a new version may add those, with these limits:

- **Facts that exist already** stay there, also when they are empty, and keep their type. Otherwise an older router counts the entry as
  damaged, or the two routers find different names for it and copy it again and again.
- **A new fact in an entry of the history** is left out where it has nothing to say. Otherwise every older entry gets another name in the new
  version.
- **The name of an entry** and the fingerprint of the history (`Entry.id`, `Changes.digest`) are computed in the same way.
- **A new kind** has at most 30 characters: lowercase letters, digits and dashes, beginning with a letter.
- **An event** has at most 2,000 bytes, and a report must fit into one UDP packet.
- **An account that needs more than a password and a code** says so in the list `needs`. An older router then refuses the sign-in,
  because it cannot ask for what is missing.
