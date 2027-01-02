# Installing Routemox

One script, run as root on a Proxmox host. It looks at the host, asks a few questions with suggested answers, shows what it
will make, and starts only after a yes. The new routers stay disconnected until your existing router is off.

Keep your existing router ready until you are sure. The end of "Connect" explains how to go back to it.

**Do you replace another router?** [Coming from another router](switching.md) leads you through the whole change, from what to write down to what to
check at the end. It tells you when to come back here.

## Choose a setup

![The four setups: one router; two routers on one host; two hosts with a small switch between them and the modem; two hosts with a managed switch.](images/setups.png)

| Setup | Requires | Keeps working through |
|---|---|---|
| 1. One router | One host with two network ports | Nothing: no failover |
| 2. Two routers on one host | One host with two network ports | Router updates, a crashed router |
| 3. Two hosts, small switch | A plain switch between the modem and both hosts | Router updates, a crashed router, a failed host, a loose WAN cable at one host |
| 4. Two hosts, managed switch | A managed switch with a VLAN only for the modem | Router updates, a crashed router, a failed host, a loose WAN cable at one host |

**A host with only one network port** works in every setup, but needs a managed switch: the modem gets a VLAN of its own there, as in setup 4.

The modem, the switch and the provider can still fail in every setup. You can start with setup 1 and add the second router
later. Router A then restarts once: for about <!-- restart -->10 seconds there is no internet access, no DNS, no DHCP and no
traffic between your networks. Devices keep their addresses.

## Requirements

**In your home:**

- **An internet connection with DHCP or a static IPv4 address.** IPv6 uses DHCPv6 with prefix delegation.
- **A switch and a Wi-Fi access point.** Routemox replaces only the router. If your existing router is also your Wi-Fi or your
  switch, get an access point or a switch first, or set the existing router to access point mode.
- **The network your Proxmox hosts are in now.** Use the same one for Routemox, and devices with a static address keep it.
  Devices that use DHCP keep theirs if it is in the DHCP range that you choose: `standard` is `.10` to `.99`, and `large` is `.10` to `.253`. They must be on when you
  run `./install connect`, which asks for the addresses in use in networks of up to <!-- searched -->1,022 devices. Others may get another one. The script can take over devices that should keep their address, see
  [Choose the devices that keep their address](switching.md#3-choose-the-devices-that-keep-their-address).
  Routemox takes `.1`, `.2` and `.3` in it, such as `192.168.1.1` to `192.168.1.3`.
  - Your existing router may have the gateway's address, because it will be off. Nothing else may have one of these three. The script asks in the
    network of the Proxmox host whether a device has one, and stops if so. It cannot find devices that are off: check your access points, storage and
    printers.
  - If another device has `.2` or `.3`, choose other addresses for the two routers when the script asks.
  - The gateway will be `.1`. If your existing router has another address, such as `.254`, change the gateway to `.1` on each
    Proxmox host, and on every device with a static address. Change the DNS server too where it is the existing
    router's address. Do that just before you connect. The script points out hosts that need it.
    Devices that use DHCP learn the new gateway when they connect to the network again.

**On each host:**

- **Proxmox VE** <!-- proxmox -->9 and root access.
- **For each router:** up to <!-- cores -->2 cores, <!-- memory_gb -->1 GB of memory and <!-- disk_gb -->4 GB of disk space. The [README](../README.md#containers-instead-of-virtual-machines)
  shows how much of that a router really used when it was measured.
- **A bridge for the WAN,** made in Proxmox under Network before you start.
  - Setups 1 to 3: a bridge with a network port of its own, connected to the modem or the small switch.
  - Setup 4, and any setup with only one network port: the modem's VLAN on a VLAN-aware bridge. It can be the bridge you already use. On the switch,
    make a VLAN only for the modem: untagged on the modem's port, tagged on the port of each host, and on no other port.
  - The host itself must not have an address on the WAN bridge. With an address there, the host would be outside the
    firewall, so the script stops.
- **A bridge for the LAN,** normally the one the host already uses (`vmbr0`).
  - Turn on "VLAN aware" if you want more than one network, or if the sync link between two routers goes over this bridge. The
    script suggests VLAN ID 3999 for it.
  - The switch ports must carry your networks' VLANs.
  - Other containers and virtual machines on this bridge should each have a VLAN ID in Proxmox: that of their network, or `1` for the
    network without a VLAN ID. With none, Proxmox lets them send in every VLAN, also in the sync VLAN and the modem's.
- **Proxmox's firewall off for the routers' network cards,** as it is when `./install` makes them. Routemox has its own firewall. Proxmox's would
  drop DHCP and DNS queries, IPv6 announcements, and packets from the gateway's virtual MAC address. Proxmox's firewall for the host itself is useful, and does not concern
  the routers.
- **With two routers, a sync link that nothing else can reach.** Whoever can send in it can change DHCP leases, and pose as a router that is off.
  - Both routers on one host: a bridge of its own without a network port is best. Make it in Proxmox under Network and leave "Bridge ports" empty.
  - Two hosts: only the ports of the two hosts may carry the sync VLAN. Many small switches without settings pass every VLAN to every port.
    Then use a bridge of its own for the sync link, with a cable from host to host.
- **Internet access during the installation,** through your existing router. The packages come from Debian. The host needs a DNS server that answers: check it
  with `getent hosts deb.debian.org`, and change it under System, DNS in Proxmox. A host that was installed in another network often still has the
  DNS server of that one.

**With two hosts:** hosts in one Proxmox cluster are ready. A cluster is not needed, but without one, root on the first
host must be able to sign in to the second one with an SSH key. Try it once by hand, `ssh root@ADDRESS`, and accept the
host's key.

## Install

1. **Get Routemox** on a Proxmox host, as root. If `git` is missing, `apt update` and `apt install git` add it. Without a Proxmox subscription, `apt update`
   ends with an error (401) about `enterprise.proxmox.com`. That does no harm here: git comes from Debian.

   ```sh
   git clone --branch 13.4 https://github.com/robekl/routemox
   cd routemox
   ```

   This is the newest release. That git then speaks of a "detached HEAD" is right: the folder has exactly this release.

2. **Look first, if you like.** This asks the questions of step 3, then lists every command and changes nothing:

   ```sh
   ./install --dry-run
   ```

3. **Install.** Enter accepts a suggested answer.

   ```sh
   ./install
   ```

   | It asks for | Good to know |
   |---|---|
   | The setup | 1 to 4, from the table under "Choose a setup" |
   | The second host | Its name in the cluster, or its address |
   | Your first network, and its VLAN ID | It suggests the network the host is in. `-` means untagged, which is usual for the first network |
   | The DHCP range | The rest stays free for static addresses |
   | The addresses of router A and router B | `.2` and `.3`, or two others that no device has. You can change them later |
   | For each router: container number, storage, bridges | Suggested from what the host has. If the WAN bridge is VLAN-aware, the script also asks for the VLAN ID of the WAN: the modem's VLAN, or `-` if the bridge is only for the modem |
   | A temporary connection for downloads | Where the new router gets its packages from: the bridge your existing router is on. It is removed afterward |
   | The sync link between the routers | For two routers on one host, a bridge without a port, which the script suggests if there is one. Otherwise a bridge and an unused VLAN ID. That suggestion is right if your switch keeps that VLAN away from all other ports; see "Requirements" |
   | The WAN MAC address | A new one, or your existing router's. Some providers are locked to a known MAC |
   | A static public IP | Only if your provider assigned you one |

   Lines that start with `STOP` must be solved first. `NOTE` only points something out.

4. **Write down what it prints at the end:** the address of the web page and a one-time password.

Your home network works as before, through your existing router.

## Connect

1. If your existing router's address does not end in `.1`, change the gateway and DNS server of the Proxmox hosts now. "Requirements"
   explains why.
2. On the Proxmox host, while the existing router is still on:

   ```sh
   ./install connect
   ```

   It asks the network which device has which address, so that devices keep theirs, and then waits for you. At its end, the installation printed this command, with
   `--host ADDRESS` if the second host is not in the same cluster. If your existing router is also the switch between you and the host, or between the two hosts, run it on the host's own
   screen or in `tmux` (`apt install tmux`): a connection that breaks ends the script, and a new run no longer finds the devices behind that router.
3. Turn off your existing router, or disconnect it. Connect the modem to the hosts' WAN ports: directly in setups 1 and 2, through the switch in
   setups 3 and 4.
4. Answer `y`. The script connects the routers. It stops if something still has the gateway's address, such as an existing router that is on or has become an access
   point. Then run it again. Restart the modem if the router gets no internet access: some modems only serve the first device they see.
5. If your existing router's address did not end in `.1`, reconnect every device that uses DHCP: turn its Wi-Fi off and on, or
   unplug its network cable for a moment. Until then, it looks for the gateway at the previous address and has no internet access.
6. Open the web page, such as `https://192.168.1.1` or `https://routemox.home.arpa`, from your first network. Your browser warns about the self-signed
   certificate. You can upload your own later.
7. Sign in as `admin` with the one-time password, and choose your own.

**To go back to your existing router:** if you changed something on it, such as its address, [Coming from another router](switching.md) says how to
undo that.

1. Run `./install disconnect`, with `--host ADDRESS` if `connect` needed it too. Otherwise router B stays connected,
   and two routers are in each other's way.
   In a cluster of two Proxmox hosts with one of them off, run `pvecm expected 1` first, or Proxmox changes no container.
2. Plug the modem back into the existing router and turn it on. Restart the modem if the existing router gets no internet access.
3. If you changed the gateway or the DNS server of Proxmox hosts and other devices to `.1`, change them back to the existing
   router's address, and reconnect the devices that use DHCP.

## Afterward

On the web page:

- **Overview:** both routers should say that every service works. With two routers, try "Hand over" once.
- **Internet:** to keep latency low during large transfers, turn on traffic shaping with CAKE (SQM) and enter about 90 to 95 percent of the
  speeds you measure.
- **Networks:** add a guest network or a smart-home network. Their buttons suggest a free VLAN ID and range. Set up the
  same VLAN on your switch and access point.
  New networks are isolated until you allow access. For a smart-home network, access from your home network is chosen already.
- **Devices:** reserve an address with one click.
- **Access:** turn on SSH, or reach the routers from anywhere with [Tailscale](tailscale.md).
- **History:** turn on the [automatic backup](maintenance.md#automatic-backup), or download a backup of the settings. Passwords, private keys and
  certificates are not in it. Public SSH keys are.

![An example with three networks: home reaches devices, guest reaches only the internet, and an exception lets guests use the printer at home.](images/networks.png)

**Later:** [Looking after the routers](maintenance.md) explains updates, a lost router, and moving a router to another host.

## Add the second router later

1. **Prepare the host for router B** as "Requirements" describes.
   - Setup 2: router B goes on the host you have.
   - Setups 3 and 4: connect the modem and the WAN port of the first host to the switch, and make the bridges on the second
     host. Router A keeps its WAN bridge. In setup 4, the switch port for the WAN port of the first host must therefore be an
     untagged member of the modem's VLAN.
   - Each host's LAN bridge must be VLAN-aware, unless the sync link has a bridge of its own.
2. **Run `./install` again** on the host with router A. It finds that router, asks where the second one goes, and copies
   the program and the settings. Router A restarts once: for about <!-- restart -->10 seconds there is no internet access,
   no DNS, no DHCP and no traffic between your networks.
3. **Run the `./install connect` command** that it prints. Leave router A on.

## If something goes wrong

- **The installation stops halfway:** it says which step failed, where the full log is, and how to remove what it made. Remove
  the unfinished container, then run `./install` again.
- **No web page:** open it from your first network. Other networks cannot open it until you allow that under Networks.
- **You forgot the password:** `pct exec NUMBER -- /usr/local/sbin/routemox account admin` on the Proxmox host prints a
  new one-time password. `NUMBER` is the container of the active router.
- **You lost your authenticator app** and the recovery codes: another admin can turn the second factor off on the page "Access", or
  `pct exec NUMBER -- /usr/local/sbin/routemox account admin --no-code` does. The password stays.
- **Which router is active, and what fails:** `pct exec NUMBER -- /usr/local/sbin/routemox status`. The line that starts with
  `{"status"` is about the router in this container, and the line that starts with `{"partner"` is about the other one. The
  active router has the `role` `MASTER`. Before `./install connect`, `connected` is `false` and the `role` is `FAULT`: that is right then.
- **What happened on a router:** `pct exec NUMBER -- /usr/local/sbin/routemox timeline`.

## What it changes on the Proxmox host

Besides the containers:

- Two `lxc.hook` lines in a router's `/etc/pve/lxc/NUMBER.conf` say what the host does each time it starts the router: load the
  kernel modules that the router needs (`macvlan`, `sch_cake`, `ifb`, `act_mirred`, `wireguard` and `nfnetlink_log`), turn off IPv6 for the host itself on
  the WAN if the host has a network card there, and tell the router its container number. The lines belong to the container and go away with it.
- `/etc/sysctl.d/60-routemox-BRIDGE.conf` turns off IPv6 for the host itself on the WAN bridge. This file is not needed in
  setup 4 when the host has no card of its own on the modem's VLAN.
- Proxmox's Debian 13 template is downloaded if it is not there yet.

## Remove Routemox

1. Go back to the router that you had before Routemox, as "Connect" describes.
2. On each host, remove the router's container with `pct destroy NUMBER --force`, and delete
   `/etc/sysctl.d/60-routemox-BRIDGE.conf`. From its next restart on, the host uses IPv6 on the WAN bridge again.
3. If you used Tailscale, remove the routers under Machines in its admin console.
