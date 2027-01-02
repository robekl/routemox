# Design

What Routemox is made of, how the parts work together, and why it was built this way. The files under [`reference/`](reference/)
have the details of each part.

## The idea

A home or a small office depends on its router. When the router stops, for an update or because its host fails, everything stops.
Two routers solve that, but most internet connections have only one public IP address, and it can change. Routemox is a pair of routers
for exactly that case. They take turns with one connection, and devices notice little when the other one takes over. In the
[lab](reference/measurements.md), internet access was interrupted for a few seconds, or for about 30 seconds when only the WAN cable came
loose. Open connections survived.

Four goals decide what is built and how:

- **Light:** a router is a container with a few well-known programs, not a virtual machine.
- **Hard to break:** every change of the settings is tried first, and undone by itself if nobody confirms it.
- **Useful right after the installation:** what most people need is on. Everything else is one switch away.
- **Nothing hidden:** the settings are one text file, and every program can be looked at with its usual tools.

## The parts

![Two routers on two Proxmox hosts. Only the active router is connected to the internet. The private sync link between the routers syncs settings, connection states and DHCP leases.](images/overview.png)

- **Two routers,** each an unprivileged Debian 13 container. Both are complete: either one can do all the work alone.
- **One of them is active.** Its WAN is up, and it holds the gateway address of every network. The other one is idle and ready.
- **A sync link** between the two carries settings, connection states and DHCP leases. Nothing else may be on it.
- **Proxmox** only starts the containers. The routers have no login for it, so somebody who breaks into a router has no key to the hosts.

Most functions are done by excellent open-source programs that many networks rely on, nearly all of them from Debian:

| Function | Program |
|---|---|
| Who is active | keepalived (VRRP) |
| Firewall and address translation | nftables |
| Open connections on both routers | conntrackd |
| DHCP | Kea, as a pair |
| DNS and blacklist | Unbound |
| Time | chrony |
| Traffic shaping | CAKE, in the kernel of the Proxmox host |
| Outgoing email for devices | Postfix |

Routemox itself is the part around them. It turns the settings into the configuration of each program, watches whether everything works,
decides when to hand over, and serves the web page. It is written in Python and needs no database. See
[Containers, installation and updates](reference/containers.md), [DNS, NTP and device discovery](reference/dns.md) and
[Web page, timeline and email alerts](reference/web-page.md). Other programs can read its state, see [Monitoring](reference/monitoring.md).

## One router or two

Routemox also runs as a single router. It then uses the same gateway addresses and MAC addresses as a pair would, so a second
router can be added later without any device noticing more than a short interruption. The install script offers
[four setups](install.md#choose-a-setup), from one router on one host to two hosts with a managed switch. Inside, the routers of all setups with a pair are
configured the same. See [One router or two](reference/failover.md#one-router-or-two).

Some single points of failure remain: the modem and the internet provider in every setup, the switch between the modem and the hosts in
setups 3 and 4, and the host in setups 1 and 2. In setup 1, the router is one too.

## Failover

The routers must look like one device from both sides:

- **To your devices,** the gateway is one address with one MAC address. Both move to the router that becomes active.
- **To your internet provider,** both routers have the same MAC address and the same DHCP client ID, and only one is connected at a time.
  So the provider sees one customer device and normally gives it the same public address.
- **Open connections through the routers survive,** because the idle router already knows them. Connections to a router itself end, such as SSH to it or
  [through it with `ssh -J`](reference/remote-access.md#ssh-for-people).

The active role moves when a router stops, when one of its important services fails and the other router is well, or when only its own
connection to the modem is broken. It does not move back by itself: a router that keeps failing must not disturb the network again and
again. If both routers have a fault, the active one stays active, because a router with a fault is better than none. Only a router whose firewall is not loaded gives up in any case.

The hardest case is two routers that cannot hear each other. Each could believe that it is alone, and two devices with one address would
break the connection for both. So they look for each other in several ways, and one of them gives up by a fixed rule. See
[Failover](reference/failover.md).

## Security

- **Closed from the outside.** No new connection from the internet reaches a device or a router unless you allow it. The web page is never
  open to the internet.
- **Networks are separate.** Devices in one network reach another one only where you say so.
- **Little trust between the parts.** The program that reads requests from browsers has no rights of its own. It hands them to a second
  program, which checks every one again.
- **Debian's updates come by themselves,** at night, one router at a time. You update Routemox itself with one command.
- **Secrets stay out of the history and out of backups of the settings.** A backup of the container that Proxmox makes does contain them,
  so protect it like the router.

Three limits come from the design. The two routers trust each other completely, so whoever controls one of them controls both. The containers share the kernel of the Proxmox host; the [README](../README.md#what-sharing-the-kernel-means)
explains what that means. And whoever can send on the sync link can change DHCP leases there, and pose as a router that is off, so the
[install guide](install.md#what-you-need) says how to keep others off it. See [Firewall](reference/firewall.md) and
[Remote access](reference/remote-access.md).

## Settings and changes

All settings are in one file, which is the same on both routers. It holds only what somebody changed. Everything else follows
the defaults of the version in use, so an update can improve a default without touching what you set to something else.

A change goes through the same steps, whether it comes from the web page or the command line:

1. The settings are checked as a whole.
2. The idle router tries them first. If one of its services fails, the active router never uses them.
3. The active router uses them too.
4. Somebody has to confirm that everything still works. Without that, both routers go back by themselves.

So a mistake that locks you out repairs itself. Each confirmed change is an entry in a history with the complete settings. Undoing a change
adds a new entry and never erases one. See [Settings](reference/settings.md).

## Three levels

A router has more settings than most people want to see. So the settings are on three levels:

1. **Just works:** on after the installation, without questions.
2. **Easy to enable:** one switch and a few simple choices.
3. **Full control:** the values that Routemox picked, under "Advanced options" or in the settings file.

The [table](reference/settings.md#three-levels) shows them for each function.

## Decisions and what they cost

| Decision | Why | What it costs |
|---|---|---|
| Containers instead of virtual machines | Little memory, and packets pass only one kernel | A flaw in the kernel is a flaw in the host |
| One router works, the other one waits | One public address can be in one place only | The second router adds safety, not speed |
| Programs from Debian | Known, maintained, and updated by themselves | Newer functions arrive with Debian's versions |
| No database and no build step | Fewer parts that can fail, and easy to read | Some conveniences are written by hand |
| The active role does not move back | One interruption instead of two | The router you prefer may not be the active one |
| Nobody confirms, so the change goes back | A mistake cannot lock you out | Every change needs a second click |
| Blocking lists that rarely block too much | Nobody has to repair websites at home | Some ads get through |
