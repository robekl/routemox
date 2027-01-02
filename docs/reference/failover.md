# Failover

How one router takes over from the other, and what the two tell each other.

## One router or two

Routemox runs as a pair, or as a single router without failover: `routers: 2` or `routers: 1`. A single router is for a site with one
Proxmox host, or with no switch to put between the modem and the hosts. You can add router B later.

While no router runs, devices have no internet access, no DNS, no DHCP and no traffic between networks. This document calls that a
**full outage**. With a single router, every update that needs a restart, every crash of the router and every failure of its host is one.

- **Ready for a pair from the start:** a single router already uses the shared gateway address `.1` with its virtual MAC address, and the
  WAN MAC address that a pair shares. Router B's address in every network, `.3` if you chose no other, stays reserved. So devices keep
  their addresses and their gateway when you add router B.
- **The health check of a single router only reports faults.** If the router stepped aside, a small fault would become a full outage. One
  fault does count: if the firewall is not loaded when the router starts, the WAN stays down.
- **Adding router B:** run the install script again, as ["Add the second router later"](../install.md#add-the-second-router-later) says.
  Router A restarts once, a full outage of about <!-- restart -->10 seconds.

## Failover

In a pair, failover is always on. One router is active and the other one is idle. The active role does not move back by itself.

| What happens | What the routers do |
|---|---|
| The active router or its host stops | The other router takes over |
| DNS or DHCP fails on the active router | It hands over, if the other router is well |
| The firewall is not loaded on the active router | It gives up the active role in any case |
| Only the active router loses its connection to the modem | It hands over once, to try the other router |
| The internet provider has an outage | The active role does not move |
| You hand over by hand | The other router takes over |

Internet access over IPv4 is interrupted for about 1 second by a planned handover, and for about 3.5 seconds when the active router or its
host stops. Over IPv6 it takes longer; the times are under ["Measured in the lab"](measurements.md#measured-in-the-lab). DNS queries to the
gateway address and the traffic between networks also wait until the other router has the gateway addresses.

### What moves to the other router

- **LAN:** keepalived (VRRP), a dependable program that many networks use, keeps the gateway addresses of all networks together on the active router. Each one has a virtual MAC address
  that moves with it, so devices keep the MAC address that they know for their gateway. The active router announces these addresses every <!-- gateway_told -->2 minutes,
  so that switches do not forget where they are. The idle router ignores what still arrives for these addresses, as RFC 9568 demands.
- **WAN:** the network card `wan` has the same MAC address on both routers and is down on the idle one. The new active router brings it up
  and asks the internet provider's DHCP server for an address. Both routers use the same client ID and never release the lease, so the
  provider should give both the same public IPv4 address. A static public IP is used without asking.
- **IPv6:** the idle router knows the delegated prefix and announces it to devices as soon as it takes over.
- **Open connections:** conntrackd syncs the states of TCP, UDP, ICMP and ICMPv6 connections, except those to the routers themselves, such
  as to the web page. nftables flow offloading stays off, because offloaded connections cannot be synced.

The idle router's own traffic to the internet goes through the active one, at the gateway address of the first network with internet access.
So at least one network must have internet access.

### Health check

Every 2 seconds, each router checks that its firewall is loaded, that its DNS server answers, and that its DHCP server runs.
A router that becomes active looks at its firewall once more before it brings up the WAN.

- After two failures in a row, the active router hands over, if the other router is well.
- If both routers have a fault, for example after a bad update, the active router stays active: a router without DHCP or DNS is better than
  none. But a router of a pair whose firewall is not loaded gives up the active role in any case.
- A fault of NTP or email does not cause a handover. `routemox services` lists every service that should run and does not.

### Losing internet access

The active router pings the IPv4 addresses of the DNS services that you chose. If none has answered for 6 seconds, it asks the modem: it sends
ARP requests on the WAN for the internet provider's gateway and for `192.168.100.1`, where cable modems answer.

- **If one of them is answered,** the fault is at the internet provider, and the active role does not move.
- **If none is answered for 20 seconds,** for example because a cable is unplugged, the active router hands over once to try the other
  router, if that one is ready to take over.
- **For 30 minutes after a try,** neither router makes another one, so a modem that is off cannot make the active role go back and forth.

### Handing over by hand

Press "Hand over" on the overview, or run `routemox handover` on the active router. The active router checks the other one first:

| It refuses if | What you can do |
|---|---|
| the other router has been silent for 3 seconds, or has a fault of DNS or DHCP | Repair that, or use the forced failover |
| the other router's firewall is not loaded, it lost its LAN connection, or it is not idle | Repair that, or wait until it is idle |
| the other router is in maintenance or has different settings, a change of settings waits to be confirmed on either router, or open connections or DHCP leases are not synced | Override it, on the page or with `--anyway` |

- If the other router has not become active after 4 seconds, the first one takes the active role back.
- **The other router's WAN cable cannot be checked before the handover,** because the WAN of an idle router is down. If the new active
  router gets no internet access and no answer from the modem, it hands back with the one try described under "Losing internet access":
  after 20 seconds, and not if either router made a try in the last 30 minutes.

### Forced failover

"Hand over anyway" on the overview, or `routemox handover --force`, makes the other router active although it has a fault of DNS or DHCP, or
does not answer. The routers never do that by themselves.

- **With a fault,** the other router stays active in spite of it, until it hands over or the fault has been gone for 60 seconds. Then its
  health check counts again.
- **If the other router is silent,** the active router steps aside and looks whether another router answers at the gateway address. If none
  does, it becomes active again after about 10 seconds, a full outage until then. Open connections may break, because their states were
  perhaps not synced.
- **Never** if the other router's firewall is not loaded, or if it lost its LAN connection.

### Maintenance mode

Maintenance mode keeps one router on standby while you work on it or on its Proxmox host. Start and end it with the buttons on the overview,
or with `routemox maintenance a`, `b` or `off`. If the router is active, it first hands over, with the checks under "Handing over by hand".

- **Before you turn the router off, make sure on the overview that it is not active.** It still takes over if the other router stops, or if
  only the other router fails its health check, and then it stays active. If both routers start at the same time, either one may become
  active. To make it idle again, press "Hand over", run `routemox handover`, or start its maintenance once more on the command line.
- **End the maintenance when you are done.** Until then, the router does not help when the active one only loses its internet access, for
  example because its WAN cable is unplugged. There is one exception: if the router in maintenance was active with internet access, and the
  other one took over and has had none since, the active role goes back with the one try described under "Losing internet access".
- **A handover without internet access is taken back:** if the first router had internet access, and the other one reports none within
  <!-- online -->15 seconds, the first one asks for the active role back, and its maintenance does not begin.
  A router in maintenance checks this after every handover by hand.
- **Updates wait:** Debian's automatic updates wait on both routers, for at most <!-- update_anyway -->14 days (see
  ["Debian and its packages"](../maintenance.md#debian-and-its-packages)), and `./install update` refuses to start.
- **It lasts until someone ends it,** also through restarts. Only one router can be in maintenance. If someone changes it on both routers
  while they cannot hear each other, the later change counts, by their clocks.

### Both routers active at once

If the LAN cable of one host comes out, the routers no longer hear each other's VRRP messages, and both become active (split brain). Both
would then use the same MAC address on the WAN, and open connections would break. So one of them gives up (`routemox/apart.py`):

- **How they notice it:** from the reports on the sync link. If that link is down too, each active router sends a beacon on the WAN once a
  second: an ARP request with a few bytes in its padding that are authenticated with the key of this pair. So a router never mistakes a
  neighbor's Routemox for the other router of its pair.
- **Who gives up:** after 3 seconds, the router that fewer devices answer by ARP, or router B if the numbers are equal. It stops its DHCP
  server too, because the other router's DHCP server would not answer while this one runs.
- **When it comes back:** it is the idle router again once it reaches the other one on the LAN. It becomes active if the other router stops,
  or if it later reaches more devices than the active router.
- **Without the sync link,** it cannot see whether the other router still runs. So it becomes active for a few seconds after half a minute,
  and then every 5 minutes, to find out. Connections to the internet may stutter during these seconds, until the LAN cable is back.
- **A router that hears nothing from the other one, and that no device answers,** stays active, because the devices may only be asleep. It
  gives way as soon as it hears the other router again.
- **While only the sync link is down,** the idle router keeps its DHCP server quiet. Otherwise each DHCP server would believe that the
  other one is off, and both would hand out the same addresses.

### VRRP

**VRRP has no authentication** (RFC 9568, section 9). The firewall accepts VRRP messages only from the other router's addresses. That stops
mistakes, but not a device that spoofs one of these addresses, also in a guest network. All networks change over together, so such a device
could make the active router give up its role in all of them, and nobody would have internet access.

- **Priority:** router A has 101 and router B has 100. This only decides which one stays active when two active routers hear each other
  again. With equal priorities, IPv4 and IPv6 could decide differently (RFC 9568, section 6.4.3), and both routers could give up.
- **VRRP number:** each network has one, normally its third octet, or 255 if that is 0. If it is taken, a new network gets a free one. The
  number is also the end of the gateway's MAC address, so a running network keeps it when its third octet changes; the settings then name it
  as `vrrp_id`. You can also set `vrrp_id` yourself. To return to the usual number, set `vrrp_id` to it.

### Changing the routers' own addresses

The two routers change one after the other. For 10 minutes, each router's firewall accepts VRRP messages from the old and the new addresses
of the other one, which also covers the way back when nobody confirms. In the lab, a device lost no packet (December 2026).

- **Refused: a change of the VLAN or the chosen VRRP number of every network at once.** The routers could not hear each other until both have
  the new settings. Change one network after the other. If there is only one, stop the idle router's container in Proxmox, make the
  change, and start the container again: it then gets the new settings from the active router.
- **Refused: an address that the other router still has,** such as swapping the two. The first router would ignore the other one's VRRP
  messages, because they would seem to come from itself. Use two steps, with other addresses in between.

### The untagged network

The untagged network has a network interface of its own, `untagged`, which gets only frames without a VLAN tag. So a guest's DHCP request is
not answered with an address of the home network.

## Restarting after updates

This is always on. Debian restarts a service when it updates the service's own package, but not when it updates a library that the service
uses, such as OpenSSL. Until its restart, the service runs with the old library and the security hole in it. So once a minute, each router
looks for processes that use a file from `/usr` that an update has replaced (`routemox/stale.py`).

- **The idle router** restarts by itself, once for each update. For about <!-- restart -->10 seconds, there is no failover. It waits until apt
  and dpkg have been idle for 2 minutes. For 2 minutes without a break, it must also have been idle, with both routers well, internet access
  and synced DHCP leases. It does not restart during its maintenance, or while a change of settings or a new version of Routemox is on trial.
- **The active router** does not restart by itself. The overview names the services and points to "Hand over". After the handover, this
  router is idle and restarts by itself.
- **A single router,** and a router of a pair whose other router does not answer, does not restart by itself either. The overview has the
  button "Restart now". It causes a full outage of about <!-- restart -->10 seconds with a single router, and a few seconds more in a pair.
- **Not noticed:** updated Python modules, because Python does not keep their files open.

## Between the routers

The two routers of a pair talk over the sync link. It has the addresses `10.255.255.0/30` (`sync_addresses` in the settings file), so the
install script refuses a first network in `10.255.0.0/16`. The link carries, and the firewall accepts only there:

- **Settings,** by SSH, with a key pair that the install script makes and both routers hold. With this key, a router can run only the command
  `routemox answer` on the other one: no shell, no forwarding, no other user. The SSH server for people is another one, see
  ["SSH for people"](remote-access.md#ssh-for-people).
- **DHCP leases and connection states.**
- **A report every second:** the router's role, its failed checks, its internet access, its settings, the state of the sync, and the
  delegated prefix.

**The report of every second is sealed** with the key of the pair (HMAC). So nobody else can make one, change one, or send an old one again
while the other router runs. Setting the clock of a host changes nothing about that. Three limits:

- After 10 seconds without a sealed report, one without a seal counts, because the other router may have an older version.
- If a router starts while its clock is behind, the other one hears it again after 10 seconds. The gateway addresses do not wait for these
  reports, so that causes no failover.
- If a router once ran after a start with its clock ahead, somebody on the sync link who recorded a report then can send it again later. That
  keeps the real reports from counting for 10 seconds each time.

**Only the two routers may be on the sync link.** SSH is encrypted and checks who is there. The copies of leases and connection states are not,
so whoever can send in the sync VLAN can change leases, or bring in connection states that count after a failover. While one router is off, they
can also pose as that router.
["What you need"](../install.md#what-you-need) says how to keep others out.

**The two routers trust each other completely.** Whoever controls one router can read the other router's certificate key, SSH host key, email
login and accounts, replace the accounts, and change the settings.
