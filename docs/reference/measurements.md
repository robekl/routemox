# Measurements

What was measured in the lab, and how.

## Measured in the lab

The [lab](../lab.md) has real routers on one or two Proxmox hosts, a pretend internet provider, and devices. All results are from December
2026. The setups are those of the [install guide](../install.md#choose-a-setup).

**"Silence"** is the time in which a device got no answer from a server on the pretend internet: internet access was interrupted for that
long. DNS and the traffic between networks were not timed, except where a section says so. The device sends a packet:

- every 50 ms over IPv4 and IPv6, with open connections beside it, in the tests of failover, cables and updates of Routemox. "Not noticed"
  means no silence longer than 0.5 s;
- every 20 ms over IPv4 in the tests of settings, restarts and maintenance mode. "None" means no silence as long as 0.2 s.

No open connection broke in any test that kept some open, except where a section says so.

## Memory, disk and processor

Two devices and hardly any traffic. Each reading was taken within two minutes after a restart, except where the table says otherwise. The
disk cache is left out.

| Installation and functions | Router A | Router B |
|---|---|---|
| Pair, with the functions that are on after the installation | 147 MB | 145 MB |
| The same pair, while someone uses the web page of router A | 175 MB | 145 MB |
| The same pair, after the DNS server had loaded the DNS blacklist 6 more times | 147 MB | 146 MB |
| Pair, without the DNS blacklist | 64 MB | 63 MB |
| Single router, with the functions that are on after the installation | 140 MB | |
| Single router, without the DNS blacklist | 58 MB | |
| Single router with the smallest set: also without the lists of known attackers, DNS names for DHCP clients and IPv6, and with HTTP instead of HTTPS | 55 MB | |

- **What takes the memory** without the DNS blacklist: Routemox's own watch service 16 MB, the DNS server 14 MB, all other services
  together 24 MB, and about 9 MB that the host's kernel keeps for the container's programs. With the blacklist, the DNS server takes 97 MB.
- **The program that answers monitoring systems** takes 6.4 MB while something asks at least every 10 minutes, and nothing otherwise (January 2027, `lab/monitoring.py`).
- **The program that looks up connections** takes 5 MB, in the same way (January 2027, `lab/monitoring.py`).
- **The program that sends the logs to a syslog server** takes 10 to 11 MB, and nothing while that is off (January 2027, `lab/journal.py`).
- **The program that writes the firewall log** takes 5.4 MB during a flood, and nothing while that is off (January 2027, `lab/refused.py`).
- **Disk cache:** ZFS keeps it in the memory of the host. On other storage, it counts as additional memory of the container, and the kernel
  gives it back when memory is needed.
- **Disk and processor:** up to 456 MB of disk space and 4 percent of one processor core.

## Failover

With DHCP in setup 2 (`lab/drill.py`), with a static public IP on two hosts (`lab/fixed.py`). "Stopped dead" means that the router's
container was killed at once, "gives up in order" that keepalived on the router was stopped.

| | WAN | IPv4 silent | IPv6 silent |
|---|---|---|---|
| Active router stopped dead | DHCP | 3.4 to 3.7 s | 5.4 to 6.4 s |
| Active router gives up in order | DHCP | 0.7 s | 2.4 to 3.7 s |
| Active router stopped dead | Static | 2.8 to 3.1 s | 4.5 to 5.2 s |
| Active router gives up in order | Static | 0.6 to 0.65 s | 2.1 to 2.4 s |

- Routemox turns off duplicate address detection on the WAN, which shortens the IPv6 silence. The rest of the
  IPv6 silence is router discovery and DHCPv6 on the WAN.
- With DHCP, the new active router got the same public IPv4 address and the same delegated IPv6 prefix.
- **A single router** restarts in about <!-- restart -->10 seconds. Most of that is Proxmox restarting the container.
- **A broken DNS server:** while DNS on router A was broken, router B was stopped. Router A took over all the same, after 9 seconds.

### The gateway's MAC address

Measured in January 2027 with `lab/gateway.py`, and before that with a Linux bridge as the switch:

- **Without announcements,** the switch forgot the gateway's virtual MAC address 5 minutes after the last packet from it, and then sent what devices sent to the gateway to every port.
  With one announcement every 2 minutes, it never did.
- **An idle router that answered such packets** sent an error for 2 of 20 connections that were just being opened. It ignores these packets, so there is no error.

## Pulled cables and power failures

Two hosts, setups 3 and 4 (`lab/cables.py`). In the lab, tunnels join the networks of the hosts, and turning one off stands for pulling a
cable. For "loses power", all tunnels were turned off and the router's container was killed at once; no real host was switched off.

| What happened | Longest silence, IPv4 and IPv6 |
|---|---|
| The active router's host loses power | 3.3 s and 6.7 s |
| The active router is restarted in an orderly way | 0.9 s and 3.4 s |
| The LAN cable of the active router's host comes out, also if it carries the sync link too | 3.4 to 6.6 s and 6.7 s |
| The only cable of the active router's host comes out, with all networks on it | 3.4 s and 6.6 s |
| The WAN cable of the active router's host comes out | 27 s and 29 s, including the deliberate wait of 20 s |
| The sync link between the routers is cut | not noticed |
| Any cable of the idle router's host comes out | not noticed |

- When the cable was put back or the host came back, it was not noticed in any of these cases.
- Devices got addresses by DHCP while a LAN cable was out.
- After the long silence with the WAN cable out, a program may have to wait for as long again until TCP repeats its data.
- With the LAN cable and the sync link both out, the router that was cut off became active for 9 seconds, twice in 6 minutes, to see whether
  the other one still ran. One of the two times was measured, and devices did not notice it.
- **Without the protection against two active routers** (see [Both routers active at once](failover.md#both-routers-active-at-once)), putting the LAN cable back broke open
  connections, and a loose cable at the *idle* router's host interrupted internet access for 5 to 12 seconds.

## Frozen by Proxmox

A backup or a snapshot freezes the programs of a container, but not the kernel, which goes on passing packets. Measured in January 2027 on ZFS, while a device sent a ping to the internet every 20 ms:

| The active router | Frozen for | Longest time without an answer |
|---|---|---|
| Snapshot by hand | 0.12 s | 0.03 s |
| Backup, mode "snapshot" | less than 1 s | 0.05 s |
| Backup, mode "suspend" | about 1 s | 0.04 s |
| Frozen by hand. The other router was active too, from about 3.5 s on | 32 s | 0.02 s |

If the freeze lasts longer than about 3.5 seconds, the other router becomes active too. Afterward, router A is the active one, because it has the higher priority.

## Losing internet access

| What happened | What the routers did |
|---|---|
| Outage at the internet provider, modem still answering | The active role did not move |
| WAN cable out on the active router only | The other router took over. Internet access was back after 32 s, including the deliberate wait of 20 s |
| Modem off, right after a try on the other router | The active role did not move, and services in the home network kept working. Internet access was back 3 s after the modem was on again |

## Changing settings

From `lab/changes.py`:

| | Takes | Longest silence |
|---|---|---|
| Add a network with IPv6 | 17 s | none |
| Remove this network again (undo) | 10 s | none |
| Add a port forward | 8 s | none |
| The idle router cannot use the new settings | 3 s, and the change was refused | none |
| Nobody confirms the change | both routers went back by themselves | none |
| The other router was off during the change | it fetched the change 16 s after its start | none |

- **From DHCP to a static public IP** and back worked while the pair ran (`lab/fixed.py`).
- **Other addresses for both routers** (`lab/addresses.py`, two hosts, without IPv6): no packet was lost, nor on the way back.

## Updating Routemox

Two hosts (`lab/update.py`). The last column is from the same tests by hand with a single router.

| The new version | Result | Longest silence, IPv4 and IPv6 | With a single router |
|---|---|---|---|
| Works | the update took 91 s | 0.9 s and 3.3 s | 10 s |
| Cannot read the settings | refused before anything changed | none | |
| Has a service that keeps crashing | the router went back to the version that it had | none | |
| Gets no internet access | the active role went back, then the version | 38 s and 39 s | 67 s |
| Works, but the install script was killed halfway | the updated router went back by itself | 0.9 s and 3.4 s | |
| Gets no internet access, and the install script was killed | the router went back by itself | | 83 s, with 60 s instead of 10 minutes until it goes back |

- **The real 10 minutes** until a router goes back by itself were tried once, on the idle router.
- **Going back to the older version** (`./install back`) took 91 s, and 104 s when the older version did not know a setting in use. The
  longest silence of the update and going back together was 0.9 s over IPv4 and 3.4 s over IPv6.

## Restarting after updates

Two hosts (`lab/outdated.py`). The test replaced OpenSSL's library, as an update does.

| What happened | Longest silence |
|---|---|
| The idle router restarted by itself, after 132 s, and was ready again 9 s later | none |
| Handover before the restart of the active router | 0.7 s |
| "Restart now" while the other router was off | 13 s and 16 s |
| Update of Routemox while the active router used the replaced library (`lab/update.py`) | 0.9 s over IPv4, 3.4 s over IPv6 |

"Restart now" is a full outage (see ["One router or two"](failover.md#one-router-or-two)), but only internet access was measured.

## A lost router

Two hosts (`lab/again.py`). The device sent a packet every 50 ms over IPv4 and IPv6 and kept connections open. While a router was made again,
another program on it asked for an address all the time.

| What happened | Longest silence |
|---|---|
| A lost router was made again, and the other one restarted once | 17 s |
| The new router was connected | not noticed |
| Handover to the new router | 1.1 s over IPv4, 3.4 s over IPv6 |
| One router was updated while the other one was off | 17 s |

Open connections survived. While a router was made again, the longest time between two DHCP answers was 27 s.

## Maintenance mode

Two hosts (`lab/upkeep.py`). Starting maintenance on the active router interrupted internet access for 0.7 s. Shutting that router down
afterward and starting it again caused no silence. When the other router's connection to the modem was cut, the first one had the active role
back after 20 s.

## DNS blacklist

Unbound 1.26.3 with the list of about 71,000 names.

| Memory of Unbound | |
|---|---|
| After a restart with the list, also after loading the list 6 more times | 97 MB |
| After a restart without the list | 14 MB |
| After a reload without the list | 103 MB, so Routemox restarts Unbound instead |
| With 1.9 million names | more than 1 GB, so a list has an upper limit |

- **Loading the list** takes 1.3 s. Some DNS queries wait that long, and none is lost.
- **After both routers had lost their list** (`lab/blocking.py`, two hosts), the active router had it again after 4 s and the idle router
  after 10 s. The longest wait for a DNS answer was 1.0 s, no query was lost, and the active role did not move.
- **A damaged list file** leaves Unbound without any list, and `unbound-checkconf` still ends with success. So the router puts the last good
  file back.

## DNS names for DHCP clients

Two hosts (`lab/clients.py`): a new device's name works on both routers after 1 to 3 s. After Unbound restarts or reloads, the names are
back after 1.1 s.

## Device discovery (mDNS)

Two hosts, with a made-up phone and printer (`lab/discovery.py`): mDNS queries and responses pass over IPv4 and IPv6 as described under
["Device discovery"](dns.md#device-discovery-mdns), also right after a handover. The mDNS service uses 6 MB of memory.

## Source addresses from the internet

The test sent packets with nine source addresses, two of them real, to a forwarded port (`lab/sources.py`). With the protection on, only
those with the two real addresses reached the device. With it off, all nine did, so the kernel drops none of them by itself.

## Known attackers

Packets with a source address from each list did not reach a forwarded port; with the lists off, they did (`lab/attackers.py`). A connection
to an address on DROP was refused in less than 0.1 s.

## Services

Real traffic between the pretend internet and devices (`lab/services.py`):

- **Shaping** at 50 Mbit/s for downloads and 10 Mbit/s for uploads: one connection got 41 Mbit/s down and 8 Mbit/s up.
- **NTP:** the time that a device got was right to within 2 to 13 ms.

## Tailscale

From a third device with four new connections a second:

| | Only the active router offers the service | Both offer it, as Routemox does |
|---|---|---|
| Handover | 10 s without answers | one try without an answer |
| A router stopped dead | 2.5 s (router B) or 12.5 s (router A) | 12.5 s if Tailscale used this router, otherwise nothing |

The 12.5 seconds are the time until Tailscale notices that a device is gone.
