# Firewall

What gets in, what gets out, and which devices are kept off the internet.

## Firewall

The firewall (nftables) is always on. It checks each new connection against the rules in this section, for IPv4 and IPv6, and drops
everything that no rule accepts. Once a connection is accepted, its packets pass in both directions, and so do ICMP errors that belong
to it. Packets that conntrack counts as `invalid` are dropped.

**Connections through the router:**

| From | To | What happens |
|---|---|---|
| A network | The internet | Accepted, unless you turned off internet access for the network. IPv4 goes out with the public address (NAT) |
| A network | Private addresses behind the WAN, such as the modem's page at `192.168.100.1` | Accepted only for networks that may open the web page. Others get an error at once |
| A network | Another network | Dropped, unless you allow it for the whole network (`can_reach`) or for one device (an exception) |
| A network | A port forward at the public IPv4 address | Accepted for every network with internet access, see [Port forwards from inside](#port-forwards-from-inside) |
| The internet | A device | Dropped, except for port forwards, ports that you opened for IPv6, automatic port mappings, and ping over IPv6 with `ping_devices` |
| Anywhere | Anywhere | Dropped if the source address is wrong: one that does not belong to the network it comes from, or one of your own addresses from the internet |

**Private addresses behind the WAN** are more than the modem's page: the network of another router in front of this one, and services that some
providers run there, such as television or telephone. A network or a WireGuard device that needs one of them has to be allowed to open the web
page. IPv6 addresses of a router in front of this one are public, so they count as internet.

Three more checks come before these rules: [source addresses from the internet](#source-addresses-from-the-internet),
[known attackers](#known-attackers) and [blocked devices](#blocked-devices). With [DNS interception](dns.md#dns-interception) on, DNS
queries to servers on the internet go to the router instead.

**Connections to the router itself:**

| From | What is accepted |
|---|---|
| Every network | DHCP, DNS, NTP and ping, and WireGuard's port while WireGuard is on |
| Networks that you choose | The web page, the email relay and SSH, and mDNS for device discovery |
| Devices that you list | Requests for automatic port mapping |
| The internet | Answers of the provider's DHCP and DHCPv6 servers, WireGuard's port while WireGuard is on, and ping only with `answer_ping`, up to 10 new pings a second |
| The other router, on your networks | VRRP. While [Tailscale](remote-access.md#tailscale) is on, also the web page and SSH, at the gateway address of the first network that may open the web page |
| The other router, on the sync link | SSH, the sync of leases and connection states, the report of each second, and ping |
| Every network card | The ICMPv6 messages that IPv6 depends on: neighbor discovery, router discovery and multicast group membership (MLD) |

- **Only at the router's addresses in the device's own network:** this counts for DNS, NTP, the web page, the email relay, SSH and port
  mapping. The exception is a web page with a certificate from Let's Encrypt: its name leads to one address for all networks that may
  open the page.
- **WireGuard:** its devices are treated like a network of their own, see [WireGuard](remote-access.md#wireguard). They also reach the router at
  its gateway address in the first network, because the name `routemox.home.arpa` leads there.
- **Not filtered:** connections that the router itself opens, for example to the DNS service or for updates.

**Which addresses devices use** is noted by the firewall too, in sets of their own for each network (`seen4_…` and `seen6_…`): the MAC address and the IP address of whoever begins a connection or asks whether
an IPv6 address is free. They decide nothing. The list of devices is made from them, see [Monitoring](monitoring.md#the-json).

## Firewall log

Off after the installation (`firewall_log`, page "Monitoring"). With it, each router writes down what its firewall blocks, and why:

```
BLOCKED reason=no-rule from=guest to=home protocol=tcp source=10.10.30.9:40112 destination=10.10.10.50:22 mac=02:00:00:00:00:62 packets=1
```

| `reason` | Why it was blocked |
|---|---|
| `no-rule` | No rule allows it. "May reach" or an exception would |
| `wrong-source` | The sender's address does not belong to where it came from, see [Source addresses from the internet](#source-addresses-from-the-internet) |
| `private-address` | The network may not reach private addresses behind the WAN, such as the modem's page |
| `to-attacker`, `from-attacker` | The other side is on a list of [known attackers](#known-attackers) |
| `blocked-device` | You took internet access from the device |
| `mapping-too-long` | The device asked for an open port (NAT-PMP) for a longer time than is allowed |

- **`from` and `to`** name a network, `internet`, `router`, `(vpn)` for WireGuard or `(sync)` for the link between the routers.
- **Where it is:** in the router's systemd journal, `journalctl -t routemox-firewall-log`. If a [syslog server](monitoring.md#logs-to-a-syslog-server) is set up, it goes there too. The page "Monitoring" shows what devices tried in the
  last day, from both routers, or since the router's last start.
- **Attempts from the internet** are only counted at first, because there are many at every public address. `internet: true` writes them down too.
- **Repeats** of the same attempt get one line a minute, with the number of packets.
- **Limits:** the firewall hands over up to <!-- log_each -->6 packets a minute from each device and from each address on the internet (IPv6: from each /64), after the first 10. Each side gets at most <!-- log_lines -->300 lines an hour, and each device <!-- log_one -->60 of them. So a flood neither fills
  the disk nor pushes older messages out of the journal. One from the internet does not hide what a device at home tried, and one noisy device does not hide another, unless it
  forges thousands of MAC addresses. The line about what was left out then shows that something is going on.
- **Nothing is left out in silence:** a line such as `LEFT-OUT from=internet packets=1019871` says how many more were blocked.
- **Not in the log:** packets of connections that have ended, broadcast and multicast, what comes for a blocked device, and IPv6 through WireGuard.

The firewall blocks the same with the log and without it. The program that reads the packets has no rights while it does so, because anybody on the internet can choose what is in them.

## IPv6

IPv6 is on after the installation. It works alongside IPv4 and fails over together with it.

- **From the provider:** the active router requests an address and a delegated prefix by DHCPv6. Both routers use the same DUID and IAID
  and never release the prefix, so the provider should give the new active router the same prefix after a failover.
- **For each network:** one /64 of the delegated prefix, by a fixed subnet ID (`ipv6_subnet`), so it stays the same after a failover. If
  the provider delegates only one /64, only the network with subnet ID 0 gets global IPv6 addresses. The others keep IPv4.
- **For devices:** SLAAC only, no DHCPv6. Devices keep their IPv6 addresses and their default router at a failover, because both routers
  announce themselves with the same link-local address and the same virtual MAC address.
- **Local addresses:** each network with IPv6 also gets a /64 of a ULA prefix (RFC 4193), so devices reach the router's DNS server over
  IPv6 without internet access too. The install script makes this prefix once, and Routemox never changes it.
- **If the provider changes the prefix,** the active router tells devices at once to stop using the old one, also after a restart, and
  repeats that for a day (RFC 9096, section 3.5). Devices that miss it drop the old addresses after 90 minutes at the
  latest. The router does the same if the prefix is missing for 10 minutes while IPv4 works.
- **If the provider has no IPv6,** the router does not announce itself as a default router, so devices do not wait for IPv6.
- **To open a port,** turn on IPv6 for a port forward. There is no NAT for IPv6, so the firewall opens the port of the device itself
  (`to_port`). It knows the device by the last 64 bits of its address (`ipv6_suffix`), because the prefix can change. So the device needs
  a static interface identifier.
- **Ping from the internet** reaches no device, unless you turn on `ping_devices` ("Let ping over IPv6 from the internet reach devices" on the page "Internet"). Then echo
  requests pass to the networks that may use the internet, up to 10 new pings a second. RFC 4890 recommends letting them through because they help to find faults, but others can then find
  out which addresses are in use. Messages that IPv6 depends on, such as "packet too big", always get through.
- **An exception for a single device** covers IPv6 only if the device's reservation has an `ipv6_suffix`.
- **Failover:** IPv6 connections are synced to the idle router too. If the active router loses only its IPv6 internet access, it does not
  hand over.

## Source addresses from the internet

On after the installation (`drop_private_sources`). The firewall drops new packets from the internet whose source address cannot belong
to a host there, even if a port forward would let them in. Such an address is forged or comes from a misconfigured network.

| Source address | Dropped |
|---|---|
| `0.0.0.0/8`, loopback, multicast and reserved | Always |
| IPv6 outside global unicast, NAT64, ULA and link-local | Always, except `::`, which duplicate address detection uses |
| Private (RFC 1918), CGNAT (`100.64.0.0/10`), link-local, benchmarking and `192.0.0.0/24` | Unless the router's own WAN address is such an address too, as behind another router: then neighbors with these addresses are normal |
| ULA (IPv6) | Unless the packet is sent to a ULA, link-local or multicast address |

- **Still accepted:** answers, ICMP errors from a provider's routers with private addresses, and the provider's DHCP server.
- **Not on the list:** documentation addresses such as `192.0.2.0/24`, because the lab uses them as its internet.
- **Turn it off** if your provider reaches the router from private addresses, for example for monitoring. Also turn it off if your
  provider's router passes the public address on to Routemox (IP passthrough) and devices connected to your provider's router use your port forwards.

The ranges come from the IANA IPv4 and IPv6 Special-Purpose Address Registries, read in December 2026.

## Known attackers

Two carefully kept lists of networks are on after the installation. Their makers share them with everybody, which deserves thanks. The firewall drops new connections from these networks, even if a port forward
would let them in.

| List | What is on it | What is blocked |
|---|---|---|
| DROP of the [Spamhaus Project](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (`spamhaus`) | Networks that belong to criminals, about 1,850 in December 2026, IPv6 included | Connections in both directions |
| The recommended block list of [DShield](https://www.dshield.org/), from the SANS Internet Storm Center (`dshield`) | The 20 networks (/24) that attacked most in the last three days | Connections from there. Your devices can still use servers there: such a network can also hold hacked servers that somebody needs |
| A list of your own choice (`link`), for example the [CINS Army list](https://cinsscore.com/) | A text file at an `https://` address, with one address or network at the beginning of each line | Connections from there |

- **Exceptions:** for the addresses and networks in `allow`, no list counts.
- **If a device tries to reach a network on DROP,** the router refuses at once, so the device does not wait. The page "Internet" shows
  which devices tried this within the last day, with up to 20 addresses for each and a button to allow an address. After a failover, the
  other router begins with an empty memory. The timeline and the email alerts name each device once a day.
- **Updates:** the active router gets the lists once a day, and the other one copies them over the sync link. After a failure, it waits an
  hour before it asks the same maker again. The makers ask for no more than that (Spamhaus: once a day, and never more than once an hour;
  DShield: at most once an hour).
- **A bad list is not used,** and the last good one stays. A list is bad if it is cut off, far too short or too long, less than half as
  long as the last one, or names more than 2 percent of all addresses. After 14 days, a much shorter list is believed.
- **A mistake in a list cannot cut you off:** the router leaves out networks larger than a /10 (IPv6: /19), networks that are not on the
  internet, and those that overlap with your own. If the lists cannot be loaded, all other rules of the firewall still count.

**Terms of the makers** (read in December 2026): each router downloads the lists itself. Routemox contains no copy.

- Spamhaus offers DROP free of charge to everybody, asks for credit, and wants the date and the copyright to stay with the data; the page
  shows both. Its [terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) forbid the use of its name for advertising.
- DShield asks for attribution and forbids reselling the data. Its [API page](https://isc.sans.edu/api/) allows commercial use, "for
  example to protect your own company's network", but also names a license that excludes commercial use (CC BY-NC-SA 4.0), and so does
  the file itself (2.5). If you use Routemox in a business and that matters to you, turn this list off.

## Blocked devices

On the page "Devices", you can take internet access from a device for 30 or 60 minutes, or until you allow it again. On the command line,
use `routemox block MAC`, with `--minutes N` for up to 7 days, and `routemox allow MAC`. Up to 200 devices can be blocked at the same time.

- **What it does:** nothing passes between the device and the internet, over IPv4 and IPv6, open connections, port forwards and automatic
  port mappings included. The device still reaches the router and your networks as before: it can send DNS queries, and also email
  through the router's email relay.
- **It counts at once,** without a confirmation, because one click takes it back. It is not a setting, so it is neither in the history nor
  in a backup. The timeline says who blocked which device.
- **By MAC address,** in whichever network the device is:
  - A phone that changes its MAC address is not blocked anymore.
  - A laptop has one MAC address for Wi-Fi and another one for its cable. Block both.
  - Devices behind a router or access point with NAT share its MAC address, so they are blocked together.
- **On both routers:** the list survives a restart and a failover. A router that was off gets the changes when it is back. After more than
  30 days off, it could bring back a block that you removed.
- **IPv6 from the internet:** the router learns a blocked device's IPv6 address from the first packet that the device sends to the
  internet. Until then, packets from the internet still reach the device there, but its answers do not get out.
- **If the firewall does not accept the change,** the page says so, and the router tries again every minute.

## Port forwards from inside

On after the installation (hairpin NAT, `hairpin_nat` of the connection). A name such as `cloud.example.com` leads to your public IPv4
address. A device at home that uses this name reaches the port forward too, just as someone on the internet does.

- **Who may:** every network with internet access, the guest network included, because everyone on the internet may use the port forward as
  well. This opens nothing else between your networks. `networks_left_out` leaves networks out.
- **From another network, the server sees the device's private address.** If the server trusts private addresses more, for example with pages
  that are open only "at home", it trusts guests too. Then let the server trust only the addresses of your home network, leave the guest
  network out, or turn hairpin NAT off on the page "Port forwards".
- **From the server's own network, the server sees the gateway address.** Otherwise it would answer the device directly, from an address that
  the device never asked.
  - Exclude the gateway address from programs such as fail2ban, which block addresses after failed sign-ins. Otherwise the server could
    lose DNS from the router.
  - RFC 4787 (REQ-9) asks a NAT to show the public address instead. Routemox uses the gateway address because it moves to the other router
    at a failover, so the connection survives. A program that insists on the public address may refuse the connection.
- **IPv6** has no address translation. If a port forward is open for IPv6, its port is open from these networks too.
- **Where it does not work:** if your router has no public address of its own, because it is behind another router or CGNAT; while the WAN has
  no address; and for automatic port mappings.

## Automatic port mapping (NAT-PMP and PCP)

Off after the installation. It lets devices open ports for themselves, with these limits:

- **Only devices that you list,** each with a reserved address, and each only for itself.
- **Only in networks with internet access.** A listed device in another network gets no answer.
- **Only ports from <!-- mapped_ports -->1024 to 65535** (`ports`). You can make this range smaller, not larger.
- **For at most <!-- mapped_hours -->2 hours,** unless the device renews the mapping. You can change this with `lifetime_seconds`, from 2 minutes to 24 hours. If a
  device asks for more with PCP, it gets this time. With NAT-PMP, it gets no answer, so a maximum below 2 hours stops programs that ask for the 2
  hours that the standard recommends (RFC 6886, section 3.3).
- **IPv4 only.** Only a port forward that you add opens a port for IPv6.
- **No UPnP,** and no setting turns it on. NAT-PMP and PCP are on or off together, because miniupnpd has one switch for both.
- **After a failover,** a mapping returns when the device next asks for it: the routers do not sync mappings. A change of other settings
  does not drop them.

## Wake-on-LAN

"Wake" in the list of devices, or `routemox wake MAC`, sends a Wake-on-LAN packet for a device that is asleep or off. The device must have
Wake-on-LAN turned on. No device answers such a packet, so the page says only that it was sent.

The packet goes to every device in the network where this one was last seen (UDP port 9), because a switch no longer knows where a sleeping
device is. From the command line, or if the router does not know the network, it goes into every network. All other devices ignore it.
