# DNS, NTP and device discovery

The names in your networks, the DNS blacklist, the time, and finding devices in another network.

## DNS blacklist

The DNS blacklist blocks the names of ads, trackers and harmful sites for every device that uses the router as its DNS server: Unbound
answers that such a name does not exist (NXDOMAIN). It is on after the installation (`dns.blocking.enabled`).

- **The list** is OISD small, a carefully maintained list that rarely blocks something useful (`https://small.oisd.nl/rpz`): about 71,000 names, 4 MB (December 2026). It is under GPL-3.0. The router
  downloads it from there, and Routemox contains no copy.
- **Not blocked:** ads that come from the same name as the web page around them, and anything for a device that asks another DNS server
  (see ["DNS interception"](#dns-interception)), such as an iPhone with [iCloud Private Relay](#icloud-private-relay).
- **Your own entries** (`dns.blocking.allow` and `block`) also count for all subdomains. The first match wins: names that Routemox needs
  itself, names you allow, names you block, the list.
- **What Routemox needs itself is never blocked:** the local domain, the reverse zones, and the servers that it asks, such as those for the
  time, updates, lists and email.
- **Names you block stay blocked without the list,** while ad blocking is off. The router then does not download the list.
- **"Is a name blocked?"** on the web page says which list or setting blocks a name, and has a button to allow it. It also asks the DNS
  server, because a name that is on no list can be a CNAME of one that is.
- **The router does not log DNS queries.** A query log will be supported in a future version, as an option.
- **The list cannot redirect you.** Its format, a response policy zone (RPZ), can also send names to other addresses (Unbound's
  documentation, Response Policy Zones). Routemox takes only the names from it.

**Getting the list:** the active router downloads it once a day, and the idle router copies it over the sync link about a minute later.
So the same names are blocked after a failover. Until a router has its first list, only the names that you typed are blocked. If
something is wrong with a new list, the last good one stays in use, and the web page says why. A router refuses a list if:

- the server does not answer, or redirects to an address without HTTPS;
- the download takes longer than 2 minutes, is larger than 15 MB, or has fewer entries than the list itself says;
- it has fewer than 10,000 or more than 300,000 names, or less than half as many as the last list. Once the last list is two weeks old,
  such a short one is accepted;
- Unbound does not accept it.

**While Unbound loads a list,** some DNS queries wait for about a second ([measured](measurements.md#dns-blacklist)). That happens with a
new list and after changes of DNS settings, but not when you block or allow a name. The health check overlooks DNS faults meanwhile, for
a minute at most, so a slow host does not cause a failover.

**Turning the DNS blacklist off** restarts Unbound, because only that frees the memory. DNS does not answer for a moment, and the cache is
empty afterward.

## DNS names for DHCP clients

A device that calls itself "laptop" can be reached as `laptop.home.arpa`, and a reverse DNS query for its address returns that name.
This is on after the installation (`dns.dhcp_names`).

- **The name** comes from the DHCP request (option 12 or 81), up to the first dot. Letters become lowercase, and everything except
  letters and digits becomes a hyphen: "Kim's Laptop" gets `kim-s-laptop`.
- **How long:** until the lease ends or the device gives its address back. DNS clients may keep an answer for a minute.
- **After a failover,** the names stay the same: each router takes them from its own DHCP server, which knows all leases.
- **IPv4 only:** with SLAAC, a device picks its IPv6 addresses itself and does not tell the router its name with them.
- **Networks left out** (under "Advanced options"): their devices get no names, except those with a reservation. The name of a reservation
  works even while this function is off. Devices in every network can look up all names; the firewall decides which devices they reach.
- **Never given to a device:** `wpad`, `isatap` and `localhost`. Browsers and Windows look for the first two by themselves and trust the
  device that answers ([CERT VU#598349](https://www.kb.cert.org/vuls/id/598349), read in December 2026).
- **Many names in a row:** Unbound frees the memory of a removed record only when it reads its files again. The router makes it do so
  after <!-- names_removed -->100,000 removed records (55 MB, measured in December 2026), in case a device keeps changing its name.

**If several devices use the same name:**

1. The settings come first. The name of a router, a reservation or a local DNS record is never given to another device.
2. Between networks, the one that comes first in the settings wins. So a guest cannot take the name of a device that has a lease in the
   home network, not even with that device's MAC address.
3. In one network, the device that renewed its lease last wins.

**For a name that others rely on, add a reservation,** also one without an address, or a local DNS record. Otherwise another device can take
the name once the first device's lease has ended, or if the first device has a static address and never had a lease.

## Local DNS records and split-horizon DNS

You can give names to addresses yourself (`dns.names`). These records come before the blacklist, the cache and the upstream DNS servers.

**In the local domain,** the first part of the name is enough: `nas` is `nas.home.arpa`. A reverse DNS query (PTR) for the address returns
the name. Records that need their full name, such as `3d-printer.home.arpa` or `nas.example.com`, have no PTR.

**In a domain of your own,** a record has the full name. In your networks, `cloud.example.com` can lead straight to your server, while the
public DNS has your public IP address for it (split-horizon DNS).

- **Choose a subdomain, such as `*.home.example.com`, and not the whole domain.** A local record hides the public records of other types
  for its name, such as MX, TXT, SOA and HTTPS, and a `*.` record also for all names below it. A mail server or certificate client in
  your networks that needs them has to ask another DNS server. With DNS interception on, you must leave that device out.
- **Wildcards:** `*.home.example.com` covers `home.example.com` and every name below it, for example for a reverse proxy. A record with a
  longer name wins over it. Below that longer name, no name exists unless its record begins with `*.` too.
- **IPv4 and IPv6:** a name can have one address of each kind. If it has only one, the router answers that there is none of the other
  kind. Otherwise a public IPv6 address would lead devices around the internal IPv4 address.
- **Aliases:** if the public `cloud.example.com` is a CNAME of `home.example.com`, it needs a local record of its own.

**DNS rebinding protection:** Unbound drops upstream answers with a private address, because a website could use them to reach devices in
your networks. If the public records of your own domain contain private addresses, add the domain under "Domains with private addresses"
(`dns.private_domains`). If those records are CNAMEs, add the domain that they lead to. "Is a name blocked?" on the same page says when a name lost its
address this way, and an admin can allow it there. To find out, the router asks the upstream DNS servers for that name once more.

## DNS interception

Some devices and apps have a hard-coded DNS server, so the DNS blacklist and local DNS records do not work for them. With DNS
interception, the firewall redirects their queries to the router, and the answer seems to come from the server that they asked. It is off
after the installation (`dns.intercept`).

- **Covered:** queries to port 53, over UDP and TCP, over IPv4 and IPv6, to any address outside your networks.
- **Not covered:** DNS over TLS, DNS over HTTPS, [iCloud Private Relay](#icloud-private-relay), and queries to DNS servers in your networks.
- **What may stop working:** a recursive resolver of your own, such as the wonderful Pi-hole with Unbound, because it asks authoritative servers
  directly; zone transfers and dynamic updates (RFC 2136) to an external server; and a device that needs a certain DNS server without a
  VPN. Leave these devices out.
- **Leaving out** (under "Advanced options"): whole networks, and devices with a reservation by MAC address. The firewall recognizes the
  MAC address in every network, so all IPv6 addresses of the device are covered.
- **After you turn it on or off,** a device that keeps a socket open changes over only after a pause of 2 minutes in its queries, or when
  it restarts. Most devices use a new connection for each query and change over at once.

## iCloud Private Relay

Private Relay is Apple's carefully designed privacy service for people who pay for iCloud+. A person turns it on for their iPhone, iPad or Mac, and what goes through it goes
around the DNS blacklist and DNS interception.

**What goes through it,** in [Apple's words](https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/) (January 2027): "web browsing in Safari, DNS resolution
queries, and insecure http app traffic".

| On such a device | The way it takes |
|---|---|
| Websites in Safari | Through the relay, which also looks up the name |
| DNS queries of other browsers and apps | Through the relay, so the blacklist does not see them either |
| Unencrypted connections (HTTP) of apps | Through the relay |
| Encrypted connections of other browsers and apps | Directly, like those of every other device |
| Addresses in your networks, and names that exist only at home | Directly |
| A name that exists at home and on the internet too | Perhaps with the answer from the internet. See below |

**How it gets past the router:** the device opens an encrypted connection to a relay of Apple, which knows your public address, and not which name or website is wanted. Two things go through it, says [Apple's overview](https://www.apple.com/icloud/docs/iCloud_Private_Relay_Overview_Dec2021.pdf) (December 2021):

- **DNS queries** go on to a DNS server on the internet, which does not learn who asked (Oblivious DNS over HTTPS).
- **Websites in Safari and unencrypted connections** go on to a second relay of another company. It connects to the website, and does not know who asked either.

The connection uses QUIC (UDP port 443), and HTTP/2 where QUIC is blocked. So blocking UDP port 443 does not turn Private Relay off.

**Names at home:** the relay or the DNS server on the internet sends the device back to your network only if a name "is not a public internet name". If you have a local DNS record for a name that also exists on the
internet, such a device may therefore get the other address. This follows from Apple's description and is not tested.

**What that means for the router,** which sees only a connection to Apple's relay:

- **The DNS blacklist** blocks nothing there, because the queries go to another DNS server.
- **DNS interception** finds no query on port 53 that it could redirect.
- **The lists of known attackers** do not recognize the website's address in outgoing connections.
- **What still works:** blocking the whole device, traffic shaping, port forwards, and every rule between your networks.

**To turn it off for your home:**

- **For one person:** open the settings of your Wi-Fi network on one of their devices and turn off "Limit IP Address Tracking". It then counts for this network on [all their devices](https://support.apple.com/en-us/102022).
- **For every device:** add `mask.icloud.com` and `mask-h2.icloud.com` under "Always block" (page "DNS, NTP, email", "DNS blacklist", "Advanced options"). The router then answers that these names
  do not exist. Apple names this as the fastest and most reliable way for networks that have to block Private Relay. The device tells its owner, who can turn it off for this network or use another one. This takes away privacy
  that somebody pays for, so talk about it first.

## NTP interception

Many devices have a hard-coded time server. With NTP interception, the firewall redirects their queries (UDP port 123) to the router's
own time server. So their clocks stay right during an outage too, if the router had internet access before. It is off after the
installation (`time.intercept`). Networks and devices are left out as for DNS interception.

- **What stops working:** signed time (NTS) from another server, because the router's answer lacks that server's signature. Leave such
  devices out, and also an NTP server of your own.
- **A device that asks more often than every 2 minutes from the same port** keeps its old server until it restarts.

## Device discovery (mDNS)

Many apps find printers, Chromecasts, Apple TVs and other devices by mDNS, the well-designed standard behind Bonjour, AirPlay and Google Cast. It stays in one network by design (RFC 6762,
section 3). With device discovery, the active router passes mDNS on between the networks that you choose. It is off after the
installation (`mdns`).

- **An app finds only devices that its network may reach.** The firewall's rules between networks decide. With an exception, such as one
  that lets guests use a printer, only the printer's own responses reach the guests, over IPv4.
- **Finding is not reaching.** An app that finds a device but cannot use it needs access under "May reach", or an exception. A few devices
  also open connections back to the phone; then the device's network needs access to the phone's network.
- **Not every app uses mDNS.** Some look for their devices with SSDP or a broadcast, which the router does not pass on, such as those for the popular Roku players, and for the handy Kasa and Tuya plugs. Sonos, known for fine speakers, says that its app and its
  speakers must be in the same network. Put such a device and the phones that use it into one network.
- **Connect only networks whose devices you trust that far.** mDNS has no authentication, and the router passes responses on unchanged. A
  device in a network that the home network may reach can claim to be a printer, or answer for the name of another device. With an
  exception for a printer, any device in the printer's network can do so with the printer's address.
- **What leaves a network in a query:** only the questions. The router removes the rest, such as the services that the device has found
  already and its own addresses (RFC 6762, sections 7.1 and 8.2). But a question can contain a name: a device that wants the name
  `kims-laptop.local` asks for it. So two devices with the same name in connected networks notice each other.
- **Limits:** the router accepts at most <!-- mdns_packets -->200 packets and <!-- mdns_kb -->100 KB of mDNS a second from each network.
  Programs that ask from another port than 5353 (one-shot queries, RFC 6762, section 5.1) find only devices in their own network.
- **Why not Avahi:** its reflector can be limited to chosen networks, services and names (avahi-daemon.conf(5)), but not to who may see
  whom.
