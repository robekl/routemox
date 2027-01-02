# Frequently asked questions

## What NAT type does Routemox provide?

**Port restricted cone,** for IPv4. Game consoles and test pages call that "Type 2" or "Moderate", the normal result behind a router.

These are the four types of [RFC 3489, section 5](https://datatracker.ietf.org/doc/html/rfc3489#section-5), with the grades that [whatsmynat.com](https://whatsmynat.com/faq) gives them (January 2027):

| Type | Your device's public port | Who can send something to that port | Grade |
|---|---|---|---|
| Full cone | The same for every destination | Anybody | Type 1, Open |
| Restricted cone | The same for every destination | Every address that the device wrote to | Type 2, Moderate |
| **Port restricted cone (Routemox)** | The same for every destination | Only the address and port that the device wrote to | Type 2, Moderate |
| Symmetric | Another one for each destination | Only the address and port that the device wrote to | Type 3, Strict |

Newer standards describe the two properties separately, because many routers do not fit one of the four types (RFC 5389, section 2). In the terms of RFC 4787,
Routemox has endpoint-independent mapping, and address and port-dependent filtering. The lab checks both (`lab/services.py`).

**Without traffic,** the public port of a UDP connection that is in use stays assigned for <!-- udp_open -->5 minutes, as RFC 4787 recommends (REQ-5). If there were only a few packets, it is <!-- connection_known -->2 minutes.

**If two devices use the same port at the same time,** such as two consoles with the same game, one of them can get another public port, and not the same one for every
destination. Its direct connections may then fail, as with a symmetric NAT. Give each device a port of its own if the game allows it. The Xbox has a good setting for that, for every game that uses the Xbox's preferred port: under
"Advanced settings" of its network settings, "Alternate port selection" replaces the usual UDP port 3074 ([Microsoft](https://docs.xbox.com/build/console-features/networking/game-mesh/preferred-local-udp-multiplayer-port-networking), January 2027).

**To test your own connection,** open the very useful [whatsmynat.com](https://whatsmynat.com) in a browser at home, or use the network test of the console. whatsmynat.com belongs to somebody else: it
asks public STUN servers for your public address and port, and its own server then tries to reach that port. The result counts for the whole way to the internet, so CGNAT at your
provider, or a router between the modem and Routemox, changes it too.

IPv6 has no NAT. The firewall still drops what nobody inside asked for.

## Is this NAT type good enough?

Yes, for nearly everything:

- **Connections that start at home** work, unless you or a list of known attackers blocks them: websites, video, downloads, and games that use the maker's servers.
- **Direct connections between two homes,** as in calls and many games, work in most cases. Both sides learn the other one's public port from a server and then write
  to each other at the same time. That needs a port that is the same for every destination, and RFC 4787 demands exactly that (REQ-1).
- **Strict filtering has a price.** In theory it is more secure, says RFC 4787, but it recommends a looser kind, because more direct connections then work. Routemox keeps the strict kind, which is
  how the Linux kernel does it. With somebody whose router is "symmetric", a direct connection may fail. The program then uses a server in between, or the game does not find that player.

**If something has to be reachable from outside,** such as a game that you host, open that one port: add a port forward on the page "Port forwards". The
grade on an Xbox may then become "Open". On a PlayStation, another great console, "Type 2" is the normal result behind a router.

**If a console shows the strict grade,** look for a second NAT first: your provider's router in front of Routemox, or CGNAT, with which a provider shares one public address among several customers. Then
`ip -4 address show wan` on the active router shows a private address, or one from 100.64.0.0/10. No setting in Routemox can change that, and a port forward in
Routemox alone does not help. Shared addresses do not affect IPv6.

## The maker says that ports have to be opened. Is that so?

Almost never. Most such lists, for example those for cameras, doorbells, video calls and smart home devices, name the ports that the device uses **on the internet**. The device begins these connections itself, and
the answers come back through them. Routemox allows that in every network that has internet access, so there is nothing to set up. Do not forward large ranges of ports to a camera or a
doorbell: then anybody on the internet could reach it there.

**A port forward is useful only if somebody outside has to begin the connection:**

- a game or a server that you host at home,
- a console or a game that asks for a direct connection and reports a strict NAT, see above,
- your own way in from outside, unless you use WireGuard or Tailscale.

**Telephones that use the internet (SIP)** usually need none either, but a telephone system of your own may. The makers often ask to turn off "SIP ALG", a function that changes call packets on the way. Routemox does not have one, so there is nothing to turn off.

## Does Wi-Fi calling work, and which ports does it use?

Yes, in every network with internet access, without a port forward and without a rule of its own. The phone opens an encrypted IPsec tunnel to its carrier, and calls and text messages go through that tunnel in both directions:

| Port | What it is for |
|---|---|
| UDP 500 | The phone and the carrier's gateway begin the tunnel and find out that there is NAT between them (IKEv2, RFC 7296) |
| UDP 4500 | Everything after that over IPv4: signing in, calls and text messages |

[Apple](https://support.apple.com/en-us/103229), [AT&T](https://www.att.com/support/smallbusiness/article/wireless/KM1114459) and [T-Mobile](https://www.t-mobile.com/support/coverage/wi-fi-calling-on-a-corporate-network) name these two ports, and
some others, for example for voicemail. Their lists are for networks that also block connections from inside. Routemox lets them all out. Over IPv6 there is no NAT, so the tunnel may also use
port 500 alone and IPsec without UDP (ESP). Routemox lets that out too.

- **An incoming call** arrives through the tunnel, which stays open because the phone sends a small packet every 20 seconds (measured with two phones in January 2027). Routemox forgets a connection in use only after <!-- udp_open -->5 minutes without traffic.
- **Priority:** the phones in that test marked the packets that they sent as CS6, which CAKE puts into its tin "Voice" if traffic shaping is on. Packets from the carrier came without a mark.
- **Apps for calls,** such as Google Voice and WhatsApp, do not use this tunnel, and begin their connections themselves too.

**If Wi-Fi calling does not turn on:**

- Is the phone in a network that may use the internet, and not blocked on the page "Devices"?
- Does it work with the VPN on the phone turned off? A VPN can take the tunnel along or block it.
- Does it work with the lists of known attackers turned off for a moment? If so, put the address of the carrier's gateway under "Never block" in the card "Known attackers" on the page "Internet".
- Does the DNS blacklist block a name of the carrier, such as `epdg.epc.att.net`, or one that ends in `3gppnetwork.org`? Then put the name under "Never block".

## Is automatic port mapping (NAT-PMP and PCP) secure enough?

Yes, within the limits that Routemox sets. It is off after the installation, and when you turn it on:

- **Only devices that you list** may ask. Requests from every other device are dropped.
- **Each opens ports only for itself,** at its own reserved address. PCP's option to open a port for somebody else is off.
- **Only in networks with internet access.** A camera that you keep from the internet cannot open a port.
- **Only ports <!-- mapped_ports -->1024 and above,** so never SSH or a web server at its usual port.
- **For at most <!-- mapped_hours -->2 hours,** unless the device asks again. A forgotten port closes by itself.
- **The other rules still count:** blocked devices stay blocked, and known attackers are dropped.

**What it does not protect from:**

- **Bad software on a listed device** can open a port to that device. It could do about as much harm without that, because it can connect to the internet by itself. So list only devices that you trust.
- **A device that forges the address of a listed one** in the same network can open and close ports of that one (RFC 6886, section 5), and could get its traffic too. Keep devices that you do not trust in a network of their own.

An open port leads to whatever program listens there, so keep that program up to date. This is the same with a port forward.

## Why is there no UPnP?

UPnP does the same job with far more around it: it is a protocol for setting up the whole router. RFC 6886 (section 9.2) describes how one bad advertisement on a website could
change the DNS servers of some routers through it. NAT-PMP and PCP can only open ports.

Some programs and devices ask only with UPnP. Whether a game console also asks with NAT-PMP or PCP depends on the console. Try automatic port mapping first. If the
grade does not change, use a port forward: reserve an address for the device, then open the port that the maker names.

Details: [Automatic port mapping](reference/firewall.md#automatic-port-mapping-nat-pmp-and-pcp) and [Firewall](reference/firewall.md).
