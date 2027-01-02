# Routemox

**A light home router for Proxmox VE: one small container, or a pair that keeps your home online when one of them
stops.**

- **Light:** each router is a Linux container (LXC), not a virtual machine. It uses about 150 MB of memory, and about
  65 MB without the DNS blacklist.
- **Always there:** with two routers, one does the work. The other one stands by with synced settings, connection states and
  DHCP leases, and takes over within seconds. Open connections through the routers survive.
- **Online during updates:** a pair is never updated on both routers at once. When you update Routemox, one router works while the other
  one is updated. In the lab, that interrupted internet access once, for about 1 second over IPv4 and 3 seconds over IPv6. Debian's
  packages are updated on one router per night.
- **Easy to manage:** one web page for both. You can start with one router and add the second one later.

> [!IMPORTANT]
> Routemox comes without any warranty. By using it, you accept all responsibility for what it does in your network. See the
> [license](LICENSE).

![Two routers on two Proxmox hosts. The active one is connected to the internet, the other one stands by, and a private link between them syncs settings, connection states and DHCP leases.](docs/images/overview.png)

## Why Routemox

- **Room for everything at once:** the processor of a Proxmox host usually has far more computing power than the one in a small router.
  It shapes a gigabit connection at line speed, and still has room for the firewall, DNS with a blacklist, DHCP and NTP. Small routers
  often reach their speed with hardware offloading, but traffic shaping needs the processor.
  [OpenWrt](https://openwrt.org/docs/guide-user/network/traffic-shaping/sqm), the outstanding open-source system for small routers, says that its shaping (SQM) does not work together with hardware
  offloading, and that slower devices may not keep up with a fast connection. On the
  capable [EdgeRouter](https://help.uisp.com/hc/en-us/articles/22591077433879-EdgeRouter-Hardware-Offloading), QoS cannot be offloaded either
  (both read in December 2026).
- **No extra computer:** it runs beside your other containers and virtual machines, on a Proxmox host that you already have. The host needs
  a spare network port, or a managed switch is required.
- **One internet connection is enough:** the two routers take turns with it and use the same public IP address.
- **You can work on a Proxmox host in the daytime:** with the routers on two hosts, start maintenance mode for the router on that host. The
  other router keeps your home online while you update, restart or repair the host. While the host is off, there is
  no failover. End maintenance mode when you are done.
- **A lost router can be replaced:** the install script makes it again and gives it the settings, accounts and DHCP leases of the other one,
  which restarts once. If you use Tailscale, sign the new router in there.
- **A mistake in the settings does not lock you out:** a change that nobody confirms within <!-- confirm -->2 minutes is undone by itself.
- **It belongs to you:** it works without a subscription or an account at another company, and the source code is open (MIT). For DNS, you choose
  between Cloudflare, Quad9 and Google.

## Containers instead of virtual machines

![Two routers in virtual machines each have router programs, a system with a kernel, and virtual hardware. Two Routemox containers each have only router programs and Debian without a kernel.](docs/images/light.png)

pfSense, OPNsense and VyOS are excellent, mature router systems, and each can do more than Routemox. On Proxmox, they usually run in a virtual machine, with a complete operating system of their own. A Routemox
router shares the kernel of the Proxmox host:

- **Memory:** it takes only what it needs at the moment.
- **CPU utilization and latency:** only the kernel of the host handles the packets. In a virtual machine they usually pass through
  its virtual hardware and a second kernel too, and each of these steps takes CPU time and adds latency. The amount depends on
  the hardware and the settings.

Proxmox calls the runtime costs of containers "low, usually negligible" (manual of `pct`, Proxmox VE 9.3).

| | Memory | Disk |
|---|---|---|
| **Routemox, each router, in use**<!-- use --> | about 150 MB | about 450 MB |
| Routemox, the most each router may take | <!-- memory_gb -->1 GB | <!-- disk_gb -->4 GB |
| pfSense, minimum | 1 GB | 8 GB |
| OPNsense in a virtual machine, minimum | 3 GB | 8 GB |
| VyOS, minimum | 4 GB | 10 GB |

Routemox was measured with two devices and hardly any traffic, where a router also took about 4 percent of one processor
core. While someone uses the web page, the active router takes about 30 MB more. On storage other than ZFS, the disk cache can come on top. The minimum values are what [pfSense](https://docs.netgate.com/pfsense/en/latest/hardware/minimum-requirements.html),
[OPNsense](https://docs.opnsense.org/manual/virtuals.html) and
[VyOS](https://docs.vyos.io/en/rolling/installation/install.html) ask for (read in December 2026). A minimum is what
you should set aside, not what is really in use.

### What sharing the kernel means

A container uses the kernel of the Proxmox host; a virtual machine has its own. That makes a container light, and it has a price:

| | Router in a container (Routemox) | Router in a virtual machine |
|---|---|---|
| **Security** | The host's kernel handles the packets from the internet. Whoever can exploit a flaw in it may reach the host and everything that runs there. | The router's own kernel handles the packets from the internet; the host's kernel only passes them on. An attacker also has to break out of the virtual machine to reach the host. |
| **Crash of the kernel** | It is the host's kernel: the router stops, and so does everything else on that host. | If the router's kernel crashes, only the router stops. If the host's kernel crashes, the router and everything else on that host stop. |
| **Kernel updates** | Kernel updates come with Proxmox updates and need a restart of the host. | Updates of the router's kernel need a restart of the router only. Updates of the host's kernel still need a restart of the host. |

What reduces the risk:

- **The containers are unprivileged:** root inside is an unprivileged user on the host. Someone who takes over the router controls
  your network's traffic and the other router's settings, but normally still needs a kernel flaw to reach the host.
- **Two hosts:** if one crashes or restarts for an update, the router on the other one takes over within seconds. Two routers
  on the same host do not help when that host stops.
- **Proxmox updates:** install them soon, and restart the host when they bring a new kernel. The router uses that kernel too.

Proxmox itself says that "full virtual machines provide better isolation" (manual of `pct`, Proxmox VE 9.3). If isolation
matters more to you than memory, CPU utilization and latency, choose a router in a virtual machine or on a computer of its
own. If people you do not trust run programs on the same host, put those programs in virtual machines, or give the router a
computer of its own.

## Features

Routemox builds on outstanding work of others, such as Debian, Kea, Unbound, chrony, nftables, keepalived, CAKE, WireGuard and OISD, and works with excellent services and programs, such as
Tailscale, Let's Encrypt, Cloudflare, Quad9, deSEC, Prometheus, Home Assistant and Suricata. ZeroTier and NetBird, two more fine VPNs, are planned.

| Feature | What you get |
|---|---|
| **Failover** | When a router stops, the other one takes over by itself. This typically takes a few seconds, and took less than 10 seconds in every lab test. If only the active router's WAN cable comes loose, it takes about 30 seconds, because the router first makes sure that the modem is really gone. Open connections through the routers survive. A click on "Hand over" lets the other router take over without a failure, and if you insist, also a router with a fault. |
| **Internet** | IPv4 with DHCP or a static address, and IPv6 with prefix delegation. |
| **Networks** | Several VLANs, isolated from each other unless you allow access, also for a single device. |
| **Firewall** | No new connection from the internet reaches your devices unless you allow it. Private and reserved source addresses are dropped, and so are networks on two public lists of known attackers. Port forwards for IPv4 and IPv6, which also work from inside at your public address (hairpin NAT), and automatic port mapping for devices you choose. |
| **DHCP** | Leases are synced between the routers. Reservations with one click, by MAC address or client ID, also for a name only. Lease time for each network. |
| **DNS** | Automatic names for DHCP clients, such as `laptop.home.arpa`, and local records, also for your own domain (split-horizon DNS, wildcards). Upstream queries use DNS over TLS (Cloudflare, Quad9 or Google). |
| **Ad blocking** | A DNS blacklist for ads, trackers and harmful sites. The list is conservative and updates itself every day. You can block or allow names, and check whether a name is blocked. |
| **Pausing a device** | Take internet access from a device for 30 or 60 minutes, or until you allow it again. The device still reaches your networks. |
| **Wake-on-LAN** | Wake a computer from the list of devices, also from outside through Tailscale. |
| **Maintenance mode** | Keeps one router on standby while you work on it or on its Proxmox host. |
| **Device discovery** | Optional: phones find devices in another network by mDNS, such as Chromecasts, Apple TVs and many printers, but only those that they may reach. |
| **DNS and NTP interception** | Optional: the router also answers queries that devices send to other DNS servers or time servers. |
| **Traffic shaping** | Optional: CAKE (SQM) keeps the queue on the WAN short in both directions, so latency stays low during large transfers. Live graphs show the queue delay and the dropped packets, for uploads in each of CAKE's four tins. |
| **NTP and email** | A time server, and an outgoing mail relay for printers and other devices. |
| **Email alerts** | Optional: the routers tell you when one takes over, when internet access was lost, when something has a fault, when a device tried to reach a known attacker, or when a new device appears. |
| **Monitoring** | Optional: Prometheus, Home Assistant and scripts read the state of the routers, the traffic and the list of devices, each with a key of its own, and can change nothing. A sensor at the WAN, such as Suricata, can ask which device a connection belongs to. Both routers can send their logs to a syslog server over TLS. A firewall log tells what was blocked, and why. |
| **Safe changes** | The router on standby tries each change first and checks by itself that all its services work. Only if they do, the active router uses the change too. A single router tries and checks the change itself. The web page then asks you to confirm that everything still works. Without your confirmation within <!-- confirm -->2 minutes, the previous settings come back by themselves. If both routers were changed while they could not reach each other, you choose which settings count. A preview shows beforehand what a change does and what it interrupts. History with undo, and a backup file. |
| **Let's Encrypt** | Optional: a certificate that every browser trusts, for a name of your own. The page stays closed to the internet. |
| **WireGuard** | Optional: phones and laptops reach your home from anywhere, without an account at another company. Set up with a QR code. |
| **Dynamic DNS** | Optional: a name of your own always leads to your home. For Cloudflare, deSEC, DuckDNS, and other providers with dyndns2. |
| **Automatic backup** | Optional: after each change, a copy of the settings goes to your NAS or any Linux machine over SFTP. |
| **Web page** | For computers and phones, light and dark: graphs of traffic, delay and loss, a list of devices, and a timeline of what happened. Optional two-factor sign-in with an authenticator app. |
| **SSH** | Optional: a command line on the routers, from the networks that you choose, with SSH keys only. |
| **Tailscale** | Optional: one name that leads to the active router from anywhere, for the web page and SSH, and through SSH to the devices in your networks. |
| **Updates** | Never on both routers of a pair at once. Debian's updates install by themselves at night. If they need a restart, the router that stands by restarts by itself, and the active one does so after you click "Hand over". One command updates Routemox, and another command returns to the version before. |

**Planned for future versions:**

- **Internet:** PPPoE, a second internet connection (multi-WAN), an IPv6 tunnel for providers without IPv6, and shaping that
  finds the right speed by itself.
- **Remote access:** ZeroTier and NetBird. Your home networks and an exit node through Tailscale, as WireGuard has them now.
  Cloudflare Tunnel for services that others may reach.
- **DNS:** stronger blocklists for each network, a query log, any DNS over TLS server, and other servers for chosen domains.
- **Monitoring:** an integration for Home Assistant.
- **Web page:** signing in with a passkey.

## What it looks like

The pictures show an example installation.

![The overview page: internet access works, router A is active, and router B stands by and is ready to take over.](docs/images/page-overview.png)

![The internet page with graphs of download, upload, delay and loss in the last 5 minutes.](docs/images/page-internet.png)

![Graphs of CAKE's four upload tins, Voice, Video, Best Effort and Bulk: queue delay, dropped packets and upload traffic.](docs/images/page-cake-tins.png)

## Installing

Routemox requires a host with Proxmox VE <!-- proxmox -->9 and a spare network port for the modem. With a managed switch, one network
port for each host is enough. If you replace another router, [start here](docs/switching.md). **Read the [install guide](docs/install.md) first:** it explains the four setups and what to
prepare. Then, as root on the Proxmox host:

```sh
git clone --branch 13.3 https://github.com/robekl/routemox
cd routemox
./install --dry-run   # asks its questions and only lists what it would do
./install             # installs after a yes. Your existing router keeps working
./install connect     # changes over, and says when to turn your existing router off
```

## Documentation

| For everyone | |
|---|---|
| [Coming from another router](docs/switching.md) | What to check and write down, which devices keep their address, and the change itself |
| [Installing](docs/install.md) | The requirements, the four setups, step by step, and how to go back |
| [Tailscale](docs/tailscale.md) | Reaching the routers from anywhere |
| [Looking after the routers](docs/maintenance.md) | Updating and going back, automatic backup, a lost router, and moving one to another host |
| [Questions](docs/faq.md) | NAT type, whether ports have to be opened, automatic port mapping, and why there is no UPnP |
| [Comparison](docs/comparison.md) | Routemox beside OPNsense, pfSense, OpenWrt, UniFi and others |

| For those who want to know more | |
|---|---|
| [Design](docs/design.md) | The idea, how the parts work together, and the main decisions |
| [Failover](docs/reference/failover.md) | When a router takes over, maintenance mode, and restarts |
| [Firewall](docs/reference/firewall.md) | What gets in and out, IPv6, known attackers, blocked devices and port forwards |
| [DNS, NTP and device discovery](docs/reference/dns.md) | Names, the DNS blacklist, interception and mDNS |
| [Settings](docs/reference/settings.md) | The settings file, and how a change is tried, confirmed and undone |
| [Web page, timeline and email alerts](docs/reference/web-page.md) | Accounts, HTTPS, two-factor sign-in, and what the routers tell you |
| [Monitoring](docs/reference/monitoring.md) | What Prometheus, Home Assistant, Suricata and scripts can read, and logs to a syslog server, with examples |
| [Remote access](docs/reference/remote-access.md) | WireGuard, Tailscale, SSH, dynamic DNS and Let's Encrypt |
| [Containers, installation and updates](docs/reference/containers.md) | What is in a router, and what the install script does |
| [Measurements](docs/reference/measurements.md) | What was measured in the lab, and how |

| For those who build it | |
|---|---|
| [Development](docs/development.md) | Setting up, checks, the example installation, and how a change gets in |
| [Security](SECURITY.md) | How to report a weakness |
| [The lab](docs/lab.md) | Tests with real routers on a Proxmox host |

## NTP Pool

The routers get the time from the wonderful [NTP Pool](https://www.ntppool.org), which volunteers run. If you have
a static public IP address and a permanent internet connection, please consider [joining the pool with a server](https://www.ntppool.org/join.html).

## License

[MIT](LICENSE). Routemox builds on Proxmox VE, a superb open-source platform. Routemox is an independent project and is not affiliated with Proxmox Server Solutions GmbH.
