# Comparison

Routemox beside other router software, from each maker's own documentation, source or release notes, read in December 2026, and the rows about Prometheus and syslog in January 2027.

All of these are good products with many happy users, and most can do things that Routemox cannot. This table helps to find the one that fits your home.

**Yes** · **Part:** an add-on, a manual rule, or only some of it · **–** not found in the documentation, or not
offered · **No:** the documentation says so · **Planned:** will be supported in a future version of Routemox ·
**?** not checked

| | Routemox | OPNsense | pfSense | VyOS | OpenWrt | UniFi | MikroTik | Firewalla |
|---|---|---|---|---|---|---|---|---|
| **Failover** | | | | | | | | |
| Two routers, automatic failover | Yes | Yes | Yes | Yes | Part | Yes | Yes | – |
| Connection state sync (stateful failover) | Yes | Yes | Yes | Yes | Part | Yes | Yes | – |
| With a single dynamic public IP (DHCP) | Yes | Part | No | – | – | Part | – | – |
| With a delegated IPv6 prefix | Yes | No | No | – | – | – | – | – |
| DHCP lease sync | Yes | Yes | Yes | Yes | Part | Part | – | – |
| Config sync | Yes | Part | Yes | Yes | Part | Yes | – | – |
| Fails over when only the active router loses its WAN | Yes | Part | Part | Yes | Part | No | Part | – |
| Persistent maintenance mode | Yes | Yes | Yes | Part | – | – | – | – |
| Forced failover | Yes | Yes | Yes | Part | – | Part | Part | – |
| Forced config sync | Part | Yes | Yes | Part | Part | Yes | – | – |
| **Changes and updates** | | | | | | | | |
| Preview (diff) of a change | Yes | – | – | Yes | Yes | – | Part | – |
| Automatic rollback unless confirmed | Yes | Part | Part | Yes | Yes | Part | Yes | Part |
| History with undo | Yes | Yes | Yes | Yes | – | Part | Part | Part |
| Automatic off-site config backup | Yes | Part | Yes | Yes | – | Yes | Part | Part |
| Software rollback | Yes | Yes | Part | Yes | Part | Part | Yes | Part |
| Both routers updated by one command | Yes | Part | Part | – | – | Part | – | – |
| **DNS and NTP** | | | | | | | | |
| DNS blocklists | Yes | Yes | Part | Part | Part | Yes | Yes | Yes |
| DNS query log | Planned | Yes | – | – | Part | Part | Part | – |
| Intercept DNS | Yes | Part | Part | Part | Part | Yes | Part | Yes |
| Intercept NTP | Yes | Part | Part | Part | Part | – | Part | Yes |
| Encrypted upstream DNS (DNS over TLS or HTTPS) | Yes | Yes | Yes | – | Part | Yes | Yes | Yes |
| DNS names for DHCP clients | Yes | Yes | Yes | Yes | Part | Part | Yes | Yes |
| **Firewall** | | | | | | | | |
| Block a single client | Yes | Part | Part | Part | Part | Yes | Yes | Yes |
| IP blocklists (threat feeds) | Yes | Yes | Yes | Yes | Part | – | Part | Yes |
| GeoIP blocking | – | Yes | Part | Yes | Part | Yes | – | Yes |
| IDS/IPS | – | Yes | Part | Yes | Part | Yes | – | Yes |
| Firewall log | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **Devices** | | | | | | | | |
| One-click DHCP reservation | Yes | Yes | Yes | – | Yes | Yes | Yes | Yes |
| Hostname without an address reservation | Yes | Part | Yes | Yes | Yes | – | Yes | – |
| Notes on a reservation | Yes | Yes | Yes | Yes | – | – | Yes | Part |
| Reservation by DHCP client ID | Yes | Yes | Yes | Part | Part | – | Yes | – |
| New-device notification | Yes | Part | Part | – | – | Yes | – | Yes |
| **Internet** | | | | | | | | |
| PPPoE or a static address | Part, PPPoE planned | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Multi-WAN | Planned | Yes | Yes | Yes | Part | Yes | Yes | Yes |
| CAKE or FQ-CoDel shaping | Yes | Yes | Yes | Yes | Part | Part | Yes | Yes |
| Automatic shaping rate (autorate) | Planned | – | – | – | Part | – | Yes | Part |
| Live shaping graphs | Yes | Part | Part | – | Part | – | Part | – |
| Dynamic DNS | Yes | Part | Yes | Yes | Part | Yes | Yes | Yes |
| **Monitoring** | | | | | | | | |
| Per-client traffic | – | Yes | Part | Part | Part | Part | Yes | Part |
| Metrics for Prometheus | Yes | Part | Part | Yes | Part | ? | – | ? |
| Logs to a syslog server over TLS | Yes | Yes | Part | Yes | Part | ? | Yes | ? |
| Email or push alerts | Yes | Yes | Yes | Part | Part | Yes | Part | Yes |
| **Remote access** | | | | | | | | |
| WireGuard | Yes | Yes | Part | Yes | Part | Yes | Yes | Yes |
| Tailscale | Part | Part | Part | – | Part | – | – | Part |
| Two-factor sign-in | Yes | Yes | Part | Part | – | Part | Part | Part |
| Certificate from Let's Encrypt, renewed by itself | Yes | Part | Part | Part | Part | ? | Yes | ? |

## Sources

- OPNsense 26.7: docs.opnsense.org (hacarp, radvd, backups, snapshots, unbound, kea, dnsmasq, two_factor) and its plugins repository.
- pfSense CE 2.9.2 and Plus 26.07.2: docs.netgate.com (recipes/high-availability, highavailability, backup, services, usermanager, packages/acme, recipes/freeradius-otp).
  Version 26.10, announced but not released, is to merge the two and would change some of the "Part" entries.
- VyOS rolling: the vyos-documentation and vyos-1x repositories, and a few pages of version 1.5.
- OpenWrt 25.12: its packages and LuCI repositories, without the wiki, which refuses automated reading.
- UniFi Network 11, UniFi OS 6 (help.ui.com) and Firewalla app 1.70 (help.firewalla.com): only extracts found by search,
  because both sites refuse automated reading. These two columns are the least certain.
- MikroTik RouterOS 7: manual.mikrotik.com.
- Metrics for Prometheus: the plugin and package lists of OPNsense (`node_exporter`), pfSense (`node_exporter`) and OpenWrt (`prometheus-node-exporter-lua`), and
  "Monitoring" in VyOS's documentation.
- Syslog over TLS: "Settings" (OPNsense), "Remote Logging" (pfSense, which needs the package `syslog-ng` for it), "Syslog" (VyOS), the package `syslog-ng` (OpenWrt), "Log" (MikroTik).
