# Remote access

Reaching your home and the routers from somewhere else.

## Dynamic DNS

A name of your own, such as `home.example.com`, can lead to your home from anywhere. When your internet provider gives you another
address, the active router tells your DNS provider. It is off after the installation (`public_name` and `dns_provider`).

- **DNS providers:** Cloudflare, deSEC and DuckDNS, which all generously offer DNS free of charge, and every provider that understands the "dyndns2" protocol, such as No-IP and Dynu.
  With dyndns2, only the IPv4 address is updated, because each provider wants IPv6 in another way.
- **What is changed:** only the A record of this name, and the AAAA record if you turn that on. At Cloudflare, your other choices for the
  record stay, such as the proxy. A name behind Cloudflare's proxy leads to Cloudflare, which passes on only web pages.
- **Choose a name that nothing else uses.** At Cloudflare, the router changes no record that it did not make: it says so, and the page
  asks whether to replace it. The other providers cannot be asked what is there.
- **The IPv6 address** is the active router's own and stays the same at a failover. A port forward for IPv6 opens the address of the
  device instead, so that device needs an AAAA record of its own.
- **Without a public IPv4 address** (CGNAT, or another router in front of this one), the router does not send its address and removes its
  old A record. With dyndns2 the record stays, because the protocol has no request for that. With a public IPv6 address, the name still
  works for everybody who has IPv6. With neither, the page says why after 5 minutes.
- **What stays at the provider:** the record, if you turn this off or choose another name. Delete it there. The AAAA record also stays if
  IPv6 goes away by itself, until there is another address.

**When it is sent:** the router looks at its address every 15 seconds and sends only a new one, because providers block whoever repeats the
same address. It also checks once a day at Cloudflare, and sends the address again after 25 days elsewhere, because some providers delete
a name that was not updated for a month.

**After a failure,** the router tries again after 1, 5 and 30 minutes and then every hour, or later if the provider asks for that. After an
answer that it does not know, it tries every 6 hours. After an answer that only a person can change, such as a wrong token, it stops until
you change the settings or the token, or press "Update now". These two kinds are a fault in the timeline and for the email alerts at once,
other failures from the third attempt on.

**Security:**

- A change of the name or the provider needs your password again, because with the saved token any name of the domain could be led
  somewhere else.
- The token is in a file that only root can read, on both routers, and is never shown again. It counts only for the provider, server and
  user that it was entered for, so somebody at a browser that was left signed in cannot have it sent to a server of their own. It goes
  only over HTTPS and never follows a redirect. Without a provider in the settings, it is deleted.

## Let's Encrypt

Let's Encrypt, the great free service of a nonprofit organization, can give the web page a certificate that every browser trusts, for a name in a domain of your own. The page stays closed to the
internet. It is off after the installation.

- **What it needs:** Cloudflare or deSEC as the DNS provider and its token (see
  ["Dynamic DNS"](#dynamic-dns)), a name such as `router.example.com`, and that you accept Let's Encrypt's
  terms. It needs no email address and no public address.
- **How it proves the name:** the router puts a text into the DNS records of the name (the challenge DNS-01), waits until the domain's DNS
  servers have it, and removes it afterward.
- **Where the name works:** only inside your networks, where the routers' DNS server leads it to the active router. Every network that may
  open the page can use it. The name appears in public lists of all certificates (Certificate Transparency).
- **At the routers' addresses and other names,** the built-in certificate stays, because browsers may trust it already.
- **Renewing:** once or twice a day, at a random time, the active router asks Let's Encrypt whether it is time (ARI, RFC 9773). Without an
  answer to that, it renews when a third of the certificate's life is left.
- **After a failure,** it tries again after 30 minutes, 1 hour and 6 hours, and then every day. Let's Encrypt allows 5 failed proofs in an
  hour and 5 certificates for the same name in a week (letsencrypt.org/docs/rate-limits, December 2026). So the first attempt goes to
  Let's Encrypt's test server, which finds mistakes without counting for these limits.
- **When it is a fault** in the timeline and for the email alerts: from the second failure on, at once if only a person can change the
  cause, and when only a sixth of the certificate's life is left.
- **Both routers** have the certificate, its key and the account at Let's Encrypt, so either can renew it. They are not in a backup of the
  settings.
- **The program** is `uacme` from Debian's backports.

## WireGuard

WireGuard is a fast and elegant VPN. The routers can be its server, for phones and laptops that are away from home. It is off after the installation (`wireguard`). It needs no
account anywhere, but a public address: with CGNAT, a device cannot find your home over IPv4.

- **What its devices may do** is chosen as for a network: which networks they reach, internet access, the web page, and SSH to the
  routers. They always get DNS and NTP from the router. From your networks, only answers reach them.
- **A new device:** the router makes its keys and shows the whole configuration once, as a QR code and as a file. The private key is kept
  nowhere. The device connects to the name of [Dynamic DNS](#dynamic-dns), or else to your public address of the moment. If that address
  can change, set up dynamic DNS first.
- **"Full tunnel"** sends all traffic of the device through your home, IPv6 too. The tunnel has no IPv6 to the internet, and the router says so at
  once, so the device takes IPv4 and nothing goes around the tunnel.
- **No MAC addresses:** blocking a device, and leaving a device out of an interception, do not count in the tunnel. To keep a device out,
  remove it.
- **Its own addresses:** a /24 of your inside addresses (`third_octet`), and a /64 of the local IPv6 prefix.
- **The router's name** `routemox.home.arpa` works in the tunnel too. The built-in certificate does not cover the router's address in the
  tunnel, so the browser warns there again.
- **The port** (UDP 51820) is open from the internet, and from your networks for a phone at home that uses the name. WireGuard does not
  answer anybody who has no key (wireguard.com/protocol). No port forward may use the same port, and automatic port mapping cannot open it.
- **Your password** is needed again for every change of these settings. A device that was removed does not come back by undoing a change,
  going back or restoring a backup.
- **After a failover,** a device starts a new session by itself when it hears nothing for 15 seconds (wireguard.com/protocol). Both routers
  have the same key, so for the device they are the same server.
- **Packet size:** the MTU is 1420 bytes. The router lowers the segment size (MSS) of TCP connections in the tunnel to fit.
- **The kernel module** `wireguard` comes from the Proxmox host. Without it, the install script warns, the timeline shows a fault of
  WireGuard, and everything else works.
- **A removed device cannot stay unnoticed:** every 10 seconds, the active router compares the devices in WireGuard with the settings. If
  they differ, it sets the interface up again and reports a fault.

## Tailscale

Tailscale gives the active router one name and one address in your Tailscale account, for the web page and SSH. It is off after the
installation (`tailscale`). The [guide](../tailscale.md) says how to set it up.

**One name for the active router:**

- Both routers are in your account, and both offer the same Tailscale Service with the ports 22 and 443. Tailscale sends each connection
  to one of them (Tailscale's documentation, "Tailscale Services", read in December 2026).
- Each router hands the connection on to the gateway address of the first network that may open the web page, and the active router has
  that address. So nothing has to change in Tailscale at a failover, and it does not matter which router Tailscale chooses.
- **When a router stops dead,** the name can fail for 12.5 seconds, until Tailscale notices. At a handover, only one try fails.
  Both numbers were [measured](measurements.md#tailscale).
- Both ports are always offered, because Tailscale leaves out a router that does not offer every port of the service (Tailscale's admin
  console). While SSH is off, nothing answers on port 22.
- **HTTPS is needed:** the settings refuse Tailscale while HTTPS is off.
- **The browser sees the router's own certificate.** With one from Tailscale, the name would be in the public list of certificates.

**Security:**

- **The routers do not see who connects:** each connection seems to come from one of the routers. So all visitors through Tailscale share
  the limits for wrong passwords and for SSH connections.
- **A router's own Tailscale address leads to the programs that listen on its localhost,** where the policy of your account allows it: the
  web page, DNS, NTP and the mail relay, which therefore accepts no mail from localhost. Tailscale's documentation does not mention this;
  it was measured. "Shields up" would prevent it, but also turns off the service (measured).
- **Few rights:** Tailscale's daemon runs in userspace mode as a user of its own, without capabilities, a tunnel device, routes or firewall
  rules. It offers no routes to your networks, does not use Tailscale's DNS, and sends no logs to Tailscale (`TS_NO_LOGS_NO_SUPPORT`).
- **Signing in** happens with a link for each router, so no key is stored. A change of Tailscale needs your password again, because someone
  at an open browser could sign the routers in to an account of their own.

**How it runs:**

- **The package** comes from Tailscale's own source, because Debian does not have it. apt takes only `tailscale` and
  `tailscale-archive-keyring` from there (apt_preferences(5)). They are updated together with Debian's packages, never on both routers in
  the same night. Tailscale's own automatic update is turned off.
- **A fault of Tailscale never causes a failover.** `routemox-tailscale.service` sets everything up and tries again a minute after a
  failure. A change of settings does not wait for it.
- **Turned off,** the daemon stays off, also after updates and restarts. The package and the sign-in stay, so turning it on again needs no
  new sign-in.
- **What it uses:** 12 MB of memory and 79 MB of disk space on each router (December 2026).

## SSH for people

SSH gives you a command line on the routers, for example for `routemox status` or to read the logs. It is off after the installation
(`ssh`).

- **Who may sign in:** the user `root`, with one of the public keys in `ssh.keys`. A password is never accepted. **Whoever has one of the
  private keys has full control of both routers.** RSA keys need at least <!-- rsa_bits -->2048 bits.
- **From where:** from networks with `ssh: true`, from WireGuard with `wireguard.ssh: true`, and through Tailscale while it is on.
- **Which router:** `ssh root@routemox.home.arpa` reaches the active router, `routemox-a` always router A, and `routemox-b` router B.
- **One host key for both routers,** so ssh does not warn after a failover. The web page shows its fingerprint: compare it when you connect
  for the first time.
- **After a failover, a handover or an update,** a session with the gateway address ends, because the other router does not know it. So does a session
  to another device that passes through the router with `ssh -J`: for the router, it is a connection to its own SSH server. Through Tailscale, a session
  also ends when the idle router restarts, if Tailscale chose that one to hand it on.
- **When a connection is lost,** programs in the background go on, for example an update in `tmux`.
- **Limits:** 10 connections at a time for each IP address, and 64 for all together. So a device with many IPv6 addresses in a chosen network
  could keep others out.
- **Do not lock the user `root`** (`passwd -l root`): PAM is off, and without it sshd refuses a locked account (sshd(8)), so nobody could sign in.

**Taking access away:**

- **Open sessions go on** when you remove a key, take SSH away from a network, or turn SSH off. To end all sessions on a router, run
  `systemctl stop 'routemox-ssh@*'` on it. Programs that someone sent to the background go on even then.
- **A removed key does not come back by itself.** Undoing its removal is refused. Going back to an older version and restoring a backup keep
  today's keys and today's networks for SSH.
- **SSH can be off after such a step back:** if the older settings had no SSH, or if they leave no way to connect (none of today's networks
  for SSH, no Tailscale, and no WireGuard with SSH).

**Separate from the sync link:** the SSH server for people has another configuration, another host key and other addresses than the one
between the routers. So no key of a person opens the sync link.
