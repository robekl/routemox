# Web page, timeline and email alerts

How the page works and who may use it, what the routers write down, and when they send an email.

## Web page

On after the installation, over HTTPS. The page runs on both routers, and the gateway address always leads to the active one.

### Who can open it

- **Only devices in the VLANs you choose,** and devices in your Tailscale account while Tailscale is on. The firewall never accepts
  connections to the page from the internet.
- **Over HTTP, it answers only under names that lead here for sure:** its addresses, names without a dot, names in the local domain, the
  Tailscale name, the name of a certificate from Let's Encrypt, and [local DNS records](dns.md) that you made for its addresses. Under any other
  name it shows an error (421). Otherwise a website that somebody at home opens could reach the sign-in page through a name of its own (DNS
  rebinding) and try passwords there. If you use a reverse proxy or a name in a public DNS server, make a local DNS record for that name too.
- **Over HTTPS, it answers under every name,** because browsers compare the name with the certificate themselves.

### HTTPS and certificates

- **HTTPS is on and HTTP is off** at install. At least one stays on, so you cannot lock yourself out by accident. HTTP is never redirected
  to HTTPS.
- **HTTP is not encrypted:** anyone who can sniff the network could read the password.
- **The built-in certificate** is self-signed, so browsers warn until you trust it. You can also use one from
  [Let's Encrypt](remote-access.md#lets-encrypt), or upload your own.
- **Your own certificate:** upload it with any intermediate certificates and the private key, as PEM files, over HTTPS only. The router first
  checks that the key matches, the dates are valid and the chain is in order. Both routers get a copy. Only root can read the key, and the
  page never gives it out. You can go back to the built-in certificate at any time, also from the command line.
- **Warnings:** the page warns 30 days before the certificate expires, and says if it does not cover the name that you opened.

### Accounts

- **An admin** can do everything. That includes full control of the routers: an admin can add an SSH key and then sign in as root, see
  ["SSH for people"](remote-access.md#ssh-for-people).
- **A viewer** can look at the pages and change their own password and second factor, but not change settings, hand over, download a
  backup, or see the list of accounts and who signed in.
- **First sign-in:** the install script prints a one-time password. With it, you can only choose a password of your own. Any password of up to
  <!-- password -->1,000 characters is accepted.
- **Forgotten password:** `routemox account NAME` in the container of the active router prints a new one-time password.
- **Accounts can be changed only on the active router.** Otherwise a router that was off could bring back an account that someone removed.
  `routemox account NAME --anyway` works on the other router too.

### Signing in

- **Sessions** end <!-- session_hours -->12 hours after their last use, and <!-- session_days -->7 days after the sign-in at the latest. A failover signs nobody out. The cookie is out
  of reach for scripts and other sites.
- **Ending sessions:** a new password ends all sessions of the account, and so does signing out on the active router. Signing out on the
  idle router ends only the session in this browser.
- **Wrong passwords:** after <!-- tries -->5 for one name from one device within a minute, this device must wait for up to a minute before it can try this
  name again. Other devices can still sign in.
- **Limits for everyone:** the router limits how often each device, and all devices together, can try to sign in. So several devices that
  try all the time can keep others from signing in. Open sessions go on.
- **The timeline tells of many wrong passwords in a row** for one account, from whatever devices: of the 20th, and then each time there are
  ten times as many. The right password or an hour without a try ends the row.
- **Passwords are hashed with scrypt.**

### Two-factor sign-in

Off after install. Each person can turn it on for their own account, on the page "Access". Signing in then takes the password and a
6-digit code from an authenticator app (TOTP, RFC 6238).

- **Setting it up** needs HTTPS, the password and a first code. Both routers must have the same version and hear each other. The page shows
  the secret and then <!-- recovery_codes -->10 recovery codes, each only once.
- **Which codes count:** the current one, the one before and the next one, because clocks differ. Each counts once.
- **Wrong codes** count for the account, from whatever device. After <!-- free_codes -->5 in a row, each try waits longer, from 1 minute up to 1 hour, and the
  timeline says so. After <!-- most_codes -->50, only an admin or the command line helps. Each router counts by itself, so there are at most 100 on both, the
  number that NIST SP 800-63B-4 allows. Only somebody who knows the password gets this far, so nobody else can lock an account.
- **A recovery code** works once, and only on the active router.
- **Turning it off** takes the password and a code. A new password does not turn it off.
- **If somebody lost the app and the recovery codes,** an admin can turn it off for them on the page. On the active router,
  `routemox account NAME --no-code` does the same.
- **Passkeys** will be supported in a future version. A passkey belongs to a domain name, not to an IP address (W3C Web Authentication), so
  a passkey will work only on the page opened by its name.

What it does not cover:

- **After signing in, nothing but the second factor itself takes a code.** Where the page asks for the password again, the password is
  enough. So a browser that was left signed in, together with the password, can make another admin.
- **Root can read the secret,** in `secrets/accounts.json` on both routers, because the router has to calculate the same codes. So it is
  also in Proxmox's backups of the containers.
- **One code could sign in once on each router's page** within about 90 seconds, for somebody who also knows the password.

### When the page asks for the password again

A browser that someone left signed in must not be enough to get control for good. So the page asks again before:

- a change of SSH access, Tailscale, WireGuard, or dynamic DNS and its DNS provider, also by undoing a change
- giving anybody a one-time password, also for a new account
- setting up two-factor sign-in, making new recovery codes, or turning it off
- making a key for [monitoring](monitoring.md)

**A signed-in browser alone can still change the other settings,** such as the certificate or HTTP, and remove accounts and networks.

### Two programs behind nginx

A flaw in the program that handles the requests of browsers must give no direct control over the router. So there are two:

- **The first one** gets the requests from nginx, which handles HTTPS. It runs as a user that exists only while it runs, without access to
  the network, and cannot write to the router's files.
- **The second one** runs as root. It does only what is on a fixed list, and checks the sign-in and the kind of account itself.
- **What remains:** a flaw in the first program could still see what people type, passwords and codes too. With those of an admin, it
  could do what that admin may, including adding SSH keys.

Both run only while someone uses the page, because they need about 30 MB of memory (December 2026). systemd starts them with the first
request (systemd.socket(5)). They end after <!-- page_ends -->10 minutes without one, but not while a change is being tried.

### Graphs

The page "Internet" shows download, upload, delay and loss, IPv4 and IPv6 together: the last 5 minutes with a point every 6 seconds, or
the last 2 hours with a point every minute. Both routers have the complete graphs, but only in memory. Delay and loss come from the pings
that also check internet access, see [Losing internet access](failover.md#losing-internet-access).

While traffic shaping is on, there are also graphs of its queues. The queue delay is calculated from two readings of CAKE's counters. Dropped
packets are a share of all packets.

**Uploads have graphs for each tin too.** CAKE sorts them into four queues, called tins, by the DSCP mark of each packet (`diffserv4`, tc-cake(8)):

| Tin | DSCP marks | Share of the upload speed up to which it has priority |
|---|---|---|
| Voice | EF, VA, CS4 to CS7 | 25 percent |
| Video | AF2x, AF3x, AF4x, CS2, CS3, and DSCP 4, the old mark for low delay | 50 percent |
| Best Effort | Everything else, also packets without a mark | 100 percent |
| Bulk | CS1, LE | 6.25 percent |

Each tin has a graph of its queue delay, its dropped packets and its traffic. With "All tins in one graph", there is one graph
for each kind of value, with a line for each tin. The browser remembers this choice, for itself only. The traffic is what devices sent, including packets that CAKE dropped.
Downloads have only one tin (`besteffort`), because marks from the internet say little.

### Guest and smart-home networks

Two buttons open the form for a new network, filled in: a free VLAN ID and range, internet access, and no access to other networks. For
the smart-home network, the form suggests that the networks that may open the web page may reach it.

## Timeline

A list of what happened, always on. Each router writes down what it notices, and both routers show the events of both. `routemox timeline`
prints it in the container.

| Event | When it is written down |
|---|---|
| Failover | 8 seconds after a router became active, with the reason, and only if it is still active then |
| Outage of internet access | From 10 seconds on. It ends once internet access has worked for 30 seconds |
| Fault of a service | From 15 seconds on. It ends once the fault has stayed away for 60 seconds |
| Start and stop of a router | At once. If the router lost its power or was stopped at once, the next start says that it had stopped without warning |
| Device | Within about 30 seconds after it gets an address. That it left shows up to one lease time (`lease_minutes`) later |
| Device that tried to reach a known attacker | Within about 30 seconds, at most once a day for each device |
| Device blocked or allowed again | At once, with the account that did it. The end of a pause is not written down |
| Accounts of the web page | Who made or removed one, gave a one-time password, or turned two-factor sign-in on or off. Also many wrong passwords or codes |
| Own password and recovery codes | At once: who changed their own password, used a recovery code or made new ones. Only admins see these events |
| Sign-in to the web page | At once, with the account and the address of the device. Through Tailscale or an SSH tunnel, the router does not see that address, and behind a reverse proxy it is the proxy's. Only admins see these events |
| Update | A minute after the last change of a package, also if you updated by hand |
| Change of settings | Once confirmed |

- **The time shown is when something happened,** not when it was written down. If the clocks of the two hosts differ, so do these times.
- **Each router keeps a copy of the other one's events,** so you also see what a router noticed just before it stopped. A router that was
  installed again gets the other router's events, but not its own older ones.
- **Limit:** each router keeps the newest <!-- events -->1,000 events of each kind, so devices that come and go never push out a failover.
- **Files:** `a.jsonl` for router A and `b.jsonl` for router B in `/var/lib/routemox/events/`, with one line of JSON for each event.
- **A fault of the timeline does not stop the routing.** The watch service (`routemox-watch`) never waits for it, so a slow disk cannot make
  a router look silent.

## Email alerts

Off after install. With alerts on, each router sends an email about what it noticed itself. So if one router stops working, the other one
reports it.

### What is sent

You choose it with `email.alerts.events`, in the groups of the timeline:

- **By default:** failovers, outages, starts and stops of routers, faults, devices that tried to reach a known attacker, and what happens to
  accounts, including many wrong passwords or codes, and a recovery code that was used.
- **If you choose them:** maintenance, updates and new devices.
- **Never:** sign-ins, changes of one's own password, new recovery codes, devices that come back or leave, blocked devices, and changes of the settings.

### How it is sent

- **Straight to your email provider,** with the server and the login of the mail relay for devices, but without Postfix. So the router
  knows at once whether the provider took a mail.
- **Always encrypted:** TLS from the start on port 465, STARTTLS on any other port. Without TLS, or with a certificate that is not valid
  for the server's name, the router sends nothing, not even the login.
- **The sender's address** is `email.alerts.sender`. Without this setting, it is the user name of the login if that is an address, and
  otherwise the first address that alerts go to.
- **Events that belong together come in one mail,** <!-- alert_wait -->60 seconds after the router saw the first one. A router sends at most
  <!-- alerts_an_hour -->6 mails an hour. Later events go into the next mail.
- **Out-of-office replies that follow RFC 3834 do not answer,** because the mail is marked `Auto-Submitted: auto-generated` (section 5).
- **"Send a test message"** shows the provider's answer. The router that shows the page sends it.

### When a mail cannot be sent

The overview shows the reason.

| What happened | What the router does |
|---|---|
| The provider does not answer, which is usual during an outage | It tries again every minute, so the alert arrives after the outage. The overview shows this after 15 minutes |
| The provider refuses the login, the sender or the mail, or hangs up at the login | It waits an hour, because some providers lock an account after many wrong logins. A new login is tried at once |
| The provider says "try again later" (codes 400 to 499) | It waits 5 minutes |
| The provider refuses only some of the addresses | The others have the mail, and it is not sent again |
| The connection breaks after the mail was sent and before the provider confirmed it | It sends the same mail again after 5 minutes, up to three times in all. Then the overview says that the mail may be missing |

- **A mail can arrive twice** if the confirmation is missing. Each copy has the same `Message-ID`, so that a mailbox can drop the second one,
  and counts for the limit of mails an hour. The router waits up to 10 minutes for the confirmation, because a shorter wait "would typically
  result in delivery of multiple copies" (RFC 5321, section 4.5.3.2.6).
- **After a restart, no confirmed mail is sent again,** unless the disk was full. While the disk is full, events that cannot be written into
  the timeline are not mailed.
