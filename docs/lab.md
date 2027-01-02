# The lab

Tests that need real routers run on a Proxmox host, in containers of their own. The lab's networks have no network port,
so nothing reaches your real network through them. Only the pretend provider has a second card, for real internet, and
the routers have one while they are being installed.

**Before you start, on your computer:**

- Look at `lab/names.py`: it has the container numbers, which must be free on your host.
- Write the names of your host, bridge and storage into `~/.config/routemox/lab.json`, as described there. It stays
  outside the repository.

```sh
bash lab/push.sh root@HOST                  # on your computer: copies this folder to /root/routemox-lab

# the rest on the Proxmox host, in /root/routemox-lab
python3 -B lab/lab.py up --dry-run
python3 -B lab/lab.py up                    # the networks, the provider and two devices
./install --answers <(python3 -B lab/names.py answers 2)    # two routers on this host
./install connect --container A --container B               # their numbers
python3 -B lab/ready.py                     # does the lab have everything that the tests need?
python3 -B lab/run.py drill                 # stops the active router and measures the pause
python3 -B lab/lab.py down                  # removes the containers and networks, routers included
```

**With two hosts,** which must be in one Proxmox cluster, write the second one's name for `NAME`:

```sh
python3 -B lab/lab.py up
python3 -B lab/hosts.py join NAME           # connects the lab networks of both hosts
./install --answers <(python3 -B lab/names.py answers 3)
./install connect --container A --container B
OTHER=NAME python3 -B lab/run.py drill      # the same for the others, but not cables, update, again and certificate
python3 -B lab/hosts.py part NAME           # at the end, before `down`
```

**Do your real routers run in the same cluster?** The install script finds every Routemox router there. So name the lab's two with
`--container` whenever you run `./install` yourself with `connect`, `disconnect`, `update` or `back`. `update.py` does that. `again.py`
refuses to run then. For `remote.py`, use a Tailscale account that has no real routers: both would offer the same service.

For `cables.py`, `update.py` and `again.py`, write the second host's name behind the command, and then
what to try: `python3 -B lab/cables.py NAME TEST`. The install script notes that your host is in a network
that Routemox will not serve; that is right, because the lab does not touch it.

`down` does not remove router B on the other host (`pct destroy NUMBER --force` does), nor the file
`/etc/sysctl.d/60-routemox-BRIDGE.conf` that the install script leaves on each host; see ["What it changes on the Proxmox host"](install.md#what-it-changes-on-the-proxmox-host).

## Before and after each test

A test says something only if the lab has what it needs. So run tests with `lab/run.py`, which looks at the lab before and after each of them:

```sh
python3 -B lab/run.py                       # lists the tests, and what some of them need besides the lab
python3 -B lab/run.py drill changes         # these two
python3 -B lab/run.py all                   # all that need nothing else
```

- **Before a test,** it puts right what it can. If the lab is still not ready, the test does not run, and it says why.
- **Afterwards,** it says what the test left behind. A test that prints no result has failed, whatever its exit code is.
- **By hand:** `lab/ready.py` only looks, and `lab/ready.py repair` also puts right what it can.

What a lab that is ready has:

| Part | What `lab/ready.py` looks for |
|---|---|
| Containers | All five have the numbers and names of `lab/names.py`, and run. The routers have cards only in the lab's networks, so a real router is never taken for one of them |
| Debian | All five have the newest point release. `repair` updates the provider and the two devices. For a router, run `apt-get update && apt-get full-upgrade` in its container |
| Pretend provider | Its files are those of `lab/lab.py` in this version, its services run, and it has a route to every IPv6 block that it may hand out |
| Routers | One is active, the other one stands by, and neither has a fault. Same program, same settings, leases synced, no change that waits, no maintenance |
| Settings | Those of the installation, so nothing that an earlier test or a try by hand left |
| Devices | Both have addresses in their network and in the provider's block, and reach the pretend internet over IPv4 and IPv6 |

**If a test needs something new,** such as another service at the provider, add it to `lab/lab.py` and not by hand. `lab/ready.py` compares the provider with that file, so it notices a lab
that an older version set up. If it is something else, add a look for it to `lab/ready.py`.

## The tests

| Test | What it tries |
|---|---|
| `drill.py` | Failover: the active router is killed at once, and later the other one stops in an orderly way |
| `fixed.py` | Failover with a static public IP: the active router is killed at once, and later the other one stops in an orderly way |
| `changes.py` | Changing settings, undo, and refusals |
| `blocks.py` | The provider gives another IPv6 block, and takes it away, with handovers meanwhile |
| `addresses.py` | Other addresses for the two routers while they run, and a router that returns with the old ones |
| `services.py` | Port forwards, port mapping, shaping, NTP and email |
| `blocking.py` | The DNS blacklist: getting it, copying it, and a damaged one |
| `clients.py` | DNS names for DHCP clients: new ones, two with the same name, and after a restart of Unbound |
| `discovery.py` | mDNS between two networks, and what must stay in its own |
| `letters.py` | Email alerts: a test, one that waits for the provider, and none twice |
| `signin.py` | SSH to the routers: which keys, from which networks, and what happens to open sessions |
| `monitoring.py` | What can be read with a key and what cannot, also through a handover. The IPv6 addresses of a device, and a device with a static address. Which device had a connection that a sensor at the WAN saw. With `prometheus` behind it, Prometheus itself reads the numbers |
| `journal.py` | The journal on a syslog server (rsyslog, as in the guide): while it is away and a router restarts, through a handover, and with another certificate |
| `remote.py` | Tailscale: one name for the active router, SSH through it, and a handover. Needs an account of your own |
| `intercept.py` | DNS and NTP queries to other servers, and what is left out |
| `tunnel.py` | WireGuard with a real tunnel: from the internet, through handovers, and a device that is removed |
| `copies.py` | The automatic backup to a device in the home network, with a handover meanwhile. Also both routers changed apart, and the choice between the two versions |
| `forced.py` | A handover to a router whose DNS server does not work, and to one that is silent |
| `inward.py` | Port forwards from inside, at the public address, also through a handover |
| `attackers.py` | The lists of known attackers: getting them, copying them, and what they block in each direction |
| `gateway.py` | The gateway's virtual MAC address: which addresses answer for the gateway, whether switches keep the address, and that the idle router ignores what is sent to it |
| `refused.py` | The firewall log: what it says about a device, during a flood from the internet too, and that the program has no rights |
| `pausing.py` | A device without internet access: open connections, a handover meanwhile, and the end of the pause. Also Wake-on-LAN |
| `sources.py` | Forged source addresses from the pretend internet |
| `upkeep.py` | Maintenance mode: restarts, handovers, a router that is off, and one without internet |
| `outdated.py` | Restarts after an update that replaced a library in use |
| `cables.py` | Pulling each cable, and a host losing power. Needs two hosts |
| `update.py` | Updates that work, fail or are cut off. Needs two hosts |
| `again.py` | Making a lost router again, also after a cut-off, and updating one router while the other one is off. Needs two hosts |
| `certificate.py` | Uploading a certificate through the real page. It runs on your own computer |
| `leak.py` | That a guest gets no address of the home network |

- The top of each file says how to run it, and usually how long it took. Results start with `OK` or `FAILED`.
- After a change of the program, `lab/push.sh` and then `lab/quick.sh` on the host put it on both routers, with
  the second host's name behind it if there are two. Skipping the first one
  installs the old program again.
- Turn the containers off when you are done.
