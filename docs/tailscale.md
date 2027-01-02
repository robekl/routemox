# Tailscale

With [Tailscale](https://tailscale.com), an excellent service that makes a VPN easy, your devices reach the active router from anywhere, under one name that stays the
same after a failover: the web page, and SSH if it is on. Through SSH you also reach the devices in your networks. No port is
opened to the internet.

This requires an account at Tailscale, and Tailscale on the devices that you use on the way. On Linux devices with Tailscale 1.93 or
older, also turn on `--accept-routes`. The routers use a
[Tailscale Service](https://tailscale.com/docs/features/tailscale-services), a name in your account that several devices can
offer. The name works while MagicDNS is on in your account. In accounts made since October 2022, it is on from the start.

Each router downloads 41 MB from Tailscale and then uses 79 MB more disk space (December 2026).

## Prepare the account

Do this first, in the [admin console](https://login.tailscale.com/admin) of Tailscale.

1. **Access controls:** add these entries to the policy file. If it has one of the sections already, add only what is inside.

   ```json
   "tagOwners": {"tag:router": ["autogroup:admin"]},
   "autoApprovers": {"services": {"svc:routemox": ["tag:router"]}},
   "grants": [
     {"src": ["autogroup:member"], "dst": ["svc:routemox"], "ip": ["tcp:22", "tcp:443"]},
   ],
   ```

   They make the tag for the routers, let the routers offer the service, and let everyone in your account use it. To let only
   some people in, name them instead of `autogroup:member`.
2. **Services:** define a service with the name `routemox` and the two endpoints `tcp:22` and `tcp:443`. It needs both, also
   while SSH is off on the routers.

The policy of a new account lets every device reach every other one. With that rule, your devices also reach the web page,
DNS, NTP and the mail relay of each router under the router's own name, and the routers may open connections to your devices. If you do not
want that, replace the rule. Tailscale explains how under
[Grants](https://tailscale.com/docs/features/access-control/grants).

## Turn it on

1. On the web page of Routemox, open **Access**, turn on **Reach the active router through a Tailscale Service**, save, and
   confirm the change.
2. Each router now downloads Tailscale's program and shows a link below the switch. Open the link of each router, and sign it
   in to your account. Each router needs this once.
3. When both routers are ready, the page shows the name, such as `routemox.example.ts.net`.

## Use it

| What | How |
|---|---|
| The web page | `https://routemox.example.ts.net` |
| A command line on the active router | `ssh root@routemox.example.ts.net` |
| A device in one of your networks | `ssh -J root@routemox.example.ts.net USER@nas.home.arpa` |

- **SSH** must be on, with your public key, under Access. No network needs to be chosen for it.
- **SSH sessions end at a failover, a handover and an update,** also those to your devices with `-J`, because they pass through an SSH server on the
  router. Connecting again works within seconds; if a router stopped dead, it can take 12.5 seconds. To keep your work, run it in `tmux` on the
  device. With Tailscale on the device itself, or on another one in your network that you use with `-J`, a session does not pass through the router's SSH server.
- **The certificate:** the built-in certificate does not cover the Tailscale name, so the browser warns. Tailscale encrypts the
  connection as well.
- **A second installation** of Routemox in the same account needs another name for its service. First use the new name instead of
  `routemox` in the policy file and under Services, then change it under "Advanced options" on the page Access. Do that from one
  of your own networks: connections through the old name end, and the change waits for your confirmation.

## If something goes wrong

- **"May not offer the service yet":** the service is not defined, has other endpoints, or the policy file lacks the entry under
  `autoApprovers`. If you add that entry later, approve the routers by hand on the page of the service.
- **The sign-in page refuses the tag:** the entry under `tagOwners` is missing, or you are signed in to a different account from the one
  you prepared. Correct that first. The old link goes on refusing, so take the new one that the page "Access" shows a few seconds later.
- **You removed a router in the admin console:** open the page Access of Routemox. It shows a new link.
- **More about it:** `journalctl -u routemox-tailscale -u tailscaled` on the router.

To stop, turn the switch off. The routers stay in your account, and work again without a new sign-in when you turn it on. To
remove them for good, also remove them under Machines in the admin console.
