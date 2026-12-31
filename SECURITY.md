# Security

Routemox stands between your network and the internet, so weaknesses in it matter.

**To report one,** use [Report a vulnerability](https://github.com/robekl/routemox/security/advisories/new) on GitHub. Only the maintainer sees
it. Please do not open a public issue for it.

Helpful in a report: the version (on the page "Overview", or as `program` in `routemox status` on a router), what somebody can do and what they need for it, and how to try it.

**Which versions get corrections:** only the newest state of the branch `main`. `git pull` and then `./install update` bring your routers to it, see [Looking after the routers](docs/maintenance.md). Debian's
own security updates reach the routers by themselves.

How Routemox protects a network, and which risks a container has compared with a virtual machine, is in the [README](README.md) and in
[`docs/design.md`](docs/design.md). [Firewall](docs/reference/firewall.md) and [Remote access](docs/reference/remote-access.md) have the details.
