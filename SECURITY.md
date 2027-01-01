# Security

Routemox stands between your network and the internet, so weaknesses in it matter.

**To report one,** use [Report a vulnerability](https://github.com/robekl/routemox/security/advisories/new) on GitHub. Only the maintainer sees
it. Please do not open a public issue for it.

Helpful in a report: the version (on the page "Overview", or as `program` in `routemox status` on a router), what somebody can do and what they need for it, and how to try it.

**Which versions get corrections:** only the newest state of the branch `main`. `git pull` and then `./install update` bring your routers to it, see [Looking after the routers](docs/maintenance.md). Debian's
own security updates reach the routers by themselves.

**To check that a version comes from the maintainer:** every commit and every release tag is signed, and GitHub marks it "Verified". To check it yourself, on the Proxmox host:

1. **Only once,** save the maintainer's key from GitHub:

   ```sh
   curl -s https://api.github.com/users/robekl/ssh_signing_keys \
     | python3 -c 'import json, sys; [print("*", k["key"]) for k in json.load(sys.stdin)]' > ~/routemox-signers
   ```

   Do not get it again later. With the file from today, you also notice a version from somebody who took over the GitHub account and added another key.
2. **Before each update,** after `git pull` and before `./install update`, in the folder of your clone:

   ```sh
   git -c gpg.ssh.allowedSignersFile="$HOME/routemox-signers" verify-commit HEAD
   ```

   For a release, `tag -v` and its number instead of `verify-commit HEAD` check its tag.

**It is right only if the line says `Good "git" signature for *`.** With an unknown key, git also prints "Good "git" signature", but followed by "with", and then "No principal
matched". In that case, or without any signature, do not install that version.

How Routemox protects a network, and which risks a container has compared with a virtual machine, is in the [README](README.md) and in
[`docs/design.md`](docs/design.md). [Firewall](docs/reference/firewall.md) and [Remote access](docs/reference/remote-access.md) have the details.
