# Development

For whoever changes Routemox. How it works is in [`design.md`](design.md) and in the files under `reference/`.

## Principles

The reviewer of a change checks each of these.

### One copy of everything

A copy becomes out of date at some point. This applies to values, lists, rules, code, texts and documents.

- **Ask for it or point to it.** The page gets defaults and limits from the router, a program imports a value, and a document
  links to the place that says it.
- **If a copy cannot be avoided,** a program makes it from the original, or a test fails as soon as the two differ. For a
  number in a document there is a marker: `<!-- confirm -->2 minutes` is checked against the program
  (`tests/test_documents.py`). Elsewhere, a comment beside the copy names the original.
- **Before adding** a value, a list or a paragraph, search whether it exists.

### The web page follows Apple and Mozilla

Before adding or changing a part of the page, such as a button, form, dialog, table, graph or menu, read what both say
about it, every time and not from memory. Only correcting a word needs no new reading.

- **Apple's [Human Interface Guidelines](https://developer.apple.com/design/human-interface-guidelines):** how it should
  look, behave and be worded.
- **Mozilla's [MDN Web Docs](https://developer.mozilla.org):** the right HTML element, its accessibility, and which
  browsers support it.
- **Write down what was followed,** in [`page-guidelines.md`](page-guidelines.md), with the name of the page, and the month and
  year in which it was read. If the two disagree, or something else fits better here, write down what Routemox does and why.

### Texts are easy to understand

This applies to every text: the web page, the install script, messages, documents, pictures, comments and commit messages.

- **Short, plain sentences** in American English.
- **The reader runs Proxmox,** so they know their way around networks and Linux. Use the usual technical term (DNS queries, DNS
  over TLS, NTP, VLAN, kernel) and not a paraphrase of it. Explain only what is special to Routemox or rarely met.
- **A label names the technology, and its help says what runs.** A switch that turns on CAKE is called "Shape the WAN with CAKE", not "Keep
  the connection responsive under load". A label that only promises an effect hides what the router does, and nobody can look it up. The help
  text names the program, the protocol or the list (CAKE, Postfix, NAT-PMP, OISD small), then what it does and when to change it.
- **Say how it is and why, not how it came about.** Leave out who approved, decided or tried something, and what it was before.
- **Speak well of other people's work.** A document that names outside projects, products or tools says something kind and true about them: at the first mention, or in one sentence for a whole group. A limit is stated as a fact, and never as a fault.
- **No word that may sound like a judgment:** "existing router", and not "old router".
- **Describe the thing, not what the reader needs:** "Routemox requires a managed switch", and not "you need", "you must" or "you have to". Steps in a guide say what to do: "Restart the modem."
- **The name is Routemox**, with one capital, as Proxmox writes its own. Folders, commands and services: `routemox`.
- **Say exactly what is meant,** so that nobody has to look back or guess. A number has its unit ("less than 10 seconds", not "less than 10"). A table row, a list item and
  a section can be understood without the one before. Name the thing again instead of writing "the same", "as above" or "here
  too", and instead of "it" when more than one thing could be meant. Say which person, program or device does what, and keep "who" for people. "Internet access is interrupted" is true; "the internet
  pauses" is not. Words such as "everything" and "never" need their exceptions.
- **Documents say what is there,** in a positive way. Risks and tradeoffs are said clearly. Plans and working notes do not belong in
  this repository.
- **Concise but thorough:** everything the reader needs in order to decide or act, and nothing else. For a setting, that is
  what it does, when to change it, and what may stop working.
- **Read it again before committing,** as someone who sees it for the first time. A text that is unclear, too long, or
  leaves out something important is a defect.

### Tests show both what works and what is refused

- **Positive and negative tests** belong to every change. A positive one shows that it does what it should. A negative one
  shows what happens with wrong input, a missing file, a silent router, or someone who may not do it: it is refused, and
  nothing else changes.
- **A test must be able to fail.** For what matters most, break the code on purpose and watch a test fail. Commit first, then
  undo the damage with `git stash push -- FILE` and `git stash drop`, never by hand.
- **Behavior, never the wording of a text.** Texts must be free to change. Use a code, a count or a marker instead.
- **A mistake that was found gets a test** that would have found it.
- **No test contacts a real machine.** Only the lab does, and only its own containers.

### Doing it twice does no harm

Someone clicks twice, two people do the same, a request is sent again because no answer came, or a step is cut off by a power
failure. For every step that changes or adds something, think through what a second run finds.

- **The second time,** a step either changes nothing and gives the same answer, or it is refused and says why.
- **A request names the result** and not the way there: "make router B active", not "switch the routers". It also carries
  what the person saw, such as the version of the settings, so that a request based on something old is refused.
- **After it was cut off anywhere,** the next run either goes on or says what is unfinished and how to put it right. The sign of
  being unfinished goes away last.
- **Looking and changing belong together:** what was checked can be different by the time it is used. Hold a lock, or check
  again right before writing.
- **Tests** do the step twice, and cut it off after each part.

### Read the documentation first

Read a program's own documentation before relying on what it does, and write down which version said so. What it does not say
is measured, and written down as measured.

**Give the month and the year when something was measured or read,** such as "December 2026", without the day,
which says nothing more to a reader. This goes for documents and for comments in the code.

### Say what is planned

If something is missing now and planned, a text says that it will be supported in a future version, and what works until
then. It gives no date. What is not planned is not promised.

### Nothing private, nothing borrowed

- **Nothing private:** no passwords, keys, real host names or addresses, and nothing about anyone's home. Examples use
  addresses made for documentation. Only the guides for installing and switching also name `192.168.1.x`, because many homes have it.
- **No code from GPL projects.** Routemox is MIT.
- **Packages come from Debian.** The only exception is Tailscale, which Debian does not have: a router gets it from its maker, and
  only while it is turned on.

## Setting up

Development requires Python 3.13 (Debian 13's version), [uv](https://docs.astral.sh/uv/), Node.js for the page's tests, and `make`. The
tests use the same versions of the Python packages as Debian 13.

```sh
make venv     # once: the tools and packages, in .venv
make check    # everything below, before every commit
```

| Command | What it does |
|---|---|
| `make lint` | Checks and formatting with ruff |
| `make test` | The Python tests. They need no router and no root |
| `make page` | The tests of the web page's JavaScript, and of its layout if Google Chrome is there |
| `make example` | The example installation: the real web page with made-up routers, on your own computer. It prints how to sign in |
| `make images` | Makes the pictures in `docs/images/` again |

There is no build step. The web page is plain HTML, CSS and JavaScript.

## Where things are

| Path | Contents |
|---|---|
| `VERSION` | The release number, such as `13.1` (`routemox/release.py`) |
| `routemox/settings.py` | Reads and checks the settings file, and holds the table of defaults |
| `routemox/generate/` | Makes every program's configuration from the settings |
| `routemox/change.py`, `apply.py`, `history.py`, `effects.py` | Trying a change on both routers, confirming it, undoing it, and what a preview says about it |
| `routemox/live.py`, `health.py`, `handover.py`, `apart.py`, `seal.py`, `maintenance.py`, `stale.py` | Watching the routers, failover, maintenance mode, and restarts after updates |
| `routemox/names.py`, `blocklist.py`, `mdns.py` | DNS names for DHCP clients, the DNS blacklist, and mDNS between networks |
| `routemox/attackers.py` | The lists of known attackers |
| `routemox/blocked.py`, `wake.py` | Devices that may not use the internet, and Wake-on-LAN |
| `routemox/tailscale.py` | Installing Tailscale, signing in, and offering the service |
| `routemox/seen.py` | Which addresses each device uses, also IPv6 addresses that it chose itself |
| `routemox/timeline.py`, `event_text.py`, `alerts.py`, `metrics.py` | The timeline, email alerts, and the values for the graphs |
| `routemox/acme.py`, `lookup.py` | The certificate from Let's Encrypt, and DNS questions to a domain's own servers |
| `routemox/wireguard.py` | The VPN server: its interface, its key, and new devices |
| `routemox/public_name.py`, `providers.py` | Dynamic DNS, and what each DNS provider wants to be asked |
| `routemox/download.py`, `connect.py` | Getting lists over HTTPS, and connections that do not wait for broken IPv6 |
| `routemox/firewall_log.py` | The program that writes down what the firewall blocked |
| `routemox/monitor.py`, `connection.py`, `keys.py`, `faults.py` | What Prometheus, Home Assistant and scripts can read, the program that looks up a connection, the keys, and the names of everything that can be wrong |
| `routemox/logs.py` | Sending the journal to a syslog server |
| `routemox/offsite.py` | The copy of the settings on another machine |
| `routemox/link.py` | What the two routers ask each other, over SSH |
| `routemox/__main__.py`, `setup.py` | The command `routemox`, and putting the generated files in place |
| `routemox/web/` | The web server, and the page in `static/` |
| `routemox/control.py`, `accounts.py`, `codes.py`, `ondemand.py` | The program behind the web server, which may change settings; the accounts; the codes of two-factor sign-in; starting both programs only when someone opens the page |
| `install`, `routemox/installer/` | The install script. It uses only Python's standard library, because it runs on the Proxmox host. `around.py` looks for the devices of the existing router |
| `tests/`, `webtest/` | Tests that need no router |
| `lab/` | A pretend internet provider, test devices, and tests with real routers |
| `docs/images/` | The pictures, and the two scripts that make them |

## Tests

What a test should be like is under [Principles](#principles).

**On Debian, test only on the newest point release** of the major version: the newest 13.x for Debian 13, the newest 14.x for Debian 14. A result on
an older one does not count. Images and container templates can be behind, so run `apt-get update && apt-get full-upgrade` first and compare `/etc/debian_version` with [Debian's releases](https://www.debian.org/releases/).
`tests/real_programs.sh` installs the updates itself.

GitHub Actions also runs `tests/real_programs.sh` on Debian 13 for every push. It gives each generated file to the program that reads it. With
Docker, you can run it yourself:

```sh
docker run --rm --privileged -v "$PWD:/src:ro" debian:trixie /src/tests/real_programs.sh
```

Only in a throwaway container: it installs packages and overwrites `/etc`.

Tests with real routers run on a Proxmox host, see [the lab](lab.md).

## Pictures

`make images` needs `rsvg-convert` (librsvg) for the diagrams, and Google Chrome and Node.js 22 or newer for the
pictures of the web page. `CHROME` names the program if it is in an unusual place.
These pictures show the example installation, so nothing real can get into them. Change a diagram in `docs/images/draw.py`, never the
PNG file.

## Getting a change in

For a mistake or an idea, open an issue on GitHub. For a weakness in security, see [`SECURITY.md`](../SECURITY.md) instead. For a change, send a pull request.
The branch `main` holds only what is finished, and tried in the lab where rule 4 below asks for it, because people can also use it directly. It may be ahead of the last release,
which is a tag. New changes are collected on the branch `next`: start from there, and send pull requests to it. A release gets the next
number when it is ready, so no text names the number of a version that is not out yet.

1. One change is one commit, with its tests and its documentation. If it makes the README, a guide or a picture wrong, it
   corrects that too; `make images` draws the pictures again.
2. `make check` passes. Every push and pull request also runs the Python tests on Debian 13, and the page's tests on Ubuntu
   (GitHub Actions).
3. Before it counts as finished, someone who did not write it reviews it against the principles above, and checks the fixes
   again. Several related commits may share one review.
4. If it touches failover, settings, updates or the network, it is tried in [the lab](lab.md), with `lab/run.py`, which also checks that the lab has what the test needs, or by hand for the tests that it cannot start. What was measured goes into
   `reference/measurements.md`, with month and year.
5. If it changes what is saved, what the routers tell each other, or a command, it keeps the
   [rules for new versions](reference/containers.md#rules-for-new-versions).
