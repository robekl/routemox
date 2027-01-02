import { advanced } from "../advanced.js";
import { FACTS } from "../facts.js";
import { fullName, plainName, recordName } from "../model.js";
import { change, request } from "../server.js";
import { atTime, button, check, field, group, h, input, lines, readLines, select } from "../ui.js";
import { GROUPS, LIST_PROBLEMS, problemText } from "../words.js";
import { card, copy, list, open } from "./list.js";

const DNS = Object.entries(FACTS.dns_services).map(([name, address]) => [name, `${name[0].toUpperCase()}${name.slice(1)} (${address})`]);

function nameForm(settings, n, i) {
  const name = input(n.name), address = input(n.address, { class: "mono" });
  return { parts: [field("Name", name, { where: `dns.names[${i}].name`, help: `For ${settings.domain}, only the first part, such as nas. For a domain of your own, the full name: nas.example.com, or *.home.example.com for that name and every name below it. Devices at home then see only this address: other public records of the name, such as MX or TXT, are hidden.` }), field("Address", address, { where: `dns.names[${i}].address`, help: "An IPv4 or IPv6 address." })],
    read: () => ({ name: recordName(name.value), address: address.value.trim() }) };
}

// What is known about the list, in one line.
function listState({ enabled, block }, { loaded, names, at, problem }) {
  if (!enabled) return [h("p", { class: "quiet", "data-list": block?.length ? "own" : "off" }, block?.length ? "Only the names under “Always block” are blocked now." : "No name is blocked now.")];
  const is = loaded ? "loaded" : names ? "waiting" : "none";
  const now = { loaded: () => `${names.toLocaleString()} names, from ${atTime(at * 1000)}.`, waiting: () => "The list is not in use now. The router tries again within a few minutes. Until then, only the names you typed are blocked.", none: () => "The list has not been downloaded yet. Until then, only the names you typed are blocked." };
  return [h("p", { class: "quiet", "data-list": is }, now[is]()), problem && h("p", { class: "quiet", "data-problem": problem }, `${LIST_PROBLEMS[problem] ?? problem}${loaded ? " The last good one stays in use." : ""}`)];
}

// Email from the routers and from devices inside goes through the same provider.
function emailCard(opened, admin) {
  const { email } = opened.settings, { alerts } = email, provider = input(email.provider, { placeholder: "smtp.example.com:587" }), user = input(""), password = input("", { type: "password", autocomplete: "new-password" });
  const networks = Object.entries(opened.settings.networks).map(([name, n]) => [name, check(n.email)]);
  const devices = check(email.enabled), on = check(alerts.enabled), to = input(alerts.to.join(", "), { type: "email", multiple: true, placeholder: "you@example.com" }), sender = input(alerts.sender, { type: "email" });
  const toField = field("Send alerts to", to, { where: "email.alerts.to", help: "Several addresses with commas between them." });
  const events = FACTS.alert_events.map((name) => [name, check(alerts.events.includes(name), { value: name })]);
  const said = h("div", { role: "status" }), test = button("Send a test message", async () => {
    test.disabled = true;
    said.replaceChildren(h("p", { class: "quiet" }, "Sending…"));
    try {
      const answer = await request("test-alert"), refused = answer?.ok?.refused ?? answer?.refused?.[0].text;
      said.replaceChildren(...!answer ? [] : refused ? [h("p", { class: "problem" }, refused)] : [
        answer.ok.to.length > 0 && h("p", { "data-sent": true }, `Sent to ${answer.ok.to.join(", ")}. If it does not arrive, look in the spam folder.`),
        answer.ok.missing.length > 0 && h("p", { class: "problem" }, `The email provider refused ${answer.ok.missing.join(", ")}.`)].filter(Boolean));
    } finally { test.disabled = false; }
  }, { "data-test": true });
  return card(opened, admin, "Email", "Email", [
    field("Provider’s server", provider, { where: "email.provider", help: "The server’s name, a colon, and the port: 587 or 465. TLS is always used." }),
    field("User name", user), field("Password", password),
    h("p", { class: "quiet" }, opened.has["email-login"] ? "A login is saved. Leave both empty to keep it." : "Many providers need a separate app password for this."),
    field("SMTP relay for devices inside", devices, { where: "email.enabled", help: "Devices use the router’s address as SMTP server, port 25, without a login. Postfix hands their email to your provider over TLS, with the login above." }),
    group("Networks that may send email", "networks", networks.map(([name, c]) => field(name, c, { where: `networks.${name}.email` })), { help: "This choice counts only while “SMTP relay for devices inside” is on. The page Networks has it too." }),
    field("Send email alerts", on, { where: "email.alerts.enabled", help: `The routers tell you when one takes over, when internet access was lost, and when something has a fault. Each router sends what it noticed itself, at most ${FACTS.alerts_per_hour} messages an hour.` }),
    toField,
    alerts.enabled && admin && h("div", { class: "buttons" }, test), said,
    advanced(group("Send alerts about", "email.alerts.events", events.map(([name, c]) => field(name === "device" ? "New devices" : GROUPS[name], c)), { usual: true, help: "“Routers” means that one started, stopped, or no longer answered the other one." }),
      field("Sender’s address", sender, { where: "email.alerts.sender", none: "Found from the login", help: "Some providers accept only addresses that belong to your account. Left empty, it is the user name if that is an address, and otherwise the first address that alerts go to." })),
  ], (d) => {
    for (const [name, c] of networks) d.networks[name].email = c.checked;
    const { sender: _, ...rest } = d.email.alerts;
    d.email = { ...d.email, enabled: devices.checked, ...(provider.value.trim() && { provider: provider.value.trim() }),
      alerts: { ...rest, enabled: on.checked, to: to.value.split(/[\s,;]+/).filter(Boolean), events: events.filter(([, c]) => c.checked).map(([name]) => name), ...(sender.value.trim() && { sender: sender.value.trim() }) } };
  }, () => (user.value || password.value ? { email_login: { user: user.value.trim(), password: password.value } } : {}));
}

// Something does not work, and blocking or the protection against DNS rebinding may be why. Nothing is kept about what anyone looks up.
function lookUp(opened, admin, active) {
  const name = input("", { inputmode: "url", placeholder: "www.example.com" }), said = h("div", { role: "status" });
  const allow = (asked) => {
    const draft = copy(opened), { blocking } = draft.settings.dns; // only this name, and not the one above it on the list
    blocking.block = blocking.block.filter((n) => n !== asked);
    blocking.allow.push(asked);
    return change(draft, `Never block: ${asked}`);
  };
  const trust = (domain) => {
    const draft = copy(opened);
    draft.settings.dns.private_domains.push(domain);
    return change(draft, `Allow private addresses: ${domain}`);
  };
  const form = h("form", { class: "card", novalidate: true, "data-asks": true }, h("h2", {}, "Is a name blocked?"),
    h("p", { class: "quiet" }, "If a page or an app does not work, enter its name here."),
    field("Name", name, { where: "name" }), h("div", { class: "buttons" }, h("button", { type: "submit" }, "Check")), said);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const answer = await request("look-up", { name: plainName(name.value) });
    if (!answer) return;
    const { ok } = answer;
    if (!ok) { said.replaceChildren(h("p", { class: "problem" }, answer.problems ? problemText(answer.problems[0]) : answer.refused[0].text)); return; }
    if (ok.private) {
      const { name: owner, address } = ok.private;
      said.replaceChildren(h("p", { "data-private": owner }, `${ok.asked} leads to the private address ${address}. The protection against DNS rebinding removes it, so devices get no address.`),
        h("p", {}, `${admin ? "Allow" : "An administrator can allow"} it only if you know why ${owner} leads into your own networks, for example because it belongs to a server at home.`),
        admin ? h("div", { class: "buttons" }, button("Allow private addresses", () => trust(owner), { "aria-label": `Allow private addresses: ${owner}` })) : "");
      return;
    }
    const below = ok.name === ok.asked ? "" : `, because ${ok.name} is`, unsure = !ok.by && ok.found === false;
    const none = { true: `No, ${ok.asked} is not blocked, and DNS finds it.`, false: `${ok.asked} is on no list, but DNS does not find it. Either it does not exist, or it leads to a name that is blocked.` }[ok.found] ?? `No list has ${ok.asked}, but DNS gives no answer about it now.`;
    // what to do about it: only what this person can do on this router
    const advice = ok.by ? null : ok.found === false ? (admin ? "allow" : "ask") : ok.found ? null : active ? "internet" : "other-router";
    const next = { allow: "If it leads to a blocked name, “Never block it” helps.", ask: "If it leads to a blocked name, an administrator can allow it.", internet: "The router may have no internet access.", "other-router": "This router stands by and has no internet access. Look on the page of the active router." }[advice];
    const words = { record: ok.found === false ? `No, but ${ok.asked} does not exist here, because of the local DNS record for ${ok.name}.` : `No. ${ok.asked} has a local DNS record${ok.name === ok.asked ? "" : ` (${ok.name})`}, which comes before all lists.`, list: `Yes, ${ok.asked} is blocked by the list${below}.`, block: `Yes, ${ok.asked} is blocked by you${below}.`, allow: `No. You never block ${ok.asked}${below && `, because ${ok.name} is on your list`}.`, always: `No. Routemox needs ${ok.name}, so it is never blocked.` }[ok.by] ?? none;
    const helps = admin && (unsure || ["list", "block"].includes(ok.by));
    said.replaceChildren(h("p", { "data-by": ok.by ?? "" }, words), next ? h("p", { "data-advice": advice }, next) : "", helps ? h("div", { class: "buttons" }, button("Never block it", () => allow(ok.asked), { "aria-label": `Never block it: ${ok.asked}` })) : "");
  });
  return form;
}

export async function services(place, state) {
  const admin = state.account.role === "admin", opened = await open(), s = opened.settings, time = s.time ?? {};
  const using = DNS.map(([name, label]) => [name, label, check(s.dns.upstream.includes(name), { value: name })]);
  const from = select([["usual", "Usual servers"], ["own", "My own servers"]], time.servers ? "own" : "usual"), own = input((time.servers ?? []).join(", "));
  const ownField = field("Servers", own, { where: "time.servers", help: "Names, with commas between them. Do not mix Google’s NTP servers with others: they smear leap seconds." });
  const update = () => { ownField.hidden = from.value !== "own"; };
  from.addEventListener("change", update);
  update();
  const privately = lines(s.dns.private_domains, { placeholder: "example.com" });
  const { blocking } = s.dns, block = check(blocking.enabled), [never, always] = [blocking.allow, blocking.block].map((names) => lines(names, { placeholder: "example.com" }));
  const { intercept } = s.dns, answers = check(intercept.enabled), picked = (chosen) => chosen.filter(([, c]) => c.checked).map(([name]) => name);
  const networks = (left) => Object.keys(s.networks).map((name) => [name, check(left.includes(name), { value: name })]);
  const { dhcp_names: named } = s.dns, names = check(named.enabled), unnamed = networks(named.networks_left_out);
  const devicesLeft = (left) => s.reservations.filter((r) => r.mac).map((r) => [r.name, check(left.includes(r.name), { value: r.name })]);
  const nets = networks(intercept.networks_left_out), devices = devicesLeft(intercept.devices_left_out);
  const clocks = check(time.intercept.enabled), timeNets = networks(time.intercept.networks_left_out), timeDevices = devicesLeft(time.intercept.devices_left_out);
  const leftOut = (where, nets, devices, help) => advanced(
    group("Networks left out", `${where}.networks_left_out`, nets.map(([name, c]) => field(name, c)), { help: help[0] }),
    group("Devices left out", `${where}.devices_left_out`, devices.length ? devices.map(([name, c]) => field(name, c)) : h("p", { class: "quiet" }, "Reserve an address for the device first, under Devices."), { help: help[1] }));
  place.replaceChildren(
    card(opened, admin, "DNS", "DNS service", [
      group("Upstream DNS servers", "dns.upstream", using.map(([, label, c]) => field(label, c)), { usual: true }),
      h("p", { class: "quiet" }, "With several, all of them are used. Quad9 also blocks known malicious domains."),
      advanced(field("Domains with private addresses", privately, { where: "dns.private_domains", help: "One domain per line, including its subdomains. Answers from upstream that contain a private address are dropped, because a website could use them to reach your devices (DNS rebinding). Add only domains of your own whose public records contain private addresses." })),
    ], (d) => {
      const chosen = using.filter(([, , c]) => c.checked).map(([name]) => name), before = d.dns.upstream.filter((name) => chosen.includes(name)); // in the file's order
      d.dns = { ...d.dns, private_domains: readLines(privately).map(plainName), upstream: [...before, ...chosen.filter((name) => !before.includes(name))] };
    }),
    card(opened, admin, "DNS blacklist", "DNS blacklist", [
      field("Block ads and trackers with a DNS blacklist", block, { where: "dns.blocking.enabled", help: "Unbound answers that the names of ads, trackers and malicious sites do not exist (NXDOMAIN), to every device that uses this router for DNS. The list is OISD small, updated every day. It is conservative: it avoids breaking sites." }),
      ...listState(blocking, opened.blocklist ?? {}),
      advanced(field("Never block", never, { where: "dns.blocking.allow", help: "One domain per line, including its subdomains. These win over all lists." }),
        field("Always block", always, { where: "dns.blocking.block", help: "One domain per line, including its subdomains. These are blocked even while “Block ads and trackers with a DNS blacklist” is off. The servers that the routers need, such as those for updates and time, are never blocked." })),
    ], (d) => { d.dns.blocking = { enabled: block.checked, allow: readLines(never).map(plainName), block: readLines(always).map(plainName) }; }),
    card(opened, admin, "DNS interception", "DNS interception", [
      field("Intercept DNS queries to other servers", answers, { where: "dns.intercept.enabled", help: "Some devices and apps use a DNS server of their own, so ad blocking and local names do not work for them. With this on, the router answers those queries itself (port 53). DNS over TLS or HTTPS is not affected. Leave out a recursive resolver of your own, under Advanced options." }),
      leftOut("dns.intercept", nets, devices, ["Devices in these networks may use any DNS server.", "Leave out a recursive resolver of your own, such as Pi-hole with Unbound, and any device that needs a certain DNS server."]),
    ], (d) => { d.dns.intercept = { enabled: answers.checked, networks_left_out: picked(nets), devices_left_out: picked(devices) }; }),
    lookUp(opened, admin, state.active),
    card(opened, admin, "DNS names for DHCP clients", "DNS names for DHCP clients", [
      field("Add DHCP clients to DNS", names, { where: "dns.dhcp_names.enabled", help: `A device that calls itself “laptop” can be reached as laptop.${s.domain}. Reservations and local DNS records come first. If several devices have the same name, the network that comes first under Networks wins, and then the device that renewed its lease last.` }),
      advanced(group("Networks left out", "dns.dhcp_names.networks_left_out", unnamed.map(([name, c]) => field(name, c)), { help: "Devices in these networks get no DNS name, except those with a reservation." })),
    ], (d) => { d.dns.dhcp_names = { enabled: names.checked, networks_left_out: picked(unnamed) }; }),
    list(opened, admin, {
      title: "Local DNS records", one: "a record", kind: "DNS record", empty: "No records.", about: "Reservations have a local name already. Add other A and AAAA records here, such as an alias for a server, or names of your own domain that lead to an internal address at home (split-horizon DNS). They come before the blacklist and the upstream DNS servers.",
      heads: ["Name", "Address"], cells: (n) => [fullName(s, n.name), h("span", { class: "mono" }, n.address)],
      at: "dns.names", get: (d) => d.dns.names, form: nameForm,
    }),
    card(opened, admin, "NTP", "NTP servers", [field("Upstream servers", from, { help: "The usual servers are three near you from the NTP Pool." }), ownField], (d) => {
      d.time = from.value === "own" ? { servers: own.value.split(/[\s,]+/).filter(Boolean) } : {};
      d.time.intercept = time.intercept;
    }),
    card(opened, admin, "NTP interception", "NTP interception", [
      field("Intercept NTP queries to other servers", clocks, { where: "time.intercept.enabled", help: "Many devices always ask a time server on the internet. With this on, the router answers these queries itself (UDP port 123), so their clocks stay right during an outage too, once the router has had internet access. Signed time (NTS) from another server stops working." }),
      leftOut("time.intercept", timeNets, timeDevices, ["Devices in these networks may use any NTP server.", "Leave out a device that uses signed time (NTS), and an NTP server of your own."]),
    ], (d) => { d.time = { ...d.time, intercept: { enabled: clocks.checked, networks_left_out: picked(timeNets), devices_left_out: picked(timeDevices) } }; }),
    emailCard(opened, admin));
}
