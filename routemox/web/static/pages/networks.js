import { advanced, marks, reveal } from "../advanced.js";
import { FACTS } from "../facts.js";
import { SMALLEST, LARGEST, blank, describe, forgetNetwork, freeIpv6Subnet, freeOctet, inNetwork, octetFits, octetStep, overlapping, poolsFor, readPorts, readyMade, renameNetwork, snapOctet, withAddress } from "../model.js";
import { addPreview } from "../preview.js";
import { change, showProblems } from "../server.js";
import { ask, button, check, dialog, field, group, h, id, input, select, table, wrong } from "../ui.js";
import { card, copy, list, open } from "./list.js";

const places = (name) => FACTS.pools[name].map((n) => `.${n}`).join(" to ");
const RANGES = { standard: places("standard"), large: places("large"), whole: "Almost the whole network", upper: `All but the first ${FACTS.pools.upper[0] - 1} addresses`, own: "My own range" };
// Two addresses, with a comma or "and" between them. Empty, or the usual ones: undefined, so that they follow the network.
const pair = (text, usual) => { const found = text.split(/[\s,]+/).filter((word) => word && word !== "and"); return found.length && found.join() !== usual.join() ? found : undefined; };
const mono = (text) => h("span", { class: "mono" }, text);

// Both open the usual form, filled in, without what makes no sense for them. "Change" has everything.
const READY = {
  guest: { button: "Add a guest network", about: "Guests get internet access and cannot reach your other networks. Whether they can reach each other depends on your access point (client isolation)." },
  "smart-home": { button: "Add a smart-home network", about: "For plugs, cameras, televisions and similar devices. They get internet access and cannot reach your other networks." },
};

// ready: which of these, for a new network
function edit(opened, name, ready = null) {
  const { settings } = copy(opened), fresh = name === null, plain = blank(opened.defaults, "networks.*.");
  const { trusted = [], ...n } = ready ? readyMade(settings, plain, ready) : fresh ? { ...plain, vlan: "", third_octet: freeOctet(settings, plain.size) } : settings.networks[name];
  const at = `networks.${name ?? ""}`, own = Array.isArray(n.dhcp_pool), others = Object.keys(settings.networks).filter((o) => o !== name);
  const title = input(name ?? ready ?? ""), tagged = check(n.vlan !== "untagged"), vlan = input(n.vlan === "untagged" ? "" : n.vlan, { inputmode: "numeric" });
  const size = select(Array.from({ length: SMALLEST - LARGEST + 1 }, (_, i) => SMALLEST - i).map((s) => [s, `/${s} (${(2 ** (32 - s) - 5).toLocaleString()} devices)`]), n.size);
  const octet = input(n.third_octet, { type: "number", min: "0", max: "255", step: String(octetStep(n.size)) });
  const range = select([], ""), first = input(own ? n.dhcp_pool[0] : "", { class: "mono" }), last = input(own ? n.dhcp_pool[1] : "", { class: "mono" });
  const lease = input(n.lease_minutes, { type: "number", min: String(FACTS.lease_minutes[0]), max: String(FACTS.lease_minutes[1]) });
  const usual = FACTS.router_hosts.map((n) => `.${n}`), routers = input((n.router_addresses ?? []).join(", "), { class: "mono" });
  const preview = h("p", { class: "quiet", role: "status" });
  const flags = { internet: check(n.internet), web_page: check(n.web_page), email: check(n.email), ssh: check(n.ssh), ipv6: check((n.ipv6_subnet ?? null) !== null) };
  const reach = others.map((o) => [o, check(n.can_reach.includes(o))]);
  const from = others.map((o) => [o, check(trusted.includes(o))]), found = check(false), chosen = () => from.filter(([, c]) => c.checked).map(([o]) => o);
  const about = ready && h("p", { id: id("about") }, READY[ready].about, " Set up the same VLAN ID on your switch and access point.");
  for (const [, c] of from) c.addEventListener("input", () => { found.disabled = !chosen().length; found.checked &&= !found.disabled; }); // there would be nobody to find anything
  const ownRange = h("div", { class: "side" }, field("First address", first), field("Last address", last)), numberField = field("VLAN ID", vlan, { where: `${at}.vlan` });

  const octetField = field("Third octet", octet, { where: `${at}.third_octet`, help: "Networks start at round numbers that depend on their size. A number that does not fit is moved down to one that does." });
  let shown = at; // the place of this network in the form, which follows its new name

  const now = () => ({ third_octet: Number(octet.value), size: Number(size.value), dhcp_pool: range.value === "own" ? [first.value.trim(), last.value.trim()] : range.value, router_addresses: undefined });
  const all = () => { const n = now(); return { ...n, router_addresses: pair(routers.value, describe(settings, n).routers) }; };
  function update() {
    const s = Number(size.value), chosen = range.value || (own ? "own" : n.dhcp_pool), choices = [...poolsFor(s), "own"];
    range.replaceChildren(...choices.map((c) => h("option", { value: c, selected: c === (choices.includes(chosen) ? chosen : "standard") }, RANGES[c])));
    ownRange.hidden = range.value !== "own";
    numberField.hidden = !tagged.checked;
    octet.step = String(octetStep(s));
    const fits = octet.value !== "" && octetFits(Number(octet.value), s), clash = fits ? overlapping(settings, name, now()) : [];
    const problem = fits ? (clash.length ? `This overlaps with ${clash.join(" and ")}.` : "") : `Choose ${s === SMALLEST ? "a number" : `a multiple of ${octetStep(s)}`} from 0 to 255.`;
    octet.setCustomValidity(problem);
    wrong(octetField, problem);
    if (problem) { preview.replaceChildren(h("span", { class: "unseen" }, problem)); return; } // for screen readers: the words next to the field are not read out when they appear
    const d = describe(settings, all());
    preview.textContent = `Network ${d.subnet}. Gateway ${d.gateway}, routers ${d.routers.join(" and ")}. DHCP range ${d.pool[0]} to ${d.pool[1]}.`;
  }
  const snap = () => { if (octet.value !== "") octet.value = String(snapOctet(Number(octet.value), Number(size.value))); update(); };
  size.addEventListener("change", snap);
  octet.addEventListener("change", snap);
  for (const c of [octet, range, first, last, routers, tagged]) c.addEventListener("input", update);
  update();

  // what was entered, as [settings to save, name of the change], or null if the form says what is wrong
  const drawn = (form) => {
    update();
    if (octet.validationMessage) { showProblems(form, [{ where: octetField.dataset.where, text: octet.validationMessage }]); return null; }
    const to = title.value.trim(), result = { ...n, ...all(), vlan: tagged.checked ? Number(vlan.value) || 0 : "untagged", lease_minutes: Number(lease.value) };
    for (const f of form.querySelectorAll("[data-where^='networks.']")) f.dataset.where = `networks.${to}${f.dataset.where.slice(shown.length)}`;
    shown = `networks.${to}`;
    if (to !== name && to in settings.networks) { showProblems(form, [{ where: `networks.${to}`, text: "Another network has this name." }]); return null; }
    for (const key of ["internet", "web_page", "email", "ssh"]) result[key] = flags[key].checked;
    if (flags.ipv6.checked) result.ipv6_subnet ??= freeIpv6Subnet(settings);
    else delete result.ipv6_subnet;
    if (!result.router_addresses) delete result.router_addresses;
    result.can_reach = reach.filter(([, c]) => c.checked).map(([o]) => o);
    const draft = copy(opened);
    if (!fresh && to !== name) renameNetwork(draft.settings, name, to);
    draft.settings.networks[to] = result;
    const { mdns } = draft.settings;
    for (const o of chosen()) draft.settings.networks[o].can_reach.push(to);
    if (found.checked) draft.settings.mdns = { enabled: true, networks: [...new Set([...(mdns.enabled ? mdns.networks : []), ...chosen(), to])] };
    return [draft, `Network: ${to} ${fresh ? "added" : "changed"}`];
  };
  const box = dialog(ready ? READY[ready].button : fresh ? "Add a network" : `Change ${name}`, [
    about,
    field("Name", title, { where: at }),
    field("Tagged (own VLAN ID)", tagged, { help: "Off means untagged (the native VLAN). Only one network can be untagged." }), numberField, preview,
    h("fieldset", {}, h("legend", {}, "Devices here may use"), field("The internet", flags.internet, { where: `${at}.internet` }), field("IPv6", flags.ipv6, { where: `${at}.ipv6_subnet` }),
      field("This web page", flags.web_page, { where: `${at}.web_page`, help: "Such a network also reaches private addresses behind the WAN, such as the page of your modem. Others do not." }), field("The SMTP relay", flags.email, { where: `${at}.email` }), field("The router over SSH", flags.ssh, { where: `${at}.ssh`, help: "Counts only while SSH is on, under Access." })),
    !ready && others.length > 0 && group("Devices here may reach every device in", `${at}.can_reach`, reach.map(([o, c]) => field(o, c))),
    trusted.length > 0 && h("fieldset", { "data-from": true }, h("legend", {}, "These may reach every device here"), from.map(([o, c]) => field(o, c))),
    trusted.length > 0 && h("div", { "data-found": true }, field("Pass mDNS on between those networks and this one", found, { help: "Lets apps there find devices here that use mDNS, such as Chromecasts, Apple TVs and many printers. If device discovery is on already, they join the networks chosen there. mDNS has no authentication: a device here could pretend to be another one. You can change this later under “Device discovery (mDNS)”." })),
    advanced(field("Size", size, { where: `${at}.size` }),
      octetField,
      field("DHCP range", range, { where: `${at}.dhcp_pool`, help: "Devices without a reservation get an address from this range.", after: ownRange }),
      field("Router addresses", routers, { where: `${at}.router_addresses`, none: usual.join(" and "), help: `The address of router A, a comma, and the address of router B. Empty means ${usual.join(" and ")}. Choose two that no device has. Devices use the gateway address, which stays the same.` }),
      field("Lease time in minutes", lease, { where: `${at}.lease_minutes`, help: "A device usually renews its address after half of this time. Shorter suits a guest network where many devices come and go: their addresses are free again sooner." })),
  ], async (form) => { const wanted = drawn(form); return Boolean(wanted) && change(...wanted, form); });
  addPreview(box, opened.defaults, (form) => { const wanted = drawn(form); return wanted && ["change", { settings: wanted[0].settings, version: opened.version }]; });
  if (about) box.setAttribute("aria-describedby", about.id);
  if (fresh && octet.validationMessage) { reveal(octet); octet.focus(); } // no range is free
  marks(box, opened.defaults);
}

function exceptionForm(settings, e, i) {
  const at = `exceptions[${i}]`, name = input(e.name), from = select(Object.keys(settings.networks).map((n) => [n, n]), e.from);
  const known = withAddress(settings).map((r) => [r.name, `${r.name} (${r.address})`]);
  const to = select(!e.to || known.some(([d]) => d === e.to) ? known : [...known, [e.to, e.to]], e.to), which = input((e.ports ?? []).join(", "), { placeholder: "tcp/631, tcp/9100-9102", class: "mono" });
  return {
    parts: [field("Name", name, { where: `${at}.name` }), field("From network", from, { where: `${at}.from` }),
      field("To device", to, { where: `${at}.to`, help: "Only devices with a reserved address are listed, because others may change theirs." }),
      field("Ports", which, { where: `${at}.ports`, help: "Write tcp/ or udp/ and a number or a range, with commas between them. Empty means every port." })],
    read: () => {
      const ports = readPorts(which.value) ?? [which.value];
      return { name: name.value.trim(), from: from.value, to: to.value, ...(ports.length > 0 && { ports }) };
    },
  };
}

export async function networks(place, state) {
  const admin = state.account.role === "admin", opened = await open();
  const remove = async (name) => {
    const used = inNetwork(opened.settings, name);
    if (used.length) return void ask(`${name} is still in use`, [`First remove these reservations, exceptions and port forwards, or move them to another network: ${used.join(", ")}.`], null);
    if (!(await ask(`Remove ${name}?`, ["Its devices lose their connection."], "Remove", true))) return;
    const draft = copy(opened);
    forgetNetwork(draft.settings, name);
    await change(draft, `Network: ${name} removed`);
  };
  const rows = Object.entries(opened.settings.networks).map(([name, n]) => {
    const d = describe(opened.settings, n), may = [...(n.internet ? ["internet"] : []), ...n.can_reach];
    return [name, n.vlan === "untagged" ? "Untagged" : String(n.vlan), mono(d.subnet), mono(d.gateway), may.join(", ") || "Nothing",
      admin && h("div", { class: "buttons" }, button("Change", () => edit(opened, name), { "aria-label": `Change ${name}` }), button("Remove", () => remove(name), { "aria-label": `Remove ${name}` }))];
  });
  const { mdns, networks: all } = opened.settings, on = check(mdns.enabled), joined = Object.keys(all).map((name) => [name, check(mdns.networks.includes(name), { value: name })]);
  place.replaceChildren(
    h("section", { class: "card" }, h("div", { class: "head" }, h("h2", {}, "Networks"), admin && button("Add a network", () => edit(opened, null), { class: "main" })),
      table("Networks", ["Name", "VLAN", "Addresses", "Gateway", "May reach", ""], rows, ""),
      admin && h("div", { class: "buttons" }, Object.entries(READY).filter(([name]) => !(name in opened.settings.networks)).map(([name, { button: label }]) => button(label, () => edit(opened, null, name), { "data-ready": name })))),
    list(opened, admin, {
      title: "Exceptions", one: "an exception", kind: "Exception", empty: "No exceptions.", about: "Let one network reach a single device in another, for example guests a printer.",
      heads: ["Name", "From", "To", "Ports"], cells: (e) => [e.name, e.from, e.to, (e.ports ?? ["every port"]).join(", ")], at: "exceptions", get: (s) => s.exceptions, form: exceptionForm,
    }),
    card(opened, admin, "Device discovery (mDNS)", "Device discovery", [
      field("Pass mDNS on between networks", on, { where: "mdns.enabled", help: "Many apps find devices by mDNS (Bonjour, AirPlay, Google Cast), which stays in one network. With this on, such devices are found from the other networks chosen here too, as far as “May reach” and the exceptions allow the connection. mDNS has no authentication, so connect only networks whose devices you trust. Apps that look for their devices in another way, such as Roku’s, find them only in the phone’s own network." }),
      group("Networks", "mdns.networks", joined.map(([name, c]) => field(name, c)), { help: "Choose the network with your phones and computers, and the one with the devices to find." }),
    ], (d) => { d.mdns = { enabled: on.checked, networks: joined.filter(([, c]) => c.checked).map(([name]) => name) }; }));
}
