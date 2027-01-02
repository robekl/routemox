import { advanced } from "../advanced.js";
import { FACTS } from "../facts.js";
import { deviceName, forgetDevice, networkOf, renameDevice } from "../model.js";
import { act, call, change, request } from "../server.js";
import { ago, atTime, button, check, dialog, field, h, input, menu, select, table, whileOff } from "../ui.js";
import { copy, list, open } from "./list.js";

const order = (address) => (address ?? "255.255.255.255").split(".").reduce((n, part) => n * 256 + Number(part), 0);
const mono = (text) => h("span", { class: "mono" }, text);
// In a window of its own: an IPv6 address is too long for the table, and a device can have many
const sixes = (d) => (d.ipv6?.length ? button(`IPv6 (${d.ipv6.length})`, () => dialog(`IPv6 addresses of ${d.reserved || d.name || d.mac}`, [
  h("p", { class: "quiet" }, `Devices choose these themselves, and most use a new one every day. Each stays here for ${FACTS.addresses_days} days after its last use.`),
  table("IPv6 addresses", ["Address", "Last seen"], d.ipv6.map((a) => [h("span", { class: "mono long", "data-six": true }, a.address), ago(a.last_seen * 1000)])),
], null, { action: "" }), { class: "plain", "data-ipv6": d.mac, "aria-haspopup": "dialog", "aria-label": `IPv6 (${d.ipv6.length}): ${d.reserved || d.name || d.mac}` }) : "");
const identity = (d) => (d.mac ? mono(d.mac) : h("span", { class: "mono long" }, d.client_id));

const colons = (text) => { const plain = text.trim().toLowerCase().replaceAll("-", ":"); return /^[0-9a-f]+$/.test(plain) ? plain.match(/.{1,2}/g).join(":") : plain; };

// found: the devices seen, to fill in what one of them sent
function reservationForm(settings, r, i, found) {
  const at = `reservations[${i}]`, name = input(r.name), mac = input(r.mac, { class: "mono", placeholder: "02:00:00:00:00:00" });
  const address = input(r.address, { class: "mono", inputmode: "decimal" }), suffix = input(r.ipv6_suffix, { class: "mono", placeholder: "::50" });
  const network = select(Object.keys(settings.networks).map((n) => [n, n]), r.network ?? (r.address && networkOf(settings, r.address)) ?? Object.keys(settings.networks)[0]);
  const by = select([["mac", "MAC address"], ["client_id", "DHCP client ID"]], r.client_id ? "client_id" : "mac"), client = input(r.client_id, { class: "mono" }), note = input(r.note);
  const macField = field("MAC address", mac, { where: `${at}.mac` }), clientField = field("DHCP client ID", client, { where: `${at}.client_id`, help: "Hexadecimal, as the device sends it. If the device is in the list of devices, this is filled in from there." });
  const networkField = field("Network", network, { where: `${at}.network`, help: "The device gets an automatic address, and its name counts in this network only." });
  let filled = ""; // what was filled in here, not typed
  const update = () => {
    networkField.hidden = address.value.trim() !== "";
    [macField.hidden, clientField.hidden] = [by.value !== "mac", by.value === "mac"];
  };
  by.addEventListener("change", () => {
    const [from, to, sent, is] = by.value === "mac" ? [client, mac, "client_id", "mac"] : [mac, client, "mac", "client_id"];
    if (!to.value || to.value === filled) to.value = filled = found.find((d) => d[sent] && d[sent] === colons(from.value))?.[is] ?? "";
    update();
  });
  address.addEventListener("input", update);
  update();
  return {
    parts: [
      field("Name", name, { where: `${at}.name`, help: "Lowercase letters, digits and dashes. Other devices can use this name to reach it." }),
      macField, clientField,
      field("Address (optional)", address, { where: `${at}.address`, help: "Any address in one of your networks, inside or outside the DHCP range. Without one, only the name is reserved." }),
      networkField,
      field("Note (optional)", note, { where: `${at}.note`, help: "For you, for example where the device is. The search finds it too." }),
      advanced(
        field("IPv6 suffix (optional)", suffix, { where: `${at}.ipv6_suffix`, none: "None", help: "Only needed to open an IPv6 port to this device. Set the same interface identifier on the device itself, such as ::50." }),
        field("Recognize the device by", by, { help: "The client ID helps with devices whose MAC address changes but that always send the same ID. Both can be forged." })),
    ],
    read: () => ({
      name: name.value.trim(), [by.value]: colons((by.value === "mac" ? mac : client).value),
      ...(address.value.trim() ? { address: address.value.trim() } : { network: network.value }),
      ...(suffix.value.trim() && { ipv6_suffix: suffix.value.trim() }), ...(note.value.trim() && { note: note.value.trim() }),
    }),
  };
}

// Which router does not know about blocked devices, because it has an older version
const unaware = (state) => Object.entries(state.routers).filter(([, r]) => r.answers && !r.blocked).map(([name]) => name.toUpperCase());
const PAUSES = [["30", "30 minutes"], ["60", "60 minutes"], ["", "Until I allow it again"]];

// Without a device, its MAC address is asked for. `done`: called once it is blocked
function block(device, state, done) {
  const mac = input(device?.mac, { class: "mono", placeholder: "02:00:00:00:00:00", required: true }), long = select(PAUSES, "30");
  const old = unaware(state);
  dialog(device ? `Block ${device.reserved || device.name || device.mac}?` : "Block a device", [
    h("p", {}, "The device can’t use the internet then, and its open connections end. It still reaches the devices in your networks. This counts at once and needs no confirmation."),
    !device && field("MAC address", mac, { where: "mac", help: "For a device that is not in the list, for example one with a static address that has never asked for an address." }),
    field("How long", long, { where: "minutes" }),
    h("p", { class: "quiet" }, "The router recognizes the device by its MAC address. Many phones can change theirs, and are then not blocked anymore."),
    old.length > 0 && h("p", { class: "problem", "data-unaware": old.join() }, `Router ${old.join(" and ")} has an older version of Routemox and does not block devices.`),
  ], async (form) => {
    const answer = await act("block", { mac: colons(mac.value), ...(long.value && { minutes: Number(long.value) }) }, form);
    if (answer) done(answer);
    return Boolean(answer);
  }, { action: "Block", danger: true });
}

// What did not work at once, although the router accepted it
const unfinished = (answer, state) => [
  !answer.works && "The firewall has not accepted this yet. The router tries again by itself.",
  !answer.saved && "This could not be saved, so it is lost when the router restarts. Is the disk full?",
  answer.told === false && `The other router does not know about this yet. ${unaware(state).length ? "It has an older version of Routemox, so it needs an update first." : "It is told as soon as it answers."}${answer.active ? "" : " Until then this has no effect, because the other router is the active one."}`,
].filter(Boolean);

let everyone = false; // also those that are not here; stays while other pages are open

export async function devices(place, state, told = []) {
  const admin = state.account.role === "admin";
  const [opened, { ok: found = [], refused }] = await Promise.all([open(), call("devices")]);
  const reserve = (device) => {
    const draft = copy(opened), name = deviceName(draft.settings, device);
    draft.settings.reservations.push({ name, mac: device.mac, address: device.address });
    return change(draft, `DHCP reservation: ${name} added`);
  };
  const search = input("", { type: "search", "aria-label": "Search devices", placeholder: "Search" }), shown = h("div", { class: "shown" });
  const again = (answer) => devices(place, state, unfinished(answer, state)), gone = found.filter((d) => d.gone && !d.blocked).length;
  const all = check(everyone), name = (d) => d.reserved || d.name || d.address || d.mac;
  all.addEventListener("change", () => { everyone = all.checked; draw(); });
  const allow = async (d) => { const answer = await act("allow", { mac: d.mac }); if (answer) again(answer); };
  const said = h("div", { class: "quiet", role: "status" });
  const wake = async (d, pressed) => {
    said.textContent = "";
    const answer = await whileOff(pressed, () => request("wake", { mac: d.mac }));
    if (answer) said.textContent = answer.ok ? `A Wake-on-LAN packet for ${name(d)} was sent. The device wakes only if that is turned on in it, and not over Wi-Fi with most devices.` : answer.refused?.[0].text ?? "";
  };
  const actions = (d) => [
    d.reserved && h("span", { class: "tag" }, "Reserved"),
    admin && menu("Actions", name(d), [
      !d.reserved && !d.gone && !d.unleased && button("Reserve this address", () => reserve(d), { "data-reserve": d.mac }),
      d.mac && (d.blocked ? button("Allow internet access again", () => allow(d), { "data-allow": d.mac }) : button("Block internet access…", () => block(d, state, again), { "data-block": d.mac })),
      d.mac && button("Wake (Wake-on-LAN)", (event) => wake(d, event.target), { "data-wake": d.mac }),
    ]),
  ];
  const draw = () => {
    const wanted = search.value.trim().toLowerCase();
    const rows = found.filter((d) => !d.gone || d.blocked || everyone).filter((d) => [d.name, d.reserved, d.note, d.dns, d.address, d.mac, d.client_id, d.network, ...(d.ipv6 ?? []).map((a) => a.address)].join(" ").toLowerCase().includes(wanted)).sort((a, b) => order(a.address) - order(b.address));
    shown.replaceChildren(table("Devices", ["Name", "Address", "Network", "MAC address", "Last renewal", ""], rows.map((d) => [
      h("div", { class: "long" }, d.reserved || d.name || h("span", { class: "quiet" }, "No name"), d.dns && h("div", { class: "quiet mono long", "data-dns": d.dns }, d.dns), d.note && h("div", { class: "quiet long", "data-note": true }, d.note), d.unleased && h("div", { class: "quiet", "data-unleased": d.mac }, "No DHCP lease"), d.blocked && h("div", { class: "sign bad", "data-blocked": d.mac }, h("span", { "aria-hidden": "true" }, "✕"), h("span", {}, d.blocked.until ? `Blocked until ${atTime(d.blocked.until * 1000)}` : `Blocked by ${d.blocked.by}`))), h("div", {}, mono(d.address ?? ""), sixes(d)), d.network, identity(d), d.seen ? `${d.unleased ? "Seen " : ""}${ago(d.seen * 1000)}` : h("span", { class: "quiet" }, "Not seen"),
      h("div", { class: "buttons" }, actions(d)),
    ]), refused ? refused[0].text : wanted ? "No device matches." : "No device has asked for an address yet."));
  };
  search.addEventListener("input", draw);
  draw();
  place.replaceChildren(
    h("section", { class: "card" }, h("div", { class: "head" }, h("h2", {}, `Seen on your networks (${found.filter((d) => !d.gone).length})`), search),
      gone > 0 && field("Also show devices that are not here now", all), said, shown,
      admin && h("div", { class: "buttons" }, button("Block a device by its MAC address", () => block(null, state, again), { "data-by-mac": true }))),
    list(opened, admin, {
      title: "DHCP reservations", one: "a reservation", kind: "DHCP reservation", empty: "Nothing is reserved yet. Reserve an address from the list above, or add a device by hand.",
      heads: ["Name", "Address", "MAC address or client ID"], warning: "The device keeps its address until its lease is renewed. Remove port forwards and exceptions that use its name first. Automatic port mapping is turned off if this is its last device.",
      cells: (r) => [h("div", { class: "long" }, r.name, r.note && h("div", { class: "quiet long" }, r.note)), r.address ? mono(r.address) : `Automatic, in ${r.network}`, identity(r)], at: "reservations", get: (s) => s.reservations, renamed: renameDevice, removed: forgetDevice, form: (s, r, i) => reservationForm(s, r, i, found),
    }));
  // a moment later: a screen reader says only what changes in an element that it knows already (MDN, ARIA live regions)
  if (told.length) setTimeout(() => said.replaceChildren(...told.map((t) => h("p", { "data-unfinished": true }, t))), 50);
}
