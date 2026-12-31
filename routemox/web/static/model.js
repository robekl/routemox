// Rules about settings, without a page: used by the forms and tested by webtest/. The server checks everything again.

import { FACTS } from "./facts.js";

// Release numbers such as 13.1 are two whole numbers: 13.10 comes after 13.9.
export function newer(one, two) {
  const [a, b] = [one, two].map((r) => String(r ?? "").split(".").map(Number));
  return a.length === 2 && b.length === 2 && (a[0] !== b[0] ? a[0] > b[0] : a[1] > b[1]);
}

// ---- defaults. The router sends its table: "networks.*.size" is the size of every network, "port_forwards[].ipv6" that of
// every forward. A setting that is not in the file has the default.

// The place of a setting in the table: networks.home.size is networks.*.size, port_forwards[2].ipv6 is port_forwards[].ipv6.
export const place = (where) => where.replace(/\[\d+\]/g, "[]").replace(/^(connections|networks)\.[^.]*/, "$1.*");

const under = (defaults, start) => Object.entries(defaults).filter(([at]) => at.startsWith(start) && !/[*[]/.test(at.slice(start.length))).map(([at, value]) => [at.slice(start.length), value]);

function put(target, entries) {
  for (const [path, value] of entries) {
    const steps = path.split("."), last = steps.pop(), inner = steps.reduce((o, step) => (o[step] ??= {}), target);
    inner[last] ??= structuredClone(value);
  }
  return target;
}

// A new network ("networks.*.") or a new item of a list ("port_forwards[]."), as it is when nothing is chosen yet.
export const blank = (defaults, start) => put({}, under(defaults, start));

// The same settings with everything that the file leaves out. The router leaves it out again when it saves.
export function fill(settings, defaults) {
  const all = put(structuredClone(settings), under(defaults, ""));
  for (const kind of ["connections", "networks"]) for (const one of Object.values(all[kind] ?? {})) put(one, under(defaults, `${kind}.*.`));
  for (const list of new Set(Object.keys(defaults).filter((at) => at.includes("[].")).map((at) => at.split("[].")[0]))) for (const item of list.split(".").reduce((o, step) => o?.[step], all) ?? []) put(item, under(defaults, `${list}[].`));
  return all;
}

// ---- addresses. The settings here are always filled.

export const [SMALLEST, LARGEST] = FACTS.network_sizes; // prefix lengths

// How far apart the third octets of networks of this size must be: 1 for /24, 2 for /23, 4 for /22.
export const octetStep = (size) => 2 ** (SMALLEST - size);
export const octetFits = (octet, size) => Number.isInteger(octet) && octet >= 0 && octet <= 255 && octet % octetStep(size) === 0;
// The nearest one that fits at or below what was typed.
export const snapOctet = (octet, size) => Math.min(255, Math.max(0, Math.floor(octet))) - (Math.min(255, Math.max(0, Math.floor(octet))) % octetStep(size));

const number = (address) => address.split(".").reduce((n, part) => n * 256 + Number(part), 0);
const text = (n) => [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join(".");
export function start(settings, network) {
  return number(settings.inside_addresses.split("/")[0]) + network.third_octet * 256;
}

export function describe(settings, network) {
  const first = start(settings, network), count = 2 ** (32 - network.size);
  const pool = poolOf(settings, network);
  return { subnet: `${text(first)}/${network.size}`, gateway: text(first + 1), routers: network.router_addresses ?? FACTS.router_hosts.map((n) => text(first + n)), pool, devices: count - 5 };
}

// The first and last place of a range in a network of this size. Below zero counts from the end (settings.py, POOLS).
const poolPlaces = (name, size) => { const [first, last] = FACTS.pools[name]; return [first, last > 0 ? last : 2 ** (32 - size) + last]; };

// The names of the ranges that make sense for a network of this size.
export const poolsFor = (size) => Object.keys(FACTS.pools).filter((name) => FACTS.pools[name][1] > 0 || size < SMALLEST);

export function poolOf(settings, network) {
  const chosen = network.dhcp_pool;
  if (Array.isArray(chosen)) return chosen;
  const [first, last] = poolPlaces(chosen, network.size);
  return first > last ? null : [first, last].map((n) => text(start(settings, network) + n));
}

// The names of networks whose addresses overlap this one.
export function overlapping(settings, name, network) {
  const span = (n) => [start(settings, n), start(settings, n) + 2 ** (32 - n.size) - 1];
  const [first, last] = span(network);
  const vpn = settings.wireguard?.third_octet; // it has a range of its own, also while it is off
  return [...Object.entries(settings.networks), ...(vpn === undefined ? [] : [["WireGuard", { third_octet: vpn, size: SMALLEST }]])].filter(([other, n]) => other !== name && first <= span(n)[1] && span(n)[0] <= last).map(([other]) => other);
}

// The first third octet that fits this size and is not taken.
export function freeOctet(settings, size, name) {
  const step = octetStep(size), all = Array.from({ length: Math.ceil(256 / step) }, (_, i) => i * step);
  // from 10 on, because lower numbers are what other routers use
  return [...all.filter((octet) => octet >= 10), ...all].find((octet) => !overlapping(settings, name, { third_octet: octet, size }).length) ?? 0;
}

export function freeIpv6Subnet(settings) {
  const taken = new Set(Object.values(settings.networks).map((n) => n.ipv6_subnet));
  let n = 0;
  while (taken.has(n)) n += 1;
  return n;
}

// The VLAN ID that belongs to a third octet by habit, or the next free one.
export function freeVlan(settings, wanted) {
  const taken = new Set([...(settings.reserved_vlans ?? []), ...Object.values(settings.networks).map((n) => n.vlan)]);
  let vlan = Math.max(wanted, 2); // 1 is untagged on most switches
  while (taken.has(vlan)) vlan += 1;
  return vlan;
}

// A new network with the values that most people want for this purpose. trusted: the networks that may open the web page
export function readyMade(settings, plain, name) {
  const third_octet = freeOctet(settings, plain.size), ipv6_subnet = freeIpv6Subnet(settings);
  const room = Math.min(...Object.values(settings.connections).map((c) => 2 ** (64 - c.ipv6.ask_for_prefix)));
  const ipv6 = ipv6_subnet < room && Object.values(settings.networks).some((n) => Number.isInteger(n.ipv6_subnet)); // only where the others have it
  return { ...plain, third_octet, vlan: freeVlan(settings, third_octet), ...(ipv6 && { ipv6_subnet }), internet: true, can_reach: [], trusted: name === "smart-home" ? Object.keys(settings.networks).filter((n) => settings.networks[n].web_page) : [] };
}

// The name of the network that an address is in, or undefined.
export function networkOf(settings, address) {
  const n = number(address);
  return Object.keys(settings.networks).find((name) => n >= start(settings, settings.networks[name]) && n < start(settings, settings.networks[name]) + 2 ** (32 - settings.networks[name].size));
}

// Rules need an address that never changes.
export const withAddress = (settings) => settings.reservations.filter((r) => r.address);

// ---- names that other settings refer to

const swap = (list, from, to) => list.map((v) => (v === from ? to : v));

export function renameDevice(settings, from, to) {
  for (const list of [settings.port_forwards, settings.exceptions]) for (const item of list) if (item.to === from) item.to = to;
  for (const [holder, key] of [[settings.port_mapping, "devices"], [settings.dns.intercept, "devices_left_out"], [settings.time.intercept, "devices_left_out"]]) holder[key] = swap(holder[key], from, to);
}

// Nothing else may name a device or network that is removed. Port forwards and exceptions are rules of their own: the person removes them.
export function forgetDevice(settings, name) {
  const { port_mapping: mapping, dns, time } = settings;
  for (const { intercept } of [dns, time]) intercept.devices_left_out = intercept.devices_left_out.filter((d) => d !== name);
  mapping.devices = mapping.devices.filter((d) => d !== name);
  if (!mapping.devices.length) mapping.enabled = false; // it was for this device only
}

const leavesOut = ({ dns, time, connections }) => [dns.dhcp_names, dns.intercept, time.intercept, ...Object.values(connections).map((c) => c.hairpin_nat)];

// What has to go before this network can be removed.
export const inNetwork = (settings, name) => [...settings.reservations.filter((r) => (r.address ? networkOf(settings, r.address) : r.network) === name), ...[...settings.exceptions, ...settings.port_forwards].filter((e) => e.from === name || (/^[\d.]+$/.test(e.to) && networkOf(settings, e.to) === name))].map((one) => one.name);

export function forgetNetwork(settings, name) {
  delete settings.networks[name];
  for (const n of [...Object.values(settings.networks), settings.wireguard]) n.can_reach = n.can_reach.filter((o) => o !== name);
  for (const part of leavesOut(settings)) part.networks_left_out = part.networks_left_out.filter((o) => o !== name);
  settings.mdns.networks = settings.mdns.networks.filter((o) => o !== name);
  if (settings.mdns.networks.length < 2) settings.mdns.enabled = false; // there is nothing left to connect
}

export function renameNetwork(settings, from, to) {
  // in place, because the first network is where the routers' own names point
  settings.networks = Object.fromEntries(Object.entries(settings.networks).map(([name, n]) => [name === from ? to : name, n]));
  for (const n of [...Object.values(settings.networks), settings.wireguard]) n.can_reach = swap(n.can_reach, from, to);
  for (const e of settings.exceptions) if (e.from === from) e.from = to;
  for (const r of settings.reservations) if (r.network === from) r.network = to;
  for (const part of leavesOut(settings)) part.networks_left_out = swap(part.networks_left_out, from, to);
  settings.mdns.networks = swap(settings.mdns.networks, from, to);
}

// A local DNS record without a dot is a name in the local domain.
export const fullName = (settings, name) => (name.includes(".") ? name : `${name}.${settings.domain}`);

// A usable name for a device that is not taken yet.
export function deviceName(settings, device) {
  const taken = new Set([...settings.reservations, ...settings.dns.names].map((r) => r.name.toLowerCase().replace(/^\*\./, "").replace(`.${settings.domain}`, "")));
  const plain = (device.name ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^[^a-z]+|-+$/g, "").slice(0, 28).replace(/-+$/, "");
  const base = plain && !plain.startsWith("routemox") ? plain : `device-${device.mac.replaceAll(":", "").slice(-4)}`;
  if (!taken.has(base)) return base;
  let n = 2;
  while (taken.has(`${base}-${n}`)) n += 1;
  return `${base}-${n}`;
}

// The name in what someone typed or pasted: "https://Bücher.example/page" is xn--bcher-kva.example. What is no name stays as
// it is, and the router says so.
export function plainName(text) {
  const typed = text.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  try {
    const { hostname } = new URL(`http://${typed.replace(/^[a-z][a-z0-9+.-]*:\/+/, "")}`);
    return /^[\d.]+$|^\[/.test(hostname) ? typed : hostname.replace(/\.$/, "") || typed; // an address: "1" would become 0.0.0.1
  } catch { return typed; }
}

// The same for a local DNS record, which may cover every name below it.
export const recordName = (text) => (text.trim().startsWith("*.") ? `*.${plainName(text)}` : plainName(text));

// "tcp/80, udp/5000-5010" to a list, or null if it is not one. Nothing means every port.
export function readPorts(value) {
  const parts = value.toLowerCase().split(/[\s,]+/).filter(Boolean);
  return parts.every((p) => /^(tcp|udp)\/\d{1,5}(-\d{1,5})?$/.test(p)) ? parts : null;
}
