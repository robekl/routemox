// The page's rules about settings, against the same cases as the Python side.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { defaults, facts } from "./dom.mjs";
import * as model from "../routemox/web/static/model.js";

const cases = (name) => JSON.parse(readFileSync(new URL(`../tests/data/${name}.json`, import.meta.url)));
test("a release is newer when it came out later", () => {
  const { in_order: order } = cases("releases");
  for (const [i, one] of order.entries()) for (const [j, two] of order.entries()) assert.equal(model.newer(one, two), i > j, `${one} ${two}`);
  for (const nothing of [undefined, null, ""]) assert.equal(model.newer("13.1", nothing) || model.newer(nothing, "13.1"), false);
});

const settings = () => model.fill({
  inside_addresses: "10.10.0.0/16",
  networks: { home: { vlan: "untagged", third_octet: 10, ipv6_subnet: 0, can_reach: ["devices"] }, devices: { vlan: 20, third_octet: 20, size: 22, ipv6_subnet: 1 }, guest: { vlan: 30, third_octet: 30 } },
  reservations: [{ name: "server", mac: "02:00:00:00:00:50", address: "10.10.10.50" }],
  exceptions: [{ name: "print", from: "guest", to: "server" }],
  port_forwards: [{ name: "web", port: 443, to: "server" }],
  port_mapping: { devices: ["server"] },
  mdns: { enabled: true, networks: ["home", "devices", "guest"] },
  dns: { names: [{ name: "nas", address: "10.10.10.9" }], dhcp_names: { networks_left_out: ["guest"] }, intercept: { networks_left_out: ["guest"], devices_left_out: ["server"] } },
  time: { intercept: { networks_left_out: ["guest"], devices_left_out: ["server"] } },
  wireguard: { can_reach: ["guest", "home"], third_octet: 40 },
  connections: { main: { hairpin_nat: { networks_left_out: ["guest"] } } },
}, defaults);
const leftOut = (s) => [s.dns.intercept, s.dns.dhcp_names, s.time.intercept, s.connections.main.hairpin_nat].map((part) => part.networks_left_out);

test("what the file leaves out has the default, and what it says stays", () => {
  const before = { networks: { a: { size: 22, internet: false }, b: {} }, port_forwards: [{ name: "x", ipv6: true }, {}], dns: { names: [] } }, same = structuredClone(before);
  const s = model.fill(before, defaults);
  assert.deepEqual(before, same); // it works on a copy
  assert.deepEqual([s.networks.a.size, s.networks.a.internet, s.networks.b.size, s.networks.b.internet], [22, false, defaults["networks.*.size"], true]);
  assert.deepEqual(s.port_forwards.map((f) => [f.protocol, f.ipv6]), [["tcp", true], ["tcp", false]]);
  assert.deepEqual([s.dns.names, s.dns.upstream], [[], defaults["dns.upstream"]]);
  assert.equal(s.connections, undefined); // nothing is made up
  s.dns.upstream.push("x");
  assert.equal(model.fill(before, defaults).dns.upstream.includes("x"), false);
});

test("every setting is found in the table of defaults", () => {
  const found = [["networks.home.size", "networks.*.size"], ["networks..size", "networks.*.size"], ["connections.main.ipv6.enabled", "connections.*.ipv6.enabled"], ["port_forwards[12].ipv6", "port_forwards[].ipv6"], ["dns.upstream", "dns.upstream"]];
  for (const [where, at] of found) { assert.equal(model.place(where), at); assert.ok(at in defaults); }
});

test("third octets fit as they do in Python", () => {
  const { fits, does_not_fit: not } = cases("network_sizes");
  for (const [octet, size] of fits) assert.equal(model.octetFits(octet, size), true, `${octet}/${size}`);
  for (const [octet, size] of not) assert.equal(model.octetFits(octet, size), false, `${octet}/${size}`);
});

test("whatever is typed is moved to an octet that fits", () => {
  for (let size = 16; size <= 24; size += 1) for (const typed of [-5, 0, 1, 7, 99.7, 200, 255, 999]) {
    const snapped = model.snapOctet(typed, size);
    assert.equal(model.octetFits(snapped, size), true, `${typed}/${size} became ${snapped}`);
    assert.ok(snapped <= Math.max(0, typed));
  }
});

test("automatic ranges are the same as in Python", () => {
  for (const c of cases("dhcp_pools")) {
    const network = { third_octet: c.third_octet, size: c.size, dhcp_pool: c.pool ?? defaults["networks.*.dhcp_pool"] };
    assert.deepEqual(model.poolOf({ inside_addresses: "10.10.0.0/16" }, network), [c.first, c.last]);
  }
});

test("only ranges that the router knows are offered", () => {
  assert.deepEqual(model.poolsFor(facts.network_sizes[1]).sort(), Object.keys(facts.pools).sort());
});

test("a range is offered only where it exists", () => {
  for (let size = 16; size <= 24; size += 1) for (const name of model.poolsFor(size)) assert.ok(model.poolOf(settings(), { third_octet: 0, size, dhcp_pool: name }), `${name} in /${size}`);
});

test("a new network gets a free octet and IPv6 part", () => {
  const s = settings();
  for (let size = 17; size <= 24; size += 1) {
    const octet = model.freeOctet(s, size);
    assert.equal(model.octetFits(octet, size), true);
    assert.deepEqual(model.overlapping(s, "new", { third_octet: octet, size }), [], `/${size} at ${octet}`);
  }
  assert.equal(model.freeIpv6Subnet(s), 2);
});

test("overlaps are found, but not with itself", () => {
  const s = settings();
  assert.deepEqual(model.overlapping(s, "new", { third_octet: 23, size: 24 }), ["devices"]);
  assert.deepEqual(model.overlapping(s, "devices", s.networks.devices), []);
});

test("an address belongs to the network that holds it", () => {
  const s = model.fill(settings(), defaults), find = (address) => model.networkOf(s, address);
  assert.deepEqual(["10.10.10.0", "10.10.10.255", "10.10.20.0", "10.10.23.255"].map(find), ["home", "home", "devices", "devices"]);
  assert.deepEqual(["10.10.11.0", "10.10.19.255", "10.10.24.0", "x"].map(find), [undefined, undefined, undefined, undefined]);
});

test("a renamed device keeps its rules", () => {
  const s = settings();
  model.renameDevice(s, "server", "box");
  assert.equal(s.port_forwards[0].to, "box");
  assert.equal(s.exceptions[0].to, "box");
  assert.deepEqual([s.port_mapping.devices, s.dns.intercept.devices_left_out, s.time.intercept.devices_left_out], [["box"], ["box"], ["box"]]);
});

test("a device or network that is removed is named nowhere else", () => {
  const s = settings();
  s.port_mapping = { ...s.port_mapping, enabled: true, devices: ["server", "tv"] };
  model.forgetDevice(s, "server");
  assert.deepEqual([s.dns.intercept.devices_left_out, s.time.intercept.devices_left_out, s.port_mapping.devices, s.port_mapping.enabled], [[], [], ["tv"], true]);
  model.forgetDevice(s, "tv");
  assert.deepEqual([s.port_mapping.devices, s.port_mapping.enabled], [[], false]); // it needs at least one
  model.forgetNetwork(s, "guest");
  model.forgetNetwork(s, "devices");
  assert.deepEqual(s.mdns, { enabled: false, networks: ["home"] });
  assert.deepEqual([Object.keys(s.networks), s.networks.home.can_reach, s.wireguard.can_reach, leftOut(s)], [["home"], [], ["home"], [[], [], [], []]]);
});

test("what is still in a network, by its address or by name, and nothing else", () => {
  const s = settings(), [home] = Object.keys(s.networks), device = { mac: "02:00:00:00:00:61" };
  s.reservations = [{ name: "a", ...device, address: model.describe(s, s.networks.guest).gateway }, { name: "b", ...device, network: "guest" }, { name: "c", ...device, network: home }];
  s.exceptions = [{ name: "d", from: "guest", to: "c" }, { name: "e", from: home, to: "a" }];
  assert.deepEqual(model.inNetwork(s, "guest"), ["a", "b", "d"]);
  assert.deepEqual(model.inNetwork(s, home), ["c", "e"]);
  s.port_forwards = [{ name: "f", to: "a" }, { name: "g", to: model.describe(s, s.networks.guest).gateway }];
  s.exceptions.push({ name: "h", from: home, to: s.port_forwards[1].to });
  assert.deepEqual(model.inNetwork(s, "guest"), ["a", "b", "d", "h", "g"]); // an address of its own, without a reservation
  assert.deepEqual(model.inNetwork(s, "devices"), []);
});

test("the routers have the usual addresses or the chosen ones", () => {
  const s = settings(), n = { ...s.networks.guest, router_addresses: undefined }, usual = model.describe(s, n).routers;
  assert.deepEqual(usual.map((a) => Number(a.split(".")[3])), facts.router_hosts);
  assert.deepEqual(model.describe(s, { ...n, router_addresses: ["10.20.3.8", "10.20.3.9"] }).routers, ["10.20.3.8", "10.20.3.9"]);
});

test("what someone types for a record becomes a name", () => {
  for (const [typed, name] of [["NAS", "nas"], [" nas.example.com. ", "nas.example.com"], ["https://nas.example.com/x", "nas.example.com"], ["*.Home.example.com", "*.home.example.com"], ["b\u00fccher.example", "xn--bcher-kva.example"]]) assert.equal(model.recordName(typed), name);
});

test("a new reservation gets no name that a full record has", () => {
  const s = settings();
  s.domain = "home.arpa";
  s.dns.names = [{ name: "tv.home.arpa", address: "10.10.10.9" }, { name: "*.pc.home.arpa", address: "10.10.10.9" }];
  for (const name of ["tv", "pc"]) assert.equal(model.deviceName(s, { name, mac: "02:00:00:00:ab:cd" }), `${name}-2`);
});

test("a ready-made network has internet access, reaches nothing, and has IPv6 like the others", () => {
  const s = settings(), plain = { size: 24, internet: false, can_reach: ["home"] };
  s.connections = { main: { ipv6: { enabled: false, ask_for_prefix: 62 } } }; // room for 4. The router counts this even when it is off
  for (const n of Object.values(s.networks)) delete n.ipv6_subnet;
  assert.equal("ipv6_subnet" in model.readyMade(s, plain, "guest"), false);
  [0, 1, 3].forEach((n, i) => { Object.values(s.networks)[i].ipv6_subnet = n; });
  const made = model.readyMade(s, plain, "guest");
  assert.deepEqual([made.internet, made.can_reach, made.ipv6_subnet], [true, [], 2]);
  s.connections.main.ipv6.ask_for_prefix = 63;
  assert.equal("ipv6_subnet" in model.readyMade(s, plain, "guest"), false);
});

test("a range below 10 is used once no other one is free", () => {
  const s = settings();
  s.networks = Object.fromEntries(Array.from({ length: 246 }, (_, i) => [`n${i}`, { third_octet: i + 10, size: 24 }]));
  s.networks.zero = { third_octet: 0, size: 24 };
  assert.equal(model.freeOctet(s, 24), 1);
});

test("a ready-made network gets numbers that are free", () => {
  const s = settings(), plain = { size: 24, web_page: false };
  s.connections = { main: { ipv6: { enabled: false, ask_for_prefix: 56 } } };
  Object.assign(s, { reserved_vlans: [] });
  const { third_octet, vlan } = model.readyMade(s, plain, "guest");
  assert.deepEqual(model.overlapping(s, "new", { third_octet, size: 24 }), []);
  assert.equal(vlan, third_octet);
  s.reserved_vlans = [vlan, vlan + 1];
  s.networks.home.vlan = vlan + 2;
  assert.equal(model.freeVlan(s, vlan), vlan + 3);
  assert.equal(model.freeVlan(s, 0), 2); // 1 means untagged on most switches
});

test("a record without a dot is in the local domain", () => {
  const s = { domain: "home.arpa" };
  assert.deepEqual(["nas", "nas.example.com", "*.example.com"].map((n) => model.fullName(s, n)), ["nas.home.arpa", "nas.example.com", "*.example.com"]);
});

test("a renamed network keeps its place and its rules", () => {
  const s = settings();
  s.reservations = [{ name: "tv", mac: "02:00:00:00:00:77", network: "devices" }, { name: "phone", mac: "02:00:00:00:00:78", network: "home" }];
  model.renameNetwork(s, "devices", "things");
  model.renameNetwork(s, "guest", "visitors");
  assert.deepEqual(s.mdns, { enabled: true, networks: ["home", "things", "visitors"] });
  assert.deepEqual(Object.keys(s.networks), ["home", "things", "visitors"]);
  assert.deepEqual(s.networks.home.can_reach, ["things"]);
  assert.deepEqual(s.wireguard.can_reach, ["visitors", "home"]);
  assert.equal(s.exceptions[0].from, "visitors");
  assert.deepEqual(s.reservations.map((r) => r.network), ["things", "home"]);
  assert.deepEqual(leftOut(s), Array(4).fill(["visitors"]));
});

test("a reserved device gets a name that is allowed and free", () => {
  const s = settings(), allowed = /^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$/, mac = "02:00:00:00:ab:cd";
  for (const name of ["Server", "nas", "", null, "José’s iPhone", "123", "-", "routemox-a", "x".repeat(80), "a_b.c"]) {
    const found = model.deviceName(s, { name, mac });
    assert.match(found, allowed);
    assert.ok(!["server", "nas"].includes(found) && !found.startsWith("routemox"), found);
  }
});

test("a pasted address becomes a name", () => {
  const found = { "Example.COM": "example.com", " https://www.example.com/a?b ": "www.example.com", "example.com:8080": "example.com", "*.example.com": "example.com", "example.com.": "example.com", "bücher.example": "xn--bcher-kva.example", "a_b.example": "a_b.example", "http:/x.example": "x.example", "android-app://x.example/a": "x.example", "HTTP://x.example:80": "x.example" };
  for (const [typed, name] of Object.entries(found)) assert.equal(model.plainName(typed), name);
  for (const none of ["a b", "1", "10.0.0.1", "0x7f.1", "http://10.0.0.1/", "http://[::1]/", "https://", ""]) assert.equal(model.plainName(none), none); // the router says what is wrong with it
});

test("ports are read", () => {
  assert.deepEqual(model.readPorts(" TCP/80, udp/5000-5010 "), ["tcp/80", "udp/5000-5010"]);
  assert.deepEqual(model.readPorts(""), []);
  for (const bad of ["80", "tcp/", "tcp/80;rm", "icmp/1"]) assert.equal(model.readPorts(bad), null);
});
