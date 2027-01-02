// Every form that changes settings: what is saved is what was in the form, and nothing else.
import assert from "node:assert/strict";
import { test } from "node:test";
import { answers, asked, defaults, document, facts, settle } from "./dom.mjs";
import { access } from "../routemox/web/static/pages/access.js";
import { devices } from "../routemox/web/static/pages/devices.js";
import { history } from "../routemox/web/static/pages/history.js";
import { internet } from "../routemox/web/static/pages/internet.js";
import { monitoring } from "../routemox/web/static/pages/monitoring.js";
import { networks } from "../routemox/web/static/pages/networks.js";
import { ports } from "../routemox/web/static/pages/ports.js";
import { services } from "../routemox/web/static/pages/services.js";
import { fill, place } from "../routemox/web/static/model.js";
import { closeDialogs, h } from "../routemox/web/static/ui.js";

const PAGES = { access, devices, history, internet, monitoring, networks, ports, services };
// Every setting has another value than its default, so one that a form forgets is noticed.
const settings = {
  routers: 1, domain: "lan.example", inside_addresses: "10.20.0.0/16", sync_addresses: "10.254.0.0/30", reserved_vlans: [7], ipv6_local_prefix: "fd12:3456:789a::/48",
  connections: { main: { mac: "02:00:00:00:00:01", address: "203.0.113.5/29", gateway: "203.0.113.1", answer_ping: true, drop_private_sources: false, hairpin_nat: { enabled: false, networks_left_out: ["guest"] }, ipv6: { enabled: false, ask_for_prefix: 57, ping_devices: true }, shaping: { enabled: true, line: "docsis", upload_kbit: 1000, download_kbit: 2000 } } },
  networks: {
    home: { vlan: "untagged", third_octet: 10, size: 24, dhcp_pool: "large", lease_minutes: 30, ipv6_subnet: 0, internet: true, can_reach: [], web_page: true, email: false, ssh: true },
    devices: { vlan: 20, third_octet: 20, size: 22, dhcp_pool: "upper", lease_minutes: 720, ipv6_subnet: 1, internet: false, can_reach: ["home"], web_page: true, email: true, ssh: false },
    guest: { vlan: 30, third_octet: 3, size: 24, dhcp_pool: ["10.20.3.20", "10.20.3.30"], router_addresses: ["10.20.3.4", "10.20.3.5"], lease_minutes: 60, internet: false, can_reach: ["devices"], web_page: true, email: true, ssh: true },
  },
  reservations: [{ name: "server", mac: "02:00:00:00:00:50", address: "10.20.10.50", ipv6_suffix: "::50" }, { name: "printer", mac: "02:00:00:00:00:51", address: "10.20.10.51" }],
  exceptions: [{ name: "print", from: "guest", to: "printer", ports: ["tcp/631", "udp/5000-5010"] }],
  port_forwards: [{ name: "game", protocol: "udp", port: 443, to: "server", to_port: 8443, ipv6: true, enabled: false }],
  port_mapping: { enabled: true, devices: ["printer"], ports: [2000, 3000], lifetime_seconds: [60, 600] },
  attackers: { spamhaus: false, dshield: false, link: "https://example.com/list.txt", allow: ["192.0.2.1", "2001:db8::/32"] },
  mdns: { enabled: true, networks: ["home", "devices"] },
  dns: { upstream: ["quad9", "cloudflare"], names: [{ name: "nas", address: "10.20.10.9" }], private_domains: ["inside.example"], blocking: { enabled: false, allow: ["good.example"], block: ["bad.example", "worse.example"] }, dhcp_names: { enabled: false, networks_left_out: ["guest"] }, intercept: { enabled: true, networks_left_out: ["devices"], devices_left_out: ["server"] } },
  web_page: { https: { enabled: false, certificate: "lets-encrypt", name: "router.example.com", terms_accepted: true }, http: { enabled: true } },
  ssh: { enabled: true, keys: ["ssh-ed25519 AAAA one of my laptops", "ssh-ed25519 BBBB"] },
  tailscale: { enabled: true, name: "house" },
  wireguard: { enabled: true, port: 51821, third_octet: 77, internet: false, can_reach: ["home"], web_page: true, ssh: true, devices: [{ name: "tablet", public_key: "k1", host: 2, everything: false }] },
  dns_provider: { service: "cloudflare" }, public_name: { name: "home.example.com", update: true, ipv6: true },
  backup: { enabled: true, host: "nas.example.com", port: 2222, user: "keeper", folder: "/srv/routemox", host_key: "ssh-ed25519 AAAA" },
  logs: { enabled: true, server: "10.20.10.60", port: 514, protocol: "tcp", least: "warning", leave_out: ["kea-dhcp4", "unbound"], framing: "line" },
  firewall_log: { enabled: true, internet: true },
  time: { servers: ["time.example.com"], intercept: { enabled: true, networks_left_out: ["guest"], devices_left_out: ["printer"] } },
  email: { enabled: true, provider: "smtp.example.com:587", alerts: { enabled: true, to: ["me@example.com"], sender: "routers@example.com", events: ["failover", "device"] } },
};
const [REFUSED, WORKED] = [{ problems: [] }, { ok: 1 }];

const steps = (where) => where.split(/\.|\[|\]\.?/).filter(Boolean);
const get = (from, where) => steps(where).reduce((o, s) => o?.[s], from);
function set(to, where, value) {
  const way = steps(where), last = way.pop(), inner = way.reduce((o, s) => o[s], to);
  if (value === undefined) delete inner[last];
  else inner[last] = value;
}

// `t`: the test. Whatever a page still does ends with it, also when it fails.
const ATTACKERS = { lists: {}, problems: {}, reached: [] };
const HOST_KEY = `SHA256:${"x".repeat(43)}`;
async function visit(t, name, given = settings, role = "admin", active = true, traffic = { fine: [], coarse: [] }, more = {}) {
  Object.assign(answers, { settings: { ok: { settings: given, defaults, version: "1", has: { certificate: true, "email-login": true }, certificate: null, host_key: HOST_KEY, attackers: ATTACKERS, ...more } }, devices: { ok: [] }, people: { ok: [] }, keys: { ok: [] }, history: { ok: [] }, traffic: { ok: traffic }, change: REFUSED });
  const root = h("div", {});
  document.body.append(root);
  const stop = await PAGES[name](root, { account: { name: "me", role }, active, routers: { a: { answers: true }, b: { answers: true } } });
  const close = () => { stop?.(); for (const box of document.querySelectorAll("dialog")) box.close(); root.remove(); };
  t.after(close);
  return { root, close };
}
const click = (node, detail) => node.dispatchEvent(Object.assign(new Event("click"), detail && { detail }));
const enter = (control, value) => { if (control.type === "checkbox") control.checked = value; else control.value = value; for (const kind of ["input", "change"]) control.dispatchEvent(new Event(kind)); };
async function save(form) {
  asked.length = 0;
  form.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  return asked.find(([action]) => action === "change")?.[1].settings;
}

// Every card and every dialog of a page. A dialog is closed again before the next one opens.
function* forms(root) {
  for (const card of root.querySelectorAll("form.card")) if (card.querySelector("[data-where]") && !("asks" in card.dataset)) yield card; // not one that only asks something
  for (const [i, row] of root.querySelectorAll("td .buttons").entries()) {
    if (row.querySelectorAll("button").length < 2) continue; // what can only be removed, such as a device in the VPN
    click(root.querySelectorAll("td .buttons")[i].querySelector("button"));
    const box = document.querySelectorAll("dialog").at(-1);
    yield box.querySelector("form");
    box.close();
  }
}

test("the example has another value than the default for every setting", () => {
  const all = [];
  for (const [at, usual] of Object.entries(defaults)) {
    const places = at.includes("[]") ? [at.replace("[]", "[0]")] : at.includes("*") ? Object.keys(settings[at.split(".")[0]]).map((n) => at.replace("*", n)) : [at];
    all.push(at);
    assert.ok(places.some((p) => get(settings, p) !== undefined && JSON.stringify(get(settings, p)) !== JSON.stringify(usual)), at);
  }
  assert.ok(all.length > 20);
});

test("a form saved unchanged sends the settings as they were", async (t) => {
  let n = 0;
  for (const name of Object.keys(PAGES)) {
    const { root, close } = await visit(t, name);
    for (const form of forms(root)) { assert.deepEqual(await save(form), fill(settings, defaults), name); n += 1; }
    close();
  }
  assert.equal(n, 21 + 3 + 2 + 1 + 1 + 1); // cards; networks, reservations, exceptions, forwards, names
});

test("every page works right after the installation, with nothing added yet", async (t) => {
  const { routers, domain, inside_addresses, sync_addresses, ipv6_local_prefix, networks } = settings;
  const fresh = { routers, domain, inside_addresses, sync_addresses, ipv6_local_prefix, connections: { main: { mac: "02:00:00:00:00:01" } }, networks: { home: { ...networks.home, web_page: true } } };
  for (const name of Object.keys(PAGES)) for (const role of ["admin", "viewer"]) {
    const { root, close } = await visit(t, name, fresh, role);
    assert.ok(root.querySelectorAll("form.card, section").length, name);
    for (const mark of root.querySelectorAll("[data-where^='dns.intercept'] .usual")) assert.ok(mark.hidden);
    if (role === "admin") for (const form of root.querySelectorAll("form.card")) if (form.querySelector("[data-where^='dns.intercept']")) assert.deepEqual(await save(form), fill(fresh, defaults));
    close();
  }
});

test("what is left out from intercepting counts as a change from the default", async (t) => {
  const { root, close } = await visit(t, "services");
  for (const key of ["networks_left_out", "devices_left_out"]) {
    const node = root.querySelector(`[data-where='dns.intercept.${key}']`), mark = node.querySelector(".usual");
    assert.equal(mark.hidden, false);
    click(mark.querySelector("button"));
    assert.equal(mark.hidden, true);
    assert.ok([...node.querySelectorAll("input")].every((c) => !c.checked));
  }
  close();
});

test("each setting in a form is saved, and changes nothing else", async (t) => {
  const before = fill(settings, defaults), tried = new Set();
  // these have consequences of their own, tested below and in model.test.mjs
  const follows = (where) => /^networks\.[^.]*(\.size)?$|^reservations\[\d+\]\.name$|^backup\.(host|port)$/.test(where);
  for (const name of Object.keys(PAGES)) {
    const { root, close } = await visit(t, name);
    const fields = [...forms(root)].map((form) => form.querySelectorAll("[data-where]").length);
    for (const [f, count] of fields.entries()) for (let i = 0; i < count; i += 1) {
      const page = await visit(t, name);
      let at = 0;
      for (const form of forms(page.root)) {
        if (at++ !== f) continue;
        const node = form.querySelectorAll("[data-where]")[i], { where } = node.dataset, control = node.querySelector("select") ?? node.querySelectorAll("input, textarea").at(-1);
        if (node.hidden || !control) continue; // it does not count now, such as the VLAN of a network without one, or it has a button (tested below)
        if (control.type === "checkbox") enter(control, !control.checked);
        else if (control.tag === "select") enter(control, control.querySelectorAll("option").map((o) => o.value).find((v) => v !== control.value && v !== "own"));
        else enter(control, where.endsWith("third_octet") ? "200" : `${control.value}9`);
        const sent = await save(form);
        assert.notDeepEqual(get(sent, where), get(before, where), where);
        if (!follows(where)) {
          const wanted = structuredClone(before);
          set(wanted, where, get(sent, where));
          assert.deepEqual(sent, wanted, where);
        }
        tried.add(place(where));
      }
      page.close();
    }
    close();
  }
  // every setting that has a default and a form
  const without = ["routers", "domain", "inside_addresses", "sync_addresses", "reserved_vlans", "reservations", "exceptions", "port_forwards", "dns.names", "wireguard.devices", "wireguard.devices[].everything"];
  assert.deepEqual(Object.keys(defaults).filter((at) => !tried.has(at)).sort(), without.sort());
});

test("whatever differs from its default is marked in every form, and goes back with one press", async (t) => {
  let n = 0;
  for (const name of Object.keys(PAGES)) {
    const { root, close } = await visit(t, name);
    for (const form of forms(root)) {
      const usual = (at) => (at in defaults ? defaults[at] : ""), filled = fill(settings, defaults);
      for (const node of form.querySelectorAll("[data-where]")) {
        const at = place(node.dataset.where), { none } = node.dataset, inside = node.closest("details.advanced");
        const mark = node.querySelector(".usual"), known = (at in defaults || none) && (inside || "usual" in node.dataset);
        assert.equal(mark !== null, Boolean(known), at);
        if (!known) continue;
        const differs = JSON.stringify(get(filled, node.dataset.where) ?? "") !== JSON.stringify(usual(at));
        assert.equal(mark.hidden, !differs, node.dataset.where);
        const about = node.matches("fieldset") ? node : node.querySelector("input, select, textarea");
        assert.equal(about.getAttribute("aria-describedby").split(" ").includes(mark.querySelector("span").id), differs, at);
        if (differs) assert.ok(mark.querySelector("button").getAttribute("aria-label"));
      }
      for (const mark of form.querySelectorAll(".usual")) {
        if (mark.hidden) continue; // the size before it may have changed the range too
        click(mark.querySelector("button"));
        assert.equal(mark.hidden, true);
        n += 1;
      }
      for (const section of form.querySelectorAll("details.advanced")) assert.equal(section.querySelector(".count").textContent, "");
      const sent = await save(form);
      assert.ok(sent, name);
      for (const node of form.querySelectorAll(".usual")) { const { where } = node.closest("[data-where]").dataset; assert.deepEqual(get(sent, where) ?? "", usual(place(where)), where); }
    }
    close();
  }
  assert.ok(n >= 12, String(n));
});

test("something new starts with the defaults", async (t) => {
  const add = async (name, i, values) => {
    const { root, close } = await visit(t, name);
    click(root.querySelectorAll(".head button.main")[i]);
    const form = document.querySelectorAll("dialog").at(-1).querySelector("form");
    for (const [where, value] of Object.entries(values)) enter(form.querySelector(`[data-where='${where}'] input`), value);
    const sent = await save(form);
    close();
    return sent;
  };
  const under = (start) => Object.fromEntries(Object.entries(defaults).filter(([at]) => at.startsWith(start)).map(([at, value]) => [at.slice(start.length), value]));
  const forward = (await add("ports", 0, { "port_forwards[1].name": "web", "port_forwards[1].port": "80" })).port_forwards[1];
  assert.deepEqual(forward, { ...under("port_forwards[]."), name: "web", port: 80, to: "server" });
  const { third_octet: octet, ipv6_subnet: _, ...network } = (await add("networks", 0, { "networks.": "lab", "networks..vlan": "44" })).networks.lab;
  assert.deepEqual(network, { ...under("networks.*."), vlan: 44 });
  assert.ok(!Object.values(settings.networks).some((n) => n.third_octet === octet));
});

test("a guest network reaches nothing, and nothing reaches it", async (t) => {
  const own = structuredClone(settings);
  delete own.networks.guest;
  own.exceptions = [];
  own.networks.devices.can_reach = [];
  const { root, close } = await visit(t, "networks", own);
  assert.deepEqual(root.querySelectorAll("[data-ready]").map((b) => b.dataset.ready), ["guest", "smart-home"]);
  click(root.querySelector("[data-ready='guest']"));
  const form = document.querySelector("dialog form");
  assert.equal(form.querySelector("[data-from]"), null);
  const sent = await save(form), { guest } = sent.networks, before = fill(own, defaults);
  assert.deepEqual([guest.internet, guest.can_reach, guest.web_page, guest.email], [true, [], false, false]);
  assert.equal(form.querySelector("[data-where='networks.guest.can_reach']"), null);
  assert.ok(document.querySelectorAll("p").some((p) => p.id === document.querySelector("dialog").getAttribute("aria-describedby")));
  assert.ok(Number.isInteger(guest.vlan) && !Object.values(own.networks).some((n) => n.vlan === guest.vlan));
  delete sent.networks.guest;
  assert.deepEqual(sent, before);
  close();
});

test("a smart-home network is reached from the networks that may open the page, and found if wanted", async (t) => {
  const own = structuredClone(settings);
  own.networks.devices.web_page = own.networks.guest.web_page = false;
  for (const wanted of [false, true]) {
    const { root, close } = await visit(t, "networks", own);
    assert.deepEqual(root.querySelectorAll("[data-ready]").map((b) => b.dataset.ready), ["smart-home"]); // there is a guest network
    click(root.querySelector("[data-ready='smart-home']"));
    const form = document.querySelector("dialog form"), all = form.querySelector("[data-from]").querySelectorAll("input"), found = form.querySelector("[data-found] input"), names = Object.keys(own.networks);
    assert.deepEqual([...all, found].map((c) => c.checked), [...names.map((n) => n === "home"), false]);
    if (wanted) enter(found, true);
    const sent = await save(form);
    assert.deepEqual(sent.networks["smart-home"].can_reach, []);
    assert.deepEqual(names.map((n) => sent.networks[n].can_reach.includes("smart-home")), names.map((n) => n === "home"));
    assert.deepEqual(sent.mdns, wanted ? { enabled: true, networks: ["home", "devices", "smart-home"] } : own.mdns);
    close();
  }
});

test("networks that were chosen for discovery while it was off are not connected by a new one", async (t) => {
  const own = structuredClone(settings);
  own.mdns = { enabled: false, networks: ["guest", "devices"] };
  own.networks.devices.web_page = own.networks.guest.web_page = false;
  const { root, close } = await visit(t, "networks", own);
  click(root.querySelector("[data-ready='smart-home']"));
  const form = document.querySelector("dialog form");
  enter(form.querySelector("[data-found] input"), true);
  assert.deepEqual((await save(form)).mdns, { enabled: true, networks: ["home", "smart-home"] });
  close();
});

test("another name, a refused try and nobody to find anything", async (t) => {
  const own = structuredClone(settings);
  own.mdns = { enabled: false, networks: [] };
  own.networks.devices.web_page = own.networks.guest.web_page = false;
  const { root, close } = await visit(t, "networks", own);
  click(root.querySelector("[data-ready='smart-home']"));
  const form = document.querySelector("dialog form"), found = form.querySelector("[data-found] input"), [home] = form.querySelector("[data-from]").querySelectorAll("input");
  enter(found, true);
  answers.change = { problems: [{ where: "networks.smart-home", code: "bad-name" }] };
  await save(form);
  delete answers.change;
  enter(form.querySelector("[data-where='networks.smart-home'] input"), "things");
  const sent = await save(form);
  assert.deepEqual([Object.keys(sent.networks).at(-1), "smart-home" in sent.networks, sent.networks.home.can_reach.at(-1)], ["things", false, "things"]);
  assert.ok(!sent.networks.home.can_reach.includes("smart-home"));
  assert.deepEqual(sent.mdns, { enabled: true, networks: ["home", "things"] });
  enter(home, false);
  assert.deepEqual([found.disabled, found.checked], [true, false]);
  assert.deepEqual((await save(form)).mdns, own.mdns);
  enter(home, true);
  assert.equal(found.disabled, false);
  close();
});

test("a dialog that has no free range says so at once", async (t) => {
  const own = structuredClone(settings);
  own.networks = { home: { ...own.networks.home, size: 16, third_octet: 0 } };
  const { root, close } = await visit(t, "networks", own);
  click(root.querySelector("[data-ready='guest']"));
  assert.ok(document.querySelector("dialog details").open);
  assert.ok(document.activeElement.closest("[data-where='networks..third_octet']"));
  close();
});

test("someone who may only look gets no buttons for new networks", async (t) => {
  const { root, close } = await visit(t, "networks", settings, "viewer");
  assert.equal(root.querySelectorAll("[data-ready]").length, 0);
  close();
});

test("a mistake with two numbers is told once, for both, until the default is back", async (t) => {
  const { root, close } = await visit(t, "ports");
  answers.change = { problems: [{ where: "port_mapping.ports", code: "out-of-range", detail: "1024-65535" }] };
  const form = root.querySelector("form.card"), node = form.querySelector("[data-where='port_mapping.ports']"), numbers = node.querySelectorAll("input");
  await save(form);
  const told = () => [node.querySelectorAll(".problem").filter((p) => !p.hidden).length, ...numbers.map((c) => c.getAttribute("aria-invalid"))];
  assert.deepEqual(told(), [1, "true", "true"]);
  assert.equal(node.querySelectorAll(".problem").find((p) => !p.hidden).parent, node);
  assert.ok(node.getAttribute("aria-describedby").split(" ").includes(node.querySelectorAll(".problem").at(-1).id));
  click(node.querySelector(".usual button"), 1);
  assert.deepEqual(told(), [0, null, null]);
  assert.equal(document.activeElement, node); // after a click, not into the text field
  assert.ok(node.getAttribute("role") && node.getAttribute("aria-label")); // so that a screen reader can say where it is
  close();
});

test("a network that overlaps another one is not sent, and says so at its number", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelectorAll("td .buttons")[0].querySelector("button"));
  const form = document.querySelector("dialog form"), node = form.querySelector("[data-where='networks.home.third_octet']"), octet = node.querySelector("input");
  const told = () => [!node.querySelector(".problem").hidden, octet.getAttribute("aria-invalid")];
  enter(octet, "21");
  assert.deepEqual(told(), [true, "true"]);
  const status = form.querySelector("[role='status']");
  assert.equal(status.textContent, node.querySelector(".problem").textContent); // read out as soon as it appears
  document.activeElement = null;
  assert.equal(await save(form), undefined);
  assert.deepEqual([...told(), node.closest("details").open, document.activeElement === octet, document.lookedAt === node], [true, "true", true, true, true]);
  enter(octet, "11");
  assert.deepEqual(told(), [false, null]);
  assert.equal((await save(form)).networks.home.third_octet, 11);
  close();
});

test("the default size also takes away a range that only larger networks have", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelectorAll("td .buttons")[1].querySelector("button"));
  const [size, range] = ["size", "dhcp_pool"].map((key) => document.querySelector(`dialog [data-where='networks.devices.${key}']`));
  assert.equal(range.querySelector(".usual").hidden, false);
  click(size.querySelector(".usual button"));
  assert.deepEqual([range.querySelector("select").value, range.querySelector(".usual").hidden], [defaults["networks.*.dhcp_pool"], true]);
  close();
});

test("a second try starts from the settings, not from the first try", async (t) => {
  const names = {
    devices: (s) => [s.reservations[0].name, s.port_forwards[0].to],
    networks: (s) => [Object.keys(s.networks)[1], s.networks.guest.can_reach[0]],
  };
  for (const [name, button, where] of [["devices", 0, "reservations[0].name"], ["networks", 1, "networks.devices"]]) {
    const { root, close } = await visit(t, name);
    click(root.querySelectorAll("td .buttons")[button].querySelector("button"));
    const form = document.querySelector("dialog form"), title = form.querySelector(`[data-where='${where}'] input`), all = form.querySelectorAll("[data-where]");
    const endings = all.map((node) => node.dataset.where.slice(where.length));
    for (const first of ["a.b", "other"]) { enter(title, first); await save(form); }
    enter(title, "last");
    const sent = await save(form);
    assert.deepEqual(names[name](sent), ["last", "last"]);
    assert.equal(Object.keys(sent.networks).length, 3);
    if (name === "networks") assert.deepEqual(all.map((node) => node.dataset.where), endings.map((e) => `networks.last${e}`));
    close();
  }
});

test("a blocked name can be allowed where it was looked up", async (t) => {
  const on = structuredClone(settings);
  on.dns.blocking.enabled = true;
  // on no list, and yet not found: it may lead to a name that is blocked
  for (const [by, role, buttons, found = false] of [["list", "admin", 1], ["block", "admin", 1], ["list", "viewer", 0], ["allow", "admin", 0], ["always", "admin", 0], ["record", "admin", 0], ["record", "admin", 0, true], [null, "admin", 1], [null, "viewer", 0], [null, "admin", 0, true], [null, "admin", 0, null]]) {
    const { root, close } = await visit(t, "services", on, role);
    const form = root.querySelector("[data-where='name']").closest("form"), status = form.querySelector("[role='status']");
    enter(form.querySelector("input"), " https://WWW.bad.example/page ");
    answers["look-up"] = { ok: { asked: "www.bad.example", found, by, name: by && "bad.example" } };
    await save(form);
    assert.deepEqual(asked.at(-1), ["look-up", { name: "www.bad.example" }]);
    assert.deepEqual([status.querySelector("p").dataset.by, status.querySelectorAll("button").length], [by ?? "", buttons]);
    if (buttons) {
      asked.length = 0;
      click(status.querySelector("button"));
      await settle();
      const { blocking } = asked.find(([action]) => action === "change")[1].settings.dns;
      assert.deepEqual(blocking, { enabled: true, allow: ["good.example", "www.bad.example"], block: on.dns.blocking.block });
      for (const box of document.querySelectorAll("dialog")) box.close();
    }
    answers["look-up"] = { problems: [{ where: "name", code: "bad-hostname", detail: "" }] };
    await save(form);
    assert.equal(status.querySelectorAll(".problem").length, 1);
    close();
  }
});

test("a name whose private address was removed can be allowed where it was looked up", async (t) => {
  const off = structuredClone(settings); // the protection works without the blacklist
  off.dns.blocking = { ...off.dns.blocking, enabled: false, block: [] };
  for (const [role, buttons] of [["admin", 1], ["viewer", 0]]) {
    const { root, close } = await visit(t, "services", off, role);
    const form = root.querySelector("[data-where='name']").closest("form"), status = form.querySelector("[role='status']");
    enter(form.querySelector("input"), "alias.example");
    answers["look-up"] = { ok: { asked: "alias.example", found: true, private: { name: "home.example", address: "10.0.0.5" }, by: null, name: null } };
    await save(form);
    assert.equal(status.querySelector("[data-private]").dataset.private, "home.example");
    assert.equal(status.querySelectorAll("button").length, buttons);
    if (buttons) {
      asked.length = 0;
      click(status.querySelector("button"));
      await settle();
      const { dns } = asked.find(([action]) => action === "change")[1].settings;
      assert.deepEqual(dns, { ...off.dns, private_domains: [...off.dns.private_domains, "home.example"] });
      for (const box of document.querySelectorAll("dialog")) box.close();
    }
    close();
  }
});

test("someone who looked up a name is told only what they can do here", async (t) => {
  const on = structuredClone(settings);
  on.dns.blocking.enabled = true;
  for (const [by, found, role, active, advice] of [[null, false, "admin", true, "allow"], [null, false, "viewer", true, "ask"], [null, null, "admin", true, "internet"], [null, null, "viewer", false, "other-router"], [null, true, "admin", true], ["list", null, "admin", false], ["always", null, "admin", false], ["record", false, "admin", true]]) {
    const { root, close } = await visit(t, "services", on, role, active);
    const form = root.querySelector("[data-where='name']").closest("form");
    answers["look-up"] = { ok: { asked: "bad.example", found, by, name: by && "bad.example" } };
    await save(form);
    assert.equal(form.querySelector("[data-advice]")?.dataset.advice, advice);
    if (advice === "allow") assert.equal(form.querySelectorAll("[role='status'] button").length, 1);
    close();
  }
});

test("what is known about the blacklist is shown", async (t) => {
  const known = { names: 5, at: 1 };
  for (const [state, shown, problems] of [[undefined, "none", 0], [{ loaded: false }, "none", 0], [{ loaded: true, ...known }, "loaded", 0], [{ loaded: true, ...known, problem: "shrunk" }, "loaded", 1], [{ loaded: false, ...known, problem: "not-loaded" }, "waiting", 1], [{ loaded: false, problem: "no-answer" }, "none", 1]]) {
    const on = structuredClone(settings);
    on.dns.blocking.enabled = true;
    const page = visit(t, "services", on);
    answers.settings.ok.blocklist = state;
    const { root, close } = await page;
    assert.deepEqual([root.querySelector("[data-list]").dataset.list, root.querySelectorAll("[data-problem]").length], [shown, problems]);
    close();
  }
  for (const [block, shown] of [[["mine.example"], "own"], [[], "off"]]) { // names of one's own count without the list too
    const off = structuredClone(settings);
    off.dns.blocking = { ...off.dns.blocking, enabled: false, block };
    const { root, close } = await visit(t, "services", off);
    assert.equal(root.querySelector("[data-list]").dataset.list, shown);
    close();
  }
});

test("what is no number is sent as it is, so that the router can say what is wrong", async (t) => {
  const { root, close } = await visit(t, "ports");
  click(root.querySelector("td .buttons").querySelector("button"));
  const form = document.querySelector("dialog form");
  for (const key of ["port", "to_port"]) enter(form.querySelector(`[data-where='port_forwards[0].${key}'] input`), "84x43");
  const [sent] = (await save(form)).port_forwards;
  assert.deepEqual([sent.port, sent.to_port], ["84x43", "84x43"]);
  for (const key of ["port", "to_port"]) enter(form.querySelector(`[data-where='port_forwards[0].${key}'] input`), " ");
  const [empty] = (await save(form)).port_forwards;
  assert.deepEqual([empty.port, "to_port" in empty], [null, false]); // one is needed, and the other one is not
  close();
});

test("a network without IPv6 may say so with an empty value", async (t) => {
  const none = structuredClone(settings);
  none.networks.guest.ipv6_subnet = null;
  const { root, close } = await visit(t, "networks", none);
  click(root.querySelectorAll("td .buttons")[2].querySelector("button"));
  const sent = await save(document.querySelector("dialog form"));
  assert.equal(sent.networks.guest.ipv6_subnet, undefined);
  close();
});

test("an IPv6 block can be asked for in every size from the largest to the smallest, and in the one of the file", async (t) => {
  const { root, close } = await visit(t, "internet");
  const sizes = root.querySelector("[data-where='connections.main.ipv6.ask_for_prefix'] select").querySelectorAll("option").map((o) => Number(o.value));
  assert.deepEqual([sizes[0], sizes.at(-1)], facts.ipv6_blocks);
  assert.ok(sizes.includes(settings.connections.main.ipv6.ask_for_prefix) && sizes.includes(defaults["connections.*.ipv6.ask_for_prefix"]));
  close();
});

test("a section that someone opened is open when the page is drawn again", async (t) => {
  const look = async (turn) => {
    const { root, close } = await visit(t, "ports"), section = root.querySelector("details.advanced"), was = section.open;
    if (turn !== undefined) { click(section.querySelector("summary")); section.open = turn; }
    close();
    return was;
  };
  assert.deepEqual([await look(true), await look(false), await look()], [false, true, false]);
  const { root, close } = await visit(t, "ports");
  answers.change = { problems: [{ where: "port_mapping.ports", code: "out-of-range", detail: "" }] };
  await save(root.querySelector("form.card"));
  assert.equal(root.querySelector("details.advanced").open, true); // by itself, for a mistake
  close();
  assert.equal(await look(), false);
});

test("who may only look sees what was changed, and gets no buttons", async (t) => {
  let n = 0;
  for (const name of Object.keys(PAGES)) {
    const { root, close } = await visit(t, name, settings, "viewer");
    for (const mark of root.querySelectorAll(".usual")) { assert.equal(mark.querySelector("button"), null); n += Number(!mark.hidden); }
    for (const form of root.querySelectorAll("form.card")) if (form.querySelector("[data-where]") && !("asks" in form.dataset)) assert.equal(form.querySelector("button[type='submit']"), null);
    close();
  }
  assert.ok(n > 3);
});

test("a network's own range is sent as it was typed, and a mistake in it is shown at its fields", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelectorAll("td .buttons")[2].querySelector("button"));
  const form = document.querySelector("dialog form"), node = form.querySelector("[data-where='networks.guest.dhcp_pool']"), [first, last] = node.querySelectorAll("input");
  answers.change = { problems: [{ where: "networks.guest.dhcp_pool", code: "outside-this-network", detail: "10.20.3.4-10.20.3.254" }] };
  enter(first, "10.20.3.21");
  enter(last, " 10.20.9.40 ");
  assert.deepEqual((await save(form)).networks.guest.dhcp_pool, ["10.20.3.21", "10.20.9.40"]);
  assert.deepEqual([first, last].map((c) => c.getAttribute("aria-invalid")), ["true", "true"]);
  close();
});

test("the lease time of a network is sent as a number, and goes back to the default", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelectorAll("td .buttons")[2].querySelector("button"));
  const form = document.querySelector("dialog form"), node = form.querySelector("[data-where='networks.guest.lease_minutes']"), lease = node.querySelector("input");
  assert.equal(Number(lease.value), settings.networks.guest.lease_minutes);
  assert.deepEqual(["min", "max"].map((limit) => Number(lease.getAttribute(limit))), facts.lease_minutes);
  enter(lease, "45");
  assert.equal(node.querySelector(".usual").hidden, false);
  const sent = (await save(form)).networks;
  assert.deepEqual([sent.guest.lease_minutes, sent.home.lease_minutes], [45, settings.networks.home.lease_minutes]);
  click(node.querySelector(".usual button"));
  assert.equal((await save(form)).networks.guest.lease_minutes, defaults["networks.*.lease_minutes"]);
  enter(lease, "");
  assert.equal((await save(form)).networks.guest.lease_minutes, 0); // the router refuses it and says so
  close();
});

// The form of a reservation, with the devices that the router has seen.
async function reservation(t, given, seen = [], button = null) {
  const page = await visit(t, "devices", given);
  page.close();
  answers.devices = { ok: seen };
  const root = h("div", {});
  document.body.append(root);
  await devices(root, { account: { name: "me", role: "admin" }, active: true });
  t.after(() => { for (const box of document.querySelectorAll("dialog")) box.close(); root.remove(); });
  click(button ? root.querySelector(button) : root.querySelectorAll("table").at(-1).querySelector("td .buttons button")); // the first reservation
  const form = document.querySelectorAll("dialog").at(-1).querySelector("form"), node = (key) => form.querySelectorAll("[data-where]").find((n) => n.dataset.where.endsWith(`].${key}`));
  return { root, form, node, control: (key) => node(key).querySelector("input, select"), by: form.querySelectorAll("details.advanced select").at(-1) };
}

test("without an address, only the name is reserved, in the network where the device was", async (t) => {
  const { form, node, control } = await reservation(t, settings);
  assert.equal(node("network").hidden, true);
  enter(control("address"), "");
  enter(control("ipv6_suffix"), "");
  assert.equal(node("network").hidden, false);
  assert.deepEqual((await save(form)).reservations[0], { name: "server", mac: "02:00:00:00:00:50", network: "home" });
  enter(control("network"), "guest");
  enter(control("note"), " in the hall ");
  assert.deepEqual((await save(form)).reservations[0], { name: "server", mac: "02:00:00:00:00:50", network: "guest", note: "in the hall" });
  enter(control("address"), "10.20.10.50");
  assert.equal("network" in (await save(form)).reservations[0], false);
});

test("the form shows the network of a reservation, chosen or by its address", async (t) => {
  const own = structuredClone(settings), rest = { name: "phone", mac: "02:00:00:00:00:52" };
  own.port_forwards = own.exceptions = [];
  for (const place of [{ network: "guest" }, { address: "10.20.3.9" }]) {
    own.reservations = [{ ...rest, ...place }];
    const { control } = await reservation(t, own);
    assert.equal(control("network").value, "guest");
    for (const box of document.querySelectorAll("dialog")) box.close();
    document.body.replaceChildren();
  }
});

test("the client ID is filled in from what the device sent, and only one of the two is saved", async (t) => {
  const seen = [{ mac: "02:00:00:00:00:49", client_id: "01:aa" }, { mac: "02:00:00:00:00:50", client_id: "ff:01:02" }].map((d) => ({ ...d, address: "10.20.10.50", name: "x", network: "home", seen: 1 }));
  const { form, node, control, by } = await reservation(t, settings, seen);
  assert.deepEqual([node("mac").hidden, node("client_id").hidden], [false, true]);
  enter(by, "client_id");
  assert.deepEqual([node("mac").hidden, node("client_id").hidden, control("client_id").value], [true, false, "ff:01:02"]);
  let [sent] = (await save(form)).reservations;
  assert.deepEqual([sent.client_id, "mac" in sent], ["ff:01:02", false]);
  enter(control("client_id"), "FF-0A-0B");
  assert.equal((await save(form)).reservations[0].client_id, "ff:0a:0b");
  enter(control("client_id"), "ff0a0b");
  assert.equal((await save(form)).reservations[0].client_id, "ff:0a:0b");
  enter(by, "mac");
  [sent] = (await save(form)).reservations;
  assert.deepEqual([sent.mac, "client_id" in sent], ["02:00:00:00:00:50", false]);
});

test("what was filled in follows the device, and what someone typed stays", async (t) => {
  const seen = [{ mac: "02:00:00:00:00:49", client_id: "01:aa" }, { mac: "02:00:00:00:00:50", client_id: "ff:01:02" }].map((d) => ({ ...d, address: "10.20.10.50", name: "x", network: "home", seen: 1 }));
  const { control, by } = await reservation(t, settings, seen), id = () => { enter(by, "client_id"); return control("client_id").value; };
  assert.equal(id(), "ff:01:02");
  for (const [mac, client] of [["02:00:00:00:00:49", "01:aa"], ["02:00:00:00:00:48", ""]]) {
    enter(by, "mac");
    enter(control("mac"), mac);
    assert.equal(id(), client);
  }
  enter(control("client_id"), "01:bb");
  enter(by, "mac");
  assert.equal(control("mac").value, "02:00:00:00:00:48");
  assert.equal(id(), "01:bb");
});

test("nothing is filled in for a device that was not seen", async (t) => {
  const { control, by } = await reservation(t, settings, [{ mac: "02:00:00:00:00:49", client_id: "01:aa", address: "10.20.10.9", name: "x", network: "home", seen: 1 }]);
  enter(by, "client_id");
  assert.equal(control("client_id").value, "");
});

test("rules offer only devices that they can use", async (t) => {
  const own = structuredClone(settings);
  own.reservations.push({ name: "phone", mac: "02:00:00:00:00:52", network: "home" }, { name: "tv", client_id: "01:02", address: "10.20.10.52" });
  const values = (root, at) => root.querySelectorAll(`[data-where='${at}'] ${at.endsWith("to") ? "option" : "input"}`);
  const names = async (page, at) => {
    const { root, close } = await visit(t, page, own);
    if (at.endsWith("to")) click(root.querySelectorAll("td .buttons").at(-1).querySelector("button"));
    const found = values(document.body, at).map((o) => o.value);
    close();
    return found;
  };
  assert.deepEqual(await names("ports", "port_forwards[0].to"), ["server", "printer", "tv"]);
  assert.deepEqual(await names("networks", "exceptions[0].to"), ["server", "printer", "tv"]);
  assert.equal((await names("ports", "port_mapping.devices")).length, 3);
  assert.deepEqual(await names("services", "dns.intercept.devices_left_out"), ["server", "printer", "phone"]);
});

test("a device that was never seen and has no address is listed all the same, with its note", async (t) => {
  const own = structuredClone(settings), at = (root) => root.querySelectorAll("[data-note]").length;
  own.reservations = [{ name: "phone", client_id: "01:02", network: "home", note: "Kim" }];
  own.port_forwards = own.exceptions = [];
  const { root } = await reservation(t, own, [{ mac: null, client_id: "01:02", address: null, name: "phone", reserved: "phone", note: "Kim", network: "home", seen: null, dns: null }]);
  assert.equal(at(root), 1);
  const search = root.querySelector("input[type='search']");
  const one = { mac: "02:00:00:00:00:49", client_id: "", name: "x", network: "home", seen: 1 }, away = { mac: null, client_id: "01:02", address: null, reserved: "phone", note: "Kim", network: "home", seen: null };
  const both = await reservation(t, own, [away, { ...one, address: "10.20.10.9" }, { ...one, address: "10.20.10.8" }]);
  assert.deepEqual(both.root.querySelectorAll("table")[0].querySelectorAll("tbody tr").map((r) => r.querySelectorAll("td")[1].textContent), ["10.20.10.8", "10.20.10.9", ""]); // those without an address last
  enter(search, "kim");
  assert.equal(at(root), 1);
  enter(search, "nobody");
  assert.equal(at(root), 0);
});

test("time comes from the usual servers or from one's own", async (t) => {
  const { intercept } = settings.time; // is a card of its own
  const { root, close } = await visit(t, "services", { ...settings, time: { intercept } });
  const node = root.querySelector("[data-where='time.servers']"), form = node.closest("form"), from = form.querySelector("select");
  assert.equal(node.hidden, true);
  enter(from, "own");
  assert.equal(node.hidden, false);
  enter(node.querySelector("input"), " a.example,b.example ");
  assert.deepEqual((await save(form)).time, { servers: ["a.example", "b.example"], intercept });
  enter(from, "usual");
  assert.deepEqual((await save(form)).time, { intercept });
  close();
});

test("which networks may send email is chosen, and refused, in the same form", async (t) => {
  const { root, close } = await visit(t, "services"), chosen = root.querySelector("[data-where='networks']"), form = chosen.closest("form");
  assert.equal(form, root.querySelector("[data-where='email.enabled']").closest("form"));
  answers.change = { problems: [{ where: "networks", code: "none-has-email" }] };
  await save(form);
  delete answers.change;
  assert.deepEqual([form.querySelector(".problems").childElementCount, [...chosen.children].find((c) => c.matches(".problem")).hidden], [0, false]);
  close();
});

test("a login for email is sent only when one was typed", async (t) => {
  const { root, close } = await visit(t, "services");
  const form = root.querySelector("[data-where='email.provider']").closest("form"), [user, password] = form.querySelectorAll("input").slice(1, 3);
  const login = async () => { await save(form); return asked.find(([action]) => action === "change")[1].email_login; };
  assert.equal(await login(), undefined);
  enter(user, " me ");
  enter(password, " with spaces ");
  assert.deepEqual(await login(), { user: "me", password: " with spaces " });
  close();
});

test("the addresses for alerts are shown, and stay when something else is saved", async (t) => {
  const own = structuredClone(settings);
  own.email.alerts.to = ["me@example.com", "you@example.com"];
  const { root, close } = await visit(t, "services", own), field = root.querySelector("[data-where='email.alerts.to'] input");
  assert.deepEqual(field.value.split(/[, ]+/), own.email.alerts.to);
  assert.deepEqual((await save(field.closest("form"))).email.alerts.to, own.email.alerts.to);
  close();
});

test("the queues are shown only while the router shapes traffic", async (t) => {
  for (const [enabled, count, tins] of [[true, 8, 12], [false, 4, 0]]) {
    const own = structuredClone(settings);
    own.connections.main.shaping = { ...own.connections.main.shaping, enabled, download_kbit: 50000, upload_kbit: 9000 };
    const { root, close } = await visit(t, "internet", own);
    assert.deepEqual(["", "[data-shaping] ", "[data-tins='separate'] ", "[data-tins='together'] "].map((where) => root.querySelectorAll(`${where}.graph`).length), [count + tins + tins / 4, count - 4, tins, tins / 4]);
    close();
  }
});

test("all tins can be in one graph, and the browser remembers that", async (t) => {
  const own = structuredClone(settings), names = facts.traffic, kept = new Map();
  own.connections.main.shaping = { ...own.connections.main.shaping, enabled: true, download_kbit: 50000, upload_kbit: 9000 };
  globalThis.localStorage = { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v) };
  t.after(() => { delete globalThis.localStorage; });
  for (const round of [1, 2, 3]) {
    if (round === 3) globalThis.localStorage = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); } };
    const { root, close } = await visit(t, "internet", own, "admin", true, { fine: [[1200, ...names.map((_, i) => 11 + i)]], coarse: [] });
    const [apart, joined] = ["separate", "together"].map((view) => root.querySelector(`[data-tins='${view}']`)), choice = root.querySelectorAll("select").find((s) => s.querySelectorAll("option").some((o) => o.value === "together"));
    assert.deepEqual([apart.hidden, joined.hidden], round === 2 ? [true, false] : [false, true]);
    enter(choice, "together", "change");
    assert.deepEqual([apart.hidden, joined.hidden], [true, false]);
    const values = joined.querySelectorAll(".graph").map((g) => g.querySelectorAll(".legend b").map((b) => names[Number(b.textContent.split(" ")[0]) - 11]));
    assert.deepEqual(values, ["-wait", "-drops", ""].map((end) => ["voice", "video", "best", "bulk"].map((tin) => `up-${tin}${end}`)));
    close();
  }
});

test("the routers' addresses can be typed in several ways, and the usual ones are not stored", async (t) => {
  for (const [typed, kept] of [["10.20.3.6 and 10.20.3.7", ["10.20.3.6", "10.20.3.7"]], ["10.20.3.6,10.20.3.7", ["10.20.3.6", "10.20.3.7"]], [" 10.20.3.2, 10.20.3.3 ", undefined], ["", undefined], [" , ", undefined], ["x", ["x"]]]) {
    const { root, close } = await visit(t, "networks");
    click(root.querySelectorAll("td .buttons")[2].querySelector("button"));
    const form = document.querySelector("dialog form");
    enter(form.querySelector("[data-where='networks.guest.router_addresses'] input"), typed);
    assert.deepEqual((await save(form)).networks.guest.router_addresses, kept, typed);
    close();
  }
});

test("keys for ssh keep the spaces in them, and how to connect is shown only while it is on", async (t) => {
  for (const enabled of [true, false]) {
    const { root, close } = await visit(t, "access", { ...settings, ssh: { ...settings.ssh, enabled } }), keys = root.querySelector("[data-where='ssh.keys'] textarea");
    assert.equal(root.querySelectorAll("[data-connect]").length, enabled ? 1 : 0);
    enter(keys, "\n ssh-ed25519 AAAA my own, laptop \r\n\nssh-ed25519 CCCC\n");
    assert.deepEqual((await save(keys.closest("form"))).ssh, { enabled, keys: ["ssh-ed25519 AAAA my own, laptop", "ssh-ed25519 CCCC"] });
    assert.equal(keys.value.split("\n").length, 2); // the router counts lines, and must mean the ones shown here
    close();
  }
});

test("each router has a name to connect to", async (t) => {
  for (const routers of [1, 2]) {
    const { root, close } = await visit(t, "access", { ...settings, routers });
    assert.deepEqual(root.querySelectorAll("[data-connect] li").map((li) => [li.dataset.name, li.dataset.router]), [["routemox", ""], ["routemox-a", "a"], ["routemox-b", "b"]].slice(0, routers === 1 ? 1 : 3));
    assert.ok(root.querySelector("[data-host-key]").getAttribute("class").split(" ").includes("long")); // or a phone would have to scroll sideways
    assert.equal(root.querySelector("[data-host-key]").textContent, HOST_KEY); // to compare it with what ssh shows
    close();
  }
});

test("each graph shows its own value, and only traffic has a limit", async (t) => {
  const own = structuredClone(settings), names = facts.traffic;
  own.connections.main.shaping = { ...own.connections.main.shaping, enabled: true, download_kbit: 50000, upload_kbit: 9000 };
  const { root, close } = await visit(t, "internet", own, "admin", true, { fine: [[1200, ...names.map((_, i) => 11 + i)]], coarse: [] });
  const graphs = root.querySelectorAll(".graph").filter((g) => g.querySelector(".now")), shown = (g) => Number(g.querySelector(".now").textContent.split(" ")[0]);
  const byTin = ["-wait", "-drops", ""].flatMap((end) => ["voice", "video", "best", "bulk"].map((tin) => `up-${tin}${end}`));
  assert.deepEqual(graphs.map((g) => names[shown(g) - 11]), ["down", "up", "delay", "loss", "down-wait", "up-wait", "down-drops", "up-drops", ...byTin]);
  const limits = graphs.map((g) => Number(g.querySelector(".key")?.textContent.split(" ")[1] ?? 0));
  assert.deepEqual(limits, [50, 9, ...graphs.slice(2).map(() => 0)]);
  const all = root.querySelector("details.more");
  all.open = true;
  all.dispatchEvent(new Event("toggle"));
  assert.equal(all.querySelectorAll("th").length, 1 + names.length);
  assert.deepEqual(all.querySelectorAll("tbody td, td").slice(-names.length).map((c) => Number(c.textContent.split(" ")[0])), graphs.map(shown)); // the table has the order of the graphs
  close();
});

test("alerts go to several addresses, and the sender may be left out", async (t) => {
  const { root, close } = await visit(t, "services"), node = (at) => root.querySelector(`[data-where='email.alerts.${at}']`), form = node("to").closest("form");
  enter(node("to").querySelector("input"), " a@example.com,b@example.com ");
  enter(node("sender").querySelector("input"), "");
  assert.deepEqual((await save(form)).email.alerts, { enabled: true, to: ["a@example.com", "b@example.com"], events: ["failover", "device"] });
  enter(node("enabled").querySelector("input"), false);
  assert.equal(node("to").hidden, false); // or nobody would see what is wrong with it
  assert.deepEqual((await save(form)).email.alerts.to, ["a@example.com", "b@example.com"]); // for the next time
  close();
});

test("a test message can be sent once alerts are on, and what went wrong is shown", async (t) => {
  const tests = (root) => root.querySelectorAll("[data-test]"), { root, close } = await visit(t, "services"), [button] = tests(root), form = button.closest("form");
  for (const [answer, sent, problem] of [[{ ok: { to: ["me@example.com"], missing: [] } }, 1, 0], [{ ok: { to: ["me@example.com"], missing: ["x@example.com"] } }, 1, 1], [{ ok: { to: [], missing: ["x@example.com"] } }, 0, 1], [{ ok: { refused: "x" } }, 0, 1], [{ refused: [{ code: "busy", text: "x" }] }, 0, 1]]) {
    answers["test-alert"] = answer;
    click(button);
    await settle();
    assert.deepEqual([form.querySelectorAll("[data-sent]").length, form.querySelectorAll("[role='status'] .problem").length, button.disabled], [sent, problem, false]);
  }
  close();
  const own = structuredClone(settings);
  own.email.alerts.enabled = false;
  const off = await visit(t, "services", own);
  assert.equal(tests(off.root).length, 0);
  off.close();
});

test("a removed network is no longer named by another one", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelectorAll("td .buttons")[1].querySelectorAll("button")[1]);
  const sent = await save(document.querySelector("dialog form"));
  assert.deepEqual([Object.keys(sent.networks), sent.networks.guest.can_reach], [["home", "guest"], []]);
  close();
});

test("a network that is still in use is not removed", async (t) => {
  const own = structuredClone(settings);
  own.exceptions = own.port_forwards = [];
  own.reservations = [{ name: "phone", mac: "02:00:00:00:00:52", network: Object.keys(own.networks)[1] }];
  const { root, close } = await visit(t, "networks", own);
  click(root.querySelectorAll("td .buttons")[1].querySelectorAll("button")[1]);
  assert.deepEqual(document.querySelectorAll("dialog button").map((b) => b.getAttribute("type")), ["button"]); // only to close it
  close();
});

test("a change is accepted", async (t) => { // so that the refusals above are not the only thing that works
  const { root, close } = await visit(t, "ports");
  answers.change = WORKED;
  click(root.querySelector("td .buttons").querySelector("button"));
  await save(document.querySelector("dialog form"));
  assert.equal(document.querySelectorAll("dialog").length, 0);
  close();
});

const LINK = "https://login.tailscale.com/a/x";
const away = async (t, routers, change = {}, role = "admin") => {
  answers.tailscale = { ok: routers };
  const { root, close } = await visit(t, "access", { ...settings, routers: Object.keys(routers).length || 2, ...change }, role);
  await settle();
  return { root, close, lines: () => root.querySelectorAll("[data-routers] li"), node: () => root.querySelector("[data-routers]") };
};

test("each router has a link to sign it in, until it is ready", async (t) => {
  const { root, lines } = await away(t, { a: { step: "sign-in", link: LINK }, b: { step: "sign-in", link: null } });
  assert.deepEqual(lines().map((l) => [l.dataset.router, l.dataset.step, l.querySelectorAll("a").length]), [["a", "sign-in", 1], ["b", "sign-in", 0]]);
  const link = lines()[0].querySelector("a");
  assert.equal(link.getAttribute("href"), LINK);
  assert.ok(link.getAttribute("rel").includes("noreferrer"));
  assert.equal(root.querySelector("[data-away]"), null); // nothing to connect to yet
});

test("what does not work with Tailscale is said, whatever it is", async (t) => {
  const plain = {}, all = [["install", "no-answer"], ["install", "not-installed"], ["sign-in", "no-link"], ["start", "not-started"], ["ready", "refused"], ["silent"], ["approve"], ["sign-in"], ["service"]];
  for (const [step, problem] of all) {
    const { lines, close } = await away(t, { a: { step, name: "house.x.ts.net", online: true, problem } });
    const said = lines()[0].textContent;
    assert.ok(!said.includes("undefined"), said);
    assert.ok(!Object.values(plain).includes(said), said); // each has words of its own
    plain[`${step} ${problem}`] = said;
    close();
  }
});

test("how to connect is shown as soon as one router is ready, with ssh only while it is on", async (t) => {
  for (const enabled of [true, false]) {
    const { root, close } = await away(t, { a: { step: "ready", name: "house.x.ts.net", online: true }, b: { step: "service", name: "house.x.ts.net" } }, { ssh: { ...settings.ssh, enabled } });
    assert.equal(root.querySelector("[data-away] a").getAttribute("href"), "https://house.x.ts.net/");
    assert.equal(root.querySelectorAll("[data-away] code").length, enabled ? 2 : 0);
    assert.ok(root.querySelector("[data-account]")); // what to do in the account, for the other one
    close();
  }
});

test("a line that stays the same keeps its link, and with it the focus", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const first = { a: { step: "sign-in", link: LINK }, b: { step: "install" } };
  const { lines, close } = await away(t, first);
  const [a, b] = lines();
  answers.tailscale = { ok: { ...first, b: { step: "sign-in", link: `${LINK}2` } } };
  t.mock.timers.tick(3000);
  await settle();
  assert.equal(lines().length, 2);
  assert.ok(lines()[0] === a && lines()[1] !== b);
  close(); // and then nobody asks any more
  const before = asked.length;
  t.mock.timers.tick(30000);
  await settle();
  assert.equal(asked.length, before);
});

test("once every router is ready, they are asked less often", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { root } = await away(t, { a: { step: "ready", name: "house.x.ts.net", online: true } });
  assert.equal(root.querySelector("[role='status'] li").dataset.step, "ready"); // read out when it changes
  const before = asked.length;
  t.mock.timers.tick(5000);
  await settle();
  assert.equal(asked.length, before);
  t.mock.timers.tick(20000);
  await settle();
  assert.equal(asked.length, before + 1);
});

test("a page that could not be shown asks nothing any more", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  answers.tailscale = { ok: { a: { step: "install" } } };
  Object.assign(answers, { settings: { ok: { settings, defaults, version: "1", has: {}, certificate: null, host_key: HOST_KEY, attackers: ATTACKERS } }, people: 500 });
  await assert.rejects(access(h("div", {}), { account: { name: "me", role: "admin" }, active: true }));
  await settle();
  const before = asked.length;
  t.mock.timers.tick(30000);
  await settle();
  assert.equal(asked.length, before);
});

test("the routers are not asked about Tailscale while it is off, or by someone who may only look", async (t) => {
  for (const [change, role] of [[{ tailscale: { enabled: false, name: "routemox" } }, "admin"], [{}, "viewer"]]) {
    asked.length = 0;
    const { node, close } = await away(t, {}, change, role);
    assert.equal(node(), null);
    assert.ok(!asked.some(([action]) => action === "tailscale"));
    close();
  }
});

// ---- devices that may not use the internet

const submit = (form) => form.dispatchEvent(new Event("submit", { cancelable: true }));
const ACCEPTED = { works: true, saved: true, told: true, active: true };
const DEVICE = { mac: "02:00:00:00:00:61", client_id: "", address: "10.20.10.61", name: "phone", network: "home", seen: 1, blocked: null };
async function deviceList(t, seen, { role = "admin", routers = { a: { answers: true, blocked: "x" }, b: { answers: true, blocked: "x" } } } = {}) {
  await visit(t, "devices", settings);
  answers.devices = { ok: seen };
  const root = h("div", {});
  document.body.append(root);
  await devices(root, { account: { name: "me", role }, active: true, routers });
  t.after(() => { for (const box of document.querySelectorAll("dialog")) box.close(); root.remove(); });
  return { root, box: () => document.querySelectorAll("dialog").at(-1), rows: () => root.querySelectorAll("[data-block]").length + root.querySelectorAll("[data-allow]").length };
}

test("a device is blocked for as long as was chosen, and the list is asked for again", async (t) => {
  const { root, box } = await deviceList(t, [DEVICE]);
  answers.block = { ok: ACCEPTED };
  for (const [choice, minutes] of [["30", 30], ["60", 60], ["", undefined]]) {
    click(root.querySelector("[data-block]"));
    const [mac, long] = [box().querySelector("input"), box().querySelector("select")];
    assert.equal(mac, null); // it is known
    enter(long, choice);
    const mine = asked.length;
    submit(box().querySelector("form"));
    await settle();
    assert.deepEqual(asked.slice(mine).filter(([a]) => a === "block").map(([, given]) => given), [{ mac: DEVICE.mac, ...(minutes && { minutes }) }]);
    assert.ok(asked.slice(mine).some(([a]) => a === "devices"));
    assert.equal(document.querySelectorAll("dialog").length, 0);
  }
});

test("what the router refuses is shown, and the dialog stays", async (t) => {
  const { root, box } = await deviceList(t, [DEVICE]);
  answers.block = { problems: [{ where: "mac", code: "multicast-mac" }] };
  click(root.querySelector("[data-by-mac]"));
  enter(box().querySelector("input"), "01-00-5E-00-00-01");
  const mine = asked.length;
  submit(box().querySelector("form"));
  await settle();
  assert.equal(asked.slice(mine).find(([a]) => a === "block")[1].mac, "01:00:5e:00:00:01");
  assert.equal(box().querySelector("input").getAttribute("aria-invalid"), "true");
  assert.equal(document.querySelectorAll("dialog").length, 1);
});

test("a blocked device can be allowed again, and only an admin can do either", async (t) => {
  const seen = [DEVICE, { ...DEVICE, mac: "02:00:00:00:00:62", blocked: { until: null, by: "kim" } }];
  const { root } = await deviceList(t, seen);
  assert.deepEqual(["[data-block]", "[data-allow]", "[data-blocked]"].map((s) => root.querySelectorAll(s).length), [1, 1, 1]);
  answers.allow = { ok: ACCEPTED };
  const mine = asked.length;
  click(root.querySelector("[data-allow]"));
  await settle();
  assert.deepEqual(asked.slice(mine).find(([a]) => a === "allow")[1], { mac: "02:00:00:00:00:62" });
  const looking = await deviceList(t, seen, { role: "viewer" });
  assert.deepEqual([looking.rows(), looking.root.querySelectorAll("[data-blocked]").length], [0, 1]);
});

test("devices that are not here are shown when asked for, and blocked ones always", async (t) => {
  const gone = { ...DEVICE, mac: "02:00:00:00:00:63", gone: true }, blocked = { ...gone, mac: "02:00:00:00:00:64", blocked: { until: 2e9, by: "kim" } };
  const { root, rows } = await deviceList(t, [DEVICE, gone, blocked, { ...DEVICE, mac: null, client_id: "01:02" }]);
  assert.equal(rows(), 2);
  const all = root.querySelectorAll("input").find((i) => i.type === "checkbox");
  all.checked = true;
  all.dispatchEvent(new Event("change"));
  assert.equal(rows(), 3); // the one without a MAC address cannot be blocked
  all.checked = false;
  all.dispatchEvent(new Event("change"));
  assert.equal(rows(), 2);
});

test("the IPv6 addresses of a device are shown and found", async (t) => {
  const known = { ...DEVICE, ipv6: [{ address: "2001:db8::61", last_seen: 2 }, { address: "fd00::61", last_seen: 1 }] };
  const bare = { ...DEVICE, mac: "02:00:00:00:00:65", address: null, ipv6: [], unleased: true };
  const { root, box, rows } = await deviceList(t, [known, bare]);
  assert.deepEqual(root.querySelectorAll("[data-ipv6]").map((n) => n.dataset.ipv6), [known.mac]);
  click(root.querySelector("[data-ipv6]"));
  assert.equal(box().querySelectorAll("[data-six]").length, 2);
  box().close();
  assert.deepEqual(root.querySelectorAll("[data-unleased]").map((n) => n.dataset.unleased), [bare.mac]);
  assert.deepEqual(root.querySelectorAll("[data-reserve]").map((n) => n.dataset.reserve), [known.mac]); // the DHCP server never gave the other one an address
  assert.equal(rows(), 2);
  enter(root.querySelectorAll("input").find((i) => i.type === "search"), "fd00::61");
  assert.equal(rows(), 1);
});

test("what did not work at once is said, although the device is blocked", async (t) => {
  for (const [answer, lines] of [[ACCEPTED, 0], [{ ...ACCEPTED, told: null }, 0], [{ ...ACCEPTED, told: false }, 1], [{ ...ACCEPTED, saved: false }, 1], [{ works: false, saved: false, told: false }, 3]]) {
    const { root, box } = await deviceList(t, [DEVICE]);
    answers.block = { ok: answer };
    click(root.querySelector("[data-block]"));
    submit(box().querySelector("form"));
    await settle();
    assert.equal(document.querySelectorAll("dialog").length, 0);
    const said = root.querySelectorAll("[role='status']"); // empty at first, or a screen reader would not say it
    assert.equal(root.querySelectorAll("[data-unfinished]").length, 0);
    await new Promise((done) => { setTimeout(done, 80); });
    assert.equal(said.reduce((n, one) => n + one.querySelectorAll("[data-unfinished]").length, 0), lines);
    root.remove();
  }
});

test("a device that is not here can be woken, and the page says what came of it", async (t) => {
  const gone = { ...DEVICE, gone: true, blocked: { until: null, by: "kim" } };
  for (const answer of [{ ok: { networks: ["home"] } }, { refused: [{ code: "failed", text: "no" }] }]) {
    const { root } = await deviceList(t, [gone]);
    answers.wake = answer;
    const mine = asked.length, status = root.querySelector("[role='status']");
    assert.equal(status.textContent, "");
    click(root.querySelector("[data-wake]"));
    await settle();
    assert.deepEqual(asked.slice(mine), [["wake", { mac: DEVICE.mac }]]);
    assert.notEqual(status.textContent, "");
    root.remove();
  }
  const { root } = await deviceList(t, [gone], { role: "viewer" });
  assert.equal(root.querySelectorAll("[data-wake]").length, 0);
});

test("it says which router is too old to block anything", async (t) => {
  for (const [b, unaware] of [[{ answers: true, blocked: "x" }, 0], [{ answers: true }, 1], [{ answers: false }, 0]]) {
    const { root, box } = await deviceList(t, [DEVICE], { routers: { a: { answers: true, blocked: "x" }, b } });
    click(root.querySelector("[data-block]"));
    assert.equal(box().querySelectorAll("[data-unaware]").length, unaware);
    for (const one of document.querySelectorAll("dialog")) one.close();
  }
});

// ---- the preview

const LOOKED = { changes: [{ where: ["dns", "blocking", "enabled"], before: false, after: null }], effects: [{ code: "restart-dns", about: "" }, { code: "from-a-later-version", about: "" }], refused: [] };

test("every form that saves can also show what that would do, and then changes nothing", async (t) => {
  for (const name of Object.keys(PAGES)) {
    const { root, close } = await visit(t, name);
    for (const form of root.querySelectorAll("form.card")) {
      if (!form.querySelector(".problems") || !form.querySelector("button[type='submit']")) continue;
      const pressed = form.querySelector("[data-preview]"), mine = asked.length;
      answers.change = { ok: LOOKED };
      click(pressed);
      await settle();
      const [[action, given], ...more] = asked.slice(mine);
      assert.deepEqual([action, given.preview, more.length], ["change", true, 0]);
      const box = document.querySelectorAll("dialog").at(-1);
      assert.equal(box.querySelectorAll("[data-effects] li").length, 2);
      assert.equal(box.querySelectorAll("button[type='submit']").length, 0); // nothing can be saved from here
      box.close();
      // the same as what is saved
      answers.change = REFUSED;
      const sent = await save(form);
      assert.deepEqual(given.settings, sent);
    }
    close();
  }
});

test("a mistake is shown in the form, also by the preview", async (t) => {
  const { root, close } = await visit(t, "services");
  const form = root.querySelectorAll("form.card").find((f) => f.querySelector("[data-where='time.servers']"));
  answers.change = { problems: [{ where: "time.servers", code: "bad-format" }] };
  click(form.querySelector("[data-preview]"));
  await settle();
  assert.equal(form.querySelectorAll("[aria-invalid]").length > 0, true);
  assert.equal(document.querySelectorAll("dialog").length, 0);
  close();
});

test("a dialog for one thing has a preview too", async (t) => {
  const { form } = await reservation(t, settings);
  answers.change = { ok: LOOKED };
  const mine = asked.length;
  click(form.querySelector("[data-preview]"));
  await settle();
  assert.equal(asked.slice(mine)[0][1].preview, true);
  assert.equal(document.querySelectorAll("dialog").length, 2);
});

test("the dialog for a network has a preview, and it sends what would be saved", async (t) => {
  const { root, close } = await visit(t, "networks");
  click(root.querySelector("td .buttons button"));
  const form = document.querySelectorAll("dialog").at(-1).querySelector("form"), mine = asked.length;
  answers.change = { ok: LOOKED };
  click(form.querySelector("[data-preview]"));
  await settle();
  const [action, given] = asked[mine];
  assert.deepEqual([action, given.preview, document.querySelectorAll("dialog").length], ["change", true, 2]);
  document.querySelectorAll("dialog").at(-1).close();
  answers.change = REFUSED;
  assert.deepEqual(await save(form), given.settings);
  for (const box of document.querySelectorAll("dialog")) box.close();
  close();
});

// ---- the firewall log

const ATTEMPT = { router: "a", reason: "no-rule", text: "x", from: "guest", to: "home", protocol: "tcp", mac: "02:00:00:00:00:62", source: "10.20.3.9", destination: "10.20.10.9", port: 22, packets: 3, last: 5, name: "tv" };

test("the firewall log shows what devices tried, and which router is silent", async (t) => {
  answers.attempts = { ok: { routers: { a: true, b: false }, internet: 1234, since: { a: Date.now() / 1000 - 60, b: null }, attempts: [ATTEMPT, { ...ATTEMPT, name: "", mac: null, to: "internet", port: null }] } };
  const { root } = await visit(t, "monitoring"), place = root.querySelector("[data-attempts]");
  await settle();
  assert.equal(place.querySelectorAll("tbody tr").length, 2);
  assert.deepEqual(place.querySelectorAll("[data-silent]").map((n) => n.dataset.silent), ["b"]);
  assert.equal(place.querySelector("[data-internet]").dataset.internet, "1234");
  assert.deepEqual(place.querySelectorAll("[data-since]").map((n) => n.dataset.since), ["a"]); // or "nothing" would seem to count for a day
});

test("the firewall log asks for nothing while it is off", async (t) => {
  const own = structuredClone(settings), mine = asked.length;
  own.firewall_log = { enabled: false, internet: false };
  const { root } = await visit(t, "monitoring", own);
  assert.equal(root.querySelector("[data-attempts]"), null);
  assert.ok(!asked.slice(mine).some(([action]) => action === "attempts"));
  const on = root.querySelector("[data-where='firewall_log.enabled'] input"), more = root.querySelector("[data-where='firewall_log.internet']");
  assert.equal(more.hidden, true); // it says nothing while the log is off
  on.checked = true;
  on.dispatchEvent(new Event("change"));
  assert.equal(more.hidden, false);
});

// ---- logs to a syslog server

const SHOWN = { certificate: "PEM", fingerprint: "AA:BB", names: ["logs.lan"], until: 2e9, trusted: false };

const logForm = async (t, logs, more) => {
  const own = structuredClone(settings);
  own.logs = { enabled: true, server: "logs.lan", ...logs };
  const { root } = await visit(t, "monitoring", own, "admin", true, undefined, more), form = root.querySelector("form.card");
  const look = async (answer) => { answers["logs-host"] = answer; click(form.querySelector("[data-look]")); await settle(); };
  return { form, look, server: form.querySelector("[data-where='logs.server'] input"), saved: async () => (await save(form)).logs.certificate };
};

test("the certificate of a syslog server counts once somebody said that it is right", async (t) => {
  const { form, look, saved } = await logForm(t);
  assert.ok(form.querySelector("[data-system]"));
  assert.equal(await saved(), undefined);
  const mine = asked.length;
  await look({ ok: SHOWN });
  let typed = 0;
  form.querySelector("[data-look]").addEventListener("input", (event) => { typed += event.bubbles; });
  assert.deepEqual(asked[mine], ["logs-host", { server: "logs.lan", port: 6514 }]);
  assert.equal(form.querySelector("[data-shows] [data-fingerprint]").dataset.fingerprint, "AA:BB");
  assert.equal(await saved(), undefined); // only looked at
  click(form.querySelector("[data-use]"));
  assert.equal(form.querySelector("[data-used] [data-fingerprint]").dataset.fingerprint, "AA:BB");
  assert.equal(typed, 1); // or the page could be drawn anew, and the choice would be gone
  assert.equal(document.activeElement, form.querySelector("[data-look]")); // the button that had the focus is gone
  assert.equal(await saved(), "PEM");
  click(form.querySelector("[data-forget]"));
  assert.equal(await saved(), undefined);
});

test("looking at a certificate does not replace the one that was compared", async (t) => {
  const { form, look, saved } = await logForm(t, { certificate: "OLD" }, { logs_certificate: "CC" });
  await look({ ok: SHOWN });
  assert.equal(form.querySelector("[data-used] [data-fingerprint]").dataset.fingerprint, "CC");
  assert.equal(await saved(), "OLD");
  for (const answer of [{ refused: [{ code: "logs-no-answer", text: "x" }] }, { problems: [{ where: "logs.server", code: "missing" }] }]) {
    await look(answer);
    assert.equal(form.querySelectorAll("[data-where='logs.certificate'] .problem").filter((p) => p.textContent).length, 1);
    assert.equal(await saved(), "OLD");
  }
  await look({ ok: { ...SHOWN, certificate: "OLD" } });
  assert.equal(form.querySelector("[data-shows]"), null); // it is the one in use
  await look({ ok: { ...SHOWN, trusted: true } });
  assert.ok(form.querySelector("[data-trusted]"));
  assert.equal(await saved(), undefined);
});

test("a certificate belongs to the server that showed it", async (t) => {
  const { form, look, server, saved } = await logForm(t, { certificate: "OLD" }, { logs_certificate: "CC" });
  await look({ refused: [{ code: "logs-no-answer", text: "x" }] });
  const problems = () => form.querySelectorAll("[data-where='logs.certificate'] .problem").filter((p) => p.textContent).length;
  assert.equal(problems(), 1);
  enter(server, "third.lan");
  assert.equal(problems(), 0); // that was said about another one
  enter(server, "logs.lan");
  await look({ ok: SHOWN });
  enter(server, "other.lan");
  assert.equal(form.querySelector("[data-shows]"), null);
  assert.equal(await saved(), undefined);
  enter(server, "logs.lan");
  assert.equal(await saved(), "OLD");
  // an answer that comes after another server was entered
  answers["logs-host"] = () => { server.value = "late.lan"; return { ok: SHOWN }; };
  click(form.querySelector("[data-look]"));
  await settle();
  assert.equal(form.querySelector("[data-shows]"), null);
});

test("without TLS, no certificate is asked for", async (t) => {
  const own = structuredClone(settings);
  own.logs = { enabled: true, server: "10.20.10.60", certificate: "OLD" };
  const { root } = await visit(t, "monitoring", own), form = root.querySelector("form.card"), protocol = form.querySelector("[data-where='logs.protocol'] select");
  const part = form.querySelector("[data-look]").closest("[data-secure]");
  assert.equal(part.hidden, false);
  enter(protocol, "tcp");
  assert.equal(part.hidden, true);
  assert.equal((await save(form)).logs.certificate, undefined);
});

test("each router says whether it sends its logs, also when that changes", async (t) => {
  const on = (sending) => ({ answers: true, sending }), routers = { a: on({ problem: "no-answer", text: "x", said: "y", since: 5, sent: null }), b: on({ problem: null, since: 5, sent: 9 }), c: { answers: false, sending: { problem: "stuck" } }, d: on(null) };
  Object.assign(answers, { settings: { ok: { settings, defaults, version: "1", has: {}, logs_certificate: "CC" } } });
  const root = h("div", {}), stop = await monitoring(root, { account: { name: "me", role: "viewer" }, active: true, routers });
  t.after(stop);
  const problems = () => root.querySelectorAll("[data-sending] li").map((l) => l.dataset.problem ?? null);
  assert.deepEqual(problems(), ["no-answer", null, null, null]);
  assert.equal(root.querySelectorAll("[data-look], [data-forget]").length, 0); // a viewer changes nothing
  const news = (given) => document.dispatchEvent(Object.assign(new Event("state"), { detail: { routers: given } }));
  news({ a: on({ problem: null, since: 5, sent: 9 }), b: on({ problem: "stuck", text: "x", since: 5 }) });
  assert.deepEqual(problems(), [null, "stuck"]);
  const list = root.querySelector("[data-sending]");
  news({ a: on({ problem: null, since: 5, sent: 9 }), b: on({ problem: "stuck", text: "x", since: 5 }) });
  assert.equal(root.querySelector("[data-sending]"), list); // a screen reader would read it out again
  stop();
  news({ a: on(null) });
  assert.equal(problems().length, 2);
});

// ---- the automatic backup

test("the key of the other machine counts once somebody said that it is right", async (t) => {
  const own = structuredClone(settings);
  own.backup = { enabled: false };
  const { root } = await visit(t, "history", own), form = root.querySelectorAll("form.card").find((f) => f.querySelector("[data-ask]"));
  const host = form.querySelector("[data-where='backup.host'] input"), saved = async () => (await save(form)).backup.host_key;
  const ask = async (answer) => { answers["backup-host"] = answer; click(form.querySelector("[data-ask]")); await settle(); };
  assert.equal(form.querySelectorAll("[data-fingerprint]").length, 0);
  enter(host, " nas.example.com ");
  assert.equal(await saved(), undefined);
  const mine = asked.length, B = { ok: { key: "ssh-ed25519 BBBB", fingerprint: "SHA256:x" } };
  await ask(B);
  assert.deepEqual(asked[mine], ["backup-host", { host: "nas.example.com", port: 22 }]);
  assert.equal(form.querySelector("[data-shows] [data-fingerprint]").dataset.fingerprint, "SHA256:x");
  assert.equal(await saved(), undefined); // only looked at
  click(form.querySelector("[data-use]"));
  assert.equal(await saved(), "ssh-ed25519 BBBB");
  await ask({ ok: { key: "ssh-ed25519 CCCC", fingerprint: "SHA256:y" } }); // another one, perhaps of somebody in between
  assert.equal(await saved(), "ssh-ed25519 BBBB");
  await ask({ refused: [{ code: "no-host", text: "no" }] });
  assert.equal(form.querySelector("[data-shows]"), null);
  assert.equal(await saved(), "ssh-ed25519 BBBB");
  enter(host, "other.example.com"); // the key belongs to the first one
  assert.equal(await saved(), undefined);
  enter(host, "nas.example.com");
  assert.equal(await saved(), "ssh-ed25519 BBBB");
});

test("the line for the other machine, and what became of the last copy", async (t) => {
  const { root, close } = await visit(t, "history"), form = root.querySelectorAll("form.card").find((f) => f.querySelector("[data-ask]"));
  answers["backup-key"] = { ok: { line: "restrict x" } };
  click(form.querySelector("[data-own]"));
  await settle();
  assert.equal(form.querySelector("[data-line]").textContent, "restrict x");
  for (const [answer, last, problem] of [[{ ok: { at: 1, file: "a.yaml", missing: 0 } }, 1, 0], [{ ok: { problem: "refused", text: "x", said: "y", missing: 2 } }, 0, 1], [{ refused: [{ code: "no-backup", text: "x" }] }, 0, 0]]) {
    answers["backup-now"] = answer;
    click(form.querySelector("[data-now]"));
    await settle();
    assert.deepEqual([form.querySelectorAll("[data-last]").length, form.querySelectorAll("[data-problem]").length], [last, problem]);
  }
  close();
});

// ---- the second factor

test("setting up the second factor shows the recovery codes only after the first code was right", async (t) => {
  const { root, close } = await visit(t, "access"), card = root.querySelector("[data-second-factor]"), top = () => document.querySelectorAll("dialog").at(-1);
  answers["second-new"] = { ok: { secret: "ABCDEFGH", link: "otpauth://totp/x", picture: ["10", "01"] } };
  click(card.querySelector("[data-set-up]"));
  await settle();
  const box = top(), send = async (one) => { one.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true })); await settle(); };
  assert.equal(box.querySelector("[data-secret]").textContent, "ABCD EFGH");
  assert.equal(box.querySelector("a").getAttribute("href"), "otpauth://totp/x");
  assert.equal(box.querySelector("path").getAttribute("d"), "M4 4h1v1h-1zM5 5h1v1h-1z"); // with the light border that a camera needs
  answers["second-on"] = { refused: [{ code: "wrong-code-now", text: "no" }] };
  enter(box.querySelector("[name='code']"), " 123456 ");
  await send(box);
  assert.deepEqual([asked.at(-1)[0], asked.at(-1)[1].secret, asked.at(-1)[1].code], ["second-on", "ABCDEFGH", "123456"]);
  assert.deepEqual([box.querySelector(".problems").textContent, document.querySelectorAll("[data-codes]").length, card.querySelector("[data-on]").dataset.on], ["no", 0, "false"]);
  answers["second-on"] = { ok: ["one", "two"] };
  await send(box);
  assert.deepEqual([document.querySelector("[data-codes]").dataset.codes, card.querySelector("[data-on]").dataset.on, card.querySelectorAll("[data-turn-off]").length], ["2", "true", 1]);

  // they are shown only once, so signing out does not take them away
  closeDialogs();
  assert.equal(document.querySelectorAll("[data-codes]").length, 1);
  assert.equal(box.querySelector("[name='code']").getAttribute("autocomplete"), "one-time-code");

  // turning it off takes both
  click(card.querySelector("[data-turn-off]"));
  answers["second-off"] = { ok: null };
  const off = top();
  enter(off.querySelector("[type='password']"), "pass word");
  enter(off.querySelector("[name='code']"), "654321");
  await send(off);
  assert.deepEqual(asked.filter(([a]) => a === "second-off").at(-1)[1], { password: "pass word", code: "654321" });
  assert.equal(card.querySelector("[data-on]").dataset.on, "false");
  close();
});

// ---- the name on the internet

test("the token for the DNS provider is sent only if one was typed, and what belongs to another provider is left out", async (t) => {
  const own = structuredClone(settings);
  own.dns_provider = { service: "dyndns2", server: "update.example.com", user: "me" };
  own.public_name = { name: "home.example.com", update: true, ipv6: false };
  const { root, close } = await visit(t, "access", own), form = root.querySelectorAll("form.card").find((f) => f.querySelector("[data-name-now]"));
  assert.deepEqual((await save(form)).dns_provider, own.dns_provider);
  assert.equal("dns_secret" in asked.at(-1)[1], false);
  enter(form.querySelectorAll("[type='password']").at(-1), "abc");
  enter(form.querySelector("[data-where='dns_provider.service']").querySelector("select"), "desec");
  assert.deepEqual((await save(form)).dns_provider, { service: "desec" });
  assert.equal(asked.at(-1)[1].dns_secret, "abc");
  for (const [answer, told, problem] of [[{ ok: { since: 1, addresses: { A: "203.0.113.5" } } }, 1, 0], [{ ok: { problem: "login", text: "x" } }, 0, 1]]) {
    answers["name-now"] = answer;
    click(form.querySelector("[data-name-now]"));
    await settle();
    assert.deepEqual([form.querySelectorAll("[data-told]").length, form.querySelectorAll("[data-problem]").length], [told, problem]);
  }

  // somebody else's record is replaced only after a second question
  answers["name-now"] = { ok: { problem: "taken", text: "x", taken: { A: "192.0.2.1" } } };
  click(form.querySelector("[data-name-now]"));
  await settle();
  click(form.querySelector("[data-overwrite]"));
  await settle();
  assert.deepEqual(asked.at(-1), ["name-now", {}]);
  document.querySelectorAll("dialog").at(-1).querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual(asked.at(-1), ["name-now", { replace: { A: "192.0.2.1" } }]);
  close();
});

// ---- WireGuard

test("a new device in the VPN is saved without its private key, and shown only once that worked", async (t) => {
  const { root, close } = await visit(t, "access"), top = () => document.querySelectorAll("dialog").at(-1), shown = () => document.querySelectorAll("[data-save]").length;
  assert.equal(root.querySelector("[data-vpn-devices]").dataset.vpnDevices ?? root.querySelector("[data-vpn-devices]").getAttribute("data-vpn-devices"), "1");
  const send = async (box) => { box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true })); await settle(); };
  const opened = async (page) => { click(page.querySelector("[data-add-vpn]")); enter(top().querySelector("input"), "phone"); return top(); };
  answers["vpn-device"] = { refused: [{ code: "no-endpoint", text: "no" }] };
  click(root.querySelector("[data-add-vpn]"));
  const box = top();
  enter(box.querySelector("input"), " phone ");
  await send(box);
  assert.deepEqual([box.querySelector(".problems").textContent, shown()], ["no", 0]);
  answers["vpn-device"] = { ok: { public_key: "k2", host: 3, text: "PrivateKey = secret", picture: ["1"], lasting: false } };
  answers.change = REFUSED;
  await send(box);
  assert.equal(shown(), 0);
  answers.change = WORKED;
  await send(box);
  const [, sent] = asked.filter(([a]) => a === "change").at(-1);
  assert.deepEqual(sent.settings.wireguard.devices.at(-1), { name: "phone", public_key: "k2", host: 3, everything: true });
  assert.equal(JSON.stringify(sent).includes("secret"), false);
  assert.deepEqual([shown(), document.querySelectorAll("[data-address-may-change]").length], [1, 1]);
  // the bar that asks to keep the change is behind this dialog, so it can be kept here
  const keeps = top().querySelector("[data-keep-device]");
  const kept = () => document.querySelector("[data-kept]")?.getAttribute("data-kept"), confirms = () => asked.filter(([a]) => a === "confirm").map(([, g]) => g.id);
  // while the routers still try the change, it cannot be confirmed yet, and nothing is lost
  let looks = 0;
  answers.state = () => { looks += 1; return { ok: { waiting: { id: "x" }, job: { running: looks < 2 } } }; };
  answers.confirm = () => (confirms().length < 2 ? { refused: [{ code: "busy", text: "x" }] } : { ok: 5 });
  const real = globalThis.setTimeout;
  globalThis.setTimeout = (work, ms) => real(work, Math.min(ms, 1));
  click(keeps);
  for (let i = 0; i < 1000 && !kept(); i += 1) await new Promise((done) => { real(done, 5); }); // as long as it takes
  assert.deepEqual([confirms(), kept()], [["x", "x"], "true"]);
  globalThis.setTimeout = real;
  close();

  // a change that is over, or somebody else's, is not confirmed
  for (const waiting of [null, { id: "theirs" }]) {
    const next = await visit(t, "access"), form = await opened(next.root), before = confirms().length;
    Object.assign(answers, { change: WORKED, "vpn-device": { ok: { public_key: "k3", host: 4, text: "x", picture: ["1"], lasting: true } }, state: { ok: { waiting: { id: "mine" }, job: { running: true } } } });
    await send(form);
    answers.state = { ok: { waiting, job: {} } };
    click(top().querySelector("[data-keep-device]"));
    await settle();
    assert.deepEqual([confirms().length, top().querySelector("[data-kept]").getAttribute("data-kept")], [before, "false"]);
    top().close();
    next.close();
  }
});

// ---- the certificate from Let's Encrypt

test("what came of the certificate from Let's Encrypt is said, and it can be asked for again", async (t) => {
  const own = structuredClone(settings);
  own.web_page.https = { enabled: true, certificate: "lets-encrypt", name: "router.example.com", terms_accepted: true };
  for (const [renewal, problems, waiting] of [[{ there: true, problem: null }, 0, 0], [{ there: false, problem: null }, 0, 1], [{ there: false, problem: "login", text: "x" }, 1, 0]]) {
    const { root, close } = await visit(t, "access", own, "admin", true, undefined, { lets_encrypt: renewal }), form = root.querySelectorAll("form.card").find((f) => f.querySelector("[data-where='web_page.https.enabled']"));
    assert.deepEqual([form.querySelectorAll("[data-problem]").length, form.querySelectorAll("[data-waiting]").length], [problems, waiting]);
    assert.deepEqual((await save(form)).web_page, own.web_page);
    for (const [answer, asking] of [[{ refused: [{ code: "renew-wait", text: "x" }] }, 0], [{ ok: null }, 1]]) {
      answers["renew-now"] = answer;
      click(form.querySelector("[data-renew]"));
      await settle();
      assert.equal(form.querySelectorAll("[data-renewing]").length, asking);
    }
    close();
  }
});
