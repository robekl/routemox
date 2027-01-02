// The page itself, in a made-up browser: what someone sees when a request fails, a session ends, or settings change.
import assert from "node:assert/strict";
import { test } from "node:test";
import { answers, asked, defaults, document, settle } from "./dom.mjs";
import { attackers } from "../routemox/web/static/pages/attackers.js";
import { access } from "../routemox/web/static/pages/access.js";
import { change, request, showProblems } from "../routemox/web/static/server.js";
import { advanced, marks } from "../routemox/web/static/advanced.js";
import { graph } from "../routemox/web/static/graph.js";
import { internet } from "../routemox/web/static/pages/internet.js";
import { overview } from "../routemox/web/static/pages/overview.js";
import { card } from "../routemox/web/static/pages/list.js";
import { keys, monitoring } from "../routemox/web/static/pages/monitoring.js";
import { ports } from "../routemox/web/static/pages/ports.js";
import { days, timeline, wanted } from "../routemox/web/static/pages/timeline.js";
import { ask, check, closeDialogs, dialog, field, h, input, select } from "../routemox/web/static/ui.js";

const form = (...parts) => h("form", {}, h("div", { class: "problems" }), parts);
const lines = (f) => f.querySelector(".problems").childElementCount;

test("a problem in a group without fields is shown above", () => {
  const f = form(h("fieldset", { "data-where": "port_mapping.devices" }, h("legend", {}, "Devices")));
  showProblems(f, [{ where: "port_mapping.devices", text: "x" }]);
  assert.equal(lines(f), 1);
});

test("a problem with a field is shown next to it", () => {
  const control = input(""), f = form(field("Name", control, { where: "a.name" }));
  showProblems(f, [{ where: "a.name", text: "x" }]);
  assert.equal(lines(f), 0);
  assert.equal(control.attributes["aria-invalid"], "true");
  assert.equal(f.querySelector(".problem").hidden, false);
});

test("a new try takes away what was wrong with the last one", async () => {
  const f = form(field("Name", input(""), { where: "a.name" })), shown = () => [lines(f), f.querySelector(".problem").hidden];
  const opened = { settings: {}, version: "1" }, seen = [];
  document.body.append(f);
  answers.change = { problems: [{ where: "a.name", code: "missing" }, { where: "b", code: "missing" }] };
  await change(opened, "Label", f);
  seen.push(shown());
  answers.change = () => { seen.push(shown()); return { ok: 1 }; };
  await change(opened, "Label", f);
  seen.push(shown());
  f.remove();
  assert.deepEqual(seen, [[1, false], [0, true], [0, true]]);
});

test("a new try in a dialog does the same", async () => {
  const seen = [];
  dialog("Add", [], async (form) => { seen.push(lines(form)); form.querySelector(".problems").replaceChildren(h("p", {}, "x")); return false; });
  const box = document.querySelectorAll("dialog").at(-1);
  for (let i = 0; i < 2; i += 1) { box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true })); await settle(); }
  seen.push(lines(box.querySelector("form")));
  box.close();
  assert.deepEqual(seen, [0, 0, 1]);
});

test("a problem in a closed section opens it", () => {
  const section = advanced(field("Size", input(""), { where: "a.size" })), f = form(section, field("Name", input(""), { where: "a.name" }));
  showProblems(f, [{ where: "a.name", text: "x" }]);
  assert.equal(section.open, false);
  showProblems(f, [{ where: "a.size", text: "x" }]);
  assert.equal(section.open, true);
});

test("a setting that differs from its default is marked, and one press puts the default back", () => {
  const usual = { "networks.*.size": 24, "networks.*.internet": true, "dns.upstream": ["one"], "port_mapping.ports": [1, 9] };
  const size = select([[24, "/24"], [22, "/22"]], 22), on = check(false), names = ["one", "two"].map((n) => check(true, { value: n })), pair = [input(1), input(9)];
  const section = advanced(field("Size", size, { where: "networks.home.size" }), h("fieldset", { "data-where": "port_mapping.ports" }, h("legend", {}, "Ports"), field("First", pair[0]), field("Last", pair[1])));
  const root = marks(form(field("Internet", on, { where: "networks.home.internet" }), h("fieldset", { "data-where": "dns.upstream", "data-usual": true }, h("legend", {}, "Service"), names.map((c) => field(c.value, c))), section), usual);
  const shown = () => root.querySelectorAll(".usual").filter((m) => !m.hidden), told = () => section.querySelector(".count").textContent !== "";
  const press = (m) => m.querySelector("button").dispatchEvent(new Event("click"));
  assert.equal(shown().length, 2); // the switch outside shows by itself what it is
  assert.equal(told(), true);
  const [group, mark] = shown();
  assert.ok(size.getAttribute("aria-describedby").split(" ").includes(mark.querySelector("span").id));
  press(mark);
  assert.equal(size.value, "24");
  assert.equal(document.activeElement, size); // the button is gone, so the focus must not be on it
  assert.deepEqual([shown().length, told()], [1, false]);
  assert.equal(size.getAttribute("aria-describedby").split(" ").length, 1);
  press(group);
  assert.deepEqual(names.map((c) => c.checked), [true, false]);
  assert.equal(shown().length, 0);
  pair[1].value = "5";
  pair[1].dispatchEvent(new Event("input"));
  assert.deepEqual([shown().length, told()], [1, true]);
  press(shown()[0]);
  assert.deepEqual(pair.map((c) => c.value), ["1", "9"]);
});

test("a request without an answer says so in the form", async () => {
  for (const found of [500, 413, 429, undefined]) {
    answers.change = found;
    const f = form();
    assert.equal(await change({ settings: {}, version: "1" }, "", f), false);
    assert.equal(lines(f), 1, String(found));
  }
});

test("the end of a session is told once, and is not a refusal", async () => {
  let told = 0;
  const count = () => { told += 1; };
  document.addEventListener("signed-out", count);
  answers.people = { refused: [{ code: "sign-in" }] };
  assert.equal(await request("people"), null);
  assert.equal(told, 1);
  document.removeEventListener("signed-out", count);
});

test("closing every dialog leaves none behind", () => {
  dialog("One", [], () => false);
  dialog("Two", [], () => false);
  closeDialogs();
  assert.equal(document.querySelectorAll("dialog").length, 0);
});

test("a password shown only once stays", () => {
  const box = dialog("Once", [], () => true, { keep: true });
  assert.equal(box.querySelectorAll("button").length, 1); // nothing to cancel: it is made already
  dialog("Other", [], () => true);
  closeDialogs();
  assert.deepEqual(document.querySelectorAll("dialog"), [box]);
  box.close();
});

test("one's own account gets no one-time password, and one for someone else stays on the page", async () => {
  answers.settings = { ok: { settings: { networks: {} }, defaults, version: "1", has: {}, certificate: null } };
  answers.people = { ok: [{ name: "me", role: "admin", once: false, second: true }, { name: "sam", role: "viewer", once: false, second: true }] };
  answers["new-password"] = ({ password }) => (password ? { ok: "a-b-c" } : { refused: [{ code: "password-first", text: "x", final: true }] });
  const place = h("div", {});
  document.body.append(place);
  await access(place, { account: { name: "me", role: "admin" } });
  const buttons = place.querySelectorAll("td").flatMap((c) => c.querySelectorAll("button")), mine = asked.length;
  assert.equal(buttons.length, 4); // remove either, and a new password and no second factor for sam only
  assert.deepEqual(place.querySelectorAll("[data-remove-second]").map((b) => b.getAttribute("data-remove-second")), ["sam"]);
  buttons[1].dispatchEvent(new Event("click"));
  await settle();
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  await settle();
  document.querySelector("dialog input").value = "right";
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  await settle();
  assert.deepEqual(asked.slice(mine).filter(([a]) => a === "new-password").map(([, given]) => given), [{ name: "sam" }, { name: "sam", password: "right" }]);
  closeDialogs();
  assert.equal(document.querySelectorAll("dialog").length, 1);
  document.querySelector("dialog").close();
  place.remove();
});

test("a key for monitoring is shown once, and a removed one is asked about first", async () => {
  const known = [{ name: "Prometheus", reads: ["status"], by: "me", at: 5, used: null }];
  answers.keys = () => ({ ok: known });
  answers["key-new"] = ({ name, password }) => (password ? { ok: `key-of-${name}` } : { refused: [{ code: "password-first", text: "x", final: true }] });
  answers["key-remove"] = { ok: null };
  location.protocol = "https:";
  const place = keys(), sent = (action) => asked.slice(mine).filter(([a]) => a === action).map(([, given]) => given), mine = asked.length;
  document.body.append(place);
  await settle();
  assert.equal(place.querySelectorAll("[data-remove-key]").length, 1);
  place.querySelector("[data-add-key]").dispatchEvent(new Event("click"));
  const form = document.querySelector("dialog form"), [name, devices, connections] = form.querySelectorAll("input");
  assert.deepEqual([devices.checked, connections.checked], [false, false]); // who is at home is told only to those that need it
  name.value = " Home ";
  devices.checked = true;
  form.dispatchEvent(new Event("submit"));
  await settle();
  const again = document.querySelectorAll("dialog form").at(-1);
  again.querySelector("input").value = "right";
  again.dispatchEvent(new Event("submit"));
  await settle();
  assert.deepEqual(sent("key-new"), [{ name: "Home", devices: true, connections: false }, { name: "Home", devices: true, connections: false, password: "right" }]);
  closeDialogs(); // when a session ends, for example
  assert.equal(document.querySelector("[data-key]").textContent, "key-of-Home");
  document.querySelector("dialog").close();
  place.querySelector("[data-remove-key]").dispatchEvent(new Event("click"));
  await settle();
  assert.deepEqual(sent("key-remove"), []);
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  await settle();
  assert.deepEqual(sent("key-remove"), [{ name: "Prometheus" }]);
  place.remove();
});

test("over HTTP, no key can be added", async () => {
  answers.keys = { ok: [] };
  location.protocol = "http:";
  const place = keys();
  await settle();
  assert.equal(place.querySelector("[data-add-key]"), null);
  assert.ok(place.querySelector("[data-needs-https]"));
});

test("only an admin sees the keys for monitoring", async () => {
  answers.settings = { ok: { settings: { networks: {} }, defaults, version: "1", has: {}, certificate: null } };
  answers.people = answers.keys = { ok: [] };
  for (const role of ["admin", "viewer"]) {
    const place = h("div", {}), mine = asked.length;
    const stop = await monitoring(place, { account: { name: "me", role }, routers: {} });
    stop();
    assert.equal(place.querySelectorAll("[data-monitoring]").length, role === "admin" ? 1 : 0);
    assert.equal(asked.slice(mine).some(([action]) => action === "keys"), role === "admin");
  }
});

test("the router may want the password again", async () => {
  const again = { refused: [{ code: "password-first", text: "Again", final: true }] }, wrong = { refused: [{ code: "not-your-password", text: "No", final: true }] };
  const enter = async (word) => {
    const form = document.querySelector("dialog form");
    form.querySelector("input").value = word;
    form.dispatchEvent(new Event("submit"));
    await settle();
  };
  answers.change = (given) => (given.password === undefined ? again : given.password === "right" ? { ok: 7 } : wrong);
  const f = form(), done = change({ settings: {}, version: "1" }, "", f), mine = asked.length;
  await settle();
  assert.equal(document.querySelector("dialog input").getAttribute("type"), "password");
  await enter("bad");
  assert.ok(document.querySelector("dialog .problems").textContent); // still open, and says why
  await enter("right");
  assert.equal(document.querySelector("dialog"), null);
  assert.equal(await done, true);
  assert.deepEqual(asked.slice(mine).map(([, given]) => given.password), ["bad", "right"]);
  // closed while the router answers: it did it all the same
  answers.change = (given) => (given.password === undefined ? again : { ok: 7 });
  const hasty = change({ settings: {}, version: "1" }, "", f);
  await settle();
  document.querySelector("dialog form input").value = "right";
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  document.querySelector("dialog").close();
  assert.equal(await hasty, true);
  // too many tries keep it open, and nothing entered is no try
  answers.change = (given) => ({ refused: [{ code: given.password === undefined ? "password-first" : "too-many", text: "x", final: true }] });
  const often = change({ settings: {}, version: "1" }, "", f), tries = asked.length;
  await settle();
  await enter("");
  assert.equal(asked.length, tries);
  assert.ok(document.querySelector("dialog .problems").textContent);
  assert.equal(document.activeElement, document.querySelector("dialog input"));
  await enter("right");
  assert.ok(document.querySelector("dialog .problems").textContent);
  document.querySelector("dialog").close();
  assert.equal(await often, false);
  answers.change = () => again;
  // someone who cancels changes nothing, and gets no complaint
  const stopped = change({ settings: {}, version: "1" }, "", f);
  await settle();
  document.querySelector("dialog").close();
  assert.equal(await stopped, false);
  assert.equal(lines(f), 0);
  // also not while the router answers, unless nobody knows whether it did it
  for (const [said, complaints] of [[{ refused: [{ code: "silent", text: "x", final: false }] }, 0], [{ refused: [{ code: "waiting", text: "x", final: true }] }, 0], [{ refused: [{ code: "failed", text: "x", final: true }] }, 1], [500, 1]]) {
    answers.change = (given) => (given.password === undefined ? again : said);
    const g = form(), left = change({ settings: {}, version: "1" }, "", g);
    await settle();
    document.querySelector("dialog form input").value = "right";
    document.querySelector("dialog form").dispatchEvent(new Event("submit"));
    document.querySelector("dialog").close();
    await settle();
    assert.equal(document.querySelector("dialog"), null);
    assert.equal(await left, false);
    assert.equal(lines(g), complaints);
  }
  // "do it anyway" comes after the password, and does not ask for it twice
  answers.change = (given) => (given.password === undefined ? again : given.anyway ? { ok: 7 } : { refused: [{ code: "silent", text: "Silent", final: false }] });
  const risky = change({ settings: {}, version: "1" }, "", f);
  await settle();
  await enter("right");
  assert.equal(document.querySelectorAll("dialog").length, 1);
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  await settle();
  assert.equal(document.querySelector("dialog"), null);
  assert.equal(await risky, true);
});

test("a cancel counts from the click on, although a browser says a moment later that the dialog was closed", async () => {
  const refused = (code, final) => ({ refused: [{ code, text: "x", final }] });
  answers.change = (given) => (given.password === undefined ? refused("password-first", true) : refused("silent", false));
  const left = change({ settings: {}, version: "1" }, "", form());
  await settle();
  const box = document.querySelector("dialog"), tell = box.close.bind(box);
  box.close = () => { box.open = false; }; // the event comes later (HTML Standard, "close the dialog")
  document.querySelector("dialog input").value = "right";
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  box.close();
  await settle();
  tell();
  await settle();
  assert.equal(document.querySelector("dialog"), null); // nothing asks "Do it anyway?"
  assert.equal(await left, false);
});

test("the lists of known attackers: what is here, what went wrong, and one click to allow an address", () => {
  const a = { spamhaus: true, dshield: true, allow: ["192.0.2.1"] };
  const opened = { settings: { attackers: a }, defaults, version: "1", attackers: { problems: { dshield: "no-answer" }, lists: { spamhaus: { count: 1859, at: 1, notice: "(c) x" } },
    reached: [{ mac: "02:00:00:00:00:01", name: "tv", to: [{ address: "203.0.113.9", times: 3 }], more: 7, times: 90 }, { mac: "02:00:00:00:00:02", name: null, to: [{ address: "203.0.113.10", times: 1 }], more: 0, times: 1 }, { mac: "02:00:00:00:00:03", name: "lamp", to: [], more: 0, times: 5 }] } };
  const shown = (o, admin) => h("div", {}, attackers(o, admin)), root = shown(opened, true);
  assert.deepEqual(root.querySelectorAll("[data-list]").map((l) => [l.dataset.list, l.dataset.loaded]), [["spamhaus", "yes"], ["dshield", "no"]]);
  assert.ok(root.querySelector("[data-reached]").textContent.includes("02:00:00:00:00:02")); // without a name
  assert.equal(root.querySelector("[data-reached]").dataset.reached, "4"); // two addresses, more of the first device, and one without any
  const press = root.querySelector("[data-reached]").querySelectorAll("button"), mine = asked.length;
  assert.equal(press.length, 2);
  answers.change = { ok: 1 };
  press[0].dispatchEvent(new Event("click"));
  assert.deepEqual(asked[mine][1].settings.attackers.allow, ["192.0.2.1", "203.0.113.9"]);
  assert.deepEqual(a.allow, ["192.0.2.1"]);
  assert.equal(shown(opened, false).querySelector("[data-reached]").querySelectorAll("button").length, 0); // a viewer
  const off = shown({ ...opened, settings: { attackers: { ...a, spamhaus: false, dshield: false } } }, true);
  assert.equal(off.querySelector("[data-reached]"), null);
  assert.equal(off.querySelectorAll("[data-list]").length, 0);
});

test("what the timeline asks for", () => {
  const none = { off: [], router: "", device: "", from: "", to: "" };
  assert.deepEqual(wanted(none, 5), { most: 5, groups: null, router: null, device: null, from: null, to: null });
  const minute = wanted({ ...none, off: ["device"], from: "2026-12-27T18:05", to: "2026-12-27T18:05" }, 5);
  assert.equal(minute.to - minute.from, 59999); // the whole minute, in the browser's own time zone
  assert.equal(minute.from, new Date(2026, 11, 27, 18, 5).getTime());
  if (new Date(2026, 10, 1).getTimezoneOffset() === 300 && new Date(2026, 10, 2).getTimezoneOffset() === 360) { // US Central
    const twice = wanted({ ...none, from: "2026-11-01T01:00", to: "2026-11-01T01:59" }, 5);
    assert.equal(twice.to - twice.from, 2 * 3600000 - 1); // the hour that comes twice, both times
  }
  assert.ok(minute.groups.length > 3 && !minute.groups.includes("device"));
});

test("events are in one list for each day", () => {
  const at = (day, hour) => ({ at: new Date(2026, 11, day, hour).getTime() });
  assert.deepEqual(days([at(27, 9), at(27, 1), at(26, 23)]).map((d) => d.events.length), [2, 1]);
});

test("the timeline follows its filters and what happens", async () => {
  const event = (n) => ({ at: n * 1000, kind: "device-new", router: "a", mac: "02:00:00:00:00:01", name: "phone", address: "10.0.0.9", network: "home" });
  const state = { routers: { a: {}, b: {} }, events: "1", newest: "1" }, place = h("div", {});
  const last = () => asked.filter(([a]) => a === "timeline").at(-1)[1], count = () => asked.filter(([a]) => a === "timeline").length;
  const rows = () => place.querySelectorAll("ol li").length, [older] = [() => place.querySelectorAll("button").at(-1)];
  answers.timeline = { ok: { events: [event(2), event(1)], more: true, devices: [["02:00:00:00:00:01", "phone"]] } };
  document.body.append(place);
  const stop = await timeline(place, state);
  assert.equal(rows(), 2);
  const first = last().most;
  older().dispatchEvent(new Event("click"));
  await settle();
  assert.ok(last().most > first);

  const failovers = place.querySelector("[data-group='failover']");
  failovers.checked = false;
  answers.timeline = { ok: { events: [], more: false, devices: [] } };
  failovers.dispatchEvent(new Event("change"));
  await settle();
  assert.ok(!last().groups.includes("failover"));
  assert.equal(last().most, first);
  assert.equal(rows(), 0);
  assert.equal(older().parent.hidden, true);

  // looks again only when there is something new
  const before = count(), tell = async (events) => { document.dispatchEvent(new CustomEvent("state", { detail: { ...state, events } })); await settle(); };
  await tell("1");
  assert.equal(count(), before);
  await tell("2");
  assert.equal(count(), before + 1);
  assert.ok(!last().groups.includes("failover"));
  stop();
  await tell("3");
  assert.equal(count(), before + 1);
  place.remove();
});

test("an older answer does not replace a newer one", async () => {
  const place = h("div", {}), waiting = [], real = globalThis.fetch;
  answers.timeline = { ok: { events: [], more: false, devices: [] } };
  document.body.append(place);
  const stop = await timeline(place, { routers: { a: {} }, events: "1", newest: "1" });
  globalThis.fetch = () => new Promise((ok) => waiting.push((n) => ok({ ok: true, json: async () => ({ ok: { events: Array.from({ length: n }, (_, i) => ({ at: i, kind: "started", router: "a" })), more: false, devices: [] } }) })));
  const box = place.querySelector("[data-group='device']");
  for (let i = 0; i < 2; i += 1) box.dispatchEvent(new Event("change"));
  waiting[1](3);
  await settle();
  waiting[0](1);
  await settle();
  assert.equal(place.querySelectorAll("ol li").length, 3);
  globalThis.fetch = real;
  stop();
  place.remove();
});

test("the overview points out a router with an older version", () => {
  const router = { role: "BACKUP", answers: true, failed: [], leases: "hot-standby", copied: 1 };
  const warnings = (a, b) => {
    const place = h("div", {});
    overview(place, { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, routers: { a: { ...router, role: "MASTER", internet: true, program: a }, b: { ...router, program: b } } })();
    return place.querySelectorAll(".sign.warn").length;
  };
  assert.deepEqual([warnings("13.10", "13.10"), warnings("13.10", "13.9"), warnings("13.9", "13.10")], [0, 1, 1]);
});

test("after both routers were changed apart, the other settings can be looked at and used, or left", async () => {
  const router = { answers: true, failed: [], leases: "hot-standby" }, lost = { id: "000003-x", number: 3, at: "2026-01-01T00:00:00.000Z", by: "kim", label: "" };
  const draw = (more = {}) => {
    const place = document.createElement("div");
    document.body.append(place);
    overview(place, { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, maintenance: null, version: "v", routers: { a: { ...router, role: "MASTER" }, b: { ...router, role: "BACKUP" } }, apart: [lost], ...more })();
    return place;
  };
  const click = (node) => node.dispatchEvent(new Event("click")), count = (place, what) => place.querySelectorAll(what).length;
  assert.equal(count(draw({ apart: [] }), "[data-apart]"), 0);
  assert.deepEqual([count(draw({ account: { role: "viewer" } }), "[data-apart]"), count(draw({ account: { role: "viewer" } }), "[data-apart] button")], [1, 0]);
  assert.equal(count(draw({ active: false }), "[data-use]"), 0); // changes are made on the active router
  Object.assign(answers, { back: (given) => ({ ok: given.preview ? { changes: [], effects: [], refused: [] } : 5 }), decide: { ok: null } });
  let mine = asked.length;
  click(draw().querySelector("[data-use]"));
  await settle();
  assert.deepEqual(asked.slice(mine).map(([a, g]) => [a, g.number, g.preview]), [["back", "000003-x", true]]); // nothing yet
  document.querySelectorAll("dialog").at(-1).querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual(asked.slice(mine + 1).filter(([a]) => a !== "state").map(([a, g]) => [a, g.number ?? g.ids]), [["back", "000003-x"]]);
  mine = asked.length;
  click(draw().querySelector("[data-keep-these]"));
  await settle();
  assert.deepEqual(asked.slice(mine).find(([a]) => a === "decide")[1], { ids: ["000003-x"] });
});

test("a handover can be forced only where the router says so, and that is asked first", async () => {
  const router = { answers: true, failed: [], leases: "hot-standby" }, routers = { a: { ...router, role: "MASTER" }, b: { ...router, role: "FAULT", failed: ["dns"] } };
  const draw = (handover, more = {}) => {
    const place = document.createElement("div");
    document.body.append(place);
    overview(place, { account: { role: "admin" }, router: "a", active: true, handover, job: {}, maintenance: null, routers, ...more })();
    return place;
  };
  const failing = { code: "failing", final: true, forceable: true, text: "x" }, doubt = { code: "other-settings", final: false, text: "y" };
  const count = (...given) => draw(...given).querySelectorAll("[data-force]").length;
  assert.deepEqual([count([failing]), count([failing, doubt]), count([{ code: "silent", final: true, forceable: true, text: "x" }])], [1, 1, 1]);
  assert.deepEqual([count([]), count([doubt]), count([{ ...failing, forceable: undefined }]), count([failing, { ...failing, forceable: undefined }]), count([failing], { account: { role: "viewer" } })], [0, 0, 0, 0, 0]);
  answers["hand-over"] = { ok: null };
  const mine = asked.length;
  const click = (node) => node.dispatchEvent(new Event("click"));
  click(draw([failing]).querySelector("[data-force]"));
  await settle();
  assert.equal(asked.length, mine); // nothing before the answer
  document.querySelectorAll("dialog").at(-1).querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual(asked.slice(mine).find(([a]) => a === "hand-over")[1], { to: "b", force: true });
  const chosen = { ...routers, b: { ...routers.b, role: "MASTER", forced: true } };
  assert.equal(draw([], { routers: chosen }).querySelectorAll("[data-forced]").length, 1);
});

test("maintenance: who may start and end it, for which router, and what a router that is off looks like", async () => {
  const router = { answers: true, failed: [], leases: "hot-standby" }, active = { ...router, role: "MASTER" }, idle = { ...router, role: "BACKUP" }, off = { ...idle, answers: false, at: 5 }, now = { router: "b", at: 1e12, by: "kim" };
  const draw = (over = {}) => {
    const place = document.createElement("div");
    overview(place, { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, maintenance: null, routers: { a: active, b: idle }, ...over })();
    const cards = place.querySelectorAll(".side section");
    return { place, buttons: cards.map((c) => c.querySelector("[data-maintenance]")?.dataset.maintenance ?? null), held: cards.map((c) => Boolean(c.querySelector("[data-held]"))), bad: cards.map((c) => c.querySelectorAll(".sign.bad").length) };
  };
  const seen = (over) => { const { buttons, held, bad } = draw(over); return [buttons, held, bad]; };
  const none = [null, null], no = [false, false], well = [0, 0];
  assert.deepEqual(seen(), [["start", "start"], no, well]);
  assert.deepEqual(seen({ maintenance: now }), [[null, "end"], [false, true], well]);
  assert.deepEqual(seen({ maintenance: now, routers: { a: active, b: off } }), [[null, "end"], [false, true], well]);
  assert.deepEqual(seen({ routers: { a: active, b: off } }), [["start", "start"], no, [0, 1]]);
  assert.deepEqual(seen({ account: { role: "viewer" }, maintenance: now }), [none, [false, true], well]);
  assert.deepEqual(seen({ router: "b", active: false }), [[null, "start"], no, well]); // the page of the router that stands by
  assert.deepEqual(seen({ routers: { a: active } })[0], [null]);
  // the active one can only go if the other one is ready
  const disabled = (over) => draw(over).place.querySelectorAll("[data-maintenance] button").map((b) => Boolean(b.disabled));
  assert.deepEqual(disabled({ handover: [{ code: "silent", final: true, text: "x" }] }), [true, false]);
  assert.deepEqual(disabled({ job: { running: true } }), [true, true]);
  assert.deepEqual(disabled({ maintenance: now, handover: [{ code: "silent", final: true, text: "x" }] }), [false]);
});

test("the button of a form is off until the router has answered", async () => {
  const off = [];
  dialog("Add", [], async (form) => { off.push(form.querySelectorAll("button").at(-1).disabled); return false; });
  const box = document.querySelectorAll("dialog").at(-1);
  box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  off.push(box.querySelectorAll("button").at(-1).disabled);
  box.close();
  let form = null;
  answers.change = () => { off.push(form.querySelector("button[type='submit']").disabled); return { ok: 1 }; };
  form = card({ settings: { networks: {} }, defaults, version: "1" }, true, "Title", "Label", [], () => {});
  document.body.append(form);
  form.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  off.push(form.querySelector("button[type='submit']").disabled);
  form.remove();
  assert.deepEqual(off, [true, false, true, false]);
});

test("a password is changed once, however often someone clicks", async () => {
  answers.people = { ok: [] };
  const place = h("div", {});
  document.body.append(place);
  await access(place, { account: { name: "me", role: "viewer" } });
  const form = [...place.querySelectorAll("form")].find((f) => f.querySelectorAll("input").filter((i) => i.attributes.type === "password").length === 2), go = form.querySelectorAll("button").at(-1);
  let during = null;
  const said = () => form.querySelector("[role='alert']").textContent, told = [];
  answers["own-password"] = () => { during = go.disabled; told.push(said()); return { refused: [{ code: "not-your-password", text: "x", final: true }] }; };
  assert.equal(Boolean(go.disabled), false);
  form.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual([during, go.disabled], [true, false]); // a browser sends no form whose button is off
  form.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual([...told, said()], ["", "", "x"]); // the second try begins without the message of the first
  place.remove();
});

test("maintenance: what the router is asked, after a question", async () => {
  const router = { answers: true, failed: [], leases: "hot-standby" }, active = { ...router, role: "MASTER" }, idle = { ...router, role: "BACKUP" }, now = { router: "b", at: 1e12, by: "kim" };
  // presses the button on the card of one router, and answers the question, if there is one
  const press = async (name, over = {}, yes = true) => {
    const state = { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, maintenance: null, routers: { a: active, b: idle }, ...over }, place = h("div", {});
    document.body.append(place);
    const stop = overview(place, state), before = document.querySelectorAll("dialog").length;
    Object.assign(answers, { state: { ok: state }, maintenance: { ok: null } });
    asked.length = 0;
    place.querySelectorAll(".side section")["ab".indexOf(name)].querySelector("[data-maintenance] button").dispatchEvent(new Event("click"));
    await settle();
    const boxes = document.querySelectorAll("dialog"), box = boxes.length > before ? boxes.at(-1) : null;
    const early = asked.some(([action]) => action === "maintenance");
    if (box && yes) box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
    else box?.close();
    await settle();
    stop();
    place.remove();
    return { question: Boolean(box) && !early, sent: asked.filter(([action]) => action === "maintenance").map(([, given]) => given) };
  };
  assert.deepEqual(await press("a"), { question: true, sent: [{ router: "a", active: true, anyway: false }] });
  assert.deepEqual(await press("a", { handover: [{ code: "other-settings", final: false, text: "x" }] }), { question: true, sent: [{ router: "a", active: true, anyway: true }] });
  assert.deepEqual(await press("b"), { question: true, sent: [{ router: "b", active: true }] });
  assert.deepEqual(await press("b", { router: "b", active: false }), { question: true, sent: [{ router: "b", active: false }] });
  for (const name of "ab") assert.deepEqual(await press(name, {}, false), { question: true, sent: [] });
  // from a router in maintenance, the question about a handover says one thing more: how the role comes back
  const lengths = [];
  for (const maintenance of [null, now, { ...now, router: "a" }]) {
    const place = h("div", {}), state = { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, maintenance, routers: { a: active, b: idle } };
    document.body.append(place);
    const stop = overview(place, state);
    answers.state = { ok: state };
    place.querySelectorAll("section").at(-1).querySelector("button").dispatchEvent(new Event("click"));
    await settle();
    const box = document.querySelectorAll("dialog").at(-1);
    lengths.push(box.querySelectorAll("p").length);
    answers["hand-over"] = { ok: null };
    asked.length = 0;
    box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
    await settle();
    // with the router that is to become active: the same request may be sent twice, and then reach both routers
    assert.deepEqual(asked.filter(([action]) => action === "hand-over").map(([, given]) => given), [{ to: "b", anyway: false }]);
    stop();
    place.remove();
  }
  assert.deepEqual(lengths, [lengths[0], lengths[0], lengths[0] + 1]);
  // ending it names the one that the person saw
  assert.deepEqual(await press("b", { maintenance: now }), { question: false, sent: [{ end: "b" }] });
});

test("every event has a line of its own", async () => {
  const place = h("div", {});
  document.body.append(place);
  answers.timeline = { ok: { events: ["started", "constructor", "from-a-later-version"].map((kind, i) => ({ at: i, router: "a", kind, text: kind })), more: false, devices: [] } };
  const stop = await timeline(place, { routers: { a: {} }, events: "1", newest: "1" });
  assert.equal(place.querySelectorAll("ol li").length, 3);
  assert.ok(place.querySelectorAll("[data-group]").length > 0); // the filters
  stop();
  for (const role of ["admin", "viewer"]) { // only an admin gets what tells who signed in
    (await timeline(place, { account: { role }, routers: { a: {} }, events: "1", newest: "1" }))();
    for (const group of ["login", "own"]) assert.equal(place.querySelectorAll(`[data-group='${group}']`).length, role === "admin" ? 1 : 0);
  }
  place.remove();
});

test("a question is read out with its reasons", () => {
  ask("Do it anyway?", ["Because of this.", "And that."], "Do it");
  const box = document.querySelector("dialog"), about = document.getElementById(box.getAttribute("aria-describedby"));
  assert.equal(about.querySelectorAll("p").length, 2);
  box.close();
});

test("the limit is drawn where the scale reaches it", () => {
  for (const [limit, busy, drawn] of [[41000, 39500, 1], [50000, 900, 0], [undefined, 41000, 0]]) {
    const { root, set } = graph(["down", "Download", "rate"], limit), plot = root.querySelector(".plot");
    Object.assign(plot, { clientWidth: 400, clientHeight: 160 });
    set([[0, busy], [6, busy]], "fine");
    assert.equal(plot.querySelectorAll(".limit").length, drawn);
    assert.equal(root.querySelectorAll(".key").length, limit ? 1 : 0); // always said, also when the line is off the scale
    assert.equal(root.querySelectorAll(".series").length, 1);
    if (!drawn) continue;
    const [bottom, , top] = plot.querySelectorAll(".grid").map((l) => Number(l.getAttribute("y1"))), line = plot.querySelector(".limit"), at = Number(line.getAttribute("y1"));
    assert.ok(at > top - 0.01 && at < bottom - 100, `${at}`); // near the end of the scale, and not on the ground
    assert.equal(line.getAttribute("y2"), line.getAttribute("y1"));
  }
});

test("several lines in one graph are told apart without color, and by a screen reader too", () => {
  const { root, set } = graph(["delay", "Queue delay", "delay"], 0, ["Voice", "Bulk"]), plot = root.querySelector(".plot");
  Object.assign(plot, { clientWidth: 400, clientHeight: 160 });
  set([[0, 1, 30], [6, 2, 40], [12, null, 50]], "fine");
  const lines = plot.querySelectorAll(".series").map((l) => l.getAttribute("class"));
  assert.deepEqual([lines.length, new Set(lines).size, plot.querySelectorAll(".wash").length], [2, 2, 0]);
  assert.equal(root.querySelectorAll(".legend .series").length, 2);
  const said = plot.querySelector("[role='img']").getAttribute("aria-label");
  for (const word of ["Voice", "Bulk", "50", "2 "]) assert.ok(said.includes(word), word);
  set([[0, 1, null], [6, null, null], [12, 3, null]], "fine"); // values without neighbors, and a tin without any
  assert.deepEqual([plot.querySelectorAll(".single").length, plot.querySelectorAll(".series").length], [2, 0]);
  assert.ok(plot.querySelector("[role='img']").getAttribute("aria-label").includes("Bulk"));
  const aloud = root.querySelector("[role='status']");
  root.querySelector(".tip").style = {}; // the pretend page has none
  assert.equal(aloud.textContent, "");
  plot.querySelector("[role='img']").dispatchEvent(Object.assign(new Event("keydown", { cancelable: true }), { key: "ArrowLeft" }));
  assert.ok(aloud.textContent.includes("Voice"));
  plot.querySelector("[role='img']").dispatchEvent(new Event("blur"));
  assert.equal(aloud.textContent, ""); // or it could be come across later, when it is old
});

test("graphs can share the scale of the highest one", () => {
  const top = (scaled) => {
    const { root, set } = graph(["delay", "Voice", "delay"]), plot = root.querySelector(".plot");
    Object.assign(plot, { clientWidth: 400, clientHeight: 160 });
    set([[0, 1], [6, 1]], "fine", scaled);
    return plot.querySelectorAll("text").map((n) => Number(n.textContent))[2];
  };
  assert.deepEqual([top(), top(20)], [1, 20]);
});

test("the limit is told as it was entered, also to a screen reader", () => {
  const said = (limit) => {
    const { root, set } = graph(["down", "Download", "rate"], limit);
    set([[0, 5]], "fine");
    return [root.querySelector(".key")?.textContent ?? "", root.querySelector(".plot svg").getAttribute("aria-label")];
  };
  for (const [limit, number] of [[12500, "12.5"], [23750, "23.75"], [800, "0.8"], [1250000, "1,250"]]) for (const words of said(limit)) assert.ok(words.split(" ").includes(number), words);
  const [none, label] = said(undefined);
  assert.equal(none, "");
  assert.notEqual(label, said(800)[1]);
});

test("a point without a value can be read with the arrow keys", () => {
  const { root, set } = graph(["delay", "Queue delay", "delay"]), plot = root.querySelector(".plot");
  Object.assign(plot, { clientWidth: 400, clientHeight: 160 });
  root.querySelector(".tip").style = {};
  for (const value of [undefined, null]) {
    set([[0, 5], [6, value]], "fine");
    root.querySelector(".plot svg").dispatchEvent(Object.assign(new Event("keydown", { cancelable: true }), { key: "ArrowRight" }));
    assert.equal(plot.querySelectorAll(".cross").length, 1);
    assert.equal(plot.querySelectorAll(".dot").length, 0);
  }
});

test("the overview is not built anew each time a router sends its logs", () => {
  const place = h("div", {}), router = { answers: true, failed: [], leases: "hot-standby", copied: 1, internet: true };
  const state = (sent) => ({ account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, routers: { a: { ...router, role: "MASTER", sending: { problem: null, since: 5, sent } }, b: { ...router, role: "BACKUP" } } });
  const stop = overview(place, state(6)), before = place.querySelectorAll("button");
  document.dispatchEvent(Object.assign(new Event("state"), { detail: state(7) }));
  assert.ok(before.length);
  assert.ok(place.querySelectorAll("button").every((b, i) => b === before[i])); // or the keyboard focus is lost
  stop();
});

test("the overview says which router cannot send alerts, also for a reason that it does not know", () => {
  const router = { answers: true, failed: [], leases: "hot-standby" }, seen = (alerts) => {
    const place = h("div", {});
    overview(place, { account: { role: "viewer" }, router: "a", active: true, handover: [], job: {}, routers: { a: { ...router, role: "MASTER" }, b: { ...router, role: "BACKUP", alerts } } })();
    return place.querySelectorAll("[data-alerts]").map((n) => n.dataset.alerts);
  };
  assert.deepEqual([seen(null), seen("login-refused"), seen("from-a-later-version")], [[], ["login-refused"], ["from-a-later-version"]]);
});

test("the overview says which services need a restart, and who does it", async () => {
  const router = { answers: true, failed: [], leases: "hot-standby", copied: 1, internet: true };
  const look = (routers, role = "admin") => {
    const place = h("div", {});
    overview(place, { account: { role }, router: "a", active: true, handover: [], job: {}, routers })();
    return { named: place.querySelectorAll("[data-stale]").map((n) => n.dataset.stale), button: place.querySelectorAll("[data-restart] button").length, place };
  };
  const [active, idle] = [{ ...router, role: "MASTER" }, { ...router, role: "BACKUP" }], old = { stale: ["unbound"] };
  for (const [routers, named, button] of [[{ a: active, b: idle }, [], 0], [{ a: { ...active, ...old }, b: idle }, ["a"], 0], [{ a: { ...active, stale: [] }, b: { ...idle, ...old } }, ["b"], 0], [{ a: active }, [], 0], [{ a: { ...active, ...old } }, ["a"], 1], [{ a: { ...active, ...old }, b: { ...idle, answers: false } }, ["a"], 1]]) {
    const found = look(routers);
    assert.deepEqual([found.named, found.button], [named, button]);
  }
  const next = (routers, maintenance = null) => {
    const place = h("div", {});
    overview(place, { account: { role: "admin" }, router: "a", active: true, handover: [], job: {}, routers, maintenance })();
    return place.querySelectorAll("[data-stale]").map((n) => n.dataset.next);
  };
  const pair = { a: { ...active, ...old }, b: { ...idle, ...old } }, at = 1e12, by = "kim";
  assert.deepEqual(next(pair), ["hand-over", "by-itself"]);
  assert.deepEqual(next(pair, { router: "b", at, by }), ["hand-over", "after-maintenance"]);
  assert.deepEqual(next(pair, { router: "a", at, by }), ["after-maintenance", "by-itself"]);
  assert.deepEqual(next({ a: pair.a }), ["below"]);
  assert.equal(look({ a: { ...active, ...old } }, "viewer").button, 0);
  // it asks first, because internet access is interrupted
  const { place } = look({ a: { ...active, ...old } });
  document.body.append(place);
  answers.restart = { ok: null };
  asked.length = 0;
  place.querySelector("[data-restart] button").dispatchEvent(new Event("click"));
  await settle();
  assert.deepEqual(asked, []);
  const box = document.querySelectorAll("dialog").at(-1);
  box.querySelector("form").dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.deepEqual(asked.map(([action]) => action), ["restart"]);
  place.remove();
});

test("the whole page", async (t) => {
  t.after(() => document.dispatchEvent(new CustomEvent("signed-out"))); // it would go on asking for ever

  const state = (version, more = {}) => ({ ok: { account: { name: "admin", role: "admin", once: false }, active: true, gateway: "10.0.0.1", job: {}, routers: {}, handover: [], router: "a", waiting: null, version, ...more } });
  const opened = (version) => ({ ok: { settings: { networks: {} }, defaults, version, has: {}, certificate: null } });
  const card = () => document.querySelector("main form.card"), poll = async () => { document.dispatchEvent(new CustomEvent("changing")); await settle(); };
  const press = async (node) => { node.dispatchEvent(new Event("click")); await settle(); };
  Object.assign(answers, { state: state("1"), settings: opened("1") });
  location.pathname = "/services";
  await import("../routemox/web/static/app.js");
  await settle();

  // settings changed by someone else: shown at once, unless someone is typing here
  const first = card();
  Object.assign(answers, { state: state("2"), settings: opened("2") });
  await poll();
  const second = card();
  assert.notEqual(second, first);
  const event = new Event("input");
  Object.defineProperty(event, "target", { value: second.querySelector("input") });
  document.dispatchEvent(event);
  Object.assign(answers, { state: state("3"), settings: opened("3") });
  await poll();
  assert.equal(card(), second);
  const bar = document.getElementById("bar");
  assert.equal(bar.querySelectorAll("button").length, 1); // to see the new settings anyway
  await press(bar.querySelector("button"));
  assert.notEqual(card(), second);

  // keeping a change names the one that is shown
  const waiting = { id: "000004-abc", number: 4, by: "sam", label: "", seconds: 90, trying: false };
  answers.state = state("3", { waiting: { ...waiting, seconds: 230, trying: true } }); // nobody can keep it yet
  await poll();
  assert.deepEqual([bar.childElementCount, bar.querySelectorAll("button, .clock").length], [1, 0]);
  answers.state = state("3", { waiting });
  answers.confirm = { ok: {} };
  await poll();
  const limit = bar.querySelector("[data-at-most]"); // for a screen reader, which does not read the clock
  assert.match(limit.textContent, /\b2\b/);
  assert.equal(limit.closest("[aria-hidden]"), null);
  await press(bar.querySelector("button.main"));
  assert.deepEqual(asked.filter(([a]) => a === "confirm"), [["confirm", { id: waiting.id }]]);

  // a router that was asked to restart is away for a while; for any other silence, something is wrong
  const clock = Date.now;
  for (const [job, later, kind] of [[{ kind: "restart", running: true }, 0, "restarting"], [{ kind: "restart", running: true }, 90000, "warn"], [{ kind: "restart", running: false, refused: [] }, 0, "warn"], [{}, 0, "warn"]]) {
    answers.state = state("3", { job });
    await poll();
    delete answers.state;
    Date.now = () => clock() + later;
    await poll();
    await poll();
    Date.now = clock;
    assert.equal(bar.getAttribute("class"), kind);
  }

  // a change that is kept alters only the history, and shows up there
  const entry = (id) => ({ id, number: 1, at: 0, by: "sam", kind: "change", label: "", of: null });
  const entries = () => document.querySelectorAll("ol li").length;
  Object.assign(answers, { state: state("3", { newest: "1" }), history: { ok: [entry("1")] } });
  location.pathname = "/history";
  await poll();
  assert.equal(entries(), 1);
  answers.state = state("3", { newest: "2" });
  answers.history = { ok: [entry("2"), entry("1")] };
  await poll();
  assert.equal(entries(), 2);

  // a page whose first answer comes after another one was opened stops listening
  const slow = [], quick = globalThis.fetch;
  answers.timeline = { ok: { events: [], more: false, devices: [] } };
  globalThis.fetch = async (url, given) => { if (url.endsWith("/timeline")) await new Promise((ok) => slow.push(ok)); return quick(url, given); };
  for (const path of ["/timeline", "/history"]) { location.pathname = path; const a = h("a", { href: path }), click = new Event("click"); Object.defineProperty(click, "target", { value: a }); document.dispatchEvent(click); await settle(); }
  slow.forEach((ok) => ok());
  await settle();
  globalThis.fetch = quick;
  const looks = () => asked.filter(([a]) => a === "timeline").length, looked = looks();
  document.dispatchEvent(new CustomEvent("state", { detail: { events: "new", newest: "new" } }));
  await settle();
  assert.equal(slow.length, 1);
  assert.equal(looks(), looked);

  // signing out says so when other sessions could not be ended
  const said = () => document.querySelector("form.signin").querySelectorAll(".problem").at(-1).textContent !== "";
  const out = () => document.querySelector(".who button");
  for (const everywhere of [true, false]) {
    answers["sign-out"] = { ok: { everywhere } };
    await press(out());
    assert.equal(said(), !everywhere);
    answers["sign-in"] = { ok: { name: "admin" } };
    document.querySelector("form.signin").dispatchEvent(new Event("submit"));
    await settle();
  }

  // the code is asked for only when the router asks for it, and is sent only then
  await press(out());
  {
    const form = document.querySelector("form.signin"), code = form.querySelector("[name='code']"), second = form.querySelector("[data-second]"), given = () => asked.filter(([a]) => a === "sign-in").at(-1)[1];
    const enter = async (answer) => { answers["sign-in"] = answer; form.dispatchEvent(new Event("submit")); await settle(); };
    assert.equal(second.hidden, true);
    await enter({ refused: [{ code: "code-needed", text: "x" }] });
    assert.deepEqual([second.hidden, "code" in given(), form.querySelectorAll(".problem").at(-1).textContent], [false, false, ""]);
    code.value = " 123 456 ";
    await enter({ refused: [{ code: "wrong-code", text: "no" }] });
    assert.deepEqual([second.hidden, given().code, code.value, form.querySelectorAll(".problem").at(-1).textContent], [false, "123 456", "", "no"]);
    let during = null; // what is said while the next try runs
    await enter(() => { during = form.querySelectorAll(".problem").at(-1).textContent; return { refused: [{ code: "wrong-password", text: "no" }] }; }); // another name was typed
    assert.deepEqual([second.hidden, during], [true, ""]);
    await enter({ ok: { name: "admin" } });
    assert.equal("code" in given(), false);
  }

  // a password of one's own is chosen once, however often someone clicks
  await press(out());
  answers.state = state("3", { account: { name: "admin", role: "admin", once: true } });
  document.querySelector("form.signin").dispatchEvent(new Event("submit"));
  await settle();
  const chosen = document.querySelector("form.signin"), save = chosen.querySelectorAll("button").at(-1), off = [];
  const why = () => chosen.querySelectorAll(".problem").at(-1).textContent;
  answers["own-password"] = { refused: [{ code: "too-long", text: "no" }] };
  chosen.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  assert.equal(why(), "no");
  answers["own-password"] = () => { off.push(save.disabled, why()); return { ok: null }; };
  chosen.dispatchEvent(new Event("submit", { cancelable: true }));
  answers.state = state("3");
  await settle();
  assert.deepEqual([...off, save.disabled], [true, "", false]);

  // the session ends while a dialog is open
  dialog("Add", [], async () => change({ settings: {}, version: "3" }, ""));
  answers.change = answers.state = { refused: [{ code: "sign-in" }] };
  document.querySelector("dialog form").dispatchEvent(new Event("submit"));
  await settle();
  assert.equal(document.querySelectorAll("dialog").length, 0);
  assert.equal(document.querySelectorAll("form.signin").length, 1);
});

test("the internet connection has a fixed address only when one is chosen", async (t) => {
  const main = { mac: "02:00:00:00:00:01", shaping: { enabled: true, upload_kbit: 1000, download_kbit: 2000 } };
  const place = h("div", {});
  document.body.append(place);
  const saved = async (connection, turn) => {
    Object.assign(answers, { settings: { ok: { settings: { connections: { main: connection }, networks: {}, attackers: { allow: [] } }, defaults, version: "1", attackers: { lists: {}, problems: {}, reached: [] } } }, traffic: { ok: { fine: [], coarse: [] } }, change: { ok: 1 } });
    const stop = await internet(place, { account: { role: "admin" } });
    t.after(stop);
    const form = place.querySelectorAll("form.card")[1], of = (where) => form.querySelector(`[data-where='connections.main.${where}'] input`), way = form.querySelector("select");
    const hidden = () => form.querySelector(".side").hidden;
    turn({ way, of, hidden, choose: (value) => { way.value = value; way.dispatchEvent(new Event("input")); } });
    asked.length = 0;
    form.dispatchEvent(new Event("submit", { cancelable: true }));
    await settle();
    return asked.find(([action]) => action === "change")[1].settings.connections.main;
  };
  const fixed = { ...main, address: "203.0.113.5/29", gateway: "203.0.113.1" };
  const kept = await saved(main, ({ hidden }) => assert.equal(hidden(), true));
  assert.equal("address" in kept || "gateway" in kept, false);
  assert.deepEqual(kept.shaping, { ...main.shaping, line: defaults["connections.*.shaping.line"] });
  const chosen = await saved(main, ({ choose, of, hidden }) => { choose("fixed"); assert.equal(hidden(), false); of("address").value = " 203.0.113.5/29 "; of("gateway").value = "203.0.113.1"; });
  assert.deepEqual([chosen.address, chosen.gateway], [fixed.address, fixed.gateway]);
  const back = await saved(fixed, ({ choose, hidden }) => { assert.equal(hidden(), false); choose("dhcp"); });
  assert.equal("address" in back || "gateway" in back, false);
  place.remove();
});

test("the limits of automatic port mapping are saved as numbers", async () => {
  const place = h("div", {});
  document.body.append(place);
  Object.assign(answers, { settings: { ok: { settings: { networks: {}, connections: { main: {} } }, defaults, version: "1" } }, change: { ok: 1 } });
  await ports(place, { account: { role: "admin" } });
  const form = place.querySelector("form.card"), [, last] = form.querySelector("[data-where='port_mapping.ports']").querySelectorAll("input"), [shortest] = form.querySelector("[data-where='port_mapping.lifetime_seconds']").querySelectorAll("input");
  last.value = " 5000 ";
  shortest.value = "x"; // the router says what is wrong with it
  asked.length = 0;
  form.dispatchEvent(new Event("submit", { cancelable: true }));
  await settle();
  const sent = asked.find(([action]) => action === "change")[1].settings.port_mapping;
  assert.deepEqual([sent.ports, sent.lifetime_seconds], [[defaults["port_mapping.ports"][0], 5000], ["x", defaults["port_mapping.lifetime_seconds"][1]]]);
  place.remove();
});
