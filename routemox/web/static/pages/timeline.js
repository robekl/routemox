import { FACTS } from "../facts.js";
import { call, request } from "../server.js";
import { atDay, atSecond, button, check, field, h, id, input, select } from "../ui.js";
import { GROUPS } from "../words.js";

const STEP = 100;
const nothing = () => ({ off: [], router: "", device: "", from: "", to: "" });
let filter = nothing(), open = false; // kept while someone looks at another page

// What to ask the router for. A field without a time zone means the browser's own (MDN, datetime-local; ECMAScript, Date).
export function wanted({ off, router, device, from, to }, most) {
  const at = (text) => (text ? new Date(text).getTime() : null);
  // when clocks are set back, an hour comes twice: until then means until the second one
  const last = (ms) => (new Date(ms).getHours() === new Date(ms + 3600000).getHours() ? ms + 3600000 : ms);
  return { most, groups: off.length ? Object.keys(GROUPS).filter((g) => !off.includes(g)) : null, router: router || null, device: device || null,
    from: at(from), to: to ? last(at(to)) + 59999 : null }; // the whole of that minute
}
export const inUse = (f) => [f.off.length, f.router, f.device, f.from, f.to].filter(Boolean).length;

// Newest first, one list for each day.
export function days(events) {
  const found = [];
  for (const e of events) {
    const day = atDay(e.at);
    if (found.at(-1)?.day !== day) found.push({ day, events: [] });
    found.at(-1).events.push(e);
  }
  return found;
}

const offset = (ms, hours) => new Date(new Date(ms).setHours(hours, 0, 0, 0)).getTimezoneOffset();
const changes = (ms) => offset(ms, 0) !== offset(ms, 24); // on such a day a time needs its zone
const row = (e) => h("li", { "data-kind": e.kind }, h("time", { datetime: new Date(e.at).toISOString() }, atSecond(e.at, changes(e.at))), h("span", {}, e.text));

export async function timeline(place, state) {
  const pair = Object.keys(state.routers).length > 1;
  let most = STEP, seen = null, turn = 0, devices = "", owed = false;
  const list = h("div", { class: "days", tabindex: "-1" }), title = h("summary", {}), said = h("p", { class: "unseen", role: "status" });
  const more = button("Show older", async () => { most += 2 * STEP; await load(true); if (older.hidden) list.focus(); }), older = h("div", { class: "buttons" }, more);
  const pick = (name, control, event = "change") => { control.addEventListener(event, () => { filter[name] = control.value; begin(); }); return control; };
  const groups = Object.entries(GROUPS).filter(([group]) => !FACTS.admins_only.includes(group) || state.account?.role === "admin").map(([group, name]) => {
    const one = check(true, { "data-group": group }), own = id("group");
    one.id = own;
    one.addEventListener("change", () => { filter.off = filter.off.filter((g) => g !== group).concat(one.checked ? [] : [group]); begin(); });
    return { group, one, row: h("label", { class: "choice", for: own }, one, h("span", {}, name)) };
  });
  const router = pick("router", select([["", "Both"], ["a", "Router A"], ["b", "Router B"]], filter.router));
  const device = pick("device", h("select", {}));
  const from = pick("from", input("", { type: "datetime-local" })), to = pick("to", input("", { type: "datetime-local" }));
  const clear = button("Clear filters", () => { filter = nothing(); fill(); begin(); });

  // the controls show what is in `filter`
  function fill() {
    for (const { group, one } of groups) one.checked = !filter.off.includes(group);
    for (const [control, name] of [[router, "router"], [device, "device"], [from, "from"], [to, "to"]]) control.value = filter[name];
  }
  const begin = () => { most = STEP; load(true); };

  function draw(answer) {
    const inside = answer.events.length ? days(answer.events).map(({ day, events }) => h("section", {}, h("h3", {}, day), h("ol", { class: "events" }, events.map(row))))
      : [h("p", { class: "quiet" }, inUse(filter) ? "Nothing matches these filters." : "Nothing has happened yet.")];
    list.replaceChildren(...inside);
    older.hidden = !answer.more;
    title.textContent = inUse(filter) ? `Filters (${inUse(filter)} in use)` : "Filters";
    // one that was chosen stays in the list, also when its events are gone
    const known = answer.devices.some(([mac]) => mac === filter.device) || !filter.device ? answer.devices : [...answer.devices, [filter.device, filter.device]];
    if (JSON.stringify(known) !== devices && document.activeElement !== device) { // not while someone is choosing
      devices = JSON.stringify(known);
      device.replaceChildren(...[["", "Every device"], ...known].map(([value, label]) => h("option", { value }, label)));
      device.value = filter.device;
    }
  }

  async function load(tell = false) {
    owed ||= tell; // a refresh may overtake what someone asked for
    const mine = turn += 1, answer = await request("timeline", wanted(filter, most));
    if (!answer || mine !== turn) return; // signed out, or something else was asked for since
    if (!answer.ok) { list.replaceChildren(h("p", { class: "problem" }, answer.refused[0].text)); return; }
    draw(answer.ok);
    if (owed) said.textContent = `${answer.ok.events.length}${answer.ok.more ? " or more" : ""} events`;
    owed = false;
  }

  const news = ({ detail }) => { const now = detail.events + detail.newest; if (now !== seen) { seen = now; load(); } };
  const { ok } = await call("timeline", wanted(filter, most));
  seen = state.events + state.newest;
  draw(ok);
  fill();
  const choices = h("details", { class: "filters", open, ontoggle: (event) => { open = event.target.open; } }, title,
    h("fieldset", { class: "choices" }, h("legend", {}, "Show"), groups.map((g) => g.row)),
    h("div", { class: "side" }, field("Device", device), pair && field("Router", router), field("From", from), field("To", to)),
    h("div", { class: "buttons" }, clear));
  place.replaceChildren(h("section", { class: "card" }, choices, said), h("section", { class: "card" }, h("h2", {}, "Events"), list, older));
  document.addEventListener("state", news);
  return () => document.removeEventListener("state", news);
}
