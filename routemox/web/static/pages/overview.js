import { FACTS } from "../facts.js";
import { newer } from "../model.js";
import { look, shown } from "../preview.js";
import { act, request } from "../server.js";
import { ago, ask, atTime, button, h } from "../ui.js";

const MARKS = { good: "✓", warn: "!", bad: "✕", idle: "–" };
const sign = (kind, words) => h("p", { class: `sign ${kind}` }, h("span", { "aria-hidden": "true" }, MARKS[kind]), h("span", {}, words));

function internet(state) {
  const active = Object.values(state.routers).find((r) => r.role === "MASTER" && r.answers);
  if (!active) return sign("bad", "No router is active.");
  if (active.internet) return sign("good", "Internet access works.");
  return sign("bad", active.route ? "The DNS services on the internet do not answer. Your provider may have an outage." : "There is no connection to the internet. Check the modem and its cable.");
}

function older(name, r, state) {
  return Object.entries(state.routers).some(([other, o]) => other !== name && o.answers && newer(o.program, r.program));
}

// Is there another router that could do the work meanwhile?
const replaceable = (state) => Object.entries(state.routers).some(([name, r]) => name !== state.router && r.answers);

const NEXT = {
  below: "Restart it below.",
  "after-maintenance": "It restarts by itself a few minutes after its maintenance has ended, if it is on standby then.",
  "hand-over": "Hand over, and it restarts by itself.",
  "by-itself": "It restarts by itself once both routers have been well for a few minutes.",
};

// An update replaced files that these services still use. A router that stands by restarts by itself.
function waiting(name, r, state) {
  if (!r.stale?.length) return null;
  const next = !replaceable(state) ? "below" : state.maintenance?.router === name ? "after-maintenance" : r.role === "MASTER" ? "hand-over" : "by-itself";
  return h("div", { "data-stale": name, "data-next": next }, sign("warn", `Needs a restart to finish an update. Still running earlier versions: ${r.stale.join(", ")}. ${NEXT[next]}`));
}

const other = (name) => (name === "a" ? "B" : "A");
const goesBack = (name) => `If router ${other(name)} then has no internet connection, router ${name.toUpperCase()} becomes active again.`;

// For someone who works on this router or on its Proxmox host. The active one can only be changed on its own page, because it hands over.
function upkeep(name, state, handOver) {
  const { maintenance: now } = state, title = `router ${name.toUpperCase()}`, here = name === state.router, active = here && state.active;
  if (now ? now.router !== name : !(here || state.active)) return null;
  const start = async () => {
    const question = `Start maintenance of ${title}?`, action = "Start maintenance";
    const about = [`Router ${name.toUpperCase()} then stays on standby, and Debian’s automatic updates wait on both routers. If router ${other(name)} stops or has a fault, ${title} still takes over if it is running.`,
      `End maintenance when you are done. Until then, nothing switches to ${title} by itself if router ${other(name)} loses its internet connection.`];
    const seen = { router: name, active: state.active };
    if (active) await handOver(question, `Router ${other(name)} takes over first. ${goesBack(name)}`, about, action, (anyway) => act("maintenance", { ...seen, anyway }));
    else if (await ask(question, about, action)) await act("maintenance", seen);
  };
  const blocked = Boolean(state.job.running) || (!now && active && state.handover.some((r) => r.final));
  return h("div", { class: "buttons", "data-maintenance": now ? "end" : "start" }, button(now ? "End maintenance" : "Start maintenance", now ? () => act("maintenance", { end: name }) : start, { disabled: blocked, "aria-label": `${now ? "End" : "Start"} maintenance of ${title}` }));
}

function router(name, r, state, extra) {
  const held = state.maintenance?.router === name;
  const active = r.role === "MASTER", failed = (r.failed ?? []).map((f) => FACTS.failed[f] ?? f), signs = [];
  if (held) signs.push(h("div", { "data-held": true }, sign("warn", `In maintenance since ${atTime(state.maintenance.at)}, started by ${state.maintenance.by}. ${active && r.answers ? `It is active all the same: router ${other(name)} stopped or had a fault, or someone handed over. Hand over before you turn this one off.` : `It takes over only if router ${other(name)} stops or has a fault.`}`)));
  if (!r.answers && held) signs.push(sign("idle", r.at ? `Does not answer. Last heard ${ago(r.at * 1000)}.` : "Does not answer."));
  else if (!r.answers) signs.push(sign("bad", r.at ? `Does not answer. Last heard ${ago(r.at * 1000)}.` : "Does not answer."));
  else {
    signs.push(active ? sign("good", "Active: does the work now") : r.role === "BACKUP" ? sign("idle", "Stands by") : sign("bad", "Has a fault and can’t take over"));
    signs.push(failed.length ? sign("bad", `Not working: ${failed.join(", ")}`) : sign("good", "Every service works"));
    if (older(name, r, state)) signs.push(sign("warn", "Has an older version of Routemox than the other router. Run “./install update” on the Proxmox host again."));
    signs.push(waiting(name, r, state));
    if (r.forced) signs.push(h("div", { "data-forced": name }, sign("warn", failed.length ? "Someone chose this router in spite of its problem, so it stays active. Hand over once the problem is solved, or if the other router should do the work." : "Someone chose this router in spite of a problem, which has gone. In a minute, a new problem leads to a failover again.")));
    if (r.alerts) signs.push(h("div", { "data-alerts": r.alerts }, sign("bad", `Can’t send email alerts. ${FACTS.alert_troubles[r.alerts] ?? ""}`)));
    if (r.behind) signs.push(sign("bad", "Can’t use the newest settings. It tries again by itself; its log says why."));
    if (r.role === "BACKUP") {
      signs.push(r.leases === "hot-standby" ? sign("good", "DHCP leases are synced") : sign("warn", "DHCP leases are still syncing"));
      if (Number.isInteger(r.copied)) signs.push(sign("good", `${r.copied} connection states are synced`));
    }
  }
  return h("section", { class: "card" }, h("h2", {}, `Router ${name.toUpperCase()} `, name === state.router && h("span", { class: "tag" }, "this page"), " ", r.container && h("span", { class: "tag", "data-container": r.container }, `container ${r.container}`), " ", r.program && h("span", { class: "tag" }, `version ${r.program}`)), signs.filter(Boolean), extra);
}

// Both routers were changed while they could not reach each other. The newest change counts, but somebody may want the other settings.
function apart(state, admin) {
  if (!state.apart?.length) return null;
  const use = async (e) => {
    const given = { number: e.id, version: state.version }, found = await look("back", given);
    if (found && await ask("Use the other settings?", [`All settings become what they were after change ${e.number} by ${e.by}. The settings that count now stay in the history, and you can go back to them.`, shown(found, undefined, "This is about the settings only. The certificate, the email login and the accounts stay as they are now.")], "Use these settings")) await act("back", given); // once it is confirmed, the router asks no more
  };
  const keep = async () => { if (await act("decide", { ids: state.apart.map((e) => e.id) })) document.dispatchEvent(new CustomEvent("changing")); };
  return h("section", { class: "card", "data-apart": state.apart.length }, h("h2", {}, "Two versions of the settings"),
    sign("warn", "Both routers were changed while they could not reach each other. The change with the highest number counts now, on both routers."),
    h("p", { class: "quiet" }, "Of the accounts, the list that was changed last counts. Look at the page “Access” to see whether it is the right one."),
    state.apart.map((e) => h("div", { class: "head" }, h("p", {}, `Not used: change ${e.number}${e.label ? `, “${e.label}”` : ""}, by ${e.by}, ${atTime(new Date(e.at))}`), admin && state.active && button("Use these settings…", () => use(e), { "data-use": e.id }))),
    admin && h("div", { class: "buttons" }, button("Keep the settings as they are", keep, { "data-keep-these": true })));
}

export function overview(place, first) {
  const draw = (state) => {
    const admin = state.account.role === "admin", pair = Object.keys(state.routers).length > 1, there = state.router === "a" ? "B" : "A";
    const final = state.handover.some((r) => r.final), doubts = state.handover.map((r) => r.text);
    const handOver = async (title, first, last, action, then) => {
      const answer = await request("state"); // what is shown may be seconds old
      if (!answer) return;
      const doubts = (answer.ok?.handover ?? answer.refused).map((r) => r.text);
      const words = [first, `Open connections through the routers continue. Internet access is interrupted for up to ${FACTS.handover_seconds} seconds.`, ...last, ...doubts].filter(Boolean);
      if (await ask(title, words, action, doubts.length > 0)) await then(doubts.length > 0);
    };
    // in maintenance, this router looks whether the other one has internet, because that one would hand back late, or not at all
    const back = state.maintenance?.router === state.router && goesBack(state.router);
    const go = () => handOver(`Make router ${there} active?`, back, [], "Hand over", (anyway) => act("hand-over", { to: there.toLowerCase(), anyway }));
    // The other router has a fault or is silent, and someone wants it all the same
    const insist = final && state.handover.every((r) => !r.final || r.forceable), silent = state.handover.some((r) => r.code === "silent");
    const force = async () => {
      const words = [...doubts, silent ? `Nobody knows whether router ${there} still runs. If it takes over, open connections break. If not, this router becomes active again after up to ${2 * FACTS.force_seconds} seconds, and until then there is no internet access, no DNS, no DHCP and no traffic between your networks.`
        : `Router ${there} then stays active although it has this problem, until you hand over again or the problem has gone. What does not work there does not work for your devices either.`];
      if (await ask(`Make router ${there} active all the same?`, words, "Hand over anyway", true)) await act("hand-over", { to: there.toLowerCase(), force: true });
    };
    const again = async () => { if (await ask("Restart this router?", [pair ? "For up to half a minute there is no internet access, no DNS, no DHCP and no traffic between your networks." : `For about ${FACTS.restart_seconds} seconds there is no internet access, no DNS, no DHCP and no traffic between your networks.`], "Restart")) await act("restart", {}); };
    const alone = !replaceable(state) && state.routers[state.router]?.stale?.length;
    place.replaceChildren(...[h("section", { class: "card" }, h("h2", {}, "Internet"), internet(state)), apart(state, admin),
      h("div", { class: "side" }, Object.entries(state.routers).map(([n, r]) => router(n, r, state, pair && admin && upkeep(n, state, handOver)))),
      alone && admin && h("section", { class: "card", "data-restart": true }, h("h2", {}, "Restart"), h("p", { class: "quiet" }, "Finishes an update. Choose a time when nobody needs internet access."),
        h("div", { class: "buttons" }, button("Restart now", again, { disabled: Boolean(state.job.running) }))),
      pair && state.active && h("section", { class: "card" }, h("h2", {}, "Hand over"),
        doubts.length ? doubts.map((t) => sign("warn", t)) : sign("good", `Router ${there} is ready to take over.`),
        admin && h("div", { class: "buttons" }, button(`Hand over to router ${there}`, go, { disabled: final || Boolean(state.job.running) }),
          insist && button("Hand over anyway…", force, { disabled: Boolean(state.job.running), "data-force": true })))].filter(Boolean));
  };
  let last = "";
  const update = (state) => {
    // times and counts change all the time; rebuild only when something people act on did
    const quiet = { at: true, connections: true, tried: true, prefixes: true, sent: true };
    const seen = JSON.stringify([state.apart, state.routers, state.maintenance, state.handover, state.active, state.job.running], (k, v) => (quiet[k] ? undefined : v));
    if (seen !== last) { last = seen; draw(state); }
  };
  const listen = (event) => update(event.detail);
  document.addEventListener("state", listen);
  update(first);
  return () => document.removeEventListener("state", listen);
}
