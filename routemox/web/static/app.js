// The frame around every page: signing in, the menu, and the bar that tells about a change in progress.
import { SignedOut, act, call, request } from "./server.js";
import { button, closeDialogs, field, h, input, whileOff } from "./ui.js";
import { FROM_JOB, HERE_ONLY, PAGES } from "./words.js";
import { access } from "./pages/access.js";
import { devices } from "./pages/devices.js";
import { history as past } from "./pages/history.js";
import { internet } from "./pages/internet.js";
import { monitoring } from "./pages/monitoring.js";
import { networks } from "./pages/networks.js";
import { overview } from "./pages/overview.js";
import { ports } from "./pages/ports.js";
import { services } from "./pages/services.js";
import { timeline } from "./pages/timeline.js";

const DRAW = { "": overview, internet, devices, networks, ports, services, access, monitoring, timeline, history: past };
const root = document.getElementById("app");
const bar = h("div", { id: "bar", role: "status" });
// it stays on top, and must not cover what has the focus (WCAG 2.2, 2.4.11). On a phone it can be high
new ResizeObserver(() => document.documentElement.style.setProperty("scroll-padding-top", `${bar.offsetHeight + 12}px`)).observe(bar);
let drawn = 0, seen = null; // seen: the page that is shown
let state = null, stop = null, version = null, newest = null, timer = 0, silent = 0, heard = 0, shown = "";
const RESTART_MS = 60000; // a router that was asked to restart is back sooner

const current = () => location.pathname.slice(1);

function signIn(message = "") {
  leave();
  closeDialogs(); // one left open would keep the form out of reach
  document.title = "Sign in – Routemox";
  const name = input("", { autocomplete: "username", name: "name", required: true });
  const password = input("", { type: "password", autocomplete: "current-password", name: "password", required: true });
  // asked for only if this account has a second factor, and that is known only after the password
  const code = input("", { name: "code", autocomplete: "one-time-code", inputmode: "text", autocapitalize: "none", spellcheck: "false" });
  const second = h("div", { hidden: true, "data-second": true }, field("Code from your authenticator app", code, { after: h("p", { class: "quiet" }, "Without the app, enter one of your recovery codes.") }));
  const said = h("p", { class: "problem", role: "alert" }, message);
  const form = h("form", { class: "card signin" }, h("h1", {}, "Routemox"), field("Name", name), field("Password", password), second, said,
    h("div", { class: "buttons" }, h("button", { type: "submit", class: "main" }, "Sign in")),
    location.protocol === "http:" && h("p", { class: "quiet" }, "This connection is not private: others on your network could read the password."));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    said.textContent = "";
    const answer = await request("sign-in", { name: name.value.trim(), password: password.value, ...(!second.hidden && { code: code.value.trim() }) });
    if (answer.ok) { begin(); return; }
    const why = answer.refused[0].code, first = why === "code-needed" && second.hidden;
    if (why === "code-needed") second.hidden = false;
    else if (why === "wrong-password") second.hidden = true; // perhaps another account
    said.textContent = first ? "" : answer.refused[0].text;
    if (!second.hidden) { code.value = ""; code.focus(); }
  });
  root.replaceChildren(h("main", { id: "main" }, form));
  name.focus();
}

function ownPassword() {
  const old = input("", { type: "password", autocomplete: "current-password", required: true });
  const fresh = input("", { type: "password", autocomplete: "new-password", required: true });
  const again = input("", { type: "password", autocomplete: "new-password", required: true });
  const said = h("p", { class: "problem", role: "alert" }), go = h("button", { type: "submit", class: "main" }, "Save");
  const form = h("form", { class: "card signin" }, h("h1", {}, "Choose your own password"),
    h("p", {}, "The one you used works only once."), field("One-time password", old),
    field("New password", fresh), field("New password again", again), said,
    h("div", { class: "buttons" }, go));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    said.textContent = "";
    if (fresh.value !== again.value) { said.textContent = "The two new passwords differ."; return; }
    const answer = await whileOff(go, () => request("own-password", { old: old.value, new: fresh.value }));
    if (!answer) return;
    if (answer.refused) said.textContent = answer.refused[0].text;
    else begin();
  });
  root.replaceChildren(h("main", { id: "main" }, form));
  old.focus();
}

function leave() {
  drawn += 1;
  clearTimeout(timer);
  stop?.();
  stop = null;
}

async function begin() {
  leave();
  try {
    state = (await call("state")).ok;
  } catch (error) {
    if (error instanceof SignedOut) signIn();
    else { root.replaceChildren(h("main", {}, h("p", {}, "The router does not answer. Trying again…"))); timer = setTimeout(begin, 3000); }
    return;
  }
  if (state.account.once) { ownPassword(); return; }
  const links = Object.entries(PAGES).map(([path, page]) => h("li", {}, h("a", { href: `/${path}` }, page.name)));
  const menu = h("nav", { "aria-label": "Pages" }, h("details", { id: "menu", open: matchMedia("(min-width: 50rem)").matches },
    h("summary", {}, "Menu"), h("ul", {}, links),
    h("p", { class: "who" }, `Signed in as ${state.account.name}`, button("Sign out", async () => { const answer = await request("sign-out"); signIn(answer?.ok?.everywhere ? "" : HERE_ONLY); }, { class: "plain" }))));
  root.replaceChildren(h("a", { class: "skip", href: "#main", onclick: (event) => { event.preventDefault(); document.getElementById("main").focus(); } }, "Skip to content"), h("header", {}, h("p", { class: "brand" }, "Routemox"), menu),
    h("div", { class: "body" }, bar, h("main", { id: "main", tabindex: "-1" })));
  draw();
  poll();
}

async function draw() {
  stop?.();
  stop = null;
  const turn = (drawn += 1);
  const path = current() in PAGES ? current() : "", page = PAGES[path], main = document.getElementById("main");
  document.title = `${page.name} – Routemox`;
  for (const a of document.querySelectorAll("nav a")) {
    if (a.pathname.slice(1) === path) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const place = h("div", { class: "page" }), held = main.contains?.(document.activeElement), scrolled = path === seen ? globalThis.scrollY : 0;
  seen = path;
  main.replaceChildren(h("h1", {}, page.name), h("p", { class: "lead" }, page.about),
    h("details", { class: "more" }, h("summary", {}, "More about this"), page.more.map((t) => h("p", {}, t))), place);
  ({ version, newest } = state);
  try {
    const end = await DRAW[path](place, state) ?? null;
    if (turn === drawn) {
      stop = end;
      if (scrolled) scrollTo(0, scrolled); // drawn again, perhaps because somebody else changed something
      if (held && document.activeElement === document.body) main.focus({ preventScroll: true }); // what had the focus is gone, and the keyboard would begin at the top
    }
    else end?.(); // another page was opened meanwhile
  } catch (error) {
    if (turn !== drawn) return;
    if (error instanceof SignedOut) signIn("You were signed out.");
    else place.replaceChildren(h("p", { class: "problem" }, "This could not be loaded."), button("Try again", draw));
  }
}

// ---- what is going on

async function poll() {
  clearTimeout(timer);
  try {
    const answer = await call("state");
    if (!bar.isConnected) return; // signed out in the meantime
    state = answer.ok;
    silent = 0;
    heard = Date.now();
    document.dispatchEvent(new CustomEvent("state", { detail: state }));
    // someone else changed the settings, or a change was undone: show what is true now, unless someone is typing
    // keeping a change alters only the history
    // the timeline looks for news itself
    const old = (state.version !== version && current() !== "timeline") || (current() === "history" && state.newest !== newest);
    if (old && !document.querySelector("dialog[open], form[data-typed]") && !state.job.running) draw();
  } catch (error) {
    if (!bar.isConnected) return;
    if (error instanceof SignedOut) { signIn("You were signed out."); return; }
    silent += 1;
  }
  tell();
  timer = setTimeout(poll, state.job?.running || state.waiting || silent ? 1000 : 3000);
}

function tell() {
  const { job = {}, waiting } = state;
  const admin = state.account.role === "admin";
  let kind = "", parts = [];
  // asked for on this page; if it takes much longer, something is wrong after all
  if (silent > 1 && job.kind === "restart" && job.running && Date.now() - heard < RESTART_MS) [kind, parts] = ["restarting", [h("p", {}, "The router is restarting. That takes up to half a minute.")]];
  else if (silent > 1) [kind, parts] = ["warn", [h("p", {}, "The router does not answer. If a change caused this, it is undone by itself within a few minutes.")]];
  else if (job.running) parts = [h("p", {}, `${FROM_JOB[job.kind]}… This takes up to half a minute.`)];
  else if (waiting?.trying) parts = [h("p", {}, `Change ${waiting.number} by ${waiting.by} is being tried…`)]; // made on the other router's page, or with the command
  else if (waiting) {
    const left = `${Math.floor(waiting.seconds / 60)}:${String(waiting.seconds % 60).padStart(2, "0")}`;
    [kind, parts] = ["warn", [h("p", {}, h("b", {}, `Does everything still work? `), `Change ${waiting.number} by ${waiting.by} is in use and is undone in `, h("span", { class: "clock", "aria-hidden": "true" }, left), h("span", { class: "unseen", "data-at-most": true }, `at most ${Math.ceil(waiting.seconds / 60)} ${waiting.seconds > 60 ? "minutes" : "minute"}`), "."), // read out once, not every second
      admin && button("Keep it", () => act("confirm", { id: waiting.id }).then(poll), { class: "main" }), admin && button("Undo now", () => act("cancel", { id: waiting.id }).then(poll))]];
  } else if (job.refused?.length) {
    [kind, parts] = ["bad", [h("p", {}, job.refused.map((r) => r.text).join(" ")), button("OK", () => { dismissed = JSON.stringify(job); tell(); })]];
    if (dismissed === JSON.stringify(job)) [kind, parts] = ["", []];
  } else if (!state.active) {
    parts = [h("p", {}, "This is the router that stands by. Changes are made on the active one: "), h("a", { href: `${location.protocol}//${state.gateway}${location.pathname}` }, state.gateway)];
  }
  if (!parts.length && state.version !== version && document.querySelector("form[data-typed]"))
    parts = [h("p", {}, "The settings or their defaults have changed since you opened this page. What you typed here can’t be saved."), button("Show the new settings", () => { draw(); tell(); })];
  // rebuild only when it says something else, so that a screen reader is not told again every second and a button keeps its focus
  const what = JSON.stringify([kind, job.running, job.kind, job.refused, waiting?.id, waiting?.trying, silent > 1, state.active, parts.length]);
  const clock = bar.querySelector(".clock");
  if (what === shown && !(parts.length === 0 && bar.childElementCount)) { if (clock && waiting) clock.textContent = parts[0].querySelector(".clock")?.textContent ?? ""; return; }
  shown = what;
  bar.className = kind;
  bar.replaceChildren(...parts.filter(Boolean));
}
let dismissed = "";

document.addEventListener("changing", () => { state.job = { ...state.job, refused: [] }; poll(); });
document.addEventListener("signed-out", () => signIn("You were signed out."));
document.addEventListener("input", (event) => {
  const form = event.target.closest("main form.card");
  if (form && !("asks" in form.dataset)) form.setAttribute("data-typed", ""); // one that only asks something loses nothing
});
document.addEventListener("click", (event) => {
  const a = event.target.closest("a[href^='/']");
  if (!a || event.metaKey || event.ctrlKey || event.shiftKey || event.button) return;
  event.preventDefault();
  if (!matchMedia("(min-width: 50rem)").matches) document.getElementById("menu").open = false;
  if (a.pathname !== location.pathname) history.pushState(null, "", a.pathname);
  seen = null; // asked for, so it begins at the top, also if it is the same page
  draw().then(() => document.getElementById("main")?.focus());
});
addEventListener("popstate", draw);
matchMedia("(min-width: 50rem)").addEventListener("change", (e) => { const menu = document.getElementById("menu"); if (menu) menu.open = e.matches; });
begin();
