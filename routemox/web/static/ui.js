// Small helpers to build the page. Text always goes in as text, so nothing from a device or a setting can become markup.

export function h(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value === null || value === undefined || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name in node && typeof value !== "string") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

let count = 0;
export const id = (what) => `${what}-${(count += 1)}`;

// A short text next to one setting. A button and a popover, so touch, keyboard and screen readers get it too (MDN, popover).
export function info(about, words) {
  if (!words) return null;
  const target = id("info");
  return [
    h("button", { type: "button", class: "info", popovertarget: target, "aria-label": `About ${about}` }, h("span", { "aria-hidden": "true" }, "i")),
    h("div", { id: target, popover: "auto", class: "note" }, h("p", {}, words)),
  ];
}

// `none`: how to say that an optional setting is empty.
export function field(label, control, { where, help, after, none } = {}) {
  const own = control.matches("input, select, textarea") ? control : control.querySelector("input, select, textarea");
  own.id ||= id("field");
  const problem = h("p", { class: "problem", id: `${own.id}-problem`, hidden: true });
  own.setAttribute("aria-describedby", problem.id);
  const row = own.type === "checkbox"
    ? h("div", { class: "row" }, h("label", { class: "switch" }, control, h("span", {}, label)), info(label, help))
    : [h("div", { class: "row" }, h("label", { for: own.id }, label), info(label, help)), control];
  return h("div", { class: "field", "data-where": where, "data-none": none }, row, after, problem);
}

// One setting with several controls: a list of switches, or two numbers. What is said about it belongs to all of them.
export function group(label, where, parts, { help, usual = false } = {}) {
  const about = help && h("p", { class: "quiet", id: id("help") }, help), problem = h("p", { class: "problem", id: id("problem"), hidden: true });
  return h("fieldset", { "data-where": where, "data-usual": usual, "aria-describedby": [about?.id, problem.id].filter(Boolean).join(" ") }, h("legend", {}, label), about, parts, problem);
}

// Says next to a setting what is wrong with it, or no longer says so. `node`: made by `field` or `group`.
export function wrong(node, text = "") {
  const problem = [...node.children].find((c) => c.matches(".problem"));
  if (!problem) return;
  problem.textContent = text;
  problem.hidden = !text;
  for (const control of node.querySelectorAll("input, select, textarea")) {
    if (text) control.setAttribute("aria-invalid", "true");
    else control.removeAttribute("aria-invalid");
  }
}

// The value comes last, and as a property: Chrome shows no `value` attribute once a field for email addresses is `multiple`.
export function input(value, attributes = {}) {
  const control = h("input", { type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", ...attributes });
  control.value = String(value ?? "");
  return control;
}
// Several names, one in each line.
export function lines(names, attributes = {}) {
  const control = h("textarea", { rows: "3", inputmode: "url", autocapitalize: "off", spellcheck: "false", ...attributes });
  control.value = names.join("\n");
  return control;
}
export const readLines = (control) => control.value.split(/[\s,]+/).filter(Boolean);
export const readRows = (control) => control.value.split("\n").map((row) => row.trim()).filter(Boolean); // each may have spaces in it
export const check = (on, attributes = {}) => h("input", { type: "checkbox", role: "switch", ...attributes, checked: on });
export const select = (options, chosen, attributes = {}) =>
  h("select", attributes, options.map(([value, label]) => h("option", { value: String(value), selected: String(value) === String(chosen) }, label)));

export const button = (label, onclick, attributes = {}) => h("button", { type: "button", onclick, ...attributes }, label);

// Several actions behind one button (Apple, Pull-down buttons: three or more). They are ordinary buttons in a popover, so the
// keyboard and screen readers need nothing special. items: buttons, or false for one that does not apply
export function menu(label, about, items) {
  const target = id("menu"), list = h("div", { id: target, popover: "auto", class: "note menu" }, items);
  if (!list.childElementCount) return null;
  list.addEventListener("click", () => list.hidePopover?.());
  return [h("button", { type: "button", popovertarget: target, "aria-label": `${label}: ${about}` }, label), list];
}

// Until the router has answered, a second click asks for nothing.
export async function whileOff(control, work) {
  control.disabled = true;
  try { return await work(); } finally { control.disabled = false; }
}

export function table(caption, heads, rows, empty) {
  if (!rows.length) return h("p", { class: "quiet" }, empty);
  // On a phone, the rows are shown as cards, and then some browsers no longer tell a screen reader that this is a table (MDN, display)
  return h("div", { class: "scroll" }, h("table", { role: "table" },
    h("caption", { class: "unseen" }, caption),
    h("thead", { role: "rowgroup" }, h("tr", { role: "row" }, heads.map((t) => h("th", { scope: "col", role: "columnheader" }, t || h("span", { class: "unseen" }, "Actions"))))),
    h("tbody", { role: "rowgroup" }, rows.map((cells) => h("tr", { role: "row" }, cells.map((c, i) => h("td", { role: "cell", "data-head": heads[i] || null }, c)))))));
}

// A form in a dialog. `save` gets nothing and returns true to close it.
export function dialog(title, parts, save, { action = "Save", danger = false, keep = false, about = null } = {}) { // about: the id of the text that says what it is about
  const problems = h("div", { class: "problems", role: "alert" });
  const go = h("button", { type: "submit", class: danger ? "danger" : "main" }, action);
  const form = h("form", { novalidate: true }, h("h2", {}, title), problems, parts,
    h("div", { class: "buttons" }, !keep && button(action ? "Cancel" : "Close", () => box.close()), action && go)); // what is shown once has nothing to cancel
  const box = h("dialog", { "aria-label": title, "aria-describedby": about, "data-keep": keep, onclose: () => box.remove() }, form);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    problems.replaceChildren(); // what was wrong with the last try says nothing about this one
    if (await whileOff(go, () => save(form))) box.close();
  });
  document.body.append(box);
  box.showModal();
  return box;
}

// All but those with `keep`: they show something only once.
export const closeDialogs = () => { for (const box of document.querySelectorAll("dialog[open]")) if (!("keep" in box.dataset)) box.close(); };

// words: texts, or elements
export const ask = (title, words, action, danger) => new Promise((resolve) => {
  const about = id("about"); // read out with the title: the focus is on a button, below the text
  const box = dialog(title, h("div", { id: about }, words.map((w) => (typeof w === "string" ? h("p", {}, w) : w))), () => { resolve(true); return true; }, { action, danger, about });
  box.addEventListener("close", () => resolve(false));
});

const clock = (options) => new Intl.DateTimeFormat(undefined, options);
export const atTime = (ms) => clock({ dateStyle: "medium", timeStyle: "short" }).format(ms);
export const atMinute = (ms) => clock({ timeStyle: "short" }).format(ms);
export const atDay = (ms) => clock({ dateStyle: "full" }).format(ms);
export const atSecond = (ms, zone = false) => clock(zone ? { hour: "numeric", minute: "2-digit", second: "2-digit", timeZoneName: "short" } : { timeStyle: "medium" }).format(ms);

export function ago(ms, now = Date.now()) {
  const minutes = Math.round((now - ms) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  return minutes < 48 * 60 ? `${Math.round(minutes / 60)} h ago` : `${Math.round(minutes / 1440)} days ago`;
}
