// The section "Advanced options", and what is said about a setting that differs from its default.
// Followed: Apple, Disclosure controls, Color, Buttons and Focus and selection; MDN, details, summary, button and blur
// (read in December 2026; what follows from them is in docs/page-guidelines.md).
import { place } from "./model.js";
import { button, h, id, readLines, wrong } from "./ui.js";

const CONTROLS = "input, select, textarea";

// What most people never need, closed at first. Once someone pressed the summary, the page remembers that until it is loaded
// again, for example after saving; all networks count as one. Opening by itself, for a mistake, does not count. The summary is plain text: in some browsers, a heading in it would not count as one. The first part is a setting.
const opened = new Set();
export function advanced(...parts) {
  const at = place(parts[0].dataset.where), keep = () => { opened[section.open ? "delete" : "add"](at); }; // it turns after this
  const section = h("details", { class: "advanced", open: opened.has(at) }, h("summary", { onclick: keep }, "Advanced options", h("span", { class: "count" })), h("div", {}, parts));
  return section;
}

// Open every closed section around something that needs attention.
export function reveal(node) {
  for (let around = node.closest("details"); around; around = around.parentElement?.closest("details")) around.open = true;
}

// One setting: a control, a group of switches (a list of names), or two numbers.
function setting(node) {
  const controls = [...node.querySelectorAll(CONTROLS)], [one] = controls;
  const options = (control) => [...control.querySelectorAll("option")];
  if (node.matches("fieldset") && one.type === "checkbox") {
    const label = (value) => controls.find((c) => c.value === value)?.closest("label").textContent ?? value;
    return { controls, read: () => controls.filter((c) => c.checked).map((c) => c.value), write: (names) => { for (const c of controls) c.checked = names.includes(c.value); }, say: (names) => names.map(label).join(", ") || "None" };
  }
  if (node.matches("fieldset")) return { controls, read: () => controls.map((c) => Number(c.value)), write: (all) => controls.forEach((c, i) => { c.value = String(all[i]); }), say: (all) => all.join(" to ") };
  if (one.matches("textarea")) return { controls, read: () => readLines(one), write: (names) => { one.value = names.join("\n"); }, say: (names) => names.join(", ") || "None" };
  if (one.type === "checkbox") return { controls, read: () => one.checked, write: (on) => { one.checked = on; }, say: (on) => (on ? "On" : "Off") };
  return { controls, read: () => one.value.trim(), write: (value) => { one.value = String(value); }, say: (value) => options(one).find((o) => o.value === String(value))?.textContent ?? String(value) };
}

const same = (one, two) => (Array.isArray(two) ? JSON.stringify(one) === JSON.stringify(two) : String(one) === String(two));

// Mark what differs from the default: everything advanced, and whatever has `data-usual`. Other switches and choices show by
// themselves what they are. The mark is a word, not a color; the button only fills in the form, so nothing has to be confirmed.
// Who may only look gets no button.
export function marks(root, defaults, admin = true) {
  const all = [];
  for (const node of root.querySelectorAll("[data-where]")) {
    const at = place(node.dataset.where), section = node.closest("details.advanced"), { none } = node.dataset;
    if (!(at in defaults || none) || !(section || "usual" in node.dataset) || !node.querySelector(CONTROLS)) continue; // no control: there is nothing to choose from yet
    const s = setting(node), [first] = s.controls, name = node.querySelector("legend, label").textContent, usual = at in defaults ? defaults[at] : "";
    const back = (event) => {
      wrong(node);
      s.write(usual);
      for (const kind of ["input", "change"]) first.dispatchEvent(new Event(kind, { bubbles: true }));
      // The button is gone now, and the focus with it. After a key it goes to the control, which also says its new value; after
      // a click or a touch to the setting around it, because a text field would open a phone's keyboard.
      if (event.detail) { node.tabIndex = -1; node.setAttribute("role", "group"); node.setAttribute("aria-label", name); }
      (event.detail ? node : first).focus();
    };
    const words = h("span", { id: id("usual") }, h("strong", {}, "Changed."), ` Default: ${none ?? s.say(usual)}`);
    const mark = h("p", { class: "usual", hidden: true }, words, " ", admin && button("Use default", back, { class: "plain", "aria-label": `Use default for ${name}` }));
    node.append(mark);
    const about = node.matches("fieldset") ? node : first; // several controls are one setting: said once, for all of them
    all.push({ section, about, mark, words, before: about.getAttribute("aria-describedby"), changed: () => !same(s.read(), usual) });
  }
  const look = () => {
    const counts = new Map();
    for (const { section, about, mark, words, before, changed } of all) {
      const now = changed();
      mark.hidden = !now;
      about.setAttribute("aria-describedby", [before, now && words.id].filter(Boolean).join(" ")); // even hidden text would be read out
      if (section) counts.set(section, (counts.get(section) ?? 0) + Number(now));
    }
    for (const [section, n] of counts) section.querySelector(".count").textContent = n ? ` (${n} changed)` : "";
  };
  // any control, because one may change another: the size of a network decides which ranges it has
  for (const control of root.querySelectorAll(CONTROLS)) for (const kind of ["input", "change"]) control.addEventListener(kind, look);
  look();
  return root;
}
