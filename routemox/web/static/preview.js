// What a change did, or would do.
import { problemText, EFFECTS } from "./words.js";
import { request, showProblems } from "./server.js";
import { dialog, h } from "./ui.js";

const value = (v) => (typeof v === "object" ? JSON.stringify(v, null, 1).replace(/\n\s*/g, " ") : String(v));
// What counts without the setting, or undefined. `where` names a network or a connection, the table of defaults has a * there.
const usual = (where, defaults = {}) => defaults[where.map((part, i) => (i === 1 && ["networks", "connections"].includes(where[0]) ? "*" : part)).join(".")];
const line = ({ where, before, after }, defaults) => {
  const other = usual(where, defaults), [was, is] = [before, after].map((v) => (v !== null ? value(v) : other === undefined ? null : `${value(other)} (default)`));
  return h("li", {}, h("b", {}, where.join(" › ")), was === null ? " added: " : is === null ? " removed: " : ": ",
    was !== null && h("del", {}, was), was !== null && is !== null && " → ", is !== null && h("ins", {}, is));
};

export const changed = (lines, defaults) => h("ul", { class: "changes" }, lines.map((one) => line(one, defaults)));

// What the router says about a change that is not made. Null if it said something else, which is then shown.
export async function look(action, given, form) {
  const answer = await request(action, { ...given, preview: true });
  if (!answer) return null;
  if (answer.ok) return answer.ok;
  const lines = answer.refused?.map((r) => ({ text: r.text })) ?? answer.problems.map((p) => ({ where: p.where, text: problemText(p) }));
  if (form) showProblems(form, lines);
  else dialog("Preview", lines.map((l) => h("p", { class: "problem" }, l.text)), null, { action: "" });
  return null;
}

// The preview itself, for a dialog
export function shown({ changes, effects, refused }, defaults, more = "") {
  return h("div", { class: "preview" },
    refused.length > 0 && h("div", { "data-refused": refused.length }, h("p", { class: "problem" }, "This is not possible now, or only with a second question:"), h("ul", { class: "changes" }, refused.map((r) => h("li", {}, r.text)))),
    h("h3", {}, "Settings"), changes.length ? changed(changes, defaults) : h("p", { class: "quiet" }, "No setting changes. A password or a certificate may."),
    h("h3", {}, "What you may notice"), effects.length ? h("ul", { class: "changes", "data-effects": effects.map((e) => e.code).join(" ") }, effects.map((e) => h("li", {}, EFFECTS[e.code]?.(e.about) ?? e.code))) : h("p", { class: "quiet" }, "No service restarts. What you change takes effect at once."),
    more && h("p", { class: "quiet" }, more),
    h("p", { class: "quiet" }, "This is a preview, and nothing was changed. Whether every service accepts the new settings shows only when they are tried."));
}

// Adds the button to a dialog, before the one that saves. `read`: see below
export function addPreview(box, defaults, read) {
  const form = box.querySelector("form"), go = [...form.querySelectorAll("button[type='submit']")].at(-1);
  go.parentElement.append(preview(form, defaults, () => read(form)), go);
}

// The button beside "Save". `read`: what "Save" would send, as [action, given], or null if the form already says what is wrong
export function preview(form, defaults, read) {
  const pressed = h("button", { type: "button", "data-preview": true, onclick: async () => {
    pressed.disabled = true;
    try {
      showProblems(form, []);
      const wanted = read(), found = wanted && await look(...wanted, form);
      if (found) dialog("Preview", [shown(found, defaults)], null, { action: "" });
    } finally { pressed.disabled = false; }
  } }, "Preview");
  return pressed;
}
