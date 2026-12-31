// A list of things in the settings, each edited in its own dialog. One thing changed is one change in the history.
import { addPreview, preview } from "../preview.js";
import { change, open } from "../server.js";
import { marks } from "../advanced.js";
import { blank } from "../model.js";
import { ask, button, dialog, h, table, whileOff } from "../ui.js";

export const copy = (opened) => ({ ...opened, settings: structuredClone(opened.settings) });

// what: {title, one, kind, at: its place in the settings, empty, heads, cells(item), get(settings) -> list, form(settings, item, index) -> {parts, read()}}
export function list(opened, admin, what) {
  const items = what.get(opened.settings);
  const edit = (index) => {
    const fresh = index === items.length, before = fresh ? blank(opened.defaults, `${what.at}[].`) : items[index];
    const { parts, read } = what.form(opened.settings, structuredClone(before), index);
    const drawn = () => {
      const draft = copy(opened), item = read(); // a new copy for each try, without what a refused one did
      if (!fresh && item.name !== before.name) what.renamed?.(draft.settings, before.name, item.name);
      what.get(draft.settings)[index] = item;
      return [draft, `${what.kind}: ${item.name} ${fresh ? "added" : "changed"}`];
    };
    const box = dialog(fresh ? `Add ${what.one}` : `Change ${before.name}`, parts, (form) => change(...drawn(), form));
    addPreview(box, opened.defaults, () => ["change", { settings: drawn()[0].settings, version: opened.version }]);
    marks(box, opened.defaults);
  };
  const remove = async (index) => {
    const draft = copy(opened), [gone] = what.get(draft.settings).splice(index, 1);
    what.removed?.(draft.settings, gone.name);
    if (await ask(`Remove ${gone.name}?`, what.warning ? [what.warning] : [], "Remove", true)) await change(draft, `${what.kind}: ${gone.name} removed`);
  };
  const rows = items.map((item, i) => [...what.cells(item), admin && h("div", { class: "buttons" },
    button("Change", () => edit(i), { "aria-label": `Change ${item.name}` }), button("Remove", () => remove(i), { "aria-label": `Remove ${item.name}` }))]);
  return h("section", { class: "card" }, h("div", { class: "head" }, h("h2", {}, what.title), admin && button(`Add ${what.one}`, () => edit(items.length), { class: "main" })),
    what.about && h("p", { class: "quiet" }, what.about), table(what.title, [...what.heads, ""], rows, what.empty));
}

// A card with a form of its own. `read(settings)` puts what was entered into the settings.
export function card(opened, admin, title, label, parts, read, more = () => ({})) {
  const go = h("button", { type: "submit", class: "main" }, "Save");
  const form = h("form", { class: "card", novalidate: true }, h("h2", {}, title), h("div", { class: "problems", role: "alert" }),
    h("fieldset", { disabled: !admin }, parts));
  const entered = () => { const draft = copy(opened); read(draft.settings); return ["change", { settings: draft.settings, version: opened.version, ...more() }]; };
  if (admin) form.append(h("div", { class: "buttons" }, go, preview(form, opened.defaults, entered)));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const draft = copy(opened);
    read(draft.settings);
    if (await whileOff(go, () => change(draft, label, form, more()))) form.removeAttribute("data-typed");
  });
  return marks(form, opened.defaults, admin);
}

export { open };
