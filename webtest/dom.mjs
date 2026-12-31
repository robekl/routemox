import { execFileSync } from "node:child_process";

// The program itself says what it sends to the page, so the tests have no copy of it either. It needs only Python.
const said = JSON.parse(execFileSync("python3", ["-B", "-c", "import json; from routemox.settings import DEFAULTS; from routemox.page_facts import FACTS; print(json.dumps([DEFAULTS, FACTS]))"], { cwd: new URL("..", import.meta.url), encoding: "utf8" }));
export const [defaults, facts] = said;

// Just enough of a browser to run the page in a test: elements, simple selectors, events and dialogs.
class Node extends EventTarget {
  constructor(tag) { super(); Object.assign(this, { tag, attributes: {}, children: [], parent: null, own: "", hidden: false, disabled: false, checked: false, open: false }); }
  // a menu has the value of its chosen option, or of its first one
  get value() { const all = this.tag === "select" && this.given === undefined ? this.querySelectorAll("option") : []; return this.given ?? (all.find((o) => "selected" in o.attributes) ?? all[0])?.value ?? ""; }
  set value(v) { this.given = v; }
  get dataset() {
    const now = Object.fromEntries(Object.entries(this.attributes).filter(([k]) => k.startsWith("data-")).map(([k, v]) => [k.slice(5), v]));
    return new Proxy(now, { set: (_, name, v) => { this.attributes[`data-${name}`] = String(v); return true; } });
  }
  get id() { return this.attributes.id ?? ""; }
  set id(v) { this.attributes.id = v; }
  set className(v) { this.attributes.class = v; }
  get textContent() { return this.own + this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.children = []; this.own = String(v); }
  get childElementCount() { return this.children.filter((c) => c.tag !== "#text").length; }
  get isConnected() { return this === document.body || Boolean(this.parent?.isConnected); }
  get validationMessage() { return this.invalid ?? ""; }
  setCustomValidity(v) { this.invalid = v; }
  get pathname() { return this.attributes.href ?? ""; }
  getAttribute(name) { return this.attributes[name] ?? null; }
  get type() { return this.attributes.type ?? ""; }
  get parentElement() { return this.parent; }
  setAttribute(name, v) { this.attributes[name] = String(v); if (name === "value" && !("multiple" in this.attributes)) this.value = String(v); } // Chrome ignores it then
  removeAttribute(name) { delete this.attributes[name]; }
  append(...nodes) { for (let n of nodes) { if (!(n instanceof Node)) { const t = new Node("#text"); t.own = String(n); n = t; } n.remove(); n.parent = this; this.children.push(n); } }
  replaceChildren(...nodes) { for (const c of this.children) c.parent = null; this.children = []; this.own = ""; this.append(...nodes); }
  replaceWith(node) { const { parent } = this; node.remove(); parent.children[parent.children.indexOf(this)] = node; node.parent = parent; this.parent = null; }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
  focus() { document.activeElement = this; }
  select() {}
  scrollIntoView() { document.lookedAt = this; }
  showModal() { this.open = true; this.attributes.open = ""; }
  close() { this.open = false; delete this.attributes.open; this.dispatchEvent(new Event("close")); }
  matches(selectors) { return selectors.split(",").some((s) => this.fits(s.trim().split(/\s+/))); }
  fits(parts) {
    const last = parts.at(-1), [, tag, rest] = last.match(/^([a-z][a-z0-9]*)?(.*)$/);
    const known = /\.([\w-]+)|\[([\w-]+)(?:(\^?=)'([^']*)')?\]/g;
    if (rest.replace(known, "")) throw new Error(`This pretend page does not know the selector ${last}`); // or a test could never fail
    if (tag && tag !== this.tag) return false;
    for (const [, name, attribute, how, wanted] of rest.matchAll(known)) {
      const found = name ? this.attributes.class : this.attributes[attribute];
      if (found === undefined || (name && !found.split(" ").includes(name)) || (how === "=" && found !== wanted) || (how === "^=" && !found.startsWith(wanted))) return false;
    }
    return parts.length === 1 || this.above().some((p) => p.fits(parts.slice(0, -1)));
  }
  above() { return this.parent ? [this.parent, ...this.parent.above()] : []; }
  closest(selectors) { return [this, ...this.above()].find((n) => n.matches(selectors)) ?? null; }
  querySelectorAll(selectors) { return this.children.flatMap((c) => [...(c.matches(selectors) ? [c] : []), ...c.querySelectorAll(selectors)]); }
  querySelector(selectors) { return this.querySelectorAll(selectors)[0] ?? null; }
}

const document = new Node("#document");
Object.assign(document, { body: new Node("body"), createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag), getElementById: (id) => document.body.querySelector(`[id='${id}']`) });
document.append(document.body);
const data = new Node("script");
data.id = "facts";
data.textContent = JSON.stringify(facts);
document.body.append(data);
const app = new Node("div");
app.id = "app";
document.body.append(app);
const local = { pathname: "/", protocol: "http:", hostname: "router", host: "router" };
Object.assign(globalThis, { document, ResizeObserver: class { observe() {} disconnect() {} }, location: local, history: { pushState() {} }, matchMedia: () => ({ matches: true, addEventListener() {} }), addEventListener() {} });

// The router: `answers` says what it answers to an action, and `asked` is what it was asked.
export const answers = {}, asked = [];
globalThis.fetch = async (url, { body }) => {
  const action = url.split("/").at(-1);
  const given = JSON.parse(body);
  asked.push([action, given]);
  const found = typeof answers[action] === "function" ? answers[action](given) : answers[action];
  if (typeof found === "number") return { ok: false, status: found };
  if (found === undefined) throw new Error("no answer");
  return { ok: true, status: 200, json: async () => structuredClone(found) };
};

export { Node, document };
export const settle = async () => { for (let i = 0; i < 20; i += 1) await new Promise((ok) => setImmediate(ok)); };
