// Contrast of every text color, in light and dark (WCAG 2.2, 1.4.3 and 1.4.11), and that every page and problem has words.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import "./dom.mjs";
import { EFFECTS, GROUPS, LIST_PROBLEMS, PAGES, problemText } from "../routemox/web/static/words.js";

const folder = new URL("../routemox/web/static/", import.meta.url);
const css = readFileSync(new URL("app.css", folder), "utf8");
const colors = Object.fromEntries([...css.matchAll(/--([\w-]+): light-dark\((#\w{6}), (#\w{6})\)/g)].map(([, name, light, dark]) => [name, [light, dark]]));

function brightness(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(one, two) {
  const [low, high] = [brightness(one), brightness(two)].sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
}
const pairs = (least, list) => {
  for (const [front, back] of list) for (const mode of [0, 1]) {
    const found = contrast(colors[front][mode], colors[back][mode]);
    assert.ok(found >= least, `${front} on ${back}, ${mode ? "dark" : "light"}: ${found.toFixed(2)}`);
  }
};

test("text can be read in light and dark", () => {
  const text = ["text", "quiet", "accent", "good", "bad"].flatMap((c) => [[c, "card"], [c, "page"]]);
  pairs(4.5, [...text, ["on-accent", "accent"], ["warn", "card"], ["text", "warn-back"], ["text", "bad-back"]]);
});

test("controls and lines in graphs can be seen", () => {
  pairs(3, [["edge", "card"], ["accent", "card"], ["series-down", "card"], ["series-up", "card"], ["series-delay", "card"], ["series-loss", "card"], ["tin-voice", "card"], ["tin-video", "card"], ["tin-best", "card"], ["tin-bulk", "card"]]);
});

test("every page has a file, one sentence, and more", () => {
  assert.equal(readdirSync(new URL("pages/", folder)).length - 4, Object.keys(PAGES).length); // attackers.js, keys.js, list.js and wireguard.js are parts of others
  for (const page of Object.values(PAGES)) assert.ok(page.name && page.about && page.more.length);
});

test("every problem the router can find has words", () => {
  const python = readFileSync(new URL("../routemox/settings.py", import.meta.url), "utf8");
  const codes = new Set([...python.matchAll(/(?:self\.bad|Problem)\((?:[^()]|\([^()]*\))*?"([a-z0-9]+(?:-[a-z0-9]+)+|empty|missing|overlap|repeated|reserved|reversed)"/g)].map((m) => m[1]));
  assert.ok(codes.size > 25, String(codes.size));
  for (const code of codes) assert.notEqual(problemText({ code, detail: "1-2" }), code, code);
});

test("every group of the timeline has a name", () => {
  const python = readFileSync(new URL("../routemox/timeline.py", import.meta.url), "utf8");
  const groups = [...python.match(/^GROUPS = \{\n([^}]*)\}/m)[1].matchAll(/"([a-z]+)": \(/g)].map((m) => m[1]);
  assert.deepEqual(Object.keys(GROUPS), groups);
});

test("everything that a preview can say has words", () => {
  const python = readFileSync(new URL("../../effects.py", folder), "utf8");
  const codes = [...python.match(/^ORDER = \(\n([^]*?)^\)/m)[1].matchAll(/"([a-z0-9-]+)"/g)].map((m) => m[1]);
  assert.deepEqual(codes.sort(), Object.keys(EFFECTS).sort());
  for (const say of Object.values(EFFECTS)) assert.ok(say("x").length > 10);
});

test("every reason not to use a blacklist has words", () => {
  const python = ["blocklist", "download", "attackers"].map((f) => readFileSync(new URL(`../../${f}.py`, folder), "utf8")).join("\n");
  const codes = new Set([...python.matchAll(/(?:Useless\(|problem = |problems\["all"\] = |return )"([a-z-]+)"/g)].map((m) => m[1]));
  assert.deepEqual([...codes].sort(), Object.keys(LIST_PROBLEMS).sort());
});
