// What only a real browser knows: where things are, and how large. On a phone and on a computer, on every page.
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CHROME, open } from "./browser.mjs";

const skip = !CHROME && !process.env.CI && "needs Google Chrome";
const SIZES = { phone: { width: 320, height: 568 }, computer: { width: 1280, height: 800 } };  // the narrowest that WCAG 2.2 asks for (1.4.10)
const TOUCH = 44; // px, as the design says

// These run in the page, and look at one part of it. This one opens each help note with its button at the top and at the bottom
async function notes(part) {
  const found = [], frame = () => new Promise((done) => { requestAnimationFrame(done); });
  for (const more of document.querySelectorAll(`${part} details`)) more.open = true;
  for (const other of document.querySelectorAll(`${part} form [hidden]:not(.problem)`)) other.hidden = false; // what another choice in a menu shows
  for (let same = 0, last = 0; same < 5; await frame()) { const now = document.body.scrollHeight; same = now === last ? same + 1 : 0; last = now; } // graphs come later
  for (const button of document.querySelectorAll(`${part} button[popovertarget]`)) for (const block of ["start", "end"]) {
    button.scrollIntoView({ block });
    button.click(); // reading its place below makes the browser work it out at once
    const note = document.getElementById(button.getAttribute("popovertarget")), { left, right, top, bottom, width, height } = note.getBoundingClientRect();
    found.push({ about: button.getAttribute("aria-label"), block, open: note.matches(":popover-open"), inside: width > 0 && left >= 0 && top >= 0 && right <= innerWidth && bottom <= innerHeight, narrow: note.matches(":not(.menu)") && height > width && width < innerWidth * 0.8 }); // a long text may be high, but then it uses the width
    note.hidePopover();
  }
  return found;
}
const flat = (part, least) => [...document.querySelectorAll(`${part} :is(select, textarea, input:not([type=checkbox], [type=file]))`)]
  .filter((c) => c.checkVisibility() && c.getBoundingClientRect().height < least).map((c) => c.outerHTML.slice(0, 80));

// What sticks out of the window or of the part
const wide = (part) => [document.documentElement, ...document.querySelectorAll(part)].filter((n) => n.scrollWidth > n.clientWidth).flatMap((n) => {
  const { left } = n.getBoundingClientRect(), end = left + n.clientLeft + n.clientWidth;
  return [n.tagName, ...[...n.querySelectorAll("*")].filter((c) => c.getBoundingClientRect().right > end + 0.5).map((c) => c.outerHTML.slice(0, 120))];
});
const bare = (part) => [...document.querySelectorAll(`${part} select`)].some((s) => getComputedStyle(s).backgroundImage === "none");
const broken = (part) => [...document.querySelectorAll(`${part} .tag`)].filter((t) => t.getClientRects().length > 1).map((t) => t.textContent);
// The prominent button of each card, and the first button of each table row: they add or change something. Says whether a dialog came
const press = (index) => { const all = [...document.querySelectorAll(".page .head button.main, .page td .buttons button:first-child:not([popovertarget]), .page [data-block], .page [data-by-mac]")]; all[index]?.click(); return [index < all.length, Boolean(document.querySelector("dialog[open]"))]; };

// Somebody who controls the computer by voice says what they see (WCAG 2.2, 2.5.3)
const unnamed = (part) => [...document.querySelectorAll(`${part} button[aria-label]`)].filter((b) => b.innerText.trim().length > 1 && !b.getAttribute("aria-label").toLowerCase().includes(b.innerText.trim().toLowerCase())).map((b) => [b.innerText, b.getAttribute("aria-label")]);

async function fits(browser, part, where) {
  const all = await browser.run(notes, part);
  assert.deepEqual(all.filter((n) => !n.open || !n.inside || n.narrow), [], `${where}: help notes`);
  assert.deepEqual(await browser.run(wide, part), [], `${where}: too wide`);
  assert.deepEqual(await browser.run(flat, part, TOUCH), [], `${where}: fields`);
  assert.equal(await browser.run(bare, part), false, `${where}: menus without an arrow`);
  assert.deepEqual(await browser.run(broken, part), [], `${where}: broken tags`);
  assert.deepEqual(await browser.run(unnamed, part), [], `${where}: names that differ from what is seen`);
  return all.length;
}

test("the skip link goes to the content and leaves what was typed", { skip }, async (t) => {
  const browser = await open();
  t.after(browser.close);
  await browser.look(SIZES.computer);
  await browser.go("devices");
  const found = await browser.run(async () => {
    const before = document.querySelector(".page input[type=search]");
    before.value = "typed";
    document.querySelector("a.skip").click();
    await new Promise((done) => { setTimeout(done, 500); });
    return [document.activeElement.id, document.querySelector(".page input[type=search]") === before, before.value];
  });
  assert.deepEqual(found, ["main", true, "typed"]);
});

test("on a small phone, the bar covers nothing that has the focus, and a page drawn again stays where it was", { skip }, async (t) => {
  const browser = await open();
  t.after(browser.close);
  await browser.look(SIZES.phone);
  await browser.go("services");
  const [covered, seen, places] = await browser.run(async () => {
    const bar = document.getElementById("bar"), wait = (ms) => new Promise((done) => { setTimeout(done, ms); });
    bar.replaceChildren(...[1, 2, 3].map(() => Object.assign(document.createElement("p"), { textContent: "Does everything still work? Change 7 by somebody is in use." })));
    await wait(100);
    const all = [...document.querySelectorAll(".page :is(input, select, textarea, button)")].filter((c) => c.checkVisibility()), found = [];
    for (const c of all.reverse()) { c.focus(); if (c.getBoundingClientRect().bottom <= bar.getBoundingClientRect().bottom) found.push(c.outerHTML.slice(0, 80)); }
    document.activeElement.blur();
    scrollTo(0, 600);
    const before = scrollY;
    dispatchEvent(new PopStateEvent("popstate")); // draws the same page again
    await wait(800);
    const places = [before, scrollY];
    document.querySelector(`nav a[href="${location.pathname}"]`).click(); // but who asks for it wants its beginning
    await wait(800);
    return [found, all.length, [...places, scrollY]];
  });
  assert.deepEqual(covered, []);
  assert.ok(seen > 20, `${seen}`);
  assert.ok(places[0] > 300 && Math.abs(places[0] - places[1]) < 5 && places[2] < 100, `${places}`);
});

// Each size has a browser and an example installation of its own, at the same time
describe("layout", { concurrency: true }, () => { for (const [name, size] of Object.entries(SIZES)) test(`every page fits on a ${name}`, { skip }, async (t) => {
  const browser = await open();
  t.after(browser.close);
  await browser.look(size);
  let seen = 0, dialogs = 0;
  await browser.go("");
  for (const path of await browser.run(() => [...document.querySelectorAll("nav li a")].map((a) => a.pathname.slice(1)))) {
    await browser.go(path);
    seen += await fits(browser, ".page", `/${path}`);
    for (let i = 0; ; i += 1) {
      const [there, came] = await browser.run(press, i);
      if (!there) break;
      if (!came) continue;
      dialogs += 1;
      seen += await fits(browser, "dialog", `/${path}, dialog ${i}`);
      await browser.run(() => document.querySelector("dialog").close());
    }
  }
  assert.ok(seen > 30 && dialogs > 8, `${seen} notes, ${dialogs} dialogs`);
}); });
