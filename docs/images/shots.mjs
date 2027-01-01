// Takes the pictures of the web page in this folder: `make images`. They show the example installation, whose routers,
// devices and traffic are made up.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { open } from "../../webtest/browser.mjs";

// The last one shows only a part of its page, which its function prepares and measures
const SHOTS = [["", "page-overview"], ["internet", "page-internet"], ["internet", "page-cake-tins", showTins]];

function showTins() {
  const choice = [...document.querySelectorAll("select")].find((one) => [...one.options].some((option) => option.value === "together"));
  choice.value = "together";
  choice.dispatchEvent(new Event("change", { bubbles: true }));
  const head = choice.closest(".head").getBoundingClientRect(), graphs = document.querySelector("[data-tins=together]").getBoundingClientRect(), edge = 14;
  return { x: head.left + scrollX - edge, y: head.top + scrollY - edge, width: head.width + 2 * edge, height: graphs.bottom - head.top + 2 * edge, scale: 1 };
}
const browser = await open();
try {
  await browser.look({ width: 1100, height: 760, scale: 2 });
  for (const [path, file, part] of SHOTS) {
    await browser.go(path);
    const clip = part && await browser.run(part);
    await new Promise((done) => { setTimeout(done, 2500); }); // until the graphs are drawn
    await writeFile(join(import.meta.dirname, `${file}.png`), await browser.shot(clip));
    console.log(`docs/images/${file}.png`);
  }
} finally {
  await browser.close();
}
