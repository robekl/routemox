// Takes the pictures of the web page in this folder: `make images`. They show the example installation, whose routers,
// devices and traffic are made up.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { open } from "../../webtest/browser.mjs";

const SHOTS = [["", "page-overview"], ["internet", "page-internet"]];
const browser = await open();
try {
  await browser.look({ width: 1100, height: 760, scale: 2 });
  for (const [path, file] of SHOTS) {
    await browser.go(path);
    await new Promise((done) => { setTimeout(done, 2500); }); // until the graphs are drawn
    await writeFile(join(import.meta.dirname, `${file}.png`), await browser.shot());
    console.log(`docs/images/${file}.png`);
  }
} finally {
  await browser.close();
}
