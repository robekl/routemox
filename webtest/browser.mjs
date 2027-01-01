// The example installation (tests/example.py) in a real Chrome without a window: for the layout, which dom.mjs does not have,
// and for the pictures in docs/images. CHROME names the program if it is somewhere else.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, ".."), WAIT_MS = 15000;
export const CHROME = [process.env.CHROME, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome"].find((path) => path && existsSync(path));

const freePort = () => new Promise((done) => { const server = createServer().listen(0, "127.0.0.1", () => { const { port } = server.address(); server.close(() => done(port)); }); });
const line = (stream, wanted) => new Promise((done, fail) => {
  let text = "";
  stream.on("data", (more) => { text += more; const found = text.match(wanted); if (found) done(found[1]); });
  stream.on("end", () => fail(new Error(`it ended before it was ready: ${text}`)));
});

export async function open() {
  if (!CHROME) throw new Error("needs Google Chrome");
  const folder = await mkdtemp(join(tmpdir(), "routemox-chrome-"));
  const example = spawn(join(ROOT, ".venv/bin/python"), ["-B", join(ROOT, "tests/example.py"), String(await freePort())], { stdio: ["ignore", "pipe", "inherit"] });
  const chrome = spawn(CHROME, ["--headless", "--remote-debugging-port=0", `--user-data-dir=${folder}`, "--no-first-run", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  for (const program of [example, chrome]) program.on("error", () => {}); // then its output ends, which says so
  // also when this program is stopped halfway
  const end = () => { for (const program of [example, chrome]) program.kill(); }, stop = () => process.exit(143);
  process.once("exit", end).once("SIGTERM", stop).once("SIGINT", stop);
  let socket = null;
  async function close() {
    process.off("exit", end).off("SIGTERM", stop).off("SIGINT", stop);
    socket?.close();
    example.stdout?.destroy();
    chrome.stderr?.destroy(); // Chrome may have started Google's updater, which would keep it open
    for (const program of [example, chrome]) {
      const gone = new Promise((done) => { program.on("exit", done); });
      if (program.exitCode === null && program.signalCode === null) { program.kill(); await gone; }
    }
    await rm(folder, { recursive: true, force: true, maxRetries: 5 });
  }
  try {
    const [said, browser] = await Promise.all([line(example.stdout, /^(\{.+\})$/m), line(chrome.stderr, /ws:\/\/([^/]+)\//)]);
    const { address, name, password } = JSON.parse(said);
    const tabs = await (await fetch(`http://${browser}/json`)).json();
    socket = new WebSocket(tabs.find((t) => t.type === "page").webSocketDebuggerUrl);
    await new Promise((done) => { socket.onopen = done; });
    const waiting = new Map();
    let last = 0;
    socket.onmessage = ({ data }) => { const { id, result, error } = JSON.parse(data); waiting.get(id)?.(error ?? result); waiting.delete(id); };
    socket.onclose = () => { for (const done of waiting.values()) done({ message: "Chrome has ended" }); };
    const tell = async (method, params = {}) => {
      if (socket.readyState !== WebSocket.OPEN) throw new Error("Chrome has ended");
      const answer = await new Promise((done) => { waiting.set(++last, done); socket.send(JSON.stringify({ id: last, method, params })); });
      if (answer.message) throw new Error(`${method}: ${answer.message}`);
      return answer;
    };
    // Runs a function in the page and returns what it returns
    async function run(work, ...given) {
      const { result, exceptionDetails: wrong } = await tell("Runtime.evaluate", { expression: `(${work})(...${JSON.stringify(given)})`, awaitPromise: true, returnByValue: true });
      if (wrong) throw new Error(wrong.exception?.description ?? wrong.text);
      return result.value;
    }
    async function until(work, ...given) {
      for (const end = Date.now() + WAIT_MS; Date.now() < end; await new Promise((done) => { setTimeout(done, 50); }))
        if (await run(work, ...given).catch(() => false)) return; // while a page loads, there is nothing to ask
      const there = await run(() => `${location.pathname}: ${document.body?.innerText.slice(0, 300)}`).catch(String);
      throw new Error(`waited in vain for ${JSON.stringify(given)}. There is ${there}`);
    }
    const look = async ({ width, height, scale = 1, scheme = "light" }) => {
      await tell("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
      await tell("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
    };
    const go = async (path, ready) => { await tell("Page.navigate", { url: `${address}/${path}` }); await until((wanted, found) => location.pathname === wanted && document.querySelector(found), `/${path}`, ready); };
    // The whole window, or the part of the page that clip names
    const shot = async (clip) => Buffer.from((await tell("Page.captureScreenshot", { format: "png", ...(clip && { clip, captureBeyondViewport: true }) })).data, "base64");
    await go("", "form");
    await run((given) => fetch("/api/sign-in", given).then(() => true), { method: "POST", headers: { "Content-Type": "application/json", "X-Routemox": "1" }, body: JSON.stringify({ name, password }) });
    return { look, go: (path) => go(path, ".page > *"), run, shot, close };
  } catch (error) {
    await close();
    throw error;
  }
}
