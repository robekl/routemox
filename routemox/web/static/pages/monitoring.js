// What other machines get from the routers: their logs, and numbers for whoever has a key. And what the firewall blocked.
// Followed: Apple, Alerts, Writing (empty states), Toggles, Feedback; MDN, status role (docs/page-guidelines.md).
import { proven, request } from "../server.js";
import { advanced } from "../advanced.js";
import { ago, ask, atTime, button, check, dialog, field, group, h, input, lines, readLines, select, table, whileOff } from "../ui.js";
import { problemText } from "../words.js";
import { card, open } from "./list.js";

const LEVELS = [["error", "Errors"], ["warning", "Warnings and above"], ["notice", "Notices and above"], ["info", "Everything except debugging"], ["debug", "Everything"]];

// Each router sends its own journal, so each has a state of its own. It changes while the page is open.
const sending = (routers, pair) => h("ul", { "data-sending": true }, Object.entries(routers).map(([name, r]) => {
  const s = r.sending, who = pair ? `Router ${name.toUpperCase()}` : "The router", problem = (r.answers && s?.problem) || null;
  const what = !r.answers ? "does not answer." : !s || (!s.problem && !s.since) ? "is connecting." : problem ? `has not been sending since ${atTime(s.since * 1000)}.` : s.sent ? `is sending. Last message: ${ago(s.sent * 1000)}.` : "is connected. There was nothing to send yet.";
  return h("li", { "data-router": name, "data-problem": problem, class: problem && "problem" }, `${who} ${what}`, problem && [` ${s.text}`, s.said && h("span", { class: "quiet" }, ` It said: ${s.said}`)]);
}));

function logs(opened, admin, first) {
  const { logs: now } = opened.settings, on = check(now.enabled), server = input(now.server, { inputmode: "url", placeholder: "logs.home.arpa" }), port = input(now.port, { inputmode: "numeric" });
  const whole = () => (/^\d+$/.test(port.value.trim()) ? Number(port.value) : port.value.trim());
  const protocol = select([["tls", "TCP with TLS"], ["tcp", "TCP, not encrypted"]], now.protocol), framing = select([["length", "Its length before it (RFC 5425)"], ["line", "A line feed after it"]], now.framing);
  const least = select(LEVELS, now.least), leave = lines(now.leave_out, { inputmode: "text", placeholder: "kea-dhcp4" }), found = h("div", { role: "status" });
  // What somebody compared, and for which server. What a server shows is kept apart until somebody says that it is right.
  const here = () => `${server.value.trim()} ${whole()}`;
  let used = { certificate: now.certificate, print: opened.logs_certificate, at: here() }, shows = null, problem = null;
  const print = (text) => h("code", { class: "mono long", "data-fingerprint": text }, text), known = () => used.certificate && used.at === here();
  let drawn = null; // screen readers read out what is put there, so only what is new
  const draw = () => { const now = JSON.stringify([known(), used.print, shows, problem]); if (now !== drawn) { drawn = now; fill(); } };
  // A choice is something entered: the page is not drawn anew meanwhile. Its button is gone, so the focus goes to the next one.
  const chosen = () => { draw(); look.dispatchEvent(new Event("input", { bubbles: true })); look.focus(); };
  const fill = () => found.replaceChildren(...[
    known() ? h("p", { "data-used": true }, "Only this certificate is accepted, or one for the right name that was signed with it. Fingerprint (SHA-256): ", print(used.print))
      : h("p", { class: "quiet", "data-system": true }, "A certificate is accepted if a public certificate authority signed it for the server’s name."),
    known() && admin && h("div", { class: "buttons" }, button("Accept what the system trusts instead", () => { used = {}; chosen(); }, { "data-forget": true })),
    shows?.trusted && h("p", { "data-trusted": true }, "A public certificate authority signed the certificate of this server for this name. Nothing has to be compared."),
    shows && !shows.trusted && h("div", { "data-shows": true }, h("p", {}, "The server shows a certificate with this fingerprint (SHA-256): ", print(shows.fingerprint)),
      h("p", { class: "quiet" }, `It is for ${shows.names.join(", ") || "no name"} and valid until ${atTime(shows.until * 1000)}. Compare the fingerprint with the one on the server, for example with “openssl x509 -noout -fingerprint -sha256 -in FILE” there.`),
      h("div", { class: "buttons" }, button("It is the same: use it", () => { used = { certificate: shows.certificate, print: shows.fingerprint, at: here() }; shows = null; chosen(); }, { "data-use": true }))), problem && h("p", { class: "problem" }, problem)].filter(Boolean));
  const show = async () => {
    const asked = here(), answer = await whileOff(look, () => request("logs-host", { server: server.value.trim(), port: whole() }));
    if (!answer || asked !== here()) return; // another server was entered meanwhile
    shows = answer.ok ?? null;
    if (shows?.trusted) used = {};
    else if (shows && known() && shows.certificate === used.certificate) shows = null; // it is the one in use
    problem = answer.ok ? null : answer.problems ? problemText(answer.problems[0]) : answer.refused[0].text;
    draw();
  };
  const look = button("Show its certificate", show, { "data-look": true });
  for (const one of [server, port]) one.addEventListener("input", () => { shows = problem = null; draw(); });
  draw();
  const secure = h("div", { "data-secure": true }, group("Certificate of the server", "logs.certificate", found), admin && h("div", { class: "buttons" }, look));
  const update = () => { secure.hidden = protocol.value !== "tls"; };
  protocol.addEventListener("change", update);
  update();
  const state = h("div", { role: "status" }), tell = ({ routers }) => {
    const list = sending(routers, Object.keys(routers).length > 1);
    if (list.textContent !== state.textContent) state.replaceChildren(list); // or a screen reader reads it out every few seconds
  };
  tell(first);
  const node = card(opened, admin, "Logs to a syslog server", "Syslog server", [
    field("Send the systemd journal to a syslog server", on, { where: "logs.enabled", help: "Each router sends its own, in the format of RFC 5424. The messages have MAC addresses, IP addresses and names of your devices, and sign-ins over SSH. While the server is away, the journal keeps them and the routers send them later." }),
    field("Server", server, { where: "logs.server", none: "None", help: "Its name or address. Graylog, Grafana Alloy for Loki, rsyslog, syslog-ng and many NAS devices can receive this." }), secure,
    advanced(field("Port", port, { where: "logs.port", help: "6514 is usual with TLS, and 514 without." }), field("Protocol", protocol, { where: "logs.protocol", help: "Without TLS, others on the way can read and change the messages. So the server must then be an IP address in one of your networks." }),
      field("Lowest level", least, { where: "logs.least" }), field("Leave out these programs", leave, { where: "logs.leave_out", help: "One name in each line, as the journal shows it before the colon, such as kea-dhcp4." }),
      field("Separate messages by", framing, { where: "logs.framing", help: "Most servers recognize both. Change it if the messages arrive joined together or with a number in front." })),
    now.enabled && state,
  ], (s) => {
    s.logs = { enabled: on.checked, port: whole(), protocol: protocol.value, least: least.value, leave_out: readLines(leave), framing: framing.value, ...(server.value.trim() && { server: server.value.trim() }), ...(known() && protocol.value === "tls" && { certificate: used.certificate }) };
  });
  return { node, tell };
}

// ---- the firewall log

const where = (place, address, port) => h("span", {}, place === "internet" ? "Internet" : place === "router" ? "The router" : place, address && h("span", { class: "mono" }, ` ${address}${port == null ? "" : `, port ${port}`}`));

export function firewallLog(opened, admin) {
  const { firewall_log: now } = opened.settings, on = check(now.enabled), internet = check(now.internet), place = h("div", { role: "status", "data-attempts": true });
  const more = field("Write down attempts from the internet too", internet, { where: "firewall_log.internet", help: "There are many at every public address, and they say little. Without this, they are only counted." });
  const update = () => { more.hidden = !on.checked; };
  on.addEventListener("change", update);
  update();
  const draw = async () => {
    const answer = (await request("attempts"))?.ok;
    if (!answer) { place.replaceChildren(h("p", { class: "problem" }, "The router did not say what was blocked. Open this page again.")); return; }
    const routers = Object.entries(answer.routers), who = (name) => (routers.length > 1 ? `Router ${name.toUpperCase()}` : "The router");
    const late = routers.filter(([name]) => answer.since[name] * 1000 > Date.now() - 86_340_000); // less than a day ago
    place.replaceChildren(...routers.filter(([, writing]) => !writing).map(([name]) => h("p", { class: "quiet", "data-silent": name }, `${who(name)} has not reported yet.`)),
      table("What devices tried in the last day", ["Device", "To", "Why it was blocked", "Packets", "Last"], answer.attempts.map((a) => [a.name || a.mac || where(a.from, a.source), where(a.to, a.destination, a.port), a.text, String(a.packets), ago(a.last * 1000)]), "Nothing that a device tried was blocked."),
      h("p", { "data-internet": answer.internet }, `From the internet, ${answer.internet.toLocaleString("en-US")} packets were blocked in the last day.`),
      ...late.map(([name]) => h("p", { class: "quiet", "data-since": name }, `${who(name)} remembers this only since its last start: ${atTime(answer.since[name] * 1000)}.`)));
  };
  if (now.enabled) draw();
  return card(opened, admin, "Firewall log", "Firewall log", [
    field("Write down what the firewall blocks", on, { where: "firewall_log.enabled", help: "Each blocked attempt of a device goes to the router’s log, with the reason. The syslog server gets it too, if there is one." }), more, now.enabled && place,
  ], (s) => { s.firewall_log = { enabled: on.checked, internet: internet.checked }; });
}

// ---- keys. Like accounts, they take effect at once and are not in the history

const ADDRESSES = [["/metrics", "for Prometheus"], ["/api/v1/status", "JSON: health and traffic"], ["/api/v1/devices", "JSON: devices"], ["/api/v1/connection", "JSON: which device has a connection"]];
const READS = { status: "State, traffic", devices: "devices", connections: "connections" };

export function keys() {
  const place = h("div", { role: "status" }), https = location.protocol === "https:";
  const told = async (answer, form) => {
    const text = answer?.refused?.[0].text;
    if (text && form) form.querySelector(".problems").textContent = text;
    else if (text) await ask("That was not possible", [text], "OK");
    return Boolean(answer) && !text;
  };
  const once = (name, key) => dialog("The new key", [h("p", {}, `Enter this key in ${name}. It is shown only now.`), h("p", { class: "secret mono", "data-key": true }, key)], () => true, { action: "I have saved it", keep: true });
  const add = () => {
    const name = input("", { autocapitalize: "sentences", placeholder: "Prometheus" }), devices = check(false), connections = check(false);
    dialog("Add a key", [field("Name", name), h("p", { class: "quiet" }, "The key can read the state of the routers, the traffic, and how many devices are in each network."),
      field("May read the list of devices too", devices, { help: "Names, MAC addresses, IPv4 and IPv6 addresses, and when each was last used. Home Assistant needs this to see who is at home." }),
      field("May look up connections too", connections, { help: "For a sensor at the WAN, such as Suricata: which device is behind a port of the public address, with its name and MAC address." })], async (form) => {
      const wanted = name.value.trim(), done = await proven("key-new", { name: wanted, devices: devices.checked, connections: connections.checked });
      if (!(await told(done, form))) return false;
      once(wanted, done.ok);
      draw();
      return true;
    }, { action: "Add" });
  };
  const remove = async (name) => {
    if (!(await ask(`Remove the key “${name}”?`, ["Whatever uses it can read nothing more, from now on."], "Remove", true))) return;
    await told(await request("key-remove", { name }));
    draw();
  };
  const draw = async () => {
    const all = (await request("keys"))?.ok;
    if (!all) { place.replaceChildren(h("p", { class: "problem" }, "The router did not say which keys there are. Open this page again.")); return; }
    place.replaceChildren(table("Keys for monitoring", ["Name", "May read", "Made by", "Last used", ""], all.map((k) => [k.name, k.reads.map((part) => READS[part] ?? part).join(", "), k.by,
      k.used ? ago(k.used * 1000) : "Never", button("Remove", () => remove(k.name), { "aria-label": `Remove the key ${k.name}`, "data-remove-key": k.name })]), "There is no key yet, so nothing can be read."));
  };
  draw();
  return h("section", { class: "card", "data-monitoring": true }, h("div", { class: "head" }, h("h2", {}, "Keys for Prometheus, Home Assistant and scripts"), https && button("Add a key", add, { class: "main", "data-add-key": true })),
    h("p", { class: "quiet" }, "A program with a key can read these addresses over HTTPS, and change nothing. It sends the header “Authorization: Bearer KEY”."),
    h("ul", {}, ADDRESSES.map(([path, what]) => h("li", {}, h("code", { class: "long" }, `https://${location.host}${path}`), ` ${what}`))),
    !https && h("p", { "data-needs-https": true }, "Open this page with https:// to add a key."), place);
}

export async function monitoring(place, state) {
  const admin = state.account.role === "admin", opened = await open();
  const { node, tell } = logs(opened, admin, state), listen = (event) => tell(event.detail);
  place.replaceChildren(node, firewallLog(opened, admin), ...(admin ? [keys()] : []));
  document.addEventListener("state", listen);
  return () => document.removeEventListener("state", listen);
}
