import { show } from "../chart.js";
import { advanced } from "../advanced.js";
import { FACTS } from "../facts.js";
import { SPANS, graph } from "../graph.js";
import { call } from "../server.js";
import { atSecond, check, field, h, input, select, table } from "../ui.js";
import { attackers } from "./attackers.js";
import { card, open } from "./list.js";

// The last word is the name of the value in a point, see metrics.py.
const GRAPHS = [["down", "Download", "rate", "down"], ["up", "Upload", "rate", "up"], ["delay", "Delay", "delay", "delay"], ["loss", "Loss", "loss", "loss"]];
// Only while the router shapes traffic.
const SHAPING = [["delay", "Queue delay, download", "delay", "down-wait"], ["delay", "Queue delay, upload", "delay", "up-wait"], ["loss", "Dropped packets, download", "drops", "down-drops"], ["loss", "Dropped packets, upload", "drops", "up-drops"]];
// The four queues of uploads in CAKE, the most urgent one first (tc-cake(8), diffserv4).
const TINS = [["voice", "Voice"], ["video", "Video"], ["best", "Best Effort"], ["bulk", "Bulk"]];
const BY_TIN = [["delay", "queue delay", "delay", "-wait"], ["loss", "dropped packets", "drops", "-drops"], ["up", "upload", "rate", ""]]
  .map(([look, what, kind, end]) => TINS.map(([tin, name]) => [look, `${name}, ${what}`, kind, `up-${tin}${end}`]));
const TOGETHER = [["delay", "Queue delay", "delay"], ["loss", "Dropped packets", "drops"], ["up", "Upload", "rate"]]; // the same three, with all tins in one graph
const VIEW = "routemox-tins"; // where this browser remembers the choice. It may refuse to, then the choice lasts until the page is left
const remembered = () => { try { return localStorage.getItem(VIEW); } catch { return null; } };
const remember = (view) => { try { localStorage.setItem(VIEW, view); } catch { /* see above */ } };
const valueOf = (point, [, , , name]) => point[1 + FACTS.traffic.indexOf(name)];
const LINES = { conservative: "Not sure (conservative)", docsis: "Cable modem (docsis)", ethernet: "Fiber or Ethernet (ethernet)" };
const [largest, smallest] = FACTS.ipv6_blocks, BLOCKS = Array.from({ length: (smallest - largest) / 4 + 1 }, (_, i) => largest + 4 * i); // providers give these sizes
const mbit = (kbit) => (kbit ? String(kbit / 1000) : "");

function kbit(control) {
  const n = Math.round(Number(control.value.replace(",", ".")) * 1000);
  return Number.isFinite(n) ? n : control.value; // the router says what is wrong with it
}

export async function internet(place, state) {
  const opened = await open(), [[name, wan]] = Object.entries(opened.settings.connections), { shaping } = wan, at = `connections.${name}`;
  const shown = shaping.enabled ? [...GRAPHS, ...SHAPING, ...BY_TIN.flat()] : GRAPHS, limits = shaping.enabled ? { down: shaping.download_kbit, up: shaping.upload_kbit } : {};
  const graphs = shown.map((g) => graph(g, limits[g[3]])), numbers = h("div", {}), admin = state.account.role === "admin";
  const span = select(Object.entries(SPANS).map(([k, [label]]) => [k, label]), "fine");
  const together = shaping.enabled ? TOGETHER.map((g) => graph(g, 0, TINS.map(([, tin]) => tin))) : [];
  const view = select([["separate", "Separate graphs"], ["together", "All tins in one graph"]], remembered() === "together" ? "together" : "separate");
  let data = { fine: [], coarse: [] }, timer = 0, gone = false;
  const draw = () => {
    const points = data[span.value];
    const highest = (group) => Math.max(0, ...points.flatMap((p) => group.map((g) => valueOf(p, g) ?? 0)));
    graphs.forEach((g, i) => g.set(points.map((p) => [p[0], valueOf(p, shown[i])]), span.value, highest(BY_TIN.find((group) => group.includes(shown[i])) ?? [])));
    together.forEach((g, i) => g.set(points.map((p) => [p[0], ...BY_TIN[i].map((one) => valueOf(p, one))]), span.value));
    if (all.open) numbers.replaceChildren(table("Measurements", ["Time", ...shown.map((g) => g[1])], [...points].reverse().map((p) => [atSecond(p[0] * 1000), ...shown.map((g) => show(g[2], valueOf(p, g)))]), "No data yet."));
  };
  const all = h("details", { class: "more", ontoggle: draw }, h("summary", {}, "Show as a table"), numbers);
  const load = async () => {
    try { data = (await call("traffic")).ok ?? data; } catch { /* the bar on top says so */ }
    if (gone) return;
    draw();
    timer = setTimeout(load, 6000);
  };
  span.addEventListener("change", draw);
  const on = check(shaping.enabled), down = input(mbit(shaping.download_kbit), { inputmode: "decimal" }), up = input(mbit(shaping.upload_kbit), { inputmode: "decimal" });
  const kind = select(FACTS.line_types.map((t) => [t, LINES[t] ?? t]), shaping.line);
  // the size in the file may be another one, written by hand
  const v6 = check(wan.ipv6.enabled), size = select([...new Set([...BLOCKS, wan.ipv6.ask_for_prefix])].sort((a, b) => a - b).map((b) => [b, `/${b}${b === smallest ? " (one network only)" : ""}`]), wan.ipv6.ask_for_prefix);
  const ping = check(wan.answer_ping), pingInside = check(wan.ipv6.ping_devices), sources = check(wan.drop_private_sources), mac = input(wan.mac, { class: "mono" });
  const way = select([["dhcp", "DHCP (usual)"], ["fixed", "Static address"]], wan.address ? "fixed" : "dhcp");
  const address = input(wan.address, { class: "mono", placeholder: "203.0.113.5/29" }), gateway = input(wan.gateway, { class: "mono", placeholder: "203.0.113.1" });
  const fixed = h("div", { class: "side" }, field("Address with prefix length", address, { where: `${at}.address`, help: "In CIDR notation, such as 203.0.113.5/29." }), field("Gateway", gateway, { where: `${at}.gateway` }));
  const choose = () => { fixed.hidden = way.value !== "fixed"; };
  way.addEventListener("input", choose);
  choose();
  const apart = h("div", { class: "side pairs small", "data-tins": "separate" }, graphs.slice(GRAPHS.length + SHAPING.length).map((g) => g.root));
  const joined = h("div", { class: "side pairs", "data-tins": "together" }, together.map((g) => g.root));
  const arrange = () => { apart.hidden = view.value === "together"; joined.hidden = !apart.hidden; };
  view.addEventListener("change", () => { remember(view.value); arrange(); });
  arrange();
  place.replaceChildren(...[h("div", { class: "head" }, h("h2", {}, "Traffic and quality"), h("label", {}, h("span", { class: "unseen" }, "Time shown"), span)),
    h("div", { class: "side pairs" }, graphs.slice(0, GRAPHS.length).map((g) => g.root)),
    shaping.enabled && [h("h2", {}, "CAKE queues"), h("p", { class: "quiet" }, "Queue delay is how long packets wait in CAKE on this router. During large transfers without CAKE, they would wait longer: uploads in the modem, downloads at your provider. A dropped packet tells its sender to slow down, which is normal during large transfers."),
      h("div", { class: "side pairs", "data-shaping": true }, graphs.slice(GRAPHS.length, GRAPHS.length + SHAPING.length).map((g) => g.root)),
      h("div", { class: "head" }, h("h2", {}, "CAKE tins of uploads"), h("label", {}, h("span", { class: "unseen" }, "How the tins are shown"), view)), h("p", { class: "quiet" }, "CAKE sorts uploads into four queues, called tins, by the DSCP mark of each packet (diffserv4). Voice: EF, VA and CS4 to CS7. Video: AF2x to AF4x, CS2, CS3 and DSCP 4. Bulk: CS1 and LE. Best Effort: everything else, also what has no mark. Each tin has priority up to its share of the upload speed: 25, 50, 6.25 and 100 percent. Downloads have only one tin. The separate graphs of one kind have the same scale."), apart, joined], all,
    card(opened, admin, "Traffic shaping (SQM)", "Traffic shaping", [
      field("Shape the WAN with CAKE", on, { where: `${at}.shaping.enabled`, help: "CAKE is a Linux queue discipline for smart queue management (SQM). It limits both directions to the speeds below, slightly less than the line can do. So packets wait in the router, and not in the modem or at your provider (bufferbloat). It divides the bandwidth fairly between devices. Uploads also get four priorities by DSCP (diffserv4)." }),
      field("Download, Mbit/s", down, { where: `${at}.shaping.download_kbit`, help: "About 90 to 95 percent of what a speed test shows when nothing else is running." }),
      field("Upload, Mbit/s", up, { where: `${at}.shaping.upload_kbit` }),
      advanced(field("Link layer overhead", kind, { where: `${at}.shaping.line`, help: "The overhead keyword of CAKE (tc-cake(8)): how much the line adds to each packet. “conservative” counts 48 bytes and ATM cells, more than is likely on any widely used line. That is safe, but gives away some speed." })),
    ], (s) => { s.connections[name].shaping = { enabled: on.checked, ...(down.value && { download_kbit: kbit(down) }), ...(up.value && { upload_kbit: kbit(up) }), line: kind.value }; }),
    card(opened, admin, "Connection", "Internet connection", [
      h("p", { class: "quiet" }, "Changes here interrupt internet access for a few seconds."),
      field("Public IPv4 address", way, { help: "Choose “Static address” only if your provider assigned you one." }), fixed,
      field("IPv6 with prefix delegation", v6, { where: `${at}.ipv6.enabled`, help: "The active router requests a prefix from your provider with DHCPv6 (DHCPv6-PD)." }),
      advanced(field("IPv6 prefix length to request", size, { where: `${at}.ipv6.ask_for_prefix`, help: "Each network needs a /64 of the delegated prefix. If your provider delegates less, only the first networks get IPv6." }),
      field("Answer ping from the internet", ping, { where: `${at}.answer_ping`, help: "Useful for monitoring from outside. Without it, the router does not react to strangers at all." }),
      field("Let ping over IPv6 from the internet reach devices", pingInside, { where: `${at}.ipv6.ping_devices`, help: "The firewall lets ICMPv6 echo requests through to networks that may use the internet, up to 10 new pings a second. RFC 4890 recommends that, because it helps to find faults. Others can then find out which addresses are in use." }),
      field("Drop private and reserved source addresses", sources, { where: `${at}.drop_private_sources`, help: "Drops new packets from the internet with a private or reserved source address, which are forged or misrouted. Turn it off if your provider needs to reach the router from private addresses, or if devices behind the provider’s own box use your port forwards." }),
      field("WAN MAC address", mac, { where: `${at}.mac`, help: "Both routers use it, so your provider sees one device. Many cable modems must be restarted after it changes." })),
    ], (s) => {
      const { address: _, gateway: __, ...rest } = s.connections[name], own = way.value === "fixed" ? { address: address.value.trim(), gateway: gateway.value.trim() } : {};
      s.connections[name] = { ...rest, ...own, mac: mac.value.trim(), ipv6: { ...rest.ipv6, enabled: v6.checked, ask_for_prefix: Number(size.value), ping_devices: pingInside.checked }, answer_ping: ping.checked, drop_private_sources: sources.checked };
    }), attackers(opened, admin)].flat(9).filter(Boolean));
  await load();
  return () => { gone = true; clearTimeout(timer); [...graphs, ...together].forEach((g) => g.stop()); };
}
