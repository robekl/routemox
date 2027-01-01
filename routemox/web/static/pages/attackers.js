// Known attackers: which lists the firewall uses, and which device tried to reach one of them.
import { advanced } from "../advanced.js";
import { change } from "../server.js";
import { atTime, button, check, field, h, input, lines, readLines, table } from "../ui.js";
import { LIST_PROBLEMS } from "../words.js";
import { card, copy } from "./list.js";

// The makers ask for their names, and for the date and the copyright with the data.
const NAMES = { spamhaus: "Spamhaus DROP", dshield: "DShield", link: "Your own list" };

function listState(a, { lists, problems }) {
  const on = Object.keys(NAMES).filter((name) => a[name]);
  const said = on.map((name) => {
    const { count, at, notice } = lists[name] ?? {}, problem = problems[name];
    const has = count ? `${count.toLocaleString()} networks, from ${atTime(at * 1000)}.` : "Not downloaded yet.";
    return h("li", { "data-list": name, "data-loaded": count ? "yes" : "no" }, h("strong", {}, NAMES[name]), `: ${has}`, notice && ` ${notice}.`,
      problem && ` ${LIST_PROBLEMS[problem] ?? problem}${count ? " The last good one stays in use." : ""}`);
  });
  return [said.length > 0 && h("ul", { class: "quiet" }, said), problems.copy && h("p", { class: "quiet", "data-problem": problems.copy }, LIST_PROBLEMS[problems.copy] ?? problems.copy)];
}

export function attackers(opened, admin) {
  const a = opened.settings.attackers, { reached } = opened.attackers, where = (key) => ({ where: `attackers.${key}` });
  const spamhaus = check(a.spamhaus), dshield = check(a.dshield), link = input(a.link, { type: "url", placeholder: "https://example.com/list.txt" }), allow = lines(a.allow);
  const form = card(opened, admin, "Known attackers", "Known attackers", [
    field("Block Spamhaus DROP, in both directions", spamhaus, { ...where("spamhaus"), help: "DROP (Don’t Route Or Peer) is the Spamhaus Project’s list of networks that belong to criminals. They cannot open connections to your network, and your devices cannot open connections to them." }),
    field("Block DShield’s top 20, incoming only", dshield, { ...where("dshield"), help: "DShield, from the SANS Internet Storm Center, names the 20 networks that attacked most in the last three days. They cannot open connections to your network. Your devices can still reach them." }),
    listState(a, opened.attackers),
    advanced(field("Blocklist of your own (URL), incoming only", link, { ...where("link"), none: "none", help: "The address of a text file with one IP address or network per line, updated once a day. The networks in it cannot open connections to your network." }),
      field("Never block", allow, { ...where("allow"), help: "Addresses or networks, one per line. For these, the lists do not count." })),
  ], (s) => { s.attackers = { spamhaus: spamhaus.checked, dshield: dshield.checked, ...(link.value.trim() && { link: link.value.trim() }), allow: readLines(allow) }; });
  const permit = (to) => {
    const draft = copy(opened);
    draft.settings.attackers.allow = [...a.allow, to];
    return change(draft, `Known attackers: ${to} allowed`);
  };
  // A device that tries very many addresses leaves no place for all of them.
  const rest = (r) => (r.more ? `${r.more.toLocaleString()} more` : r.to.length ? "" : "Too many to remember");
  const rows = reached.flatMap((r) => [
    ...r.to.map((t) => [r.name || r.mac, h("span", { class: "mono" }, t.address), t.times.toLocaleString(), admin && button("Allow", () => permit(t.address), { "aria-label": `Allow ${t.address}` })]),
    ...(rest(r) ? [[r.name || r.mac, rest(r), "", ""]] : [])]);
  return [form, a.spamhaus && h("section", { class: "card", "data-reached": rows.length }, h("h2", {}, "Devices that tried to reach criminals"),
    h("p", { class: "quiet" }, "In the last 24 hours, as far as this router was active. Such a device may have malware: check it, and update or remove what you do not know."),
    table("Devices that tried to reach criminals", ["Device", "Tried to reach", "Packets", ""], rows, "None of your devices tried to reach one."))];
}
