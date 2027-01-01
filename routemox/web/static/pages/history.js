import { FACTS } from "../facts.js";
import { addPreview, changed, shown } from "../preview.js";
import { act, call, request } from "../server.js";
import { advanced } from "../advanced.js";
import { ask, ago, atTime, button, check, dialog, field, group, h, input, whileOff } from "../ui.js";
import { problemText } from "../words.js";
import { card, open } from "./list.js";

function changes(e) {
  const inside = h("div", {}, "…");
  let asked = false;
  return h("details", { ontoggle: async (event) => {
    if (!event.target.open || asked) return;
    asked = true;
    const answer = await request("show", { number: e.id });
    if (!answer) return;
    asked = Boolean(answer.ok); // opening it again asks again
    inside.replaceChildren(answer.ok?.length ? changed(answer.ok) : h("p", { class: "quiet" }, answer.refused?.[0].text ?? "Only a password or certificate changed."));
  } }, h("summary", {}, "What changed"), inside);
}

// A copy on another machine after each change. The key of that machine is asked for, compared by a person, and then saved.
function offsite(opened, admin, active) {
  const { backup } = opened.settings, state = opened.backup ?? {}, on = check(backup.enabled);
  const host = input(backup.host, { inputmode: "url", placeholder: "nas.home.arpa" }), user = input(backup.user, { placeholder: "routemox" });
  const port = input(backup.port, { inputmode: "numeric" }), folder = input(backup.folder, { class: "mono" }), whole = () => (/^\d+$/.test(port.value.trim()) ? Number(port.value) : port.value.trim());
  // The key that somebody compared, how it looks, and for which machine. What a machine shows is kept apart until somebody says that it is right.
  const here = () => `${host.value.trim()} ${whole()}`, code = (text) => h("code", { class: "mono long", "data-fingerprint": text }, text);
  let used = { key: backup.host_key, print: state.host, at: here() }, shows = null, wrong = null, drawn = null; // drawn: screen readers read out what is put there, so only what is new
  const theirs = h("div", { role: "status" }), line = h("div", { role: "status" }), said = h("div", { role: "status" });
  const problem = (answer) => h("p", { class: "problem" }, answer.problems ? problemText(answer.problems[0]) : answer.refused[0].text);
  const known = () => used.key && used.at === here();
  // A choice is something entered: the page is not drawn anew meanwhile. Its button is gone, so the focus goes to the next one.
  const chosen = () => { showKey(); show.dispatchEvent(new Event("input", { bubbles: true })); show.focus(); };
  const showKey = () => { const now = JSON.stringify([known(), used.print, shows, Boolean(wrong)]); if (wrong || now !== drawn) { drawn = now; fillKey(); } };
  const fillKey = () => theirs.replaceChildren(...[
    known() ? h("p", { "data-used": true }, "Only a machine with this fingerprint is accepted: ", code(used.print)) : !shows && h("p", { class: "quiet" }, "First let the other machine show its fingerprint."),
    shows && h("div", { "data-shows": true }, h("p", {}, "The other machine shows this fingerprint: ", code(shows.fingerprint)),
      h("p", { class: "quiet" }, "Compare it with the one on that machine, for example with “ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub” there."),
      h("div", { class: "buttons" }, button("It is the same: use it", () => { used = { key: shows.key, print: shows.fingerprint, at: here() }; shows = null; chosen(); }, { "data-use": true }))), wrong && problem(wrong)].filter(Boolean));
  const ask = async () => {
    const asked = here(), answer = await whileOff(show, () => request("backup-host", { host: host.value.trim(), port: whole() }));
    if (!answer || asked !== here()) return; // another machine was entered meanwhile
    shows = answer.ok && !(known() && answer.ok.key === used.key) ? answer.ok : null; // not the one in use
    wrong = answer.ok ? null : answer;
    showKey();
  };
  const show = button("Show its fingerprint", ask, { "data-ask": true });
  for (const one of [host, port]) one.addEventListener("input", () => { shows = wrong = null; showKey(); });
  const own = async (event) => {
    const answer = await whileOff(event.target, () => request("backup-key"));
    if (answer) line.replaceChildren(...(answer.ok ? [h("p", {}, "On the other machine, make a user for this alone, and put this line into its file .ssh/authorized_keys:"), h("code", { class: "line", "data-line": true }, answer.ok.line),
      h("p", { "data-owner": true }, "The file and the folder .ssh must belong to root. Otherwise somebody who controls a router could replace the line, and then do everything that this user may do."),
      h("p", { class: "quiet" }, "The router can’t read, delete or rename files there, but it can empty older copies. Snapshots on the other machine protect them. The guide “Install” shows the commands for Linux.")] : [problem(answer)]));
  };
  const last = (s) => [s.problem ? h("p", { class: "problem", "data-problem": s.problem }, `The last attempt did not work. ${s.text}`, s.said && h("span", { class: "quiet" }, ` It said: ${s.said}`)) : h("p", { "data-last": s.file ?? "" }, s.at ? `Last copy: ${ago(s.at * 1000)}, ${s.file}.` : "No copy yet. The first one follows within a minute."),
    s.missing > 0 && s.problem && h("p", { class: "quiet" }, `${s.missing === 1 ? "One copy is" : `${s.missing} copies are`} missing. The router tries again by itself.`)].filter(Boolean);
  const now = async (event) => {
    const answer = await whileOff(event.target, () => request("backup-now"));
    if (answer) said.replaceChildren(...(answer.ok ? last(answer.ok) : [problem(answer)]));
  };
  showKey();
  if (backup.enabled) said.replaceChildren(...last(state));
  return card(opened, admin, "Automatic backup (SFTP)", "Automatic backup", [
    field("Copy the settings over SFTP after each change", on, { where: "backup.enabled", help: "Sends the same file as “Download a backup” over SFTP to a NAS or any Linux machine. There are no passwords and no private keys in it, but everyone who can read it there sees the names and MAC addresses of your devices, and your notes." }),
    field("Host", host, { where: "backup.host", none: "None", help: "The name or address of the other machine." }), field("User", user, { where: "backup.user", none: "None" }),
    group("Fingerprint", "backup.host_key", theirs),
    admin && h("div", { class: "buttons" }, show, active && button("Show the routers’ key", own, { "data-own": true })), line,
    advanced(field("Port", port, { where: "backup.port" }), field("Folder", folder, { where: "backup.folder", help: "Below the user’s home folder, or a full path that begins with a slash. The router makes it if it is not there." })),
    backup.enabled && [said, admin && active && h("div", { class: "buttons" }, button("Back up now", now, { "data-now": true }))],
  ], (s) => {
    const some = Object.fromEntries(Object.entries({ host: host.value.trim(), user: user.value.trim(), host_key: known() && used.key }).filter(([, v]) => v));
    s.backup = { enabled: on.checked, port: whole(), folder: folder.value.trim(), ...some };
  });
}

export async function history(place, state) {
  const admin = state.account.role === "admin", [{ ok: entries }, opened] = await Promise.all([call("history"), open()]), { version } = state, { defaults } = opened;
  // the question already shows what would change. If the router does not say it, the question comes all the same
  const about = async (action, id) => { const found = await request(action, { number: id, version, preview: true }); return found?.ok ? [h("details", { class: "more" }, h("summary", {}, "Preview"), shown(found.ok, defaults))] : []; };
  const undo = async ({ number, id }) => { if (await ask(`Undo change ${number}?`, [`Later changes stay. You then have ${FACTS.confirm_minutes} minutes to check and keep it.`, ...await about("undo", id)], "Undo")) await act("undo", { number: id, version }); };
  const back = async ({ number, id }) => { if (await ask(`Go back to version ${number}?`, ["All settings become what they were after that change. SSH keys stay as they are now, but if SSH was not set up then, it is off afterward, and you have to set it up again. Nothing else is lost: this is a new change that you can undo.", ...await about("back", id)], "Go back")) await act("back", { number: id, version }); };
  const save = async () => {
    const answer = await request("backup");
    if (!answer?.ok) { if (answer) await ask("That was not possible", [answer.refused[0].text], "OK"); return; }
    const url = URL.createObjectURL(new Blob([answer.ok], { type: "application/yaml" }));
    h("a", { href: url, download: `routemox-${new Date().toLocaleDateString("en-CA")}.yaml` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  };
  const restore = () => {
    const file = h("input", { type: "file", accept: ".yaml,.yml,.txt", "aria-label": "Backup file" });
    const box = dialog("Restore a backup", [h("p", {}, "All settings become those in the file. SSH keys, passwords and certificates stay as they are now. If SSH is not set up in the file, it is off afterward."), file],
      async (form) => (file.files[0] ? act("restore", { text: await file.files[0].text(), version }, form) : false), { action: "Restore" });
    let text = "";
    file.addEventListener("change", async () => { text = await file.files[0]?.text() ?? ""; });
    addPreview(box, defaults, () => (text ? ["restore", { text, version }] : null));
  };
  const entry = (e, i) => {
    const oldest = i === entries.length - 1, does = admin && h("div", { class: "buttons" }, !oldest && button("Undo", () => undo(e), { "aria-label": `Undo change ${e.number}` }),
      i > 0 && button("Go back to this", () => back(e), { "aria-label": `Go back to this: version ${e.number}` }));
    return h("li", {}, h("div", { class: "head" }, h("h3", {}, h("span", { class: "tag" }, String(e.number)), ` ${e.label || FACTS.changes[e.kind]}${e.of ? ` (change ${e.of})` : ""}`), does),
      h("p", { class: "quiet" }, `${atTime(new Date(e.at))}, ${e.by}`), !oldest && changes(e));
  };
  place.replaceChildren(...[
    admin && h("section", { class: "card" }, h("h2", {}, "Backup"), h("p", { class: "quiet" }, "One readable file with all settings. Keep it somewhere other than this router."),
      h("div", { class: "buttons" }, button("Download a backup", save), button("Restore a backup", restore))),
    offsite(opened, admin, state.active),
    h("section", { class: "card" }, h("h2", {}, "Changes"), h("ol", { class: "ledger" }, entries.map(entry))),
  ].filter(Boolean));
}
