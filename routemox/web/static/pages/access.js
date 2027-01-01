import { FACTS } from "../facts.js";
import { call, proven, request } from "../server.js";
import { TAILSCALE_PROBLEMS } from "../words.js";
import { atTime, ask, button, check, dialog, field, h, input, lines, readRows, select, table, whileOff } from "../ui.js";
import { advanced } from "../advanced.js";
import { qr } from "../qr.js";
import { monitoringKeys } from "./keys.js";
import { card, open } from "./list.js";
import { wireguard } from "./wireguard.js";

const once = (title, name, password) => dialog(title, [h("p", {}, `Give this one-time password to ${name}. It is shown only now.`), h("p", { class: "secret mono" }, password)], () => true, { action: "Done", keep: true });

// Accounts are not settings: they take effect at once and are not in the history.
async function people(place, me) {
  const all = (await call("people")).ok ?? [];
  const send = async (action, given, form) => {
    const answer = await proven(action, given), text = answer?.refused?.[0].text;
    if (!answer) return null;
    if (text && form) form.querySelector(".problems").textContent = text;
    else if (text) await ask("That was not possible", [text], "OK");
    else people(place, me);
    return text ? null : answer;
  };
  const add = () => {
    const name = input(""), role = select([["viewer", "Viewer: can look"], ["admin", "Admin: can change everything"]], "viewer");
    dialog("Add a person", [field("Name", name), field("May do", role)], async (form) => {
      const done = await send("add-person", { name: name.value.trim(), role: role.value }, form);
      if (done) once("Person added", name.value.trim(), done.ok);
      return Boolean(done);
    }, { action: "Add" });
  };
  const reset = async (p) => {
    if (!(await ask(`Reset the password of ${p.name}?`, ["The old one stops working at once. You get a one-time password for them."], "Reset password"))) return;
    const done = await send("new-password", { name: p.name });
    if (done) once("New password", p.name, done.ok);
  };
  const remove = async (p) => { if (await ask(`Remove ${p.name}?`, ["They are signed out at once."], "Remove", true)) await send("remove-person", { name: p.name }); };
  const second = async (p) => {
    const title = `Turn off the second factor of ${p.name}?`, words = "Do this only if they lost the app and their recovery codes, and you are sure who is asking. They are signed out, and then their password alone is enough.";
    if (all.find((one) => one.name === me)?.second) askCode(title, words, "remove-second", { name: p.name }, "Turn off", () => people(place, me), true);
    else if (await ask(title, [words], "Turn off", true)) await send("remove-second", { name: p.name });
  };
  place.replaceChildren(h("section", { class: "card" }, h("div", { class: "head" }, h("h2", {}, "People"), button("Add a person", add, { class: "main" })),
    table("People", ["Name", "May do", ""], all.map((p) => [p.name, `${p.role === "admin" ? "Admin" : "Viewer"}${p.once ? ", has a one-time password" : ""}${p.second ? ", second factor" : ""}`,
      h("div", { class: "buttons" }, p.name !== me && button("Reset password", () => reset(p), { "aria-label": `Reset password of ${p.name}` }), p.second && p.name !== me && button("Turn off second factor", () => second(p), { "aria-label": `Turn off second factor of ${p.name}`, "data-remove-second": p.name }), button("Remove", () => remove(p), { "aria-label": `Remove ${p.name}` }))]), "")));
}

function ownPassword() {
  const old = input("", { type: "password", autocomplete: "current-password" }), fresh = input("", { type: "password", autocomplete: "new-password" }), said = h("p", { role: "alert" }), go = h("button", { type: "submit", class: "main" }, "Change password");
  const form = h("form", { class: "card" }, h("h2", {}, "Your password"), field("Password now", old), field("New password", fresh), said,
    h("div", { class: "buttons" }, go));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    said.textContent = "";
    const answer = await whileOff(go, () => request("own-password", { old: old.value, new: fresh.value }));
    if (!answer) return;
    said.className = answer.refused ? "problem" : "";
    said.textContent = answer.refused ? answer.refused[0].text : "Your password was changed. Other browsers are signed out.";
    if (!answer.refused) { form.reset(); form.removeAttribute("data-typed"); }
  });
  return form;
}

// ---- a name for this home on the internet (dynamic DNS)

const SERVICES = [["", "None"], ["cloudflare", "Cloudflare"], ["desec", "deSEC"], ["duckdns", "DuckDNS"], ["dyndns2", "Another provider (dyndns2)"]];
const TOKENS = {
  cloudflare: "An API token with the permission “DNS: Edit” for this one domain. Make it at Cloudflare under “My Profile”, “API Tokens”.",
  desec: "A token from desec.io, under “Token management”.",
  duckdns: "The token that duckdns.org shows after you sign in there.",
  dyndns2: "The password for updates. Some providers have one that is not the password of your account.",
};
function nameCard(opened, admin, active) {
  const { dns_provider: provider = {}, public_name: named } = opened.settings, state = opened.public_name ?? {};
  const on = check(named.update), six = check(named.ipv6), name = input(named.name, { inputmode: "url", placeholder: "home.example.com" }), service = select(SERVICES, provider.service ?? "");
  const server = input(provider.server, { inputmode: "url", placeholder: "dynupdate.example.com" }), user = input(provider.user), token = input("", { type: "password", autocomplete: "off" });
  const own = [field("Provider’s server", server, { where: "dns_provider.server", none: "None" }), field("User name", user, { where: "dns_provider.user", none: "None" })];
  const about = h("p", { class: "quiet" }), sixField = field("Update the AAAA record too", six, { where: "public_name.ipv6", help: "The AAAA record then leads to the active router itself. A port forward for IPv6 opens the address of the device instead, so for that make an AAAA record of your own and leave this off." });
  const secret = h("div", {}, field("Token or password", token), about), said = h("div", { role: "status" });
  const update = () => {
    for (const one of own) one.hidden = service.value !== "dyndns2";
    secret.hidden = !service.value;
    sixField.hidden = !service.value || service.value === "dyndns2";
    about.textContent = `${TOKENS[service.value] ?? ""}${opened.has["dns-login"] && service.value === provider.service ? " One is saved. Leave this empty to keep it." : ""}`;
  };
  service.addEventListener("change", update);
  update();
  const last = (s) => [s.problem ? h("p", { class: "problem", "data-problem": s.problem }, s.text ?? s.problem)
    : s.since ? h("p", { "data-told": true }, `${named.name} leads to ${Object.values(s.addresses).join(" and ")}, since ${atTime(s.since * 1000)}.`) : h("p", { class: "quiet" }, "The provider has not been told yet. That follows soon after the settings are confirmed."),
    s.problem === "taken" && admin && active && button("Replace that address…", async (event) => { if (await ask(`Let ${named.name} lead to this home?`, [s.text, "If that is your website or another server, choose another name instead."], "Replace it", true)) await now(event, { replace: s.taken }); }, { "data-overwrite": true })].filter(Boolean);
  const now = async (event, given = {}) => {
    const answer = await whileOff(event.target, () => request("name-now", given));
    if (answer) said.replaceChildren(...(answer.ok ? last(answer.ok) : [h("p", { class: "problem" }, answer.refused[0].text)]));
  };
  if (named.update) said.replaceChildren(...last(state));
  return card(opened, admin, "Dynamic DNS", "Dynamic DNS", [
    field("Name", name, { where: "public_name.name", none: "None", help: "A name of your own that leads to your home from anywhere, for example for a port forward." }),
    field("Update the A record when the public address changes", on, { where: "public_name.update", help: "The active router does it through the API of your DNS provider, or with the dyndns2 protocol." }),
    field("DNS provider", service, { where: "dns_provider.service", none: "None" }), own, secret, sixField, said,
    named.update && admin && active && h("div", { class: "buttons" }, button("Update now", (event) => now(event), { "data-name-now": true })),
  ], (s) => {
    s.public_name = { update: on.checked, ipv6: six.checked && service.value !== "dyndns2", ...(name.value.trim() && { name: name.value.trim() }) };
    s.dns_provider = service.value ? { service: service.value, ...(service.value === "dyndns2" && Object.fromEntries([["server", server], ["user", user]].map(([k, i]) => [k, i.value.trim()]).filter(([, v]) => v))) } : {};
  }, () => (token.value ? { dns_secret: token.value } : {}));
}

// ---- the second factor. Followed: Apple, Password AutoFill (one-time codes); MDN, autocomplete "one-time-code"

const codeInput = (more = {}) => input("", { name: "code", autocomplete: "one-time-code", inputmode: "numeric", ...more });
// Asks for the password and a code, and sends both with what else is `given`
const askCode = (title, words, action, given, go, then, danger) => {
  const password = input("", { type: "password", autocomplete: "current-password" }), code = codeInput({ inputmode: "text" });
  dialog(title, [h("p", {}, words), field("Your password", password), field("Code from your app, or a recovery code", code)], async (form) => {
    const done = await request(action, { ...given, password: password.value, code: code.value.trim() });
    if (done?.refused) form.querySelector(".problems").textContent = done.refused[0].text;
    else if (done) then(done.ok);
    return done?.ok !== undefined;
  }, { action: go, danger });
};
const showCodes = (all) => dialog("Your recovery codes", [h("p", {}, "Each one signs you in once if you lose the app. They are shown only now. Keep them apart from your phone, for example on paper."), h("ul", { class: "codes mono", "data-codes": all.length }, all.map((c) => h("li", {}, c)))], () => true, { action: "I have saved them", keep: true });

function secondFactor(account, changed) {
  const place = h("section", { class: "card", "data-second-factor": true });
  // `form`: what is wrong is said there. Without one, in a dialog of its own
  const told = (answer, form) => {
    if (!answer) return false;
    const text = answer.refused?.[0].text;
    if (text && form) form.querySelector(".problems").textContent = text;
    else if (text) ask("That was not possible", [text], "OK");
    return !text;
  };
  const setUp = async () => {
    const given = {}, made = await proven("second-new", given);
    if (!told(made)) return;
    const { secret, link, picture } = made.ok, code = codeInput({ required: true });
    dialog("Set up the second factor", [h("p", {}, "Scan this with an authenticator app, such as the Passwords app of an iPhone or Mac, Google Authenticator or Aegis."), qr(picture, "QR code for the authenticator app"),
      h("p", {}, "On this device: ", h("a", { href: link }, "open it in an app"), ", or type this key into the app:"), h("p", { class: "secret mono", "data-secret": true }, secret.match(/.{1,4}/g).join(" ")),
      field("The code that the app shows now", code)], async (form) => {
      const done = await request("second-on", { password: given.password, secret, code: code.value.trim() });
      if (!told(done, form)) return false;
      draw(true);
      changed();
      showCodes(done.ok);
      return true;
    }, { action: "Turn on" });
  };
  const withCode = (title, words, action, go, then, danger) => askCode(title, words, action, {}, go, then, danger);
  const draw = (on) => place.replaceChildren(h("h2", {}, "Two-factor sign-in"),
    h("p", { "data-on": String(on) }, on ? "On. Signing in takes your password and a code from your authenticator app." : "Off. With it, someone who learns your password still can’t sign in without your phone."),
    h("div", { class: "buttons" }, on ? [button("Make new recovery codes", () => withCode("New recovery codes?", "The old ones stop working.", "second-codes", "Make new ones", showCodes), { "data-new-codes": true }),
      button("Turn off", () => withCode("Turn off the second factor?", "Your password alone is then enough again.", "second-off", "Turn off", () => { draw(false); changed(); }, true), { "data-turn-off": true })] : button("Set up", setUp, { "data-set-up": true })));
  draw(Boolean(account.second));
  return place;
}

// A command line on the routers. The router says which line is not a key.
function sshCard(opened, admin) {
  const { ssh, domain, routers } = opened.settings, on = check(ssh.enabled), keys = lines(ssh.keys, { inputmode: "text", wrap: "off", class: "mono", placeholder: "ssh-ed25519 AAAA… laptop" });
  const names = [["routemox", routers > 1 ? "the active router" : "the router", ""], ...(routers > 1 ? ["a", "b"].map((r) => [`routemox-${r}`, `router ${r.toUpperCase()}`, r]) : [])];
  return card(opened, admin, "SSH", "SSH access", [
    field("Allow SSH", on, { where: "ssh.enabled", help: "Gives you a command line on the routers. Everyone with one of the keys below has full control of them, so a change here asks for your password. SSH itself accepts only keys." }),
    field("Public keys", keys, { where: "ssh.keys", help: "One per line, from the file that ends in .pub. “ssh-keygen -t ed25519” on your computer makes a new pair. Removing a key does not end sessions that are already open." }),
    h("p", { class: "quiet" }, "Choose the networks that may connect under Networks."),
    ssh.enabled && h("div", { "data-connect": true }, h("ul", {}, names.map(([name, what, router]) => h("li", { "data-name": name, "data-router": router }, h("code", {}, `ssh root@${name}.${domain}`), ` for ${what}`))),
      opened.host_key && h("p", {}, "The first time, ssh shows a fingerprint. It must be ", h("code", { class: "mono long", "data-host-key": true }, opened.host_key), routers > 1 && ", the same for both routers", ".")),
  ], (s) => {
    const rows = readRows(keys);
    keys.value = rows.join("\n"); // without the empty lines, so that the router counts the same ones
    s.ssh = { enabled: on.checked, keys: rows };
  });
}

// One name for the active router from anywhere. Each router has to be signed in once, by someone who has the account.
// Followed: Apple, Feedback, Loading and Writing; MDN, a and the role status (see docs/page-guidelines.md).
const LOOK_MS = 3000, READY_MS = 15000;
function tailscaleCard(opened, admin) {
  const { tailscale, ssh, routers } = opened.settings, on = check(tailscale.enabled), name = input(tailscale.name, { class: "mono" }), looking = tailscale.enabled && admin;
  const { tag, ports } = FACTS.tailscale, steps = h("ul", { "data-routers": true }), next = h("div", {});
  const node = card(opened, admin, "Tailscale", "Tailscale", [
    field("Reach the active router through a Tailscale Service", on, { where: "tailscale.enabled", help: `For this page, and for SSH if it is on, from wherever your devices with Tailscale are. ${routers > 1 ? "Each router installs" : "The router installs"} Tailscale’s program, and you sign it in to your account. The rules of that account decide who may connect. A change here asks for your password.` }),
    advanced(field("Name of the Tailscale Service", name, { where: "tailscale.name", help: "The name of the Tailscale Service. Two installations of Routemox in one account need different names." })),
    looking && [h("div", { role: "status" }, steps), next],
  ], (s) => { s.tailscale = { enabled: on.checked, name: name.value.trim() }; });
  const line = (router, r) => {
    const who = routers > 1 ? `router ${router.toUpperCase()}` : "the router", problem = TAILSCALE_PROBLEMS[r.problem];
    const what = {
      silent: "does not answer.",
      install: "is installing Tailscale.",
      start: "is starting Tailscale.",
      "sign-in": r.link ? "is waiting for you to sign it in." : "is getting a link to sign in with.",
      approve: "is waiting for an approval in the Tailscale admin console, under Machines.",
      service: "is signed in, but may not offer the service yet.",
      ready: r.online ? "is ready." : "is signed in, but has no connection to Tailscale now.",
    }[r.step];
    return h("li", { "data-router": router, "data-step": r.step }, [`${who[0].toUpperCase()}${who.slice(1)} ${what}`, problem].filter(Boolean).join(" "),
      r.link && [" ", h("a", { href: r.link, target: "_blank", rel: "noopener noreferrer" }, `Sign in ${who} (opens a new tab)`)]);
  };
  const lines = new Map(); // what is said about each router: only a line that changed is made again, so a link keeps the focus
  const show = (found) => {
    for (const [router, r] of Object.entries(found)) {
      const old = lines.get(router), what = JSON.stringify(r);
      if (old?.what === what) continue;
      const made = line(router, r);
      if (old) old.made.replaceWith(made);
      else steps.append(made);
      lines.set(router, { what, made });
    }
    const all = Object.values(found), ready = all.find((r) => r.step === "ready"), blocked = all.some((r) => r.step === "service"), what = `${ready?.name} ${blocked}`;
    if (next.dataset.shown === what) return;
    next.dataset.shown = what;
    next.replaceChildren(...[
      blocked && h("p", { "data-account": true }, `In the Tailscale admin console, define the service “${tailscale.name}” with the endpoints ${ports.map((p) => `tcp:${p}`).join(" and ")}, and let devices with the tag ${tag} offer it.`),
      ready && h("ul", { "data-away": true }, h("li", {}, h("a", { href: `https://${ready.name}/`, class: "long" }, `https://${ready.name}`), " for this page"),
        ssh.enabled && [h("li", {}, h("code", { class: "long" }, `ssh root@${ready.name}`), " for the active router"), h("li", {}, h("code", { class: "long" }, `ssh -J root@${ready.name} USER@DEVICE`), " for a device in one of your networks")]),
    ].filter(Boolean));
  };
  let timer = 0, over = !looking;
  const look = async () => {
    const answer = await request("tailscale");
    if (over || !answer) return;
    if (answer.ok) show(answer.ok);
    const all = Object.values(answer.ok ?? {});
    timer = setTimeout(look, all.length && all.every((r) => r.step === "ready") ? READY_MS : LOOK_MS);
  };
  if (looking) look();
  return { node, stop: () => { over = true; clearTimeout(timer); } };
}

export async function access(place, state) {
  const admin = state.account.role === "admin", opened = await open(), page = opened.settings.web_page, used = opened.certificate;
  const https = check(page.https.enabled), http = check(page.http.enabled), which = select([["built-in", "Built in"], ["custom", "My own"], ["lets-encrypt", "From Let’s Encrypt"]], page.https.certificate);
  const certificate = h("input", { type: "file", accept: ".pem,.crt,.cer" }), key = h("input", { type: "file", accept: ".pem,.key" }), texts = {};
  for (const [name, file] of [["certificate", certificate], ["key", key]]) file.addEventListener("change", async () => { texts[name] = await file.files[0]?.text(); });
  const files = h("div", {}, field("Certificate (PEM)", certificate, { help: "Your certificate first, then any that signed it, all in one file." }), field("Private key (PEM)", key, { help: "It is copied to both routers. It can be replaced, but never read back." }),
    opened.has.certificate && h("p", { class: "quiet" }, "One is saved. Choose files only to replace it."));
  const own = input(page.https.name, { inputmode: "url", placeholder: "router.example.com" }), terms = check(page.https.terms_accepted), said = h("div", { role: "status" });
  const free = [field("Name of this page", own, { where: "web_page.https.name", none: "None", help: "A name in your own domain. Only the routers answer for it, inside your networks. It appears in public lists of all certificates, so choose one that says nothing you want to keep to yourself." }),
    field("I accept Let’s Encrypt’s terms", terms, { where: "web_page.https.terms_accepted", after: h("p", {}, h("a", { href: "https://letsencrypt.org/repository/", target: "_blank", rel: "noopener noreferrer" }, "Read them (opens a new tab)")) })];
  const needs = h("p", { class: "quiet" }, "The page stays closed to the internet: the proof that the name is yours goes through your DNS provider. Choose it under “Dynamic DNS”, with its token. Cloudflare and deSEC can do this. The router renews the certificate by itself.");
  const renewal = opened.lets_encrypt ?? {}, again = async (event) => {
    const answer = await whileOff(event.target, () => request("renew-now"));
    if (answer) said.replaceChildren(h("p", answer.refused ? { class: "problem" } : { "data-renewing": true }, answer.refused ? answer.refused[0].text : "The router is asking for a certificate. Open this page again in a few minutes to see what came of it."));
  };
  if (page.https.certificate === "lets-encrypt") said.replaceChildren(...[renewal.problem ? h("p", { class: "problem", "data-problem": renewal.problem }, `The last attempt did not work. ${renewal.text ?? ""}`) : !renewal.there && h("p", { class: "quiet", "data-waiting": true }, "There is no certificate yet. The router asks for one soon after the settings are confirmed.")].filter(Boolean));
  const try_again = page.https.certificate === "lets-encrypt" && admin && state.active && h("div", { class: "buttons" }, button("Ask for it now", again, { "data-renew": true }));
  const update = () => {
    files.hidden = which.value !== "custom";
    for (const one of [...free, needs]) one.hidden = which.value !== "lets-encrypt";
  };
  which.addEventListener("change", update);
  update();
  const days = used ? Math.floor((used.until * 1000 - Date.now()) / 86400000) : 999, host = location.hostname.replace(/^\[|\]$/g, "");
  const covers = (n) => n.toLowerCase() === host || (n.startsWith("*.") && host.split(".").slice(1).join(".") === n.slice(2));
  const about = used && [`The one in use is valid until ${atTime(used.until * 1000)}.`, days < 30 && `Only ${Math.max(0, days)} days are left.`, location.protocol === "https:" && !used.names.some(covers) && `It does not cover ${host}.`].filter(Boolean).join(" ");
  const others = h("div", {}), away = tailscaleCard(opened, admin);
  place.replaceChildren(card(opened, admin, "Opening this page", "Access to the web page", [
    field("HTTPS", https, { where: "web_page.https.enabled", help: "Encrypted. With the built-in certificate, browsers warn once until you accept it." }),
    field("HTTP", http, { where: "web_page.http.enabled", help: "Not encrypted: others on your network could read your password." }),
    field("Certificate", which, { where: "web_page.https.certificate" }), files, ...free, needs, said, try_again,
    about && h("p", { class: days < 30 ? "problem" : "quiet" }, about),
    h("p", { class: "quiet" }, "Choose the networks that may open this page under Networks."),
  ], (s) => { s.web_page = { https: { ...s.web_page.https, enabled: https.checked, certificate: which.value, terms_accepted: terms.checked, ...(own.value.trim() && { name: own.value.trim() }) }, http: { enabled: http.checked } }; },
  () => (which.value === "custom" && (texts.certificate || texts.key) ? { certificate: texts.certificate ?? "", key: texts.key ?? "" } : {})), sshCard(opened, admin), away.node, nameCard(opened, admin, state.active), ...wireguard(opened, admin, state.active), ownPassword(), secondFactor(state.account, () => { document.dispatchEvent(new CustomEvent("changing")); if (admin) people(others, state.account.name); }), others, ...(admin ? [monitoringKeys()] : []));
  try {
    if (admin) await people(others, state.account.name);
  } catch (error) {
    away.stop(); // the page is not shown, so nobody else would
    throw error;
  }
  return away.stop;
}
