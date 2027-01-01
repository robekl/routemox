// WireGuard: the VPN server, and the devices that may use it. Followed: Apple, Disclosure and Feedback; MDN, a (download).
import { FACTS } from "../facts.js";
import { advanced } from "../advanced.js";
import { freeOctet } from "../model.js";
import { qr } from "../qr.js";
import { change, request } from "../server.js";
import { ago, ask, button, check, dialog, field, group, h, input, table, whileOff } from "../ui.js";
import { card, copy } from "./list.js";

const KEEP_TRIES = 40; // seconds: both routers try the change first
const whole = (i) => (/^\d+$/.test(i.value.trim()) ? Number(i.value) : i.value.trim());

function server(opened, admin) {
  const { wireguard: w, networks } = opened.settings, on = check(w.enabled), internet = check(w.internet), page = check(w.web_page), ssh = check(w.ssh);
  const port = input(w.port, { inputmode: "numeric" }), octet = input(w.third_octet ?? freeOctet(opened.settings, 24, "WireGuard"), { inputmode: "numeric" });
  const reach = Object.keys(networks).map((name) => [name, check(w.can_reach.includes(name), { value: name })]);
  return card(opened, admin, "WireGuard", "WireGuard", [
    field("Reach your home with WireGuard", on, { where: "wireguard.enabled", help: "A VPN server on the routers, for phones and laptops that are away. It needs a public address, and no account anywhere. A change here asks for your password." }),
    group("Devices in the VPN may reach every device in", "wireguard.can_reach", reach.map(([name, c]) => field(name, c))),
    field("Internet access for devices in the VPN (NAT)", internet, { where: "wireguard.internet", help: "For devices that send all their traffic through the tunnel. Websites then see your home’s IPv4 address. IPv6 to the internet is blocked in the tunnel, so that nothing goes around it." }),
    field("They may open this page", page, { where: "wireguard.web_page", help: "They then also reach private addresses behind the WAN, such as the page of your modem." }), field("They may use SSH to the routers", ssh, { where: "wireguard.ssh", help: "Only if SSH is on, and with one of its keys." }),
    advanced(field("UDP port", port, { where: "wireguard.port", help: "Every device must be set up again after a change." }),
      field("Third octet of its addresses", octet, { where: "wireguard.third_octet", help: "The VPN has a range of its own. No network may use it. Every device must be set up again after a change." })),
  ], (s) => { s.wireguard = { ...s.wireguard, enabled: on.checked, port: whole(port), third_octet: whole(octet), internet: internet.checked, can_reach: reach.filter(([, c]) => c.checked).map(([name]) => name), web_page: page.checked, ssh: ssh.checked }; });
}

// What is shown once. The private key is in it, and nowhere else.
function showOnce(name, { text, picture, lasting }) {
  const save = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    h("a", { href: url, download: `${name}.conf` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  // The change waits to be confirmed, and the bar that asks for it is behind this dialog
  const kept = h("div", { role: "status" });
  let id = null; // the change of this device: nobody else's is confirmed here
  request("state").then((answer) => { id = answer?.ok?.waiting?.id ?? null; });
  const keep = async (event) => {
    await whileOff(event.target, async () => {
      for (let tries = 0; tries < KEEP_TRIES; tries += 1) {
        // it counts as waiting while the routers still try it, and cannot be confirmed until that has worked
        const state = (await request("state"))?.ok, tried = state && !state.job?.running, mine = state?.waiting?.id && (id === null || state.waiting.id === id);
        id ??= state?.waiting?.id ?? null;
        const answer = tried && mine && await request("confirm", { id });
        if (answer?.ok !== undefined) { kept.replaceChildren(h("p", { "data-kept": "true" }, `Kept. ${name} can connect now.`)); return; }
        if (tried && !answer?.refused?.some((one) => one.code === "busy")) break;
        await new Promise((done) => { setTimeout(done, 1000); });
      }
      kept.replaceChildren(h("p", { class: "problem", "data-kept": "false" }, "The change was undone or did not work, so this configuration is of no use. Close this, remove the tunnel from the app, and add the device again."));
    });
    if (kept.querySelector("[data-kept='true']")) event.target.remove();
  };
  dialog(`Set up ${name}`, [h("p", {}, "This is shown only now: whoever has it can use your VPN."),
    h("div", { class: "buttons" }, button("Keep this device", keep, { class: "main", "data-keep-device": true })), kept, h("p", { class: "quiet" }, `First keep the change here. Otherwise it is undone within ${FACTS.confirm_minutes} minutes.`),
    h("p", {}, "On a phone, open the WireGuard app, add a tunnel, and scan this:"), qr(picture, "QR code for the WireGuard app"),
    h("p", {}, "On a computer, save the file and import it into the WireGuard app."), h("div", { class: "buttons" }, button("Save the file", save, { "data-save": true })),
    !lasting && h("p", { class: "problem", "data-address-may-change": true }, "It connects to your public address of now. If your internet provider gives you another one, this device no longer finds your home. Dynamic DNS prevents that.")], () => true, { action: "Done", keep: true });
}

function devices(opened, admin, active) {
  const { wireguard: w, networks } = opened.settings, { seen = {} } = opened.wireguard ?? {}, home = Object.values(networks)[0];
  const add = () => {
    const name = input("", { placeholder: "phone" }), everything = check(true);
    dialog("Add a device", [field("Name", name, { where: "name", help: "Letters, digits and dashes. In your home, the device has this DNS name." }),
      field("Full tunnel: send all its traffic through your home", everything, { help: "Safer in other people’s Wi-Fi. AllowedIPs is then 0.0.0.0/0 and ::/0. Turned off (split tunnel), only what is for your home goes through the tunnel, and all DNS queries." })], async (form) => {
      const made = await request("vpn-device", { everything: everything.checked });
      if (!made?.ok) { form.querySelector(".problems").textContent = made?.refused?.[0].text ?? ""; return false; }
      const draft = copy(opened), { public_key, host } = made.ok, called = name.value.trim();
      draft.settings.wireguard.devices.push({ name: called, public_key, host, everything: everything.checked });
      if (!await change(draft, `WireGuard: ${called} added`, form)) return false;
      showOnce(called, made.ok);
      return true;
    }, { action: "Add" });
  };
  const remove = async (d) => {
    if (!await ask(`Remove ${d.name}?`, ["It can no longer connect. If it is yours again later, add it anew."], "Remove", true)) return;
    const draft = copy(opened);
    draft.settings.wireguard.devices = draft.settings.wireguard.devices.filter((o) => o.public_key !== d.public_key);
    await change(draft, `WireGuard: ${d.name} removed`);
  };
  const when = (s) => (!active ? "The active router knows" : !s ? "Not since this router became active" : s.now ? "Connected" : ago(s.at * 1000));
  return h("section", { class: "card", "data-vpn-devices": w.devices.length }, h("div", { class: "head" }, h("h2", {}, "Devices in the VPN"), admin && active && button("Add a device", add, { class: "main", "data-add-vpn": true })),
    home && h("p", { class: "quiet" }, "Blocking a device and what is left out by device do not count here, because these devices have no MAC address in the tunnel. To keep one out, remove it."),
    table("Devices in the VPN", ["Name", "Traffic", "Last connected", ""], w.devices.map((d) => [d.name, d.everything ? "All of it" : "Only to your home", when(seen[d.public_key]),
      admin && h("div", { class: "buttons" }, button("Remove", () => remove(d), { "aria-label": `Remove ${d.name}` }))]), "None yet."));
}

export const wireguard = (opened, admin, active) => [server(opened, admin), opened.settings.wireguard.enabled && devices(opened, admin, active)].filter(Boolean);
