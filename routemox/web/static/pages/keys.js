// Keys for programs that only read: Prometheus, Home Assistant, scripts. Like accounts, they take effect at once and are
// not in the history. Followed: Apple, Alerts, Writing (empty states), Toggles; MDN, status role (docs/page-guidelines.md).
import { proven, request } from "../server.js";
import { ago, ask, button, check, dialog, field, h, input, table } from "../ui.js";

const ADDRESSES = [["/metrics", "for Prometheus"], ["/api/v1/status", "JSON: health and traffic"], ["/api/v1/devices", "JSON: devices"]];

export function monitoringKeys() {
  const place = h("div", { role: "status" }), https = location.protocol === "https:";
  const told = async (answer, form) => {
    const text = answer?.refused?.[0].text;
    if (text && form) form.querySelector(".problems").textContent = text;
    else if (text) await ask("That was not possible", [text], "OK");
    return Boolean(answer) && !text;
  };
  const once = (name, key) => dialog("The new key", [h("p", {}, `Enter this key in ${name}. It is shown only now.`), h("p", { class: "secret mono", "data-key": true }, key)], () => true, { action: "I have saved it", keep: true });
  const add = () => {
    const name = input("", { autocapitalize: "sentences", placeholder: "Prometheus" }), devices = check(false);
    dialog("Add a key", [field("Name", name), h("p", { class: "quiet" }, "The key can read the state of the routers, the traffic, and how many devices are in each network."),
      field("May read the list of devices too", devices, { help: "Names, IP addresses and MAC addresses, and when each device last renewed its DHCP lease. Home Assistant needs this to see who is at home." })], async (form) => {
      const wanted = name.value.trim(), done = await proven("key-new", { name: wanted, devices: devices.checked });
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
    place.replaceChildren(table("Keys for monitoring", ["Name", "May read", "Made by", "Last used", ""], all.map((k) => [k.name, k.reads.includes("devices") ? "State, traffic, devices" : "State, traffic", k.by,
      k.used ? ago(k.used * 1000) : "Never", button("Remove", () => remove(k.name), { "aria-label": `Remove the key ${k.name}`, "data-remove-key": k.name })]), "There is no key yet, so nothing can be read."));
  };
  draw();
  return h("section", { class: "card", "data-monitoring": true }, h("div", { class: "head" }, h("h2", {}, "Monitoring: Prometheus and JSON"), https && button("Add a key", add, { class: "main", "data-add-key": true })),
    h("p", { class: "quiet" }, "A program with a key can read these addresses over HTTPS, and change nothing. It sends the header “Authorization: Bearer KEY”."),
    h("ul", {}, ADDRESSES.map(([path, what]) => h("li", {}, h("code", { class: "long" }, `https://${location.host}${path}`), ` ${what}`))),
    !https && h("p", { "data-needs-https": true }, "Open this page with https:// to add a key."), place);
}
