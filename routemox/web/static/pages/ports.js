import { advanced } from "../advanced.js";
import { FACTS } from "../facts.js";
import { withAddress } from "../model.js";
import { check, field, group, h, input, select } from "../ui.js";
import { card, list, open } from "./list.js";

const mono = (text) => h("span", { class: "mono" }, text);

// A number, or null for nothing. Anything else goes as it is, and the router says what is wrong with it.
const whole = (control) => { const text = control.value.trim(); return /^\d+$/.test(text) ? Number(text) : text || null; };

function forwardForm(settings, f, i) {
  const at = `port_forwards[${i}]`, name = input(f.name), protocol = select([["tcp", "TCP"], ["udp", "UDP"]], f.protocol);
  const port = input(f.port, { inputmode: "numeric" }), target = input(f.to_port, { inputmode: "numeric", placeholder: "Same" });
  const known = withAddress(settings).map((r) => [r.name, `${r.name} (${r.address})`]);
  const to = select(!f.to || known.some(([d]) => d === f.to) ? known : [...known, [f.to, f.to]], f.to), v6 = check(f.ipv6), active = check(f.enabled);
  return {
    parts: [field("Name", name, { where: `${at}.name` }), field("On", active, { where: `${at}.enabled` }), field("Protocol", protocol, { where: `${at}.protocol` }),
      field("External port", port, { where: `${at}.port` }),
      field("To device", to, { where: `${at}.to`, help: "Only devices with a reserved address are listed, because the address of others can change." }),
      advanced(field("Internal port", target, { where: `${at}.to_port`, none: "Same as the external port" }),
      field("Also open it for IPv6", v6, { where: `${at}.ipv6`, help: "The device then needs an IPv6 suffix, set under Devices. It is reached at its own IPv6 address." }))],
    read: () => ({ name: name.value.trim(), protocol: protocol.value, port: whole(port), to: to.value, ...(target.value.trim() && { to_port: whole(target) }), ipv6: v6.checked, enabled: active.checked }),
  };
}

export async function ports(place, state) {
  const admin = state.account.role === "admin", opened = await open(), mapping = opened.settings.port_mapping, known = withAddress(opened.settings);
  const on = check(mapping.enabled), chosen = known.map((r) => [r, check(mapping.devices.includes(r.name))]), first = "Reserve an address for the device first, under Devices.";
  const [name, wan] = Object.entries(opened.settings.connections)[0], inside = check(wan.hairpin_nat.enabled), at = `connections.${name}.hairpin_nat`;
  const left = Object.keys(opened.settings.networks).map((n) => [n, check(wan.hairpin_nat.networks_left_out.includes(n), { value: n })]);
  const [ports, times] = [mapping.ports, mapping.lifetime_seconds].map((pair) => pair.map((n) => input(n, { inputmode: "numeric" })));
  place.replaceChildren(
    list(opened, admin, {
      title: "Port forwards", one: "a port forward", kind: "Port forward", empty: "Nothing inside can be reached from the internet.", about: known.length ? null : first,
      heads: ["Name", "From the internet", "To", "State"],
      cells: (f) => [f.name, mono(`${f.protocol}/${f.port}`), mono(`${f.to}:${f.to_port ?? f.port}`), !f.enabled ? "Off" : f.ipv6 ? "On, also IPv6" : "On"],
      at: "port_forwards", get: (s) => s.port_forwards, form: forwardForm,
    }),
    card(opened, admin, "Automatic port mapping", "Automatic port mapping", [
      field("Automatic port mapping with NAT-PMP and PCP", on, { where: "port_mapping.enabled", help: "Programs on the devices chosen below can open ports for themselves (miniupnpd). Each device can do so only for its own address, and only in a network with internet access. UPnP IGD is never offered. A program or a game console that asks only with UPnP needs a port forward." }),
      group("Devices", "port_mapping.devices", chosen.length ? chosen.map(([r, c]) => field(`${r.name} (${r.address})`, c)) : h("p", { class: "quiet" }, first)),
      advanced(
        group("Ports they may open", "port_mapping.ports", h("div", { class: "side" }, field("First port", ports[0]), field("Last port", ports[1])),
          { help: `Devices can open only ports in this range. A smaller range is safer, but some games may stop working. The lowest possible is ${FACTS.mapped_ports[0]}.` }),
        group("How long a port may stay open, in seconds", "port_mapping.lifetime_seconds", h("div", { class: "side" }, field("Shortest", times[0]), field("Longest", times[1])),
          { help: "A mapping expires after the time that it was given, unless the device renews it. With PCP, that time is kept between these two. NAT-PMP requests for more than the longest time get no answer: many programs ask for 7200 seconds, so do not go below that. miniupnpd needs at least 120 for the shortest, and a longest above it: Routemox uses the nearest times that fit." })),
    ], (s) => { s.port_mapping = { ...s.port_mapping, enabled: on.checked, devices: chosen.filter(([, c]) => c.checked).map(([r]) => r.name), ports: ports.map(whole), lifetime_seconds: times.map(whole) }; }),
    card(opened, admin, "Port forwards from inside (hairpin NAT)", "Port forwards from inside", [
      field("Hairpin NAT", inside, { where: `${at}.enabled`, help: "Devices in your networks reach a port forward at your public IPv4 address too, so a name such as cloud.example.com works at home and outside (NAT loopback). Every network with internet access can use them, also guests, and the server sees their private address, or the router’s address if they are in its own network." }),
      advanced(group("Networks left out", `${at}.networks_left_out`, left.map(([n, c]) => field(n, c)), { help: "Devices in these networks cannot use your port forwards at the public IPv4 address, nor those for IPv6." })),
    ], (s) => { s.connections[name].hairpin_nat = { enabled: inside.checked, networks_left_out: left.filter(([, c]) => c.checked).map(([n]) => n) }; }),
  );
}
