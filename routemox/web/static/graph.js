// One series over time: a line on a light wash, with a readout for pointer, touch and arrow keys. Or several: lines that differ in color and in
// their dashes, with a legend.
import { UNITS, line, nearest, runs, scaleTop, show, summary } from "./chart.js";
import { atMinute, atSecond, h } from "./ui.js";

export const SPANS = { fine: ["Last 5 minutes", 6, 300], coarse: ["Last 2 hours", 60, 7200] };
const PAD = { left: 46, right: 12, top: 10, bottom: 22 }, NS = "http://www.w3.org/2000/svg";

function svg(tag, attributes, text, ...inside) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  if (text !== undefined && text !== null) node.textContent = text;
  node.append(...inside);
  return node;
}

// limit: what the router holds this rate to, in kbit/s. Dashed, so it does not depend on color alone. Its number is the one in the settings.
// several: the names of the lines, if there is more than one. A point is then [time, value of the first, of the second, ...].
export function graph([key, name, kind], limit = 0, several = []) {
  const held = `${(limit / 1000).toLocaleString("en-US", { maximumFractionDigits: 3 })} Mbit/s`;
  const now = h("span", { class: "now" }), picture = svg("svg", { role: "img", tabindex: "0" }), tip = h("div", { class: "tip", hidden: true });
  const aloud = h("p", { class: "unseen", role: "status" }); // what the arrow keys found. Not for the pointer, which passes many points
  const plot = h("div", { class: "plot" }, picture, tip), each = several.length ? several : [name], mark = (what, i) => (several.length ? `${what} s${i}` : what);
  const values = several.map(() => h("b", {})), legend = several.length > 0 && h("ul", { class: "legend" }, several.map((one, i) =>
    h("li", {}, svg("svg", { class: "dash", "aria-hidden": "true" }, null, svg("line", { class: mark("series", i), x1: 0, x2: 22, y1: 5, y2: 5 })), `${one} `, values[i])));
  const summaries = () => each.map((_, i) => summary(points.map((p) => [p[0], p[1 + i]])));
  const root = h("section", { class: `card graph ${key}` }, h("div", { class: "head" }, h("h3", {}, name), !legend && now), legend, limit > 0 && h("p", { class: "quiet key" }, svg("svg", { class: "dash", "aria-hidden": "true" }, null, svg("line", { class: "limit", x1: 0, x2: 22, y1: 5, y2: 5 })), `Limit ${held}`), plot, aloud);
  let points = [], least = 0, span = "fine", scale = null, chosen = null, cursor = null;
  const label = (t) => (span === "fine" ? atSecond : atMinute)(t * 1000);

  function draw() {
    const width = plot.clientWidth, height = plot.clientHeight;
    if (!width) return;
    const [, step, seconds] = SPANS[span], end = points.length ? points.at(-1)[0] : Math.floor(Date.now() / 1000), begin = end - seconds;
    const top = scaleTop(kind, Math.max(0, least, ...summaries().map((s) => s?.top ?? 0)), limit), unit = UNITS[kind](top), base = height - PAD.bottom;
    const x = (t) => PAD.left + ((t - begin) / seconds) * (width - PAD.left - PAD.right), y = (v) => base - (v / top) * (base - PAD.top);
    scale = { x, y, begin, seconds, width, base };
    picture.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const parts = [0, 0.5, 1].flatMap((f) => [svg("line", { class: "grid", x1: PAD.left, x2: width - PAD.right, y1: y(top * f), y2: y(top * f) }),
      svg("text", { x: PAD.left - 6, y: y(top * f) + 4, "text-anchor": "end" }, String(Number(((top * f) / unit.per).toFixed(2))))]);
    parts.push(svg("text", { x: PAD.left, y: height - 5 }, label(begin)), svg("text", { x: width - PAD.right, y: height - 5, "text-anchor": "end" }, label(end)),
      svg("text", { x: (PAD.left + width - PAD.right) / 2, y: height - 5, "text-anchor": "middle" }, unit.name));
    for (const [i, run] of each.flatMap((_, i) => runs(points.filter((p) => p[0] >= begin).map((p) => [p[0], p[1 + i]]), step).map((r) => [i, r]))) {
      const d = line(run, x, y);
      if (run.length > 1 && !several.length) parts.push(svg("path", { class: "wash", d: `${d}L${x(run.at(-1)[0]).toFixed(1)} ${base}L${x(run[0][0]).toFixed(1)} ${base}Z` }));
      parts.push(run.length > 1 ? svg("path", { class: mark("series", i), d }) : svg("circle", { class: mark("single", i), cx: x(run[0][0]), cy: y(run[0][1]), r: 2 })); // a line of one point would not be seen
    }
    if (limit && limit <= top) parts.push(svg("line", { class: "limit", x1: PAD.left, x2: width - PAD.right, y1: y(limit), y2: y(limit) }));
    parts.push((cursor = svg("g", {})));
    picture.replaceChildren(...parts);
    if (chosen !== null) point(chosen);
  }
  function point(t) {
    if (!points.length || !scale) return;
    const [when, ...read] = points[nearest(points, t)], cx = scale.x(when);
    chosen = when;
    cursor.replaceChildren(svg("line", { class: "cross", x1: cx, x2: cx, y1: PAD.top, y2: scale.base }));
    read.forEach((value, i) => { if (value !== null && value !== undefined) cursor.append(svg("circle", { class: mark("dot", i), cx, cy: scale.y(value), r: 4.5 })); });
    tip.replaceChildren(...(several.length ? several.map((one, i) => h("span", {}, `${one} `, h("b", {}, show(kind, read[i])))) : [h("b", {}, show(kind, read[0]))]), h("span", {}, label(when)));
    tip.hidden = false;
    tip.style.left = `${Math.max(0, cx < scale.width / 2 ? cx + 10 : cx - tip.offsetWidth - 10)}px`;
  }
  const leave = () => { chosen = null; tip.hidden = true; aloud.textContent = ""; cursor?.replaceChildren(); };
  picture.addEventListener("pointermove", (e) => {
    const inside = scale && scale.width - PAD.left - PAD.right;
    if (scale) point(scale.begin + ((e.clientX - picture.getBoundingClientRect().left - PAD.left) / inside) * scale.seconds);
  });
  picture.addEventListener("pointerleave", leave);
  picture.addEventListener("blur", leave);
  picture.addEventListener("keydown", (e) => {
    const way = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!way || !points.length) return;
    e.preventDefault();
    point(points[Math.max(0, Math.min(points.length - 1, chosen === null ? points.length - 1 : nearest(points, chosen) + way))][0]);
    aloud.textContent = [...tip.children].map((part) => part.textContent).join(", ");
  });
  const escape = (e) => { if (e.key === "Escape" && !tip.hidden) leave(); }; // the box covers a part of the graph, also while only the mouse is there (WCAG 2.2, 1.4.13)
  document.addEventListener("keydown", escape);
  const watch = new ResizeObserver(draw);
  watch.observe(plot);
  return { root, stop: () => { watch.disconnect(); document.removeEventListener("keydown", escape); }, set(next, which, scaled = 0) { // scaled: the highest value of all graphs that have the same scale as this one
    points = next;
    least = scaled;
    span = which;
    const all = summaries(), told = all.some(Boolean) ? all.map((s, i) => `${several.length ? `${several[i]} ` : ""}${s ? `now ${show(kind, s.now)}, highest ${show(kind, s.top)}` : "no data"}`) : [];
    now.textContent = show(kind, all[0]?.now);
    values.forEach((value, i) => { value.textContent = show(kind, all[i]?.now); });
    picture.setAttribute("aria-label", told.length ? `${name}, ${SPANS[span][0].toLowerCase()}: ${told.join("; ")}${limit ? `, limit ${held}` : ""}. Use the arrow keys to read points.` : `${name}: no data yet`);
    draw();
  } };
}
