// One series over time: a line on a light wash, with a readout for pointer, touch and arrow keys.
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
export function graph([key, name, kind], limit = 0) {
  const held = `${(limit / 1000).toLocaleString("en-US", { maximumFractionDigits: 3 })} Mbit/s`;
  const now = h("span", { class: "now" }), picture = svg("svg", { role: "img", tabindex: "0" }), tip = h("div", { class: "tip", hidden: true });
  const plot = h("div", { class: "plot" }, picture, tip);
  const root = h("section", { class: `card graph ${key}` }, h("div", { class: "head" }, h("h3", {}, name), now), limit > 0 && h("p", { class: "quiet key" }, svg("svg", { class: "dash", "aria-hidden": "true" }, null, svg("line", { class: "limit", x1: 0, x2: 22, y1: 5, y2: 5 })), `Limit ${held}`), plot);
  let points = [], least = 0, span = "fine", scale = null, chosen = null, cursor = null;
  const label = (t) => (span === "fine" ? atSecond : atMinute)(t * 1000);

  function draw() {
    const width = plot.clientWidth, height = plot.clientHeight;
    if (!width) return;
    const [, step, seconds] = SPANS[span], end = points.length ? points.at(-1)[0] : Math.floor(Date.now() / 1000), begin = end - seconds;
    const known = summary(points), top = scaleTop(kind, Math.max(known?.top ?? 0, least), limit), unit = UNITS[kind](top), base = height - PAD.bottom;
    const x = (t) => PAD.left + ((t - begin) / seconds) * (width - PAD.left - PAD.right), y = (v) => base - (v / top) * (base - PAD.top);
    scale = { x, y, begin, seconds, width, base };
    picture.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const parts = [0, 0.5, 1].flatMap((f) => [svg("line", { class: "grid", x1: PAD.left, x2: width - PAD.right, y1: y(top * f), y2: y(top * f) }),
      svg("text", { x: PAD.left - 6, y: y(top * f) + 4, "text-anchor": "end" }, String(Number(((top * f) / unit.per).toFixed(2))))]);
    parts.push(svg("text", { x: PAD.left, y: height - 5 }, label(begin)), svg("text", { x: width - PAD.right, y: height - 5, "text-anchor": "end" }, label(end)),
      svg("text", { x: (PAD.left + width - PAD.right) / 2, y: height - 5, "text-anchor": "middle" }, unit.name));
    for (const run of runs(points.filter((p) => p[0] >= begin), step)) {
      const d = line(run, x, y);
      if (run.length > 1) parts.push(svg("path", { class: "wash", d: `${d}L${x(run.at(-1)[0]).toFixed(1)} ${base}L${x(run[0][0]).toFixed(1)} ${base}Z` }));
      parts.push(svg("path", { class: "series", d: run.length > 1 ? d : `${d}h0` }));
    }
    if (limit && limit <= top) parts.push(svg("line", { class: "limit", x1: PAD.left, x2: width - PAD.right, y1: y(limit), y2: y(limit) }));
    parts.push((cursor = svg("g", {})));
    picture.replaceChildren(...parts);
    if (chosen !== null) point(chosen);
  }
  function point(t) {
    if (!points.length || !scale) return;
    const [when, value] = points[nearest(points, t)], cx = scale.x(when);
    chosen = when;
    cursor.replaceChildren(svg("line", { class: "cross", x1: cx, x2: cx, y1: PAD.top, y2: scale.base }));
    if (value !== null && value !== undefined) cursor.append(svg("circle", { class: "dot", cx, cy: scale.y(value), r: 4.5 }));
    tip.replaceChildren(h("b", {}, show(kind, value)), h("span", {}, label(when)));
    tip.hidden = false;
    tip.style.left = `${Math.max(0, cx < scale.width / 2 ? cx + 10 : cx - tip.offsetWidth - 10)}px`;
  }
  const leave = () => { chosen = null; tip.hidden = true; cursor?.replaceChildren(); };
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
  });
  const watch = new ResizeObserver(draw);
  watch.observe(plot);
  return { root, stop: () => watch.disconnect(), set(next, which, scaled = 0) { // scaled: the highest value of all graphs that have the same scale as this one
    points = next;
    least = scaled;
    span = which;
    const known = summary(points);
    now.textContent = show(kind, known?.now);
    picture.setAttribute("aria-label", known ? `${name}, ${SPANS[span][0].toLowerCase()}: now ${show(kind, known.now)}, highest ${show(kind, known.top)}${limit ? `, limit ${held}` : ""}. Use the arrow keys to read points.` : `${name}: no data yet`);
    draw();
  } };
}
