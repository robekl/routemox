// Chart arithmetic, without a page. Tested by webtest/.

export function niceTop(value) {
  if (!(value > 0)) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 4, 5, 10].map((m) => m * power).find((n) => n >= value * 0.999999);
}

const RATES = [[1e6, "Gbit/s"], [1e3, "Mbit/s"], [0, "kbit/s"]];
const digits = (n) => (n >= 10 || Number.isInteger(n) ? n.toFixed(0) : n.toFixed(1));

// How to show values up to this top: what to divide by, and the unit.
export const UNITS = {
  rate(top) {
    const [per, name] = RATES.find(([least]) => top >= least);
    return { per: per || 1, name };
  },
  delay: () => ({ per: 1, name: "ms" }),
  loss: () => ({ per: 1, name: "%" }),
  drops: () => ({ per: 1, name: "%" }),
};
const LEAST = { loss: 10, drops: 1 }; // the scale reaches at least this far, so that very little does not look like much

// The end of the scale. A limit is in it once the values come near, or its line would be missing just when it counts.
export const scaleTop = (kind, top, limit = 0) => Math.max(LEAST[kind] ?? 0, niceTop(top > limit / 2 ? Math.max(top, limit) : top));

export function show(kind, value) {
  if (value === null || value === undefined) return "No data";
  const unit = UNITS[kind](value);
  return `${digits(value / unit.per)} ${unit.name}`;
}

// Neighbors further apart than one step have a gap between them, which is drawn as a gap.
export function runs(points, step) {
  const found = [];
  let run = null;
  for (const [t, value] of points) {
    if (value === null || value === undefined) { run = null; continue; }
    if (run && t - run.at(-1)[0] <= step * 1.5) run.push([t, value]);
    else found.push((run = [[t, value]]));
  }
  return found;
}

export const line = (run, x, y) => run.map(([t, v], i) => `${i ? "L" : "M"}${x(t).toFixed(1)} ${y(v).toFixed(1)}`).join("");

export function nearest(points, t) {
  let best = 0;
  points.forEach((p, i) => { if (Math.abs(p[0] - t) < Math.abs(points[best][0] - t)) best = i; });
  return best;
}

export function summary(points) {
  const known = points.map((p) => p[1]).filter((v) => v !== null && v !== undefined);
  return known.length ? { now: points.at(-1)[1] ?? null, top: Math.max(...known) } : null;
}
