import assert from "node:assert/strict";
import { test } from "node:test";
import { UNITS, nearest, niceTop, runs, scaleTop, summary } from "../routemox/web/static/chart.js";

test("the top of the scale is round and never below the data", () => {
  for (const v of [0.3, 1, 7, 99, 100, 101, 12345, 987654]) {
    const top = niceTop(v);
    assert.ok(top >= v && top <= v * 2.5, `${v}: ${top}`);
  }
  for (const v of [0, null, undefined, NaN, -1]) assert.equal(niceTop(v), 1);
});

test("a gap in time or in values is not drawn over", () => {
  assert.deepEqual(runs([[0, 1], [6, 2], [12, null], [18, 3], [60, 4], [66, 5]], 6).map((r) => r.length), [2, 1, 2]);
});

test("rates change their unit with the size", () => {
  assert.deepEqual([500, 5000, 5e6].map((v) => UNITS.rate(v).per), [1, 1e3, 1e6]);
});

test("the nearest point is found", () => {
  const points = [[0, 1], [6, 2], [12, 3]];
  assert.deepEqual([-50, 2, 4, 99].map((t) => nearest(points, t)), [0, 0, 1, 2]);
});

test("no data is not zero", () => {
  assert.equal(summary([]), null);
  assert.equal(summary([[0, null]]), null);
  assert.deepEqual(summary([[0, 5], [6, null]]), { now: null, top: 5 });
});

test("a limit is on the scale once the line is busy", () => {
  for (const [limit, top] of [[41000, 39500], [105000, 99000], [210000, 199000], [510000, 490000], [50000, 26000]]) assert.ok(scaleTop("rate", top, limit) >= limit);
  assert.ok(scaleTop("rate", 900, 50000) < 2000); // or a quiet line would be flat
  assert.equal(scaleTop("rate", 900), niceTop(900));
});

test("very little loss does not look like much, and few drops can still be seen", () => {
  assert.ok(scaleTop("loss", 0.4) > scaleTop("drops", 0.4));
  assert.ok(scaleTop("drops", 0.01) >= 1);
  assert.ok(scaleTop("drops", 3.7) >= 3.7);
});
