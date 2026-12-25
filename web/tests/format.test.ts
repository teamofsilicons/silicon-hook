import assert from "node:assert/strict";
import { test } from "node:test";
import { formatDay } from "../lib/format";

test("a day heading says Today and Yesterday by the reader's own calendar, across a year's end", () => {
  const now = new Date(2027, 0, 1, 0, 30);
  assert.equal(formatDay(new Date(2027, 0, 1, 0, 5).toISOString(), undefined, now), "Today");
  assert.equal(formatDay(new Date(2026, 11, 31, 23, 55).toISOString(), undefined, now), "Yesterday");
  assert.equal(formatDay(new Date(2026, 11, 30, 12).toISOString(), undefined, now), "Wednesday, December 30, 2026");
});

test("a set time zone gives the same date on the server and in the browser, never Today", () => {
  assert.equal(formatDay("2026-12-25T20:00:00Z", "Asia/Kolkata", new Date("2026-12-25T21:00:00Z")), "Saturday, December 26");
});
