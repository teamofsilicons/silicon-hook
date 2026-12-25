import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { siliconBox, siliconLook, siliconPixels } from "../lib/silicon-avatar";

test("a Silicon keeps the face Silicon Accounts gives it", () => {
  const uuid = "0f8fad5b-d9cb-469f-a165-70867728950e";
  const look = siliconLook(uuid);
  const picture = createHash("sha256").update(siliconPixels(look).map(pixel => `${pixel.row},${pixel.column},${pixel.color}`).sort().join("|")).digest("hex");
  // Taken from Accounts' own generator.
  assert.deepEqual(look, { form: "cloud", palette: "pink", eyes: "inward", mirror: true, seed: 926 });
  assert.equal(siliconBox(look), "1 1 14 14");
  assert.equal(picture, "938dcdecf8d0b5e22beded0d0d772f7c7707da64d4173e79e94c8cb2648fe220");
});
