const assert = require("node:assert/strict");
const createKingTongueCore = require("../diagnostics/wasm-recovery/king_tongue_recovered_core.js");

(async () => {
  const Module = await createKingTongueCore();

  const allowLastPunch = Module.cwrap("kt_player_allow_last_punch", "number", ["number", "number"]);
  const bytes = 0xC0;
  const player = Module._malloc(bytes);
  assert.ok(player, "WASM player mirror allocation failed");
  Module.HEAPU8.fill(0, player, player + bytes);

  assert.equal(allowLastPunch(player, bytes), 1, "verified player field write should succeed");
  assert.equal(Module.HEAPU8[player + 0xB8], 1, "allowLastPunch must be set at native offset 0xB8");
  assert.equal(Module.HEAPU8[player + 0xB7], 0, "adjacent bytes must remain unchanged");
  assert.equal(Module.HEAPU8[player + 0xB9], 0, "adjacent bytes must remain unchanged");
  assert.equal(allowLastPunch(player, 0xB8), 0, "undersized object mirror must be rejected");
  assert.equal(allowLastPunch(0, bytes), 0, "null object mirror must be rejected");
  Module._free(player);

  const cameraSize = Module.cwrap("kt_camera2d_orthographic_size", "number", ["number", "number"]);
  const closeTo = (actual, expected, label) => {
    assert.ok(Math.abs(actual - expected) <= 1e-5 * Math.max(1, Math.abs(expected)), `${label}: expected ${expected}, received ${actual}`);
  };
  closeTo(cameraSize(9, 1.5), 6, "9 / 1.5");
  closeTo(cameraSize(5, 0.5), 10, "5 / 0.5");
  closeTo(cameraSize(7.2, 1.2), 6, "7.2 / 1.2");

  process.stdout.write("PASS: recovered Player.AllowLastPunch and Camera2D.SetOrthoSize WASM primitives\n");
})().catch((error) => {
  process.stderr.write(String(error.stack || error) + "\n");
  process.exitCode = 1;
});
