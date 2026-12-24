const assert = require("node:assert/strict");
const createKingTongueCore = require("../diagnostics/wasm-recovery/king_tongue_recovered_core.js");

(async () => {
  const Module = await createKingTongueCore();
  const bytes = 0xC0;
  const player = Module._malloc(bytes);
  assert.ok(player, "WASM player mirror allocation failed");
  Module.HEAPU8.fill(0, player, player + bytes);

  const allowLastPunch = Module.cwrap("kt_player_allow_last_punch", "number", ["number", "number"]);
  const getInteractivity = Module.cwrap("kt_player_get_interactivity", "number", ["number", "number"]);
  const isDead = Module.cwrap("kt_player_is_dead", "number", ["number", "number"]);
  const startMove = Module.cwrap("kt_player_start_move", "number", ["number", "number"]);
  const updateInteractivity = Module.cwrap("kt_player_update_interactivity", "number", ["number", "number", "number"]);
  const endPunch = Module.cwrap("kt_player_end_punch", "number", ["number", "number"]);
  const endBall = Module.cwrap("kt_player_end_ball", "number", ["number", "number"]);

  assert.equal(allowLastPunch(player, bytes), 1);
  assert.equal(Module.HEAPU8[player + 0xB8], 1);
  assert.equal(Module.HEAPU8[player + 0xB7], 0);
  assert.equal(Module.HEAPU8[player + 0xB9], 0);

  Module.HEAPU8[player + 0x72] = 1;
  Module.HEAPU8[player + 0x88] = 1;
  assert.equal(getInteractivity(player, bytes), 1);
  assert.equal(isDead(player, bytes), 1);
  Module.HEAPU8[player + 0x72] = 0;
  Module.HEAPU8[player + 0x88] = 0;
  assert.equal(getInteractivity(player, bytes), 0);
  assert.equal(isDead(player, bytes), 0);

  assert.equal(startMove(player, bytes), 1);
  assert.equal(Module.HEAPU8[player + 0x70], 1);
  assert.equal(Module.HEAPU8[player + 0x6F], 0);
  assert.equal(Module.HEAPU8[player + 0x71], 0);

  assert.equal(updateInteractivity(player, bytes, 1), 1);
  assert.equal(Module.HEAPU8[player + 0x72], 1);
  assert.equal(updateInteractivity(player, bytes, 0), 1);
  assert.equal(Module.HEAPU8[player + 0x72], 0);
  assert.equal(updateInteractivity(player, bytes, 3), 1);
  assert.equal(Module.HEAPU8[player + 0x72], 1, "bool input must be normalized to one bit");

  Module.HEAPU8[player + 0x30] = 1;
  assert.equal(endPunch(player, bytes), 1);
  assert.equal(Module.HEAPU8[player + 0x30], 0);
  Module.HEAPU8[player + 0xB9] = 1;
  assert.equal(endBall(player, bytes), 1);
  assert.equal(Module.HEAPU8[player + 0xB9], 0);

  assert.equal(allowLastPunch(0, bytes), 0);
  assert.equal(allowLastPunch(player, 0xB8), 0);
  assert.equal(getInteractivity(0, bytes), -1);
  assert.equal(getInteractivity(player, 0x72), -1);
  assert.equal(isDead(player, 0x88), -1);
  assert.equal(startMove(player, 0x70), 0);
  assert.equal(updateInteractivity(player, 0x72, 1), 0);
  assert.equal(endPunch(player, 0x30), 0);
  assert.equal(endBall(player, 0xB9), 0);

  Module._free(player);

  const cameraSize = Module.cwrap("kt_camera2d_orthographic_size", "number", ["number", "number"]);
  const closeTo = (actual, expected, label) => {
    assert.ok(Math.abs(actual - expected) <= 1e-5 * Math.max(1, Math.abs(expected)), label + ": expected " + expected + ", received " + actual);
  };
  closeTo(cameraSize(9, 1.5), 6, "9 / 1.5");
  closeTo(cameraSize(5, 0.5), 10, "5 / 0.5");
  closeTo(cameraSize(7.2, 1.2), 6, "7.2 / 1.2");

  process.stdout.write("PASS: seven evidence-backed Player WASM primitives; camera arithmetic helper tested separately (Unity runtime not instantiated)\n");
})().catch((error) => {
  process.stderr.write(String(error.stack || error) + "\n");
  process.exitCode = 1;
});
