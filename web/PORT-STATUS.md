# King Tongue — authentic port recovery status

## Deployment boundary

The JavaScript Canvas game in `web/game.js` is a retired prototype. It is **not** an authentic King Tongue port and must not be deployed or offered as a test build. GitHub Pages deployment is disabled until a genuine original-runtime build is verified.

## Original-game recovery evidence

The exact original Android release archive is SHA-256 verified before every forensic run.

Verified reconstruction findings from the latest completed full forensic artifact (run #107):

- AssetRipper recovered the original Unity 2021.3.57f2 project data, including 44 scenes, 51 prefabs, 179 animation clips, 58 Animator Controllers, and 299 C# script files.
- The serialized Unity inventory contains 13,429 GameObjects, 9,193 SpriteRenderers, 383 Animators, 242 Rigidbody2D components, 878 BoxCollider2D components, and 145 HingeJoint2D components.
- The hierarchy/physics pass resolved 13,328/13,328 parent references and child references, 9,153/9,153 sprite references, 360/360 Animator controller references, and 145/145 hinge connections.
- The original Unity scene, prefab, sprite, and animation data is available for reconstruction. This is not yet a playable Unity project.

## Original IL2CPP gameplay recovery

- Cpp2IL emitted managed representations for 10,785/10,785 methods; this is not proof that every method is correct or compilable.
- ILSpy exported 301 C# source files. Core gameplay files still contain many unresolved native-memory loads and decompiler markers.
- Ghidra decompiled 53/54 selected original ARM64 gameplay methods in run #107. The 53 recovered methods passed first-instruction byte and instruction-count checks.
- Native pseudocode and decompiled C# are evidence for reconstruction, not ready-to-run WebAssembly or original C# source.

## WebAssembly work

The first evidence-gated portable primitives are:

- `Player.AllowLastPunch`: original IL2CPP field offset `0xB8`, confirmed by both the IL2CPP field dump and Ghidra native output.
- `Camera2D.SetOrthoSize`: original calculation `size / aspectRatio`, with `aspectRatio` confirmed at offset `0x80`.

CI compiles and tests these isolated primitives as WASM only when their original C# bodies, native byte checks, and field offsets all pass. These modules do not constitute a complete game runtime.

## Remaining blockers

- Recover and validate the remaining Player, Shoot, GameState, Level, Mob, enemy, and scene lifecycle methods.
- Restore those verified methods into the original AssetRipper Unity scripts without replacing unknown code with guesses.
- Reconstruct the Unity runtime services required by the original game: 2D physics, coroutines, animation, input, audio/FM0D, scene transitions, save state, and object lifecycle.
- Build and test the reconstructed project in a real Unity WebGL environment.

**No browser build is considered ready until the original game systems are running. The old JavaScript prototype is not the target.**
