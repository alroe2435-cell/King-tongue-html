# King Tongue — recovered gameplay logic notes

Source: the verified original Android release, processed by Cpp2IL and ILSpy in GitHub Actions run #7. Readable decompiled files are in the workflow artifact `king-tongue-original-unity-il2cpp-forensics` for run #7.

## What is recovered

- Cpp2IL mapped 60,951 method pointers and emitted 10,785 / 10,785 method representations.
- ILSpy exported 301 C# files from the recovered `Assembly-CSharp.dll`.
- Main game classes include `Player`, `Shoot`, `GameState`, `Level`, `Mob`, `Banana`, `Camera2D`, `KingTongueMain`, `WalkingMob`, `FlyingMob` and `TargetingMob`.

This is reconstructed CIL and decompiled C# generated from native IL2CPP code, not the original developer-authored C# source. Many functions contain `Cpp2ILHelpers.NoteDecompilerIssue`, unknown stack values, or unresolved native-memory loads. Treat the notes below as evidence to guide reconstruction, not as a compilable implementation.

## Gameplay systems evidenced by the recovered code

### Tongue / hook — `Shoot`

- `FixedUpdate()` checks `IsHooked()`.
- If already attached, it calls `ApplyHook()`; otherwise it calls `MoveHook()`.
- It then calls `CheckMiddlePoints()` every physics tick.
- The class exposes source Rigidbody2D, hook direction, connected Transform and Rigidbody2D, middle points, elasticity, smooth elasticity, and a maximum distance constant of 300.
- Collision-path helpers include collision-point computation, collider edge extraction, line intersection, linecasts and raycasts.

The recovered control flow confirms that the original hook is not just a visual tongue animation: it has a physics-tick attachment/swing path and tracks intermediate collision points around geometry.

### Player

- `StartMove()` sets the movement flag.
- `UpdateInteractivity(bool)` controls the player's interactivity flag.
- `ActivatePower()` sets the power-running flag and stops the hook before entering a partially unresolved native call.
- The class includes coroutines for Ninja, Paintball, Love, SlowMotion and LastPunch powers, plus spawn logic.

Several core Player methods have significant Cpp2IL reconstruction warnings. Do not copy their current decompiled bodies into a browser runtime without validation.

### Enemies / physics — `Mob`

- `OnHooked()` plays the UI grab sound and the enemy's short voice reaction, then resets hook and projectile duration counters.
- The class includes collision and trigger handlers, impact-force handling, explosion, shockwave, freeze/unfreeze, apparition and destruction paths.
- Recovered fields include break speed, explosion camera-shake settings, flying state, banana count, projectile/explosion state, and previous velocity.
- Base impact-strength constants are 100 and 200.

### Game flow — `GameState`

The recovered class contains explicit coroutine/state paths for:
- Starting a game and restarting.
- Spawning.
- Advancing to the next wave.
- Completing or failing a normal level.
- Completing an infinite-mode wave.

These provide the state-machine map for recreating menu-to-gameplay transitions and level progression. The coroutine bodies still need per-method validation.

### Level and content loading — `Level`

- The class exposes music, wave data, score-medal and time-medal settings.
- It loads prefabs through `Resources.Load(prefabPath)` and instantiates them at positions.
- This indicates that the original game's prefab/resource naming and references are important to scene reconstruction.

### Camera — `Camera2D`

The class exposes follow smoothing, min/max zoom, bounds, aspect-ratio handling, orthographic size, position fitting, visibility checks, camera overrides and positional shake.

### Collectibles — `Banana`

The class uses a Rigidbody2D and stores speed, maximum speed, interpolation speed and collectible value. It has an initialization method accepting direction and value.

## Next reconstruction order

1. Repair Unity serialized-object pointer links so GameObjects can be connected to their Transform, SpriteRenderer, Animator, Rigidbody2D and Collider components.
2. Rebuild scene/prefab hierarchy and extract the actual sprite/animation bindings.
3. Validate the `Shoot` physics loop and Player movement against the original Android runtime, then reproduce them in the browser runtime.
4. Reconstruct enemy behaviors and game-state progression from the recovered classes.
5. Convert/replace FMOD playback for browser use and verify animation timing and scene transitions.

## Important boundary

The current `web/` Canvas implementation is still a prototype. This recovery work materially improves the evidence available for a faithful browser port, but there is no verified Unity WebGL build or complete browser port yet.
