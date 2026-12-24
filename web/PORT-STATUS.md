# King Tongue browser port status

## Current implementation
- Mobile-first Canvas renderer with responsive scaling.
- Touch and keyboard movement/jump controls.
- Tongue tether mechanic with swing constraint and release.
- Enemy collision, scoring, lives, level reset, coins, and camera follow.
- Uses original exported sprites from the Unity Android package:
  - `sprite_282_Sprite_282.png`: playable character artwork
  - `sprite_327_Sprite_327.png`: title artwork
  - `sprite_345_Sprite_345.png` and `sprite_480_Sprite_480.png`: enemy artwork

## Important fidelity boundary
The Android build is Unity IL2CPP. The browser build is a JavaScript reimplementation, not a direct conversion of the native Unity executable. The current game loop is a playable prototype and still needs scene/layout reconstruction, exact character animation mapping, original level data, and audio-bank conversion before it can be described as a faithful full port.

## Original Unity recovery — verified findings (2026-12-24)

The original release archive was SHA-256 verified before inspection. UnityPy extracted 1,721 browser/recovery files, including the original FMOD banks, and identified 1,468 Sprite objects, 253 Texture2D objects, 179 AnimationClip objects, 13,429 GameObjects, 9,193 SpriteRenderers, 383 Animators, 242 Rigidbody2D components, 878 BoxCollider2D components and 145 HingeJoint2D components.

The ARM64 Il2CppDumper pass produced managed metadata outputs including Assembly-CSharp.dll dummy assemblies, dump.cs, script.json and il2cpp.h. The dump contains game systems such as GameState, Player, Shoot, Mob, Banana, Level, Save, Settings, KingTongueMain, Tutorial, Victory and the banana enemy subclasses. These outputs expose type layouts, field names, method signatures and native RVAs; they do **not** contain recovered executable CIL method bodies. Il2CppDumper also logged a protected-metadata warning, so its output must be treated as partial metadata recovery.

Cpp2IL did not run on the previous pass because the release ZIP contains unpacked Android package contents rather than a file ending in .apk. The forensic workflow has now been changed to package the verified original assets/lib layout into a temporary APK container before retrying Cpp2IL, and to export a structured gameplay API inventory from Il2CppDumper's output. That retry has not yet been verified.

## Port status and hard gate

There is still no Unity Editor project, original C# source tree, or verified Unity WebGL build. The Android IL2CPP native libraries cannot be renamed or directly converted into WebAssembly. The next real-port gate is successful recovery of gameplay method logic (Cpp2IL or native-code analysis), followed by reconstruction of the original Unity scenes/components and a browser runtime that can reproduce them. Until then, the current Canvas JavaScript game remains a prototype/reimplementation and is not presented as the original Unity port.
