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

The ARM64 Il2CppDumper pass produced managed metadata outputs including Assembly-CSharp.dll dummy assemblies, dump.cs, script.json and il2cpp.h. Its dump identifies game systems such as GameState, Player, Shoot, Mob, Banana, Level, Save, Settings, KingTongueMain, Tutorial, Victory and the banana enemy subclasses. It provides type layouts, fields, method signatures and native RVAs. Il2CppDumper itself aborted with exit code 134 and logged a protected-metadata warning, so its output is partial.

**Cpp2IL recovery succeeded in Forensics run #6** after the workflow packaged the verified original Android contents into a temporary APK container. The log confirms:
- 60,951 method pointers mapped to Il2CppMethodDefinitions.
- The original Assembly-CSharp and Unity assemblies were processed.
- Cpp2IL reported 100% decompilation for 10,785 / 10,785 methods.
- Managed DLLs were emitted, including a 2.76 MB recovered Assembly-CSharp.dll and a 2.54 MB Assembly-CSharp-firstpass.dll.

This is substantial IL/CIL recovery from the native IL2CPP binary, not recovery of the original Unity Editor project or original C# source. The recovered DLL was then passed through ILSpy in Forensics run #7. It successfully exported **301 C# source files**, including the main gameplay classes `Player`, `Shoot`, `GameState`, `Level`, `Mob`, `Banana`, `Camera2D`, `KingTongueMain`, `WalkingMob`, `FlyingMob` and `TargetingMob`. The decompiled output contains readable control flow and Unity API calls, but also many unresolved native-memory loads, unknown values and `Cpp2ILHelpers.NoteDecompilerIssue` markers. For example, the key classes Player, Shoot and GameState each contain hundreds of decompiler warnings. Therefore the 10,785/10,785 figure means Cpp2IL emitted a method representation for each method; it does **not** mean every method was reconstructed correctly or is ready to compile/run. Each gameplay-critical method must be validated against native disassembly and observed game behavior before porting.

The Unity hierarchy/physics pass read 37,773 serialized objects without read errors and counted 13,429 GameObjects, 9,193 SpriteRenderers, 383 Animators, 242 Rigidbody2D components, 878 BoxCollider2D components and 145 HingeJoint2D components. However, a later inspection found that the current pointer-resolution export leaves component relationships unresolved. A diagnostic pass has been added; do not use this hierarchy JSON as a fully linked scene graph until those references are repaired and verified.

## Port status and hard gate

There is still no Unity Editor project, original Unity source project, or verified Unity WebGL build. The Android IL2CPP native libraries cannot be renamed or directly converted into WebAssembly. The recovered CIL, Unity object data, original sprites, animation clips and FMOD banks now provide a much stronger basis for reconstructing gameplay. The next gates are validating the recovered gameplay method bodies, repairing serialized scene references, reconstructing scene/prefab relationships, and implementing or rebuilding the browser runtime. A licensed Unity Editor project/build environment would still be required for a genuine Unity WebGL build.

Until those gates are passed, the current Canvas JavaScript game remains a prototype/reimplementation and is not presented as the original Unity port.
