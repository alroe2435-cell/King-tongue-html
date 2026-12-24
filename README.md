# King Tongue — original-game browser port research

This repository is working toward a browser port of the original **King Tongue** game. The source of truth is the verified original Android release, not a replacement game.

## Current status

- Original Android Unity/IL2CPP package verified against SHA-256: `7036ccb8551cb808259f4036cb95316360306d3e2779126ba0bae2df456bde0f`.
- A generated Unity reconstruction project is now produced as a GitHub Actions artifact, using Unity version `2021.3.57f2`.
- The project contains 44 reconstructed level scenes (`level0`–`level43`), 101 recovered prefabs and 312 deduplicated original sprite images.
- The current `web/game.js` remains an experimental browser prototype. **It is not an authentic playable port of the original game.**
- A genuine Unity WebGL build has **not** been produced.

## Latest verified reconstruction

Forensics run #51 completed successfully: [open the run and download its artifact](https://github.com/alroe2435-cell/King-tongue-html/actions/runs/51529233624). The artifact contains the generated Unity project under `reconstructed-project/UnityProject/`.

Structural validation of the generated Unity YAML reported:

- 101 prefabs and 44 scenes.
- 75,050 YAML documents checked.
- Zero duplicate document IDs, unresolved local fileID references, or missing asset GUIDs.
- All 13,328 parent and 13,328 child references resolved in the source scene graph.
- All 9,153 SpriteRenderer sprite references resolved in the source graph; 312 unique original sprite images were exported.
- All 360 animator-controller pointers and 145 source HingeJoint2D connections resolved in the source graph.
- Six hinge connections could not be reattached inside the separate generated prefab boundaries; these remain explicit in the project report.
- 393 Animator components are not yet rebuilt with their original controller state machines and animation bindings.

The ARM64 native-code pass also disassembled 54 selected gameplay methods, yielding 5,821 instruction lines for further reverse engineering.

## Remaining blockers to a playable port

- The Android release is IL2CPP, not an original Unity C# source project. The generated Unity project reconstructs serialized scene/prefab structure and original art, but is not the original Editor project.
- Of 3,645 MonoBehaviour objects observed, only 108 typetrees were readable by the current parser and only three script references were resolved. The rest are not fabricated or silently replaced.
- Original gameplay MonoBehaviour implementations, AnimatorController state machines, and the main gameplay bootstrap still need to be reconstructed and verified.
- Until those systems are restored, the generated scenes are inspectable but not playable, and a WebGL build would not represent the original game.

## Main workflows

- **King Tongue - original Unity and IL2CPP forensics**: verifies the original release, extracts scene/physics/UI relationships, generates Unity reconstruction scenes and prefabs, disassembles core native methods, and audits decompiler reliability.
- **King Tongue - extract Unity game assets**: extracts and indexes original assets.
- **King Tongue - genuine Unity WebGL build**: checks for a verified gameplay project and builds WebGL only when a real playable project and Unity license are available.

## Reproducibility and integrity

Keep original asset provenance intact. Unresolved references remain visible until reliable evidence resolves them. Never label metadata, reconstructed prefabs, or the browser prototype as the original playable game.