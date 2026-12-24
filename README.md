# King Tongue — original-game browser port research

This repository is working toward a browser port of the original **King Tongue** game. The source of truth is the verified original Android release, not a replacement game.

## Current status

- Original Android Unity/IL2CPP package verified against SHA-256: `7036ccb8551cb808259f4036cb95316360306d3e2779126ba0bae2df456bde0f`
- Unity serialized-data extraction and scene/physics relationship mapping are automated in GitHub Actions.
- Decompiled gameplay code and IL2CPP metadata are being indexed for evidence-based reconstruction.
- The current `web/game.js` is an experimental browser prototype. **It is not an authentic port of the original game.**
- A genuine Unity WebGL build has **not** been produced.

## Verified reverse-engineering results

The latest completed forensic artifact (Forensics run #15) reported:

- 13,429 GameObjects and 101 root objects.
- 13,328 parent references and 13,328 child references resolved.
- 145 of 145 HingeJoint2D connections resolved.
- 1,468 Sprite objects, 253 Texture2D objects and 179 AnimationClip objects.
- 8,304 of 9,153 SpriteRenderer sprite references resolved; 849 remain unresolved and are not replaced with invented assets.
- 449 managed type definitions and 3,385 method signatures with native RVAs in the generated IL2CPP gameplay API.
- ILSpy exported 301 C# source files. Decompiled code still contains unresolved native-memory loads and unsupported instructions, so it is not assumed to be compile-ready.

These results describe extracted metadata and reverse-engineering coverage. They do not mean a playable Unity project has been reconstructed.

## Why WebGL is currently blocked

The Android release contains Unity serialized assets, IL2CPP native libraries and metadata. It does not contain the original Unity Editor project (`Assets/` plus `ProjectSettings/ProjectVersion.txt`). Android IL2CPP binaries cannot simply be relinked or converted into WebAssembly.

A genuine WebGL build requires a recovered/reconstructed Unity Editor project and a licensed Unity build environment. The WebGL workflow checks for these prerequisites and will not create placeholder WASM files.

## Main workflows

- **King Tongue - original Unity and IL2CPP forensics**: verifies the original release, extracts Unity object relationships, recovers IL2CPP metadata, decompiles managed code and audits decompiler reliability.
- **King Tongue - extract Unity game assets**: extracts and indexes original assets.
- **King Tongue - genuine Unity WebGL build**: checks project readiness and builds WebGL only when a real Unity project and license are available.

## Reproducibility and integrity

Keep source asset provenance intact. Unresolved references must remain visible in reports until they can be resolved from original serialized files or other reliable evidence. Never label a prototype, metadata export or placeholder as the original playable game.
