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
