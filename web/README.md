# King Tongue browser build

This directory hosts the **original Unity game**. It is not a JavaScript gameplay remake.

## Modular structure

- `index.html` — semantic shell and module entry point.
- `styles/base.css` — global reset and theme.
- `styles/game-shell.css` — responsive canvas and fullscreen control.
- `styles/loading.css` — loading and explicit failure UI.
- `js/config.js` — Unity build identity and output location.
- `js/viewport.js` — mobile viewport and fullscreen behavior.
- `js/unity-loader.js` — loads genuine Unity WebGL loader/data/framework/WASM files.
- `js/main.js` — composition root wiring the modules together.

## Expected genuine Unity output

After the original Unity project passes gameplay/runtime readiness and Unity WebGL build succeeds, copy the emitted files into `web/Build/`:

- `KingTongue.loader.js`
- `KingTongue.data`
- `KingTongue.framework.js`
- `KingTongue.wasm`

Also copy the generated `StreamingAssets/` directory when present. If Unity emits different names, update `js/config.js` and `js/unity-loader.js` together.

## Fidelity and release gates

- The retired `game.js` Canvas prototype is not loaded and is not a fallback.
- No playable state is claimed until the original Unity runtime, scene flow, player/tongue physics, enemies, levels, UI, audio, and saves are restored and tested.
- A successful shell check is not a gameplay test.
- Publish only after a genuine Unity WebGL build exists and browser interaction tests pass on desktop and mobile.
