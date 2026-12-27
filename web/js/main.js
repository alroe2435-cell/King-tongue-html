import { bindFullscreen, bindViewport } from "./viewport.js";
import { startOriginalUnityGame } from "./unity-loader.js";

const canvas = document.getElementById("unity-canvas");
bindViewport(canvas);
bindFullscreen(document.getElementById("fullscreen"), document.getElementById("game-shell"));

startOriginalUnityGame().catch((error) => {
  // The loader displays the exact failure. Never fall back to the retired JS prototype.
  console.error("King Tongue Unity WebGL startup failed:", error);
});
