import { BUILD_CONFIG } from "./config.js";

const byId = (id) => document.getElementById(id);

function showError(message) {
  const error = byId("error");
  error.textContent = message;
  error.hidden = false;
  byId("loading-status").textContent = "The original game could not be started.";
  byId("loading-detail").textContent = "No substitute gameplay is loaded.";
}

function loadScript(url) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = url;
    script.async = true;
    script.onload = resolve;
    script.onerror = () => reject(new Error("Unity loader file is missing: " + url));
    document.head.appendChild(script);
  });
}

export async function startOriginalUnityGame() {
  const { buildRoot, productName, companyName, productVersion } = BUILD_CONFIG;
  const prefix = `${buildRoot}/${productName}`;
  const loaderUrl = `${prefix}.loader.js`;
  const canvas = byId("unity-canvas");
  const fill = byId("progress-fill");
  const status = byId("loading-status");
  const detail = byId("loading-detail");

  try {
    if (!("WebAssembly" in window) || !window.WebGL2RenderingContext) {
      throw new Error("This browser does not provide the WebAssembly and WebGL2 features required by the Unity build.");
    }
    await loadScript(loaderUrl);
    if (typeof window.createUnityInstance !== "function") {
      throw new Error("The Unity loader did not expose createUnityInstance.");
    }
    status.textContent = "Loading original Unity game…";
    const instance = await window.createUnityInstance(canvas, {
      dataUrl: `${prefix}.data`,
      frameworkUrl: `${prefix}.framework.js`,
      codeUrl: `${prefix}.wasm`,
      streamingAssetsUrl: "StreamingAssets",
      companyName,
      productName,
      productVersion
    }, (progress) => {
      const percent = Math.round(progress * 100);
      fill.style.width = percent + "%";
      detail.textContent = percent + "%";
    });
    byId("loading").hidden = true;
    canvas.focus({ preventScroll: true });
    window.kingTongueUnityInstance = instance;
    return instance;
  } catch (error) {
    showError(error instanceof Error ? error.message : String(error));
    throw error;
  }
}
