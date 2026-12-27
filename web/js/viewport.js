export function bindViewport(canvas) {
  const resize = () => {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    canvas.style.width = "100%";
    canvas.style.height = "100%";
    canvas.dataset.pixelRatio = String(ratio);
  };
  window.addEventListener("resize", resize, { passive: true });
  window.addEventListener("orientationchange", resize, { passive: true });
  resize();
}

export function bindFullscreen(button, target) {
  button.addEventListener("click", async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await target.requestFullscreen();
    } catch (error) {
      console.warn("Fullscreen is unavailable in this browser.", error);
    }
  });
}
