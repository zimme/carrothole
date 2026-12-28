// Theme initialization and toggle controller (classic script in <head> to avoid FOUC).
(() => {
  const STORAGE_KEY = "carrothole-theme";
  /** @type {readonly (null | "dark" | "light")[]} */
  const ORDER = [null, "dark", "light"];

  /** @returns {null | "dark" | "light"} */
  function readStoredTheme() {
    try {
      const value = globalThis.localStorage?.getItem(STORAGE_KEY);
      return value === "dark" || value === "light" ? value : null;
    } catch {
      return null;
    }
  }

  /** @param {null | "dark" | "light"} mode */
  function writeStoredTheme(mode) {
    try {
      if (!globalThis.localStorage) return;
      if (mode === null) globalThis.localStorage.removeItem(STORAGE_KEY);
      else globalThis.localStorage.setItem(STORAGE_KEY, mode);
    } catch {
      // Ignore storage errors in restricted browsing modes.
    }
  }

  /** @param {null | "dark" | "light"} mode */
  function applyTheme(mode) {
    const doc = globalThis.document;
    if (!doc) return;
    const meta = /** @type {HTMLMetaElement | null | undefined} */ (doc.querySelector?.('meta[name="color-scheme"]'));
    if (meta) {
      meta.setAttribute?.("content", mode ?? "light dark");
      meta.content = mode ?? "light dark";
    }
    const button = doc.getElementById?.("theme-toggle");
    if (button) {
      const label = mode === "dark"
        ? "Theme: Dark"
        : mode === "light"
        ? "Theme: Light"
        : "Theme: System";
      button.textContent = label;
      button.dataset.theme = mode ?? "system";
      button.setAttribute?.("aria-pressed", mode === null ? "false" : "true");
      button.setAttribute?.("aria-label", label);
    }
  }

  function nextTheme() {
    const current = readStoredTheme();
    const index = ORDER.indexOf(current);
    const next = ORDER[(index + 1) % ORDER.length];
    writeStoredTheme(next);
    applyTheme(next);
  }

  function initThemeControls() {
    applyTheme(readStoredTheme());
    const button = globalThis.document?.getElementById?.("theme-toggle");
    if (button && !button.dataset.themeBound) {
      button.dataset.themeBound = "true";
      button.addEventListener?.("click", nextTheme);
    }
  }

  applyTheme(readStoredTheme());

  const doc = globalThis.document;
  if (doc) {
    if (doc.readyState === "loading") {
      doc.addEventListener?.("DOMContentLoaded", initThemeControls, { once: true });
    } else {
      initThemeControls();
    }
  }

  globalThis.addEventListener?.("storage", (event) => {
    const storageEvent = /** @type {StorageEvent} */ (event);
    if (storageEvent.key === STORAGE_KEY || storageEvent.key === null) {
      applyTheme(readStoredTheme());
    }
  });
})();
