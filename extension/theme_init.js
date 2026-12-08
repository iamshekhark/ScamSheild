// Pre-paint theme initialization (MV3 CSP compliant external script)
// Prevents theme flash by synchronously resolving saved preference before body renders.
(() => {
  try {
    const pref = localStorage.getItem("scamshield_theme") || "system";
    const normalized = pref === "light" || pref === "dark" || pref === "system" ? pref : "system";
    const resolved =
      normalized === "system"
        ? (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
        : normalized;
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.dataset.themePreference = normalized;
    document.documentElement.style.colorScheme = resolved;
  } catch {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
