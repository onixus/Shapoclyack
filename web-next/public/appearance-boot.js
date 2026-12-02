/* Apply the saved theme and locale before first paint.
 * Kept as a same-origin file so production CSP can use script-src 'self'
 * without 'unsafe-inline'. Must stay aligned with src/lib/appearance.ts
 * (readThemePreference, resolveTheme, applyTheme, applyLocale). */
(function () {
  try {
    var d = document.documentElement;
    var next = localStorage.getItem("apex.theme");
    var legacy = localStorage.getItem("shapoclyack.theme");
    var pref =
      next === "dark" || next === "light" || next === "system"
        ? next
        : legacy === "light" || legacy === "dark"
          ? legacy
          : "dark";
    if (
      next !== "dark" &&
      next !== "light" &&
      next !== "system" &&
      (legacy === "light" || legacy === "dark")
    ) {
      localStorage.setItem("apex.theme", pref);
    }
    var resolved = pref;
    if (pref === "system") {
      resolved = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    d.classList.toggle("dark", resolved === "dark");
    d.classList.toggle("light", resolved === "light");
    d.dataset.theme = resolved;
    d.style.colorScheme = resolved;
    var l = localStorage.getItem("shapoclyack.locale");
    if (l === "ru" || l === "en") d.lang = l;
  } catch (e) {}
})();
