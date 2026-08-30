/* Theme toggle: cycles light → system → dark, persists to the `hoot_theme`
   cookie, and toggles the `dark` class immediately (no reload). The inline
   no-FOUC snippet in base.html applies the cookie preference before paint. */
const ORDER = ["light", "system", "dark"];

function readCookie(name) {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name && rest.length > 0) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function label(preference) {
  if (preference === "light") return "\u2600 Light";
  if (preference === "dark") return "\u263E Dark";
  return "\u25D0 System";
}

window.hootTheme = {
  apply(preference) {
    const dark =
      preference === "dark" ||
      (preference !== "light" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
  },
  current() {
    const value = readCookie("hoot_theme");
    return ORDER.includes(value) ? value : "system";
  },
  cycle() {
    const next = ORDER[(ORDER.indexOf(this.current()) + 1) % ORDER.length];
    document.cookie = `hoot_theme=${next}; Path=/; Max-Age=31536000; SameSite=Lax`;
    this.apply(next);
    document.querySelectorAll("[data-theme-toggle]").forEach((el) => {
      el.textContent = label(next);
      el.setAttribute("aria-label", `Theme: ${next}`);
    });
    return next;
  },
};

document.addEventListener("click", (event) => {
  if (event.target.closest("[data-theme-toggle]")) {
    event.preventDefault();
    window.hootTheme.cycle();
  }
});

window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
  if (window.hootTheme.current() === "system") window.hootTheme.apply("system");
});
