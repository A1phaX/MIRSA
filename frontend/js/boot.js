// Runs before the page paints: applies the saved theme and language so there is no flash.
(function () {
    var d = document.documentElement, theme = null, lang = null;
    try { theme = localStorage.getItem("mirsa.theme"); lang = localStorage.getItem("mirsa.lang"); } catch (e) { /* storage blocked */ }
    if (theme !== "light" && theme !== "dark") theme = "dark";
    var supported = ["en", "ar", "es", "fr"];
    if (supported.indexOf(lang) === -1) {
        var guess = ((navigator.language || "en").slice(0, 2)).toLowerCase();
        lang = supported.indexOf(guess) !== -1 ? guess : "en";
    }
    d.setAttribute("data-theme", theme);
    d.setAttribute("lang", lang);
    d.setAttribute("dir", lang === "ar" ? "rtl" : "ltr");
    if (!("PageRevealEvent" in window)) d.classList.add("vt-fallback");   // browsers without cross-page view transitions get a simple fade
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "light" ? "#F3EFFF" : "#030308");
})();
