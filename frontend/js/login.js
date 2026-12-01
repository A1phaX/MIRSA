// MIRSA - sign-in page (v1.9)
"use strict";
(function () {
    const form = MIRSA.$("#login-form"), error = MIRSA.$("#form-error"), submit = MIRSA.$("#submit-btn");
    const existing = MIRSA.user();
    if (existing && MIRSA.token()) { /* already signed in: offer to continue */ submit.textContent = "Continue as " + existing.username; }

    MIRSA.$("#toggle-pw").addEventListener("click", (e) => {
        const p = MIRSA.$("#password"); const show = p.type === "password";
        p.type = show ? "text" : "password"; e.target.textContent = show ? "Hide" : "Show";
    });

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.textContent = "";
        const username = MIRSA.$("#username").value.trim(), password = MIRSA.$("#password").value;
        if (!username || !password) { error.textContent = "Enter your username and password."; return; }
        submit.disabled = true; submit.textContent = "Signing in...";
        try {
            const data = await MIRSA.api("/auth/login", { method: "POST", body: { username, password, otp: MIRSA.$("#otp").value.trim() || undefined }, noRedirect: true });
            MIRSA.saveSession(data.access_token, data.user);
            document.body.classList.add("page-leaving");
            try { localStorage.setItem("mirsa.mode", "real"); } catch (e) { /* ignore */ }
            setTimeout(() => { location.href = MIRSA.home(data.user); }, 180);
        } catch (e) {
            submit.disabled = false; submit.textContent = "Sign in";
            if (e.message === "OTP_REQUIRED" || /OTP_REQUIRED/.test(e.message)) {
                MIRSA.$("#otp-field").hidden = false; MIRSA.$("#otp").focus();
                error.textContent = window.UI ? UI.t("Enter the 6-digit code from your authenticator app.") : "Enter the 6-digit code from your authenticator app.";
                return;
            }
            error.textContent = e.message;
            MIRSA.$("#password").value = ""; MIRSA.$("#password").focus();
        }
    });
})();
