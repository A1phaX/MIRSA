// MIRSA end-to-end test (Playwright). Run through ./run.sh, which starts a throw-away server.
const { chromium } = require("playwright");
const fs = require("fs");
const BASE = process.env.BASE, OUT = process.env.OUT || "screens";
fs.mkdirSync(OUT, { recursive: true });
let failed = 0;
const ok = (cond, msg) => { console.log((cond ? "PASS " : "FAIL ") + msg); if (!cond) failed++; };
const api = async (path, token, opts = {}) => (await fetch(BASE + "/api/v1" + path, { method: opts.method || "GET", headers: Object.assign({ "Content-Type": "application/json" }, token ? { Authorization: "Bearer " + token } : {}, opts.headers || {}), body: opts.body ? JSON.stringify(opts.body) : undefined })).json();

(async () => {
  const admin = await api("/auth/login", null, { method: "POST", body: { username: "admin", password: "admin-password-123" } });
  const boss = await api("/auth/login", null, { method: "POST", body: { username: "boss", password: "owner-password-123" } });
  ok(!!admin.access_token && !!boss.access_token, "sign-in works for admin and owner");

  // seed: a company, an agent key, some events (so live pages have data)
  const co = await api("/companies", boss.access_token, { method: "POST", body: { name: "Acme Ltd", contact: "it@acme.example" } });
  const key = (await api("/companies/" + co.company.id + "/agents", boss.access_token, { method: "POST" })).api_key;
  for (let i = 0; i < 6; i++) await api("/ingest/events", null, { method: "POST", headers: { "X-API-Key": key }, body: { title: "Failed Login Attempt", severity: "Medium", source: "203.0.113.9", target: "admin", category: "Authentication" } });
  const gk = (await api("/agents", admin.access_token, { method: "POST", body: { name: "e2e-agent" } }));
  const platformKey = gk.api_key;
  if (platformKey) for (let i = 0; i < 6; i++) await api("/ingest/events", null, { method: "POST", headers: { "X-API-Key": platformKey }, body: { title: "Failed Login Attempt", severity: "Medium", source: "198.51.100.7", target: "admin", category: "Authentication" } });

  const browser = await chromium.launch();
  const errors = [];
  const newPage = async (viewport) => {
    const ctx = await browser.newContext({ viewport: viewport || { width: 1400, height: 900 } });
    if (process.env.THEME) await ctx.addInitScript((t) => { try { localStorage.setItem("mirsa.theme", t); } catch (e) {} }, process.env.THEME);
    const page = await ctx.newPage();
    page.on("pageerror", (e) => { if (!/ViewTransition/.test(e.message)) errors.push("pageerror " + e.message); });
    page.on("console", (m) => { if (m.type() === "error" && !/favicon|fonts\.g|status of 401|status of 404/.test(m.text())) errors.push("console " + m.text()); });
    return { ctx, page };
  };
  const signIn = (page, login) => page.evaluate(([t, u]) => { localStorage.setItem("mirsa.token", t); localStorage.setItem("mirsa.user", JSON.stringify(u)); }, [login.access_token, login.user]);

  // ---------- landing: themes, languages, contact form ----------
  {
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/index.html"); await page.waitForTimeout(800);
    if (!process.env.THEME) ok(await page.evaluate(() => document.documentElement.dataset.theme) === "dark", "landing starts in dark mode");
    await page.screenshot({ path: OUT + "/landing-dark-en.png" });
    await page.evaluate(() => UI.setTheme("light")); await page.waitForTimeout(300);
    ok(await page.evaluate(() => document.documentElement.dataset.theme) === "light", "can switch to light mode");
    await page.screenshot({ path: OUT + "/landing-light-en.png" });
    for (const lang of ["ar", "es", "fr"]) {
      await page.evaluate((l) => UI.setLang(l), lang); await page.waitForTimeout(500);
      const h1 = await page.textContent("h1");
      ok(!/Know what is happening/.test(h1), "landing headline translated to " + lang + " (" + h1.trim().slice(0, 30) + ")");
      if (lang === "ar") ok(await page.evaluate(() => document.documentElement.dir) === "rtl", "Arabic sets right-to-left");
      await page.screenshot({ path: OUT + "/landing-light-" + lang + ".png" });
    }
    await page.evaluate(() => UI.setLang("en")); await page.waitForTimeout(300);
    ok(/Know what is happening/.test(await page.textContent("h1")), "switching back to English restores the original text");
    await page.fill('#contact-form [name=name]', "Test Person"); await page.fill('#contact-form [name=email]', "test@example.com"); await page.fill('#contact-form [name=message]', "Hello");
    await page.click('#contact-form button'); await page.waitForTimeout(800);
    const leads = await api("/leads", boss.access_token);
    ok(Array.isArray(leads) && leads.some((l) => l.email === "test@example.com"), "contact form creates a lead the owner can see");
    ok(!/placeholder/i.test(await page.content()), "no placeholder testimonials on the landing page");
    await ctx.close();
  }

  // ---------- login with two-step ----------
  {
    const setup = await api("/auth/2fa/setup", admin.access_token, { method: "POST" });
    ok(!!setup.secret, "2FA setup returns a key");
    // compute a TOTP code in node (RFC 6238, SHA1, 30s)
    const crypto = require("crypto");
    const b32 = (s) => { const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; for (const c of s.replace(/=+$/, "").toUpperCase()) bits += a.indexOf(c).toString(2).padStart(5, "0"); const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); };
    const totp = (step = 0) => { const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + step)); const h = crypto.createHmac("sha1", b32(setup.secret)).update(c).digest(); const o = h[19] & 15; return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, "0"); };
    const en = await api("/auth/2fa/enable", admin.access_token, { method: "POST", body: { code: totp() } });
    if (en.detail) console.log("2FA enable said:", JSON.stringify(en)); ok(en.ok !== false && !en.detail, "2FA can be turned on");
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/login.html"); await page.waitForTimeout(500);
    await page.fill("#username", "admin"); await page.fill("#password", "admin-password-123"); await page.click("#submit-btn"); await page.waitForTimeout(800);
    ok(await page.isVisible("#otp"), "login asks for the code when 2FA is on");
    await page.screenshot({ path: OUT + "/login-otp.png" });
    await page.fill("#otp", totp(1)); await page.click("#submit-btn"); await page.waitForTimeout(1500);
    ok(/app\.html/.test(page.url()), "login with the code reaches the dashboard (" + page.url().split("/").pop() + ")");
    await ctx.close();
    // turn 2FA off again so the rest can sign in via the API
    const off = await api("/auth/2fa/disable", admin.access_token, { method: "POST", body: { password: "admin-password-123", code: totp() } });
    if (off.detail) console.log("2FA disable said:", JSON.stringify(off));
  }

  // ---------- dashboard in live mode ----------
  {
    const admin2 = await api("/auth/login", null, { method: "POST", body: { username: "admin", password: "admin-password-123" } });
    if (!admin2.access_token) console.log("login said:", JSON.stringify(admin2)); ok(!!admin2.access_token, "admin can sign in again after turning 2FA off");
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/app.html"); await signIn(page, admin2); await page.goto(BASE + "/app.html"); await page.waitForTimeout(2500);
    ok(await page.evaluate(() => state.mode) === "live", "dashboard is in live mode");
    // exposure + intelligence pages
    await page.goto(BASE + "/app.html#intelligence"); await page.waitForTimeout(1200);
    const intel = await page.textContent("#view-intelligence");
    ok(/198\.51\.100\.7|203\.0\.113\.9/.test(intel), "Threat intelligence lists the real attacking address");
    await page.screenshot({ path: OUT + "/intel-live.png" });
    await page.goto(BASE + "/app.html#vulnerabilities"); await page.waitForTimeout(800);
    ok((await page.textContent("#view-vulnerabilities")).length > 50, "Exposure and hygiene page renders");
    // alerts, guidance, incident, step, containment
    await page.goto(BASE + "/app.html#alerts"); await page.waitForTimeout(1000);
    const alertId = await page.evaluate(() => state.alerts.length ? state.alerts[0].id : null);
    ok(alertId !== null, "live alerts exist (brute force rule fired)");
    if (alertId !== null) {
      await page.evaluate((id) => openAlertDetail(id), alertId); await page.waitForTimeout(900);
      ok(/What to do/.test(await page.textContent("#modal")), "alert detail shows plain-language guidance");
      await page.screenshot({ path: OUT + "/alert-guidance.png" });
      await page.keyboard.press("Escape"); await page.waitForTimeout(300);
      await page.evaluate((id) => { openIncidentForAlert(state.alerts.find((a) => a.id === id)); }, alertId); await page.waitForTimeout(1800);
      const inc = await api("/incidents", admin2.access_token);
      ok(inc.length >= 1, "opening a case in the dashboard creates it on the server");
      const detail = await api("/incidents/" + inc[0].id, admin2.access_token);
      const containStep = detail.playbook.find((s) => s.kind === "block-ip");
      if (containStep) {
        await page.evaluate(() => { const i = state.incidents[0]; completePlaybookStep(i, i.playbook.find((s) => s.kind === "block-ip")); }); await page.waitForTimeout(1500);
        const cont = await api("/containment", admin2.access_token);
        ok(cont["block-ip"].some((c) => c.key === containStep.value), "approving a block step is saved as a containment control");
        await page.screenshot({ path: OUT + "/incident-live.png" });
      }
      await page.evaluate(() => addTimeline(state.incidents[0], "note", "Note: checked with the owner")); await page.waitForTimeout(800);
      const after = await api("/incidents/" + inc[0].id, admin2.access_token);
      ok(after.timeline.some((t) => /checked with the owner/.test(t.text)), "investigation notes are saved on the server");
    }
    // rules
    const before = (await api("/rules", admin2.access_token)).length;
    await page.goto(BASE + "/app.html#rules"); await page.waitForTimeout(500);
    await page.fill("#rule-name", "E2E rule"); await page.click("#rule-form button[type=submit], #rule-form .btn.primary"); await page.waitForTimeout(1200);
    ok((await api("/rules", admin2.access_token)).length === before + 1, "a new detection rule is saved on the server");
    // reload: state comes back from the server
    await page.reload(); await page.waitForTimeout(2500);
    ok(await page.evaluate(() => state.incidents.length >= 1 && state.containment.ips.length >= 0 && state.rules.some((r) => r.name === "E2E rule")), "cases and rules survive a reload");
    // RTL dashboard screenshot
    await page.evaluate(() => { UI.setLang("ar"); UI.setTheme("light"); }); await page.goto(BASE + "/app.html#overview"); await page.waitForTimeout(1500);
    await page.screenshot({ path: OUT + "/app-light-ar.png" });
    // mobile
    await page.setViewportSize({ width: 390, height: 800 }); await page.waitForTimeout(500);
    await page.screenshot({ path: OUT + "/app-mobile-ar.png" });
    await ctx.close();
  }

  // ---------- owner console ----------
  {
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/login.html"); await signIn(page, boss); await page.goto(BASE + "/console.html"); await page.waitForTimeout(2000);
    ok(/Acme Ltd/.test(await page.textContent("body")), "owner console lists the company");
    ok(/Enquiries from the website/.test(await page.textContent("body")), "owner console shows website enquiries");
    ok(/Platform health/.test(await page.textContent("body")), "owner console shows platform health");
    await page.screenshot({ path: OUT + "/console.png", fullPage: true });
    await ctx.close();
  }

  // ---------- client portal + public report ----------
  {
    const cl = await api("/companies/" + co.company.id + "/reset-password", boss.access_token, { method: "POST" }).catch(() => null);
    const users = await api("/companies/" + co.company.id, boss.access_token);
    const uname = users.user_list[0].username;
    const reset = await api("/users/" + uname + "/reset-password", boss.access_token, { method: "POST" });
    const client = await api("/auth/login", null, { method: "POST", body: { username: uname, password: reset.password } });
    ok(!!client.access_token, "client can sign in");
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/login.html"); await signIn(page, client); await page.goto(BASE + "/portal.html"); await page.waitForTimeout(2000);
    const body = await page.textContent("body");
    ok(/Weekly summary/.test(body) && /Where we send your alerts/.test(body) && /Account security/.test(body), "client portal shows report, channels and security panels");
    await page.screenshot({ path: OUT + "/portal.png", fullPage: true });
    const link = await api("/client/report-link", client.access_token, { method: "POST" });
    ok(!!link.path, "client can create a share link");
    await page.goto(BASE + "/" + link.path); await page.waitForTimeout(1500);
    ok(/Acme Ltd/.test(await page.textContent("body")) && /not a certificate/i.test(await page.textContent("body")), "public report page renders without sign-in and says it is not a certification");
    await page.screenshot({ path: OUT + "/report.png", fullPage: true });
    await ctx.close();
  }


  // ---------- demo / real switch and attack drills ----------
  {
    const { ctx, page } = await newPage();
    await page.goto(BASE + "/login.html"); await signIn(page, admin); await page.goto(BASE + "/app.html"); await page.waitForTimeout(2500);
    ok(await page.getAttribute("#mode-real", "aria-pressed") === "true", "signed-in staff start in Real mode");
    ok(/Real mode/.test(await page.textContent(".sim-banner")), "Real mode banner says data comes from the server");
    await page.goto(BASE + "/app.html#drills"); await page.waitForTimeout(1500);
    ok(/No drill yet|Detection score/.test(await page.textContent("#view-drills")), "Attack drills page renders in Real mode");
    await page.screenshot({ path: OUT + "/drills-real.png" });
    await page.click("#mode-demo"); await page.waitForTimeout(2500);
    ok(await page.getAttribute("#mode-demo", "aria-pressed") === "true", "Demo button switches to Demo mode");
    ok(/Demo mode/.test(await page.textContent(".sim-banner")), "Demo banner says data is simulated");
    await page.goto(BASE + "/app.html#drills"); await page.waitForTimeout(1500);
    ok(/Sample data/.test(await page.textContent("#view-drills")), "Demo mode shows a labelled sample scorecard");
    await page.screenshot({ path: OUT + "/drills-demo.png" });
    await page.click("#mode-real"); await page.waitForTimeout(2500);
    ok(await page.getAttribute("#mode-real", "aria-pressed") === "true", "Real button switches back to Real mode");
    await ctx.close();
    const anon = await newPage();
    await anon.page.goto(BASE + "/app.html"); await anon.page.waitForTimeout(1500);
    await anon.page.click("#mode-real"); await anon.page.waitForTimeout(1200);
    ok(/login\.html/.test(anon.page.url()), "Real without a sign-in sends you to the sign-in page");
    await anon.ctx.close();
  }

  await browser.close();
  console.log("JS ERRORS:", errors.length ? JSON.stringify(errors, null, 1) : "none");
  if (errors.length) failed++;
  console.log(failed ? failed + " check(s) failed" : "ALL CHECKS PASSED");
  process.exit(failed ? 1 : 0);
})();
