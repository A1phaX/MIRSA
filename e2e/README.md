# End-to-end tests

`./run.sh` starts a throw-away MIRSA server on a temporary database, drives it with a real browser (Playwright) and stops it again. It checks the landing page (themes, languages, contact form), two-step sign-in, the live dashboard (cases, containment and rules are saved on the server), the owner console, the client portal and the public report page, and saves screenshots to `e2e/screens/`.

Setup once: `npm i -g playwright && npx playwright install chromium`, and `pip install -r backend/requirements.txt`.
