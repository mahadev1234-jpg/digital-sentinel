# PhishShield

Automatic phishing protection that runs in the background: a local Python backend
(FastAPI) + a Chrome Manifest V3 extension. Every page you open is checked
automatically; dangerous ones are replaced by a warning page.

**Status: working MVP (background protection).** Detection currently = your
original scoring (`legacy/detector.py`, reproduced in `backend/app/engine/legacy.py`
and proven identical by tests). Threat intelligence, the improved engine and your
dashboard are added in the following phases.

## 1. Install (one time)

```bash
cd phishshield
python -m venv .venv
# Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Start the backend automatically at every login

```bash
python scripts/install_autostart.py install      # installs + starts it now
python scripts/install_autostart.py status       # should print: backend is RUNNING
```

No administrator rights needed. Windows: a hidden script in your Startup folder.
macOS: a launchd agent. Linux: a systemd user service. Logs: `logs/backend.log`.
Remove with `python scripts/install_autostart.py uninstall`.

## 3. Load the extension

1. Chrome -> `chrome://extensions` -> turn on **Developer mode**.
2. **Load unpacked** -> choose the `extension/` folder.
3. `python scripts/show_token.py` -> copy the token.
4. Extension icon -> **Settings & pairing** -> paste the token -> **Save** -> **Test connection**.

## 4. Try it (harmless test URLs)

| Open this | Expected |
|---|---|
| `https://www.example.com` | opens normally |
| `http://secure.login.verify-account.paypal.com.update.bank-confirm.invalid/signin?password=reset` | **DANGEROUS WEBSITE BLOCKED** page (the `.invalid` domain can never resolve, so nothing real is contacted) |

On the warning page: **Go back** leaves; **Proceed anyway** allows that exact URL, in
that tab, once, for 60 seconds.

## What the extension can and cannot do (be honest about this)

* Chrome MV3 does not let an extension pause a navigation while it waits for a network
  answer, and the blocking `webRequest` API is limited to enterprise-managed browsers.
  So: on every top-level navigation we ask the backend and, if the verdict is *block*,
  replace the tab with the warning page. For a brand-new dangerous URL the browser may
  already have started loading for a few hundred milliseconds. Repeat visits are decided
  from a cache. (Phase 6 adds optional pre-request `declarativeNetRequest` rules.)
* Protects **Chrome (and Chromium browsers that load it) only**. Not other browsers, not
  other apps (mail clients, desktop apps).
* If the backend is down: URLs previously blocked stay blocked (saved as hashes);
  unknown URLs open normally and the icon shows **?** (fail-open, otherwise browsing
  would break). Protection is not active while the backend is off.
* Current detection is the original heuristic score. Known weaknesses (see the Phase 1
  audit): long URLs score high, trusted sites with many "login"-style words can be
  over-scored, Punycode/percent-encoded tricks are not detected. Only scores >= 100
  are blocked; 60-99 are allowed. If a legitimate site gets blocked, add its host to
  `data/allowlist.txt` (one hostname per line; subdomains included).

## Permissions the extension asks for

| Permission | Why |
|---|---|
| `webNavigation` | learn which URL a tab is navigating to |
| `storage` | save your settings, token, and short-lived state |
| host `http://127.0.0.1:8000/*`, `http://localhost:8000/*` | talk to *your* backend only; no access to websites' content |

It does not read page content, cookies or history, and has no access to any website.

## Security design (summary)

* Backend binds to `127.0.0.1`, rejects unexpected `Host` headers (DNS-rebinding),
  sends no CORS headers, requires a secret token on every call, rate-limits requests.
* The backend never fetches submitted URLs (no SSRF surface); only parses them.
* Strict URL validation (http/https only, length/control-character checks).
* SQLite log stores scheme+host+path only (no query strings, tokens or credentials);
  auto-deleted after 30 days (`PHISHSHIELD_RETENTION_DAYS`).
* Warning page: opaque id in the URL, text rendered with `textContent` (no HTML injection),
  Proceed is single-use, tab-bound, URL-bound and expires after 60 s; redirects are re-checked.
* API keys (later phases) will live only in backend environment variables.

## Tests

```bash
pip install -r requirements-dev.txt
pytest                                     # 51 backend tests incl. parity with legacy/detector.py
# extension scenarios against a live backend (needs Node 18+):
PHISHSHIELD_DATA_DIR=/tmp/ps python scripts/run_backend.py &
node tests/extension/harness.mjs "$(cat /tmp/ps/token.txt)" http://127.0.0.1:8000
```

## API

`POST /api/check-url`, `POST /api/analyze`, `POST /api/bypass`, `GET /api/statistics`,
`GET /api/history`, `GET /api/threats` (token required); `GET /api/health` (public).

## Roadmap

Phase 2 improved engine · 4 threat intelligence · 6 pre-request blocking ·
7 connect your dashboard · 8 analytics · 9 hardening · 10 packaging.
