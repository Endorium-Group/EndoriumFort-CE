# End-to-end tests

Playwright drives the real interface against a **throwaway bastion**: an empty
data directory, so the tests never touch a real or shared server. Global setup
finishes the factory admin's first login (new password + TOTP), creates an
operator (`op1`), resources and, with a Pro license, a JIT policy on
`zone:e2e`. It also starts a fake SSH server (`fake-ssh.mjs`) the resources
point to, so SSH sessions are real without any real host.

| Test | Checks |
|---|---|
| `auth` | password + two-factor sign-in; a wrong code is refused |
| `ssh-resume` | reloading the page resumes the same SSH shell, output included |
| `access-request` (Pro) | critical resource: request with a reason, approval, purpose asked at connection; web resource asks for the reason |
| `appearance` (Pro) | tab title and pre-sign-in message reach the login page |
| `getting-started` | the map's guide shows only what is left; operators never see it |
| `session-expiry` | a banner warns before the sign-in token ends; signing in again (before or after) comes back to the same page; server errors show in French |
| `db-queries` | a PostgreSQL session's SQL: listed oldest first, filtered, searched and replayed (the session and its journal are served by the test) |
| `recording-search` | Evidence: a recording search shows the highlighted hit and opens the replay at that moment (license, session, recording and search served by the test) |
| `rbi-compat` (`E2E_RBI=1`) | a business application (`fake-lob.mjs`) from a Workspace tile in the isolated browser: typing (accents, AltGr), a shortcut, JavaScript dialogs, popup and new tab, printing to PDF, uploads (100 MB, several files, drop) and downloads (CSV, 100 MB). The bastion needs `E2E_RBI_CHROMIUM` |
| `jumphost` (`E2E_RBI=1`) | the jump host desktop (`desk-e2e`, home page `fake-lob.mjs`, nothing else allowlisted) as the operator: a site outside the allowlist is refused from the address bar; a page download lands in the session folder and is saved to the computer; Ctrl+C in the page reaches the local clipboard; a Terminal window opens an SSH shell and closing it ends that session. The bastion needs `E2E_RBI_CHROMIUM` |
| `confirm-dialog` | sensitive actions confirm in a dialog: a double click or Enter never confirms, Escape cancels, a server error stays in the dialog, deleting a resource asks to type its name |

## Running

1. Start a fresh bastion (it is wiped when stopped; restart it before each run):

   ```bash
   E2E_BACKEND_BIN=/path/to/endoriumfort_backend E2E_LICENSE_FILE=/path/to/license.lic npm run e2e:backend
   ```

   Without `E2E_LICENSE_FILE` the Pro tests are skipped. On Windows the backend
   runs in WSL: `wsl -d Debian -- env E2E_BACKEND_BIN=... bash e2e/start-backend.sh`.

2. In `frontend/`, run the tests (the interface is started on port 5175):

   ```bash
   npm run e2e
   ```

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `E2E_API` | `http://localhost:8095` | the throwaway bastion |
| `E2E_UI_PORT` | `5175` | port of the interface started for the tests |
| `E2E_SSH_HOST` | `127.0.0.1` | address of this machine **as seen from the bastion** (for the fake SSH server); with the backend in WSL (NAT), the Windows host address, e.g. `172.20.64.1` |
| `E2E_SSH_PORT` | `2222` | fake SSH server port |
| `E2E_RBI` | — | `1`: runs `rbi-compat` and `jumphost` (the bastion must be started with `E2E_RBI_CHROMIUM=<chromium path>`) |
| `E2E_LOB_PORT` / `E2E_LOB_HOST` | `2224` / first external IPv4 | the test business application, and its address as seen from the bastion (loopback is refused for web resources) |
| `E2E_LOB_BIG_MB` | `100` | size of the large upload and download |
| `E2E_BROWSER_CHANNEL` | `msedge` (Windows), `chrome` | installed browser to use; `chromium` uses Playwright's own (`npx playwright install chromium`) |

Reports: `playwright-report/` (HTML), traces and screenshots of failures in `test-results/`.
