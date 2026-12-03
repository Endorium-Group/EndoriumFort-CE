# Changelog

## Unreleased

## 1.1.3 - 2026-12-03

Kubernetes deployments can now run the browser RDP gateway and the direct
application access gate from the Helm chart, and the release workflows
publish from GitHub-hosted runners. No change to the server or console
behaviour.

### Added — Helm chart: RDP gateway and application gate (#296)

- The chart can deploy the browser RDP gateway (`rdpgate.enabled`,
  Enterprise) and the direct application access gate (`appgate.enabled` with
  `appgate.domain`), both off by default: hardened Deployments with a kept
  shared key, a volume and a NetworkPolicy, the bastion settings, a
  cluster-internal Service and the `*.<domain>` Ingress host. See the chart
  README.
- The `endoriumfort-rdpgate` image is now published with each release
  (Docker Hub and GHCR).

### CI — container signature checks on Docker Hub (#293)

- The image workflow no longer fails when Docker Hub is slow to list a fresh
  Cosign signature (1.1.2: the files and application gate images were
  published and signed, but the job failed). GHCR verification still fails the
  job; on Docker Hub the check waits about 10 minutes and then only warns.

### CI — release uploads from GitHub-hosted runners (#294)

- The container images, the agent release and its APT repository, and on a
  tag the relay Synology packages and container image are published from
  GitHub-hosted runners: the self-hosted runner's uplink was too slow for
  them (1.1.1 and 1.1.2 needed manual reruns).

## 1.1.2 - 2026-12-02

Corrective release: what the 1.1.1 publication could not deliver. The main
EE container image and the Community apt packages are published again; the
EE offline tarball and the relay Mini PC image are delivered by the vendor
(the release carries their checksums and signatures). No change to the
server or console behaviour.

### CI — fewer billed agent jobs (#279)

- The macOS and Windows agent tests and installers no longer start on a pull
  request into `master` that only changes CI files: they need a change under
  `agent/` (or that OS's packaging), the `ci:all-os` label or a manual run.

### Fixed — EE container image publication (Enterprise, #288)

- The main image job may run 4 hours on the self-hosted runner: pushing the
  image to Docker Hub and GHCR took longer than the 60-minute limit, so the
  EE `:1.1.1` image was not published (use the 1.1.2 image).

### Changed — EE offline tarball delivery (Enterprise, #277)

- The EE release now carries only the offline tarball's checksum and Cosign
  signature. The tarball itself (~1.8 GB) could not be uploaded from the
  self-hosted runner (1.1.0 and 1.1.1 lack it): the vendor delivers it, and
  `cosign verify-blob` then `docker load` work as before.

### Changed — relay Mini PC image delivery (Enterprise, #286)

- The relay Mini PC image (~217 MB) is no longer attached to the GitHub
  release, which carries only its `.sha256`: the vendor delivers the image
  (it could not be uploaded for 1.1.1). The quick start guide says so.

### CI — self-hosted runner GitHub CLI (#281)

- The runner image installs `gh` from GitHub's apt repository: Ubuntu's
  version lacks `gh attestation`, so the agent release manifest could not be
  signed and the Linux agent packages were skipped (1.1.1).

### Fixed — Community apt packages build (#274)

- The `.deb` build compiles the file share service with `-buildvcs=false`:
  in the CI container, git refused the checkout and Go stopped with
  `error obtaining VCS status`.

### Fixed — CI lint offline (#269)

- Lint no longer downloads the `pitchfork.toml` schema, so a slow network no
  longer fails it (#269).

## 1.1.1 - 2026-12-01

Maintenance release: it finishes the 1.1.0 publication (agent installers,
Community apt packages) and makes CI spend as few GitHub minutes and as little
storage as possible. No change to the server, console or agent behaviour.

### Fixed — Community release and packages (#229, #243)

- The Community export no longer stops on the vendored libssh2 sources: the
  leak check now flags a private key only when a PEM header is followed by a
  real key body, not a header quoted in code or documentation.
- The Community apt packages build again: the `.deb` job installs the Go
  toolchain the file share service needs.

### Fixed — agent drive test on Windows (Enterprise, #267)

- The macOS mount plan of `endoriumfort-agent drive` is built with POSIX
  paths whatever the host, so its test also passes on Windows. No change for
  users: the plan only runs on macOS.
- The relay tests check Unix file permissions (0600/0700) only outside
  Windows, where Go keeps only the read-only bit (#270). No code change.

### CI — GitHub quotas (#241, #223, #222, #231)

- Agent macOS and Windows jobs run only on pull requests into `master`, with
  the `ci:all-os` label or by hand; release macOS installers only when the
  repository variable `RELEASE_MACOS` is `true`.
- Docker build records and SBOMs are no longer uploaded as artifacts;
  Dependabot opens its pull requests against `dev`.
- The rdpgate fuzz targets run a fixed number of executions, so a long
  minimization no longer fails the job (`context deadline exceeded`).
- The self-hosted runner image ships `envsubst`, needed to install cosign.
- The signed EE offline tarball is attached to the release with retries, so
  a slow upload from the self-hosted runner no longer leaves it missing (#264).

## 1.1.0 - 2026-11-26

First release since 1.0.60 (the 1.0.61 tag was never published). Highlights:
native jump host desktop (Community), browser RDP with RemoteApp, outbound
relays and their appliance, persistent ITDR with behaviour baselines,
searchable recordings, database proxy with dynamic roles, SIEM export,
Prometheus metrics, API tokens and reporting (Enterprise items are marked
below). No macOS agent installers in this release: build them from
`agent/packaging/macos` if needed.

### Security — agent and relay WebSocket client (Community + Enterprise, #220)

- `github.com/gorilla/websocket` moves from v1.5.3 to
  `v1.5.4-0.20240701034025-d67f41855da4` in `agent/` (agent tunnel and
  relay link): v1.5.3 drew the client frame mask key from a weak
  pseudo-random generator (GO-2026-6278). No tagged release carries the fix
  yet. `golang.org/x/net`, newly pulled in by it, is pinned to v0.62.0 like
  `appgate/` and `fileshare/`.

### Fixed — file share ransomware unlock (Enterprise, #212)

- Lifting a ransomware lockdown with the unlock command could go unnoticed by
  the running file service when `lockdowns.json` kept the same modification
  time (coarse timestamps on bind mounts or WSL): the user stayed read-only.
  The service now also re-reads the file when it was replaced or changed size.

### ITDR behaviour baselines (Enterprise — #204, part of #75)

- Per-user baselines learnt from the journal: networks or countries signed in
  from, resources used, hours worked, last sign-in (`itdr_seen`, kept 400
  days). A user is judged only after 7 days of history; deviations are
  recorded once, while reading the journal (`itdr_novelty`).
- New rules, all configurable like the others (enabled, threshold, window,
  response):
  - `new_network`: sign-in from a network or country never used (geo label,
    else the IPv4 /24 or IPv6 /64);
  - `unusual_hour`: session at an hour never worked (UTC);
  - `new_sensitive_resource`: first session on a high- or critical-risk
    resource;
  - `slow_password_spray`: one source failing on many accounts (10 over 7
    days by default);
  - `dormant_account`: sign-in after a long inactivity (threshold in days,
    60 by default);
  - `file_exfiltration`: files downloaded over SSH or through the isolated
    browser above both a floor (threshold in MiB, 500) and five times the
    user's usual volume over the previous month.
- Threats page: labels for the new rules, windows up to 30 days, thresholds
  with their unit (days, MiB).

### ITDR on the persisted audit journal (Enterprise — #203, part of #75)

- The ITDR engine no longer scans the in-memory audit buffer (the last ~200
  events since the server started). Each scan reads the on-disk journal
  (active file and archives) forward from a position saved in the database,
  so a restart resumes exactly where the last scan stopped: no event is
  counted twice or missed. A position whose archive was purged restarts at the
  oldest remaining file and journals `itdr.journal.restarted`.
- What the rules need is kept as compact aggregates (`itdr_counters`: hourly
  counters per kind and subject; `itdr_logins`: successful logins with their
  IP), purged beyond the longest enabled window. Rule windows can now span up
  to 30 days (rounded up to whole hours); the four existing rules
  (`auth_failure_burst`, `command_spike`, `impossible_travel`,
  `off_hours_access`) read them.
- Each scan reads at most 50,000 journal lines; a backlog is caught up over
  the following scans. The scheduler job reports the lines read.
- Core: `read_audit_forward()` in `audit_query.h` reads the journal oldest
  first from a saved position, across rotations.

### Native jump host desktop (Community — #86)

- New resource type **`jumphost`**: a disposable desktop drawn by the console
  (`/?desk=<sessionId>`) with a window manager, a taskbar and a start menu. Its
  browser is the RBI engine (CDP), started on the resource's home page
  (`target` holds a full `http(s)` URL; the SSRF guard applies to its host and
  the port comes from it). Closing the session destroys the browser profile,
  cookies and downloads.
- **Allowlist-only browsing**: `jumphostAllowlist` on the resource (one entry
  per line: `host`, `*.domain`, `host:port`, `host:*`, IPv4 CIDR; the home page
  is always allowed). Chromium is confined to a per-session loopback egress
  proxy (`--proxy-server`, loopback forced through it, no local name
  resolution, no non-proxied WebRTC UDP). The proxy lets only allowlisted
  `host:port` through, resolves names itself and refuses addresses the SSRF
  guard refuses (the bastion's own loopback API included).
- New audit events: `jumphost.navigate` (main-frame URL) and
  `jumphost.blocked` (host, port, reason — once per host per session);
  `rbi.open` carries `kind` (`web` or `jumphost`).
- Browser window: address bar, back, forward, reload, home, "new page" (shown
  over the current one, like pages the site opens).
- RBI: Chromium no longer inherits the bastion's file descriptors (sockets,
  database handles); stdin is `/dev/null`.
- **Two-way clipboard on the jump host (#181)**: text copied in the page
  (`Ctrl+C`, `Ctrl+X`, context menu, `execCommand('copy')`,
  `navigator.clipboard.writeText`) reaches the operator's clipboard; when the
  operator's browser wants a click first, the viewer offers one. Paste works as
  before. Every transfer is journaled `rbi.clipboard` (direction, length,
  SHA-256, never the text); in Enterprise `ENDORIUMFORT_RBI_ALLOW_COPY` can
  forbid copying out. A plain isolated web resource still lets nothing but
  pixels out.
- Isolated browser: `Ctrl/Cmd+C`, `X` and `A` now run the copy, cut and
  select-all commands inside the remote page (headless Chromium ignored them).
- **Files window on the jump host (#182)**: a disposable session folder on the
  bastion (destroyed with the session). Downloads of the jump host browser land
  there instead of going straight to the operator; from the Files window the
  operator saves files to their computer (transfer policy applies), sends files
  from it (button or drag and drop), renames and deletes them. When a page asks
  for a file, a dialog offers the session folder or the operator's computer.
  Every action is journaled `jumphost.file` (`browser-download`,
  `to-operator`, `from-operator`, `rename`, `delete`, `to-page`). Closing the
  browser window now only hides it; the session ends from the taskbar.
- **Terminal windows on the jump host (#183)**: from the start menu, an SSH
  terminal on any SSH server the user may reach (reason and ticket asked when
  the resource requires them, password only when the bastion holds none).
  Each window is an ordinary SSH session: same opening rules, recording and
  journal as from the map, and closing the window ends it. Several terminals
  can be open side by side. Servers needing an approved access request are
  shown but must be requested from the console first.
- **Jump host behind a relay (#184, Enterprise relay)**: a jump host bound to
  a relay now opens; every destination of its allowlist is reached through
  that relay (`relay_route::dial_to`), never directly, and the relay's own
  `--allow-target` still applies. A relay offline refuses the opening with the
  usual message. ADR 0002 is amended accordingly. The browser now tells apart a
  refused site, an unreachable one and a relay failure.
- **File share drive in the jump host Files window (#187)**: a second pane opens
  one of the user's file share drives (an ordinary fileshare session, same
  rules as from the map) and copies files between it and the session folder.
  The bastion is the file service's client on the user's behalf
  (`fileshare_session_ticket_as`, `fileshare_service_request`): nothing goes
  through the operator's computer. Both journals record each copy
  (`jumphost.file` `drive-open`/`to-drive`/`from-drive` here, `upload`/
  `download` in the drive's `audit.jsonl`). Copies are capped at
  `ENDORIUMFORT_JUMPHOST_DRIVE_MAX_MB` (default 256).

### Added

- **Browser RDP, application only (Enterprise, #177)**:
  - a browser RDP resource with a RemoteApp program (`||compta` or a path) now opens that application alone in the console: no desktop, Start menu or taskbar;
  - its windows can be moved and resized, and a minimized window comes back;
  - the session ends when the application closes;
  - shortcuts that would open something else are blocked (Windows keys, Ctrl+Alt+Del, Ctrl+Shift+Esc);
  - starts, refusals and the end of the application are journaled.

- **The relay as an appliance (Enterprise, #163)**: a site is connected in a
  few minutes by someone on site, without a command line:
  - mini PC disk image (Debian 13, Secure Boot on, security updates by
    themselves, boot menu entry to reset), Synology DSM 7 package (x86_64,
    ARM 64, install wizard), container image, and the relay `.deb` now
    installs a service;
  - a setup page on the local network asks for the bastion address, the
    one-time code and the allowed targets, explains refusals, then only
    shows whether the site is connected;
  - guide for the person on site: `docs/relay-quickstart.md`.

- **Every connector through the outbound relay (Enterprise, #162)**: SSH file
  transfers, VNC, the agent's tunnel, the PostgreSQL proxy, `smb://` file
  shares, password rotation and ephemeral accounts on a relay-bound resource
  now go through the relay too (never directly; refused while it is offline).
  The relay keeps two links by default (`--links`, 1 to 4).

- **Relay enrollment with a one-time code (Enterprise, #161)**:
  - Administration › Relays › *Enroll a relay* gives a short code (`K7Q2-9XMD`), single use, valid 10 min, plus the command to run;
  - the relay needs only `--server` and `--code`. It keeps its identity and a long-term credential in a 0600 state file, comes back by itself after a restart, and needs no shared secret or relay certificate;
  - the card follows the enrollment; relays can be renamed and revoked. A revoked relay's resources stay bound, so they are unreachable rather than reached directly;
  - all of it is journaled, and wrong codes are rate-limited.
  - The console no longer offers the inbound mode (listen address, TLS files).

- **Sessions through the outbound relay (Enterprise, #160)**: SSH, browser
  RDP and web applications (isolated browser and direct access) on a
  resource bound to a relay now reach it through the relay's link, never
  directly; while the relay is offline the session is refused with a clear
  message. `rdpgate` and `appgate` go through a new internal proxy of the
  bastion (`ENDORIUMFORT_RELAY_PROXY_LISTEN` / `_ADDR`, set in
  `docker-compose.yml`), with a token per session. The other connectors followed in #162 (see
  "Every connector through the outbound relay" above).

- **Outbound relay link (Enterprise, #159)**: started without `--listen` or
  `--tls-cert`, the relay now dials the bastion
  (`wss://<bastion>/api/relays/tunnel`) and keeps one link open, so no port
  has to be opened at the remote site. It reconnects by itself after a cut.
  - The bastion opens TCP streams to bound resources over that link
    (multiplexed, with flow control).
  - The relay still only opens its `--allow-target` destinations.
  - Each stream is journaled (`relay.stream.open` / `close` / `refused`).
  - `/api/relays/probe/<resourceId>` (POST to start, GET for the result)
    checks a resource through its relay.
  - Sessions use the link from #160.

  The inbound mode (the bastion dials the relay's CONNECT proxy) is
  deprecated; a resource bound to an inbound relay is now refused (#160).
- **Isolated browser ready for office applications**: with the default
  engine, a web application can now:
  - receive files through its own button (the device's file picker opens,
    one or several files) or by drag and drop;
  - download files, 100 MB checked;
  - print: `window.print()` gives a PDF downloaded on the device;
  - ask questions: `alert` / `confirm` / `prompt` are shown in the viewer and
    answered there;
  - open popups and new tabs (`target=_blank`): they are shown in its place,
    with a *Close this window* button.

  Shortcuts handled by the page (`Ctrl+S`…) now reach it after a click.
  Transfers stay subject to the Enterprise transfer settings. A compatibility
  matrix lists what works and which applications were checked
  (`docs/rbi-compatibility.md`); an end-to-end test (`rbi-compat`) covers it.
- **Browser RDP (Enterprise)**: an RDP resource can open in the console
  instead of the agent (Administration › Resources › Open in the browser),
  for devices that cannot receive the agent. The session runs through the
  in-house RDP gateway `rdpgate` (Go, standard library only, its own
  container, one process per session, ADR 0001) with the resource's vaulted
  account, which never reaches the browser; the server's certificate is
  verified, pinned by fingerprint or (lab only) not checked. Display at 16, 24
  and 32 bits, keyboard by key position (the server's layout applies), mouse,
  wheel and Ctrl+Alt+Del. Deployment: `docker-compose.rdp.yml`.
- **Browser RDP governance (Enterprise)**: text copy/paste between the
  browser and the remote desktop when the resource allows the clipboard (off
  by default; a Clipboard panel in the viewer, Ctrl+V sends the browser's
  clipboard when the browser allows it), each transfer journaled with its
  direction, length and fingerprint, never the text; graphical recording of
  every session, replayed from Evidence; live, read-only observation by
  administrators and auditors from the Sessions page. The gateway's events
  appear in the bastion's audit trail (`rdpgate.*`).
- **Browser RDP comfort (Enterprise)**: the remote desktop follows the size
  of the browser window (Display Control, or a reconnection at the new size
  on servers without it); the remote application's mouse cursor is shown; a
  short network cut no longer ends the session (the viewer reconnects within
  a minute, the gateway reconnects to the server); image quality and frame
  rate can be set per resource (Administration › Resources › Open in the
  browser).
- **Published RDP applications (Enterprise)**: an RDP resource can open one
  application of the server as a local window instead of the whole desktop
  (Administration › Resources › Published application: RemoteApp alias or
  program path, arguments, working directory). The agent generates a RemoteApp
  `.rdp` file for `mstsc` on Windows, or the matching FreeRDP 2/3 options on
  macOS and Linux. Clipboard, printer and drive redirections are chosen per
  resource, off by default; resources without these settings keep the agent's
  local ones.
- **Transfer rules for direct web access (Enterprise)**: per application
  (Administration › Resources › Transfer rules), downloads and uploads can be
  allowed, limited to some file types and a size, or blocked; a read-only mode
  lets only reads through; caching on the device can be turned off and a
  Content-Security-Policy imposed. The gate inspects uploads before relaying
  them and replaces a refused download with an explanatory page, so nothing
  leaves when a rule says no. Every blocked transfer is journaled
  (`webapp.dlp.blocked`) and raised in the security center.
- **Automatic sign-in to web applications (Enterprise)**: a web resource can
  open already signed in with its vaulted account (Administration › Resources
  › Automatic sign-in: sign-in form, with optional CSS selectors, or HTTP
  authentication). In the isolated browser the bastion fills and submits the
  form before the first image is streamed (single-page applications and
  JavaScript redirects included); in direct access the application access gate
  signs in and keeps the application's cookies to itself, so neither the
  password nor the application's session cookie reaches the device. A failed
  sign-in leaves the page as it is and is journaled (`webapp.autologin.failed`,
  gate `app.login`).
- **Automatic application certificates (Enterprise)**: Administration ›
  Application access can obtain the `*.<applications domain>` certificate by
  itself with ACME (DNS-01 challenge; Let's Encrypt by default, any RFC 8555
  authority) and renew it before expiry, and can create the wildcard DNS
  record. DNS providers: Cloudflare, OVHcloud, Gandi LiveDNS, Infomaniak,
  Amazon Route 53 and any server accepting RFC 2136 updates with TSIG (BIND,
  Knot, PowerDNS…). Provider credentials are settings stored encrypted with
  the vault key. The bastion runs no command: the certificate is installed
  like an imported one and applied by the container. Audit:
  `apps.acme.issued`, `apps.acme.failed`, `apps.dns.record_created`.
- **Application access administration**: Administration › Application
  access sets the applications domain and HTTPS mode without a restart,
  checks the wildcard DNS record (and gives the record to create), imports a
  wildcard certificate (key, coverage and expiry checked), lists published
  applications with their DNS and certificate status, and raises a daily audit
  alert when the certificate is about to expire. The container applies domain
  and certificate changes to nginx by itself (validated, rolled back on error).
- **Direct web access**: a web resource can open on its own subdomain
  (`compta.apps.example.com`) instead of the isolated browser, through a new
  separate service, `endoriumfort-appgate` (compose profile `apps`). The
  bastion signs a single-use ticket after the usual access policy; the gate
  trades it for a cookie scoped to that subdomain and relays the application
  streamed, WebSockets included, with no URL rewriting, as long as the bastion
  session is active. Pages, writes, downloads and WebSockets are journaled.
  Choose the mode per resource (Administration › Resources); high-risk
  resources stay in the isolated browser. See
  [docs/web-access.md](docs/web-access.md).
- **Known devices for office resources**: a resource with the office access
  profile opens without friction only from a browser its user trusts (ticked
  "Trust this browser" at an MFA sign-in, or remembered after a check). From a
  new browser the first opening asks for a TOTP code or a passkey, once; the
  device is an HttpOnly cookie whose hash only is stored. Users list and revoke
  their trusted browsers on the account page, admins on the user's Access tab;
  revoking brings the check back. Every decision is audited. With an
  Enterprise license (`office.anomaly`), an unusual country, network or hour
  asks for the same check from a known device, with a security center alert.
  See [docs/configuration.md](docs/configuration.md).
- **Secure document preview (Enterprise)**: a new "View only" share mode
  and a "Secure preview" action on drive files. The document opens in the
  isolated browser on the bastion, watermarked with the user's name, the drive
  and the time; only pixels reach the workstation. Download, printing,
  clipboard, typing and shortcuts are disabled, and the isolated browser can
  only reach that viewer. PDF, images and text out of the box; Office
  documents through LibreOffice (`EF_FS_OFFICE_CONVERTER`).
- **Journal > Files: per-file traceability**: pick a drive and a file or
  folder to see who opened, uploaded, renamed, shared or deleted it, through
  the owner's drive or a share alike (renames followed on both names, folder
  downloads and deletions shown on what they contained). The file service
  now records the owner and real path of every operation, answers signed
  audit orders, and checks its whole hash chain on each search; CSV export.
  With an Enterprise license, a **signed evidence pack** of the same history
  (digest, HMAC signature, chain head, bastion sessions).
- **Ransomware detection and cut-off (Enterprise)**: on drives that keep
  versions, the file share service scores every write per user over a sliding
  window (overwrites turning ordinary content into near-random bytes, known
  ransomware extensions, ransom notes, mass deletes). Crossing the threshold
  journals `ransomware.suspected` and turns the drive read-only for that user
  (`EF_FS_RANSOMWARE_MODE=block`, or `alert` to only journal); the drive then
  offers to restore everything to just before the first signal. In tests a
  script encrypting 500 files was stopped after 20, all restored in one
  action. `endoriumfort-files unlock` lifts a block. See
  [docs/fileshare.md](docs/fileshare.md#12-détection-de-ransomware-enterprise).
- **Drive versions and recycle bin (Enterprise)**: before a file is
  overwritten or deleted (web interface or WebDAV) the file share service keeps
  its content on its own volume, out of users' reach, for
  `ENDORIUMFORT_FILESHARE_VERSION_DAYS` (default 30). Users restore a version,
  restore deleted files from the recycle bin, or restore a whole folder as it
  was at a date (the way back after a mass encryption). If a version cannot be
  kept, the change is refused. Licensed as `fileshare.versions`, through a new
  `fileshare_ticket_claims` seam. See
  [docs/fileshare.md](docs/fileshare.md#11-versions-et-corbeille-enterprise).
- **Workspace portal: open a drive natively**: with an Enterprise license,
  drive tiles carry an "Open as a drive" link
  (`endoriumfort://drive?server=…&resource=…`) that the agent turns into a
  native drive (see the agent's `drive` command).
- **Agent: native drives (Enterprise)**: `endoriumfort-agent drive --resource
  <id>` (and `endoriumfort://drive?...`) mounts a file share drive with the
  system's own WebDAV client (`net use`, `mount_webdav`, `gio mount`). The
  agent opens the bastion session, gets the WebDAV token, serves the drive on a
  loopback port that adds the token (refusing web pages, foreign Host headers
  and other paths), renews it, and unmounts when the bastion ends the session
  or on Ctrl+C. See [docs/agent.md](docs/agent.md#native-drives-enterprise).
- **WebDAV access to drives (Enterprise)**: a file share drive, local or on a
  file server, can be mounted as a native drive. The EE bastion signs a
  WebDAV ticket (`POST /api/fileshare-dav/sessions/<id>/ticket`, feature
  `fileshare.dav`); the file share service trades it for a bearer token
  (`mode: "token"`) and serves WebDAV under `/files/dav/r/<id>/`. Token and
  cookie sessions never cross. Same confinement, quota, size limit and audit
  as the web drive; a cut upload keeps the previous file; in-memory locks for
  Office. The ticket logic is now `issue_fileshare_ticket()` in
  `backend/src/fileshare.cc`, shared by the core and EE routes.
- **File server drives (SMB)**: a `fileshare` resource whose target is
  `smb://server[:port]/share[/folder]` publishes that folder of an existing
  file server (Windows Server, Synology, Samba) as a common drive, through the
  same session, policies and audit as any drive. The service account is the
  resource's vaulted credential; the bastion seals the server settings into
  the drive ticket (AES-256-GCM, key derived from the shared secret, bound to
  the resource), and the file share service keeps them in memory only. SMB 2/3
  in pure Go, no kernel mount; reparse points are never followed. The service
  reaches only the servers listed in `EF_FS_SMB_ALLOWED_HOSTS` (SMB is off
  without it), and `docker-compose.smb.yml` gives it the network access.
  Common drives have no quota and no sharing between users; the drive screen
  shows "Common drive". See [docs/fileshare.md](docs/fileshare.md#9-publier-un-serveur-de-fichiers-existant-smb).
- **Office access profile**: drives, web applications and remote computers
  can use the **office** access profile instead of standard rules: they open
  with nothing to fill in (no reason, ticket, second approval or purpose), the
  session lasts a working day (`ENDORIUMFORT_WORKDAY_HOURS`, default 10 h,
  instead of 1 h) and they open only during office hours in the server's local
  time (`ENDORIUMFORT_OFFICE_HOURS`, `ENDORIUMFORT_OFFICE_DAYS`; outside them
  the request is refused with `policy.decision.deny` / `office_hours` in the
  audit). Access policies still apply. Users with the Workspace role now stay
  signed in for a working day instead of the 1 h token lifetime.
- **Publishing to the Workspace portal**: each drive, web application or
  remote computer has a "Workspace portal" section in its resource screen:
  show it as a tile (on by default for new resources), a section to group
  tiles under (e.g. "Accounting"; empty = grouped by kind) and an order. The
  portal shows only published resources. The same section lists who sees the
  tile, to give the resource to several users at once from its own screen
  (new `GET /api/resources/<id>/assignees`, `resources.assign`). Resources
  created before this change are not published until an admin ticks the box.
  Access profiles (Enterprise) still assign resources by tag to many users.
- **Workspace portal** (`/workspace`): a tile view for non-technical users,
  next to the console in the same frontend. Each assigned drive, web
  application or remote computer is a tile (the resource's name, description
  and image) grouped by kind; one click opens it through the same session path
  as the console, so assignments, access policies, approvals and the audit
  trail are unchanged, and a tile with an open session resumes it. SSH,
  Kubernetes and database resources stay in the console. The account menu
  switches between the console and the portal. Works on phones and tablets.
- **Workspace role**: a fourth role, next to operator, admin and auditor, for
  non-technical users. It is created and assigned from the same users screen
  and accepted wherever a role is (LDAP and SSO default roles and group
  mappings, SCIM provisioning, access policy filters); an account changes role
  without being recreated. A Workspace user only ever gets the Workspace
  portal: any console URL leads back to it, and their account page opens
  inside it without API tokens. Default permissions: their own resources and
  sessions, access requests, RDP, VNC, web proxy and agent tunnel; no SSH,
  audit, statistics, recordings or credential leases. The SCIM error for an
  invalid role now reads `operator/admin/auditor/workspace`.

### Changed

- **README: browser RDP is not available yet.** The capability table claimed
  "Browser RDP via FreeRDP" while the module was a stub. Browser RDP is planned
  as an in-house gateway (`rdpgate`, Go, no external dependency); the decision
  is recorded in `docs/adr/0001-rdp-navigateur.md`.
- **File share storage backends**: the file share service reads and writes
  drive contents through a `Backend` interface (`fileshare/backend.go`); the
  local volume is its first implementation. A session ticket may name the
  backend of its resource (`be` claim, empty = `local`), and an unknown name
  refuses the session instead of falling back to another store. Shares and the
  audit journal stay on the service's volume. No behavior or on-disk format
  change for existing drives. Groundwork for exposing an existing NAS or file
  server.
- **Backend structure**: the large backend files are split by domain, with no
  behavior change. `routes.cc` becomes `src/routes/*_routes.cc` (session access
  policy in `routes/session_policy.cc`), `app_context.cc` becomes
  `src/context/app_context_*.cc`, and `settings.cc`, `http_proxy.cc`, `rbi.cc` and
  the premium `tunnel`, `enterprise` and `siem` modules are divided the same way
  (source lists are CMake variables such as `ENDORIUMFORT_ROUTES_SRCS`). Route
  paths, handler code, audit events and the license gate are unchanged.
- **Backend tests**: `backend_route_characterization_test` pins the HTTP status
  of every core route for anonymous, operator, auditor and admin callers, plus
  login, logout, rate limiting and resource create/update/delete behavior.
  `backend/scripts/refactor-gate.sh` rebuilds both editions and compares the
  route table and exported symbols against a baseline, for future refactors.
- **libssh2 is vendored** in `backend/lib/vendor/libssh2` (1.11.1, built
  statically against OpenSSL): no libssh2 package is needed to build or run, and
  the Docker image and the `.deb` no longer depend on one. Use
  `-DENDORIUMFORT_VENDORED_LIBSSH2=OFF` to link a system copy. The build needs
  OpenSSL 3.5+ (the license verifier uses ML-DSA).
- **Dev license issuer**: `scripts/gen-dev-license.sh` writes the public keys to
  the gitignored `keys/dev/license-dev.env`, which `mise` loads and CMake reads
  (`ENDORIUMFORT_LICENSE_LOCAL_{KID,ED25519,MLDSA}`). `backend/src/license.h` no
  longer has to be edited per developer. `build-all.sh` now also hashes
  `backend/lib`, so a vendored library upgrade bumps the backend version.
- **Dev launcher**: `run-dev.sh` is replaced by `pitchfork.toml` (run with
  `mise run dev`). Same ports and environment variables. See
  [docs/development.md](docs/development.md#dev-stack-pitchfork).
- **Tooling**: git hooks (pre-commit, pre-push) now defined in `hk.pkl`;
  GitHub workflows are linted with jactionlint (replaces actionlint and zizmor),
  with existing findings recorded in `.github/jactionlint-baseline.json`.
- **Tooling**: tool versions are pinned in `mise.lock`; CI installs them with
  `jdx/mise-action` and runs `mise run lint|frontend:test|agent:test`. hk gains
  repo-hygiene checks, secret/private-key detection, a Conventional Commits
  `commit-msg` hook and project rules (i18n parity, open-core boundary,
  compliance symbol references, changelog gate). Operational scripts are mise
  tasks (`mise tasks`), `mise run dev:pg` runs the backend on PostgreSQL.

### Fixed

- **Relays survive a bastion restart (Enterprise, #170)**: relays and their
  resource bindings were kept in memory only. After a restart every resource
  was unbound, so its sessions no longer went through the relay. They are now
  stored (SQLite or PostgreSQL); a relay is listed offline until it
  reconnects, and a bound resource stays unreachable until then.
- **Isolated browser: a page sometimes never loaded** (blank screen) when
  the viewport size reached Chromium in the middle of the first navigation,
  which cancelled it. The browser now navigates once the viewport is set.
- **Outbound HTTPS checked the certificate chain but not the host name**: the
  bastion's own HTTPS client (OIDC token and userinfo calls, SIEM and ITSM
  webhooks, mobile push, the HTTP proxy of web resources, and now ACME and DNS
  providers) accepted any certificate from a trusted authority, whatever name it
  was issued to. The certificate must now name the host dialled (or its IP
  address). A web resource reached by IP address needs a certificate carrying
  that IP.
- **File share**: overwriting a file from the web interface on a file server
  (SMB) failed, since an SMB rename never replaces an existing file.
- **v1.0.60 froze the bastion when a terminal recording closed** (end of an SSH
  or Kubernetes session): the new search-index hook ran under the database lock
  and woke the scheduler, which takes that lock too. The hook now runs after the
  lock is released. Upgrade from v1.0.60 without waiting; v1.0.59 and earlier
  are not affected.

### Continuous integration

- The Linux jobs can run on a self-hosted runner (a container on any Linux
  host with Docker, WSL included), switched on and off by the `LINUX_RUNNER`
  repository variable; Dependabot pull requests, macOS, Windows, license
  signing and the Compose smoke gate stay on GitHub. See
  `.github/runner/README.md`.
- Cut GitHub Actions minutes: each job runs only when its part of the tree
  changed (a skipped job still satisfies the required checks, and if change
  detection fails every gate runs); on PRs into master, CI no longer repeats
  the Release Gate's backend, frontend and Linux agent builds; the macOS and
  Windows agent tests (billed x10 and x2) run only when `agent/` changed, and
  their installers only when their packaging changed; no more duplicate runs on
  the push to `dev` and to `master`; CodeQL analyses only the languages a PR
  touches (everything weekly); superseded runs are cancelled; every job has a
  timeout and Playwright a 12-minute global limit in CI, so a hung step can no
  longer hold a runner for the default six hours; Dependabot version updates
  are monthly (security updates are unaffected).
- The release gate's migration check reads the current PR body from the API:
  after fixing the body, re-run that one job instead of every gate.

### Searchable recordings (Enterprise)

- **Full-text search in terminal recordings** (#73, license feature
  `recordings.search`): in **Evidence**, search what was on screen in every SSH
  and Kubernetes session ("who ran `rm -rf` on prod this month?"); results are
  grouped by recording with the match highlighted, and a click opens the replay
  at the moment the line was complete on screen. Filters: dates, operator,
  resource. `GET /api/recordings/search`; every search is journaled as
  `recording.search`.
  - Only what was **shown** is indexed: keystrokes that never echoed, such as a
    password typed at a `sudo` prompt, stay out of the index.
  - The text is rebuilt line by line (colours and escape sequences removed,
    carriage returns and backspaces applied). SQLite uses FTS5; PostgreSQL a
    `tsvector` + GIN index over accent-folded text. A scheduler job
    (`recording-search-index`) indexes each recording as it closes, catches up
    existing ones, and drops the lines of recordings whose file is gone.
  - Not yet: text from RDP, VNC and browser (RBI) recordings (OCR).

### Fixed

- Agent: a request cancelled while the server was still answering is now
  reported as cancelled, not as an invalid answer (the CI hit this race).
- Release: signing the file share image waits up to about five minutes for
  Docker Hub to serve the new signature, instead of 40 seconds.

### Database proxy — dynamic roles (Enterprise)

- PostgreSQL resources can give **each session its own throw-away role** (#72):
  created by the resource's account on the first connection with only the
  granted roles, `VALID UNTIL` the session's limit, sent as a SCRAM verifier so
  no clear password reaches the server or its logs, and dropped when the session
  ends after `REASSIGN OWNED` / `DROP OWNED` in every database it used. A reaper
  job removes roles a crash or restart left behind. Settings on the resource
  form or `GET/PUT /api/db-proxy/dynamic/:resourceId`; journaled as
  `db.role.created`, `db.role.dropped` and `db.dynamic.configured`.
- **SQL queries of a session**: the details of a PostgreSQL session (Sessions)
  list every journaled query in order, with outcome, duration, rows and error,
  filters and search, and a replay at the recorded pace (1× to 60×). Reads the
  audit log, so it needs `audit.read`, and follows a live session.

### Database proxy (Enterprise)

- Added **PostgreSQL resources** with a protocol-aware proxy (#72, license
  feature `database.proxy`). Through the agent tunnel, `psql` or DBeaver connect
  to a local port. The bastion answers the start-up itself, logs in to the
  database with the vaulted account (SCRAM-SHA-256 with server verification,
  MD5, cleartext), and the operator never sees the password. TLS towards the
  database per resource: `prefer`, `require`, `verify-full` (system CAs or
  `ENDORIUMFORT_DB_CA_FILE`), `disable`.
- Every query is journaled as `db.query` (simple and extended protocol, with
  duration, rows, command and server error; bound parameter values are never
  recorded), plus `db.connect`, `db.connect.failed` and `db.disconnect`. A query
  still running when the connection ends is journaled as interrupted.
- **SQL guard** on resources with the guard ticked: built-in rules `drop`,
  `truncate`, `delete_without_where`, `update_without_where`, `role_change`,
  `alter_system`, `copy_program` and `do_block`, plus custom statement and
  schema rules (`/api/db-guard/rules`, **Threat detection → Rules**). The SQL is
  tokenised, so comments and literals neither trigger nor hide a rule. A refused
  statement gets a normal PostgreSQL error (`42501`), is journaled as
  `db.query.blocked`, and the session carries on.
- Terminating a session now cuts its agent tunnels, raw TCP ones included,
  within a second.
- Metrics: `endoriumfort_db_queries_total{result}`,
  `endoriumfort_db_query_duration_seconds`, `endoriumfort_db_connections_active`.
- Not yet: MySQL/MariaDB (#78), web SQL console (#79). Dynamic per-session
  roles came later (see "Database proxy — dynamic roles").
  See [docs/database-proxy.md](docs/database-proxy.md).

### Prometheus metrics (Community)

- Added **`GET /api/metrics`** in the Prometheus text format (#71): sessions
  (active, started/denied/failed/ended), logins by method and result, SSH guard
  blocks, HTTP requests and latency by route group, web proxy upstream errors,
  license validity and expiry, build info. The Enterprise build adds pending
  access requests, relay heartbeats, cluster peers and the last success of each
  automation job.
  - Needs the new **`metrics.read`** permission (admins and auditors by default),
    which can be put on an API token: Prometheus scrapes with
    `Authorization: Bearer efapi_…`.
  - Labels come from fixed lists only (no user names or targets) and each family
    is capped at 256 series.
- Helm: optional **`ServiceMonitor`** (`metrics.serviceMonitor`, token read from
  a Secret) and **`PrometheusRule`** (`metrics.prometheusRule`) with alerts on
  scrape down, license expiring or invalid, relay down, cluster peer offline,
  failed-login spike and 5xx ratio.
- Grafana dashboard and a plain Prometheus rule file in `deploy/grafana/`.

### API tokens (Community)

- Added **personal API tokens** for scripts, CI and infrastructure-as-code
  (#70). Create, list and revoke them from **Account → API tokens**, or through
  `GET/POST /api/tokens` and `DELETE /api/tokens/<id>`; an administrator holding
  `users.manage` can list and revoke everyone's.
  - Tokens look like `efapi_…`, are stored as a SHA-256 only, and are shown
    once. They expire (1 to `ENDORIUMFORT_API_TOKEN_MAX_DAYS` days, default 365),
    can be pinned to source addresses (IPv4 CIDRs, IPv6 literals), and record
    when and from where they were last used.
  - A token acts for its owner and never beyond: each permission check requires
    both the owner's current role and the token's scope. Interactive rights
    (opening sessions, connecting, shadowing, approving requests, MFA) cannot be
    granted to a token.
  - Tokens reach an **allowlist** of management endpoints only; anything else
    (authentication, MFA, devices, tokens, WebSockets, the web proxy, file
    transfer) answers `403` before any handler runs. They are read from the
    `Authorization` header only, never from the session cookie.
  - Journaled as `apitoken.create`, `apitoken.revoke`, and `apitoken.use` at
    most once an hour per token.
- Added **service accounts** (#70): a user created with **Service account** ticked
  (or `"serviceAccount": true`) has no password anyone knows, cannot sign in by
  password, LDAP or SSO, skips MFA and rotation setup, and acts only through
  tokens an administrator mints for it (`serviceAccountId` on `POST /api/tokens`,
  scopes capped by both the administrator's and the account's role). It does not
  count as a sign-in-capable administrator for the last-admin guard.
  - The Terraform provider is tracked in #76 (separate repository).

### Reporting (Community)

- Added a **Reports** tab and the reporting API behind it: statistics over a
  **day, a month, a quarter or a year**, aggregated on the server from the audit
  log and its archives, so a report covers the whole retention window and not
  only what is in memory since the last restart (closes #59).
  - `GET /api/reports?period=day|month|quarter|year&date=<YYYY-MM-DD>&top=<1-50>`
    answers sessions opened, closed and refused, successful and failed sign-ins,
    access requests and their decisions, blocked commands, incidents opened,
    administration changes, failures, active users and resources touched — each
    figure next to the **same figure for the period before**, so a trend needs no
    second request. `date` also takes `2026-10` or `2026`.
  - A per-bucket series comes with it (the 24 hours of a day, the days of a month
    or a quarter, the 12 months of a year), plus the busiest users, the most
    frequent targets and the most frequent event types.
  - `GET /api/reports/export?…` downloads the same report as a CSV file, with
    leading `=`/`+`/`-`/`@` neutralised so a spreadsheet never reads a logged
    value as a formula. The download is journaled as `report.export`: a report
    leaving the bastion is itself an auditable act.
  - Both routes need `audit.read`, which admins and auditors hold by default.
  - Archives that fall entirely outside the two periods are never opened past
    their first line, and the scan stops once it reaches back before the window.

### Security — Go toolchain

- Bumped the Go toolchain used to build the agent, the relay and the file share
  service from **1.25.9 to 1.26.10** (`GO-2026-6809`: compromised intermediate
  certificates were not distrusted in `crypto/x509`). The 1.25 line has no fix
  for it, so the jump to 1.26 is required rather than optional. Updated every
  workflow pin and `agent/go.mod`'s `toolchain` directive; the `go 1.25.0`
  language directives are unchanged, so the minimum for consumers is the same.

### Continuous integration

- **The Backend and Frontend Unit gates could not fail.** Both piped their test
  run through `tee` to capture a log, and a pipeline reports its last command's
  status, so the exit code came from `tee`: failing tests left the step and the
  gate green. Both now run under `set -o pipefail`.
- **The Backend gate ran 1 of its 17 test executables.** The build step named
  only two targets, leaving 16 test binaries uncompiled; ctest reported them as
  "Not Run", which the missing pipefail then hid. It now builds everything.
- **The Frontend E2E gate had never been able to pass.** It started a bare
  backend on its default port and its own Vite server, while the harness needs
  a throwaway bastion on `:8095` (provisioned by `e2e/start-backend.sh`, since
  global setup drives the factory admin's first login) and starts the interface
  itself on `:5175`. It also now selects Playwright's chromium, which is the
  browser the job installs.
- Pinned `govulncheck` instead of tracking `@latest`, which had started
  requiring a newer toolchain than the pinned one and broke the Supply Chain
  gate with no change on our side.
- Fixed the frontend unit log path, so the uploaded artifact is no longer empty.
- **Dependabot minor and patch updates now merge themselves once CI is
  green.** Coverage extends to `agent/gui`, the root npm package and both
  Dockerfiles; minor/patch bumps are grouped into one PR per ecosystem and
  `dependabot-auto-merge.yml` enables auto-merge on them. A `master` ruleset
  requires the build, agent matrix and Release Gate checks, so a bump that
  breaks anything stays open. Major bumps still wait for a manual review.
- **CodeQL failed on every run** because uploading to code scanning needs GitHub
  Code Security on a private repository. The SARIF is now kept as an artifact
  and summarised in the job, which fails only on error-level alerts; setting the
  `CODE_SCANNING_ENABLED` repository variable to `true` restores the upload.

### File share resources (Community)

- Added the **`fileshare` resource type**: it opens a web drive in a dedicated
  tab (`/?files=<sessionId>`) with a personal space per user, folders,
  drag-and-drop upload with progress, download (folders as `.zip`), rename and
  delete, a quota gauge, and **sharing** of a folder or file with other people
  who may open the same resource — read-only or read-write, optional expiry,
  "Shared with me" / "My shares" views and revocation.
- Files live in a **new, separate service** (`fileshare/`, image
  `endoriumfort-files`, Go standard library only): own container and volume,
  internal-only network, non-root, read-only root filesystem, no capabilities.
  It never reads the bastion database, and file bytes never cross the C++
  backend. Disk access goes through `os.Root`, so `..`, absolute paths and
  symlinks cannot escape a drive or a share. Downloads are always attachments
  under a `sandbox` CSP.
- The bastion keeps access control: opening a drive is a normal session
  (`POST /api/sessions`, policies, approval, MFA, duration). Its owner gets a
  60-second single-use HMAC ticket from
  `POST /api/sessions/<id>/fileshare-ticket`, traded at the service for a
  15-minute cookie scoped to that resource and renewed while the session stays
  active — ending the session closes the drive. Share candidates come from
  `GET /api/resources/<id>/fileshare/directory` (accounts allowed on the same
  resource).
- Journal: `fileshare.open` on the bastion; every file action, allowed or
  denied, in the service's hash-chained `audit.jsonl` and on stdout.
- Deployment: `endoriumfort-files` in both compose files, nginx `/files/`
  location generated from `ENDORIUMFORT_FILESHARE_UPSTREAM` (503 when unset),
  shared key `ENDORIUMFORT_FILESHARE_SECRET`, `run-dev.sh` starts the service
  when Go is installed, CI job for its tests and image. Guide:
  `docs/fileshare.md`.
- Deleting a fileshare resource **purges its drive space**: the bastion sends
  a signed, single-use purge order to the service on an internal route never
  exposed by the reverse proxy (`POST /internal/spaces/<id>/purge`), closes the
  space's drive sessions and journals `fileshare.purge`. The service also has
  `spaces` and `purge <id>` commands for spaces left behind.
- Packaging: the `endoriumfort-files` image is published (multi-arch, Cosign
  signed) by `docker-publish.yml`; the Helm chart deploys it as a separate
  Deployment with its own PVC, a NetworkPolicy admitting only the bastion pod
  and no egress, and a generated key kept across upgrades; the Debian package
  ships it as `endoriumfort-files.service` under its own system user, loopback
  only with no egress, the key readable only by the two services.

### SIEM / log export (Enterprise)

The audit-event export went from two partial HTTP channels to a real shipping
pipeline, extracted into `backend/src/pro/siem.{h,cc}`.

- Added the **syslog** channel: RFC 5424 (and RFC 3164) over **UDP, TCP or TLS**,
  with RFC 6587 octet-counted framing, a configurable facility and APP-NAME, and
  certificate **chain and hostname** verification against a configurable CA
  bundle. Previously the channel was listed in the catalog but refused every
  delivery with `channel not implemented`.
- Message bodies default to the `@cee:` cookie convention, which VictoriaLogs and
  rsyslog's `mmjsonparse` expand back into real log fields — so field-level
  queries work over syslog. `json` and `text` bodies are also available.
- Replaced the flat `{id,type,actor,role,createdAt,payload}` payload with a
  **flat, SOC-ready field model**: `_time`/`_msg` (VictoriaLogs' reserved names,
  ordinary fields everywhere else), `event_category`/`event_action`, `outcome`,
  `severity`/`level`, `host`, `node_id`, `version`, and payload keys promoted to
  stable names (`session_id`, `source_ip`, `target`, `resource_name`, …). Any
  other key is kept behind an `ef_` prefix, so a payload can no longer collide
  with a reserved field or spoof `actor`, `host` or `severity`.
- Field values are sanitized before serialization (control characters dropped,
  invalid UTF-8 replaced, values truncated): a malformed payload can no longer
  make a receiver reject the whole batch.
- Deliveries are **batched and retried** with exponential backoff instead of
  being counted as failed on the first error, the queue limit is configurable
  (20000 by default, oldest dropped on overflow), and the shutdown hook now
  **flushes the backlog** instead of discarding it.
- Added a periodic `integration.siem.heartbeat` event so a SOC can alert on the
  bastion going silent, which no rule over the events themselves can detect.
- Stream connections are reused, probed for liveness before reuse (a receiver
  that closed an idle connection no longer swallows a batch counted as
  delivered), reconnected automatically, and opened with a **bounded connect
  timeout** so a collector behind a DROPping firewall cannot stall the worker.
- `GET /api/integrations/siem/channels` now reports each channel's destination
  (credentials stripped), retry count, last failure time, queue depth, drops and
  heartbeat state; `POST /api/integrations/siem/events` ships the drill event
  synchronously so the operator gets the transport error itself.
- Splunk HEC deliveries now send a numeric `time`, the emitting `host` and an
  optional index, and batch several events per request.
- Admin UI: the SIEM card shows the destination, retries and heartbeat state.

### Integration configuration from the admin console

Every integration was configurable only through environment variables, which
meant a redeploy to change a collector address. The configuration layer now has
a store in front of the environment.

- Added `backend/src/settings.{h,cc}`: a validated key/value store read by
  `env_flag_enabled` / `env_string_value` / `env_int_value` and by the
  per-provider OIDC `dynamic_env_*` helpers. Because those three functions are
  the single seam every integration already reads through, **121 keys** across
  SIEM, LDAP, SSO, ITSM, the RBI transfer policy and the shared delivery mode
  became configurable with no change at any call site.
- Precedence is store → environment → compiled default. A stored value wins and
  the UI labels it "overrides the environment", so a Helm value that stopped
  applying is visible instead of being debugged for an hour; "Revert to
  environment" deletes the row.
- Changes apply immediately — no restart. Other cluster nodes reload the store
  every 15s (`ENDORIUMFORT_SETTINGS_REFRESH_SECONDS`); a transient database
  error leaves the live cache in place rather than emptying it.
- The catalog is a security boundary, not a convenience list: anything naming an
  executable or passing process arguments (`ENDORIUMFORT_RBI_CHROMIUM`,
  `_HELPER`, `_FLAGS`, `_ENGINE`), the license, the vault key, the database DSN
  and the cluster secrets are absent on purpose, and those keys are read with
  raw `getenv` so they stay out of reach even if the catalog were wrong.
  `backend/tests/settings_test.cc` asserts the absences.
- Secrets (webhook/HEC tokens, ServiceNow password, OIDC client secrets) are
  encrypted with AES-256-GCM under the vault key, never returned by the API
  (only `configured: true/false`), and **refused** when no vault key is
  configured rather than stored in the clear. An unreadable row is ignored at
  load, so an integration falls back to the environment instead of receiving an
  empty credential.
- Values are validated before being stored: strict integer ranges (refused, not
  silently clamped), enum membership, `http(s)` URL scheme only (a `file://`
  webhook is refused), no control characters — these values are interpolated
  into syslog lines, HTTP requests and LDAP DNs — and a 4 KiB cap. A `PUT` is
  validated as a whole, so a single bad field refuses the form instead of
  applying half of it.
- Added `GET`/`PUT /api/settings/integrations` behind a new `settings.manage`
  permission (admin by default), with `settings.integration.updated` /
  `.cleared` audit events whose payload redacts secret values.
- Admin UI: each integration row grows a configuration form generated from the
  backend descriptors (type, bounds, enum, help), so a key added to the catalog
  appears with no frontend change. Shows the source of each value, who set it,
  and whether it shadows the environment.
- The SIEM worker now reads its origin per batch instead of once per thread, so
  `ENDORIUMFORT_SIEM_HOSTNAME` set from the UI applies live like every other
  key instead of waiting for a restart.
- Each integration row has an explicit **Configure** action. The forms live in
  the row's collapsible panel, whose only opener was the "send a test" button —
  and on LDAP and SSO that button is disabled until the integration already
  works, which is exactly when the form is needed. The configuration was
  therefore unreachable on a fresh install.
- When the settings catalog cannot be read (missing `settings.manage`, or a
  backend older than the routes), the page now says so instead of silently
  rendering no forms at all, which was the one failure an operator could not
  diagnose.

### Fixed

- **A released interface could stay invisible to returning browsers.** nginx
  served `/assets/` as `immutable` for 30 days but sent no `Cache-Control` at
  all for `index.html` — the one file whose name does not change between builds.
  Browsers then cached it heuristically and kept requesting the previous build's
  hashed bundle, so a user who had opened the console before a release stayed on
  the old interface until a hard refresh. `index.html` is now `no-cache` in both
  the image and the .deb nginx config.
- **Static assets lost every security header.** nginx replaces inherited
  `add_header` directives as soon as a location declares one of its own, so the
  `Cache-Control` line in `location /assets/` silently dropped
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and HSTS from
  every script and stylesheet response. They are repeated in the locations that
  set their own headers.
- **A TLS peer closing a connection could kill the bastion.** `SSL_write` cannot
  pass `MSG_NOSIGNAL`, so SIGPIPE reached a process with no handler and its
  default action terminated it — reachable through the HTTPS proxy, the OIDC
  token exchange, the ITSM lookups and the HTTPS SIEM channels. SIGPIPE is now
  ignored at startup, turning the condition back into the `EPIPE` the call sites
  already handle. Found by end-to-end testing the TLS syslog channel.
- **v1.0.56 shipped no EE tarball and no macOS agent installers.** cosign v3
  (`cosign-installer` v4) requires a Sigstore bundle, so signing the EE tarball
  failed: it is now signed into `endoriumfort-ee-<v>.tar.gz.bundle.json`, which
  replaces the `.sig` and `.pem` files. Verify it with
  `cosign verify-blob --bundle … endoriumfort-ee-<v>.tar.gz` (see
  `docs/OPEN-CORE.md`). The macOS launcher used trailing commas in call
  arguments, which the `macos-14` Xcode rejects, and the amd64 job waited for
  the retired `macos-13` runner; it now builds on `macos-15-intel`.
- The reference PostgreSQL StatefulSet (`deploy/k8s/postgresql.yaml`) now runs
  with a read-only root filesystem (Trivy KSV-0014); the socket directory and
  `/tmp` are `emptyDir` volumes, the data stays on its PVC.

### Internal

- Moved `parse_endpoint_url` / `ParsedEndpointUrl` from `pro/enterprise.cc` into
  the shared `route_common` TU, where the outbound integrations can all reach it.
- Added `backend/tests/siem_test.cc`: classification, the field model, payload
  flattening, JSON hygiene (invalid UTF-8, control characters, truncation) and
  the syslog wire format (PRI, header, structured data, `@cee`, framing).
- Helm: `config.siem` block with `secrets.siemWebhookToken` /
  `secrets.siemSplunkToken`; enabling a channel without its address now fails
  the render instead of at the first event.
- Documentation: `docs/siem-logging.md` (field reference, channel configuration,
  VictoriaLogs recipes for both the syslog listener and `/insert/jsonline`,
  LogsQL queries for a SOC, operational counters and known limits) and
  `docs/integration-settings.md` (precedence, the catalog's security boundary,
  validation, secret handling, API, audit trail, HA and GitOps).
- `crow::response` silently rewrites a status code it does not know to 500, so
  the settings route answers 400 rather than 422. Note that `pro/cluster.cc`
  (412) and `pro/relay.cc` (412, 426) still hit this and surface as 500.

## Agent 1.2.3 - 2026-09-24

### Security

- Store credentials in the native OS keychain when available (macOS Keychain via `security`, Linux Secret Service via `secret-tool`), falling back to the DPAPI/permission-protected file; Windows keeps DPAPI. Adds a `logout` command to remove a stored token.
- Deep-links now ask for confirmation before doing anything, showing the target server/resource/protocol (anti-phishing against handler abuse). Configurable via `deeplink.confirm`, skipped when there is no terminal.
- Optional server TLS certificate pinning: `server.tls-pin` (base64 SHA-256 SPKI, comma-separated for rotation) is enforced on both API requests and the tunnel handshake, even in lab TLS mode. A new `pin <server>` command prints the server's current pin.

## Agent 1.2.2 - 2026-09-24

### RDP options and certificate handling

- Configurable RDP behavior via `settings`: `rdp.cert-policy` (ignore/tofu/strict, default ignore), `rdp.clipboard` and `rdp.dynamic-resolution`.
- On the loopback tunnel the certificate warning is suppressed by default (FreeRDP `/cert:ignore`, mstsc `authentication level:i:0`), with clipboard redirection and dynamic resolution enabled.
- The release workflow bundles a self-contained FreeRDP into both macOS `.pkg` architectures via a per-arch runner matrix (`macos-13` for amd64, `macos-14` for arm64).

## Agent 1.2.1 - 2026-09-24

### Local configuration and settings command

- Add a JSON config file (`~/.endoriumfort_config.json`, override with `EF_CONFIG`) and a `settings` command to view and edit it: `settings` opens an interactive editor on a terminal (plain listing when not a TTY), plus `settings get|set|reset|path|list`.
- Configurable: deep-link auto-close (`enabled`, grace, idle timeout, reconnect window) and the per-connection backend retry attempts; values are validated and clamped, and applied at tunnel launch.

### Internal

- Refactor the deep-link auto-close into a pure state machine with injected clock and health probe, covered by unit tests (no behavior change).

## Agent 1.2.0 - 2026-09-23

### RDP support

- Launch the native RDP client on the local tunnel for `rdp` resources (interactive mode and deep-links via `protocol=rdp`, `rdp-user`); the tunnel forwards raw TCP, so no RDP protocol code runs in the agent.
- Windows uses the built-in `mstsc` (generated `.rdp`, prefilled username, nothing to install). macOS and Linux use FreeRDP (Apache-2.0): `xfreerdp`/`sdl-freerdp`, with the Homebrew locations probed on macOS since a GUI-launched agent does not inherit the shell PATH.
- Linux packages depend on a FreeRDP client (`freerdp3-x11 | freerdp2-x11` for deb, `freerdp` for rpm) so RDP works out of the box.
- The macOS `.pkg` can bundle a self-contained FreeRDP into the app (`Contents/Resources/freerdp`, dylibs relocated to `@executable_path/lib`, ad-hoc signed) when built on the matching architecture; the agent prefers the bundled client and otherwise falls back to a system/Homebrew FreeRDP.

### Agent identity reporting

- Send the agent OS, CPU architecture and version to the server on every API request and the tunnel handshake via `X-EndoriumFort-Agent-OS`, `-Arch` and `-Version` headers (informational, never part of the tunnel signature).

### Deep-link tunnel resilience

- On a session end, distinguish a clean disconnect (backend reachable) from a backend outage (unreachable): a clean exit closes after a short grace period, while an outage keeps the listener and log window open for a 60s reconnect window so a new client can reconnect on the same local port without reopening the deep-link.

## Agent 1.1.1 - 2026-09-22

### Deep-link auto-close and terminal lifecycle

- Deep-link launches auto-close when the connection is lost: a session ended (a connection was used then all closed), the backend became unreachable while idle, no connection within a 30s idle timeout, or the local listener died.
- In the deep-link log window, Ctrl+C (SIGINT) no longer tears down the tunnel; only closing the window (SIGHUP on Unix, SIGTERM on Windows) or the auto-close monitor ends the session. Interactive/connect modes keep Ctrl+C. A `tunnel.autoclose.enabled` log line marks the ignored-SIGINT mode for diagnosis.
- The SSH window closes when ssh exits (exit, dropped session, or Ctrl+C at a prompt): macOS waits for the tab to finish then closes it, Windows uses `cmd /c`, and Linux emulators already close on command exit.
- Pin SSH host-key verification to a stable `HostKeyAlias` per resource (`accept-new`) instead of the ephemeral `[127.0.0.1]:port`, avoiding repeated prompts and known_hosts churn.

## Agent 1.1.0 - 2026-09-22

### Agent target browser protocol

- Stop forcing HTTP for local agent tunnel browser links: honor explicit web protocols and infer HTTPS for target ports 443/8443.
- Allow HTTP/HTTPS selection in the agent launch dialog for nonstandard ports, updating both the local link and deep-link redirect.

### macOS command-line installation

- Include an `endoriumfort-agent` symlink in `/usr/local/bin` and a macOS `paths.d` entry in the installer payload.
- Disable app bundle relocation so the CLI consistently targets the system-wide application.

### Agent cleanup

- Replace positional tunnel ticket return values with a named structure and remove unused runtime state and test-only wrappers.
- Share boolean parsing, simplify retry delay calculations and normalize imports.
- Move legacy main tests alongside their respective modules.
- Remove checked-in agent executables and ignore local build outputs.

### Agent source organization

- Reduce the agent entrypoint to command dispatch and build version metadata.
- Separate CLI, interactive prompts, deep links, logging, transport security, tunnel lifecycle, live management, forwarding and ticket signing into focused Go files.
- Preserve existing behavior and the `main.version` linker symbol; keep building the full agent package.
- Extend release gates to all agent Go source files and document the source layout.

### Temporary HTTP CONNECT exception

- Allow explicitly timed HTTP CONNECT operation with `--allow-http-connect-for` (up to 24 hours), restricted by mandatory client IP and destination allowlists.
- Stop the relay and active connections at expiration; retain mutual TLS by default.
- Test allowed forwarding, denied clients/destinations, disabled/expired exceptions and configuration validation.

### Authenticated and restricted Go relay CONNECT service

- Require mutual TLS with a dedicated client CA before accepting CONNECT requests; default to loopback listening.
- Require an explicit allowlist of literal IP:port destinations and reject unlisted targets before dialing, without DNS lookups.
- Bound request headers, reject CONNECT bodies, cancel active connections at shutdown and wait for forwarding workers.
- Breaking change: deployments need server TLS credentials, authorized client certificates, and `--allow-target` entries; enrollment alone no longer enables an open proxy.
- Add integration tests for missing/foreign certificates, plaintext clients, denied destinations, authorized forwarding and bounded headers.

### macOS installer helper builds from source

- Compile the requested macOS architectures before packaging, so `ARCH=arm64 bash agent/packaging/build-installers.sh` works without prebuilt executables.
- Build both architectures by default, preserve explicit `BINARY` packaging, and automatically remove temporary executables on success or failure.

### Bounded agent HTTP requests

- Apply a 30-second overall timeout and bounded connection, TLS and response-header waits to agent API requests, including lab TLS mode.
- Propagate request contexts and preserve cancellation/deadline errors through response body reads.
- Limit health/login/ticket responses to 64 KiB, resource lists to 8 MiB, error bodies to 4 KiB and response headers to 64 KiB.
- Validate HTTP status and complete JSON bodies, reject missing login tokens, and close health responses before interactive prompts.
- Reuse HTTP transports and retain the prohibition on redirects carrying credentials.
- Test response limits, malformed JSON, cancellation during headers/body reads, deadlines and invalid URLs.

### Complete agent tunnel shutdown

- Cancel pending ticket requests, WebSocket handshakes and retry delays when removing or stopping tunnels.
- Close active TCP/WebSocket connections and wait for both forwarding directions and connection workers before completing shutdown.
- Make concurrent stop requests safe and allow immediate restart on the same port after shutdown.
- Report listener binding failures directly from tunnel startup.
- Add shutdown regression tests for connection setup, live forwarding, EOF and concurrent stops.

### Windows agent credential storage

- Protect the token and its server binding together with current-user Windows DPAPI before writing to disk, including temporary files.
- Replace the incompatible Unix permission check on Windows; preserve strict permissions on Linux and macOS.
- Reject legacy unencrypted Windows credentials with a request to log in again.
- Add native Windows encryption regression tests and run agent CI on Windows, macOS and Linux.

### Agent management shutdown

- Fixed the double-close panic when leaving `--manage` through `quit`, `exit`, or end-of-input.
- Unified management and signal shutdown through context cancellation, retaining signal handlers until cleanup completes.
- Added shutdown regression tests for management commands, EOF, concurrent cancellation, SIGINT, and SIGTERM.

### Agent credential scope and deep-link security

- Bound saved credentials to their server and required a fresh login for legacy unbound token files.
- Required matching `EF_TOKEN_SERVER` bindings for environment tokens used by deep-links and automatic retries.
- Enforced HTTPS and certificate validation for deep-links, independently of link parameters and CLI lab settings.
- Disabled API redirects to prevent forwarding authentication headers or login bodies.
- Added regression tests for credential scope, token refresh, transport overrides, redirects, and rejection before network access.

### macOS Intel and Apple Silicon

- Fixed macOS installer launchers to target the package architecture instead of the build host, with macOS 12 as the minimum deployment target.
- Added architecture checks for the agent and launcher, including verification of both packaged executables in CI.
- Updated local cross-compilation to produce both Intel and Apple Silicon agent binaries.
- Updated the packaging helper to build both macOS installers, with support for local binary outputs and single-architecture selection.

## v1.1.1-dev - 2026-04-19

### Build Stability (WSL / Low-Memory Environments)

- Updated `build-all.sh` with WSL-safe defaults to reduce crash/OOM risk during full builds.
- Added configurable build throttling controls:
  - `ENDORIUMFORT_BUILD_JOBS` to cap CMake/Go parallelism.
  - `ENDORIUMFORT_BUILD_TESTING` (`ON`/`OFF`) to control backend test target builds during normal build flow.
  - `ENDORIUMFORT_AGENT_CROSS_COMPILE` (`0`/`1`) to control cross-platform agent binary generation.
- Default behavior under WSL now uses lower pressure settings (`BUILD_TESTING=OFF`, 2 build jobs, agent cross-compilation disabled).
- Updated `run-dev.sh` backend bootstrap build to use the same configurable `BUILD_TESTING` and `BUILD_JOBS` controls.

### Cluster / HA Foundations

- Added dedicated backend cluster control-plane routes:
  - `GET /api/cluster/status`
  - `GET /api/cluster/config`
  - `POST /api/cluster/heartbeat`
  - `DELETE /api/cluster/peers/:nodeId`
- Added in-memory cluster peer registry/runtime metadata in `AppContext` and `models` with stale heartbeat detection.
- Added Cluster/HA runtime environment configuration support:
  - `ENDORIUMFORT_CLUSTER_ENABLED`
  - `ENDORIUMFORT_CLUSTER_NODE_ID`
  - `ENDORIUMFORT_CLUSTER_NODE_LABEL`
  - `ENDORIUMFORT_CLUSTER_ADVERTISE_ADDR`
  - `ENDORIUMFORT_CLUSTER_ROLE`
  - `ENDORIUMFORT_CLUSTER_SHARED_SECRET`
  - `ENDORIUMFORT_CLUSTER_HEARTBEAT_STALE_SECONDS`
- Added new RBAC permissions `cluster.read` and `cluster.manage` and wired them into backend permission catalog.
- Extended backend route contract tests with cluster authn/authz, heartbeat acceptance/rejection, status summary, and peer eviction checks.
- Extended frontend Enterprise IAM workspace with Cluster/HA observability cards and peer lifecycle action (remove peer).
- Updated README feature matrix, runtime/API docs, and roadmap completion state for Cluster/HA mode.

## v1.1.0-dev - 2026-03-11

### Go Toolchain Security Patch

- Upgraded Go toolchain baseline to `1.25.9` across agent and CI workflows to address `govulncheck` findings in Go standard library (`GO-2026-4947`, `GO-2026-4946`, `GO-2026-4870`).
- Updated `actions/setup-go` references in CI/release workflows and `agent/go.mod` toolchain directive to `1.25.9`.
- Updated README Go version references to match the new minimum patched baseline.

### LDAP / Active Directory Integration

- Added LDAP runtime configuration parsing and bind validation helper in backend enterprise routes (`backend/src/routes.cc`) with support for environment-driven host/base DN/auth mode/default role settings.
- Added enterprise directory endpoints:
  - `GET /api/auth/directory/providers`
  - `GET /api/auth/directory/ldap/config`
  - `POST /api/auth/directory/ldap/test-bind`
- Extended login flow with LDAP fallback: when local authentication does not resolve a user and LDAP is enabled, backend attempts directory bind and JIT-provisions a local shadow account for future governance/audit continuity.
- Added LDAP role mapping controls for shadow-user provisioning and role sync:
  - `ENDORIUMFORT_LDAP_ROLE_MAP` (exact username or directory identity match)
  - `ENDORIUMFORT_LDAP_ROLE_ADMIN_MATCHERS` / `ENDORIUMFORT_LDAP_ROLE_AUDITOR_MATCHERS` (substring-based matchers)
- Normalized LDAP runtime host parsing to accept both plain hostnames and full LDAP URIs (`ldap://` / `ldaps://`) with optional inline port extraction.
- Added LDAP bind test audit events:
  - `integration.directory.ldap.bind_test.success`
  - `integration.directory.ldap.bind_test.failure`
- Extended frontend enterprise API client (`frontend/src/api.js`) with directory providers/config/bind-test helpers.
- Extended frontend Admin **Enterprise IAM** workspace (`frontend/src/App.jsx`):
  - directory providers inventory card
  - LDAP runtime visibility in KPI/header cards
  - dedicated LDAP bind-test form and result panel
- Extended backend in-memory enterprise integration tests (`backend/tests/scim_routes_test.cc`) with LDAP route contract checks (providers/config and disabled-path bind behavior).
- Updated README enterprise capability documentation, endpoint matrix, LDAP quick-start configuration, and roadmap progress state.

### VNC Browser Support

- Added dedicated backend VNC browser bridge routes:
  - `GET /api/vnc/capabilities`
  - `WS /api/ws/vnc`
- Added raw VNC-over-WebSocket proxy implementation (`backend/src/vnc.cc`) with token/cookie auth checks, RBAC guard (`vnc.connect`), session/resource validation, and audit events (`vnc.open`, `vnc.close`).
- Added VNC connection RBAC capability in permission catalog/default operator profile.
- Extended backend in-memory route tests (`backend/tests/scim_routes_test.cc`) with VNC capability endpoint contract assertions.
- Added integrated frontend noVNC viewer modal (`frontend/src/components/sessions/VncViewerModal.jsx`) and wired VNC connect/open-live flows in `frontend/src/App.jsx`.
- Updated frontend dependency graph with `@novnc/novnc` and added dedicated VNC viewer i18n/style coverage.

### Sovereign JIT PAM Foundations

- Added enterprise foundation API group `register_enterprise_routes` and registered it in backend startup.
- Added SSO capability endpoints:
  - `GET /api/auth/sso/providers`
  - `GET /api/auth/sso/config`
- Added SCIM foundation endpoints:
  - `GET /api/scim/v2/ServiceProviderConfig`
  - `GET /api/scim/v2/Users`
  - `GET /api/scim/v2/Groups`
- Added ITSM/SIEM integration endpoints with explicit fail-open/fail-closed decision semantics:
  - `GET /api/integrations/itsm/providers`
  - `POST /api/integrations/itsm/verify-ticket`
  - `GET /api/integrations/siem/channels`
  - `POST /api/integrations/siem/events`
- Added new JIT audit events and routes:
  - access grant expiration now emits `access.grant.expired`
  - `POST /api/sessions/:id/elevation/start` emits `access.elevation.started`
  - `POST /api/sessions/:id/elevation/end` emits `access.elevation.ended`
  - `POST /api/sessions/:id/goal-review` emits `session.goal.match|session.goal.mismatch`
- Added frontend API client support in `frontend/src/api.js` for SSO/SCIM/ITSM/SIEM and session elevation/goal-review flows.
- Added missing development launcher script `run-dev.sh` (build-on-demand backend + frontend dev server orchestration).

### Sovereign JIT PAM Roadmap Continuation (Q2)

- Added OIDC login orchestration endpoints:
  - `GET /api/auth/sso/oidc/start` (authorization redirect with state + PKCE)
  - `GET /api/auth/sso/oidc/callback` (token exchange, JIT provisioning, role sync, local session bootstrap)
- Added HTTPS support for backend OIDC token/userinfo exchanges with certificate validation against system trust store.
- Added SSO audit coverage for enterprise federated flows:
  - `auth.login.sso.start`
  - `auth.login.sso.success`
  - `auth.login.sso.failure`
  - `identity.sso.provisioned`
  - `identity.sso.role_synced`
- Extended SCIM from read-only listing to provisioning lifecycle:
  - `GET /api/scim/v2/Users` now supports strict SCIM pagination/filtering (`startIndex`, `count`, `filter`)
  - `GET /api/scim/v2/Groups` now supports strict SCIM pagination/filtering (`startIndex`, `count`, `filter`)
  - `GET /api/scim/v2/Users/:idOrUserName`
  - `POST /api/scim/v2/Users`
  - `PUT /api/scim/v2/Users/:idOrUserName` (supports deprovision when `active=false`)
  - `PATCH /api/scim/v2/Users/:idOrUserName` (supports partial updates on `active`, `userName`, `role/roles`)
  - `DELETE /api/scim/v2/Users/:idOrUserName`
- Added SCIM patch audit event `user.scim.patched` for partial provisioning updates.
- Added frontend hooks for enterprise IAM continuation:
  - OIDC start trigger helper (`startOidcSso`) and login-page SSO action.
  - SCIM provisioning client helpers (`fetchScimUser`, `createScimUser`, `updateScimUser`, `patchScimUser`, `deleteScimUser`).
  - SCIM list helpers (`fetchScimUsers`, `fetchScimGroups`) now accept pagination/filter query options.
- Added Admin UI **Enterprise IAM** workspace in `frontend/src/App.jsx`:
  - dedicated admin section for SSO/SCIM/ITSM/SIEM operations
  - SSO provider diagnostics with one-click OIDC sign-in test
  - SCIM directory explorer for `Users` and `Groups` (`startIndex`, `count`, `filter`)
  - SCIM PATCH operator workflow from the admin panel (`userName`, `role`, `active`)
  - ITSM ticket verification drill form (provider/fail mode/simulated unavailability)
  - SIEM event forwarding drill form (channel/delivery mode/simulated failure)

### SCIM API Contract Hardening

- Added in-memory SCIM route integration tests in `backend/tests/scim_routes_test.cc` covering:
  - pagination/list metadata behavior for `GET /api/scim/v2/Users` and `GET /api/scim/v2/Groups` (`totalResults`, `startIndex`, `itemsPerPage`)
  - `count` clamp behavior and out-of-range `startIndex` semantics
  - strict HTTP 400 validation for unsupported SCIM operators and filter attributes
  - SCIM user lifecycle contract checks for `POST` / `PUT` / `PATCH` / `DELETE` on `/api/scim/v2/Users` (create, conflict validation, role/username updates, deprovision, and session invalidation on deprovision)
  - SCIM audit contract assertions (`user.scim.provisioned|updated|patched|deprovisioned`) including actor/role and payload coherence
  - SCIM schema/shape contract checks for `GET /api/scim/v2/ServiceProviderConfig`, `GET /api/scim/v2/Users`, `GET /api/scim/v2/Users/:idOrUserName`, and `GET /api/scim/v2/Groups` (`ListResponse` and resource-level `schemas`, expected capability fields, and JSON response header presence)
  - strict middleware hardening-header assertions on SCIM responses (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`)
  - SCIM error-envelope contract checks (`urn:ietf:params:scim:api:messages:2.0:Error`, `status`, `detail`, `scimType`) on representative `400/401/403/404/409` failure paths
  - SCIM `PATCH` path validation now emits `scimType=invalidPath` on unsupported SCIM paths
  - explicit negative-path coverage for malformed JSON and missing required SCIM fields on mutation endpoints
  - additional negative-path contract checks for SCIM unknown target updates (`PUT`/`PATCH` -> `404 noTarget`) and PATCH payload-shape validation (`Missing Operations`, empty `Operations`, missing `op`, `remove` without `path`, `remove userName`, empty `userName`, `active` non-boolean value, `role` missing `value`, invalid `role` value, and unsupported value-object fields)
  - added compatibility coverage for pathless PATCH role payload fallback behavior (unsupported role value normalizes to `operator`)
  - added PUT compatibility coverage for incoherent payloads (`active` non-boolean ignored, blank `userName` treated as absent field)
  - extended PUT compatibility checks with non-string payload types (`userName` object ignored, `role` object coerced to fallback `operator`) and stricter `user.scim.updated` audit assertions
  - added PUT compatibility coverage for malformed `roles` arrays (`[]`, `[{}]` -> fallback `operator`) and explicit success contract checks for SCIM `schemas`/`meta.resourceType`
  - added PUT mixed `roles` array coverage (`["auditor",{"value":"admin"}]` resolves first string item; `[{},"admin"]` still falls back to `operator`) and stricter audit checks on malformed `roles` fallback cases
  - extended mixed `roles` edge-case coverage (`[{"value":"   "},"admin"]`, `[1,"admin"]`) to lock fallback behavior when first array item is blank/unsupported, and added strict payload assertions on mixed-array audit events
  - added PUT precedence coverage to lock "first valid roles item wins" semantics (`["admin",{}]`, `[{"value":"auditor"},1]`) and aligned success-contract checks (`schemas`, `meta.resourceType`) on aggressive mixed-role payloads
  - tightened `user.scim.updated` audit assertions for first-valid precedence cases (actor/role and payload fragments for `username` and resolved `role`)
  - added PATCH multi-operation precedence coverage (last-write-wins on repeated `role`, `active=false` then `active=true` cancels deprovision) and atomicity coverage (later invalid op rejects whole request without partial persistence/audit)
  - tightened PATCH success-audit assertions on multi-operation precedence paths and added atomicity coverage for later `invalidPath` failures (no partial persistence or `user.scim.patched` emission)
  - added PATCH precedence coverage for repeated `userName` operations (last-write-wins with strict audit payload checks) and atomicity coverage for later `invalidValue` failures (no partial persistence/audit)
  - added PATCH atomicity coverage for repeated `userName` operations followed by `invalidPath`, plus explicit last-op-wins deprovision coverage for `active=true` then `active=false`
  - extended PATCH active precedence coverage with triplet ordering (`active=true`, `false`, `true` keeps user/session and emits no `patched`/`deprovisioned` audit) and tightened deprovision audit payload checks on temporary-user deprovision paths
  - added mirrored PATCH active triplet coverage (`active=false`, `true`, `false` deprovisions on last op) with strict deprovisioned audit payload assertions (`userId`, `username`, `role`)
  - added PATCH active quadruplet coverage (`active=true`, `false`, `true`, `false` deprovisions on last op) and explicit anti-leak assertions (temporary username lookup + session token must be absent after deprovision)
  - added mirrored keep-user quadruplet coverage (`active=false`, `true`, `false`, `true` keeps user/session on last op) and a consolidated anti-leak check for all temporary deprovisioned PATCH accounts/sessions
  - added 5-step PATCH active alternation coverage (`active=false`, `true`, `false`, `true`, `false` deprovisions on last op) with strict deprovisioned audit payload assertions and anti-leak consolidation for the new temporary account/session
  - added SCIM User resource metadata contract support in backend responses with deterministic `meta.location` (`/api/scim/v2/Users/:id`) and weak validator `meta.version`
  - added `ETag` header emission on single-resource SCIM User responses (`GET /Users/:idOrUserName`, `POST /Users`, `PUT /Users/:idOrUserName`, `PATCH /Users/:idOrUserName`) with test assertions for `ETag == meta.version`
  - updated `ServiceProviderConfig` to advertise SCIM `etag.supported=true`
- Added CTest target `backend_scim_routes_test` and CMake target `endoriumfort_backend_scim_routes_tests`.

### Vault Encryption (AES-256-GCM)

- Implemented at-rest encryption for resource credentials using **AES-256-GCM**.
- Added `crypto::aes256_encrypt()` and `crypto::aes256_decrypt()` helpers in `backend/src/crypto.h` with support for:
  - 256-bit encryption key sourced from `ENDORIUMFORT_VAULT_KEY` environment variable (hex-encoded 64 chars / 32 bytes)
  - unique IV (initialization vector) per credential, included in ciphertext format: `aes256:v1:iv:tag:ciphertext` (all hex)
  - backward-compatible plaintext fallback when key is not configured
  - seamless decryption of legacy plaintext credentials (key is optional)
- Modified `AppContext::load_resources_from_db()` to decrypt `httpPassword` and `sshPassword` on resource load.
- Modified `AppContext::insert_resource()` and `AppContext::update_resource_db()` to encrypt passwords before persistence.
- Added vault encryption test coverage in `backend/tests/utils_test.cc`.
- Updated README with encryption setup guide and behavior documentation.
- No database schema changes required; encryption is transparent at the application layer.

### Rate Limiting & Brute-Force Protection

- Implemented dual-track rate limiting to protect against brute-force attacks on authentication endpoints.
- Added **username-based rate limiting**: tracks failed attempts per username across a 5-minute sliding window (max 10 attempts).
- Added **IP-based rate limiting**: tracks failed attempts per source IP across a 5-minute sliding window (max 10 attempts), protecting against distributed attacks.
- Implemented **exponential backoff**:
  - 10 failed attempts: 30-second lockout
  - 20 failed attempts: 5-minute lockout
  - 30+ failed attempts: 30-minute lockout
- Added `AppContext::record_failed_login_attempt()` to increment failure counters and apply exponential backoff delays.
- Added `AppContext::is_login_blocked()` to check if an IP/user is currently in a temporary block period.
- Added `AppContext::clear_login_attempts()` to reset counters on successful login, enabling immediate re-use.
- Enhanced `RateLimitEntry` structure with `consecutive_failures`, `last_failure_time`, and `block_until` fields for tracking block state.
- Updated `AppContext::check_rate_limit()` to respect temporary block periods (exponential backoff).
- Added `get_client_ip()` utility in `backend/src/utils.h` to extract client IP from requests, respecting `X-Forwarded-For` header for reverse proxy scenarios.
- Updated `/api/auth/login` route to:
  - Extract client IP using `get_client_ip(request)`
  - Check both username and IP rate limits before authentication
  - Record failed attempts for both username and IP on password verification failure
  - Clear both counters on successful login
  - Emit detailed audit events with rate limit reason (`username_rate_limit` vs `ip_rate_limit`) and IP address
- Added comprehensive rate limiting test coverage in `backend/tests/scim_routes_test.cc`:
  - username-based rate limiting with 10 attempts threshold
  - IP-based rate limiting with cross-username attack scenarios
  - exponential backoff blocking during rate limit lockout
  - successful login clearing both username and IP attempt counters
- All rate limit events emitted to audit trail with type `auth.login.rate_limited` for security monitoring.

### CSP Headers & Security Hardening

- Strengthened global backend security middleware in `backend/src/security_middleware.h`.
- Expanded `Content-Security-Policy` with explicit hardening directives (`base-uri 'self'`, `object-src 'none'`, `frame-ancestors 'self'`, `form-action 'self'`, `worker-src 'self' blob:`).
- Added cross-origin isolation headers:
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin`
  - `X-Permitted-Cross-Domain-Policies: none`
- Hardened cache semantics with `Cache-Control: no-store, no-cache, must-revalidate, private`.
- Updated legacy XSS header handling to `X-XSS-Protection: 0` (modern browser-compatible behavior).
- Added conditional HSTS support:
  - emits `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` when requests are received as HTTPS via proxy headers
  - intentionally skips HSTS on localhost hosts for safer local development workflows
- Replaced SCIM hardening-header test stub with real assertions in `backend/tests/scim_routes_test.cc`.
- Added test coverage for HSTS behavior (enabled in HTTPS proxy mode, disabled on localhost).
- Updated README with a dedicated hardening section and marked roadmap item `CSP headers & security hardening` as complete.

### Anomaly Detection & Alerting

- Added correlated anomaly signal tracking in `AppContext` with rolling-window counters and cooldown-based deduplication:
  - `record_anomaly_signal(...)`
  - `should_emit_anomaly_signal(...)`
  - `clear_anomaly_signal(...)`
- Extended auth flow in `backend/src/routes.cc` to emit `behavior.anomaly.auth_failure_burst` when repeated login failures/rate-limited attempts cross configured thresholds (per username and per source IP).
- Extended security-alert flow to emit `behavior.anomaly.stale_session` for long-running active sessions before responding from `GET /api/security/alerts`.
- Added dedicated alert classification mapping:
  - auth failure burst -> `critical` (`Brute-Force Burst Detected`)
  - stale session -> `warning` (`Stale Active Session`)
- Added tunable environment variables for anomaly thresholds/cooldowns:
  - `ENDORIUMFORT_ALERT_AUTH_WINDOW_SECONDS`
  - `ENDORIUMFORT_ALERT_AUTH_FAILURE_THRESHOLD`
  - `ENDORIUMFORT_ALERT_AUTH_IP_THRESHOLD`
  - `ENDORIUMFORT_ALERT_AUTH_COOLDOWN_SECONDS`
  - `ENDORIUMFORT_ALERT_STALE_SESSION_SECONDS`
  - `ENDORIUMFORT_ALERT_STALE_SESSION_COOLDOWN_SECONDS`
- Added backend integration test file `backend/tests/security_alerts_test.cc` and CTest target `backend_security_alerts_test`.
- Updated README and marked roadmap item `Anomaly detection & alerting` as complete.

### Resource Tile UX Refresh

- Redesigned the access workspace resource tiles to improve readability and reduce truncation under dense metadata.
- Added a structured tile header (resource visual, name, protocol chip, endpoint, launch/connect mode badge).
- Reworked tile metadata rendering so access-policy and security tags wrap cleanly and remain fully readable on desktop and mobile.
- Updated dark-mode variants for the new tile chips/tags to preserve contrast and status semantics.

### Agent Tunnel UX (RDP/VNC)

- Frontend now routes `rdp` and `vnc` resources through the same agent deep-link tunnel flow as `agent` resources, avoiding SSH-terminal startup attempts for non-SSH protocols.
- Added protocol-aware agent modal guidance: browser auto-redirect remains for web-style usage, while RDP/VNC now show direct local endpoint instructions for native clients.
- Added deep-link `no-browser=1` support in the Go agent to keep the tunnel running without auto-opening a browser (useful for RDP/SSH/VNC workflows).
- Added unit test coverage for deep-link `no-browser` flag parsing in `agent/main_test.go`.

### Agent Distribution & Packaging

- Fixed Windows MSI CI/install script compatibility with WiX v7 OSMF enforcement by accepting EULA ID `wix7` in automation paths.
- Normalized WiX version parsing before installing `WixToolset.UI.wixext`, improving extension resolution when `wix --version` includes metadata.
- Added native packaging scripts for the agent:
  - Linux `.deb` / `.rpm` (`agent/packaging/linux/build-packages.sh`)
  - macOS `.pkg` (`agent/packaging/macos/build-pkg.sh`)
  - Windows `.msi` (`agent/packaging/windows/build-msi.ps1`)
- Added cross-platform packaging helper script `agent/packaging/build-installers.sh`.
- Extended GitHub release workflow `.github/workflows/release-agent.yml` to publish installer artifacts on tag pushes (`v*`) in the same pipeline as agent binaries.
- Fixed APT repository publishing to index both `amd64` and `all` package architectures, ensuring `endoriumfort-web-bastion` is installable via `apt`.
- Fixed APT package index `Filename` entries to use repository-relative paths (no `release/apt-repo/` prefix), preventing `404 Not Found` during `apt install`.
- Added optional installer signing hooks in release workflow:
  - macOS notarization/stapling when Apple Notary secrets are provided
  - Windows Authenticode signing when PFX secrets are provided
- Added dedicated CI workflow `.github/workflows/agent-installers-ci.yml` to build installers on each push/PR (`dev`, `master`) and publish them as workflow artifacts.

### Distributed Bastion Foundations

- Added **Relay Control Plane (v1)** backend routes for secure relay-node lifecycle and resource routing decisions.
- Added relay enrollment endpoint `POST /api/relays/enroll` guarded by `X-EndoriumFort-Relay-Secret`.
- Added one-time short-lived relay enrollment token flow:
  - admin issuance endpoint `POST /api/relays/enrollment-token`
  - relay enrollment support via `X-EndoriumFort-Relay-Enrollment-Token`
- Added relay certificate issuance and validation flow:
  - admin issuance endpoint `POST /api/relays/certificate`
  - relay enrollment/heartbeat now support certificate presentation via `X-EndoriumFort-Relay-Certificate`
  - relay cert can be bound to relay identity and expires automatically by TTL policy
- Added relay heartbeat endpoint `POST /api/relays/heartbeat` guarded by `X-EndoriumFort-Relay-Token` to maintain online/offline status.
- Added admin relay inventory endpoint `GET /api/relays` with relay health, capability, and metadata visibility.
- Added admin resource-binding endpoint `POST /api/relays/assign` to assign or clear one relay per resource.
- Added route-resolution endpoint `GET /api/relays/resolve/:resourceId` with automatic direct fallback when relay is missing or stale.
- Added relay in-memory control-plane state in `AppContext` (fleet map, resource bindings, token TTL, heartbeat stale window).
- Added runtime relay hardening via environment variables:
  - `ENDORIUMFORT_RELAY_ENROLL_SECRET`
  - `ENDORIUMFORT_RELAY_CERT_REQUIRED`
  - `ENDORIUMFORT_RELAY_CERT_TTL_SECONDS`
  - `ENDORIUMFORT_RELAY_ENROLL_TOKEN_TTL_SECONDS`
  - `ENDORIUMFORT_RELAY_TOKEN_TTL_SECONDS`
  - `ENDORIUMFORT_RELAY_HEARTBEAT_STALE_SECONDS`
- Added admin visibility endpoint `GET /api/relays/config` (configuration metadata only, secret excluded).
- Added **Admin Relay Fabric UI** in `frontend/src/App.jsx` for:
  - relay fleet visibility (status, metadata, managed resource count)
  - per-resource relay assignment controls with direct fallback option
  - online-only relay assignment toggle to reduce accidental selection of stale/offline relays
  - agent-first relay bootstrap section, with manual curl enrollment collapsed behind an advanced toggle
  - relay certificate generation and copy workflow for secure relay bootstrap
  - direct relay enrollment token generation with copy-ready bootstrap command
  - runtime relay configuration visibility (certificate policy, enrollment enabled, TTL, stale threshold)
- Added relay control-plane frontend API clients in `frontend/src/api.js` and dedicated styling in `frontend/src/styles.css`.
- Added session-card relay path hints (`direct route` vs `via relay`) with relay label/status visibility in the Sessions workspace.

### Session Operations UX

- Added **SSH Snippets Studio** in the live terminal panel (`frontend/src/App.jsx`).
- Introduced prebuilt operational snippets (health snapshot, network checks, disk pressure, top processes) with one-click inject/run actions.
- Added custom snippet creation and deletion with browser-local persistence for each operator workstation.
- Styled and made responsive the snippet workspace (`frontend/src/styles.css`) for desktop and mobile operators.
- Added **Access Playbooks** in the connection justification modal with per-resource save/apply/delete actions.
- Access Playbooks persist locally in the browser and prefill reason/ticket/purpose fields for faster compliant access flows.
- Added **Critical Session Watchlist** with pin/unpin controls directly on session cards.
- Added dedicated watchlist alert stream for watched session status transitions.
- Added watchlist panel in sessions workspace with compact monitored session view and mobile-responsive layout.
- Added **Audit CSV Export** for the currently filtered audit timeline directly from the audit panel.
- Added **Session SLO Insights** panel in Sessions workspace (completion rate, average closed-session duration, stale active sessions).

## v1.0.0 - 2026-03-10

### General Availability

- Declared EndoriumFort `v1.0.0` as the first stable GA release.
- Aligned root and component version files to `1.0.0` (`VERSION`, `backend/VERSION`, `frontend/VERSION`, `agent/VERSION`, `frontend/package.json`).
- Consolidated release readiness baseline after CI hardening, CodeQL fixes, keyless Cosign verification updates, and signed artifact pipeline stabilization.

## v0.5.29 - 2026-03-10

### Go Toolchain Security Baseline

- Upgraded Go toolchain baseline to `1.25.8` for the agent and CI pipelines to address standard-library vulnerabilities reported by `govulncheck` (`GO-2026-4601`, `GO-2026-4602`).
- Updated workflows using Go (`ci.yml`, `release-gate.yml`, `release-agent.yml`, `codeql.yml`) to use `actions/setup-go` with `1.25.8`.
- Updated `agent/go.mod` toolchain directive and README references to match the new minimum Go version.
- Reworked token generation in `backend/src/app_context.cc` to remove offset-based `snprintf` chaining and fix CodeQL alert `cpp/overflowing-snprintf`.
- Removed remaining `snprintf` formatting in backend (`crypto.h`, `totp.h`, `session_recording.cc`, `main.cc.bak`) to prevent additional `cpp/overflowing-snprintf` findings.

## v0.5.25 - 2026-03-10

### GitHub Actions Reliability

- Docker publish workflow now creates Cosign attestations with explicit `--type slsaprovenance`, matching the attestation verification gate.
- CodeQL upload category now uses a unique namespace (`/endoriumfort-codeql/...`) to avoid category collisions with other code-scanning workflows on the same commit.

## v0.5.24 - 2026-03-10

### Final CI/Container Compatibility Fixes

- Frontend unit test command is now Node 20 compatible in CI by using an explicit test file path (`node --test ./test/api.test.mjs`) instead of a shell-dependent glob.
- Docker image backend build now explicitly sets `-DBUILD_TESTING=OFF` to prevent test target resolution failures in container build contexts that only copy runtime sources.

## v0.5.22 - 2026-03-10

### CI/Release Stabilization

- CI backend build now compiles both `endoriumfort_backend` and `endoriumfort_backend_tests` before running `ctest`, avoiding missing-test executable failures in clean runners.
- Release agent Cosign blob verification now includes explicit keyless certificate identity/issuer constraints for checksums, binary signature, and SBOM verification.
- Docker publish workflow now degrades gracefully when Docker Hub secrets are absent:
  - Docker Hub login is conditional
  - Docker Hub tags/sign/attest/verify are conditional
  - GHCR publication, signing, and attestation remain enforced

## v0.5.21 - 2026-03-09

### Security UX: Live Notification Stream

- Added in-app **live security toast notifications** in the main console.
- New high-signal audit events now raise immediate user-facing alerts:
  - authentication anomalies (`auth.login.failure`, `auth.rate_limit`)
  - unjustified session openings (`session.create.unjustified`)
  - behavior anomaly signals (`behavior.anomaly.*`)
- Alerts include event type + relative timestamp, support manual dismiss, and auto-expire to reduce noise.
- Live toast delivery now includes **priority ordering + per-type throttling** to surface critical signals first and suppress repetitive noise.
- Added operator-selectable live-alert filter modes (`strict`, `normal`, `permissive`) with persisted preference.
- Added **severity-aware display caps** (e.g., warning and critical limits) to avoid UI flood while preserving high-priority visibility.
- Added automatic **incident escalation banner** when multiple critical signals are detected within a short rolling window.
- Added backend escalation audit endpoint and event:
  - `POST /api/security/incidents/escalate`
  - emits `security.incident.escalated` for end-to-end incident traceability
- Live escalation banner now correlates and surfaces suspicious session IDs with direct audit shortcuts.
- Correlated suspect sessions are now prioritized by a computed risk score.
- Added `Terminate active suspects` action (confirmation-gated, permission-aware) from incident escalation banner.
- Added incident-driven **Containment Mode** toggle (admin) with new backend APIs:
  - `GET /api/security/containment`
  - `POST /api/security/containment`
- While containment is enabled, session creation now requires `justification` server-side and emits `session.create.blocked.containment` when denied.
- Added active incident lifecycle APIs for explicit SOC case management:
  - `GET /api/security/incidents/active`
  - `POST /api/security/incidents/open`
  - `POST /api/security/incidents/close`
- Escalation banner now supports opening and closing incident cases and displays active case metadata.
- Added dedicated backend endpoint for incremental live alert retrieval:
  - `GET /api/security/alerts?sinceId=<id>`

### Bastion-Agent Hardening: One-Time Tunnel Tickets

- Removed token-in-URL tunnel authentication path for bastion-agent WebSocket connections.
- Added one-time short-lived ticket issuance endpoint for tunnel establishment:
  - `POST /api/tunnel/ticket`
- Tunnel WebSocket now requires `ticket` + `resource_id` and consumes the ticket on first use (anti-replay).
- Added new audit event `security.tunnel.ticket.issued` for tunnel ticket traceability.
- Updated Go bastion-agent flow to request a fresh tunnel ticket for each local connection before opening WebSocket.
- Tunnel ticket usage is now source-IP bound (issuance IP must match WebSocket handshake IP).
- Added split tunnel authenticator model:
  - ticket endpoint now returns `ticket` + `proof`
  - WebSocket tunnel handshake requires the one-time proof in `X-EndoriumFort-Tunnel-Proof`
- Tunnel ticket validation now binds to agent `User-Agent` for stronger replay resistance.
- Added cryptographic challenge-response validation for WebSocket tunnel handshake:
  - agent sends `X-EndoriumFort-Tunnel-Timestamp`, `X-EndoriumFort-Tunnel-Nonce`, `X-EndoriumFort-Tunnel-Signature`
  - backend verifies HMAC-SHA256 signature derived from one-time tunnel proof material
  - backend rejects stale signatures beyond strict skew window to reduce delayed replay risk
- Added server-issued tunnel challenge (`challenge`) to ticket response and mandatory `X-EndoriumFort-Tunnel-Challenge` echo at handshake time.
- Added backend nonce replay cache (ticket+nonce short TTL) to reject duplicate handshake nonce reuse attempts.
- Added tunnel signing key-ID agility model:
  - ticket response now includes `signingKeyId`
  - agent sends `X-EndoriumFort-Tunnel-Key-Id`
  - backend accepts only active key IDs (current + grace) to allow safe key rotation windows
- Added server-side cryptographic attestation layer:
  - ticket response now includes `serverAttestation`
  - agent sends `X-EndoriumFort-Tunnel-Attestation`
  - backend verifies attestation against rotating in-memory signing secrets (current + previous grace window)
  - attestation is included in the agent handshake signature payload for stronger binding
- Added per-user tunnel ticket issuance throttling with dedicated events:
  - `security.tunnel.ticket.rate_limited`
  - `security.tunnel.ticket.rejected`
- Agent now enforces strict transport policy by default (HTTPS/WSS), with explicit lab override only (`--allow-http` / `EF_ALLOW_INSECURE_HTTP=1`).
- Agent now supports multi-tunnel mode in a single process instance:
  - repeated `--tunnel <resource_id>:<local_port>` on `connect`
  - one Ctrl+C cleanly stops all active local tunnel listeners
- Added optional live tunnel management mode (`--manage`) on `connect`:
  - `add <resource_id>:<local_port>` to start a new tunnel at runtime
  - `remove <local_port>` to stop one tunnel without stopping others
  - `list` to display active tunnels
  - `stats` to display active tunnels with TX/RX counters and state
  - `quit` to stop all tunnels and exit cleanly
- Added tunnel health and telemetry in the agent runtime:
  - tunnel state lifecycle (`starting`, `healthy`, `degraded`, `down`, `stopped`)
  - per-tunnel counters for total/active connections and TX/RX bytes
- Added optional TUI mode (`--tui`) for live tunnel supervision from a single process.
- Added optional structured logging mode (`--log-json`) for machine-consumable agent logs.
- Added WebSocket connect resiliency with exponential backoff + jitter on tunnel connection establishment.
- Added token rotation assist on auth failures by refreshing token from `EF_TOKEN` or secure local token file.
- Hardened local secret handling: token file is now read only if permissions are strict (`600`), and interactive password input uses best-effort byte zeroization after use.

### Release Readiness Gates

- Added `Release Gate` workflow for PRs with blocking checks:
  - changelog/migration enforcement for runtime-impacting changes
  - backend build + tests
  - frontend unit tests + build
  - frontend Playwright login e2e smoke
  - agent tests + build
  - supply-chain checks (`npm audit`, `govulncheck`, SBOM generation)
  - `docker compose` smoke startup + health check
- Agent release workflow now signs release artifacts using Sigstore Cosign keyless signatures:
  - signed `checksums-sha256.txt`
  - signed `endoriumfort-agent-linux-amd64` sample binary attestation
- Docker publish workflow now signs pushed container images (Docker Hub + GHCR) with Cosign keyless signatures and performs in-pipeline signature verification.
- Docker publish workflow now emits and verifies Cosign keyless attestations (`verify-attestation`) for image provenance validation.
- Agent release workflow now also generates a CycloneDX SBOM and publishes it as signed release artifacts (`repository-sbom.cdx.json` + signature + certificate).
- Release Gate now publishes diagnostics artifacts systematically (backend test logs, frontend unit logs, e2e logs/reports, compose smoke logs) to speed up incident triage.
- Release Gate supply-chain checks now include keyless SBOM signature generation + verification before publishing artifacts.

## v0.5.20 - 2026-03-09

### Bastion Innovation: Session DNA + Purpose-Bound Access + Risk Preview

- Added backend **Session DNA** chain storage and APIs for tamper-evident per-session lineage:
  - `GET /api/sessions/:id/dna`
  - chain entries include `prev_hash`, `payload_hash`, `chain_hash`
  - verification result returned to detect integrity mismatches
- Added backend **risk preview** endpoint:
  - `POST /api/sessions/risk-preview`
  - computes score and effective risk level from resource profile and contextual inputs
- Added **purpose-bound policy** for high/critical-risk resources:
  - session creation now supports `purpose` and `purposeEvidence`
  - high/critical resources require `purpose` server-side
- Frontend integration:
  - access prompt now shows live risk preview and factors
  - access prompt captures purpose and optional evidence
  - sessions panel includes **Session DNA** modal viewer with integrity status

## v0.5.19 - 2026-03-09

### Admin UX: Granular Permission Management Panel

- Added a new **Granular Action Permissions** section in the Admin user-permission panel.
- Admins can now manage per-user permission overrides directly from the UI with `inherit`, `allow`, or `deny` for each action-level permission.
- Resource assignment and action-level permission management are now loaded together when selecting a user.
- Permission override updates now refresh effective permission state in-place after each change.

## v0.5.18 - 2026-03-09

### Security Model: Granular Permission Overrides

- Added a permission catalog for backend authorization checks (sessions/resources/users/audit/recordings/tunnel/proxy/SSH/RDP/ephemeral credentials).
- Added per-user permission overrides in SQLite:
  - table: `user_permission_overrides`
  - effects: `allow`, `deny`, `inherit` (delete override)
- Added new admin APIs:
  - `GET /api/users/:id/permissions`
  - `PUT /api/users/:id/permissions/:permission`
- Login response now includes effective permissions for the authenticated user.

### Backend Authorization Migration

- Migrated major backend route guards from role-only checks to permission checks.
- Updated SSH, RDP, tunnel, and proxy gates to rely on permission evaluation.
- Preserved role aliases and role baselines for compatibility, while enabling fine-grained per-user exceptions.

### Frontend Authorization Behavior

- Frontend capabilities now consume backend-provided `permissions` from login payload.
- Added compatibility fallback to role-based capabilities when no permissions are present.

### Validation

- Runtime smoke test verified with `admin/admin`:
  - login success
  - resource creation success
  - ephemeral lease issue success
  - ephemeral lease consume success

## v0.5.17 - 2026-03-09

### UX Refactor: Access-First User Console

- Removed command palette workflow from user console.
- Removed user-facing innovation-lab flow from primary navigation.
- User experience now centers on **single-page direct access**:
  - resources remain visible while operating
  - web resources open inline in an embedded proxy frame
  - SSH live console remains in-place (no route changes needed)
- User-facing platform stats removed from the regular console.
- Platform stats moved to the **Admin dashboard**.

### Bastion Innovation: Access Justification Trail

- Session creation now supports optional:
  - `justification`
  - `ticketId`
- These fields are attached to `session.create` audit payloads.
- New audit signal: `session.create.unjustified` is emitted when a session is opened without a reason.
- Admins can now enable a per-resource policy: `requireAccessJustification`.
- When enabled, operators must provide a reason in a connect popup before session start.
- Backend now enforces this policy server-side when `resourceId` is provided at session creation.

### Bastion Innovation: Dual Control, Adaptive Policy, and Guard Rails

- Added per-resource governance flags:
  - `requireDualApproval`
  - `enableCommandGuard`
  - `adaptiveAccessPolicy`
  - `riskLevel` (`low`, `medium`, `high`, `critical`)
- New dual-control API:
  - `GET /api/access-requests`
  - `POST /api/access-requests`
  - `POST /api/access-requests/:id/approve`
  - `POST /api/access-requests/:id/deny`
- Session creation now enforces approved `accessRequestId` when dual approval is enabled on the target resource.
- Adaptive policy now enforces `ticketId` on high/critical resources for non-admin operators.
- SSH command guard now blocks high-risk command patterns and emits `command_guard.block` audit events.
- Session close now updates user behavior baseline and emits `behavior.anomaly.command_spike` when command volume deviates strongly from historical averages.
- Recording closure now emits a lightweight `recording.watermark` audit marker.

### Files Updated

- `frontend/src/App.jsx`: user flow redesign, inline web access, admin stats placement, resource-level justification popup
- `backend/src/routes.cc`: session policy enforcement + access request routes + resource governance fields
- `backend/src/app_context.cc`, `backend/src/models.h`, `backend/src/utils.h`: resource policy persistence, access-request persistence, behavior telemetry
- `backend/src/ssh.cc`: command guard, runtime input counters, recording watermark audit event
- `README.md`: updated usage model and bastion feature set

## v0.5.16 - 2026-03-06

### UX Redesign: Mission Board + Command Palette (Option B)

- **Radical navigation change**:
  - removed tab/rail-style workspace navigation from the main console
  - introduced a **Mission Board** with large stage cards for context switching
  - each card exposes stage, mission intent, and keyboard shortcut (`Alt+1..5`)
- **Command Palette introduced**:
  - open with `Ctrl/Cmd+K`
  - fuzzy-search command list for workspace jumps and operational actions
  - direct commands for refresh, admin access, theme toggle, password flow, and logout
- **Keyboard-first flow**:
  - `Alt+1..5` quick workspace switching
  - `Escape` closes command palette

### Files Updated

- `frontend/src/App.jsx`: mission board navigation, command palette state/actions, keyboard shortcuts
- `frontend/src/styles.css`: mission board, command palette, responsive and dark-mode styling
- `README.md`: navigation and usage model updated

## v0.5.15 - 2026-03-06

### UX Redesign: Workflow-First Navigation

- **Navigation model replaced**: moved from flat tab strip to a **workflow rail** with staged workspaces:
  - Stage 1: Command Deck
  - Stage 2: Live Access
  - Stage 3: Investigation
  - Stage 4: Evidence Replay
  - Stage 5: Innovation Lab
- **Context panel added**: each workspace now exposes current mission context, objective hint, and immediate actions.
- **Action decluttering**: removed duplicated top-level quick jumps (audit/recordings) and consolidated key actions in the workspace brief.
- **Responsive behavior improved**: workflow rail adapts into compact grid/stack on tablet and mobile.

### Files Updated

- `frontend/src/App.jsx`: workflow rail state mapping, contextual brief, header action simplification
- `frontend/src/styles.css`: new workflow layout/components + responsive/dark-mode support
- `README.md`: usage flow and navigation documentation updated

## v0.5.14 - 2026-03-06

### Security Hardening: Auth Transport and WebSocket Hygiene

- **Auth cookie hardened at login/logout**:
  - `HttpOnly` session cookie for `endoriumfort_token`
  - `SameSite=Strict` by default
  - `Secure` automatically applied when request is HTTPS (via forwarded proto/origin/referer detection)
  - logout and password-change now explicitly clear the auth cookie
- **WebSocket token leakage reduced**:
  - frontend no longer sends auth token in WebSocket query strings for `/api/ws/ssh` and `/api/ws/shadow`
  - backend WebSocket auth now uses centralized header/cookie token extraction
- **Token extraction centralized**:
  - shared helpers introduced for bearer/cookie parsing, HTTPS detection, and auth-cookie creation/clearing
  - proxy/tunnel/RDP paths aligned to favor header/cookie auth over legacy query-token patterns

### Files Updated

- `backend/src/utils.h`: secure auth helpers (`extract_auth_token_from_request`, cookie parsing, cookie builders)
- `backend/src/routes.cc`: secure cookie set/clear + no-store cache directive on auth routes
- `backend/src/app_context.cc`: centralized auth token extraction usage
- `backend/src/ssh.cc`, `backend/src/tunnel.cc`, `backend/src/rdp.cc`: WebSocket auth extraction hardening
- `backend/src/http_proxy.cc`: auth-token extraction path tightened (header/cookie first)
- `frontend/src/App.jsx`: removed WS token query parameters for SSH and shadow sockets

## v0.5.13 - 2026-03-06

### Feature: RBAC Clarity and Console Orientation

- **RBAC clarity pass** with explicit role naming in UI:
  - `Platform Admin` (governance), `Session Operator` (operations), `Security Auditor` (traceability)
  - Added a dedicated **RBAC Blueprint** panel in the Admin Console with role descriptions and permission scope
- **Backend role alias compatibility**:
  - API now accepts and normalizes aliases such as `platform_admin`, `session_operator`, `security_auditor`
  - Existing role checks remain backward compatible through centralized normalization helpers
- **Console orientation improvement**:
  - Added a **Tab Compass** strip under the navbar to explain the objective of each workspace
  - Upgraded tab labels with action-oriented context (`Plan`, `Operate`, `Trace`, `Replay`, `Explore`)

### Fixes

- **Permission UX consistency**: session actions in the UI are now disabled when the current role cannot operate sessions
- **Role-aware filtering consistency**: audit and recordings visibility now rely on capability checks instead of scattered string comparisons

### Files Updated

- `backend/src/utils.h`: role normalization helpers and role-aware permission checks
- `backend/src/routes.cc`: role checks migrated to normalized helpers; user role persistence normalized
- `backend/src/http_proxy.cc`, `backend/src/tunnel.cc`, `backend/src/ssh.cc`, `backend/src/rdp.cc`: normalized role checks for access gates
- `frontend/src/App.jsx`: capability helpers, role labels, tab compass, RBAC blueprint panel, role-aware action gating
- `frontend/src/styles.css`: styles for enhanced tabs, tab compass, and RBAC cards
- `README.md`: documentation updates for role model and workspace orientation

## v0.5.12 - 2026-03-06

### Feature: Tabbed Console Navigation Redesign

- **Major UI refactor**: main console moved from toggled cards to a **persistent tabbed navbar** model
  - Tabs: `Overview`, `Sessions`, `Audit`, `Recordings`, `Innovation Lab`
  - Improved operator flow: no more hide/show card juggling while investigating incidents
- **Audit and recordings become first-class workspaces** with dedicated tabs and auto-refresh on tab entry
- **Cross-tab actions**: session actions can jump directly to audit/recordings context

### Feature: Innovation Lab

- **Smart Launcher**: unified search to find and connect resources by name/target/protocol
- **Resource Favorites**: pin preferred resources with local persistence (`localStorage`)
- **Exposure Analytics**: protocol distribution + runtime risk index based on resources and active sessions

### Frontend Changes

- `frontend/src/App.jsx`: added tab state machine, tab-aware data loading, innovation modules, and refactored main rendering flow
- `frontend/src/styles.css`: added navbar/tab UI styles, innovation panel styles, and responsive/dark mode variants

## v0.5.11 - 2026-03-06

### Feature: Security Operations Dashboard Enhancements

- **New: Security Center panel** on the main console with live posture cards:
  - Login failures in the last 30 minutes
  - Long-running active sessions detection
  - Admin changes over 24h (resource/user governance activity)
  - MFA posture visibility (enabled/disabled)
- **New: Background security feed polling** (admin/auditor) from audit logs every 20s for near-real-time anomaly hints
- **New: Quick Refresh action** in top navigation to synchronize sessions, resources, stats, users (admin), and audit feed in one click
- **New: Recent Sessions panel** with last opened sessions, relative timestamps, and direct intervention actions (Terminate/Audit)
- **Responsive + dark mode support** added for all new dashboard panels

### Frontend Changes

- `frontend/src/App.jsx`: Added security feed state, polling logic, quick refresh workflow, derived security signals, and new dashboard sections
- `frontend/src/styles.css`: Added styles for Security Center and Recent Sessions, plus responsive and dark-theme variants

## v0.5.0 - 2025-07-17

### Feature: Docker & Production Deployment

- **Docker multi-stage build**: 3-stage Dockerfile (C++ backend build → React frontend build → production image with nginx)
- **docker-compose.yml**: Single-service deployment with configurable env vars (`EF_PORT`, `TZ`, `DOCKER_IMAGE`, `DOCKER_TAG`), persistent volumes (`ef-data`, `ef-recordings`)
- **Docker Hub CI/CD**: GitHub Actions workflow (`docker-publish.yml`) auto-builds and pushes on tag `v*` to Docker Hub (`nergyr/endoriumfort`) and GHCR, with GHA build cache
- **Production deployment script**: `deploy-prod.sh` with systemd service, Nginx reverse proxy, TLS support (Let's Encrypt / self-signed), multi-distro (apt/dnf/yum)
- **Agent release workflow**: GitHub Actions (`release-agent.yml`) cross-compiles Go agent for 5 targets on tag push, creates GitHub Release with checksums
- **Build tag safety**: Tags are no longer force-overwritten; build scripts check existence before creating

### New Files

- `Dockerfile` — Multi-stage production build
- `docker/entrypoint.sh` — Container entrypoint (backend + nginx, health check, graceful shutdown)
- `docker/nginx.conf` — Nginx reverse proxy config (API, WebSocket, web proxy, SPA fallback)
- `docker-compose.yml` — Docker Compose service definition
- `.dockerignore` — Build context exclusions
- `.github/workflows/docker-publish.yml` — Docker Hub & GHCR publishing workflow
- `.github/workflows/release-agent.yml` — Agent release workflow
- `deploy-prod.sh` — Production deployment script (Linux)

### UI Changes

- **Logo integration**: Full blue logo on login page, icon dark logo in headers and as favicon
- **Brand identity**: `.brand-logo` with hover animation, dark mode inversion

## v0.4.0 - 2025-07-17

### Security: Comprehensive Security Hardening

- **Security headers middleware**: X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy, Cache-Control, Permissions-Policy applied on every response via Crow middleware
- **Rate limiting**: Sliding window (10 attempts / 5 min) on login endpoint with 429 response and audit event
- **CSPRNG token generation**: `/dev/urandom` 256-bit tokens with `eft_` prefix (replaces mt19937_64)
- **SSRF protection**: Blocks loopback, link-local, metadata IPs on resource creation/update
- **RBAC enforcement**: Sessions (admin/auditor/operator), Stats (admin/auditor), Web resources filtered by permissions
- **Input validation**: Protocol whitelist (ssh/rdp/vnc/http/https/agent), length limits (name 255, target 255, description 1024), imageUrl validation
- **Token rotation**: All user tokens invalidated on password change
- **JSON injection fix**: `json_escape()` applied to all audit log dynamic fields
- **DNS resolution**: Thread-safe `getaddrinfo()` replaces `gethostbyname()` in proxy and tunnel
- **Token leak prevention**: Tokens masked in logs (first 8 chars + `...`), removed from proxy URL responses
- **Default admin hardening**: Password changed from "admin" to "Admin123" with security warning log
- **Frontend security**: Relative proxy URLs (no token in URL), iframe sandbox `allow-top-navigation-by-user-activation`
- **Agent security**: `EF_TOKEN`/`EF_PASSWORD` env vars, token file `~/.endoriumfort_token` (0600), TLS warning, masked token output

### New Files

- `SECURITY.md`: Full security policy with vulnerability table, RBAC matrix, deployment recommendations
- `security_middleware.h`: Crow middleware struct + `CrowApp` type alias

### Backend Changes

- `main.cc`: Uses `CrowApp` (middleware-enabled) instead of `crow::SimpleApp`
- `app_context.h`: `RateLimitEntry`, rate limit fields, `invalidate_user_tokens()`, `check_rate_limit()`, `is_safe_target()`
- `app_context.cc`: CSPRNG `generate_token()`, rate limiter, SSRF checker, token invalidation
- `routes.cc`: Rate limiting, RBAC checks, input validation, protocol whitelist, SSRF guards
- `http_proxy.cc`: `getaddrinfo()`, JSON escaping, permission filtering, token removed from response
- `tunnel.cc`: `getaddrinfo()`, token masking, JSON escaping
- `ssh.cc`: Token masking in logs

### Frontend Changes

- `WebProxyViewer.jsx`: Relative URLs, hardened iframe sandbox

### Agent Changes

- `main.go`: `warnIfInsecure()`, `EF_TOKEN`/`EF_PASSWORD` env vars, token file storage, masked output

## v0.3.0 - 2026-02-28

### Feature: Credential Vault (Coffre-fort d'identifiants)

- **New: SSH credential storage** on resources (`sshUsername`, `sshPassword`)
  - Credentials stored in SQLite, password never exposed in standard API responses
  - Dedicated `GET /api/resources/<id>/credentials` endpoint with audit logging
  - Only admin and auditor roles can retrieve stored credentials
- **Auto-injection**: SSH connections auto-fill username/password from vault when available
  - `hasCredentials` boolean in resource API for UI indication
  - Resource tiles show 🔐 vault pill when credentials are stored
- **Admin form**: SSH Username & Password fields in resource creation/edit (SSH protocol)

### Feature: Dashboard Statistics

- **New: `GET /api/stats` endpoint** — Aggregated metrics refreshed every 15 seconds
  - Active sessions, total sessions, resource count (by protocol)
  - User count, recording count, active token count
- **Frontend: Stats grid** — 6 KPI cards with icons and gradient accents
  - Animated hover effects, dark mode variants
  - Real-time polling with 15-second interval

### Feature: Animated Asciinema Player

- **New: xterm.js-based session replay** replaces static text dump
  - Parses .cast files and replays events with real timing (capped at 2s per delay)
  - Play / Pause / Close controls
  - Full terminal emulation during playback

### Feature: Audit Search & Filters

- **Text search**: Filter audit events by keyword across all fields
- **Type filter**: Dropdown to filter by event type (auth.login, session.open, etc.)
- Filters combine for precise audit investigation

### Feature: Session Shadowing (Live Observation)

- **New: WebSocket `/api/ws/shadow`** for real-time read-only session observation
  - Authentication required (Bearer token via query param)
  - Restricted to admin and auditor roles
  - Audit event `session.shadow` logged on each shadow connection
- **Backend broadcast**: SSH reader thread forwards output to all shadow watchers
  - Thread-safe with dedicated mutex on `shadow_connections` map
  - Automatic cleanup on disconnect
- **Frontend: Shadow panel** with dedicated xterm.js terminal
  - "SHADOW MODE" badge with amber accent theme
  - 👁 Shadow button on active session cards (admin/auditor only)
  - Connection status indicator (connecting/live/closed/error)
  - Fully read-only — input is silently discarded

### Backend Changes

- `models.h`: Added `sshUsername`, `sshPassword` to `Resource` struct
- `app_context.h/cc`: Shadow connections map, DB migration for SSH credential columns
- `routes.cc`: Stats routes, credential retrieval endpoint, SSH cred handling in resource CRUD
- `ssh.cc`: Shadow broadcast in reader thread, `/api/ws/shadow` WebSocket route
- `utils.h`: `resource_to_json()` includes `sshUsername`, `hasCredentials`

### Frontend Changes

- `api.js`: `fetchStats()`, `fetchResourceCredentials()` functions
- `App.jsx`: Stats dashboard, animated player, audit filters, shadow panel, vault UI
- `styles.css`: Stats grid, shadow panel styles, shadow button accent

## v0.2.0 - 2026-02-27

### Security: Password Hashing (SHA-256 + salt)

- **New: All passwords are now hashed** using iterated SHA-256 with random 128-bit salt (10000 iterations)
  - Format: `sha256:10000:<salt>:<hash>` — no external crypto library needed
  - Legacy plaintext passwords are auto-migrated on first login
  - New `crypto.h` header with SHA-256, salt generation, hash/verify functions
- **User creation and update** now hash passwords before storage
- **Admin password update** hashes the new password

### Security: Token Expiration & Server-Side Logout

- **Tokens now expire after 1 hour** (configurable `token_ttl_seconds`)
  - `expiresAt` field returned at login, checked on every API call
  - Expired tokens are automatically pruned on login
  - Frontend auto-logout timer triggers when token expires
- **New: Server-side logout endpoint** `POST /api/auth/logout`
  - Invalidates the token server-side (removes from auth_sessions map)
  - Frontend calls server logout before clearing localStorage
  - Audit event `auth.logout` recorded

### Security: Login Audit Trail

- **Login success** creates audit event `auth.login.success` with userId and username
- **Login failure** creates audit event `auth.login.failure` with reason and attempted username
- **2FA failure** creates audit event `auth.login.2fa_failure`
- **Logout** creates audit event `auth.logout`
- **Password change** creates audit event `user.password.change`

### Security: Password Policy Validation

- **Minimum 8 characters**, at least 1 uppercase, 1 lowercase, 1 digit
- Applied on: user creation, user update, password change
- Clear error messages returned to frontend

### Feature: Change Password

- **New: `POST /api/auth/change-password`** endpoint
  - Requires current password verification
  - Validates new password against policy
  - Hashes and stores the new password
  - Audit trail recorded
- **Frontend: "Change password" button** in main console navigation
  - Modal dialog with current/new/confirm password fields
  - Real-time validation feedback

### Feature: Dark Mode

- **Dark mode toggle** (🌙/☀️) on login page, main console, and admin console
- Persisted in localStorage across sessions
- Complete dark theme with Endorium-branded color palette
  - Dark surfaces (#0f172a, #1e293b), muted text (#94a3b8)
  - Adapted pills, buttons, inputs, tables, panels, modals
  - Resource tiles, session cards, audit/recording panels styled

## v0.1.0 - 2026-02-27

### Feature: Two-Factor Authentication (TOTP/2FA)

- **New: TOTP 2FA support** with built-in SHA1/HMAC-SHA1 implementation (zero external crypto dependency)
  - `/api/auth/setup-2fa` generates a TOTP secret and otpauth:// URI for QR code scanning
  - `/api/auth/verify-2fa` verifies the code and enables 2FA
  - `/api/auth/disable-2fa` disables 2FA (requires current TOTP code)
  - `/api/auth/2fa-status` returns current 2FA status
  - Login flow updated: returns `{"status":"2fa_required"}` when code is needed
  - Compatible with Google Authenticator, Authy, and all RFC 6238 TOTP apps
- **Frontend: 2FA management panel** in Admin console
  - QR code generation via API for easy authenticator setup
  - Code verification flow with 6-digit input
  - Enable/disable toggle with security confirmation
  - Login page shows TOTP input when 2FA is required
- **Database**: New `totp_enabled` and `totp_secret` columns on users table (auto-migrated)

### Feature: SSH Session Recording (Asciinema .cast format)

- **New: Automatic SSH session recording** in Asciinema v2 (.cast) format
  - All SSH sessions are automatically recorded to `recordings/` directory
  - Output events (terminal display) and input events (keystrokes) are timestamped
  - Recordings stored in `.cast` format compatible with `asciinema play` CLI tool
  - Metadata includes session ID, terminal dimensions, timestamps
- **New: Recording management API**
  - `GET /api/recordings` lists all recordings (filterable by sessionId)
  - `GET /api/recordings/<id>` returns recording metadata
  - `GET /api/recordings/<id>/cast` downloads the .cast file for replay
  - Access restricted to auditor and admin roles
- **Database**: New `session_recordings` table with metadata (duration, file size, timestamps)
- **Frontend: Recordings panel** in main console
  - List all recordings with session info, duration, and file size
  - Text-based replay viewer for .cast files
  - Per-session recording filter via session cards
  - "Recordings" button in navigation bar (auditor/admin only)

### Feature: RDP Proxy Framework (FreeRDP stub)

- **New: RDP WebSocket endpoint** `/api/ws/rdp` with authentication
  - Framework ready for FreeRDP integration
  - WebSocket-based protocol designed for bitmap streaming and input forwarding
  - Graceful 501 fallback when FreeRDP is not available at build time
  - CMake detection for FreeRDP (optional dependency)
- **New source files**: `rdp.h`, `rdp.cc`

### Backend Architecture

- Added `totp.h` — Self-contained TOTP (RFC 6238) with SHA1, HMAC-SHA1, Base32
- Added `session_recording.h/cc` — Asciinema v2 recorder
- Added `rdp.h/cc` — RDP proxy framework
- Updated `models.h` — New `SessionRecording` struct, `UserAccount` TOTP fields, `SshConnection` recorder
- Updated `app_context.h/cc` — Recording CRUD, TOTP update, recordings directory management
- Updated `ssh.cc` — Integrated session recording in SSH reader/writer
- Updated `routes.cc` — TOTP routes, recording routes, 2FA login flow
- Updated `CMakeLists.txt` — Added new source files

## v0.0.120 - 2026-02-27

### Agent v0.3.0 - Mot de passe masqué

- **Fix: Saisie du mot de passe masquée** dans l'agent interactif
  - Utilisation de `golang.org/x/term` pour désactiver l'écho terminal
  - Le mot de passe n'est plus visible lors de la saisie
  - Fallback automatique pour les entrées non-interactives (pipes, tests)

### Frontend - Corrections CSS majeures

- **Fix: Débordements de contenu** sur tous les composants
  - Ajout de `overflow: hidden` et `min-width: 0` sur les panels, cards, tiles
  - `text-overflow: ellipsis` sur les titres et infos de ressources
  - Correction des grids admin/main/hero avec `minmax(0, ...)` au lieu de tailles fixes
  - Inputs et labels contraints à 100% de largeur max
  - Resource rows avec alignement et overflow corrects
- **Fix: Responsive mobile/tablette**
  - Media queries améliorées pour écrans < 720px
  - Grids en colonnes simples sur mobile (resources, sessions, KPIs, formulaires)
  - Taille de police et padding adaptés aux petits écrans
  - `overflow-x: hidden` global pour éviter le scroll horizontal
- **Fix: WebProxy header** avec `flex-wrap` et texte tronqué

## v0.0.111 - 2025-02-27

### Architecture: Agent-Based TCP Tunnel (Systancia-style)

- **New: WebSocket TCP tunnel endpoint** (`/ws/tunnel`)
  - Backend accepts authenticated WebSocket connections and creates transparent TCP tunnels to target resources
  - Binary data forwarded bidirectionally: Agent ↔ WebSocket ↔ Target TCP
  - Authentication via `token` query parameter with resource permission checks
  - Socket timeouts: 30s send, 60s recv with EAGAIN handling for idle connections
  - Proper cleanup: upstream socket shutdown on WebSocket close, reader thread join
  - Audit events: `tunnel.open` and `tunnel.close` logged with resource and user info

- **New: EndoriumFortAgent** (Go CLI tool)
  - `login` command: authenticate with backend, obtain session token
  - `list` command: list available resources with permissions
  - `connect` command: open local TCP listener (127.0.0.1:port) and tunnel to remote resource
  - Each browser TCP connection maps to a separate WebSocket for clean multiplexing
  - Uses gorilla/websocket for reliable binary WebSocket communication
  - Cross-platform: single Go binary for Linux, Windows, macOS

- **Updated build scripts**
  - `build-all.sh` and `build-all.ps1` now include agent compilation
  - Agent build is optional (skipped if Go not available)

### Why this change

The reverse HTTP proxy approach (v0.0.56–v0.0.108) suffered from inherent limitations:

- URL/cookie/header rewriting conflicts with complex web apps (phpMyAdmin, etc.)
- AJAX responses returning HTML instead of JSON due to X-Requested-With issues
- Socket blocking and Host header mismatches
- Base tag injection regressions

The agent-based tunnel eliminates all these issues: the browser connects to 127.0.0.1 and sees the app natively, with zero rewriting needed.

## v0.0.72 - 2026-02-26

### Web Proxy: fix 401 on phpMyAdmin static assets

- **Fixed chained `401 Unauthorized` on proxied CSS/JS/images** (phpMyAdmin, similar apps)
  - Added proxy auth fallback from `Referer` query token (`?token=...`) for iframe subresource requests.
  - This covers cases where upstream app cookies and bastion auth cookie cannot coexist in a single header map implementation.
  - Result: initial page and dependent assets now load correctly through `/proxy/<id>`.

- **Fixed `POST /proxy/<id>/index.php?route=/` returning `400 Bad Request` after login submit**
  - Cause: client `Content-Length` (and related hop-by-hop headers) could be forwarded, then a second `Content-Length` was generated by proxy.
  - Fix: forwarding now filters `content-length` and `expect` (case-insensitive), while preserving valid entity headers.
  - Result: phpMyAdmin login form submission now passes through proxy correctly.

- **Fixed login loop caused by query parameter collision with app token semantics**
  - Cause: bastion auth used `token=...` in proxied redirect URLs, conflicting with applications (notably phpMyAdmin) that also use `token` for CSRF/session flow.
  - Fix: bastion now uses `ef_token=...` for redirect propagation and strips auth query params (`token`, `ef_token`) before forwarding requests to the target application.
  - Result: target app query space is preserved and login flow no longer gets polluted by bastion auth parameters.

- **Hardened auth fallback to avoid CSRF-token confusion**
  - Cause: Referer fallback could interpret an application `token` query value as a bastion token when cookies were missing.
  - Fix: Referer fallback now accepts `ef_token` first, and only accepts legacy `token` when it matches bastion token format (`tok-*`).
  - Result: phpMyAdmin `token` parameters are no longer misread as EndoriumFort auth tokens.

- **Fixed phpMyAdmin error: `Failed to set session cookie` on HTTP localhost access**
  - Cause: upstream cookie attributes were not adapted to proxied local HTTP context.
  - Fix: proxy now rewrites upstream `Set-Cookie` for web resources by removing `Secure` and forcing `Path=/proxy/<id>/`.
  - Result: browser accepts session cookies and phpMyAdmin login flow can persist session state through the bastion.

### Technical note

- Crow response headers in current setup do not preserve multiple `Set-Cookie` values under the same key in a straightforward way.
- Bastion now authenticates subresources reliably without depending only on cookie persistence.

## v0.0.67 - 2026-02-26

### Web Proxy: phpMyAdmin / iframe compatibility fixes

- **Fixed iframe blocking for proxied web apps**
  - Proxy now strips upstream `X-Frame-Options` and `Content-Security-Policy` headers that prevent embedding in the bastion iframe.
  - Resolves errors like: `Refused to display ... in a frame because it set 'X-Frame-Options' to 'deny'`.

- **Fixed binary/garbled output when opening via bastion**
  - Proxy now forces `Accept-Encoding: identity` upstream and no longer forwards client `Accept-Encoding`.
  - Prevents compressed payloads from being returned without proper decoding, which caused unreadable characters.

- **Improved proxy cookie behavior on local HTTP dev setup**
  - Removed `Secure` flag from `endoriumfort_token` cookie for the `/proxy/X/` path in HTTP local runs.
  - Allows browser to persist/send cookie correctly on `http://localhost:8080` during development.

## v0.0.61+ - 2026-02-16

### Critical Bug Fix: POST 400 Bad Request Response Handling

- **Fixed critical bug causing HTTP 400 on POST requests through proxy**
  - Issue: POST requests were returning `HTTP 400 Bad Request` instead of proper OpenWRT responses
  - Root cause: Orphaned code at end of `http_proxy_request()` was unconditionally overwriting response body with empty dechunked string
  - Solution: Removed duplicate response body assignment and properly scoped Content-Length update inside dechunk success block
  - Impact: POST requests now return correct HTTP status codes (403, 401, etc.) instead of generic 400
  - Both GET and POST now work identically through the proxy

- **Improved chunked encoding response handling**
  - Added dechunk_success flag to track dechunking status
  - Better error handling with try/catch for hex parsing
  - Only applies dechunked output if both succeeded AND produced non-empty content
  - Maintains fallback to original body if dechunking fails
  - Properly updates Content-Length header after dechunking

- **Fixed JSON URL rewriting for escaped paths** (v0.0.60)
  - Detects and rewrites escaped forward slashes in JavaScript/JSON: `\"\/path`
  - Converts to: `\"\/proxy\/X\/path` for proper proxy routing
  - Prevents double-proxification while maintaining full URL rewriting

## v0.0.56 - 2026-02-15

### Web Proxy Cookie-Based Authentication & HTML Path Rewriting

- **Implemented cookie-based authentication for web proxy** to eliminate token injection in every URL
  - Tokens now stored in `endoriumfort_token` cookie automatically sent with all requests
  - Cookie path set to `/proxy/X/` for per-resource isolation
  - Token extraction fallback chain: Authorization Bearer → query param → Cookie header
  - `Set-Cookie` header returned in responses to establish authentication state

- **Fixed HTML path rewriting for static resources**
  - Backend now properly converts absolute paths (`href="/path"`, `src="/path"`) to proxified paths (`/proxy/X/path`)
  - Base tag injection: `<base href="http://localhost:8080/proxy/X/">` enables relative URL resolution
  - Handles 7 URL token patterns: `href="/`, `src="/`, `action="/`, `url(/`
  - Skips already-proxified URLs and external absolute URLs

- **Frontend iframe optimization**
  - Changed iframe source from relative path to absolute backend URL (`http://localhost:8080/proxy/X?token=...`)
  - Ensures iframe properly loads from backend instead of frontend dev server
  - Token initially specified in URL, then cookie preserves auth for subsequent requests

- **Redirect token preservation**
  - Server-side redirects now append token to Location URLs
  - Ensures `Set-Cookie` is sent before redirect is followed
  - Prevents 401 errors on redirect chain processing

- **Testing**
  - Created comprehensive test suite validating all fixes
  - 8 test cases covering: backend availability, auth, resources, proxy with cookies, path rewriting, base tag, redirects, static URL rewriting
  - All tests passing (v0.0.56)

## v0.0.30 - 2026-02-15

- Ajout de `allow-modals` au sandbox de l'iframe pour autoriser les popups d'authentification HTTP
- Ajout d'un bouton "↗ Nouvel onglet" pour ouvrir les ressources web hors iframe (contourne les restrictions sandbox)
- Solution pour les interfaces nécessitant une authentification HTTP Basic interactive

## v0.0.27 - 2026-02-15

- Proxy transmet maintenant le header Authorization du navigateur vers le serveur cible
- Permet l'authentification HTTP Basic manuelle via popup du navigateur
- Les credentials peuvent être entrés soit :
  - Pré-configurés dans la ressource (httpUsername/httpPassword)
  - Manuellement via le popup du navigateur (nouveau)
- Le proxy distingue intelligemment entre le token Bearer EndoriumFort et l'auth Basic de l'utilisateur

## v0.0.24 - 2026-02-15

- Added HTTP Basic Authentication support for web proxy resources
- Resources can now have optional `httpUsername` and `httpPassword` fields
- Frontend form conditionally shows auth fields for HTTP/HTTPS resources
- Proxy automatically adds `Authorization: Basic` header when credentials are configured
- Fixed 401 Unauthorized errors when accessing web interfaces that require authentication (e.g., LuCI)

## 2026-02-13

- Major UI refresh for the WebBastion dashboard with session management, access control, audit timeline, alerts, integrations, and personalization panels.
- Visual theme refresh to align with bastion console look-and-feel.
- Simplified UI to core session management and live SSH console, aligned to Endorium colors.
- Added login screen, admin console, and resource tiles for Systancia-style access flows.
- Added admin-managed users with default admin/admin login and resource thumbnails.
- Added a Web SSH console MVP using libssh2 with websocket streaming, plus session port support and SQLite persistence updates.
