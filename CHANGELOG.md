# Changelog

Versions are `MAJOR.MINOR`; the minor number runs 0–9 and then rolls over
(1.9 → 2.0). Every release is tagged `vMAJOR.MINOR`.

## 5.3

- **Copy and Paste buttons in the site guide.** The VPN address to set in UniFi has a *Copy*
  button, and the API key, public key and internet address boxes have *Paste*. Both leave out
  stray spaces, which made UniFi say "Please enter a valid IPv4 address".
- The guide says what to do about IPv6 on the UniFi VPN server: nothing, CatFlap doesn't use
  it.

## 5.2

- **UniFi VPN server steps are in the order UniFi needs.** Set the subnet under *Advanced →
  Manual* first, because UniFi locks it once a client is added; then *Add Client*, *Save*,
  and download the file (the button and QR code only appear after saving). The guide also
  explains how to change the subnet when a client already exists.
- When the server already exists, the guide suggests a free VPN range to check it against
  before you download a file.

## 5.1

- **Add another UniFi site without a new API key.** One unifi.ui.com key covers every
  console in its site group (Fabric). *Add a site → UniFi* and *Add a gateway* now offer the
  keys CatFlap already saved, and the console list marks the ones already added and selects
  the first new one. On the command line: `catflap gateway add … --cloud --key-from GATEWAY`
  and `catflap gateway consoles --key-from GATEWAY`.
- **Change API key…** offers to update every gateway that shares the key.
- The steps for finding **API Keys** on unifi.ui.com match its current menus: site group →
  Sites → Settings → API Keys.
- Fixed: `catflap gateway add NAME --cloud` for a console already added under another name
  renamed that gateway, which cut its sites off from it. It now keeps its name.

## 5.0

- **AdGuard "Failed to start… No certificate" is fixed by CatFlap.** With HTTPS filtering
  on, AdGuard won't start without its certificate. When `adguard-cli start` says so,
  CatFlap runs `adguard-cli cert` straight away (your password in a window), starts
  AdGuard, and adds the new certificate to every browser that doesn't trust it (Chrome
  included), so sites don't show "Your connection is not private". If the password can't
  be asked for in a window, the warning's button runs it in a terminal. *Run AdGuard's
  certificate setup* in both AdGuard checks does the same.
- **Browser certificate checks compare the certificate itself**, not its name: after a new
  AdGuard certificate, an old one under the same name no longer counts as trusted, and
  adding the new one replaces it.

## 4.9

- **Fixed: clicking CatFlap's AdGuard notifications did nothing.** On Linux, KDE and
  GNOME often don't tell Qt apps (least of all Flatpaks) that a notification was clicked.
  Notifications that need you to act now have a real button (sent over D-Bus, and CatFlap
  listens for it), and the same action stays in the tray menu, under AdGuard, with a ⚠,
  until AdGuard is running again.
- **AdGuard's boot service is installed without asking first.** When AdGuard won't start
  and its boot service is missing, or CatFlap notices the service is missing while AdGuard
  is on, CatFlap installs it straight away; you only type your password in the window that
  appears (once).

## 4.8

- **AdGuard starts with the computer, set up in one click.** The fix for AdGuard not
  running after a reboot is AdGuard's own boot service; CatFlap now installs it for you
  (`adguard-cli install-service`, with one password prompt in a window, or a terminal if
  there's no way to ask in a window), checks it's installed, and starts AdGuard. It's
  offered:
  - once, as a notification, when AdGuard is on but its boot service is missing;
  - by clicking the "AdGuard isn't running" warning;
  - as *Starts with the computer* in *Why am I still seeing ads?* (Fix all includes it);
  - from *AdGuard menu → Start AdGuard when the computer starts…*, which no longer needs a
    terminal.

## 4.7

- **"AdGuard is off… The AdGuard proxy server is not running" after a fresh boot: clearer,
  and less eager.** `adguard-cli start` often exits "successfully" when it fails, and
  CatFlap showed AdGuard's status instead of what `start` said. Now:
  - CatFlap keeps trying every minute for 5 minutes before warning (AdGuard can take a
    while to come up at boot), and waits 30 seconds for each start instead of 15;
  - the warning quotes what `adguard-cli start` printed, and every failed try is written to
    CatFlap's log (included in *Copy diagnostics*);
  - if AdGuard needs your password to start (automatic mode needs root), it says so at
    once, and if AdGuard's boot service isn't installed it points to *Start AdGuard when
    the computer starts…*, which is what makes AdGuard start by itself after a reboot;
  - the warning is titled "AdGuard isn't running" (it hadn't stopped, it hadn't started).

## 4.6

- **Fixed: "refused the API key" warnings at start-up for sites you weren't connected to.**
  CatFlap tested each gateway's API key 90 seconds after starting; away from the site,
  whatever answered at the gateway's address could refuse the request, which said nothing
  about the key. The live test now only runs for gateways whose site is connected (and 30
  seconds after you connect one). Expiry-date warnings (from the date you entered) are
  unchanged, and `catflap gateway check-keys` still tests every gateway.

## 4.5

- **Fixed: Chrome still showed "Your connection is not private" while both AdGuard checks
  said everything was fine.** Newer Chrome doesn't create its certificate list
  (`~/.pki/nssdb`) until it needs one, so CatFlap didn't see Chrome at all and had nowhere
  to add AdGuard's certificate. CatFlap now finds Chrome, Chromium, Brave, Edge, Vivaldi and
  Opera from their profile folders (native and Flatpak), reports them as not trusting
  AdGuard, and *Add* creates the list and adds the certificate. Restart the browser
  afterwards (close every window).

## 4.4

- **Fixed: "Your connection is not private" (NET::ERR_CERT_AUTHORITY_INVALID) on every site
  in Chrome after "Why am I still seeing ads?" → Fix all.** Fix all switched AdGuard to
  automatic mode with HTTPS filtering, and CatFlap believed Chrome trusted AdGuard's
  certificate because Fedora's system store did. Chrome-family browsers don't use the
  system store for this; they only trust certificates added to their own list
  (`~/.pki/nssdb`). Now:
  - the ads check has a first row, *Browsers trust AdGuard's certificate*, naming each
    browser that doesn't; its fix (and Fix all) adds the certificate to them;
  - CatFlap won't switch on automatic mode or HTTPS filtering while a browser doesn't trust
    the certificate, and says why;
  - *Check HTTPS filtering* no longer marks Chrome as fine just because the system trusts
    AdGuard.

  If you're seeing this now: open *Why am I still seeing ads?…* and click *Add it to these
  browsers* (needs `nss-tools`), then close every Chrome window and open it again.

## 4.3

- **AdGuard stays on.** CatFlap now starts AdGuard again whenever it stops without you
  turning it off or pausing it in CatFlap: after an update, a crash, or another program
  stopping it. It tries within a minute, tells you when it did, and if it can't (a password
  prompt, repeated failures) it says why, retries every 10 minutes, and a click on the
  notification opens a terminal running `adguard-cli start`. *Keep AdGuard on* in the
  AdGuard menu turns this off.
- **Updating AdGuard and its filters is one action**, *Update AdGuard and its filters*. It
  updates the filters, and if there's a new AdGuard version it installs that in a terminal
  too (stop, update, start, update filters). Previously the filter check could leave AdGuard
  stopped; now CatFlap checks it's running afterwards and starts it if not.
- **Filters update by themselves once a day**, in the background, keeping AdGuard on. New
  AdGuard versions are still noticed as CatFlap polls, with one notification per version.
- CLI: `catflap adguard update-filters`.

## 4.2

- **"Why am I still seeing ads?" no longer insists on a filter list your AdGuard can't
  turn on.** adguard-cli reports some failures with exit code 0, so "Turned on: AdGuard
  Quick Fixes filter" could appear while the list stayed off, and the check kept asking.
  CatFlap now reads the result back: a list that's still off is reported with what AdGuard
  said, and a list that isn't in this AdGuard's catalogue at all is shown as information
  instead of something to fix.

## 4.1

- **"Why am I still seeing ads?": Fix all now turns on every filter list.** It looked the
  missing lists up by their exact names in AdGuard's catalogue and stopped with "AdGuard
  doesn't offer 'AdGuard URL Tracking filter'" when the names read differently. It now uses
  AdGuard's filter ids (URL Tracking 17, Quick Fixes 24…), which don't change.
- **Fixed: AdGuard could be left off after Fix all.** CatFlap restarted AdGuard to apply the
  changes but didn't check it came back. Now it waits for AdGuard to be running; if it
  isn't, CatFlap says what AdGuard reported and opens a terminal running
  `adguard-cli start`, so you can see why (or type your password if it asks). AdGuard's
  answers are also written to CatFlap's log, so *Copy diagnostics* includes them.

## 4.0

- **A .deb package** for Debian and Ubuntu (`catflap-X.Y_all.deb`, for releases that
  package PySide6, e.g. Debian 13): `sudo apt install ./catflap-4.0_all.deb` pulls in
  everything it needs. Each release's .deb is installed on Debian and started before it's
  published, like the Flatpak, RPM and Windows app.
- **UniFi API keys: warned before they expire.** UniFi's API doesn't say when a key
  expires, so CatFlap asks for the date when you paste a new key (Advanced view → Gateways
  → *Change API key…*, or `catflap gateway set-key NAME --expires YYYY-MM-DD`) and warns
  two weeks ahead. It also tests each gateway's key twice a day and tells you when one is
  refused (expired or deleted), before you need it. `catflap gateway check-keys` does the
  same on demand.
- **Ready for updates through Discover and GNOME Software.** The release pipeline can now
  publish a signed Flatpak repository on GitHub Pages, and bundles then set it up when
  installed. It starts once the repository's owner runs `scripts/setup_flatpak_repo.sh`
  (creates the signing key and turns on Pages).

## 3.9

- **"Why am I still seeing ads?"** (tray → AdGuard ▸ HTTPS filtering). AdGuard for Linux
  comes with far less switched on than AdGuard for Windows. This check compares the two and
  fixes each difference with one click (or *Fix all*; `catflap adguard ads-check` /
  `ads-fix` from a terminal): manual proxy mode (AdGuard's Linux default, which leaves
  browsers unfiltered), ad blocking or HTTPS filtering off, missing filter lists (Base,
  Tracking Protection, URL Tracking, Quick Fixes), AdGuard Extra off, HTTP/3 that
  Chrome-family browsers won't let AdGuard filter, DNS filtering and Encrypted Client Hello
  blocking off, Firefox's and Chrome's own encrypted DNS, and browsers missing from
  AdGuard's browser list.
- **A connection that stops answering gets reconnected.** WireGuard stays "connected" even
  when the other end no longer replies (the router's address changed, or the internet
  dropped at one end). CatFlap now notices when nothing has come back for 3 minutes, shows
  *⚠ Not answering* and reconnects it (Settings → *Reconnect a site that stops answering*,
  on by default; off, you get a notification and a *Reconnect* item instead).
- **A log file, and a message when CatFlap can't start.** CatFlap keeps a log
  (`~/.local/state/catflap/catflap.log`; in the Flatpak under
  `~/.var/app/io.github.samschultzponsys.CatFlap/.local/state/catflap/`; on Windows
  `%LOCALAPPDATA%\CatFlap\logs`). Its last lines are included in *Copy diagnostics*. If
  CatFlap fails to start, a notification says why and where the log is, instead of nothing
  happening.
- **Releases are started before they're published.** The release pipeline now installs the
  Flatpak, the RPM and the Windows app and starts each one; a crash stops the release.

## 3.8

- First release with everything from 3.2 to 3.7: those versions' builds stopped at test
  failures on the build machines (a diagnostics crash when a command printed nothing, and
  two Windows-only test problems), so they were never published.
- Fixed: *Copy diagnostics* could fail when a system command gave no output.

## 3.7

- **Updates install by themselves** (Settings → *Install updates automatically*, on by
  default): on Windows, with pip/pipx, and with the Flatpak once it's allowed to run host
  commands, CatFlap installs the new version and restarts into it. RPM, .deb and system-wide
  Flatpaks need your password, so the update window opens with one button.
- **Fixed: Flatpak updates could leave two CatFlaps.** The updater always installed into the
  user installation, even when CatFlap was installed system-wide. It now updates the
  installation it runs from.
- **Old or duplicate installs are cleaned up** (Settings → *Look for old or duplicate
  CatFlap installs*, on by default; *Clean up old CatFlap installs now…* any time;
  `catflap cleanup`). CatFlap lists other copies (a second Flatpak, RPM, .deb, pip, pipx)
  with checkboxes, offers to remove unused Flatpak runtimes, deletes its old update
  downloads, and fixes a start-at-login entry that starts the wrong copy.

## 3.6

- **Add a phone or tablet with a QR code** (File → *Add a phone or tablet (QR code)…*, UniFi).
  CatFlap creates the device's client on the router and shows a QR code for the WireGuard
  app, or saves a .conf. Nothing about the device is kept on this computer. Command line:
  `catflap device-add`.
- QR codes use the `segno` package, now bundled in the Flatpak and Windows builds.

## 3.5

- **Several servers per VPN service.** *Servers…* on the card (or in the Advanced view) keeps
  more server files from the same provider, measures their ping and switches between them,
  reconnecting if it was on. Optional per service: *Pick the fastest server each time I
  connect* (off by default). Command line: `catflap vpn-server`.

## 3.4

- **Optional: connect a VPN service by itself on Wi-Fi you don't trust** (Settings →
  *Connect a VPN service on Wi-Fi I don't trust…*, off by default). Choose the VPN service
  and your trusted networks; on any other Wi-Fi it connects, and back home it disconnects
  again if CatFlap turned it on. Turning it off yourself is respected until you change
  network.

## 3.3

- **Optional kill switch for VPN services** (Settings → *Kill switch: block the internet if a
  VPN service drops*, off by default). When the VPN drops, nothing goes out unprotected until
  it's back: CatFlap notices, tells you, reconnects every 20 seconds, and offers **Unblock
  internet** on the card and in the tray menu. Linux: your local network and sites keep
  working. Windows: uses WireGuard's own blocking, which also blocks sites while it's on.

## 3.2

- **Leak test for VPN services** (Settings → *Run a leak test when a VPN service connects*,
  on by default). After connecting, CatFlap checks that websites see a new address, that
  IPv6 doesn't go around the VPN, and (Linux) that names are looked up through the VPN.
  The result is on the card, and a notification says what's wrong if something is.
- **Help → Copy diagnostics…** and `catflap diagnostics`: one report with versions,
  connections, settings, routes and DNS for asking for help, with keys and passwords left
  out.
- **Fixed (Flatpak): sites made before 2.9 could send their traffic through a VPN service.**
  The Flatpak's NetworkManager connection code didn't report that it marks CatFlap's tunnels,
  so older sites were never re-created with the mark. They now are, once, at their next
  connect.

## 3.1

- **Fixed: the update check looked in the wrong place.** It asked GitHub about the
  repository's old name (`vpn-catflap`), so it only found new versions if GitHub forwarded the
  old name. It now asks `samschultzponsys/catflap` directly. Links in the app, README and
  packages point there too.

## 3.0

- **AdGuard is now listed like any other connection.** Basic view: an *AdGuard Ad Blocking*
  card with **Turn off / Turn on / Resume** (like Connect / Disconnect), a **Pause ▾** button,
  **Update to X** right in the card when an update is out, and **⋯** for everything else.
  Advanced view: an AdGuard row in the Sites table with **AdGuard ▾**. Tray menu: one line
  under *Ad blocking* that turns it on and off like a site, **⬆ Update AdGuard to X…** when
  there's an update, and **AdGuard options ▸**. The window's menu bar has an **AdGuard** menu.
- **One AdGuard menu, the same everywhere** (tray, card, Advanced view, menu bar), grouped
  into *Pause*, *Updates*, *HTTPS filtering* and *More*. Every option from before is still
  there; the separate *Settings → AdGuard Ad Blocking* menu, the checkbox toggle and the
  nested *Pause AdGuard* / *AdGuard* tray submenus are gone.
- Tray menu: sites, VPN services and AdGuard each have their own heading, and there's an
  **Add a VPN service…** item.

## 2.9

- **VPN services: Proton VPN, Private Internet Access, AirVPN, Mullvad and others.** *Add a
  VPN service* (Basic view, File menu, or the site guide) takes the provider's WireGuard
  `.conf` (Linux and Windows) or OpenVPN `.ovpn` (Linux, through NetworkManager's OpenVPN
  plugin) and shows every setting in the file before anything is created, with username and
  password boxes when the OpenVPN file needs a login. It carries all internet traffic, uses
  the provider's DNS (or, if you untick it, your own, e.g. AdGuard Home or Pi-hole), and
  never connects by itself. Command line: `catflap vpn-add FILE`.
- **Sites keep working while a VPN service is on.** On Linux the VPN's default route goes
  into its own routing table with policy rules, and CatFlap's tunnels mark their own packets
  so they skip it: a site's tunnel goes straight to the site's router, and the local network
  and sites' routes still win. On Windows the VPN uses two half routes, so WireGuard keeps
  binding each site's tunnel to the real internet connection. Site split DNS and AdGuard
  keep working. Existing sites are re-created once (no prompts on Linux) the next time they
  connect, to add the packet mark.
- Only one VPN service at a time: connecting a second offers to switch.

## 2.8

- **Remove a site from the Basic view.** Each card has a red **✕**. It asks before removing
  anything (*Cancel* is the default button), offers to delete this computer's access on the
  router too when CatFlap set it up there, and disconnects the site first.

## 2.7

- **The Flatpak opens again.** Since 2.2 the Flatpak crashed as it started (`cannot import
  name 'QtNetwork'`): the check that keeps CatFlap to one copy used a part of Qt that the
  Flatpak's Qt doesn't include. It now uses Python's own Unix socket (a named pipe on
  Windows), and if that check fails for any reason CatFlap starts anyway instead of
  crashing. A copy whose window has stopped responding is no longer treated as running.

## 2.6

- **CatFlap no longer silently refuses to open.** When an older CatFlap was still running in
  the background (for example one whose tray icon broke), starting CatFlap did nothing at
  all: it handed over to the old copy, which couldn't show anything. Now it says which
  version is in the way and how to close it (*Quit* from its tray icon, or
  `flatpak kill io.github.samschultzponsys.CatFlap`). A running CatFlap now reports its
  version, so this only happens when the copy in the way is older.

## 2.5

- **Fixed a broken tray icon after updating.** After an update restart, the tray icon could
  stop working: clicking it made it vanish and come back, and right-click showed only
  *Quit*. The new CatFlap started while the old one was still closing, and in the Flatpak
  both claim the same tray-icon name. Now a new CatFlap waits until the old one has really
  gone (a copy that's closing answers "quitting" until its process ends), and Quit always
  ends the process within a few seconds. A CatFlap that's stuck and never answers is taken
  over after 15 seconds instead of blocking every new start.
- Fixed a race where a second start could reach the running CatFlap before it was ready to
  read the message; the message is now always read.

## 2.4

- **Choose whether sites stay in the system's VPN list (Linux).** CatFlap saves each site as
  a connection in NetworkManager, so it also shows in your desktop's network/VPN menu, named
  "catflap ‹site›". That's still the default. Turn off *Settings → Keep sites in the system's
  VPN list* and a site is listed there only while it's connected: CatFlap removes the entry
  when you disconnect (or when it notices the site was disconnected from the system's menu)
  and re-creates it the next time you connect. Not shown on Windows, where CatFlap's tunnels
  don't appear in a system VPN list.

## 2.3

- **Check for updates from the tray.** Right-click the tray icon → *Check for updates…*
  (it becomes *Update to X.Y…* once a new version is known). A check you start yourself
  now says so if it can't reach GitHub, instead of doing nothing.

## 2.2

- **Connecting no longer fails with "the router didn't answer in time".** That message was
  wrong: nothing was waiting on a router. CatFlap talks to NetworkManager over one D-Bus
  connection, and when the tray's status check ran while a site was connecting (or two sites
  at once), one could take the other's reply, so the connect waited 30 seconds and gave up.
  Restarting CatFlap fixed it until the next time. Calls are now taken one at a time, a stuck
  connection is reopened instead of breaking later calls, and if NetworkManager really doesn't
  reply, CatFlap says it's a problem on this computer and what to do: try again, restart
  CatFlap, or restart NetworkManager.
- **Only one CatFlap at a time.** Starting CatFlap while it's already running (from the app
  menu, at login, or an update restart that raced the old copy) gave a second tray icon that
  then had to be quit separately. Now the running CatFlap just opens its window, and an
  update restart waits for the old copy to finish quitting.

## 2.1

- **Next can't be clicked twice.** While a wizard step is working (creating the site,
  signing in, looking up consoles), its buttons are greyed out and clicks and keys are
  ignored. A quick second click on Next used to start the same step again: it created the
  site, then showed an error from the second attempt.
- **Routers behind another router (double NAT).** For example a UDM Pro plugged in behind a
  UCG Fiber. When the site's address is a private one (10.x, 192.168.x, 172.16–31.x),
  CatFlap now says so and what to do, everywhere it matters: the wizard asks for the front
  router's public IP or DDNS name (when UniFi reports a private WAN address, and when a
  WireGuard file points at one), the pre-connect check warns, and a failed connection
  says "forward UDP port 51821 to 10.0.1.30" with the site's real port and address
  instead of a generic list of causes (which also always said 51820).
- **UniFi server instructions match today's UniFi.** The "create a VPN server" steps follow
  the current *New VPN Server* window: keep the detected Server Address and port, what the
  *behind NAT* warning means, *Alternate Address for Clients*, and the VPN range under
  **Advanced → Manual**. CatFlap suggests a VPN range (10.250.N.1/24) that none of your
  other sites, their networks or this site's networks use, and lists the ones in use. It
  also warns when a server shares its VPN range (often UniFi's automatic 192.168.3.x) with
  another site.

## 2.0

- **Update checks you can't miss.** Every time CatFlap starts it asks GitHub for the newest
  release (it used to reuse the previous day's answer, so a new release could go unseen
  for up to a day), and it checks again every 6 hours while it runs. The first time
  it sees a new version, it opens the update window; after that, a notification and the
  tray menu's **Update to X…** item remind you. Same on Windows and Linux.

## 1.9

- **Flatpak: CatFlap asks for AdGuard permission as soon as it sees AdGuard.** The sandbox
  can't see `adguard-cli` until it's allowed, so CatFlap now spots AdGuard from inside
  the sandbox (its proxy answers on this computer, or it re-signs HTTPS) and immediately
  shows the one command to run, with **Copy** and **I've run it: Restart CatFlap**. It
  asks again at every start until it's allowed (or you tick *Don't ask again*), the tray
  icon shows a red **!** shield, and the tray menu has **⚠ Let CatFlap control AdGuard…**.
- **CatFlap restarts itself after an update.** It checks every minute whether a newer
  CatFlap was installed (from the update window, a terminal, Discover or dnf) and
  restarts into it. Restarting always ends the old copy, and the new one waits a moment
  so its tray icon appears reliably (inside the Flatpak both copies otherwise claim the
  same tray icon).
- **Update AdGuard** works while AdGuard is running: AdGuard refuses to update while its
  proxy runs, so CatFlap stops it, updates, and starts it again in the same terminal.
- **HTTPS check:** recognizes AdGuard's default of filtering HTTPS only in browsers, and
  says so instead of "CatFlap's own test connection wasn't filtered". Non-browser apps
  with their own certificate store (Steam, Discord, Slack, Spotify, Thunderbird) are
  shown as information, not problems, since AdGuard doesn't filter them by default.
  "Add to this browser" on items that are already fine is now **Add anyway**.
- The tray menu and Settings say **AdGuard Ad Blocking**.

## 1.8

- **AdGuard for Linux in the tray.** If AdGuard's command-line app (`adguard-cli`) is
  installed, the tray menu gets an AdGuard section: an **AdGuard ad blocking** checkbox
  (on/off), **Pause AdGuard** for 5 minutes, 30 minutes, 1 hour or until you resume
  (CatFlap turns it back on when the time is up), **Resume AdGuard now**, and an
  **AdGuard** submenu (filter lists, updates, browser extension, setup).
- **AdGuard status on the tray icon:** a small shield in the top-left corner: green with
  a tick while protecting, amber with a pause mark while paused, white with a slash when
  off. It never covers the VPN dot (bottom-right). **Settings → AdGuard ad blocker → Show
  AdGuard's status on the tray icon** turns it off. The tooltip says the same in words.
- **Check HTTPS filtering…** (tray → AdGuard, or Settings → AdGuard ad blocker): finds
  everything that has to trust AdGuard's certificate for HTTPS filtering to work: the
  system certificates, each Firefox-family profile (including Flatpak browsers) and the
  Chrome-family store. Anything that isn't right gets a **Fix** button: trust the
  certificate system-wide (asks for your password), add it to a browser (needs
  `certutil`), or exclude an app from HTTPS filtering.
- **Exclude an app from HTTPS filtering…:** adds the app to AdGuard's `proxy.yaml`
  (`bypass_https`, or `bypass` to skip filtering it entirely), keeps a backup and
  restarts AdGuard. For apps that pin their certificates (banking, some games and chat
  apps, developer tools).
- **Gateways and AdGuard's HTTPS filtering:** when AdGuard (Linux or Windows) re-signs
  the connection to your gateway, CatFlap now says exactly that and how to exclude it,
  instead of *gateway TLS certificate changed*. Adding a gateway never pins AdGuard's
  stand-in certificate by mistake.
- **AdGuard updates:** when `adguard-cli` says a newer version is available, the tray menu
  shows **Update AdGuard to X…** (runs `adguard-cli update` in a terminal) and CatFlap
  notifies you once per version. The AdGuard submenu also has *License information*,
  *Set up the HTTPS filtering certificate…* (`cert`) and *Start AdGuard when the computer
  starts…* (`install-service`). Status is read from AdGuard CLI 1.5's actual output.
- **New command:** `catflap adguard [status|on|off|pause [MIN]|resume|https-check|exclude APP]`.
- **Other software list:** AdGuard Ad Blocker (Windows) and AdGuard for Linux are listed
  as *works alongside CatFlap*, with no uninstall box and no popup. AdGuard VPN is listed
  as a full-tunnel VPN like the others.
- Flatpak: controlling AdGuard needs one extra permission, which the Flatpak doesn't
  have by default; CatFlap shows the one-line command (Settings → AdGuard ad blocker).
- RPM: recommends `nss-tools` (for adding AdGuard's certificate to browsers).

## 1.7

- Windows: the WireGuard app is always listed under other VPN software, even before
  CatFlap's own engine is set up (for example after updating from 1.4 inside the app,
  which skips the installer's engine download). Ticking **Uninstall** then downloads
  CatFlap's engine from wireguard.com first, so your sites keep working.

## 1.6

- **Other VPN software, one list with checkboxes.** CatFlap scans the first time it starts
  and after every update, and lists everything it finds (WiFiman, the WireGuard app,
  Private Internet Access, Tailscale, NordVPN, work VPNs…) in one window. Each item has
  **Uninstall** (Windows: runs its own uninstaller), **Don't warn again**, and for the
  WireGuard app **Hide tray icon**.
- "Don't warn again" now remembers the version: when that program is updated to a newer
  version, CatFlap mentions it again. Choices from 1.5 are kept.
- **Settings → Check for other VPN software…** scans on demand and always lists
  everything found, including programs you silenced.

## 1.5

- **Windows: no second WireGuard app.** CatFlap now uses only WireGuard's engine
  (`wireguard.exe`/`wg.exe` in its documented tunnel-service mode). The official signed
  MSI is downloaded from wireguard.com and the engine is extracted from it, not
  installed, so the WireGuard window and tray icon never appear. The first site setup
  puts the engine in `Program Files\CatFlap\WireGuard` in the same permission prompt,
  after checking WireGuard LLC's signature.
- Windows installer: a **Select Components** page shows the WireGuard engine download
  (about 3 MB) and lets you untick it; the Ready page lists exactly what will be
  downloaded. Opted out, CatFlap uses WireGuard for Windows if you install it, or offers
  to download the engine when you add a site.
- Windows: if WireGuard for Windows (the app) is installed, CatFlap warns about running
  both and offers to uninstall it, hide just its tray icon, or keep it. Sites set up with it switch to CatFlap's engine on the
  next connect; any site whose tunnel or program has gone is repaired on connect.
- **Warnings about other VPN software** (Windows and Linux): at start CatFlap lists any
  VPN apps that can interfere (Tailscale, ZeroTier, NordVPN, Proton VPN, Mullvad,
  Cloudflare WARP, Cisco/GlobalProtect/FortiClient and more), what each can do, and how
  to use it alongside CatFlap. "Don't warn about these again" silences them.
- Windows: removing the last site removes the engine; uninstalling CatFlap removes its
  tunnels and engine (`catflap-cli remove-tunnels`).
- Windows fixes: the permission-prompt step no longer gives up after 30 seconds, and
  paths with spaces (like `C:\Program Files`) are passed to it correctly.
  If that step fails, the message now says why, and it works when PowerShell 7 is
  also installed.
- Releases are now checked on a real Windows machine (GitHub's Windows runner): download,
  set up, connect, disconnect and remove a test tunnel.

## 1.4

- Windows: the installer downloads and runs the official WireGuard for Windows
  installer when it's missing, and CatFlap offers the same ("Install WireGuard?")
  if it's ever missing later. Everything else was already bundled.
- Windows: if WiFiman Desktop (Teleport) is installed, CatFlap offers to uninstall it
  at start (Uninstall / Keep it / Don't ask again), using WiFiman's own uninstaller.

## 1.3

- **Windows (preview):** a `catflap-X.Y-setup.exe` installer on every release (per-user
  install, Start menu entry, optional start at sign-in). Uses WireGuard for Windows;
  each site needs one administrator prompt when it's set up, then connecting and
  disconnecting need no prompts. Updates install silently and reopen CatFlap.
- **Import merges** with what's already on the computer: new items are added,
  identical ones left alone, and for conflicts you choose keep mine / replace / keep
  both (`--on-conflict` on the command line).

## 1.2

- Tray icon with several sites connected: the tile blends their colors (default), or
  cycles through them, or stays blue: Settings → Tray icon when connected. With
  one site it uses that site's color.
- Several sites at once, handled automatically: two sites using the same networks
  offer to **switch** (`catflap up --switch`); sites that only share a VPN server
  address both connect, with that address left to the first tunnel.
- Fixed: the red failure dot also showed for informational notes such as "You're
  here".
- Fixed: a site reachable only through another connected CatFlap tunnel was
  mistaken for "you're on site".

## 1.1

- Tray icon: turns into the solid blue app icon with a green dot when connected (the
  dot shows the count when several sites are up); red dot after a failure.
- Tray menu: short statuses ("Connected (workaround)", "You're here"…); the window
  keeps the full text.
- Icon name now changes with every release, so the app menu can't end up with a
  missing (?) or old icon after an update.

## 1.0

- The app is called **CatFlap** everywhere you see it: menu, taskbar, window titles,
  notifications and the setup guides. The command stays `catflap`.
- README header: icon centered above the title, so the heading line no longer runs
  through it.

## 0.9

- 24 site colors in two rows plus **Custom…** for any other color, in the Add a site
  guide and the Advanced view's Color… button.
- American spelling everywhere ("color").
- Shorter UniFi server steps, with what matters on the client screen: click
  **download** before **Save** (only needed if catflap asks for the file), and
  don't regenerate the public key afterwards.
- Smarter about address clashes: when the network you're on uses the same
  addresses as the site, catflap connects anyway, routing everything at the site
  through the VPN except your own address and your local router, and tells you.
- Better "you're at this site already" detection (public IP vs the site's
  endpoint or WAN IP, or your router being the site's router), shown as a note
  instead of an error.
- Full messages on the site cards instead of cut-off text.

## 0.8

- Icon: the launcher's icon name now changes whenever the artwork changes (Flatpak
  and RPM), so KDE can't keep showing an old cached icon in the taskbar and app
  menu, even across reinstalls.
- UniFi: exact steps for creating the WireGuard server, including the client UniFi
  requires at the same time (make it this computer and download its file), and
  what to put in each field (port, a unique VPN subnet per site, DNS).

## 0.7

- UniFi through the cloud: when the cloud connector refuses UniFi's internal API
  (it does for keys made with the new "Create New API Key" screen), the guide
  explains why and continues with a downloaded WireGuard file. It still checks
  the WireGuard server exists and lists your networks from the API.
- The guide lists the minimum key scope (Site Manager + UniFi Applications →
  Network, the sites you need) and recommends an expiry; an expired key gets a
  clear message.

- Updater: once the new version is installed, catflap restarts by itself after a
  short countdown, which you can cancel. In the Flatpak it notices when you've run
  the install command and then restarts into the new version.
- README: how to clear KDE's icon cache when the taskbar keeps an old icon.
- UniFi cloud keys: the guide, error messages and README now explain that a
  unifi.ui.com key only covers the site group (Fabric) chosen in the top-left
  dropdown when it was created; other groups need their own key.

## 0.6

- New app icon (Z1a): a white cat sitting in the blue tunnel, reaching up.
- Tray icon redrawn from the same cat outline: grey outline when disconnected, the
  site's color when connected (split for several sites), red dot after a failure.

## 0.5

- **UniFi through the cloud:** the guide now uses an account API key from
  unifi.ui.com and lets you pick your console. Traffic goes through Ubiquiti's cloud
  connector, so no local address is needed. Direct access is still there for when
  you're on site. CLI: `gateway add --cloud --console`, `gateway consoles`.
- **Exact steps per brand** in the Add a site guide (UniFi, Omada, Alta Labs).
- **Omada / other routers without a config file:** a new typed-in route where
  catflap creates this computer's keys and you add it as a WireGuard peer.
- No more "router address" question for file imports: pick the networks to reach
  (pre-ticked from the file), with brand-specific help on where to find them.
- The cat smiles now.
- The title bar shows the current icon: windows load it from the icon shipped
  inside catflap instead of the desktop's icon cache.

## 0.4

- New app icon (T1): the first icon's cat sitting in a blue tunnel.
- Tray icon redrawn to match: grey outline when disconnected, cat and tunnel in
  the site's color when connected, red dot after a failure.
- Windows, wizards and the update window use the installed app icon, so changing
  `catflap/resources/catflap.svg` changes it everywhere.

## 0.3

- New update window: what's new, the exact commands to update by hand (with
  Copy commands and Open download page), and an Update / Download button.
- catflap restarts itself into the new version after an update (Flatpak uses the
  portal's latest-version launch), then confirms the version it's running, or
  says if the update wasn't installed yet.
- Clicking the "update available" notification opens the update window.
- Four more icon options combining A's design with C's blue palette (O–R).

## 0.2

- First-start setup guide: choose a **Basic** or **Advanced** look (with a live example
  of each), then add the first site.
- **Basic view:** one big card per site with a Connect button; a clear "Add your
  first site" screen when empty.
- **Advanced view:** sites and gateways tables, a details pane, checks, edit, color,
  re-apply, remove/revoke, and API-key management.
- **Add a site** guide: UniFi automatic setup (API key help, connection test, site
  choice, VPN server check with fix-it steps, network picker that flags clashes),
  or a downloaded WireGuard file for Omada, Alta Labs and others, with per-vendor
  download instructions. **Add a gateway** guide for UniFi.
- Sites have friendly names ("Mum's house"); the tray menu has "Add a site…".
- Plain-language error messages.
- Fixed: settings could be briefly lost when the window saved while the
  background refresh reloaded them.
- Six icon options in `docs/icon-options/`.

## 0.1

- First milestone: vendor driver interface; UniFi driver (official integration API for
  sites/networks, classic API for the WireGuard server, peers, WAN IP and DDNS).
- Omada, Alta Labs and generic drivers: safe import of a downloaded `.conf`.
- NetworkManager backend (Linux) with enforced safe defaults and read-back verification.
- Windows backend (WireGuard for Windows tunnel service): under development.
- Pre-flight checks (overlaps, on-site/linked site, CGNAT, DDNS) and post-connect health check.
- Tray app: per-connection colors, minimize to tray, close-to-tray prompt, notifications,
  autostart.
- Multiple gateways/instances, each with its own credentials; credentials stored only in
  the local keyring.
- Encrypted export/import to move a setup to another PC.
- Update checks with install-method-aware update instructions and automatic update.
- Flatpak (KDE 6.11 + PySide base app, 12 MB bundle) with a NetworkManager D-Bus
  backend that needs no nmcli/ip/ping inside the sandbox.
