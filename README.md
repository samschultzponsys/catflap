<p align="center">
  <img src="catflap/resources/catflap.svg" alt="CatFlap icon" width="128">
</p>

<h1 align="center">CatFlap</h1>

<p align="center"><b>Safe, one-click WireGuard remote access to your sites, from a tray icon.</b><br>
UniFi · TP-Link Omada · Alta Labs · any WireGuard router</p>

A self-hosted, vendor-neutral replacement for UniFi Teleport / WiFiman Desktop
that works on **Linux** (Fedora, Debian, Ubuntu and other distributions with
NetworkManager) and **Windows 10/11**.

CatFlap turns *"I want remote access to site X"* into a split-tunnel WireGuard
connection with safe defaults. It works with **UniFi**, **TP-Link Omada**,
**Alta Labs** and any other WireGuard gateway:

- It provisions a client for **this device** via the gateway's API, or imports a
  `.conf` you downloaded.
- It routes **only the site networks you pick**, never `0.0.0.0/0`.
- It never hijacks your DNS, disables IPv6 on the tunnel, sets keepalive 25 and
  connects only when you ask.
- It checks for subnet clashes, CGNAT, stale endpoints and "you're already on
  site" before connecting.
- After connecting, it checks that the tunnel really carries traffic.

It can also run a **VPN service** (Proton VPN, Private Internet Access, AirVPN,
Mullvad…) from the provider's WireGuard or OpenVPN file. That one carries all your
internet traffic, on purpose, and your sites keep working alongside it: their
traffic goes straight to their routers, around the VPN. See
[VPN services](#vpn-services-proton-vpn-pia-airvpn-mullvad).

> **This README is kept up to date with every change.** It documents every
> command and setting. If something here doesn't match the app, that's a bug.

---

## Contents

1. [Status by vendor and platform](#status-by-vendor-and-platform)
2. [Install](#install)
3. [Quick start](#quick-start)
4. [Setting up each brand](#setting-up-each-brand)
5. [How-to guides](#how-to-guides)
6. [Using the app](#using-the-app)
7. [Command reference](#command-reference)
8. [What CatFlap enforces (and why)](#what-catflap-enforces-and-why)
9. [Where things are stored](#where-things-are-stored)
10. [Updates and versioning](#updates-and-versioning)
11. [Ansible](#ansible)
12. [Troubleshooting](#troubleshooting)
13. [CGNAT sites](#cgnat-sites)
14. [Development](#development)
15. [License](#license)

---

## Status by vendor and platform

| | List sites/networks | Read WireGuard server | Create / revoke client | Import `.conf` |
|---|---|---|---|---|
| **UniFi** (UniFi OS consoles, Network 9.x/10.x) | ✅ official API | ✅ classic API | ✅ classic API* | ✅ |
| **TP-Link Omada** | planned | planned | planned | ✅ |
| **Alta Labs** | planned | planned | planned | ✅ |
| **Generic WireGuard** | – | – | – | ✅ |
| **VPN services** (Proton VPN, PIA, AirVPN, Mullvad…) | – | – | – | ✅ WireGuard `.conf` (Linux, Windows); OpenVPN `.ovpn` (Linux) |

\* UniFi's peer endpoints are undocumented and may change between Network
versions. If they fail, CatFlap tells you so, and you can download the `.conf`
from the UniFi UI and use `catflap import` instead. Every safety rule still applies.

| Platform | Backend | Status |
|---|---|---|
| Fedora (KDE Plasma, Wayland) | NetworkManager (nmcli, or D-Bus inside the Flatpak) | supported: Flatpak (recommended) or RPM |
| Debian / Ubuntu | NetworkManager (nmcli, or D-Bus inside the Flatpak) | supported: Flatpak (recommended), `.deb` or pipx |
| Other Linux with NetworkManager | NetworkManager, through the Flatpak | should work: the Flatpak brings everything it needs |
| Windows 10/11 | WireGuard's tunnel service (engine only, no WireGuard app) | supported: installer (`setup.exe`) |

## Install

Every version is published on the [releases page](https://github.com/samschultzponsys/catflap/releases)
as soon as it's ready. Each release has a Flatpak bundle (any Linux), an RPM (Fedora), a
`.deb` (Debian and Ubuntu), a Python wheel (pipx/pip) and a Windows installer.

### Linux: Flatpak (recommended)

Works the same on Fedora, Debian, Ubuntu and other distributions. Fedora has
Flatpak already; on Debian or Ubuntu install it first:

```bash
sudo apt install flatpak
```

**From a release** (Flathub is used for the KDE runtime and PySide):

```bash
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
```

```bash
curl -L -o ~/Downloads/catflap-<version>.flatpak https://github.com/samschultzponsys/catflap/releases/download/v<version>/catflap-<version>.flatpak
```

```bash
flatpak install --user -y ~/Downloads/catflap-<version>.flatpak
```

**Or build it yourself from this repository** (no release needed; about 1 GB of
SDK download the first time):

```bash
sudo dnf install flatpak-builder git
```

(Debian/Ubuntu: `sudo apt install flatpak-builder git`.)

```bash
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
```

```bash
flatpak install --user -y flathub org.kde.Sdk//6.11 io.qt.PySide.BaseApp//6.11
```

```bash
git clone https://github.com/samschultzponsys/catflap && cd catflap
```

```bash
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.samschultzponsys.CatFlap.yml
```

Start **CatFlap** from the application menu. On the command line, the CLI is:

```bash
flatpak run --command=catflap io.github.samschultzponsys.CatFlap --help
```

An alias saves typing: `alias catflap='flatpak run --command=catflap io.github.samschultzponsys.CatFlap'`.

What the sandbox is allowed to do, and why:

| Permission | Why |
|---|---|
| System bus: `org.freedesktop.NetworkManager` | Create, connect and disconnect the WireGuard connections. Polkit still decides, as for any desktop app |
| Session bus: `org.freedesktop.secrets` | API keys and private keys in KWallet / GNOME Keyring |
| `org.kde.StatusNotifierWatcher`, `org.freedesktop.Notifications` | Tray icon and notifications |
| Network | Gateway APIs, endpoint lookups, update check |
| `~/.config/autostart` | The *Start at login* option |
| `~/Downloads` | Importing downloaded `.conf` files; downloading updates |
| `~/.cert/catflap` | VPN services over OpenVPN: their certificates, where NetworkManager's OpenVPN plugin (and SELinux on Fedora) lets OpenVPN read them |

The Flatpak doesn't need `nmcli`, `ip` or `ping`: it talks to NetworkManager
over D-Bus and pings with an unprivileged ICMP socket. Its settings live in
`~/.var/app/io.github.samschultzponsys.CatFlap/config/catflap/`. That is separate from
an RPM/pip install, so use **Export/Import** to move between them.

### Fedora: RPM

```bash
sudo dnf install https://github.com/samschultzponsys/catflap/releases/download/v<version>/catflap-<version>-1.noarch.rpm
```

The RPM also installs PySide6 (for the tray) and wireguard-tools as recommended packages.

### Debian / Ubuntu: .deb

For releases that package PySide6, which the tray needs (Debian 13 "trixie" and newer;
on Ubuntu, `apt policy python3-pyside6.qtwidgets` shows whether yours has it):

```bash
curl -LO https://github.com/samschultzponsys/catflap/releases/download/v<version>/catflap-<version>_all.deb
```

```bash
sudo apt install ./catflap-<version>_all.deb
```

apt pulls in NetworkManager, keyring support and PySide6. Every release's `.deb` is
installed on Debian and started before it's published.

### Debian / Ubuntu: pipx

For older releases without PySide6 packages, use the Flatpak. Or, with your system's Python:

```bash
sudo apt install network-manager python3-keyring python3-cryptography python3-pyside6.qtwidgets pipx
```

```bash
pipx install --system-site-packages https://github.com/samschultzponsys/catflap/releases/download/v<version>/catflap-<version>-py3-none-any.whl
```

### Windows 10/11

1. Download `catflap-<version>-setup.exe` from the
   [releases page](https://github.com/samschultzponsys/catflap/releases) and run it.
   It installs for your user only, so no administrator rights are needed for CatFlap
   itself.
2. The **Select Components** page shows what gets installed:
   - **CatFlap** (always).
   - **WireGuard engine (download from wireguard.com, about 3 MB)**, ticked by default.
     CatFlap connects with WireGuard. Setup downloads WireGuard's official, signed MSI,
     but doesn't install the WireGuard *app*: CatFlap only uses its engine
     (`wireguard.exe` and `wg.exe`), so there's no second window or tray icon. To skip
     the download, choose **Custom** and untick it. CatFlap then uses WireGuard for
     Windows if you install it yourself, or offers to download the engine when you add
     a site.

   The **Ready to Install** page lists everything that will be downloaded. Nothing
   else is installed.
3. Start **CatFlap** from the Start menu.

**On Windows:**
- Adding a site asks for administrator rights **once** (Windows' UAC prompt). The first
  time, that same prompt also checks the engine's WireGuard LLC signature and puts it in
  `C:\Program Files\CatFlap\WireGuard` (tunnels run as SYSTEM, so the engine has to be
  somewhere only administrators can change). Connecting and disconnecting from the tray
  don't need any prompts after that.
- Removing a site asks once more. Removing the last site also removes the engine.
  Uninstalling CatFlap removes its tunnels and engine (one prompt, only if there are
  any). Your sites, keys and settings stay, in case you reinstall.
- If **WireGuard for Windows** (the app) is installed, CatFlap uses its own engine
  anyway and lists the app under [other VPN software](#other-vpn-software), since
  CatFlap doesn't need it. Tick **Uninstall**, or **Hide tray icon** to keep the app but
  stop it starting with Windows, or leave both unticked if you use it for other tunnels. If you keep it, don't import CatFlap's
  sites into it or run its tunnels for the same networks at the same time. Sites that
  were set up with the app switch to CatFlap's engine the next time you connect (one
  prompt per site).
- **WiFiman Desktop** (Ubiquiti's Teleport app) is listed the same way, since both
  change routes and DNS.
- If a site's tunnel disappears (for example after uninstalling WireGuard for Windows),
  connecting sets it up again (one prompt).
- Updates: **Help → Check for updates…** downloads the new installer, runs it silently,
  and CatFlap reopens as the new version.
- The command line is `catflap-cli.exe` in the install folder. Windows file names
  ignore case, so it can't also be called `catflap.exe` next to `CatFlap.exe`.

**From source:**

```bash
git clone https://github.com/samschultzponsys/catflap && cd catflap
```

```bash
pip install -e ".[tray,test]"
```

Run CatFlap as **your normal user**. Never use `sudo`. NetworkManager's polkit
rules allow desktop users to manage their own connections.

## Quick start

### UniFi, fully automatic

```bash
# 1. Add the console through the UniFi cloud. You'll be asked for the unifi.ui.com API key.
catflap gateway add home --vendor unifi --cloud --console "Home UDM"

# 2. See the site's networks.
catflap gateway networks home --check-local

# 3. Create a client for THIS laptop and choose what to route.
catflap provision home home --network LAN --network IoT

# 4. Connect (runs pre-flight checks, connects, then checks the handshake).
catflap up home
```

Or just open the app: the setup guide walks you through the same steps without
a terminal (see [Using the app](#using-the-app)).

### Any gateway: import a downloaded .conf

```bash
catflap import ~/Downloads/office.conf office --vendor unifi \
    --route 192.168.10.0/24 --endpoint office.example.net
catflap up office
```

CatFlap removes `0.0.0.0/0`, `::/0`, `DNS =` and IPv6 from the file, adds
keepalive, gives the interface a safe name, and tells you what it changed.

## Setting up each brand

CatFlap always ends up with a **WireGuard** connection on this computer. The
brand decides how it gets there. Every route is also in the app's **Add a site**
guide, step by step.

| Brand | How CatFlap reaches it | What you do |
|---|---|---|
| **UniFi** | **UniFi cloud** (unifi.ui.com Site Manager API, through Ubiquiti's cloud connector). Works from anywhere. | Paste one API key per site group, pick your console |
| **TP-Link Omada** | No API yet (planned: Omada Open API). | Add this computer as a WireGuard peer, type 4 values back |
| **Alta Labs** | No public API. | Download a WireGuard file for this computer, pick it |
| **Other WireGuard routers** | — | A WireGuard file, or the typed-in route |

### UniFi (automatic, through the cloud)

CatFlap doesn't need your router's local address. It talks to the console
through Ubiquiti's cloud, the same way unifi.ui.com does.

1. Sign in at [unifi.ui.com](https://unifi.ui.com).
2. Under **Organization Fabrics**, choose the **site group** that contains the
   console you want. Consoles that aren't in one are under **Independent Sites**.
   **A key only works for the group selected when it's created.**
3. With **Sites** selected at the top, open **Settings** in the bar on the left →
   **API Keys** → **Create New API Key** (the group's name is shown above that menu):
   - **Name:** `catflap`.
   - **Expiration:** the longest you're comfortable with; a year is a good balance.
     Note the date: UniFi's API doesn't report it, so CatFlap asks for it when you paste
     a key in **Advanced view → Gateways → Change API key…** (or
     `catflap gateway set-key NAME --expires YYYY-MM-DD`) and warns you two weeks ahead.
     CatFlap also tests each gateway's key twice a day, so a key that expired or was
     deleted is reported before you need it (`catflap gateway check-keys` does it now).
   - **Minimum scope:**
     - **Site Manager:** on. It lets CatFlap find your consoles.
     - **UniFi Applications:** on, with only **Network** (Protect isn't needed).
     - **Sites:** All Sites, or every site you want to reach.

   Copy the key; it's shown only once.
4. In CatFlap: **Add a site → UniFi → Through the UniFi cloud**, paste the key and
   pick your console from the list.

**Another site in the same group?** You don't need a new key. Run **Add a site →
UniFi** again: CatFlap offers the key it already saved and lists the consoles it covers.
On the command line, use `--key-from` with a gateway you've already added:

```bash
catflap gateway add office --vendor unifi --cloud --key-from home --console "Office UCG"
```

If the console isn't listed, the key was limited to certain sites when it was made. When
you replace a key in **Change API key…**, CatFlap offers to update every gateway that
shares it.

**Several groups?** Consoles in another group need that group's own key. Run
**Add a site** again with it; each key is stored separately.

From the command line:

```bash
catflap gateway consoles
```

```bash
catflap gateway add home --vendor unifi --cloud --console "Home UDM"
```

**Which key is which:**
- **Cloud key (unifi.ui.com, used above):** covers the consoles in the site group
  (Fabric) it was created in. The console must show as **Online** there (Remote
  Management on).
- **Console key (UniFi Network → Settings → Control Plane → Integrations):** only
  works on that console's own network. Use it with **Directly** in the guide, or
  `catflap gateway add … --url https://<console address>`.

**Before adding a site,** the console needs a WireGuard server. The guide checks
for this (problem #1) and shows these steps:

1. **Network → Settings → VPN → VPN Server → Create New → WireGuard.** Keep the port
   (usually 51820).
2. **Before adding a client,** open **Advanced → Manual** and set **IPv4 Gateway/Subnet**
   to a range used nowhere else, different per site: `10.250.1.1/24`, then
   `10.250.2.1/24`, and so on. The guide suggests a free one. UniFi's automatic choice
   (such as `192.168.1.1`) clashes easily. Leave IPv6 as it is: CatFlap doesn't use it.
3. **Add Client:** name it after this computer and click **Save**. The **download**
   button and QR code appear after that. Download the file straight away and keep it:
   CatFlap asks for it when it can't create its own client through the cloud.
4. **Apply Changes** if UniFi shows it.

**"The subnet can only be changed when no clients are added to this server"?** Under
**Manage**, remove the server's clients, set the subnet, save, then add the clients again
and download new files. The old files stop working, also on other devices that use this
server.

In the client window, leave Pre-Shared Key and Networks Behind Client off. Don't
press ↻ next to the Public Key after downloading: it makes the file stop
working. If CatFlap creates its own client (`catflap-…`), you can delete this
one afterwards.

**What the cloud allows:**
- UniFi's official API, which is all that unifi.ui.com keys reach, covers sites,
  networks and the list of VPN servers. It **can't** read a WireGuard server's
  details, or create VPN servers or clients (checked against Network 11.1).
- CatFlap first tries UniFi's internal API through the cloud connector. Keys made
  with the new **Create New API Key** screen are refused there. In that case the
  guide says so and offers **Continue with a downloaded WireGuard file**.
- With that file, CatFlap still checks the WireGuard server exists, still lists
  your networks to tick, and still applies every safety fix.

**Downloading the file:** use the client file from when you created the server.
For another computer: open the WireGuard server, **Add Client**, **Save**, then
**download** its file.

**Fully automatic** creation of clients works with **Directly** (a console key,
while on the console's network) or a self-hosted controller.

### TP-Link Omada (typed in)

Omada's WireGuard doesn't hand out a configuration file. Instead:

1. **Add a site → TP-Link Omada → Type the details.** CatFlap creates this
   computer's keys and shows its **public key**.
2. In your Omada controller (5.9 or later, or Omada Central), open the site →
   **Settings → VPN → WireGuard**:
   - If there's no WireGuard VPN yet: **Create New**, keep listen port **51820**,
     and set **Local IP Address** to a range just for the VPN, e.g. `10.250.1.1`.
     Copy its **Public Key**.
   - **Peers → Create New:** paste this computer's public key, set **Allowed
     Address** to e.g. `10.250.1.2/32`, set **Persistent Keepalive** to 25, and save.
3. Back in CatFlap, enter:
   - the router's public key
   - the site's internet address (your Dynamic DNS name from **Settings → Services →
     Dynamic DNS**, or the WAN IP)
   - the port
   - this computer's VPN address (`10.250.1.2`)
4. Tick or add the networks to reach. You'll find them under **Settings → Wired
   Networks → LAN**.

Menu names can differ slightly between Omada versions. Automatic setup through
the **Omada Open API** is being added next. It will use **Settings → Platform
Integration → Open API** (Client ID, Client Secret, Omada ID). On Omada Central,
that needs the Standard tier; Essentials has no Open API.

### Alta Labs (file)

Alta Labs doesn't publish an API, so CatFlap uses a file (Route10, Control 1.0q
or later):

1. Sign in at [manage.alta.inc](https://manage.alta.inc) → your site → your
   **Route10** → **VPN** tab.
2. Turn on the **WireGuard server**.
3. Add a **user profile** for this computer (one per device), then download its
   WireGuard configuration.
4. In CatFlap: **Add a site → Alta Labs**, pick the file, and add the networks to
   reach.

### Other WireGuard routers

**Add a site → Another WireGuard router**, then either:
- **pick a WireGuard file** made for this computer, or
- **type the details**, as for Omada.

### VPN services (Proton VPN, PIA, AirVPN, Mullvad…)

**Add a VPN service** (button at the bottom of the Basic view, **File → Add a VPN
service…**, or *Add a site → A VPN service*), then choose the file from your provider:

- **WireGuard `.conf`** (recommended; Linux and Windows). Proton VPN: account.protonvpn.com
  → *Downloads* → *WireGuard configuration*. AirVPN: *Client Area → Config Generator*,
  tick *WireGuard*. Mullvad, IVPN, Windscribe, Surfshark, NordVPN: their *WireGuard
  configuration* / *manual setup* page.
- **OpenVPN `.ovpn`** (Linux, needs NetworkManager's OpenVPN plugin:
  `sudo dnf install NetworkManager-openvpn` / `sudo apt install network-manager-openvpn`).
  Private Internet Access offers OpenVPN files and logs in with your PIA username and
  password. Files with separate `ca.crt`/`.key` files work when those files are in the same
  folder; CatFlap copies them in. Proton's OpenVPN login is the *OpenVPN / IKEv2 username*
  from the account page, not your Proton login.

CatFlap reads the file and shows **every setting in it** (server, port, protocol, public
key, this computer's address, DNS, ciphers, certificates; the private key and password are
never shown) before anything is created. An OpenVPN file that asks for a login gets
username and password boxes. Script lines (`up`, `down`, `script-security`…) are ignored
and listed, since they'd run programs on this computer.

**Use the VPN provider's DNS servers** is on by default, so websites are looked up through
the VPN (no DNS leaks). Untick it to keep your normal DNS, for example AdGuard Home or
Pi-hole on your network.

**How it works alongside everything else:**

- **Sites keep working.** Their networks are more specific than the VPN's catch-all route,
  so they still go into their own tunnels, and each site's own encrypted traffic goes
  straight to the site's router over your normal internet, not through the VPN. On Linux
  the VPN's default route lives in its own routing table, chosen by policy rules (as
  `wg-quick` does it); every CatFlap tunnel marks its own packets (fwmark `51839`) and
  marked packets skip that table. On Windows the VPN is installed as `0.0.0.0/1` +
  `128.0.0.0/1`, and WireGuard binds each tunnel to the computer's real default route.
  Sites made with an older CatFlap pick this up the next time they connect.
- **Your local network keeps working** (printers, NAS, the router) because more specific
  routes always win over the VPN's.
- **Site split DNS keeps working.** A site's `office.lan` still goes to the site's DNS
  server, because a specific domain always wins over the VPN's catch-all.
- **AdGuard keeps working.** AdGuard for Linux filters on this computer, before traffic
  reaches the VPN. With the provider's DNS off, AdGuard Home / Pi-hole on your network keep
  answering for everything.
- **One VPN service at a time.** Connecting a second one offers to switch.
- It never connects by itself, and the health check pings the VPN's DNS server (or 1.1.1.1)
  through it after connecting.

IPv6: covered when the file gives this computer an IPv6 address (AirVPN, Mullvad). If it
doesn't (Proton's default files), CatFlap says so: IPv6 traffic then uses your normal
connection. Windows note: because of the two half routes, WireGuard's own "block untunneled
traffic" isn't used unless you turn on the [kill switch](#optional-extras-for-vpn-services);
the half routes are what let sites go around the VPN.

Remove a VPN service like a site (red **✕** in the Basic view, or **Remove…**).

**Several servers.** Click **Servers…** on the VPN service's card (or **Servers…** in the
Advanced view) and **Add server file…** for each extra file from the same provider (other
countries or cities). The list shows each server's address and, after **Measure ping**, how
quickly it answers; **Use this server** (or double-click) switches, reconnecting if it was
on. Once there are two or more, the card says which one is in use (*Server: NL-12 ▾*).
Every file is kept in the keyring, like the first, and comes along in *Export everything*.
OpenVPN servers use the same login as the first file.

#### Optional extras for VPN services

Each one is a setting you can turn on or off; nothing here is needed for a VPN service to
work.

| Setting | Default | What it does |
|---|---|---|
| **Settings → Run a leak test when a VPN service connects** | On | See *Leak test* below |
| **Settings → Kill switch: block the internet if a VPN service drops** | Off | See *Kill switch* below |
| **Settings → Connect a VPN service on Wi-Fi I don't trust…** | Off | See *Untrusted Wi-Fi* below |
| **Servers… → Pick the fastest server each time I connect** (per VPN service) | Off | Before connecting, pings each saved server and uses the quickest. Servers that don't answer ping are skipped; if none answers, the current one is kept |

**Leak test.** Right after a VPN service connects, CatFlap checks three things and shows
the result on its card (*✓ Leak test passed · websites see 185.159.157.12*, or *⚠* and what's
wrong, also as a notification):

- **Your public address changed.** It asks `api.ipify.org` for the address websites see,
  before and after connecting. Same address before and after: traffic isn't going through
  the VPN.
- **No IPv6 leak.** It asks `api6.ipify.org` too. If your network has IPv6 and websites
  still see your real IPv6 address, the VPN file has no IPv6 (Proton's default files):
  download one with IPv6, or turn IPv6 off for that network.
- **No DNS leak** (Linux). The VPN's DNS servers must be the ones NetworkManager uses for
  everything that isn't a site's own domain. Skipped when the VPN service is set to use your
  own DNS.

A failed test never disconnects you; it only tells you. The test adds a few seconds to
connecting; turn it off to skip it.

**Kill switch.** With it on, a VPN service that drops (Wi-Fi change, server gone, laptop
woke up) doesn't let traffic out unprotected: the internet stays blocked until the VPN is
back. CatFlap notices within seconds, says so, and reconnects every 20 seconds; the card
and the tray menu have **Unblock internet** if you'd rather go without it. Disconnecting the
VPN service yourself, removing it or turning the setting off unblocks straight away, and a
restart always starts unblocked.

- **Linux:** a NetworkManager connection named *catflap kill switch* (a `dummy` interface,
  `cf-killswitch`) holds the same routing rules as the VPN service plus a catch-all route,
  with the worst possible metric, into an interface that drops everything. While the VPN is
  up its own route wins; when it drops, the catch-all is all that's left. Your local network
  (printers, the router), connected sites and the VPN's own servers stay reachable, so it
  can reconnect. If your DNS server is on the internet rather than your router, a VPN
  server given by name may not be found while blocked; most providers' files use addresses.
- **Windows:** the VPN service is installed with `0.0.0.0/0` and `::/0`, which turns on
  WireGuard's own *block untunneled traffic*. That also blocks your **sites** while the VPN
  service is on (CatFlap says so if you try to connect one); turn the kill switch off to use
  both. OpenVPN isn't supported on Windows anyway.

**Untrusted Wi-Fi.** In **Settings → Connect a VPN service on Wi-Fi I don't trust…**, tick
the box, pick the VPN service, and list your trusted networks (**Trust “…”** adds the one
you're on; **Add another…** types a name). Then:

- On any other Wi-Fi (a café, hotel, airport), CatFlap connects the VPN service by itself
  within a few seconds and says so.
- Back on a trusted network, or on a cable, it disconnects it again, but only if CatFlap
  connected it. A VPN service you connected yourself is never disconnected for you, and if
  another VPN service is already on, nothing changes.
- Disconnect it yourself on an untrusted network and CatFlap leaves it off until you join a
  different network. If connecting fails, it doesn't keep retrying on that network.

The Wi-Fi name comes from NetworkManager on Linux and `netsh wlan show interfaces` on
Windows. CatFlap only looks at it while this setting is on.

## How-to guides

### Choose what goes through the tunnel

Pick site networks by name, CIDR or VLAN id. Repeat `--network` for each one:

```bash
catflap provision home home --network LAN --network 20 --network 192.168.30.0/24
```

Without `--network`, `provision` shows a numbered checklist (in a terminal) or
lists the choices and stops (in a script). To change routes later:

```bash
catflap set home --route 192.168.1.0/24 --route 192.168.20.0/24
```

### Several sites, gateways and vendors at once

Each gateway has its own credentials, and each site profile has its own routes,
VPN subnet, endpoint, DNS and color:

```bash
catflap gateway add home   --vendor unifi --url https://192.168.1.1 --tofu
catflap gateway add ponsys --vendor unifi --url https://10.0.0.1 --tofu
catflap provision home home --network LAN
catflap provision ponsys office --network Servers --network Staff
catflap import ~/Downloads/cabin.conf cabin --vendor omada --route 192.168.50.0/24
catflap list        # grouped by gateway and vendor
```

CatFlap warns when two sites' networks or VPN subnets overlap. A good plan
is one VPN subnet per site:

```bash
catflap suggest-subnet 3     # -> 10.250.3.0/28
```

### Use a DDNS hostname instead of the WAN IP

During `provision`, CatFlap uses the gateway's DDNS hostname if one is set up,
otherwise its WAN IP. To change it:

```bash
catflap set home --endpoint home.example.net
```

### Resolve one internal domain through the tunnel (split DNS)

```bash
catflap set office --dns-domain ponsys.lan --dns-server 10.0.0.1
catflap set office --no-dns     # remove it again
```

Only `*.ponsys.lan` queries go to `10.0.0.1`. CatFlap never sets a catch-all `~`
domain, and refuses a DNS server that isn't inside a routed network.

### Several sites at once

Connect as many sites as you like; each gets its own tunnel, and only its own
networks go through it:
- **Different networks:** they simply work side by side.
- **The same networks at two sites** (e.g. both 192.168.1.0/24): only one can be
  up at a time. CatFlap offers to **switch** (disconnect the other and connect
  this one); on the command line, `catflap up <site> --switch`.
- **Only the VPN server address is the same** (UniFi often gives every site
  192.168.3.1): that's fine. CatFlap leaves that one address to the site that was
  connected first and checks the other connection by its handshake instead.

### Connect, disconnect, status

```bash
catflap check home      # pre-flight only
catflap up home         # pre-flight, connect, health check
catflap status
catflap down home
```

If the health check finds no handshake, CatFlap disconnects again and tells
you the likely cause. Your normal internet is never affected.
`--force` skips pre-flight errors; `--keep-on-failure` leaves a failing tunnel up
for debugging.

### Add a phone or tablet (QR code)

With a UniFi gateway added, **File → Add a phone or tablet (QR code)…** creates a VPN client
for another device on the router and shows a QR code. On the phone, install the WireGuard
app, tap **＋ → Scan from QR code**, and it's set up. Choose the router and site, name the
device (*Sam's phone*), tick the networks it should reach (or **Send all of the device's
internet through this site**), and keep **Use the site's DNS server** on to reach devices
by name. **Save .conf file…** saves the same config for a device that can't scan.

Nothing about the device is kept on this computer: its private key exists only in the code
on screen (so don't share a screenshot of it). Remove the device later in the UniFi app
(Settings → VPN → the WireGuard server's clients), or see it with
`catflap gateway clients`. Other brands can't create clients through their API; make the
phone's client in the router's own app. Command line: `catflap device-add GATEWAY "Sam's
phone" --network LAN` prints the QR code in the terminal (`-o phone.conf` also saves it).

QR codes use the small `segno` package, included in the Flatpak and Windows builds (RPM:
`sudo dnf install python3-segno` if available; pip: `pip install segno`). Without it the
dialog offers the .conf file instead.

### Revoke a device

```bash
catflap gateway clients home     # all clients on the server; this PC's are marked
catflap revoke home              # delete this device's client on the gateway + local profile
catflap remove home              # local only (e.g. the client was deleted in the UI)
```

Every device gets its own client and key (`catflap-<device>-<site>`), so one
lost laptop can be revoked without touching the others.

### Move CatFlap to another PC

```bash
catflap export ~/catflap-backup.json          # asks for a passphrase; AES-256-GCM encrypted
# on the new PC:
catflap import-bundle ~/catflap-backup.json   # recreates gateways, credentials and connections
```

The export contains gateways, API keys/passwords, profiles, private keys and
settings. **Importing merges** with whatever is already on the computer:
- **New** sites and gateways are added.
- **Identical** ones are recognised and left alone.
- **Same name, different settings:** you choose once for all of them:
  - **Keep mine:** this computer's version stays.
  - **Replace with imported:** the imported version replaces it.
  - **Keep both:** the imported site is added as "<name> (imported)"; a gateway
    becomes `<name>-imported`.

  On the command line: `--on-conflict keep|replace|both`. Connections are recreated on the new PC with all safety settings.
**Don't use the same profile on both PCs at the same time**, because they would
fight over one key (problem #11). If you're adding a *second* PC rather than
replacing one, copy only the gateways and provision fresh clients:

```bash
catflap export ~/gateways.json --gateways-only
# on the second PC:
catflap import-bundle ~/gateways.json
catflap provision home home --network LAN
```

For scripts, set `CATFLAP_PASSPHRASE` instead of typing the passphrase. `--plaintext`
writes an unencrypted file; avoid it.

### Re-apply settings

If someone edited the connection in KDE's network settings, or after an upgrade:

```bash
catflap apply home
catflap apply --all
```

## Using the app

Start **CatFlap** from your application menu (or run `catflap-tray`; add
`--minimized` to start hidden in the tray).

### First start

A short setup guide opens the first time:

1. **Welcome.** What CatFlap does, in plain words.
2. **Choose a look,** with a live example of each:
   - **Basic:** one big card per site with a **Connect** button. Best if you
     just want it to work.
   - **Advanced:** tables with every detail (routes, endpoints, gateways, checks)
     and all the management tools.

   Switch any time from **View → Basic / Advanced** or the link at the bottom
   of the window.
3. **Add your first site.** The *Add a site* guide starts right away.

You can run the setup guide again from **Help → Setup guide…**.

### Adding a site (the guide)

**File → Add a site…**, the **Add a site** button, or **Add a site…** in the tray
menu. The guide asks one thing at a time:

1. **What kind of router is at the site?** UniFi, TP-Link Omada, Alta Labs, or
   another WireGuard router. If you've already added a UniFi console, you can
   pick it.
2. **UniFi (automatic):**
   - **Connect to UniFi:** *Through the UniFi cloud* (default) with a key you've
     already saved, or the exact steps to create a unifi.ui.com API key in the right
     site group; or
     *Directly* when you're on the console's network. No router address is
     needed for the cloud.
   - **Which console?** A list of the consoles in that key's site group.
   - **Which site?** If the console manages several.
   - **VPN server check.** If the console has no WireGuard server yet, or it was
     never applied, the page shows exactly what to click and has a **Check
     again** button. It also warns in plain words about CGNAT or a second router
     in front.
   - **What do you want to reach?** Tick the networks. Networks that clash with
     the one you're on now are marked.
3. **TP-Link Omada / other: type the details.** CatFlap shows this computer's
   public key and the exact steps to add it as a WireGuard peer on the router.
   You type back four values: the router's public key, the site's internet
   address, the port, and this computer's VPN address.
4. **Alta Labs / other: pick a WireGuard file.** The page says exactly where to
   get it for that brand.
5. **What do you want to reach?** (Omada / Alta / other) Networks from the file
   are pre-ticked. Add others as e.g. `192.168.1.0/24`; the page says where to
   find them for that brand.
6. **Name and color:** e.g. "Home", "Mum's house". The color is used by the tray
   icon while connected. Tick *Connect as soon as it's set up* if you like.
7. **Done:** a summary of what was set up and how it's kept safe.

**Add a gateway…** (File menu, or the Gateways tab in Advanced) adds a UniFi
router without adding a site yet.

### Basic view

One card per site and VPN service (and one for AdGuard, if installed: see
[AdGuard Ad Blocking](#adguard-ad-blocking-linux)): its name, its color, its state (*Connected*, *Not
connected*, or *Couldn't connect: <reason>*), and one **Connect / Disconnect**
button. The red **✕** on the right of a card removes that site: CatFlap asks first
(*Cancel* is the default, so pressing Enter never deletes anything), offers to also
delete this computer's access on the router when it can, and disconnects the site
before removing it. With no sites yet, it shows a big **Add your first site** button.

### Advanced view

- **Sites tab:** a table (site, gateway, status, interface, routes, endpoint)
  and a details pane (tunnel address, VPN subnet, split DNS, device/client id,
  traffic, warnings, last check results). Buttons:
  - **Connect / Disconnect**
  - **Run checks:** pre-flight only.
  - **Edit…:** name, DDNS name, networks, split DNS.
  - **Color…**
  - **Re-apply settings**
  - **Remove…:** from this computer only, or also delete this computer's access
    on the router.
- **Gateways tab:** your routers, with **Change API key…**, **Remove gateway…**
  and **Add gateway…**.

### Tray icon

- **The icon:** the app's cat, sitting in its tunnel and reaching up.
  - **Grey outline:** nothing connected.
  - **Solid icon with a green dot:** connected. With several sites connected, the
    dot shows how many. The tile color is set under **Settings → Tray icon when
    connected**:
    - **Site colors** (default): the site's own color, or a blend of all connected
      sites' colors.
    - **Cycle through site colors:** fades from one site's color to the next.
    - **Blue:** always the blue app icon.
  - **Grey outline with a red dot:** the last connection attempt failed.
  - **Shield in the top-left corner** (Linux, only with AdGuard for Linux installed):
    AdGuard's state; see [AdGuard Ad Blocking (Linux)](#adguard-ad-blocker-linux).
- **Clicking it:**
  - **Left-click** shows or hides the window.
  - **Right-click** lists your sites, then VPN services, then AdGuard, with their
    status. Click one to connect or disconnect it (AdGuard: turn it on or off); each
    shows a short status (*Connected*, *Not connected*, *You're here*…). The menu also
    has **Add a site…**, **Add a VPN service…**, **Open CatFlap**,
    **Check for updates…** (it reads **Update to X.Y…** once a newer version is
    known) and **Quit**.
- **Notifications** on connect, disconnect and failure, with the reason in plain words.
- **A connection that stops answering.** WireGuard stays "connected" even when the other
  end no longer replies (the router's address changed, it restarted, or the internet
  dropped at one end). When nothing has come back for 3 minutes, CatFlap shows
  *⚠ Not answering* and reconnects it (at most every 10 minutes). Turn that off under
  **Settings → Reconnect a site that stops answering**; you then get a notification and a
  **Reconnect** item in the tray menu instead.

### AdGuard Ad Blocking (Linux)

CatFlap doesn't block ads itself. If you've installed **AdGuard for Linux** (the
`adguard-cli` app from adguard.com, with your license activated), CatFlap lists AdGuard
**like any other connection**, and gives it the controls the AdGuard Windows app has.
Nothing appears if it isn't installed.

**Where it shows up:**

| Place | What you see |
|---|---|
| Basic view | An **AdGuard Ad Blocking** card (after your sites and VPN services) with its shield and state. **Turn off / Turn on / Resume** works like Connect / Disconnect; **Pause ▾** (while protecting) pauses it for 5 min, 30 min, 1 hour or until you resume; **Update to X** appears in the card when an update is out; **⋯** opens the AdGuard menu |
| Advanced view | An **AdGuard Ad Blocking** row in the Sites table, with **Turn off/on**, **Check HTTPS filtering…** and **AdGuard ▾** (the AdGuard menu); the details pane shows `adguard-cli status` |
| Tray menu | Under *Ad blocking*: **AdGuard: <state> (Turn off)** (click to turn it on/off, like a site), **⬆ Update AdGuard to X…** when there's an update, and **AdGuard options ▸** (the AdGuard menu) |
| Menu bar | An **AdGuard** menu (the AdGuard menu) |

**The AdGuard menu** is the same everywhere:

- **Turn off / Turn on / Resume AdGuard now**
- **Pause:** *for 5 minutes / 30 minutes / 1 hour / until I resume*. CatFlap turns it back on
  when the time is up (CatFlap must be running then). If AdGuard is started some other way
  while paused, the pause is forgotten.
- **Updates:** one action, *Update AdGuard and its filters* (*⬆ Update AdGuard to X and
  its filters…* when a new version is out). Without a new version it updates the filters in
  the background; if that turns up a new version, or one was already known, the update runs
  in a terminal so you can see progress and type your password if asked. AdGuard can't
  update while it's running, so CatFlap stops it, updates, starts it again and updates the
  filters. CatFlap checks for new AdGuard versions as it polls and notifies you once per
  version. **Filters update by themselves once a day** (`catflap adguard update-filters`
  does it now); if AdGuard stops while they update, CatFlap starts it again.
- **HTTPS filtering:** *Why am I still seeing ads?…* (below), *Check HTTPS filtering…*,
  *Exclude an app from HTTPS filtering…*,
  *Set up the HTTPS filtering certificate…* (`cert`, in a terminal).
- **More:** *Show filter lists*, *Connect the AdGuard browser extension*
  (`install-browser-integration`), *License information*, *Start AdGuard when the computer
  starts…* (`install-service`), *Run AdGuard setup in a terminal…* (`configure`), *Keep
  AdGuard on* and *Show AdGuard's shield on the tray icon*.
- **Keep AdGuard on (start it again if it stops)**, on by default: if AdGuard stops without
  you turning it off or pausing it in CatFlap (an update, a crash, another program),
  CatFlap starts it again within a minute. This also covers start-up: if AdGuard was on
  before you restarted the computer, CatFlap starts it. It keeps trying every minute for 5
  minutes (AdGuard can take a while at boot), then says what `adguard-cli start` reported,
  retries every 10 minutes. The warning has a *Start AdGuard in a terminal* button (also
  in the tray menu, under AdGuard, while AdGuard is off) that shows what goes wrong. In automatic mode AdGuard needs root to start; without AdGuard's own
  boot service that means a password every time.
- **Start AdGuard when the computer starts…** installs AdGuard's boot service
  (`adguard-cli install-service`) in the background, asking for your password once in a
  window, then checks it's installed and AdGuard is running. CatFlap does this by itself
  (once) when it finds the service missing, and when AdGuard won't start because of it;
  and *Why am I still seeing ads?* has a *Starts with the
  computer* row that Fix all includes. Turning AdGuard off in CatFlap
  is respected until you turn it back on.

**Why am I still seeing ads?** (`catflap adguard ads-check`). AdGuard for Linux comes with
much less switched on than the Windows app, so the same license blocks fewer ads. This
check compares your settings with the Windows app's and offers a fix for each difference
(**Fix all** does them together; `catflap adguard ads-fix` from a terminal). Restart your
browsers afterwards.

| Check | Why it matters |
|---|---|
| Automatic proxy mode | AdGuard's Linux default is *manual*: only apps set to use its proxy are filtered, so browsers aren't, and HTTP/3 bypasses it |
| Ad blocking and HTTPS filtering on | Nearly every ad comes over HTTPS |
| Filter lists: Base, Tracking Protection, URL Tracking, Quick Fixes | What the Windows app turns on; Quick Fixes keeps YouTube blocking working |
| Search ads (Useful Ads filter) | Shown as information: it allows search ads on purpose |
| AdGuard Extra | Stops sites that re-insert ads after they're blocked |
| HTTP/3 blocked | Chrome-family browsers won't accept AdGuard's certificate over HTTP/3; blocked, they use HTTP/2, which is filtered |
| DNS filtering with the AdGuard DNS filter | Blocks ad servers for every app, and lets AdGuard block Encrypted Client Hello |
| Encrypted Client Hello blocked | ECH hides the page from AdGuard, which then passes it through unfiltered |
| Firefox / Chrome own encrypted DNS | Goes around AdGuard's DNS; CatFlap switches Firefox's off (in `user.js`); Chrome's you turn off in its settings |
| Browsers AdGuard doesn't know | Zen, Floorp, Thorium… aren't in AdGuard's browser list, so their HTTPS isn't filtered; CatFlap adds the running ones |

**The shield on the tray icon** (top-left; the VPN dot stays bottom-right):

| Shield | AdGuard |
|---|---|
| Red outline with **!** | Flatpak: AdGuard runs, but CatFlap needs permission to control it |
| Green with a tick | Protecting |
| Amber with a pause mark | Paused (by CatFlap's **Pause**) |
| White with a grey slash | Turned off |
| None | Not installed, or the shield is turned off in Settings |

Hovering the icon says the same in words (*AdGuard: Paused, 8 min left*). *Show
AdGuard's shield on the tray icon* in the AdGuard menu hides the shield.

AdGuard works together with sites and VPN services: it filters on this computer before
traffic goes into any tunnel.

Tested with AdGuard CLI 1.5.

**If AdGuard asks for your password** (its automatic proxy mode uses `sudo`): CatFlap
lets sudo ask in a window when a graphical password helper is installed
(`ksshaskpass` on KDE: `sudo dnf install ksshaskpass`). Without one, CatFlap offers to
open a terminal to run the command.

**Flatpak:** AdGuard is outside CatFlap's sandbox. As soon as CatFlap notices AdGuard
running on the computer (its proxy answers, or it re-signs HTTPS), it pops up the one
command to run, with **Copy** and **I've run it: Restart CatFlap**. Until it's allowed,
CatFlap asks at every start (unless you tick *Don't ask again*), shows a red **!** shield
on its tray icon, and the AdGuard card, row and tray line say *CatFlap needs permission
to control it* with an **Allow…** button. The command
(it lets CatFlap run commands outside the sandbox; the RPM doesn't need it):

```bash
flatpak override --user --talk-name=org.freedesktop.Flatpak io.github.samschultzponsys.CatFlap
```

**Windows:** the AdGuard app has its own tray icon, so CatFlap only lists it under
**Settings → Check for other VPN software…** as *works alongside CatFlap*.

#### HTTPS filtering

HTTPS filtering lets AdGuard block ads inside encrypted connections. It does that by
re-signing every HTTPS connection with **its own certificate**. Anything that doesn't
trust that certificate breaks: sites show certificate errors, and apps fail to connect.
On Linux, several separate places decide what's trusted, which is why turning it on
often breaks things:

| Where | Used by | Notes |
|---|---|---|
| System certificates | curl, dnf, Python, CatFlap; on Fedora also Fedora's own Firefox and Chrome | Fixing needs your password |
| Each Firefox-family profile | Firefox from Flathub or mozilla.org, LibreWolf, Floorp, Zen, Thunderbird | Each profile has its own list |
| `~/.pki/nssdb` (and the same inside each Flatpak browser) | Chrome, Chromium, Brave, Edge, Vivaldi | Flatpak browsers never see the system list |
| The app itself | Apps that pin certificates (banking, some games and chat apps, Electron/Node/Python tools with their own list) | Can't be fixed by trusting: exclude the app |

By default AdGuard filters HTTPS **only in browsers** (its `proxy.yaml` ends with a
`'*'` → `bypass_https` rule), so other apps, CatFlap included, aren't affected; the check
says so, and lists non-browser apps with their own store (Steam, Discord…) as information.

**AdGuard ▸ Check HTTPS filtering…** checks all of these and lists each with ✔ / ✖, and a
**Fix** button where CatFlap can fix it:

- **Trust it (asks for your password):** copies AdGuard's certificate into the system
  store (`/etc/pki/ca-trust/source/anchors` + `update-ca-trust` on Fedora,
  `/usr/local/share/ca-certificates` + `update-ca-certificates` on Debian/Ubuntu).
- **Add to this browser:** adds it to that browser profile with `certutil` (install
  `nss-tools` on Fedora, `libnss3-tools` on Debian/Ubuntu). Restart the browser afterwards.
- **Exclude CatFlap from HTTPS filtering / Exclude an app…:** adds the app to the `apps`
  section of AdGuard's `proxy.yaml` with `action: bypass_https` (or `bypass` to skip
  filtering it entirely), keeps `proxy.yaml.catflap-backup`, and restarts AdGuard. Use the
  program's executable name; `*` matches anything. CatFlap runs as Python, so excluding
  CatFlap means excluding `python3*`.
- **Show certificate file:** CatFlap saves AdGuard's certificate to
  `~/.cache/catflap/adguard-personal-ca.pem` for importing by hand.

If CatFlap can't find AdGuard's certificate at all, the check offers **Run AdGuard's
certificate setup** (`adguard-cli cert`, in a terminal); click **Check again** when it's
done. CatFlap gets AdGuard's certificate from `http://local.adguard.org/cert`, a page AdGuard
itself answers while it's filtering, so turn protection on before checking.

**Your gateways and HTTPS filtering.** CatFlap pins your gateway's certificate, so it
refuses to talk to a gateway whose connection AdGuard re-signs, rather than send your API
key through it. It tells you that's what's happening, and the HTTPS check offers to
exclude CatFlap. On Windows, turn off HTTPS filtering for `catflap.exe` in AdGuard, or add
the gateway's address to AdGuard's HTTPS exclusions.

### Window and settings

- **Minimize / close:** minimizing hides the window to the tray. Closing it asks
  **Keep running in tray** or **Quit CatFlap**, with *Remember my choice*.
  **Settings → Ask again what the close button does** brings the question back.
  Connected sites stay connected either way.
- **Settings:** *Start CatFlap when I log in*, *Check for updates automatically*,
  on Linux *Keep sites in the system's VPN list* (see below), *Run a leak test when a VPN
  service connects* (and the other [VPN service extras](#optional-extras-for-vpn-services)),
  *Check for other VPN software…* and *Tray icon when connected*. AdGuard has its own
  **AdGuard** menu.
- **File:** *Export everything…* and *Import from another computer…* (locked with
  a passphrase).
- **Help:** *Setup guide…*, *Check for updates…*, **Copy diagnostics…** (see
  [Troubleshooting](#copy-diagnostics)), and *About* (version, and **how CatFlap was
  installed**).

The window picks up changes made with the command line within a few seconds.

**Keep sites in the system's VPN list** (Linux, on by default). CatFlap saves each site
as a NetworkManager connection named *catflap ‹site›*, so it also appears in your
desktop's network/VPN menu. These connections never start on their own. Connecting from
the system menu works, but skips CatFlap's checks (already on site, same addresses as
the network you're on, sites that clash), so prefer CatFlap. Turn this setting off and
a site is listed there only while it's connected: CatFlap removes the entry when you
disconnect (or when it notices the site was disconnected elsewhere) and re-creates it
the next time you connect. Quitting CatFlap doesn't disconnect anything. Windows tunnels
never appear in a system VPN list, so the setting isn't shown there.

**One CatFlap at a time.** Starting CatFlap while it's already running (from the app
menu, or again at login) just opens the running one's window. If the copy that's
running is an older version, the new one says so and how to close it (*Quit* from its
tray icon, or `flatpak kill io.github.samschultzponsys.CatFlap`).

## Command reference

Global options: `--json` (machine-readable output), `-V/--version`.
Exit codes: `0` ok, `1` error, `2` usage, `3` checks failed.

| Command | What it does |
|---|---|
| `catflap version` | Version and install method |
| `catflap update [--check] [-y]` | Check for a new release; update automatically or show how |
| `catflap cleanup [--yes] [--runtimes]` | List (and remove) old or duplicate CatFlap installs; also deletes old update downloads and fixes a stale start-at-login entry |
| `catflap gateway add NAME --vendor {unifi,omada,alta,generic} [--cloud [--console C] [--key-from GATEWAY]] [--url URL] [--tofu \| --fingerprint FP \| --ca-file F \| --insecure] [--api-key-stdin] [--username U] [--password-stdin] [--legacy-controller]` | Add or update a gateway |
| `catflap gateway consoles [--key-from GATEWAY]` | List the UniFi consoles a unifi.ui.com key covers |
| `catflap gateway list` | List gateways |
| `catflap gateway remove NAME` | Remove a gateway and its stored credentials |
| `catflap gateway set-key NAME [--password] [--stdin] [--expires YYYY-MM-DD]` | Replace the stored API key or password; `--expires` remembers when the key runs out (warned two weeks ahead) |
| `catflap gateway check-keys` | Test every gateway's API key; report expired, expiring or refused ones |
| `catflap gateway sites NAME` | List sites |
| `catflap gateway networks NAME [--site S] [--check-local]` | List networks; flag ones that clash with where you are now |
| `catflap gateway clients NAME [--site S]` | List VPN clients (devices); this PC's are marked |
| `catflap provision GATEWAY NAME [--site S] [--network N]… [--device D] [--server S] [--endpoint H] [--dns-domain D --dns-server IP] [--color C] [--replace] [--no-install]` | Create a client for this device and the connection |
| `catflap import FILE NAME [--vendor V] [--route CIDR]… [--gateway G --site S --network N…] [--endpoint H] [--dns-domain …] [--color C] [--replace] [--no-install]` | Safely import a `.conf` |
| `catflap vpn-add FILE [NAME] [--label L] [--username U] [--password-stdin] [--own-dns] [--color C] [--replace] [--no-install]` | Add a VPN service from its WireGuard `.conf` or OpenVPN `.ovpn` (prints every setting in the file). Password: `--password-stdin`, `CATFLAP_VPN_PASSWORD`, an `auth-user-pass` file next to the `.ovpn`, or a prompt |
| `catflap list` | Sites grouped by gateway (VPN services on their own), with status |
| `catflap show NAME` | Show a profile |
| `catflap set NAME [--endpoint H] [--route CIDR]… [--color C] [--ping-target IP] [--dns-domain D --dns-server IP \| --no-dns]` | Change a profile |
| `catflap apply NAME \| --all` | Re-create the OS connection from the profile |
| `catflap check NAME [--offline]` | Pre-flight checks only |
| `catflap up NAME [--force] [--keep-on-failure]` | Connect |
| `catflap down NAME` | Disconnect |
| `catflap status [NAME]` | Status, bytes, handshake age (when readable) |
| `catflap remove NAME [--revoke]` | Remove a profile (and optionally its client on the gateway) |
| `catflap revoke NAME` | Revoke on the gateway and remove locally |
| `catflap export FILE [--gateways-only] [--plaintext]` | Export everything, encrypted |
| `catflap import-bundle FILE [--overwrite] [--no-install]` | Import an export |
| `catflap suggest-subnet N` | Suggest `10.250.N.0/28` and check it's free |
| `catflap device-add GATEWAY DEVICE [--site S] [--network N]… [--all-traffic] [--no-dns] [-o FILE] [--no-qr]` | Create a client for another device (phone, tablet) and print its QR code |
| `catflap vpn-server NAME [list \| ping \| add FILE [--label L] \| use ID \| remove ID \| fastest on\|off]` | A VPN service's saved servers (`*` marks the one in use; `ping` measures them) |
| `catflap diagnostics [-o FILE]` | Print (or save) a report for asking for help; no keys or passwords |
| `catflap tray [--minimized]` | Start the tray app |
| `catflap adguard [status]` | AdGuard for Linux: its state (*Protecting*, *Paused…*, *Turned off*), and whether an AdGuard update is available |
| `catflap adguard on \| off` | Turn AdGuard protection on or off |
| `catflap adguard pause [MINUTES\|forever]` | Pause protection; the tray app resumes it when the time is up |
| `catflap adguard resume` | End a pause now |
| `catflap adguard https-check` | Check everything HTTPS filtering needs (exit 3 if something needs fixing) |
| `catflap adguard exclude APP [--all]` | Exclude an app from HTTPS filtering (`--all`: from all filtering) |

Environment variables: `CATFLAP_API_KEY`, `CATFLAP_PASSWORD`, `CATFLAP_PASSPHRASE`
(secrets for non-interactive use), `CATFLAP_CONFIG_DIR` (state location),
`CATFLAP_SECRETS=file` (use a 0600 file instead of the keyring, e.g. headless),
`CATFLAP_WIREGUARD_EXE` (Windows: use this `wireguard.exe` instead of CatFlap's engine),
`CATFLAP_INSTALL_METHOD` (override install-method detection),
`CATFLAP_BACKEND=dbus|nmcli` (choose the NetworkManager backend), `CATFLAP_ALLOW_ROOT=1`
(allow running as root; not recommended).

## What CatFlap enforces (and why)

Each item maps to a numbered problem in [docs/TEST-CHECKLIST.md](docs/TEST-CHECKLIST.md).

| # | Problem | What CatFlap does |
|---|---|---|
| 1 | Server never "Created" → no handshake | Checks the server exists and is applied before provisioning; health check after connect; names the cause |
| 2 | Interface name ≤ 15 chars / no spaces | `cf-<name>` sanitized and de-duplicated; verified after import |
| 3 | Full tunnel blackholes internet | `0.0.0.0/0` and `::/0` removed; `never-default`; only chosen networks routed. (VPN services are full tunnels on purpose, in their own routing table, with sites and the local network routed around them) |
| 4 | DNS hijack via `~` search domain | DNS removed; `dns-search` cleared on IPv4 and IPv6 and **read back to verify** |
| 5 | Gateway's ULA IPv6 | IPv6 addresses and routes dropped; `ipv6.method disabled` |
| 6 | Idle tunnel drops behind NAT | `PersistentKeepalive = 25` |
| 7 | Autoconnect at login | `connection.autoconnect no` |
| 8 | Subnet overlaps (local LAN, other tunnels, duplicate VPN subnets). Several sites can be connected at once as long as their networks don't overlap | Same addresses where you are as at the site: connects anyway, routing around your own address and local router. Clashes with another active tunnel are blocked. Warnings; `suggest-subnet` |
| 9 | Dynamic WAN IP | Uses DDNS hostname when available; warns on raw IP or stale DDNS |
| 10 | CGNAT | Compares gateway WAN IP to 100.64.0.0/10 and private ranges; warns or blocks |
| 11 | Shared `.conf` between devices | Keys generated per device on the device; duplicate keys refused; per-device revoke |
| 12 | Site-to-site interplay / on-site | Blocks when you're on the site's LAN or the site is already reachable (e.g. Site Magic) |
| 13 | Running as root | Runs as your user; state in your home; polkit authorizes NetworkManager |

## Where things are stored

| What | Linux | Windows |
|---|---|---|
| Gateways, profiles, settings | `~/.config/catflap/state.json` (0600); Flatpak: `~/.var/app/io.github.samschultzponsys.CatFlap/config/catflap/` | `%APPDATA%\catflap\state.json` |
| API keys, passwords, WireGuard private keys | System keyring (service `catflap`) | Windows Credential Manager |
| Keyring fallback (`CATFLAP_SECRETS=file`) | `~/.config/catflap/secrets.json` (0600) | same folder |
| The live connection | NetworkManager connection `catflap <name>` | `%LOCALAPPDATA%\catflap\tunnels\cf-<name>.conf` + tunnel service `WireGuardTunnel$cf-<name>` |
| OpenVPN certificates (VPN services) | `~/.cert/catflap/<name>/` (0600); the `.ovpn` itself and the password are in the keyring | – (OpenVPN isn't supported on Windows yet) |
| WireGuard engine | – (NetworkManager has WireGuard built in) | `C:\Program Files\CatFlap\WireGuard\` (`wireguard.exe`, `wg.exe`) |
| Log file (its end is in *Copy diagnostics*) | `~/.local/state/catflap/catflap.log`; Flatpak: `~/.var/app/io.github.samschultzponsys.CatFlap/.local/state/catflap/` | `%LOCALAPPDATA%\CatFlap\logs\catflap.log` |

Private keys are generated on the device. With `provision`, the gateway only
ever sees the public key.

## Updates and versioning

- Versions are **`MAJOR.MINOR`**. The minor number runs 0–9 and then rolls over:
  `1.1 → 1.2 → … → 1.9 → 2.0`. Every release is tagged `vMAJOR.MINOR`.
- CatFlap checks GitHub for a newer release every time it starts and every 6 hours while
  it runs (**Settings → Check for updates automatically**).
- **Settings → Install updates automatically** (on by default) installs a new version by
  itself and restarts CatFlap into it, with a short notification; connected sites stay
  connected. That works with no click on **Windows**, with **pip / pipx**, and with the
  **Flatpak** once you've allowed it to run commands on your computer (below). An **RPM**,
  **.deb** or **system-wide Flatpak** needs your administrator password, so for those the
  update window opens instead: one click and your password. If something is connecting or
  a window is open, it waits a minute. Turn the setting off to always get the update
  window first. If an automatic install fails, the update window opens with what's left
  to do.
  `catflap update --check` checks on demand; `catflap update -y` installs.
- CatFlap **detects how it was installed** and updates accordingly. The method is
  shown by `catflap version` and in **Help → About**:

| Installed via | Automatic update | Manual command |
|---|---|---|
| RPM | `pkexec dnf install <release rpm>` | `sudo dnf install <release rpm URL>` |
| .deb | `pkexec apt-get install ./<deb>` | `sudo apt install ./catflap-<v>_all.deb` |
| Flatpak | downloads the new bundle to `~/Downloads`; installs it too if you allowed it (below), into the **same installation** (user or system) the running copy came from | `flatpak install --user -y ~/Downloads/catflap-<v>.flatpak` (`--system` for a system-wide install) |
| pipx | `pipx install --force <wheel>` | same |
| pip | `pip install --upgrade <wheel>` | same |
| Windows installer | downloads and runs the installer | download from the release page |
| Source checkout | – | `git fetch --tags && git checkout v<version>` |

**Updates through Discover or GNOME Software (Flatpak).** Each release is also published to
CatFlap's own signed Flatpak repository at
[samschultzponsys.github.io/catflap](https://samschultzponsys.github.io/catflap/). Add it once
and your software center updates CatFlap like any other app (your sites and settings are
kept):

```bash
flatpak install --user --reinstall https://samschultzponsys.github.io/catflap/io.github.samschultzponsys.CatFlap.flatpakref
```

`.flatpak` bundles from that release on set this up when you install them. *(For the
repository's owner: it's published once `scripts/setup_flatpak_repo.sh` has created the
signing key and turned on GitHub Pages; until then releases skip it.)*

**Updating from the app.** **Help → Check for updates…** (or clicking the
"update available" notification) opens the update window. It shows:

- what's new
- the **exact commands** to update by hand, with **Copy commands** and **Open
  download page** buttons
- one button to update for you

When the update is installed, CatFlap **restarts by itself** after a short
countdown (**Don't restart now** cancels it), or you can click **Restart
CatFlap**. It closes the app and opens the new version. Connected sites stay
connected. After the restart, CatFlap confirms the version it is now running, or
tells you if the update wasn't installed yet.

**Installed some other way?** CatFlap checks every minute whether a newer version was
installed (by a command in a terminal, Discover or dnf, with or without the update
window open) and restarts into it by itself, with a short notification. The new copy
waits until the old one has completely exited before it starts, so the tray icon comes
back reliably.

**Flatpak specifics.** A sandboxed app can't install updates on the host by
itself, so **Download and install** downloads `catflap-<v>.flatpak` to
`~/Downloads` and shows the one remaining command:

```bash
flatpak install --user -y ~/Downloads/catflap-<v>.flatpak
```

Run it in a terminal. CatFlap checks every few seconds which version is
installed, and as soon as the install finishes it closes and reopens as the new
version by itself. The restart uses the Flatpak portal's "latest version"
launch, so the reopened app really is the new one. To let CatFlap
run the install command itself, grant this once (it lets the app run commands
on the host, so it's off by default):

```bash
flatpak override --user --talk-name=org.freedesktop.Flatpak io.github.samschultzponsys.CatFlap
```

### Old or duplicate installs

Over time a computer can end up with more than one CatFlap: a Flatpak in both the user and
the system installation (older versions of the updater always installed for the user,
even when CatFlap came system-wide), or a Flatpak next to an RPM, pip or pipx copy. Each
adds a CatFlap entry to the app menu, and an old one may start instead of the new one.

With **Settings → Look for old or duplicate CatFlap installs** on (the default), CatFlap
looks once at its first start and after every update, and **Settings → Clean up old CatFlap
installs now…** looks any time. Then:

- **Without asking**, it deletes update files it downloaded earlier (old
  `catflap-<v>.flatpak` / `.rpm` / `-setup.exe` files in Downloads and temporary folders)
  and, if *Start CatFlap when I log in* is on but the login entry starts a different or
  missing copy, points it back at this one.
- **It asks** before removing anything else: a list of the other copies it found, each
  with a ticked checkbox (the copy you're running is never listed), plus, for Flatpak
  users, *Also remove unused Flatpak runtimes* (old runtime versions no app uses any more).
  Copies you untick aren't offered again automatically. Removing a system-wide Flatpak, an
  RPM or a .deb asks for your password. Your sites, VPN services and settings are shared
  by every copy, so nothing is lost.

The Flatpak needs the same one-time permission as for automatic updates to see other
installs. Command line: `catflap cleanup` lists them, `catflap cleanup --yes [--runtimes]`
removes them.

Maintainers: `scripts/bump_version.py` moves to the next version (with rollover)
in every file. Then add a `CHANGELOG.md` entry and push to `main`: the release
workflow sees the new version, builds everything and creates tag `v<version>`
and the release. Pushing a `v<version>` tag works too.
The release workflow attaches these files, each named with the version, to the
GitHub release: `catflap-<v>.tar.gz`, `catflap-<v>-py3-none-any.whl`,
`catflap-<v>-1.noarch.rpm` (about 100 KB each) and `catflap-<v>.flatpak` (about
12 MB). All releases and their files are kept.

**Keeping GitHub usage low:**

- Release files don't count against Actions or Packages storage.
- The only Actions storage is the files passed between release jobs, which
  expire after one day.
- No caches, no GitHub Packages, and no binaries in git.
- CI runs one Linux job, only on `main` and pull requests. It skips docs-only
  changes and cancels superseded runs.
- Windows tests and the Flatpak build run once per release.

## Ansible

Every command works without prompts, supports `--json` and returns meaningful exit codes:

```yaml
- name: Add the home gateway
  ansible.builtin.command:
    cmd: catflap gateway add home --vendor unifi --url https://192.168.1.1 --fingerprint "{{ home_fp }}" --api-key-stdin
    stdin: "{{ vault_unifi_api_key }}"
  become: false
  no_log: true

- name: Provision this laptop
  ansible.builtin.command: >
    catflap --json provision home home --network LAN --device {{ inventory_hostname }}
  become: false
  register: cf
  changed_when: true
  failed_when: cf.rc != 0 and 'already exists' not in cf.stdout
```

Run these tasks as the desktop user (`become: false`). Without a desktop session,
also set `CATFLAP_SECRETS=file`.

## Troubleshooting

### Copy diagnostics

**Help → Copy diagnostics (for asking for help)…** (or `catflap diagnostics`) collects one
plain-text report and copies it to the clipboard: CatFlap's version and install type, every
connection's settings and state, the last message for each, CatFlap's settings, AdGuard's
status, and this computer's routing rules, routes and DNS (Linux: `ip rule`, `ip route`,
NetworkManager and `resolvectl`; Windows: `route print` and `netsh`). It never contains keys
or passwords: those stay in the keyring, and anything that looks like a key is replaced by
`<key>`. It does contain your connections' addresses, so share it only with whoever's
helping you.

### Other VPN software

CatFlap looks for other VPN software that can interfere **the first time it starts and
after every CatFlap update**, and whenever you choose **Settings → Check for other VPN
software…**. It shows one list of what it found, with what each one can do and these
checkboxes per item:

- **Uninstall** (Windows): runs that program's own uninstaller when you click
  **Uninstall N and close** (Windows may ask for permission).
- **Hide tray icon (keep the app)**: WireGuard app only.
- **Don't warn again**: the automatic check stays quiet about that program *at that
  version*. If it's updated to a newer version, CatFlap mentions it again.

**Settings → Check for other VPN software…** always lists everything it finds, including
programs you chose not to be warned about (their box is ticked; untick it to be warned
again). On Windows it looks at installed programs; on Linux at the network interfaces
other VPNs create, so it only sees them while they're running. To remove one on Linux,
use your software center or package manager.

| Software | What can go wrong | What to do |
|---|---|---|
| WiFiman Desktop (Teleport) | Changes routes and DNS too | CatFlap offers to uninstall it (Windows) |
| WireGuard app (Windows) | Second app and tray icon; its tunnels can route the same networks | CatFlap offers to uninstall it or hide its tray icon |
| Tailscale, ZeroTier, NetBird | Subnet routes / exit nodes can route the same networks as a site | Turn those routes off while connected if they clash |
| NordVPN, ExpressVPN, Surfshark, Proton VPN, Mullvad, PIA, Windscribe, CyberGhost, IPVanish, Cloudflare WARP | Full tunnel takes all traffic and DNS; kill switch / "block LAN" can block CatFlap | Disconnect it, or turn on split tunneling / allow LAN |
| Cisco Secure Client/AnyConnect, GlobalProtect, FortiClient, Zscaler, Ivanti/Pulse, Check Point | Work VPNs enforce their own routes and DNS and may block other VPNs | Use CatFlap while it's disconnected |
| OpenVPN | A profile can route the same networks (or everything) | CatFlap warns about overlaps when you connect |
| AdGuard VPN | Full tunnel, like the VPNs above | Disconnect it, or use its exclusions for your sites' networks |
| AdGuard Ad Blocker (Windows), AdGuard for Linux | Nothing: listed as *works alongside CatFlap*, never warned about. Only its HTTPS filtering can get in the way of a gateway | See [HTTPS filtering](#https-filtering) |

Whatever is installed, CatFlap's pre-connect check still catches the actual clash (two
tunnels or a local network routing the same addresses) and tells you which one.

| Message | Meaning / fix |
|---|---|
| *No WireGuard handshake (N bytes sent, 0 received)* | Server not created/applied (#1); UDP port not forwarded / CGNAT (#10); stale endpoint (#9); client revoked or its key used elsewhere (#11) |
| *The network you're on now uses the same addresses as …* | Not an error: CatFlap connects with a workaround. Everything at the site is reachable except your own address and your local router's. To avoid it entirely, give the site a less common range (e.g. 10.20.x.0/24) |
| *You're at <site> right now* / *reachable without the tunnel* | You're on site, or linked via Site Magic: no VPN needed |
| *Polkit denied the change* | Run as your desktop user in an active session, not with sudo or SSH |
| *the UniFi classic API refused the API key* | Add a local admin with `--username`, or use `catflap import` |
| *gateway TLS certificate changed* | The console's certificate changed; re-pin with `catflap gateway add … --tofu` |
| *AdGuard's HTTPS filtering is intercepting the connection to …* | Exclude CatFlap from AdGuard's HTTPS filtering (Linux: tray → AdGuard → Check HTTPS filtering…, or `catflap adguard exclude 'python3*'`; Windows: in AdGuard, turn off HTTPS filtering for `catflap.exe`) |
| Sites or apps show certificate errors with AdGuard's HTTPS filtering on | Tray → AdGuard → **Check HTTPS filtering…** and use the Fix buttons; see [HTTPS filtering](#https-filtering) |
| The taskbar or app menu still shows an old CatFlap icon | Fixed from 0.8: the launcher's icon name changes whenever the artwork does, so KDE's icon cache can't reuse an old one. For older versions: `rm -f ~/.cache/icon-cache.kcache`, then log out and back in |
| *NetworkManager on this computer didn't reply* | A problem on this computer, not at the site: click Connect again; if it fails again, Quit CatFlap and start it again; if it still fails, `sudo systemctl restart NetworkManager` or sign out and back in. (Before 2.2 this wrongly said *the router didn't answer in time*) |
| *CatFlap X is still running, so CatFlap Y can't start* | An older copy is running in the background. Right-click its tray icon → **Quit**, or `flatpak kill io.github.samschultzponsys.CatFlap`, then start CatFlap again |
| The Flatpak doesn't open (`cannot import name 'QtNetwork'` when started from a terminal) | Fixed in 2.7; versions 2.2 to 2.6 crash as they start. Install the 2.7 or later `.flatpak` from the releases page (`flatpak install --user -y catflap-<v>.flatpak`) |
| *NetworkManager did not keep the safe settings* | An NM plugin or policy overrode them; the connection was removed for safety. Please file a bug |

## CGNAT sites

Plain WireGuard needs the site to be reachable on a public IP and UDP port.
If the gateway's WAN IP is in `100.64.0.0/10`, CatFlap warns about it and blocks
connecting. Options being evaluated (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#nat-traversal-options)):
a relay on a VPS you control, Headscale/Tailscale-style coordination, or asking
the ISP for a public IP.

## Development

```bash
pip install -e ".[tray,test]"
python -m pytest -q
```

The tests run without NetworkManager, a gateway or a display: the backends and
drivers are tested with fakes, and the tray with Qt's offscreen platform. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design, the driver interface
and how to add a vendor. See [docs/TEST-CHECKLIST.md](docs/TEST-CHECKLIST.md) for
manual tests on real hardware.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). If you
redistribute CatFlap or build on it, you must include the NOTICE file
(attribution).
