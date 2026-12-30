"""Step-by-step wizards for people who have never set up a VPN.

* :class:`FirstRunWizard` - welcome, pick Basic or Advanced (with live previews),
  offer to add the first site.
* :class:`SiteWizard` - "I want to reach a site", with exact steps per brand:
  - UniFi: automatic, through the UniFi cloud (one account API key from
    unifi.ui.com, pick the console) or directly on the local network;
  - TP-Link Omada / other routers: CatFlap creates this computer's keys, you add
    it as a WireGuard peer on the router and type a few values back;
  - Alta Labs / other: pick a WireGuard file downloaded from the router;
  - a VPN service (Proton VPN, PIA, AirVPN, Mullvad...): pick its WireGuard or
    OpenVPN file; every setting in it is shown before anything is created.
* :class:`GatewayWizard` - add a UniFi console without adding a site yet.

Whatever the route, the result is a WireGuard connection with CatFlap's safe
defaults. All work goes through :class:`catflap.core.Manager`; network calls run
in the background behind a "please wait" dialog.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from . import keys, netutil
from .core import Manager, read_vpn_file
from .drivers import get_driver_class
from .drivers.base import GatewayConfig
from .http import fetch_fingerprint
from .ui_common import (app_icon, ColorPicker, QtCore, QtWidgets, offer_wireguard_install, Qt, friendly_error,
                        is_busy, run_bg, run_blocking)

_QWizard = QtWidgets.QWizard if QtWidgets else object


class _Wizard(_QWizard):
    """A QWizard that ignores Next/Finish while a step is still working, so one click
    (or a quick second one) creates a site or gateway once, not twice."""

    def validateCurrentPage(self) -> bool:  # noqa: N802 (Qt API)
        if is_busy(self):
            return False
        return super().validateCurrentPage()

_Page = QtWidgets.QWizardPage if QtWidgets else object


# ---------------------------------------------------------------- what each brand offers
VENDORS = [
    ("unifi", "UniFi (Ubiquiti)", "Automatic setup through the UniFi cloud (unifi.ui.com): "
                                  "paste an API key, or use one you've already saved, and pick "
                                  "your console. Works from anywhere."),
    ("omada", "TP-Link Omada", "You add this computer as a WireGuard peer in your Omada "
                               "controller and type a few details here. Step-by-step help included."),
    ("alta", "Alta Labs", "You download a WireGuard file for this computer from manage.alta.inc "
                          "and pick it here."),
    ("generic", "Another WireGuard router", "Use a WireGuard file from your router, or type its "
                                            "details."),
    ("vpn", "A VPN service (Proton VPN, PIA, AirVPN, Mullvad…)",
     "Send all your internet traffic through a VPN provider, using the WireGuard (.conf) or "
     "OpenVPN (.ovpn) file from your account. Your sites keep working while it's on."),
]

VPN_HELP = """
<p><b>Get a config file from your VPN provider</b>, then choose it below. CatFlap reads it
and shows every setting before anything is created.</p>
<ul>
<li><b>Proton VPN:</b> account.protonvpn.com → <i>Downloads</i> → <i>WireGuard
    configuration</i>: pick a name for this device, the platform <i>Linux</i> (also fine on
    Windows) and a server, then <i>Create</i> and download the .conf.</li>
<li><b>AirVPN:</b> airvpn.org → <i>Client Area</i> → <i>Config Generator</i>: choose
    <i>Linux</i>, tick <i>WireGuard</i> (or OpenVPN), pick a server or country and download.</li>
<li><b>Mullvad, IVPN, Windscribe, Surfshark, NordVPN…:</b> look for <i>WireGuard
    configuration</i> or <i>OpenVPN configuration</i> (often under <i>Manual setup</i>).</li>
<li><b>Private Internet Access:</b> PIA offers OpenVPN files (privateinternetaccess.com →
    <i>OpenVPN configuration files</i>, unzip, pick a region's .ovpn) and logs in with your
    PIA username and password.</li>
</ul>
<p><small>WireGuard is faster and works on Linux and Windows. OpenVPN needs NetworkManager's
OpenVPN plugin (Linux only for now). Your sites stay reachable while the VPN is on: CatFlap
sends their traffic straight to their routers, around the VPN.</small></p>
"""

UNIFI_CLOUD_HELP = """
<p><b>Get a UniFi cloud API key</b> (one time, about a minute, from any computer):</p>
<ol>
<li>Sign in at <a href="https://unifi.ui.com">unifi.ui.com</a>.</li>
<li>Choose the <b>site group</b> (under <b>Organization Fabrics</b>) that contains the
    console you want to reach, for example <i>My Company</i>. Consoles that aren't in a group
    are under <b>Independent Sites</b>. <b>The key only works for the group selected
    here.</b></li>
<li>With <b>Sites</b> selected at the top, open <b>Settings</b> in the bar on the left, then
    <b>API Keys</b>. The group's name is shown above that menu: check it's the right one.</li>
<li>Click <b>Create New API Key</b>:
  <ul>
  <li><b>Name:</b> <i>CatFlap</i></li>
  <li><b>Expiration:</b> the longest you're comfortable with (a year is a good balance).
      When it expires, CatFlap tells you; paste a new key in Advanced view → Gateways →
      Change API key.</li>
  <li><b>Site Manager:</b> on (lets CatFlap find your consoles)</li>
  <li><b>UniFi Applications:</b> on, with only <b>Network</b> (Protect isn't needed), and
      <b>Sites:</b> All Sites, or every site you want to reach (one key can serve them
      all)</li>
  </ul></li>
<li><b>Copy</b> the key (it's shown only once) and paste it below.</li>
</ol>
<p><small>CatFlap reaches your consoles through Ubiquiti's cloud, so you don't need to be at
the site. The console must show as <b>Online</b> on unifi.ui.com. Consoles in a
<b>different</b> group need their own key: run <i>Add a site</i> again with that group's key
(each key is saved separately, only on this computer, in your keyring).<br>
Not the same as the <i>console</i> key under UniFi Network → Settings → Control Plane →
Integrations: that one only works on the console's own network (choose <i>Directly</i> below).
</small></p>
"""

UNIFI_SAVED_KEY_HELP = """
<p><b>You already have a key for this.</b> A UniFi cloud API key works for every console in
the site group (Fabric) it was made in, so you don't need a new one to add another site from
the same group. Click <b>Next</b> to see the consoles it covers.</p>
<p>Is the console in a <b>different</b> group, or missing from the list? Choose <b>Paste a
different key</b> below and follow the steps. (A console from the same group is missing when
the key was limited to certain <b>Sites</b>: that key can't see it.)</p>
"""

UNIFI_DIRECT_HELP = """
<p><b>Direct access</b> only works while this computer is on the same network as the console
(for example, at the site). In UniFi Network go to <b>Settings → Control Plane →
Integrations</b>, click <b>Create API Key</b>, copy it, and paste it below with the console's
address on that network.</p>
"""

def _vpn_subnets_in_use(m: Manager, networks=()) -> tuple[str, list[tuple[str, str]]]:
    """A free VPN subnet for a new site's server, and what's already taken.

    Looks at the sites already in CatFlap (their VPN address ranges and the networks they
    reach), the networks at the site being added, and the network this computer is on.
    Returns (suggested "10.250.N.0/24", [(what, cidr), ...] for the VPN ranges in use)."""
    used: list[str] = []
    vpns: list[tuple[str, str]] = []
    try:
        profiles = list(m.store.profiles().values())
    except Exception:  # noqa: BLE001 - only used for a hint
        profiles = []
    for p in profiles:
        sub = p.vpn_subnet
        if not sub and p.addresses:
            # Imported sites don't record the server's range; UniFi's is a /24 around the address.
            try:
                sub = str(ipaddress.ip_interface(p.addresses[0].split("/")[0] + "/24").network)
            except ValueError:
                sub = None
        if sub:
            used.append(sub)
            vpns.append((p.display, sub))
        used += list(p.routes) + list(p.installed_routes)
    used += [n.cidr for n in networks] + _local_routes(m)
    try:
        suggestion = netutil.free_vpn_subnet(used)
    except ValueError:
        suggestion = "10.250.1.0/24"
    return suggestion, vpns


SUBNET_LOCKED_HELP = (
    "<b>Can't change the subnet?</b> UniFi locks it (<i>\"The subnet can only be changed when no "
    "clients are added to this server\"</i>) once there's a client. Under <b>Manage</b>, remove "
    "the server's clients, set the subnet, save, then add the clients again and download new "
    "files: the old files stop working, also on other devices that use this server.")


def unifi_server_help(m: Manager, networks=()) -> str:
    suggestion, vpns = _vpn_subnets_in_use(m, networks)
    gw_ip = netutil.first_host(suggestion)
    in_use = ""
    if vpns:
        in_use = ("<br>Already used by your other sites: "
                  + ", ".join(f"<b>{c}</b> ({w})" for w, c in vpns) + ".")
    return f"""
<b>Create a WireGuard VPN server on the console</b> (one time):
<ol>
<li><a href="https://unifi.ui.com">unifi.ui.com</a> → your console → <b>Network → Settings → VPN →
    VPN Server → Create New</b>. Choose <b>WireGuard</b> and give it a name.</li>
<li><b>Server Address:</b> UniFi fills in the internet (WAN) address it sees and a port
    (<b>51820</b>, or <b>51821</b> and up if there's already a server). Keep both, and note the
    port.
  <ul>
  <li>If UniFi warns <i>"The server port needs to be forwarded on the upstream router as the
      UniFi Gateway is behind NAT"</i>, or the IP Address starts with <b>10.</b>,
      <b>192.168.</b> or <b>172.16–31.</b>, there's <b>another router in front of this one</b>
      (for example a UniFi gateway behind your internet provider's router, or behind another
      UniFi gateway). On <b>that</b> router, forward <b>UDP</b> on the port shown to the IP
      Address shown. Then tick <b>Alternate Address for Clients</b> and enter the front
      router's <b>public IP or Dynamic DNS name</b>, so this computer is told where to really
      connect.</li>
  <li>If it says the WAN IP is <i>dynamically assigned</i>, set up <b>Dynamic DNS</b> (Settings →
      Internet → your WAN → Dynamic DNS) and use that name as the Alternate Address.</li>
  </ul></li>
<li><b>Advanced</b> (at the bottom), <b>before adding a client</b>: switch <b>Auto</b> to
    <b>Manual</b> and set <b>IPv4 Gateway/Subnet</b> to <b>{gw_ip}</b> with netmask <b>24</b>
    (use the <b>Copy</b> button below: a stray space makes UniFi say <i>"Please enter a valid
    IPv4 address"</i>).
    UniFi's automatic choice (such as 192.168.1.1 or 192.168.3.1) is a range many networks
    use, so it would clash.{in_use} Leave everything else under Advanced as it is,
    <b>IPv6</b> included: CatFlap doesn't use it, so on or off makes no difference.</li>
<li><b>Add Client:</b> name it after <b>this computer</b> and click <b>Save</b>. The
    <b>download</b> button and QR code appear after that: download the file straight away and
    keep it, in case CatFlap asks for it.</li>
<li><b>Apply Changes</b> if UniFi shows it, then click <b>Check again</b> here.</li>
</ol>
<p>{SUBNET_LOCKED_HELP}</p>
<small>Don't press ↻ next to the Public Key after downloading: it makes the file stop working.
If CatFlap sets up its own client for this computer (named <i>catflap-…</i>), you can delete
this one afterwards.</small>
"""


def behind_nat_note(host: str, port: int | str) -> str:
    """Why a private address can't be reached from outside, and what to do (HTML)."""
    return (f"<p style='color:#B45309'><b>{host} is a private address.</b> This router sits "
            "behind another router (for example your internet provider's box, or another UniFi "
            "gateway), so it can only be reached at that address from the same network. To "
            "reach it from anywhere else:</p><ol>"
            f"<li>On the router in front, forward <b>UDP port {port}</b> to <b>{host}</b>.</li>"
            "<li>Enter the front router's <b>public IP address or Dynamic DNS name</b> below "
            "(UniFi: tick <i>Alternate Address for Clients</i> on the VPN server and enter it "
            "there too, so new client files get it).</li></ol>")


FILE_HELP = {
    "unifi": """<p><b>Get this computer's WireGuard file from UniFi:</b>
<a href="https://unifi.ui.com">unifi.ui.com</a> → your console → <b>Network → Settings → VPN →
VPN Server</b> → your WireGuard server.</p><ul>
<li>Just created the server with a client for this computer? Use the file you downloaded.</li>
<li>Otherwise: <b>Add Client</b>, name it after this computer and click <b>Save</b>. The
    <b>download</b> button and QR code appear after that: download the file straight away.
    <b>Apply Changes</b> if UniFi shows it.</li></ul>
<p>The file's <b>Endpoint</b> is the server's <i>Server Address</i>. If that's a private address
(10.x, 192.168.x, 172.16–31.x) because this router is behind another one, forward the server's
UDP port on the router in front and type that router's public IP or Dynamic DNS name in the box
below (or tick <i>Alternate Address for Clients</i> on the server before downloading).</p>
<p><small>One client per computer. Leave Pre-Shared Key and Networks Behind Client off, and
don't press ↻ next to the Public Key after downloading.</small></p>""",
    "alta": """<p><b>Get a WireGuard file from Alta Labs</b> (Route10, Control 1.0q or later):</p><ol>
<li>Sign in at <a href="https://manage.alta.inc">manage.alta.inc</a> and open your site.</li>
<li>Select your <b>Route10</b> and open its <b>VPN</b> tab.</li>
<li>Turn on the <b>WireGuard server</b> if it's off, and save.</li>
<li>Add a <b>user profile</b> for this computer (one per device), then download or export its
    WireGuard configuration file (.conf).</li></ol>""",
    "omada": """<p>Omada usually doesn't give you a file; choose <b>Type the details</b> instead.
If you do have a WireGuard .conf for this computer, pick it here.</p>""",
    "generic": """<p>In your router's VPN settings, create a <b>WireGuard client / peer</b> for this
computer and download its configuration (a file ending in <b>.conf</b>).</p>""",
}

MANUAL_HELP = {
    "omada": """<p><b>Add this computer to your Omada gateway</b> (Omada Controller 5.9 or later,
or Omada Central; menu names can differ slightly between versions):</p><ol>
<li>In your Omada controller, open the site and go to <b>Settings → VPN → WireGuard</b>.</li>
<li>If there's no WireGuard VPN yet: click <b>Create New</b>, give it a name, keep
    <b>Listen Port 51820</b>, set <b>Local IP Address</b> to a free private range just for the VPN
    (for example <i>10.250.1.1</i>), and save. Copy its <b>Public Key</b>: that's the
    <i>router's public key</i> below.</li>
<li>Open the <b>Peers</b> tab → <b>Create New</b>: name it after this computer, choose the
    WireGuard VPN above, paste <b>this computer's public key</b> (shown below), set
    <b>Allowed Address</b> to this computer's VPN address with /32 (for example
    <i>10.250.1.2/32</i>), set <b>Persistent Keepalive</b> to 25, and save.</li>
<li>Fill in the details below. The site's internet address is your Dynamic DNS name
    (<b>Settings → Services → Dynamic DNS</b>) or, if you don't use one, the gateway's WAN IP.</li>
</ol>""",
    "generic": """<p><b>Add this computer to your router as a WireGuard peer:</b></p><ol>
<li>In your router's WireGuard settings, add a peer/client and paste <b>this computer's public
    key</b> (below).</li>
<li>Give it a VPN address (for example <i>10.250.1.2/32</i>) and copy the router's own
    <b>public key</b> and <b>listen port</b>.</li>
<li>Fill in the details below.</li></ol>""",
}

NETWORK_HELP = {
    "unifi": "UniFi Network → <b>Settings → Networks</b> lists each network with its range "
             "(for example <i>192.168.1.0/24</i>).",
    "omada": "Omada controller → <b>Settings → Wired Networks → LAN</b> lists each network with its "
             "gateway/subnet (for example <i>192.168.0.1/24</i> means <i>192.168.0.0/24</i>).",
    "alta": "manage.alta.inc → your site → <b>Networks</b> shows each network's subnet.",
    "generic": "Your router's LAN / network settings show the range (for example "
               "<i>192.168.1.0/24</i>).",
}

P_VENDOR, P_LOGIN, P_SITE, P_SERVER, P_NETWORKS, P_FILE, P_NAME, P_DONE = range(8)
P_CONSOLE, P_METHOD, P_MANUAL, P_SITE_NETS, P_VPN = range(8, 13)


def _title(text: str) -> "QtWidgets.QLabel":
    lab = QtWidgets.QLabel(text)
    lab.setWordWrap(True)
    lab.setTextFormat(Qt.RichText)
    return lab


def copy_button(text: Callable[[], str]) -> "QtWidgets.QPushButton":
    """Copies exactly ``text()``: selecting it by hand easily picks up a space, which UniFi
    then calls an invalid address."""
    b = QtWidgets.QPushButton("Copy")

    def copy() -> None:
        QtWidgets.QApplication.clipboard().setText(text().strip())
        b.setText("Copied ✓")
        QtCore.QTimer.singleShot(1500, b, lambda: b.setText("Copy"))
    b.clicked.connect(copy)
    return b


def paste_row(edit: "QtWidgets.QLineEdit", *extra) -> "QtWidgets.QHBoxLayout":
    """``edit`` with a Paste button that leaves out stray spaces and line breaks."""
    b = QtWidgets.QPushButton("Paste")
    b.clicked.connect(lambda: edit.setText(QtWidgets.QApplication.clipboard().text().strip()))
    row = QtWidgets.QHBoxLayout()
    row.addWidget(edit, 1)
    row.addWidget(b)
    for w in extra:
        row.addWidget(w)
    return row


def normalize_url(address: str) -> str:
    a = address.strip().rstrip("/")
    if not a:
        return ""
    if "://" not in a:
        a = "https://" + a
    return a


def _local_routes(m: Manager) -> list[str]:
    try:
        return [r.dest for r in m.backend.local_network().routes
                if not netutil.is_default_route(r.dest)]
    except Exception:  # noqa: BLE001 - only used for a hint
        return []


# ============================================================ first run
class FirstRunWizard(_Wizard):
    def __init__(self, parent=None):
        super().__init__(parent)
        from .ui_views import AdvancedView, BasicView, render_preview
        self.setWindowTitle("Welcome to CatFlap")
        self.setWizardStyle(QtWidgets.QWizard.ModernStyle)
        self.setPixmap(QtWidgets.QWizard.LogoPixmap, app_icon().pixmap(56, 56))
        self.resize(820, 600)

        welcome = QtWidgets.QWizardPage()
        welcome.setTitle("Welcome to CatFlap")
        welcome.setSubTitle("Safe, one-click access to your home, office and other sites.")
        wl = QtWidgets.QVBoxLayout(welcome)
        wl.addWidget(_title(
            "<p>CatFlap connects this computer to the places you manage (your home, your "
            "office, a client's site) as if you were there, using the WireGuard VPN built into "
            "your router.</p>"
            "<p>It works with <b>UniFi</b>, <b>TP-Link Omada</b>, <b>Alta Labs</b> and other "
            "WireGuard routers, and it sets everything up safely for you:</p><ul>"
            "<li>only traffic for your sites goes through the VPN; your normal internet is untouched</li>"
            "<li>your DNS (name lookups) is never taken over</li>"
            "<li>it only connects when you click <b>Connect</b></li>"
            "<li>it checks the connection really works and tells you in plain words when it doesn't</li>"
            "</ul><p>This takes about two minutes.</p>"))
        wl.addStretch(1)
        self.addPage(welcome)

        look = QtWidgets.QWizardPage()
        look.setTitle("How should CatFlap look?")
        look.setSubTitle("You can switch any time from the View menu.")
        ll = QtWidgets.QHBoxLayout(look)
        self.group = QtWidgets.QButtonGroup(self)
        for i, (mode, title, desc, cls) in enumerate((
                ("basic", "Basic", "Big buttons: one card per site with a Connect button. "
                                   "Best if you just want it to work.", BasicView),
                ("advanced", "Advanced", "Tables with every detail: routes, endpoints, gateways, "
                                         "checks and management tools.", AdvancedView))):
            box = QtWidgets.QVBoxLayout()
            rb = QtWidgets.QRadioButton(title)
            f = rb.font()
            f.setBold(True)
            f.setPointSizeF(f.pointSizeF() * 1.2)
            rb.setFont(f)
            rb.setProperty("mode", mode)
            self.group.addButton(rb, i)
            box.addWidget(rb)
            box.addWidget(_title(desc))
            pic = QtWidgets.QLabel()
            pic.setPixmap(render_preview(cls).scaledToWidth(360, Qt.SmoothTransformation))
            pic.setFrameShape(QtWidgets.QFrame.StyledPanel)
            pic.mousePressEvent = lambda _e, r=rb: r.setChecked(True)  # click the picture to choose
            box.addWidget(pic)
            box.addStretch(1)
            ll.addLayout(box)
            if mode == "basic":
                rb.setChecked(True)
        self.addPage(look)

        done = QtWidgets.QWizardPage()
        done.setTitle("All set")
        dl = QtWidgets.QVBoxLayout(done)
        dl.addWidget(_title("<p>CatFlap lives in your <b>system tray</b> (near the clock). The "
                            "cat icon is grey when nothing is connected and turns your site's "
                            "color when you're connected.</p><p>Next, let's add the first place "
                            "you want to reach.</p>"))
        self.add_now = QtWidgets.QCheckBox("Add my first site now")
        self.add_now.setChecked(True)
        dl.addWidget(self.add_now)
        dl.addStretch(1)
        self.addPage(done)

    @property
    def mode(self) -> str:
        b = self.group.checkedButton()
        return b.property("mode") if b else "basic"


# ============================================================ add a site


# ============================================================ add a site
class VendorPage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("What kind of router is at the site?")
        self.setSubTitle("The router or gateway at the place you want to reach.")
        lay = QtWidgets.QVBoxLayout(self)
        self.group = QtWidgets.QButtonGroup(self)
        self.existing = QtWidgets.QComboBox()
        unifi_gws = [n for n, g in wiz.m.store.gateways().items() if g.get("vendor") == "unifi"]
        if unifi_gws:
            rb = QtWidgets.QRadioButton("A UniFi console I've already added")
            rb.setProperty("vendor", "existing")
            self.group.addButton(rb)
            lay.addWidget(rb)
            for n in unifi_gws:
                opts = wiz.m.store.gateways()[n].get("options") or {}
                self.existing.addItem(opts.get("console_name") or n, n)
            row = QtWidgets.QHBoxLayout()
            row.addSpacing(24)
            row.addWidget(self.existing, 1)
            lay.addLayout(row)
            rb.setChecked(True)
        for key, name, desc in VENDORS:
            rb = QtWidgets.QRadioButton(name)
            f = rb.font()
            f.setBold(True)
            rb.setFont(f)
            rb.setProperty("vendor", key)
            self.group.addButton(rb)
            lay.addWidget(rb)
            d = _title(f"<span style='color:palette(placeholder-text)'>{desc}</span>")
            d.setContentsMargins(24, 0, 0, 6)
            lay.addWidget(d)
            if key == "unifi" and not unifi_gws:
                rb.setChecked(True)
        self.use_file = QtWidgets.QCheckBox("UniFi, but I'd rather use a downloaded WireGuard file")
        lay.addWidget(self.use_file)
        lay.addStretch(1)
        self.group.buttonToggled.connect(lambda *_: self.use_file.setVisible(self.choice == "unifi"))

    @property
    def choice(self) -> str:
        b = self.group.checkedButton()
        return b.property("vendor") if b else "unifi"

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        w = self.wiz
        w.vendor = "unifi" if self.choice == "existing" else self.choice
        w.conf_path = None
        w.manual_cfg = None
        w.file_routes = []
        w.unifi_file = False
        w.vpn_file = None
        if self.choice == "existing":
            w.gateway = self.existing.currentData()
            w.sites = []
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        c = self.choice
        if c == "existing":
            return P_SITE
        if c == "unifi":
            return P_FILE if self.use_file.isChecked() else P_LOGIN
        if c == "alta":
            return P_FILE
        if c == "vpn":
            return P_VPN
        return P_METHOD


class UnifiAccessPage(_Page):
    """UniFi: cloud (account API key, pick a console) or direct (address + console key)."""

    def __init__(self, wiz, final: bool = False):
        super().__init__()
        self.wiz = wiz
        self.final = final
        self.consoles: list[dict] = []
        self.setTitle("Connect to UniFi")
        self.setSubTitle("CatFlap uses your UniFi account to find your console and set up the VPN.")
        lay = QtWidgets.QVBoxLayout(self)
        row = QtWidgets.QHBoxLayout()
        self.cloud = QtWidgets.QRadioButton("Through the UniFi cloud (recommended, works from anywhere)")
        self.direct = QtWidgets.QRadioButton("Directly (only while I'm on the console's network)")
        self.cloud.setChecked(True)
        row.addWidget(self.cloud)
        row.addWidget(self.direct)
        lay.addLayout(row)
        self.help = QtWidgets.QTextBrowser()
        self.help.setOpenExternalLinks(True)
        lay.addWidget(self.help, 1)
        form = QtWidgets.QFormLayout()
        self.key = QtWidgets.QLineEdit()
        self.key.setEchoMode(QtWidgets.QLineEdit.Password)
        self.key.setPlaceholderText("paste the API key here")
        show = QtWidgets.QCheckBox("Show")
        show.toggled.connect(lambda v: self.key.setEchoMode(
            QtWidgets.QLineEdit.Normal if v else QtWidgets.QLineEdit.Password))
        keyrow = paste_row(self.key, show)
        self.address = QtWidgets.QLineEdit()
        self.address.setPlaceholderText("the console's address on that network, e.g. 192.168.1.1")
        self.address_label = QtWidgets.QLabel("Console address")
        # A saved key covers its whole site group, so offer it for the next console too.
        self.saved = QtWidgets.QComboBox()
        self.saved_label = QtWidgets.QLabel("API key to use")
        form.addRow(self.saved_label, self.saved)
        self.key_label = QtWidgets.QLabel("API key")
        self.key_box = QtWidgets.QWidget()
        keyrow.setContentsMargins(0, 0, 0, 0)
        self.key_box.setLayout(keyrow)
        form.addRow(self.key_label, self.key_box)
        form.addRow(self.address_label, self.address)
        lay.addLayout(form)
        for w in (self.key, self.address):
            w.textChanged.connect(self.completeChanged)
        self.cloud.toggled.connect(self._mode)
        self.saved.currentIndexChanged.connect(self._mode)
        self._mode()

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        if self.saved.count():
            return                                  # came back to this page: keep the choice
        try:
            keys = self.wiz.m.saved_unifi_cloud_keys()
        except Exception:  # noqa: BLE001 - keyring locked or missing: a key can still be pasted
            keys = []
        if keys:
            for k in keys:
                self.saved.addItem(f"Saved key (used for {', '.join(k['consoles'])})", k["key"])
            self.saved.addItem("Paste a different key", None)
        self._mode()

    @property
    def saved_key(self) -> str | None:
        """The saved key to use, or None when one is to be pasted."""
        return self.saved.currentData() if self.cloud.isChecked() else None

    def _mode(self, *_a) -> None:
        cloud, saved = self.cloud.isChecked(), bool(self.saved_key)
        self.help.setHtml(UNIFI_DIRECT_HELP if not cloud
                          else UNIFI_SAVED_KEY_HELP if saved else UNIFI_CLOUD_HELP)
        for w in (self.saved, self.saved_label):
            w.setVisible(cloud and self.saved.count() > 0)
        for w in (self.key_box, self.key_label):
            w.setVisible(not saved)
        self.address.setVisible(not cloud)
        self.address_label.setVisible(not cloud)
        self.completeChanged.emit()

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        if self.saved_key:
            return True
        if not self.key.text().strip():
            return False
        return self.cloud.isChecked() or bool(self.address.text().strip())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        m, key = self.wiz.m, self.saved_key or self.key.text().strip()
        if self.cloud.isChecked():
            from .drivers.unifi import list_cloud_consoles
            try:
                self.consoles = run_blocking(self, "Looking up your UniFi consoles…",
                                             lambda: list_cloud_consoles(key))
            except Exception as e:  # noqa: BLE001
                QtWidgets.QMessageBox.warning(self, "Couldn't sign in to UniFi", friendly_error(e))
                return False
            if not self.consoles:
                QtWidgets.QMessageBox.warning(
                    self, "No consoles found",
                    "That key works, but it can't see any consoles. A unifi.ui.com key only "
                    "covers the site group (Fabric) that was selected "
                    "when the key was created. Make a key in the group that contains your "
                    "console (or 'Independent Sites'), and check the console shows as Online.")
                return False
            if self.final and self.saved_key and all(
                    m.unifi_cloud_gateway(c["id"]) for c in self.consoles):
                QtWidgets.QMessageBox.information(
                    self, "Nothing new to add",
                    "Every console this key can see is already in CatFlap. For a console in "
                    "another site group, or a site this key wasn't given access to, choose "
                    "'Paste a different key'.")
                return False
            self.wiz.cloud_key = key
            if len(self.consoles) == 1 and self.final:
                c = self.consoles[0]
                self.wiz.gateway = m.add_unifi_cloud_gateway(key, c["id"], c["name"])
            return True
        url = normalize_url(self.address.text())
        host = urlsplit(url).hostname or ""
        existing = next((n for n, g in m.store.gateways().items() if g.get("url") == url), None)
        name = existing or m.unique_gateway_name(f"unifi-{host}")

        def work():
            fp = fetch_fingerprint(url) if url.startswith("https://") else None
            m.add_gateway(name, "unifi", url, api_key=key, fingerprint=fp)
            try:
                return m.list_sites(name)
            except Exception:
                if not existing:
                    m.remove_gateway(name)
                raise
        try:
            sites = run_blocking(self, f"Connecting to {host}…", work)
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "Couldn't connect", friendly_error(e, host))
            return False
        self.wiz.gateway, self.wiz.sites = name, sites
        self.consoles = []
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        if self.cloud.isChecked() and not (self.final and len(self.consoles) == 1):
            return P_CONSOLE
        return -1 if self.final else P_SITE


class ConsolePage(_Page):
    def __init__(self, wiz, final: bool = False):
        super().__init__()
        self.wiz = wiz
        self.final = final
        self.setTitle("Which console?")
        self.setSubTitle("The UniFi consoles in the site group this key was made for. Consoles in "
                         "other groups, or sites left out when the key was made, need another key.")
        lay = QtWidgets.QVBoxLayout(self)
        self.list = QtWidgets.QListWidget()
        self.list.currentRowChanged.connect(lambda _r: self.completeChanged.emit())
        lay.addWidget(self.list, 1)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.list.clear()
        first_new = None
        for i, c in enumerate(self.wiz.access_page.consoles):
            label = c["name"] + (f"  ({c['model']})" if c.get("model") else "")
            if not c.get("online", True):
                label += "  - offline"
            if self.wiz.m.unifi_cloud_gateway(c["id"]):
                label += "  - already added"
            elif first_new is None:
                first_new = i
            it = QtWidgets.QListWidgetItem(label)
            it.setData(Qt.UserRole, c)
            self.list.addItem(it)
        self.list.setCurrentRow(first_new or 0)

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return self.list.currentItem() is not None

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        c = self.list.currentItem().data(Qt.UserRole)
        m = self.wiz.m
        name = m.add_unifi_cloud_gateway(self.wiz.cloud_key, c["id"], c["name"])
        try:
            sites = run_blocking(self, f"Connecting to {c['name']} through the UniFi cloud…",
                                 lambda: m.list_sites(name))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "Couldn't reach the console", friendly_error(e))
            return False
        self.wiz.gateway, self.wiz.sites = name, sites
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return -1 if self.final else P_SITE


class SitePage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("Which site?")
        self.setSubTitle("Your UniFi console can manage several sites. Pick the one to reach.")
        lay = QtWidgets.QVBoxLayout(self)
        self.combo = QtWidgets.QComboBox()
        lay.addWidget(self.combo)
        lay.addStretch(1)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        if not self.wiz.sites:
            try:
                self.wiz.sites = run_blocking(self, "Looking up sites…",
                                              lambda: self.wiz.m.list_sites(self.wiz.gateway))
            except Exception as e:  # noqa: BLE001
                QtWidgets.QMessageBox.warning(self, "Couldn't connect", friendly_error(e))
                self.wiz.sites = []
        self.combo.clear()
        for s in self.wiz.sites:
            self.combo.addItem(s.name, s)
        self.completeChanged.emit()

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return self.combo.count() > 0

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        self.wiz.site = self.combo.currentData()
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_SERVER


class ServerPage(_Page):
    """Checks the WireGuard server exists and was actually created (problem #1)."""

    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.ok = False
        self.setTitle("Checking your router's VPN server")
        lay = QtWidgets.QVBoxLayout(self)
        self.text = QtWidgets.QTextBrowser()
        self.text.setOpenExternalLinks(True)
        lay.addWidget(self.text, 1)
        self.public_row = QtWidgets.QWidget()
        pr = QtWidgets.QFormLayout(self.public_row)
        pr.setContentsMargins(0, 0, 0, 0)
        self.public = QtWidgets.QLineEdit()
        self.public.setPlaceholderText("the front router's public IP or DDNS name, e.g. myhome.ddns.net")
        pr.addRow("Site's internet address", paste_row(self.public))
        self.public_row.setVisible(False)
        lay.addWidget(self.public_row)
        self.subnet_row = QtWidgets.QWidget()
        sr = QtWidgets.QHBoxLayout(self.subnet_row)
        sr.setContentsMargins(0, 0, 0, 0)
        sr.addWidget(QtWidgets.QLabel("IPv4 Gateway/Subnet for UniFi:"))
        self.subnet = QtWidgets.QLineEdit()
        self.subnet.setReadOnly(True)
        sr.addWidget(self.subnet, 1)
        sr.addWidget(copy_button(self.subnet.text))
        sr.addWidget(QtWidgets.QLabel("Netmask: 24"))
        self.subnet_row.setVisible(False)
        lay.addWidget(self.subnet_row)
        self.private_wan: str | None = None
        self.again = QtWidgets.QPushButton("Check again")
        self.again.clicked.connect(self.check)
        self.file_btn = QtWidgets.QPushButton("Continue with a downloaded WireGuard file")
        self.file_btn.setVisible(False)
        self.file_btn.clicked.connect(self._use_file)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(self.again)
        row.addStretch(1)
        row.addWidget(self.file_btn)
        lay.addLayout(row)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.wiz.unifi_file = False
        self.wiz.endpoint = None
        self.file_btn.setVisible(False)
        self.check()

    def _suggest_subnet(self) -> str:
        """Show the VPN address to use, with a Copy button; returns it."""
        ip = netutil.first_host(_vpn_subnets_in_use(self.wiz.m, self.wiz.networks)[0])
        self.subnet.setText(ip)
        self.subnet_row.setVisible(True)
        return ip

    def _help(self) -> str:
        self._suggest_subnet()
        return unifi_server_help(self.wiz.m, self.wiz.networks)

    def _use_file(self) -> None:
        self.wiz.unifi_file = True
        self.ok = True
        self.completeChanged.emit()
        self.wiz.next()

    def check(self) -> None:
        self.ok = False
        self.private_wan = None
        self.public_row.setVisible(False)
        self.subnet_row.setVisible(False)
        self.completeChanged.emit()
        self.again.setEnabled(False)
        self.text.setHtml("<p>Checking…</p>")
        m, gw, site = self.wiz.m, self.wiz.gateway, self.wiz.site

        def work():
            from .drivers.unifi import ConnectorRefused
            d = m.driver(gw)
            nets = d.list_networks(site)        # official API: works through the cloud
            try:
                srv = d.get_wireguard_server(site)
            except ConnectorRefused as e:
                servers = d.wireguard_servers_official(site)
                return ("refused", nets, str(e), servers)
            wan = d.get_wan_info(site)
            return srv, wan, nets
        run_bg(work, self._checked)

    def _checked(self, res, err) -> None:
        self.again.setEnabled(True)
        if err is None and res and res[0] == "refused":
            _, nets, why, servers = res
            self.wiz.networks = nets   # before _help(): its subnet suggestion avoids these
            if not any(sv.get("enabled", True) for sv in servers):
                self.text.setHtml(self._help())      # problem #1: create the server first
                return
            self.text.setHtml(
                "<p><b>CatFlap can see your sites and networks, but UniFi's cloud doesn't let it "
                "set up the VPN client for you.</b></p>"
                "<p>Through unifi.ui.com, UniFi only offers its official API, which can't read the "
                "WireGuard server or create clients. That's fine: you'll download this "
                "computer's WireGuard file from UniFi (about a minute, steps on the next page) and "
                "still pick the networks from the list.</p>"
                "<p><b>Before you add the client, check the server's VPN range:</b> open the server "
                "in UniFi → <b>Advanced</b> → <b>Manual</b> → <b>IPv4 Gateway/Subnet</b>. If it "
                "starts with 192.168. (UniFi's automatic choice) it can clash with other networks: "
                f"use <b>{self._suggest_subnet()}</b> with "
                f"netmask <b>24</b>.</p><p>{SUBNET_LOCKED_HELP}</p>"
                f"<p><small>Details: {why}</small></p>")
            self.file_btn.setVisible(True)
            return
        if err is not None:
            msg = friendly_error(err)
            if "No WireGuard VPN server" in msg or "not fully created" in msg:
                self.text.setHtml(self._help())
            else:
                self.text.setHtml(f"<p><b>Something went wrong:</b></p><p>{msg}</p>"
                                  "<p>Fix it and click <b>Check again</b>.</p>")
            return
        srv, wan, nets = res
        if not (srv.enabled and srv.public_key and srv.port):
            self.text.setHtml(self._help())
            return
        self.wiz.networks = nets
        html = (f"<p>✓ Found the WireGuard VPN server <b>{srv.name}</b> (port {srv.port}).</p>")
        if srv.subnet:
            _, vpns = _vpn_subnets_in_use(self.wiz.m, nets)
            others = [w for w, c in vpns if netutil.overlaps(c, srv.subnet)]
            if others:
                html += (f"<p style='color:#B45309'><b>Note:</b> this server's VPN range "
                         f"{srv.subnet} is also used by {', '.join(others)}, so the two can't be "
                         "connected at the same time. To fix it, edit the server in UniFi → "
                         "Advanced → Manual and set IPv4 Gateway/Subnet to "
                         f"{self._suggest_subnet()} / 24.</p><p>{SUBNET_LOCKED_HELP}</p>")
        if wan.ddns_hostname:
            html += f"<p>✓ The site will be reached at <b>{wan.ddns_hostname}</b>.</p>"
        elif wan.wan_ip:
            html += (f"<p>The site will be reached at its internet address <b>{wan.wan_ip}</b>. "
                     "If that address changes now and then, set up Dynamic DNS on the router "
                     "and add the name later (Advanced view → Edit).</p>")
        if wan.wan_ip and netutil.is_cgnat(wan.wan_ip):
            html += ("<p style='color:#D92D20'><b>Heads up:</b> this site's internet provider "
                     "shares one public address between many customers (\"CGNAT\"). A VPN can't "
                     "reach the site from outside until the provider gives you a public IP "
                     "address. You can continue, but connecting will likely fail.</p>")
        elif wan.wan_ip and netutil.is_private(wan.wan_ip) and not wan.ddns_hostname:
            html += behind_nat_note(wan.wan_ip, srv.port)
            self.private_wan = wan.wan_ip
            self.public_row.setVisible(True)
        elif wan.wan_ip and netutil.is_private(wan.wan_ip):
            html += ("<p style='color:#B45309'><b>Note:</b> there's another router in front of "
                     f"this one. Forward UDP port {srv.port} on it to {wan.wan_ip}.</p>")
        self.text.setHtml(html)
        self.ok = True
        self.completeChanged.emit()

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return self.ok

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        if self.wiz.unifi_file or not self.private_wan:
            return True
        public = self.public.text().strip()
        if public:
            self.wiz.endpoint = public
            return True
        ans = QtWidgets.QMessageBox.question(
            self, "Only reachable at home?",
            f"Without the front router's public address, this site will be set up to connect to "
            f"{self.private_wan}, which only works from the same network as the router.\n\n"
            "Continue anyway? (You can add the address later: Edit the site → Site's internet "
            "address.)")
        return ans == QtWidgets.QMessageBox.Yes

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_FILE if self.wiz.unifi_file else P_NETWORKS


class NetworksPage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("What do you want to reach?")
        self.setSubTitle("Tick the networks at the site you need. Everything else, like web "
                         "browsing, keeps using your normal internet.")
        lay = QtWidgets.QVBoxLayout(self)
        self.list = QtWidgets.QListWidget()
        self.list.itemChanged.connect(lambda _i: self.completeChanged.emit())
        lay.addWidget(self.list, 1)
        self.note = _title("")
        lay.addWidget(self.note)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.list.clear()
        local = _local_routes(self.wiz.m)
        clash_any = False
        for i, n in enumerate(self.wiz.networks):
            clash = any(netutil.overlaps(n.cidr, r) for r in local)
            clash_any |= clash
            vlan = f", VLAN {n.vlan}" if n.vlan and n.vlan != 1 else ""
            text = f"{n.name}   ({n.cidr}{vlan})"
            if clash:
                text += "   ⚠ same addresses as the network you're on now"
            it = QtWidgets.QListWidgetItem(text)
            it.setData(Qt.UserRole, n.cidr)
            it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
            it.setCheckState(Qt.Checked if i == 0 and not clash else Qt.Unchecked)
            self.list.addItem(it)
        self.note.setText(
            "<small>⚠ A network that uses the same addresses as the one you're connected to now "
            "can't be reached while you're here (common with home routers that all use "
            "192.168.1.x). It will work from other places.</small>" if clash_any else
            "<small>Not sure? The first one is usually your main network.</small>")
        self.completeChanged.emit()

    def chosen(self) -> list[str]:
        return [self.list.item(i).data(Qt.UserRole) for i in range(self.list.count())
                if self.list.item(i).checkState() == Qt.Checked]

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return bool(self.chosen())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        self.wiz.routes = self.chosen()
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_NAME




class MethodPage(_Page):
    """Omada / other: type the details (CatFlap makes the keys) or pick a WireGuard file."""

    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("How do you want to add it?")
        lay = QtWidgets.QVBoxLayout(self)
        self.manual = QtWidgets.QRadioButton("Type the details (CatFlap creates this computer's keys)")
        self.file = QtWidgets.QRadioButton("Pick a WireGuard file (.conf) from the router")
        for rb, desc in ((self.manual, "You add this computer as a WireGuard peer on the router "
                                       "and copy a few values back here. Step-by-step help on the "
                                       "next page."),
                         (self.file, "If your router gave you a configuration file for this "
                                     "computer.")):
            f = rb.font()
            f.setBold(True)
            rb.setFont(f)
            lay.addWidget(rb)
            d = _title(f"<span style='color:palette(placeholder-text)'>{desc}</span>")
            d.setContentsMargins(24, 0, 0, 8)
            lay.addWidget(d)
        self.note = _title("")
        lay.addWidget(self.note)
        lay.addStretch(1)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        omada = self.wiz.vendor == "omada"
        (self.manual if omada else self.file).setChecked(True)
        self.note.setText(
            "<small>Automatic Omada setup through the Omada Open API is being added; until then "
            "this takes about two minutes by hand.</small>" if omada else "")

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_MANUAL if self.manual.isChecked() else P_FILE


class FilePage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("Pick the WireGuard file")
        lay = QtWidgets.QVBoxLayout(self)
        self.help = QtWidgets.QTextBrowser()
        self.help.setOpenExternalLinks(True)
        lay.addWidget(self.help, 1)
        row = QtWidgets.QHBoxLayout()
        self.path = QtWidgets.QLineEdit()
        self.path.setPlaceholderText("…/Downloads/something.conf")
        browse = QtWidgets.QPushButton("Choose file…")
        browse.clicked.connect(self._browse)
        row.addWidget(self.path, 1)
        row.addWidget(browse)
        lay.addLayout(row)
        form = QtWidgets.QFormLayout()
        self.endpoint = QtWidgets.QLineEdit()
        self.endpoint.setPlaceholderText("optional: public IP or DDNS name, e.g. myhome.ddns.net")
        form.addRow("Site's internet address (if the file's is private or changes)", self.endpoint)
        lay.addLayout(form)
        self.path.textChanged.connect(self.completeChanged)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.help.setHtml(FILE_HELP.get(self.wiz.vendor, FILE_HELP["generic"])
                          + "<p>Then choose the downloaded file below. Use a separate file for "
                            "each computer, so each one can be removed on its own later.</p>")

    def _browse(self) -> None:
        start = str(Path.home() / "Downloads")
        f, _ = QtWidgets.QFileDialog.getOpenFileName(self, "WireGuard file", start,
                                                     "WireGuard configuration (*.conf);;All files (*)")
        if f:
            self.path.setText(f)

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return bool(self.path.text().strip())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        path = self.path.text().strip()
        if not os.path.isfile(path):
            QtWidgets.QMessageBox.warning(self, "CatFlap", "That file doesn't exist.")
            return False
        try:
            cfg = get_driver_class(self.wiz.vendor)(GatewayConfig(name="", vendor=self.wiz.vendor), {}).parse_config(path)
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", "That doesn't look like a WireGuard "
                                          f"configuration file:\n\n{friendly_error(e)}")
            return False
        typed = self.endpoint.text().strip()
        if not typed and netutil.is_private(cfg.endpoint_host):
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Warning)
            box.setWindowTitle("Only reachable at home?")
            box.setTextFormat(Qt.RichText)
            box.setText(f"The file connects to <b>{cfg.endpoint_host}:{cfg.endpoint_port}</b>."
                        + behind_nat_note(cfg.endpoint_host, cfg.endpoint_port)
                        + "<p>Go back and enter the address, or continue anyway (it can be "
                          "added later: Edit the site → Site's internet address)?</p>")
            back = box.addButton("Enter the address", QtWidgets.QMessageBox.RejectRole)
            go_on = box.addButton("Continue anyway", QtWidgets.QMessageBox.AcceptRole)
            box.setDefaultButton(back)
            box.exec()
            if box.clickedButton() is not go_on:
                self.endpoint.setFocus()
                return False
        elif not typed and netutil.is_cgnat(cfg.endpoint_host):
            QtWidgets.QMessageBox.warning(
                self, "CatFlap", f"The file connects to {cfg.endpoint_host}, a shared "
                "internet-provider address (CGNAT). A VPN can't reach the site there; the site "
                "needs a public IP address from its provider.")
        self.wiz.conf_path = path
        self.wiz.manual_cfg = None
        self.wiz.endpoint = typed or None
        self.wiz.file_routes = [r for r in cfg.allowed_ips
                                if not netutil.is_default_route(r) and netutil.net(r).version == 4]
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        # UniFi through the cloud: the networks already came from the API, pick from those.
        return P_NETWORKS if (self.wiz.unifi_file and self.wiz.networks) else P_SITE_NETS


class ManualPage(_Page):
    """Routers without config files: CatFlap makes the key pair, the user adds the peer."""

    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.priv, self.pub = keys.generate_keypair()
        self.setTitle("Add this computer to the router")
        lay = QtWidgets.QVBoxLayout(self)
        self.help = QtWidgets.QTextBrowser()
        self.help.setOpenExternalLinks(True)
        lay.addWidget(self.help, 1)
        mine = QtWidgets.QHBoxLayout()
        mine.addWidget(QtWidgets.QLabel("This computer's public key:"))
        pub = QtWidgets.QLineEdit(self.pub)
        pub.setReadOnly(True)
        mine.addWidget(pub, 1)
        mine.addWidget(copy_button(lambda: self.pub))
        lay.addLayout(mine)
        form = QtWidgets.QFormLayout()
        self.server_key = QtWidgets.QLineEdit()
        self.server_key.setPlaceholderText("the router's WireGuard public key (44 characters, ends in =)")
        self.endpoint = QtWidgets.QLineEdit()
        self.endpoint.setPlaceholderText("DDNS name or public IP, e.g. cabin.tplinkdns.com")
        self.port = QtWidgets.QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(51820)
        self.address = QtWidgets.QLineEdit()
        self.address.setPlaceholderText("e.g. 10.250.1.2 (the Allowed Address you gave this computer)")
        form.addRow("Router's public key", paste_row(self.server_key))
        form.addRow("Site's internet address", paste_row(self.endpoint))
        form.addRow("Port", self.port)
        form.addRow("This computer's VPN address", self.address)
        lay.addLayout(form)
        for w in (self.server_key, self.endpoint, self.address):
            w.textChanged.connect(self.completeChanged)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.help.setHtml(MANUAL_HELP.get(self.wiz.vendor, MANUAL_HELP["generic"]))

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return all(w.text().strip() for w in (self.server_key, self.endpoint, self.address))

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        try:
            cfg = self.wiz.m.manual_peer(self.priv, self.server_key.text(), self.endpoint.text(),
                                         self.port.value(), self.address.text().split("/")[0])
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))
            return False
        self.wiz.manual_cfg = cfg
        self.wiz.conf_path = None
        self.wiz.file_routes = []
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_SITE_NETS


class SiteNetworksPage(_Page):
    """Which networks to reach, when they can't be read from the router's API."""

    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("What do you want to reach at the site?")
        self.setSubTitle("Only these go through the VPN. Web browsing and everything else keeps "
                         "using your normal internet.")
        lay = QtWidgets.QVBoxLayout(self)
        self.list = QtWidgets.QListWidget()
        self.list.itemChanged.connect(lambda _i: self.completeChanged.emit())
        lay.addWidget(self.list, 1)
        row = QtWidgets.QHBoxLayout()
        self.new = QtWidgets.QLineEdit()
        self.new.setPlaceholderText("a network at the site, e.g. 192.168.1.0/24")
        add = QtWidgets.QPushButton("Add")
        add.clicked.connect(self._add)
        self.new.returnPressed.connect(self._add)
        row.addWidget(self.new, 1)
        row.addWidget(add)
        lay.addLayout(row)
        self.help = _title("")
        lay.addWidget(self.help)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        self.list.clear()
        for r in self.wiz.file_routes:
            self._add_item(r, checked=True)
        self.help.setText("<small>Where to find it: " + NETWORK_HELP.get(self.wiz.vendor, NETWORK_HELP["generic"])
                          + "</small>")
        self.completeChanged.emit()

    def _add_item(self, cidr: str, checked: bool) -> None:
        local = _local_routes(self.wiz.m)
        text = cidr + ("   ⚠ same addresses as the network you're on now" if any(
            netutil.overlaps(cidr, r) for r in local) else "")
        it = QtWidgets.QListWidgetItem(text)
        it.setData(Qt.UserRole, cidr)
        it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
        it.setCheckState(Qt.Checked if checked else Qt.Unchecked)
        self.list.addItem(it)

    def _add(self) -> None:
        raw = self.new.text().strip()
        if not raw:
            return
        if "/" not in raw:
            raw += "/24"
        try:
            cidr = str(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            QtWidgets.QMessageBox.warning(self, "CatFlap", f"'{self.new.text()}' isn't a network "
                                          "range like 192.168.1.0/24.")
            return
        self._add_item(cidr, checked=True)
        self.new.clear()
        self.completeChanged.emit()

    def chosen(self) -> list[str]:
        return [self.list.item(i).data(Qt.UserRole) for i in range(self.list.count())
                if self.list.item(i).checkState() == Qt.Checked]

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return bool(self.chosen())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        self.wiz.routes = self.chosen()
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_NAME


class VpnPage(_Page):
    """A VPN service's WireGuard or OpenVPN file: show everything in it, ask for a login."""

    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.vf = None
        self.setTitle("Add a VPN service")
        self.setSubTitle("All your internet traffic goes through it while it's on; your sites "
                         "keep working alongside it.")
        lay = QtWidgets.QVBoxLayout(self)
        self.help = QtWidgets.QTextBrowser()
        self.help.setOpenExternalLinks(True)
        self.help.setHtml(VPN_HELP)
        lay.addWidget(self.help, 2)
        row = QtWidgets.QHBoxLayout()
        self.path = QtWidgets.QLineEdit()
        self.path.setPlaceholderText("…/Downloads/provider-server.conf or .ovpn")
        browse = QtWidgets.QPushButton("Choose file…")
        browse.clicked.connect(self._browse)
        row.addWidget(self.path, 1)
        row.addWidget(browse)
        lay.addLayout(row)
        self.problem = _title("")
        self.problem.setStyleSheet("color: #DC2626")
        self.problem.hide()
        lay.addWidget(self.problem)
        self.table = QtWidgets.QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["Setting", "Value from the file"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.setWordWrap(True)
        self.table.hide()
        lay.addWidget(self.table, 3)
        self.login = QtWidgets.QWidget()
        form = QtWidgets.QFormLayout(self.login)
        form.setContentsMargins(0, 0, 0, 0)
        self.user = QtWidgets.QLineEdit()
        self.pw = QtWidgets.QLineEdit()
        self.pw.setEchoMode(QtWidgets.QLineEdit.Password)
        form.addRow("VPN username", self.user)
        form.addRow("VPN password", self.pw)
        form.addRow(_title("<small>Many providers use separate VPN credentials (Proton: "
                           "<i>OpenVPN / IKEv2 username</i> on the account page), not your "
                           "website login. Saved only in this computer's keyring.</small>"))
        self.login.hide()
        lay.addWidget(self.login)
        self.use_dns = QtWidgets.QCheckBox("Use the VPN provider's DNS servers (recommended: "
                                           "stops DNS leaks)")
        self.use_dns.setChecked(True)
        self.use_dns.setToolTip(
            "On: websites are looked up by the VPN provider, through the VPN. Sites' own\n"
            "names (split DNS) still go to the site, and AdGuard on this computer keeps\n"
            "filtering.\nOff: keep your normal DNS, e.g. AdGuard Home or Pi-hole on your network.")
        lay.addWidget(self.use_dns)
        self.path.textChanged.connect(self._load)
        for w in (self.user, self.pw):
            w.textChanged.connect(self.completeChanged)

    def _browse(self) -> None:
        start = str(Path.home() / "Downloads")
        f, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "VPN config file", start,
            "VPN configuration (*.conf *.ovpn);;WireGuard (*.conf);;OpenVPN (*.ovpn);;All files (*)")
        if f:
            self.path.setText(f)

    def _load(self) -> None:
        self.vf = None
        path = self.path.text().strip()
        self.table.hide()
        self.login.hide()
        self.problem.hide()
        if path and os.path.isfile(path):
            try:
                self.vf = read_vpn_file(path)
            except Exception as e:  # noqa: BLE001
                self.problem.setText(f"Can't use this file: {friendly_error(e)}")
                self.problem.show()
        if self.vf:
            self.help.setMaximumHeight(110)
            rows = self.vf.summary
            self.table.setRowCount(len(rows))
            for i, (k, v) in enumerate(rows):
                self.table.setItem(i, 0, QtWidgets.QTableWidgetItem(k))
                self.table.setItem(i, 1, QtWidgets.QTableWidgetItem(v))
            self.table.resizeColumnToContents(0)
            self.table.resizeRowsToContents()
            self.table.show()
            if self.vf.needs_login:
                if not self.user.text():
                    self.user.setText(self.vf.config.username)
                if not self.pw.text():
                    self.pw.setText(self.vf.config.password)
                self.login.show()
            if self.vf.tunnel == "openvpn" and os.name == "nt":
                self.problem.setText("OpenVPN files aren't supported on Windows yet. Download "
                                     "the WireGuard version from your provider instead.")
                self.problem.show()
        else:
            self.help.setMaximumHeight(16777215)
        self.completeChanged.emit()

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        if not self.vf or (self.vf.tunnel == "openvpn" and os.name == "nt"):
            return False
        return not self.vf.needs_login or bool(self.user.text().strip() and self.pw.text())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        w = self.wiz
        w.vpn_file = self.vf
        w.vpn_user = self.user.text().strip() if self.vf.needs_login else None
        w.vpn_password = self.pw.text() if self.vf.needs_login else None
        w.vpn_dns = self.use_dns.isChecked()
        w.conf_path = None
        w.manual_cfg = None
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_NAME


class NamePage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("Name and color")
        self.setSubTitle("The color is used for the tray icon while you're connected to this site.")
        lay = QtWidgets.QVBoxLayout(self)
        form = QtWidgets.QFormLayout()
        self.name = QtWidgets.QLineEdit()
        self.name.setPlaceholderText("e.g. Home, Office, Mum's house")
        self.name.textChanged.connect(self.completeChanged)
        form.addRow("Name", self.name)
        self.colors = ColorPicker(self)
        form.addRow("Color", self.colors)
        lay.addLayout(form)
        self.connect_now = QtWidgets.QCheckBox("Connect as soon as it's set up")
        lay.addWidget(self.connect_now)
        lay.addStretch(1)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        vf = getattr(self.wiz, "vpn_file", None)
        if vf is not None:
            self.setSubTitle("The color is used for the tray icon while the VPN is on.")
            if not self.name.text():
                self.name.setText(vf.provider or "VPN")
        elif not self.name.text():
            site = getattr(self.wiz, "site", None)
            self.name.setText(site.name if site and site.name.lower() != "default" else "")
        self.colors.first_unused({p.color for p in self.wiz.m.store.profiles().values()})

    def isComplete(self) -> bool:  # noqa: N802 (Qt API)
        return bool(self.name.text().strip())

    def validatePage(self) -> bool:  # noqa: N802 (Qt API)
        w, m = self.wiz, self.wiz.m
        label = self.name.text().strip()
        if any(p.display.lower() == label.lower() for p in m.store.profiles().values()):
            QtWidgets.QMessageBox.warning(self, "CatFlap", f"You already have a site called "
                                          f"'{label}'. Pick another name.")
            return False
        name = m.unique_profile_name(label)
        color = self.colors.color()
        if w.vpn_file is not None:
            fn = lambda: m.import_vpn(w.vpn_file.path, name, label=label, color=color,  # noqa: E731
                                      username=w.vpn_user, password=w.vpn_password,
                                      use_vpn_dns=w.vpn_dns, vpn_file=w.vpn_file)
        elif w.manual_cfg is not None:
            fn = lambda: m.import_peer(w.manual_cfg, name, vendor=w.vendor, routes=w.routes,  # noqa: E731
                                       color=color, label=label)
        elif w.conf_path:
            fn = lambda: m.import_conf(w.conf_path, name, vendor=w.vendor, routes=w.routes,  # noqa: E731
                                       endpoint=w.endpoint, color=color, label=label)
        else:
            fn = lambda: m.provision(w.gateway, name, w.routes, site=w.site.id,  # noqa: E731
                                     endpoint=w.endpoint, color=color, label=label)
        try:
            w.result = run_blocking(self, f"Setting up {label}…", fn)
        except Exception as e:  # noqa: BLE001
            if offer_wireguard_install(self, e, m.backend):
                return self.validatePage()          # WireGuard installed: try again
            QtWidgets.QMessageBox.warning(self, "Setup didn't finish", friendly_error(e))
            return False
        w.connect_after = self.connect_now.isChecked()
        return True

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return P_DONE


class DonePage(_Page):
    def __init__(self, wiz: "SiteWizard"):
        super().__init__()
        self.wiz = wiz
        self.setTitle("Done!")
        lay = QtWidgets.QVBoxLayout(self)
        self.text = _title("")
        lay.addWidget(self.text)
        lay.addStretch(1)
        self.setFinalPage(True)

    def initializePage(self) -> None:  # noqa: N802 (Qt API)
        p = self.wiz.result.profile
        if p.is_vpn:
            dns = ("websites are looked up by the VPN provider" if p.vpn_dns
                   else "your normal DNS stays in use")
            notes = "".join(f"<li>{n}</li>" for n in p.warnings)
            self.text.setText(
                f"<p><b>{p.display}</b> is ready.</p><ul>"
                "<li>while it's on, all your internet traffic goes through it</li>"
                f"<li>{dns}</li>"
                "<li>your sites keep working alongside it: their traffic goes straight to "
                "their routers, around the VPN</li>"
                "<li>it never connects by itself</li>" + notes + "</ul>"
                "<p>Turn it on any time from the CatFlap window or the tray menu.</p>")
            return
        self.text.setText(
            f"<p><b>{p.display}</b> is ready.</p>"
            "<p>CatFlap set it up safely:</p><ul>"
            f"<li>only {', '.join(p.routes)} goes through the VPN</li>"
            "<li>your internet and DNS stay as they are</li>"
            "<li>it never connects by itself, and keeps the connection alive while you use it</li>"
            "</ul>"
            "<p>Connect any time from the CatFlap window or by clicking the cat in the tray.</p>")

    def nextId(self) -> int:  # noqa: N802 (Qt API)
        return -1


class SiteWizard(_Wizard):
    def __init__(self, manager: Manager, parent=None, start_vpn: bool = False):
        super().__init__(parent)
        self.m = manager
        self.vendor = "vpn" if start_vpn else "unifi"
        self.gateway: str | None = None
        self.cloud_key: str | None = None
        self.sites: list = []
        self.site = None
        self.networks: list = []
        self.routes: list[str] = []
        self.file_routes: list[str] = []
        self.unifi_file = False
        self.conf_path: str | None = None
        self.manual_cfg = None
        self.endpoint: str | None = None
        self.vpn_file = None
        self.vpn_user: str | None = None
        self.vpn_password: str | None = None
        self.vpn_dns = True
        self.result = None
        self.connect_after = False
        self.setWindowTitle("Add a VPN service" if start_vpn else "Add a site")
        self.setWizardStyle(QtWidgets.QWizard.ModernStyle)
        self.setPixmap(QtWidgets.QWizard.LogoPixmap, app_icon().pixmap(56, 56))
        self.setOption(QtWidgets.QWizard.NoBackButtonOnLastPage, True)
        self.resize(760, 640)
        self.access_page = UnifiAccessPage(self)
        self.pages = {
            P_VENDOR: VendorPage(self), P_LOGIN: self.access_page, P_CONSOLE: ConsolePage(self),
            P_SITE: SitePage(self), P_SERVER: ServerPage(self), P_NETWORKS: NetworksPage(self),
            P_METHOD: MethodPage(self), P_FILE: FilePage(self), P_MANUAL: ManualPage(self),
            P_SITE_NETS: SiteNetworksPage(self), P_NAME: NamePage(self), P_DONE: DonePage(self),
            P_VPN: VpnPage(self),
        }
        for pid, page in self.pages.items():
            self.setPage(pid, page)
        self.setStartId(P_VPN if start_vpn else P_VENDOR)


class GatewayWizard(_Wizard):
    """Add a UniFi console (cloud or direct) without adding a site yet."""

    def __init__(self, manager: Manager, parent=None):
        super().__init__(parent)
        self.m = manager
        self.gateway: str | None = None
        self.cloud_key: str | None = None
        self.sites: list = []
        self.setWindowTitle("Add a gateway")
        self.setWizardStyle(QtWidgets.QWizard.ModernStyle)
        self.setPixmap(QtWidgets.QWizard.LogoPixmap, app_icon().pixmap(56, 56))
        intro = QtWidgets.QWizardPage()
        intro.setTitle("Add a gateway")
        il = QtWidgets.QVBoxLayout(intro)
        il.addWidget(_title(
            "<p>Adding a gateway lets CatFlap set up sites on it automatically. That works with "
            "<b>UniFi</b> today, through the UniFi cloud.</p><p>For <b>TP-Link Omada</b>, "
            "<b>Alta Labs</b> and other routers you don't need a gateway: use <b>Add a site</b>, "
            "which walks you through it.</p>"))
        il.addStretch(1)
        self.setPage(0, intro)
        self.access_page = UnifiAccessPage(self, final=True)
        self.login = self.access_page
        self.setPage(P_LOGIN, self.access_page)
        self.setPage(P_CONSOLE, ConsolePage(self, final=True))
        self.resize(760, 640)
