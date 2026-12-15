"""The two main-window views.

* :class:`BasicView` - big cards, one Connect button per site, no jargon.
* :class:`AdvancedView` - sites and gateways as tables, routes, endpoints,
  checks and every management action.

Both are display-only: they take data through ``update()`` and report clicks
through signals, so they can also be rendered with demo data as previews in the
first-run wizard.
"""

from __future__ import annotations

from typing import Any

from . import leaks, vpn
from .drivers import DRIVERS
from .model import Profile
from .ui_common import (INFO, AMBER, GREEN, GREY, RED, QtCore, QtGui, QtWidgets, Qt, dot_pixmap,
                        make_pixmap, shield_icon, status_text)

_Base = QtWidgets.QWidget if QtWidgets else object


def _vendor_name(v: str) -> str:
    return DRIVERS[v].display_name if v in DRIVERS else v


def _tunnel_name(p: Profile) -> str:
    return "OpenVPN" if p.tunnel == "openvpn" else "WireGuard"


class SiteCard(_Base):
    def __init__(self, view: "BasicView"):
        super().__init__()
        self.view = view
        self.name = ""
        self.setObjectName("card")
        self.setAttribute(Qt.WA_StyledBackground, True)
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(14)
        self.dot = QtWidgets.QLabel()
        lay.addWidget(self.dot)
        text = QtWidgets.QVBoxLayout()
        text.setSpacing(2)
        self.title = QtWidgets.QLabel()
        f = self.title.font()
        f.setPointSizeF(f.pointSizeF() * 1.35)
        f.setBold(True)
        self.title.setFont(f)
        self.status = QtWidgets.QLabel()
        self.status.setWordWrap(True)
        self.status.linkActivated.connect(lambda link: self.view.cardLink.emit(self.name, link))
        text.addWidget(self.title)
        text.addWidget(self.status)
        lay.addLayout(text, 1)
        self.button = QtWidgets.QPushButton()
        self.button.setMinimumSize(130, 40)
        self.button.clicked.connect(lambda: self.view.toggleRequested.emit(self.name))
        lay.addWidget(self.button)
        # Red ✕: remove this entry. The window asks for confirmation before anything goes.
        self.remove = QtWidgets.QToolButton()
        self.remove.setText("✕")
        self.remove.setObjectName("removeBtn")
        self.remove.setAutoRaise(True)
        self.remove.setCursor(Qt.PointingHandCursor)
        self.remove.setFixedSize(32, 32)
        self.remove.clicked.connect(lambda: self.view.removeRequested.emit(self.name))
        lay.addWidget(self.remove, 0, Qt.AlignVCenter)

    def set_data(self, p: Profile, st: Any, err: str | None, busy: bool,
                 findings: list | None = None) -> None:
        self.name = p.name
        active = bool(st and st.active)
        self.dot.setPixmap(dot_pixmap(p.color or GREY, active, 22))
        self.title.setText(p.display)
        text, color = status_text(st, err, busy)
        kind = ""
        if p.is_vpn:
            kind = ("<span style='color:palette(placeholder-text)'>VPN service"
                    + (" · all internet traffic" if active else "") + "</span> · ")
        html = f"{kind}<span style='color:{color}'>{text}</span>"
        if p.is_vpn and not busy:
            cur = next((sv["label"] for sv in p.servers if sv["id"] == p.server_id), "")
            link = (f"Server: {cur} ▾" if len(p.servers) > 1 and cur else "Servers…")
            html += f" · <a href='servers'>{link}</a>"
        if err == INFO + vpn.KILL_SWITCH_NOTE:
            html += " <a href='unblock'>Unblock internet</a>"
        leak = leaks.summary(findings or []) if active and p.is_vpn and not busy else None
        if leak:
            ok, line = leak
            html += (f"<br><span style='color:{GREEN if ok else AMBER}'>"
                     f"{'✓' if ok else '⚠'} {line}</span>")
        self.status.setText(html)
        self.button.setText("Disconnect" if active else "Connect")
        self.button.setEnabled(not busy)
        self.button.setDefault(not active)
        self.remove.setEnabled(not busy)
        self.remove.setToolTip(f"Remove {p.display}…")
        self.remove.setAccessibleName(f"Remove {p.display}")


ADGUARD = "__adguard__"         # its row id in the Advanced view
_AG_COLORS = {"on": GREEN, "paused": AMBER, "off": GREY, "attention": RED}
_AG_VERBS = {"on": "Turn off", "paused": "Resume", "attention": "Allow…"}
PAUSES = ((5, "For 5 minutes"), (30, "For 30 minutes"), (60, "For 1 hour"),
          ("forever", "Until I resume"))


def adguard_status_html(ag: dict) -> str:
    color = _AG_COLORS.get(ag["state"], GREY)
    text = "Working…" if ag["busy"] else ag["label"]
    html = f"<span style='color:{color}'>{text}</span>"
    if ag.get("update") and ag["state"] != "attention":
        html += f" · <a href='update'>Update to {ag['update']}</a>"
    return html


class AdGuardCard(_Base):
    """AdGuard for Linux, shown like a connection: its main button turns it on and off;
    Pause ▾ and ⋯ (the full AdGuard menu) sit next to it."""

    def __init__(self, view: "BasicView"):
        super().__init__()
        self.view = view
        self.setObjectName("card")
        self.setAttribute(Qt.WA_StyledBackground, True)
        lay = QtWidgets.QHBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(14)
        self.icon = QtWidgets.QLabel()
        lay.addWidget(self.icon)
        text = QtWidgets.QVBoxLayout()
        text.setSpacing(2)
        self.title = QtWidgets.QLabel("AdGuard Ad Blocking")
        f = self.title.font()
        f.setPointSizeF(f.pointSizeF() * 1.35)
        f.setBold(True)
        self.title.setFont(f)
        self.status = QtWidgets.QLabel()
        self.status.setWordWrap(True)
        self.status.linkActivated.connect(lambda _: view.adguardAction.emit("update"))
        text.addWidget(self.title)
        text.addWidget(self.status)
        lay.addLayout(text, 1)
        self.pause = QtWidgets.QToolButton()
        self.pause.setText("Pause")
        self.pause.setMinimumSize(84, 40)
        self.pause.setToolTip("Pause AdGuard for a while; it turns itself back on")
        self.pause.setPopupMode(QtWidgets.QToolButton.InstantPopup)
        self.pause.setToolButtonStyle(Qt.ToolButtonTextOnly)
        pm = QtWidgets.QMenu(self.pause)
        for arg, label in PAUSES:
            pm.addAction(label, lambda a=arg: view.adguardAction.emit(f"pause:{a}"))
        self.pause.setMenu(pm)
        lay.addWidget(self.pause)
        self.button = QtWidgets.QPushButton()
        self.button.setMinimumSize(130, 40)
        self.button.clicked.connect(lambda: view.adguardAction.emit("toggle"))
        lay.addWidget(self.button)
        self.more = QtWidgets.QToolButton()
        self.more.setText("⋯")
        self.more.setObjectName("moreBtn")
        self.more.setAutoRaise(True)
        self.more.setFixedSize(32, 32)
        self.more.setToolTip("AdGuard: pause, updates, HTTPS filtering, filter lists…")
        self.more.clicked.connect(lambda: view.adguardMenu.emit(self.more))
        lay.addWidget(self.more, 0, Qt.AlignVCenter)

    def set_data(self, ag: dict) -> None:
        state, busy = ag["state"], ag["busy"]
        self.icon.setPixmap(shield_icon(state, 26).pixmap(26, 26))
        kind = "<span style='color:palette(placeholder-text)'>Ad blocker on this computer</span> · "
        self.status.setText(kind + adguard_status_html(ag))
        self.button.setText(_AG_VERBS.get(state, "Turn on"))
        self.button.setEnabled(not busy)
        self.button.setDefault(state != "on")
        self.pause.setVisible(state == "on")
        self.pause.setEnabled(not busy)
        self.more.setVisible(state != "attention")
        self.setToolTip(ag.get("text") or "")


class BasicView(_Base):
    toggleRequested = QtCore.Signal(str) if QtCore else None
    addSiteRequested = QtCore.Signal() if QtCore else None
    switchRequested = QtCore.Signal() if QtCore else None
    removeRequested = QtCore.Signal(str) if QtCore else None
    addVpnRequested = QtCore.Signal() if QtCore else None
    cardLink = QtCore.Signal(str, str) if QtCore else None       # (name, link): unblock, servers
    adguardAction = QtCore.Signal(str) if QtCore else None       # toggle, pause:N, update…
    adguardMenu = QtCore.Signal(object) if QtCore else None      # anchor widget for the menu

    def __init__(self):
        super().__init__()
        self.setStyleSheet("#card { border: 1px solid palette(mid); border-radius: 12px;"
                           " background: palette(base); }"
                           " #removeBtn { color: #DC2626; font-weight: bold; font-size: 15px;"
                           " border: none; border-radius: 16px; }"
                           " #removeBtn:hover { background: #DC2626; color: white; }"
                           " #removeBtn:disabled { color: palette(mid); }"
                           " #moreBtn { font-weight: bold; font-size: 17px; border: none;"
                           " border-radius: 16px; }"
                           " #moreBtn:hover { background: palette(mid); }")
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 16)
        head = QtWidgets.QLabel("Your connections")
        f = head.font()
        f.setPointSizeF(f.pointSizeF() * 1.6)
        f.setBold(True)
        head.setFont(f)
        outer.addWidget(head)
        self.hint = QtWidgets.QLabel("Click <b>Connect</b> to reach a site. Sites and a VPN "
                                     "service can be on at the same time.")
        self.hint.setWordWrap(True)
        outer.addWidget(self.hint)

        self.stack = QtWidgets.QStackedWidget()
        outer.addWidget(self.stack, 1)

        # empty state
        empty = QtWidgets.QWidget()
        el = QtWidgets.QVBoxLayout(empty)
        el.addStretch(1)
        pic = QtWidgets.QLabel()
        pic.setPixmap(make_pixmap([], size=120))
        pic.setAlignment(Qt.AlignCenter)
        el.addWidget(pic)
        msg = QtWidgets.QLabel("<h2>No sites yet</h2>Add the first place you want to reach, "
                               "like your home or office. A step-by-step guide will help you.")
        msg.setAlignment(Qt.AlignCenter)
        msg.setWordWrap(True)
        el.addWidget(msg)
        first = QtWidgets.QPushButton("Add your first site")
        first.setMinimumHeight(44)
        first.setDefault(True)
        first.clicked.connect(self.addSiteRequested.emit)
        row = QtWidgets.QHBoxLayout()
        row.addStretch(1)
        row.addWidget(first)
        row.addStretch(1)
        el.addLayout(row)
        el.addStretch(2)
        self.stack.addWidget(empty)

        # cards
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        holder = QtWidgets.QWidget()
        self.cards_layout = QtWidgets.QVBoxLayout(holder)
        self.cards_layout.setSpacing(10)
        self.cards_layout.addStretch(1)
        scroll.setWidget(holder)
        self.stack.addWidget(scroll)
        self.cards: list[SiteCard] = []
        self.ag_card = AdGuardCard(self)
        self.ag_card.hide()
        self.cards_layout.insertWidget(0, self.ag_card)

        bottom = QtWidgets.QHBoxLayout()
        self.add_btn = QtWidgets.QPushButton("＋  Add a site")
        self.add_btn.setMinimumHeight(40)
        self.add_btn.clicked.connect(self.addSiteRequested.emit)
        bottom.addWidget(self.add_btn)
        self.add_vpn_btn = QtWidgets.QPushButton("＋  Add a VPN service")
        self.add_vpn_btn.setMinimumHeight(40)
        self.add_vpn_btn.setToolTip("Proton VPN, PIA, AirVPN, Mullvad… from their WireGuard or "
                                    "OpenVPN file")
        self.add_vpn_btn.clicked.connect(self.addVpnRequested.emit)
        bottom.addWidget(self.add_vpn_btn)
        bottom.addStretch(1)
        switch = QtWidgets.QPushButton("Advanced view")
        switch.setFlat(True)
        switch.clicked.connect(self.switchRequested.emit)
        bottom.addWidget(switch)
        outer.addLayout(bottom)

    def update_data(self, profiles: dict[str, Profile], status: dict[str, Any],
                    errors: dict[str, str], busy: set[str], adguard: dict | None = None,
                    checks: dict[str, list] | None = None, **_: Any) -> None:
        # Sites first, then VPN services, then AdGuard (the last card).
        items = sorted(profiles.values(), key=lambda p: (p.is_vpn, p.display.lower()))
        self.stack.setCurrentIndex(1 if items or adguard else 0)
        self.add_btn.setVisible(bool(items) or bool(adguard))
        self.hint.setVisible(bool(items))
        self.ag_card.setVisible(adguard is not None)
        if adguard is not None:
            self.ag_card.set_data(adguard)
        while len(self.cards) < len(items):
            c = SiteCard(self)
            self.cards_layout.insertWidget(len(self.cards), c)   # before the AdGuard card
            self.cards.append(c)
        while len(self.cards) > len(items):
            c = self.cards.pop()
            c.setParent(None)
            c.deleteLater()
        for card, p in zip(self.cards, items):
            card.set_data(p, status.get(p.name), errors.get(p.name), p.name in busy,
                          (checks or {}).get(p.name))


class AdvancedView(_Base):
    toggleRequested = QtCore.Signal(str) if QtCore else None
    addSiteRequested = QtCore.Signal() if QtCore else None
    addGatewayRequested = QtCore.Signal() if QtCore else None
    switchRequested = QtCore.Signal() if QtCore else None
    action = QtCore.Signal(str, str) if QtCore else None    # (action, profile-or-gateway name)
    adguardAction = QtCore.Signal(str) if QtCore else None
    adguardMenu = QtCore.Signal(object) if QtCore else None

    SITE_COLS = ["", "Site", "Gateway", "Status", "Interface", "Routes", "Endpoint"]
    GW_COLS = ["Gateway", "Vendor", "Address", "Sites"]

    def __init__(self):
        super().__init__()
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(10, 10, 10, 10)
        self.tabs = QtWidgets.QTabWidget()
        outer.addWidget(self.tabs, 1)

        # ---- sites tab
        w = QtWidgets.QWidget()
        lay = QtWidgets.QVBoxLayout(w)
        split = QtWidgets.QSplitter(Qt.Vertical)
        self.sites = QtWidgets.QTableWidget(0, len(self.SITE_COLS))
        self.sites.setHorizontalHeaderLabels(self.SITE_COLS)
        self.sites.horizontalHeader().setStretchLastSection(True)
        self.sites.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.sites.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.sites.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.sites.verticalHeader().setVisible(False)
        self.sites.doubleClicked.connect(lambda _: self._emit_site("toggle"))
        self.sites.itemSelectionChanged.connect(self._show_details)
        split.addWidget(self.sites)
        self.details = QtWidgets.QTextBrowser()
        self.details.setOpenExternalLinks(True)
        split.addWidget(self.details)
        split.setSizes([260, 160])
        lay.addWidget(split, 1)
        row = QtWidgets.QHBoxLayout()
        self.site_buttons: dict[str, QtWidgets.QPushButton] = {}
        for text, act in (("Connect / Disconnect", "toggle"), ("Run checks", "check"),
                          ("Edit…", "edit"), ("Servers…", "servers"), ("Color…", "color"),
                          ("Re-apply settings", "apply"), ("Remove…", "remove")):
            b = QtWidgets.QPushButton(text)
            b.clicked.connect(lambda _=False, a=act: self._emit_site(a))
            row.addWidget(b)
            self.site_buttons[act] = b
        self.ag_more = QtWidgets.QPushButton("AdGuard ▾")
        self.ag_more.setToolTip("Pause, updates, HTTPS filtering, filter lists…")
        self.ag_more.clicked.connect(lambda: self.adguardMenu.emit(self.ag_more))
        self.ag_more.hide()
        row.addWidget(self.ag_more)
        row.addStretch(1)
        add = QtWidgets.QPushButton("＋ Add site…")
        add.clicked.connect(self.addSiteRequested.emit)
        row.addWidget(add)
        lay.addLayout(row)
        self.tabs.addTab(w, "Sites")

        # ---- gateways tab
        g = QtWidgets.QWidget()
        gl = QtWidgets.QVBoxLayout(g)
        self.gws = QtWidgets.QTableWidget(0, len(self.GW_COLS))
        self.gws.setHorizontalHeaderLabels(self.GW_COLS)
        self.gws.horizontalHeader().setStretchLastSection(True)
        self.gws.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.gws.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.gws.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.gws.verticalHeader().setVisible(False)
        gl.addWidget(self.gws, 1)
        grow = QtWidgets.QHBoxLayout()
        for text, act in (("Change API key…", "gw-key"), ("Remove gateway…", "gw-remove")):
            b = QtWidgets.QPushButton(text)
            b.clicked.connect(lambda _=False, a=act: self._emit_gw(a))
            grow.addWidget(b)
        grow.addStretch(1)
        addg = QtWidgets.QPushButton("＋ Add gateway…")
        addg.clicked.connect(self.addGatewayRequested.emit)
        grow.addWidget(addg)
        gl.addLayout(grow)
        gl.addWidget(QtWidgets.QLabel("API keys and passwords are stored only in this "
                                      "computer's keyring."))
        self.tabs.addTab(g, "Gateways")

        bottom = QtWidgets.QHBoxLayout()
        bottom.addStretch(1)
        switch = QtWidgets.QPushButton("Basic view")
        switch.setFlat(True)
        switch.clicked.connect(self.switchRequested.emit)
        bottom.addWidget(switch)
        outer.addLayout(bottom)

        self._profiles: dict[str, Profile] = {}
        self._status: dict[str, Any] = {}
        self._errors: dict[str, str] = {}
        self._checks: dict[str, list] = {}
        self._adguard: dict | None = None
        self.details.setOpenLinks(False)
        self.details.anchorClicked.connect(
            lambda url: self.adguardAction.emit("update") if url.toString() == "update" else
            QtGui.QDesktopServices.openUrl(url))

    # -- helpers
    def selected_site(self) -> str | None:
        rows = self.sites.selectionModel().selectedRows()
        return self.sites.item(rows[0].row(), 1).data(Qt.UserRole) if rows else None

    def selected_gateway(self) -> str | None:
        rows = self.gws.selectionModel().selectedRows()
        return self.gws.item(rows[0].row(), 0).text() if rows else None

    def _emit_site(self, act: str) -> None:
        n = self.selected_site()
        if n == ADGUARD:
            if act in ("toggle", "check"):
                self.adguardAction.emit("toggle" if act == "toggle" else "https-check")
            return
        if n:
            if act == "toggle":
                self.toggleRequested.emit(n)
            else:
                self.action.emit(act, n)

    def _emit_gw(self, act: str) -> None:
        n = self.selected_gateway()
        if n:
            self.action.emit(act, n)

    def _show_details(self) -> None:
        n = self.selected_site()
        is_ag = n == ADGUARD and self._adguard is not None
        prof = self._profiles.get(n) if n and not is_ag else None
        for act, b in self.site_buttons.items():
            b.setVisible((not is_ag or act in ("toggle", "check"))
                         and (act != "servers" or (prof is not None and prof.is_vpn)))
        self.site_buttons["toggle"].setText(
            _AG_VERBS.get(self._adguard["state"], "Turn on") if is_ag else "Connect / Disconnect")
        self.site_buttons["check"].setText("Check HTTPS filtering…" if is_ag else "Run checks")
        self.ag_more.setVisible(is_ag and self._adguard["state"] != "attention")
        if is_ag:
            ag = self._adguard
            rows = [("Type", "Ad blocker on this computer (AdGuard for Linux)"),
                    ("Status", adguard_status_html(ag)),
                    ("Carries", "web ads and trackers are blocked for this computer; works "
                                "with your sites and VPN services")]
            html = "<table>" + "".join(f"<tr><td><b>{k}</b>&nbsp;&nbsp;</td><td>{v}</td></tr>"
                                       for k, v in rows) + "</table>"
            if ag.get("text"):
                html += "<p><b>adguard-cli status</b><br><pre>" + ag["text"].replace(
                    "&", "&amp;").replace("<", "&lt;") + "</pre></p>"
            self.details.setHtml(html)
            return
        p = self._profiles.get(n) if n else None
        if not p:
            self.details.setHtml("<i>Select a site to see its details.</i>")
            return
        st = self._status.get(n)
        if p.is_vpn:
            rows = [("Name (for the command line)", p.name), ("Type", f"VPN service, {_tunnel_name(p)}"),
                    ("Provider", p.provider or "–"), ("Interface", p.ifname),
                    ("Server", f"{p.endpoint_host}:{p.endpoint_port}"),
                    ("Tunnel address", ", ".join(p.addresses) or "assigned by the server"),
                    ("Carries", "all internet traffic; sites go around it"),
                    ("DNS", ("the provider's" + (f" ({', '.join(p.dns_servers)})" if p.dns_servers else ""))
                     if p.vpn_dns else "your normal DNS")]
            if p.ovpn_username:
                rows.append(("Username", p.ovpn_username))
        else:
            rows = self._site_rows(p)
        self._render_details(n, p, st, rows)

    def _site_rows(self, p: Profile) -> list[tuple[str, str]]:
        return [("Name (for the command line)", p.name), ("Interface", p.ifname),
                ("Vendor", _vendor_name(p.vendor)), ("Gateway", p.gateway or "imported .conf"),
                ("Site", p.site_name or "–"), ("Endpoint", f"{p.endpoint_host}:{p.endpoint_port}"),
                ("Tunnel address", ", ".join(p.addresses)), ("VPN subnet", p.vpn_subnet or "–"),
                ("Routed networks", ", ".join(p.routes)),
                ("Split DNS", f"{p.dns_domain} via {', '.join(p.dns_servers)}" if p.dns_domain else "off"),
                ("Device / client id", f"{p.device or '–'} / {p.client_id or '–'}"),
                ("Gateway WAN IP", p.wan_ip or "–")]

    def _render_details(self, n: str, p: Profile, st: Any, rows: list[tuple[str, str]]) -> None:
        if st and st.active:
            rows.append(("Traffic", f"received {st.rx_bytes or 0} B, sent {st.tx_bytes or 0} B"))
        html = "<table>" + "".join(f"<tr><td><b>{k}</b>&nbsp;&nbsp;</td><td>{v}</td></tr>"
                                   for k, v in rows) + "</table>"
        if p.warnings:
            html += "<p><b>Warnings</b><ul>" + "".join(f"<li>{w}</li>" for w in p.warnings) + "</ul></p>"
        checks = self._checks.get(n)
        if checks:
            marks = {"error": "✗", "warning": "!", "info": "i", "ok": "✓"}
            html += "<p><b>Last checks</b><br>" + "<br>".join(
                f"{marks.get(f.level, '-')} {f.message}" for f in checks) + "</p>"
        self.details.setHtml(html)

    def update_data(self, profiles: dict[str, Profile], status: dict[str, Any],
                    errors: dict[str, str], busy: set[str], gateways: dict[str, dict] | None = None,
                    checks: dict[str, list] | None = None, adguard: dict | None = None) -> None:
        self._profiles, self._status, self._errors = profiles, status, errors
        self._checks = checks or {}
        self._adguard = adguard
        sel = self.selected_site()
        self.sites.setRowCount(0)
        for name, p in sorted(profiles.items(), key=lambda kv: ((kv[1].gateway or ""), kv[1].display.lower())):
            st = status.get(name)
            r = self.sites.rowCount()
            self.sites.insertRow(r)
            sw = QtWidgets.QTableWidgetItem()
            sw.setIcon(QtGui.QIcon(dot_pixmap(p.color or GREY, bool(st and st.active))))
            self.sites.setItem(r, 0, sw)
            it = QtWidgets.QTableWidgetItem(p.display)
            it.setData(Qt.UserRole, name)
            self.sites.setItem(r, 1, it)
            where = (f"VPN service ({p.provider or 'provider'}, {_tunnel_name(p)})" if p.is_vpn
                     else f"{p.gateway or 'imported'} ({_vendor_name(p.vendor)})")
            self.sites.setItem(r, 2, QtWidgets.QTableWidgetItem(where))
            self.sites.setItem(r, 3, QtWidgets.QTableWidgetItem(status_text(st, errors.get(name), name in busy)[0]))
            self.sites.setItem(r, 4, QtWidgets.QTableWidgetItem(p.ifname))
            self.sites.setItem(r, 5, QtWidgets.QTableWidgetItem(
                "all internet traffic" if p.is_vpn else ", ".join(p.routes)))
            self.sites.setItem(r, 6, QtWidgets.QTableWidgetItem(f"{p.endpoint_host}:{p.endpoint_port}"))
            if name == sel:
                self.sites.selectRow(r)
        if adguard is not None:
            r = self.sites.rowCount()
            self.sites.insertRow(r)
            sw = QtWidgets.QTableWidgetItem()
            sw.setIcon(shield_icon(adguard["state"]))
            self.sites.setItem(r, 0, sw)
            it = QtWidgets.QTableWidgetItem("AdGuard Ad Blocking")
            it.setData(Qt.UserRole, ADGUARD)
            self.sites.setItem(r, 1, it)
            self.sites.setItem(r, 2, QtWidgets.QTableWidgetItem("Ad blocker (this computer)"))
            st = "Working…" if adguard["busy"] else adguard["label"]
            if adguard.get("update"):
                st += f" · update {adguard['update']} available"
            self.sites.setItem(r, 3, QtWidgets.QTableWidgetItem(st))
            self.sites.setItem(r, 4, QtWidgets.QTableWidgetItem("–"))
            self.sites.setItem(r, 5, QtWidgets.QTableWidgetItem("ads and trackers blocked"))
            self.sites.setItem(r, 6, QtWidgets.QTableWidgetItem("–"))
            if sel == ADGUARD:
                self.sites.selectRow(r)
        self.sites.resizeColumnsToContents()
        self._show_details()

        gsel = self.selected_gateway()
        self.gws.setRowCount(0)
        for gname, g in sorted((gateways or {}).items()):
            r = self.gws.rowCount()
            self.gws.insertRow(r)
            used = [p.display for p in profiles.values() if p.gateway == gname]
            for c, v in enumerate((gname, _vendor_name(g.get("vendor", "")), g.get("url", ""),
                                   ", ".join(used) or "–")):
                self.gws.setItem(r, c, QtWidgets.QTableWidgetItem(v))
            if gname == gsel:
                self.gws.selectRow(r)
        self.gws.resizeColumnsToContents()


def demo_data() -> dict[str, Any]:
    """Example sites for the view previews in the first-run wizard."""
    from .platform.base import TunnelStatus
    home = Profile(name="home", label="Home", ifname="cf-home", vendor="unifi",
                   addresses=["10.250.1.2/32"], peer_public_key="", endpoint_host="home.example.net",
                   endpoint_port=51820, routes=["192.168.1.0/24", "192.168.20.0/24"],
                   gateway="home-udm", color="#22C55E", vpn_subnet="10.250.1.0/28")
    office = Profile(name="office", label="Office", ifname="cf-office", vendor="unifi",
                     addresses=["10.250.2.2/32"], peer_public_key="", endpoint_host="office.example.com",
                     endpoint_port=51820, routes=["10.0.10.0/24"], gateway="office-ucg",
                     color="#3B82F6", vpn_subnet="10.250.2.0/28")
    cabin = Profile(name="cabin", label="Cabin", ifname="cf-cabin", vendor="omada",
                    addresses=["10.250.3.2/32"], peer_public_key="", endpoint_host="cabin.example.org",
                    endpoint_port=51820, routes=["192.168.50.0/24"], color="#F97316")
    proton = Profile(name="proton-vpn", label="Proton VPN", ifname="cf-proton-vpn", vendor="generic",
                     addresses=["10.2.0.2/32"], peer_public_key="", endpoint_host="185.159.157.1",
                     endpoint_port=51820, routes=["0.0.0.0/0"], color="#8B5CF6", kind="vpn",
                     provider="Proton VPN", dns_servers=["10.2.0.1"])
    return {
        "profiles": {"home": home, "office": office, "cabin": cabin, "proton-vpn": proton},
        "status": {"home": TunnelStatus(active=True, rx_bytes=48211, tx_bytes=10233),
                   "office": TunnelStatus(active=False), "cabin": TunnelStatus(active=False),
                   "proton-vpn": TunnelStatus(active=True, rx_bytes=1048211, tx_bytes=90233)},
        "errors": {}, "busy": set(),
        "gateways": {"home-udm": {"vendor": "unifi", "url": "https://192.168.1.1"},
                     "office-ucg": {"vendor": "unifi", "url": "https://10.0.10.1"}},
    }


def render_preview(view_cls, size=(560, 380)) -> "QtGui.QPixmap":
    """Render a view filled with demo data to a pixmap (for the first-run wizard)."""
    v = view_cls()
    v.resize(*size)
    d = demo_data()
    v.update_data(d["profiles"], d["status"], d["errors"], d["busy"], gateways=d["gateways"])
    if isinstance(v, AdvancedView):
        v.sites.selectRow(0)
    v.setAttribute(Qt.WA_DontShowOnScreen, True)
    v.show()
    pm = v.grab()
    v.hide()
    v.deleteLater()
    return pm
