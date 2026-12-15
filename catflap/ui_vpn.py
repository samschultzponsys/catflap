"""Dialogs for VPN services: auto-connect on Wi-Fi, servers, and adding a phone."""

from __future__ import annotations

from . import autovpn
from .ui_common import QtWidgets, Qt

_Dialog = QtWidgets.QDialog if QtWidgets else object


class AutoVpnDialog(_Dialog):
    """Settings → Connect a VPN service on Wi-Fi I don't trust…"""

    def __init__(self, parent, settings: dict, vpns: dict[str, str], ssid: str | None):
        super().__init__(parent)
        self.setWindowTitle("VPN on Wi-Fi you don't trust")
        self.resize(480, 420)
        self.ssid = ssid
        lay = QtWidgets.QVBoxLayout(self)
        intro = QtWidgets.QLabel(
            "On any Wi-Fi that isn't in your trusted list (a café, hotel or airport), CatFlap "
            "connects the VPN service below by itself. Back on a trusted network it "
            "disconnects it again, unless you connected it yourself. If you disconnect it on "
            "an untrusted network, it stays off until you join another one.")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.enabled = QtWidgets.QCheckBox("Connect a VPN service by itself on Wi-Fi I don't trust")
        self.enabled.setChecked(bool(settings.get(autovpn.SETTING)))
        lay.addWidget(self.enabled)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(QtWidgets.QLabel("VPN service:"))
        self.profile = QtWidgets.QComboBox()
        for name, label in sorted(vpns.items(), key=lambda kv: kv[1].lower()):
            self.profile.addItem(label, name)
        want = settings.get(autovpn.PROFILE)
        if want in vpns:
            self.profile.setCurrentIndex(self.profile.findData(want))
        row.addWidget(self.profile, 1)
        lay.addLayout(row)
        if not vpns:
            self.enabled.setChecked(False)
            self.enabled.setEnabled(False)
            note = QtWidgets.QLabel("<i>Add a VPN service first (File → Add a VPN service).</i>")
            lay.addWidget(note)
        lay.addWidget(QtWidgets.QLabel("<b>Trusted Wi-Fi networks</b> (no VPN needed):"))
        self.trusted = QtWidgets.QListWidget()
        for n in settings.get(autovpn.TRUSTED) or []:
            self.trusted.addItem(n)
        lay.addWidget(self.trusted, 1)
        btns = QtWidgets.QHBoxLayout()
        self.add_here = QtWidgets.QPushButton(f"Trust “{ssid}” (the network I'm on)" if ssid
                                              else "Not on Wi-Fi right now")
        self.add_here.setEnabled(bool(ssid))
        self.add_here.clicked.connect(lambda: self._add(ssid or ""))
        btns.addWidget(self.add_here)
        other = QtWidgets.QPushButton("Add another…")
        other.clicked.connect(self._add_other)
        btns.addWidget(other)
        rm = QtWidgets.QPushButton("Remove")
        rm.clicked.connect(lambda: [self.trusted.takeItem(self.trusted.row(i))
                                    for i in self.trusted.selectedItems()])
        btns.addWidget(rm)
        lay.addLayout(btns)
        lay.addWidget(QtWidgets.QLabel("<small>A wired connection always counts as trusted."
                                       "</small>"))
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Save | QtWidgets.QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def names(self) -> list[str]:
        return [self.trusted.item(i).text() for i in range(self.trusted.count())]

    def _add(self, name: str) -> None:
        name = name.strip()
        if name and name not in self.names():
            self.trusted.addItem(name)

    def _add_other(self) -> None:
        name, ok = QtWidgets.QInputDialog.getText(self, "Trusted Wi-Fi", "Network name (SSID):")
        if ok:
            self._add(name)

    def save(self, settings: dict) -> None:
        settings[autovpn.SETTING] = self.enabled.isChecked() and self.profile.count() > 0
        settings[autovpn.PROFILE] = self.profile.currentData() or ""
        settings[autovpn.TRUSTED] = self.names()


class ServersDialog(_Dialog):
    """A VPN service's saved servers: add files, switch, measure, pick the fastest."""

    def __init__(self, parent, app, name: str):
        super().__init__(parent)
        self.app, self.m, self.name = app, app.m, name
        p = self.m.store.profile(name)
        self.setWindowTitle(f"Servers for {p.display}")
        self.resize(620, 400)
        lay = QtWidgets.QVBoxLayout(self)
        intro = QtWidgets.QLabel(
            "Save several server files from the same provider (other countries or cities) "
            "and switch between them here. Download more files from your provider's "
            "WireGuard or OpenVPN page.")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.table = QtWidgets.QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Server", "Address", "Ping", ""])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.doubleClicked.connect(lambda _: self.use())
        lay.addWidget(self.table, 1)
        row = QtWidgets.QHBoxLayout()
        for text, fn in (("Add server file…", self.add), ("Use this server", self.use),
                         ("Measure ping", self.measure), ("Remove", self.remove)):
            b = QtWidgets.QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        lay.addLayout(row)
        self.fastest = QtWidgets.QCheckBox("Pick the fastest server each time I connect")
        self.fastest.setToolTip("Pings each saved server before connecting and uses the one "
                                "that answers quickest. Servers that don't answer ping are "
                                "skipped.")
        self.fastest.setChecked(p.pick_fastest)
        self.fastest.toggled.connect(lambda v: self.m.set_pick_fastest(name, v))
        lay.addWidget(self.fastest)
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.times: dict[str, float | None] = {}
        self.refresh()

    def _warn(self, e: Exception) -> None:
        from .ui_common import friendly_error
        QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))

    def refresh(self) -> None:
        p = self.m.store.profile(self.name)
        servers = p.servers or [{"id": "", "label": p.endpoint_host, "host": p.endpoint_host,
                                 "port": p.endpoint_port}]
        self.table.setRowCount(len(servers))
        for r, sv in enumerate(servers):
            ms = self.times.get(sv["id"], "")
            ping = "" if ms == "" else ("no answer" if ms is None else f"{ms:.0f} ms")
            in_use = sv["id"] == p.server_id or not p.servers
            for c, text in enumerate((sv["label"], f"{sv['host']}:{sv['port']}", ping,
                                      "● in use" if in_use else "")):
                item = QtWidgets.QTableWidgetItem(text)
                item.setData(Qt.UserRole, sv["id"])
                self.table.setItem(r, c, item)
        self.table.resizeColumnsToContents()

    def selected(self) -> str | None:
        rows = self.table.selectionModel().selectedRows()
        return self.table.item(rows[0].row(), 0).data(Qt.UserRole) if rows else None

    def add(self) -> None:
        from .ui_common import run_blocking
        paths, _ = QtWidgets.QFileDialog.getOpenFileNames(
            self, "Choose server files", "", "VPN files (*.conf *.ovpn);;All files (*)")
        for path in paths:
            try:
                run_blocking(self, "Reading…", lambda path=path: self.m.add_server(self.name, path))
            except Exception as e:  # noqa: BLE001
                self._warn(e)
        self.refresh()

    def use(self) -> None:
        from .ui_common import run_blocking
        sid = self.selected()
        if not sid:
            return
        try:
            run_blocking(self, "Switching server…", lambda: self.m.use_server(self.name, sid))
        except Exception as e:  # noqa: BLE001
            self._warn(e)
        self.refresh()
        self.app.poll()

    def measure(self) -> None:
        from .ui_common import run_blocking
        try:
            self.times = run_blocking(self, "Pinging servers…",
                                      lambda: self.m.measure_servers(self.name))
        except Exception as e:  # noqa: BLE001
            self._warn(e)
        self.refresh()

    def remove(self) -> None:
        sid = self.selected()
        if not sid:
            return
        try:
            self.m.remove_server(self.name, sid)
        except Exception as e:  # noqa: BLE001
            self._warn(e)
        self.refresh()
