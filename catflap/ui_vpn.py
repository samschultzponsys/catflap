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
