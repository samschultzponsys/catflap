"""CatFlap window and tray app (Qt / PySide6).

KDE Plasma on Wayland shows QSystemTrayIcon through StatusNotifierItem;
Windows uses the notification area.

* First start: a wizard asks for Basic or Advanced (with live previews) and
  offers to add the first site with a step-by-step guide.
* Basic view: one big card per site with a Connect button.
* Advanced view: sites and gateways tables, details, checks and every action.
* The window minimizes to the tray; closing asks "keep running in the tray or
  quit" (with "remember my choice").
* Tray icon: the cat is a grey outline when nothing is connected, and turns
  the site's color when connected (striped for several sites); red badge after
  a failure.
* Notifications, start-at-login, update check at start-up and every 6 hours, with install-aware
  update instructions.
* Linux with AdGuard for Linux (adguard-cli) installed: AdGuard is listed like
  any connection (a card in the window, a line in the tray menu that turns it
  on and off), with one AdGuard menu (pause, updates, HTTPS filtering, tools)
  that's the same everywhere, and a shield in the icon's top-left corner
  (green on, amber paused, white off).

All real work happens in :class:`catflap.core.Manager` on worker threads.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any

from . import adguard, autostart, autovpn, checks, health, installs, leaks, single, update
from .core import Manager
from .drivers import DRIVERS
from .model import Profile
from .ui_common import (GREY, INFO, ColorDialog, app_icon, offer_wireguard_install, short_status, QtCore, QtGui, QtWidgets, dot_icon, friendly_error, make_icon, require_qt, run_bg, run_blocking, shield_icon)
from .version import __version__

__all__ = ["MainWindow", "TrayApp", "make_icon", "main"]


# ============================================================ small dialogs
class EditSiteDialog(QtWidgets.QDialog if QtWidgets else object):
    def __init__(self, parent, p: Profile):
        super().__init__(parent)
        self.setWindowTitle(f"Edit {p.display}")
        f = QtWidgets.QFormLayout(self)
        self.label = QtWidgets.QLineEdit(p.display)
        self.endpoint = QtWidgets.QLineEdit(p.endpoint_host)
        self.routes = QtWidgets.QLineEdit(", ".join(p.routes))
        self.dns_domain = QtWidgets.QLineEdit(p.dns_domain or "")
        self.dns_domain.setPlaceholderText("e.g. office.lan (optional)")
        self.dns_server = QtWidgets.QLineEdit(", ".join(p.dns_servers))
        self.dns_server.setPlaceholderText("DNS server inside the site, e.g. 192.168.1.1")
        f.addRow("Name", self.label)
        f.addRow("Site's internet address / DDNS name", self.endpoint)
        f.addRow("Networks to reach (comma separated)", self.routes)
        f.addRow("Internal domain (split DNS)", self.dns_domain)
        f.addRow("DNS server for that domain", self.dns_server)
        f.addRow(QtWidgets.QLabel("<small>Only names ending in the internal domain are looked "
                                  "up through the VPN; everything else uses your normal DNS."
                                  "</small>"))
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Save | QtWidgets.QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)


class DiagnosticsDialog(QtWidgets.QDialog if QtWidgets else object):
    """The diagnostics report, with Copy and Save (no keys or passwords in it)."""

    def __init__(self, parent, text: str):
        super().__init__(parent)
        self.setWindowTitle("CatFlap diagnostics")
        self.resize(760, 540)
        lay = QtWidgets.QVBoxLayout(self)
        lay.addWidget(QtWidgets.QLabel(
            "Send this to whoever helps you. It has your connections' settings and this "
            "computer's routes, but no keys or passwords."))
        self.text = QtWidgets.QPlainTextEdit(text)
        self.text.setReadOnly(True)
        self.text.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.FixedFont))
        lay.addWidget(self.text, 1)
        bb = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Close)
        copy = bb.addButton("Copy to clipboard", QtWidgets.QDialogButtonBox.ActionRole)
        save = bb.addButton("Save…", QtWidgets.QDialogButtonBox.ActionRole)
        copy.clicked.connect(self.copy)
        save.clicked.connect(self.save)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.copy()

    def copy(self) -> None:
        QtWidgets.QApplication.clipboard().setText(self.text.toPlainText())

    def save(self) -> None:
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Save diagnostics",
                                                        "catflap-diagnostics.txt",
                                                        "Text files (*.txt)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.text.toPlainText())


# ============================================================ main window
class MainWindow(QtWidgets.QMainWindow if QtWidgets else object):
    def __init__(self, app: "TrayApp"):
        super().__init__()
        from .ui_views import AdvancedView, BasicView
        self.app = app
        self.setWindowTitle("CatFlap")
        self.setWindowIcon(app_icon())
        self.resize(820, 560)
        self.stack = QtWidgets.QStackedWidget()
        self.basic = BasicView()
        self.advanced = AdvancedView()
        self.stack.addWidget(self.basic)
        self.stack.addWidget(self.advanced)
        self.setCentralWidget(self.stack)
        for v in (self.basic, self.advanced):
            v.toggleRequested.connect(self.app.toggle)
            v.addSiteRequested.connect(self.app.add_site)
            v.adguardAction.connect(self.app.adguard_action)
            v.adguardMenu.connect(self.adguard_popup)
        self.basic.switchRequested.connect(lambda: self.set_mode("advanced"))
        self.advanced.switchRequested.connect(lambda: self.set_mode("basic"))
        self.basic.removeRequested.connect(self.remove_site)
        self.basic.addVpnRequested.connect(self.app.add_vpn)
        self.basic.cardLink.connect(self.card_link)
        self.advanced.addGatewayRequested.connect(self.app.add_gateway)
        self.advanced.action.connect(self.on_action)

        mb = self.menuBar()
        fm = mb.addMenu("&File")
        fm.addAction("Add a site…", self.app.add_site)
        fm.addAction("Add a VPN service (Proton VPN, PIA, AirVPN…)…", self.app.add_vpn)
        fm.addAction("Add a gateway…", self.app.add_gateway)
        fm.addAction("Add a phone or tablet (QR code)…", self.app.add_device)
        fm.addSeparator()
        fm.addAction("Export everything (to move to another computer)…", self.export)
        fm.addAction("Import from another computer…", self.import_bundle)
        fm.addSeparator()
        fm.addAction("Hide to tray", self.hide)
        fm.addAction("Quit", self.app.quit)
        vm = mb.addMenu("&View")
        grp = QtGui.QActionGroup(self)
        self.a_basic = vm.addAction("Basic")
        self.a_adv = vm.addAction("Advanced")
        for a, mode in ((self.a_basic, "basic"), (self.a_adv, "advanced")):
            a.setCheckable(True)
            grp.addAction(a)
            a.triggered.connect(lambda _=False, mo=mode: self.set_mode(mo))
        sm = mb.addMenu("&Settings")
        self.a_autostart = sm.addAction("Start CatFlap when I log in")
        self.a_autostart.setCheckable(True)
        self.a_autostart.setChecked(autostart.is_enabled())
        self.a_autostart.toggled.connect(self.set_autostart)
        self.a_updates = sm.addAction("Check for updates automatically")
        self.a_updates.setCheckable(True)
        self.a_updates.setChecked(self.app.settings.get("update_check", True))
        self.a_updates.toggled.connect(lambda v: self.app.set_setting("update_check", v))
        self.a_auto_install = sm.addAction("Install updates automatically")
        self.a_auto_install.setCheckable(True)
        self.a_auto_install.setChecked(self.app.settings.get(update.AUTO_SETTING, True))
        self.a_auto_install.setToolTip(
            "Windows, pip, pipx and the Flatpak (once allowed): updates install and CatFlap "
            "restarts by itself. RPM and .deb need your password, so the update window opens.")
        self.a_auto_install.toggled.connect(lambda v: self.app.set_setting(update.AUTO_SETTING, v))
        self.a_cleanup = sm.addAction("Look for old or duplicate CatFlap installs")
        self.a_cleanup.setCheckable(True)
        self.a_cleanup.setChecked(self.app.settings.get(installs.SETTING, True))
        self.a_cleanup.toggled.connect(lambda v: self.app.set_setting(installs.SETTING, v))
        sm.addAction("Clean up old CatFlap installs now…",
                     lambda: self.app.check_installs(manual=True))
        try:
            lists_sites = getattr(self.app.m.backend, "os_vpn_list", False)
        except Exception:  # noqa: BLE001 - no backend here: nothing to offer
            lists_sites = False
        if lists_sites:
            self.a_keep_entries = sm.addAction("Keep sites in the system's VPN list")
            self.a_keep_entries.setCheckable(True)
            self.a_keep_entries.setChecked(self.app.m.keeps_os_entries())
            self.a_keep_entries.setToolTip(
                "On: every site is listed in your system's network/VPN menu all the time.\n"
                "Off: a site is listed there only while it's connected.")
            self.a_keep_entries.toggled.connect(self.app.set_keep_os_entries)
        self.a_leak = sm.addAction("Run a leak test when a VPN service connects")
        self.a_leak.setCheckable(True)
        self.a_leak.setChecked(self.app.settings.get("vpn_leak_test", True))
        self.a_leak.setToolTip("Checks that websites see the VPN's address (also over IPv6) and "
                               "that names are looked up through the VPN. Shown on its card.")
        self.a_leak.toggled.connect(lambda v: self.app.set_setting("vpn_leak_test", v))
        sm.addAction("Connect a VPN service on Wi-Fi I don't trust…", self.app.auto_vpn_dialog)
        self.a_kill = sm.addAction("Kill switch: block the internet if a VPN service drops")
        self.a_kill.setCheckable(True)
        self.a_kill.setChecked(self.app.settings.get("vpn_kill_switch", False))
        self.a_kill.setToolTip("When a connected VPN service drops, nothing goes out unprotected "
                               "until it reconnects (CatFlap retries) or you click Unblock.")
        self.a_kill.toggled.connect(self.app.set_kill_switch)
        self.a_reconnect = sm.addAction("Reconnect a site that stops answering")
        self.a_reconnect.setCheckable(True)
        self.a_reconnect.setChecked(self.app.settings.get("auto_reconnect", True))
        self.a_reconnect.setToolTip("When nothing has come back from a connected site or VPN for "
                                    "3 minutes, reconnect it (at most every 10 minutes).")
        self.a_reconnect.toggled.connect(lambda v: self.app.set_setting("auto_reconnect", v))
        sm.addAction("Ask again what the close button does",
                     lambda: self.app.set_setting("close_behavior", "ask"))
        sm.addAction("Check for other VPN software…",
                     lambda: self.app.check_conflicting_apps(manual=True))
        tm = sm.addMenu("Tray icon when connected")
        tgrp = QtGui.QActionGroup(self)
        current = self.app.settings.get("tray_style", "site")
        for style, label in (("site", "Site colors (blend when several are connected)"),
                             ("cycle", "Cycle through site colors"),
                             ("blue", "Blue")):
            a = tm.addAction(label)
            a.setCheckable(True)
            a.setChecked(style == current)
            tgrp.addAction(a)
            a.triggered.connect(lambda _=False, st=style: self.app.set_tray_style(st))
        # AdGuard gets its own menu (the same one as everywhere else), shown only when
        # AdGuard for Linux is installed or waiting for the Flatpak permission.
        self.ag_menu = mb.addMenu("&AdGuard")
        self.ag_menu.aboutToShow.connect(lambda: self.app.fill_adguard_menu(self.ag_menu))
        self.ag_menu.menuAction().setVisible(False)
        hm = mb.addMenu("&Help")
        hm.addAction("Setup guide…", self.app.first_run)
        hm.addAction("Check for updates…", lambda: self.app.check_updates(interactive=True))
        hm.addAction("Copy diagnostics (for asking for help)…", self.app.show_diagnostics)
        hm.addAction("About CatFlap", self.about)
        self.set_mode(self.app.settings.get("ui_mode", "basic"), save=False)

    # -- view
    def set_mode(self, mode: str, save: bool = True) -> None:
        mode = "advanced" if mode == "advanced" else "basic"
        self.stack.setCurrentWidget(self.advanced if mode == "advanced" else self.basic)
        (self.a_adv if mode == "advanced" else self.a_basic).setChecked(True)
        if save:
            self.app.set_setting("ui_mode", mode)
        self.refresh()

    def refresh(self) -> None:
        a = self.app
        ag = a.adguard_view_state()
        self.ag_menu.menuAction().setVisible(ag is not None)
        self.stack.currentWidget().update_data(a.profiles, a.status, a.errors, a.busy,
                                               gateways=a.m.store.gateways(), checks=a.checks,
                                               adguard=ag)

    def card_link(self, name: str, link: str) -> None:
        """A link in a card's status line."""
        if link == "unblock":
            self.app.unblock()
        elif link == "servers":
            self.app.show_servers(name)

    def adguard_popup(self, anchor) -> None:
        """The AdGuard menu, under a button (Basic card ⋯, Advanced "AdGuard ▾")."""
        menu = QtWidgets.QMenu(self)
        self.app.fill_adguard_menu(menu)
        menu.exec(anchor.mapToGlobal(QtCore.QPoint(0, anchor.height())))

    # -- advanced actions
    def on_action(self, act: str, name: str) -> None:
        a, m = self.app, self.app.m
        try:
            if act == "check":
                a.checks[name] = run_blocking(self, "Running checks…", lambda: m.preflight(name))
                self.refresh()
            elif act == "color":
                p = m.store.profile(name)
                dlg = ColorDialog(self, f"Color for {p.display}", p.color or "")
                if a.run_dialog(dlg):
                    m.update_profile(name, color=dlg.picker.color())
                    a.poll()
            elif act == "edit":
                self.edit_site(name)
            elif act == "apply":
                run_blocking(self, "Re-applying safe settings…", lambda: m.apply(name))
                QtWidgets.QMessageBox.information(self, "CatFlap", "Settings re-applied.")
            elif act == "remove":
                self.remove_site(name)
            elif act == "servers":
                a.show_servers(name)
            elif act == "gw-key":
                key, ok = QtWidgets.QInputDialog.getText(self, "Change API key",
                                                         f"New API key for '{name}':",
                                                         QtWidgets.QLineEdit.Password)
                if ok and key.strip():
                    names = [name]
                    others = m.gateways_sharing_key(name)
                    if others and QtWidgets.QMessageBox.question(
                            self, "Change API key", "These gateways use the same key: "
                            f"{', '.join(others)}.\n\nUse the new key for them too?",
                            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No,
                            QtWidgets.QMessageBox.Yes) == QtWidgets.QMessageBox.Yes:
                        names += others
                    for n in names:
                        m.set_gateway_secret(n, "api_key", key.strip())
                    old = m.key_expiry(name)
                    date, ok = QtWidgets.QInputDialog.getText(
                        self, "When does the key expire?",
                        "If you chose an expiry date when you created the key, enter it as "
                        "YYYY-MM-DD and CatFlap warns you two weeks ahead.\nLeave it empty if "
                        "the key never expires.", QtWidgets.QLineEdit.Normal, "")
                    if ok:
                        try:
                            for n in names:
                                m.set_key_expiry(n, date.strip() or None)
                        except ValueError:
                            QtWidgets.QMessageBox.warning(self, "CatFlap", f"“{date}” isn't a date "
                                                          "like 2027-03-31; the expiry wasn't saved.")
                            m.set_key_expiry(name, old.isoformat() if old else None)
                    for n in names:
                        a._key_warned.pop(n, None)
                    QtWidgets.QMessageBox.information(self, "CatFlap", "API key updated.")
            elif act == "gw-remove":
                if QtWidgets.QMessageBox.question(
                        self, "Remove gateway", f"Remove gateway '{name}' and its saved API key "
                        "from this computer?") == QtWidgets.QMessageBox.Yes:
                    m.remove_gateway(name)
                    a.poll()
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))

    def edit_site(self, name: str) -> None:
        m = self.app.m
        p = m.store.profile(name)
        if p.is_vpn:
            label, ok = QtWidgets.QInputDialog.getText(
                self, "Edit VPN service", "Name (a VPN service always carries all internet "
                "traffic; to change server, use Servers…):", text=p.display)
            if ok and label.strip():
                m.update_profile(name, label=label.strip())
                self.app.poll()
            return
        dlg = EditSiteDialog(self, p)
        if not self.app.run_dialog(dlg):
            return
        routes = [r.strip() for r in dlg.routes.text().split(",") if r.strip()]
        dom = dlg.dns_domain.text().strip()
        servers = [s.strip() for s in dlg.dns_server.text().split(",") if s.strip()]
        endpoint = dlg.endpoint.text().strip()
        kw: dict[str, Any] = {"label": dlg.label.text().strip() or p.display}
        if endpoint and endpoint != p.endpoint_host:
            kw["endpoint"] = endpoint
        if routes != p.routes:
            kw["routes"] = routes
        if dom != (p.dns_domain or "") or servers != p.dns_servers:
            if dom:
                kw.update(dns_domain=dom, dns_servers=servers or None)
            else:
                kw["clear_dns"] = True
        try:
            run_blocking(self, "Saving…", lambda: m.update_profile(name, **kw))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))
        self.app.poll()

    def remove_site(self, name: str) -> None:
        m = self.app.m
        p = m.store.profile(name)
        box = QtWidgets.QMessageBox(self)
        box.setIcon(QtWidgets.QMessageBox.Warning)
        box.setWindowTitle(f"Remove {p.display}?")
        box.setText(f"Remove <b>{p.display}</b> from this computer?")
        info = "It's disconnected first if it's connected. This can't be undone."
        revoke = None
        if p.gateway and p.client_id:
            info += (" You can also delete this computer's access on the router, so the key on "
                     "this computer stops working.")
            revoke = box.addButton("Remove and delete on router", QtWidgets.QMessageBox.DestructiveRole)
        box.setInformativeText(info)
        local = box.addButton("Remove from this computer", QtWidgets.QMessageBox.DestructiveRole)
        cancel = box.addButton(QtWidgets.QMessageBox.Cancel)
        box.setDefaultButton(cancel)          # Enter never deletes by accident
        box.setEscapeButton(cancel)
        box.exec()
        if box.clickedButton() not in (revoke, local):
            return
        do_revoke = box.clickedButton() is revoke
        try:
            run_blocking(self, "Removing…", lambda: m.remove(name, revoke=do_revoke))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))
        self.app.poll()

    # -- settings / files
    def set_autostart(self, v: bool) -> None:
        try:
            autostart.set_enabled(v)
        except OSError as e:
            QtWidgets.QMessageBox.warning(self, "CatFlap", str(e))

    def _ask_pass(self, title: str, confirm: bool) -> str | None:
        pw, ok = QtWidgets.QInputDialog.getText(
            self, title, "Passphrase (at least 8 characters). You'll need it on the other "
                         "computer:", QtWidgets.QLineEdit.Password)
        if not ok:
            return None
        if confirm:
            again, ok = QtWidgets.QInputDialog.getText(self, title, "Type it again:",
                                                       QtWidgets.QLineEdit.Password)
            if not ok or again != pw:
                QtWidgets.QMessageBox.warning(self, "CatFlap", "The passphrases don't match.")
                return None
        return pw

    def export(self) -> None:
        QtWidgets.QMessageBox.information(
            self, "Export everything",
            "This saves your routers, API keys, sites and their keys into one file, locked "
            "with a passphrase, so you can set up another computer quickly.\n\n"
            "Don't use the same site on both computers at the same time; for a second "
            "computer it's best to add the site again there.")
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "Export CatFlap", os.path.expanduser("~/Downloads/catflap-export.json"))
        if not path:
            return
        pw = self._ask_pass("Lock the export", confirm=True)
        if pw is None:
            return
        try:
            text = self.app.m.export(pw)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
            QtWidgets.QMessageBox.information(self, "CatFlap", f"Saved to {path}.")
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))

    def import_bundle(self) -> None:
        from .bundle import is_encrypted
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Import CatFlap export", os.path.expanduser("~/Downloads"),
            "CatFlap export (*.json);;All files (*)")
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            pw = self._ask_pass("Unlock the export", confirm=False) if is_encrypted(text) else None
            plan = run_blocking(self, "Reading the export…", lambda: self.app.m.preview_bundle(text, pw))
            choice = "keep"
            clashes = plan["conflict_sites"] + plan["conflict_gateways"]
            if clashes:
                box = QtWidgets.QMessageBox(self)
                box.setWindowTitle("Merge with what's here?")
                box.setText("These already exist on this computer with different settings:\n\n  "
                            + "\n  ".join(clashes))
                box.setInformativeText(
                    f"{len(plan['new_sites'])} new site(s) and {len(plan['new_gateways'])} new "
                    "gateway(s) will be added either way; identical ones are left alone.")
                keep = box.addButton("Keep mine", QtWidgets.QMessageBox.AcceptRole)
                replace = box.addButton("Replace with imported", QtWidgets.QMessageBox.DestructiveRole)
                both = box.addButton("Keep both", QtWidgets.QMessageBox.ActionRole)
                box.addButton(QtWidgets.QMessageBox.Cancel)
                box.setDefaultButton(keep)
                self.app.run_dialog(box)
                clicked = box.clickedButton()
                if clicked not in (keep, replace, both):
                    return
                choice = "replace" if clicked is replace else "both" if clicked is both else "keep"
            msgs = run_blocking(self, "Importing…",
                                lambda: self.app.m.import_bundle(text, pw, on_conflict=choice))
            QtWidgets.QMessageBox.information(self, "CatFlap", "\n".join(msgs))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self, "CatFlap", friendly_error(e))
        self.app.poll()

    def about(self) -> None:
        info = update.detect_install()
        QtWidgets.QMessageBox.about(
            self, "About CatFlap",
            f"<b>CatFlap {__version__}</b><br>Safe WireGuard remote access to your sites.<br><br>"
            f"Installed via: <b>{info.method}</b> {info.detail}<br>"
            f"Licensed under the Apache License 2.0; see NOTICE.<br>"
            f"<a href='https://github.com/{update.REPO}'>github.com/{update.REPO}</a>")

    # -- window behaviour
    def closeEvent(self, ev) -> None:  # noqa: N802 (Qt API)
        if self.app.quitting:
            ev.accept()
            return
        behavior = self.app.settings.get("close_behavior", "ask")
        if behavior == "ask":
            box = QtWidgets.QMessageBox(self)
            box.setWindowTitle("Close CatFlap?")
            box.setText("Keep CatFlap running in the system tray, or quit completely?")
            box.setInformativeText("Connected sites stay connected either way.")
            tray_btn = box.addButton("Keep running in tray", QtWidgets.QMessageBox.AcceptRole)
            quit_btn = box.addButton("Quit CatFlap", QtWidgets.QMessageBox.DestructiveRole)
            box.addButton(QtWidgets.QMessageBox.Cancel)
            remember = QtWidgets.QCheckBox("Remember my choice")
            box.setCheckBox(remember)
            box.setDefaultButton(tray_btn)
            box.exec()
            if box.clickedButton() is tray_btn:
                behavior = "tray"
            elif box.clickedButton() is quit_btn:
                behavior = "quit"
            else:
                ev.ignore()
                return
            if remember.isChecked():
                self.app.set_setting("close_behavior", behavior)
        if behavior == "quit":
            ev.accept()
            self.app.quit()
        else:
            ev.ignore()
            self.hide()

    def changeEvent(self, ev) -> None:  # noqa: N802 (Qt API)
        # Minimizing sends the window to the tray instead of the task bar.
        if ev.type() == QtCore.QEvent.WindowStateChange and self.isMinimized():
            QtCore.QTimer.singleShot(0, self.hide)
        super().changeEvent(ev)


# ============================================================ tray app
class TrayApp(QtCore.QObject if QtCore else object):
    # Runs a callable on the GUI thread (from a notification's worker thread).
    _call_soon = QtCore.Signal(object) if QtCore else None
    POLL_MS = 5000
    UPDATE_CHECK_MS = 6 * 3600 * 1000   # while running, look for a new release every 6 hours
    INSTALL_CHECK_MS = 60_000      # look for a newer installed CatFlap every minute
    KEY_CHECK_MS = 12 * 3600 * 1000  # test gateways' API keys twice a day
    SANDBOX_DETECT_S = 300         # Flatpak without permission: look for AdGuard every 5 min
    CYCLE_MS = 100          # tray color cycling: 100 ms steps,
    CYCLE_STEP = 0.04       # 2.5 s per site color

    def __init__(self, qapp: "QtWidgets.QApplication", manager: Manager | None = None,
                 adguard_cli: "adguard.AdGuard | None" = None):
        super().__init__()
        self.qapp = qapp
        self.m = manager or Manager()
        self.ag = adguard_cli or adguard.AdGuard()
        self.ag_state = adguard.MISSING
        self.ag_text = ""
        self.ag_busy = False
        self._ag_polling = False
        self.ag_update: str | None = None
        self.ag_in_sandbox_seen = False     # Flatpak: AdGuard runs, but we may not control it
        self._ag_detect_at = 0.0
        self._ag_asked = False
        # Keeping AdGuard on (see adguard.should_restart) and its daily filter update.
        self._ag_restart_try = 0.0
        self._ag_restart_failures = 0
        self._ag_hold_until = 0.0            # an update in a terminal stops it on purpose
        self._legacy_click = None            # what a click on the last Qt notification does
        self._ag_pending = None              # (menu label, action) shown in the tray menu
        self._ag_cert_tried = False          # made AdGuard a certificate this session
        self._ag_service_checked = False
        self._ag_refreshing = False
        self._started_at = time.time()
        self.settings = self.m.store.settings()
        self.quitting = False
        self.instance_server = None         # see claim_single_instance()
        self.paused = 0
        self.profiles: dict[str, Profile] = self.m.store.profiles()
        self.status: dict[str, Any] = {}
        self.errors: dict[str, str] = {}
        self.busy: set[str] = set()
        self.checks: dict[str, list] = {}
        self.update_status: update.UpdateStatus | None = None
        self.health = health.Watch()
        self.stale: set[str] = set()          # connected, but the router stopped answering
        self._stale_prompt: str | None = None
        self._auto_reconnected: dict[str, float] = {}

        self.tray = QtWidgets.QSystemTrayIcon(make_icon([]), self)
        self.tray.setToolTip("CatFlap: not connected")
        self.menu = QtWidgets.QMenu()
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self._activated)
        self.tray.messageClicked.connect(self._message_clicked)
        self._call_soon.connect(self._run_callable)
        self.window = MainWindow(self)

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(self.POLL_MS)
        self._phase = 0.0
        self._cycle = QtCore.QTimer(self)        # tray color cycling (style "cycle")
        self._cycle.timeout.connect(self._cycle_tick)
        self._render()
        self.poll()
        self._ks_blocked = None
        self._ks_next_try = 0.0
        self.auto_state = autovpn.State()
        run_bg(self.m.tidy_kill_switch, lambda r, e: None)
        if not self.m.keeps_os_entries():
            # Sites disconnected while CatFlap wasn't running (or from the system's menu).
            run_bg(self.m.tidy_os_entries, lambda r, e: None)
        if self.settings.get("update_check", True):
            # Every start asks GitHub afresh (not yesterday's answer), then every few hours.
            QtCore.QTimer.singleShot(3000, lambda: self.check_updates(interactive=False))
        self._update_timer = QtCore.QTimer(self)
        self._update_timer.timeout.connect(self._periodic_update_check)
        self._update_timer.start(self.UPDATE_CHECK_MS)
        # Restart by ourselves when a newer CatFlap gets installed while we run
        # (from the update window, a terminal, Discover or dnf).
        self._restarting = False
        self._auto_updating = False
        self._install_checking = False
        self._install_timer = QtCore.QTimer(self)
        self._install_timer.timeout.connect(self.check_installed_version)
        self._install_timer.start(self.INSTALL_CHECK_MS)
        # Gateways' API keys: test them now and then, so an expired one is noticed before
        # you need it (UniFi's API doesn't say when a key expires).
        self._key_warned: dict[str, tuple[str, str]] = {}
        self._key_timer = QtCore.QTimer(self)
        self._key_timer.timeout.connect(self.check_gateway_keys)
        self._key_timer.start(self.KEY_CHECK_MS)
        QtCore.QTimer.singleShot(90_000, self.check_gateway_keys)

    # -- settings
    def set_keep_os_entries(self, keep: bool) -> None:
        def done(problems, err):
            self.profiles = self.m.store.profiles()
            if err or problems:
                QtWidgets.QMessageBox.warning(
                    self.window, "CatFlap", "Couldn't update every site in the system's VPN list:\n\n"
                    + (friendly_error(err) if err else "\n".join(problems)))
            self.poll()
        run_bg(lambda: self.m.set_keep_os_entries(keep), done)

    def set_setting(self, key: str, value: Any) -> None:
        self.settings[key] = value
        self.m.store.save()

    # -- dialogs pause polling so the store isn't reloaded under them
    def run_dialog(self, dlg) -> bool:
        self.paused += 1
        try:
            return bool(dlg.exec())
        finally:
            self.paused -= 1
            self.poll()

    # -- polling
    def poll(self) -> None:
        if self.paused:
            return
        self.poll_adguard()
        m = self.m

        def work():
            m.store.reload()   # the CLI may have changed things
            profiles = m.store.profiles()
            st = {}
            for n, p in profiles.items():
                try:
                    st[n] = m.backend.status(p)
                except Exception:  # noqa: BLE001
                    st[n] = None
            if not m.keeps_os_entries() and any(
                    p.backend_id and s is not None and not s.active
                    for p, s in ((profiles[n], st[n]) for n in profiles)):
                m.tidy_os_entries()          # e.g. disconnected from the system's own menu
                profiles = m.store.profiles()
            armed = m.kill_switch_armed()
            blocked = bool(armed and armed in st and st[armed] is not None
                           and not st[armed].active and m.backend.kill_switch_on())
            ssid = None
            if self.settings.get(autovpn.SETTING):
                try:
                    ssid = m.backend.current_wifi()
                except Exception:  # noqa: BLE001 - unknown counts as not on Wi-Fi
                    ssid = None
            return profiles, st, (armed if blocked else None), ssid
        run_bg(work, self._polled)

    def _polled(self, res, err) -> None:
        if err or res is None:
            return
        self.profiles, self.status, blocked, ssid = res
        self._kill_switch_polled(blocked)
        self._auto_vpn(ssid)
        self._check_health()
        self._render()

    # -- a connected site or VPN whose other end stopped answering (see health.py)
    AUTO_RECONNECT_GAP_S = 600

    def _check_health(self) -> None:
        stale = {n for n, p in self.profiles.items() if n not in self.busy
                 and self.health.update(n, self.status.get(n), keepalive=p.keepalive or 0)}
        for n in sorted(stale - self.stale):
            label = self.profiles[n].display
            last = self._auto_reconnected.get(n, 0)
            if self.settings.get("auto_reconnect", True) and time.time() - last > self.AUTO_RECONNECT_GAP_S:
                self._auto_reconnected[n] = time.time()
                self.tray.showMessage(f"CatFlap: {label} stopped answering",
                                      "Nothing has come back from it for 3 minutes. Reconnecting…",
                                      QtWidgets.QSystemTrayIcon.Warning, 5000)
                QtCore.QTimer.singleShot(0, lambda n=n: self.reconnect(n))
            else:
                self._stale_prompt = n
                self.tray.showMessage(
                    f"CatFlap: {label} stopped answering",
                    "It's still connected, but nothing has come back from it for 3 minutes (its "
                    "address may have changed, or the internet is down at one end). Click to "
                    "reconnect.", QtWidgets.QSystemTrayIcon.Warning, 10000)
        self.stale = stale

    def check_gateway_keys(self) -> None:
        if self.quitting or not self.m.store.gateways():
            return
        reachable = self._reachable_gateways()
        run_bg(lambda: self.m.check_gateway_keys(test=reachable), self._gateway_keys_checked)

    def _reachable_gateways(self) -> set[str]:
        """Gateways whose site is connected: only these are asked whether their API key still
        works (elsewhere a refusal can come from whatever answers at that address)."""
        return {p.gateway for n, p in self.profiles.items() if p.gateway
                and (st := self.status.get(n)) is not None and st.active}

    def _gateway_keys_checked(self, problems, err) -> None:
        if err or not problems:
            return
        import datetime as _dt
        today = _dt.date.today().isoformat()
        for name, why in sorted(problems.items()):
            if self._key_warned.get(name) == (why, today):
                continue                       # said so already today
            self._key_warned[name] = (why, today)
            self.tray.showMessage(
                f"CatFlap: gateway “{name}”", f"{why[0].upper()}{why[1:]}. Create a new key (UniFi: "
                "Settings → Control Plane → Integrations, or unifi.ui.com → Settings → API Keys) and paste it "
                "in Advanced view → Gateways → Change API key.",
                QtWidgets.QSystemTrayIcon.Warning, 15000)

    def reconnect(self, name: str) -> None:
        if name in self.busy:
            return
        self.busy.add(name)
        self.health.forget(name)
        self.stale.discard(name)
        self._render()
        m = self.m

        def work():
            try:
                m.disconnect(name)
            except Exception:  # noqa: BLE001 - connect below reports what matters
                pass
            return m.connect(name)
        run_bg(work, lambda r, e: self._toggled(name, r, e, True))

    # -- auto-connect on untrusted Wi-Fi (optional, see autovpn.py)
    def _auto_vpn(self, ssid: str | None) -> None:
        if not self.settings.get(autovpn.SETTING):
            return
        name = self.settings.get(autovpn.PROFILE)
        p = self.profiles.get(name or "")
        if p is None or name in self.busy or getattr(self, "_ks_blocked", None):
            return
        vpn_on = any(q.is_vpn and (st := self.status.get(n)) is not None and st.active
                     for n, q in self.profiles.items())
        action = autovpn.decide(self.settings, ssid, vpn_on, self.auto_state)
        if action == autovpn.CONNECT:
            self.busy.add(name)
            self.tray.showMessage("CatFlap", f"“{ssid}” isn't one of your trusted networks: "
                                  f"connecting {p.display}.", QtWidgets.QSystemTrayIcon.Information,
                                  4000)
            run_bg(lambda: self.m.connect(name), lambda r, e: self._auto_connected(name, ssid, r, e))
        elif action == autovpn.DISCONNECT:
            self.busy.add(name)
            self.auto_state.auto_connected = False
            run_bg(lambda: self.m.disconnect(name), lambda r, e: self._toggled(name, None, e, False))

    def _auto_connected(self, name: str, ssid: str | None, res, err) -> None:
        ok = not err and res is not None and res.ok
        if ok:
            self.auto_state.auto_connected = True
        else:
            self.auto_state.left_off = ssid        # don't keep retrying on this network
        self._toggled(name, res, err, True)

    def add_device(self) -> None:
        from .ui_vpn import AddDeviceDialog
        self.show_window()
        self.run_dialog(AddDeviceDialog(self.window, self.m))

    def show_servers(self, name: str) -> None:
        from .ui_vpn import ServersDialog
        if name not in self.profiles or not self.profiles[name].is_vpn:
            return
        self.show_window()
        self.run_dialog(ServersDialog(self.window, self, name))
        self.profiles = self.m.store.profiles()
        self._render()

    def auto_vpn_dialog(self) -> None:
        from .ui_vpn import AutoVpnDialog
        try:
            ssid = run_blocking(self.window, "Looking at your Wi-Fi…", self.m.backend.current_wifi)
        except Exception:  # noqa: BLE001
            ssid = None
        vpns = {n: p.display for n, p in self.profiles.items() if p.is_vpn}
        dlg = AutoVpnDialog(self.window, self.settings, vpns, ssid)
        if self.run_dialog(dlg):
            dlg.save(self.settings)
            self.auto_state.left_off = None
            self.m.store.save()
            self.poll()

    # -- kill switch (optional, see vpn.py)
    KS_RETRY_S = 20

    def set_kill_switch(self, on: bool) -> None:
        from . import vpn
        if on:
            text = ("When a connected VPN service drops, the internet stays blocked until it "
                    "reconnects (CatFlap keeps trying) or you click Unblock. Your local network "
                    "and sites keep working.")
            if sys.platform == "win32":
                text = ("When a connected VPN service drops, the internet stays blocked until "
                        "it reconnects. On Windows this uses WireGuard's own blocking, which "
                        "also blocks your sites while the VPN service is on.")
            QtWidgets.QMessageBox.information(self.window, "Kill switch", text + "\n\nIt "
                                              "takes effect the next time a VPN service "
                                              "connects.")
        self.set_setting(vpn.KILL_SWITCH_SETTING, bool(on))
        if not on and self.m.kill_switch_armed():
            run_bg(self.m.unblock, lambda r, e: self.poll())

    def unblock(self) -> None:
        name = self.m.kill_switch_armed()
        self._ks_blocked = None
        if name:
            self.errors.pop(name, None)
        run_bg(self.m.unblock, lambda r, e: self.poll())

    def _kill_switch_polled(self, blocked: str | None) -> None:
        from . import vpn
        was = getattr(self, "_ks_blocked", None)
        self._ks_blocked = blocked
        if not blocked:
            if was and self.errors.get(was, "") == INFO + vpn.KILL_SWITCH_NOTE:
                self.errors.pop(was, None)
            return
        p = self.profiles.get(blocked)
        label = p.display if p else blocked
        if was != blocked:
            self.errors[blocked] = INFO + vpn.KILL_SWITCH_NOTE
            self.tray.showMessage(f"CatFlap: {label} dropped", "The internet is blocked until it "
                                  "reconnects (kill switch). CatFlap is reconnecting; Unblock is "
                                  "in the tray menu.", QtWidgets.QSystemTrayIcon.Warning, 10000)
        if blocked in self.busy or time.monotonic() < getattr(self, "_ks_next_try", 0):
            return
        self._ks_next_try = time.monotonic() + self.KS_RETRY_S
        self.busy.add(blocked)
        run_bg(lambda: self.m.connect(blocked), lambda r, e: self._ks_reconnected(blocked, r, e))

    def _ks_reconnected(self, name: str, res, err) -> None:
        from . import vpn
        self.busy.discard(name)
        if not err and res is not None and res.ok:
            self.errors.pop(name, None)
            self.checks[name] = res.findings
            p = self.profiles.get(name)
            self.tray.showMessage("CatFlap", f"{p.display if p else name} reconnected; the "
                                  "internet is unblocked.", QtWidgets.QSystemTrayIcon.Information,
                                  4000)
        else:
            self.errors[name] = INFO + vpn.KILL_SWITCH_NOTE
        self.poll()

    def _tray_icon(self) -> "QtGui.QIcon":
        active = [n for n, s in self.status.items() if s and s.active and n in self.profiles]
        colors = [self.profiles[n].color or "#22C55E" for n in sorted(active)]
        failed = any(not e.startswith(INFO) for e in self.errors.values())
        style = self.settings.get("tray_style", "site")
        shield = self.ag_state if self.settings.get(adguard.SHOW_KEY, True) else None
        if self.adguard_needs_permission and not self.settings.get("adguard_flatpak_declined"):
            shield = "attention"
        return make_icon(colors, error=failed and not active, style=style, phase=self._phase,
                         adguard=shield)

    def _cycle_tick(self) -> None:
        """Fade the tray icon through the connected sites' colors (style "cycle")."""
        n = sum(1 for s in self.status.values() if s and s.active)
        if self.settings.get("tray_style", "site") != "cycle" or n < 2:
            self._cycle.stop()
            return
        self._phase = (self._phase + self.CYCLE_STEP) % n
        self.tray.setIcon(self._tray_icon())

    def _update_cycle_timer(self) -> None:
        n = sum(1 for s in self.status.values() if s and s.active)
        want = self.settings.get("tray_style", "site") == "cycle" and n >= 2
        if want and not self._cycle.isActive():
            self._cycle.start(self.CYCLE_MS)
        elif not want and self._cycle.isActive():
            self._cycle.stop()

    def set_tray_style(self, style: str) -> None:
        self.set_setting("tray_style", style)
        self._phase = 0.0
        self._render()

    def _render(self) -> None:
        active = [n for n, s in self.status.items() if s and s.active and n in self.profiles]
        self.tray.setIcon(self._tray_icon())
        self._update_cycle_timer()
        names = [self.profiles[n].display for n in sorted(active)]
        tip = "CatFlap: " + (", ".join(names) + " connected" if names else "not connected")
        if self.adguard_shown:
            tip += "\nAdGuard: " + adguard.describe(self.ag_state, self.settings)
        elif self.adguard_needs_permission:
            tip += "\nAdGuard: CatFlap needs permission to control it"
        self.tray.setToolTip(tip)
        self._build_menu()
        if self.window.isVisible():
            self.window.refresh()

    def _build_menu(self) -> None:
        m = self.menu
        m.clear()
        groups: dict[str, list[Profile]] = {}
        for p in self.profiles.values():
            vendor = DRIVERS[p.vendor].display_name if p.vendor in DRIVERS else p.vendor
            key = "~VPN services" if p.is_vpn else f"{p.gateway or 'Imported'} · {vendor}"
            groups.setdefault(key, []).append(p)
        ag_line = self.adguard_shown or self.adguard_needs_permission
        if getattr(self, "_ks_blocked", None):
            bp = self.profiles.get(self._ks_blocked)
            m.addAction(dot_icon("#DC2626", True), f"Internet blocked: "
                        f"{bp.display if bp else self._ks_blocked} dropped  (Unblock)",
                        self.unblock)
            m.addSeparator()
        titled = len(groups) + (1 if ag_line else 0) > 1
        for g in sorted(groups):
            if titled:
                m.addSection(g.lstrip("~"))
            for p in sorted(groups[g], key=lambda x: x.display.lower()):
                st = self.status.get(p.name)
                active = bool(st and st.active)
                text = short_status(st, self.errors.get(p.name), p.name in self.busy)
                if p.name in self.stale and p.name not in self.busy:
                    text = "⚠ Not answering"
                verb = "Disconnect" if active else "Connect"
                a = m.addAction(dot_icon(p.color or GREY, active), f"{p.display}: {text}  ({verb})")
                a.setEnabled(p.name not in self.busy)
                a.triggered.connect(lambda _=False, n=p.name: self.toggle(n))
                if p.name in self.stale and p.name not in self.busy:
                    m.addAction(f"    Reconnect {p.display}", lambda n=p.name: self.reconnect(n))
        if ag_line:
            if titled:
                m.addSection("Ad blocking")
            self._build_adguard_tray_lines(m)
        if groups or ag_line:
            m.addSeparator()
        m.addAction("Add a site…", self.add_site)
        m.addAction("Add a VPN service…", self.add_vpn)
        m.addAction("Open CatFlap", self.show_window)
        if self.update_status and self.update_status.available:
            m.addAction(f"Update to {self.update_status.latest.version}…",
                        lambda: self.check_updates(interactive=True))
        else:
            m.addAction("Check for updates…", lambda: self.check_updates(interactive=True))
        m.addSeparator()
        m.addAction("Quit", self.quit)

    # -- AdGuard for Linux
    @property
    def adguard_shown(self) -> bool:
        """AdGuard is installed and CatFlap can reach it."""
        return self.ag_state not in (adguard.MISSING, adguard.NO_ACCESS)

    @property
    def adguard_needs_permission(self) -> bool:
        """Flatpak: AdGuard is running here but the sandbox can't control it yet."""
        return self.ag_state == adguard.NO_ACCESS and self.ag_in_sandbox_seen

    def _detect_in_sandbox(self) -> None:
        import time
        if time.monotonic() < self._ag_detect_at:
            return
        self._ag_detect_at = time.monotonic() + self.SANDBOX_DETECT_S
        run_bg(adguard.detect_from_sandbox, self._detected_in_sandbox)

    def _detected_in_sandbox(self, seen, err) -> None:
        if err or not seen or self.ag_in_sandbox_seen:
            return
        self.ag_in_sandbox_seen = True
        self._render()
        if not self._ag_asked and not self.settings.get("adguard_flatpak_declined"):
            self._ag_asked = True               # once per start, until it's allowed
            QtCore.QTimer.singleShot(0, self.adguard_flatpak_help)

    def poll_adguard(self) -> None:
        if self._ag_polling or self.ag_busy or sys.platform == "win32":
            return
        self._ag_polling = True
        run_bg(self.ag.status, self._adguard_polled)

    def _adguard_polled(self, st, err) -> None:
        self._ag_polling = False
        if err or st is None:
            return
        self.ag_text = st.text
        if st.state == adguard.NO_ACCESS:
            self._detect_in_sandbox()
        if st.update != self.ag_update:
            self.ag_update = st.update
            self._render()
        if st.update and self.settings.get("adguard_update_notified") != st.update:
            self.set_setting("adguard_update_notified", st.update)
            self.tray.showMessage("AdGuard update", f"AdGuard {st.update} is available. Click "
                                  f"Update AdGuard to {st.update}… in the tray menu or the "
                                  "CatFlap window.",
                                  QtWidgets.QSystemTrayIcon.Information, 8000)
        if adguard.note_state(self.settings, st.state):
            self.m.store.save()
        if st.state == adguard.ON:
            self._ag_restart_failures = 0
            if self._ag_pending:
                self._ag_pending = None
                self._render()
        state = adguard.effective_state(st.state, self.settings)
        if state == adguard.PAUSED and adguard.pause_due(self.settings):
            self.adguard_do("resume", notify="AdGuard protection is back on.")
        elif (not self.ag_busy and not self._ag_refreshing and adguard.should_restart(
                st.state, self.settings, time.time(), self._ag_restart_try,
                self._ag_restart_failures, self._ag_hold_until)):
            self._adguard_autostart()
        if (st.state == adguard.ON and not self._ag_service_checked
                and self.settings.get(adguard.KEEP_ON_KEY, True)
                and not self.settings.get(adguard.SERVICE_OFFERED_KEY)
                and time.time() - self._started_at > 180):
            self._adguard_offer_service()
        if (st.state in (adguard.ON, adguard.OFF) and not self._ag_refreshing
                and adguard.filters_due(self.settings, time.time())
                and time.time() - self._started_at > 120):
            self.adguard_refresh_filters(quiet=True)
        if state != self.ag_state:
            self.ag_state = state
            self._render()

    # -- keeping AdGuard on
    def _adguard_autostart(self) -> None:
        """AdGuard stopped although you didn't turn it off in CatFlap: start it again."""
        self._ag_restart_try = time.time()
        ag = self.ag

        def work():
            res = adguard.try_start(ag)
            service = None if res.running else adguard.service_installed(ag.host)
            return res, service

        def done(out, err):
            self.ag_busy = False
            res, service = out if out else (None, None)
            if res is not None and res.running:
                if self._ag_restart_failures or time.time() - self._started_at > 300:
                    self.tray.showMessage("AdGuard", "AdGuard wasn't running. CatFlap started it.",
                                          QtWidgets.QSystemTrayIcon.Information, 4000)
                self._ag_restart_failures = 0
                self.poll_adguard()
                return
            if res is not None and res.needs_cert and not self._ag_cert_tried:
                self._adguard_make_cert()
                return
            said = adguard.split_notice(res.said)[0].strip() if res else ""
            why = friendly_error(err) if err else (said.splitlines()[0][:200] if said else "")
            print(f"catflap: couldn't start AdGuard (try {self._ag_restart_failures + 1}): "
                  f"{said or err or 'no output, and it is not running'}", file=sys.stderr)
            # A password prompt can't be answered in the background: say so at once.
            if res is not None and res.needs_password:
                self._ag_restart_failures = max(self._ag_restart_failures, adguard.RESTART_TRIES - 1)
            self._ag_restart_failures += 1
            if self._ag_restart_failures == adguard.RESTART_TRIES:
                hint = ""
                if res is not None and res.needs_password:
                    hint = " It needs your password to start, which it can't ask for here."
                if service is False:
                    # The lasting fix, and you've agreed to a password prompt for it: do it.
                    self.tray.showMessage(
                        "AdGuard isn't running", "CatFlap couldn't start AdGuard"
                        + (f": {why}" if why else "") + "." + hint + " Installing AdGuard's "
                        "boot service so it starts with the computer: enter your password when "
                        "asked.", QtWidgets.QSystemTrayIcon.Warning, 15000)
                    QtCore.QTimer.singleShot(3000, self.adguard_install_service)
                else:
                    self._prompt(
                        "AdGuard isn't running", "CatFlap couldn't start AdGuard"
                        + (f": {why}" if why else "") + "." + hint + " CatFlap keeps trying "
                        "every 10 minutes; Start in a terminal shows what goes wrong.",
                        "Start AdGuard in a terminal…",
                        lambda: self._adguard_terminal(self.ag.argv("start")))
            self.poll_adguard()

        self.ag_busy = True
        run_bg(work, done)

    def adguard_install_service(self) -> None:
        """Make AdGuard start with the computer: its own boot service, installed in the
        background with a graphical password prompt (a terminal if there's no way to ask)."""
        if self.ag_busy:
            return
        self.ag_busy = True
        self.tray.showMessage("AdGuard", "Making AdGuard start with the computer. Enter your "
                              "password if asked…", QtWidgets.QSystemTrayIcon.Information, 5000)

        def done(msg, err):
            self.ag_busy = False
            if isinstance(err, adguard.NeedsTerminal):
                self._adguard_terminal(err.argv)
            elif err:
                self.tray.showMessage("AdGuard", "Couldn't make AdGuard start with the computer: "
                                      + friendly_error(err), QtWidgets.QSystemTrayIcon.Warning, 15000)
            else:
                self._ag_restart_failures = 0
                self.set_setting(adguard.SERVICE_OFFERED_KEY, True)
                self.tray.showMessage("AdGuard", msg + ".", QtWidgets.QSystemTrayIcon.Information, 6000)
            self.poll_adguard()

        run_bg(lambda: adguard.install_service(self.ag), done)

    def _adguard_make_cert(self) -> None:
        """AdGuard won't start: "No certificate". Make one ('adguard-cli cert', password in a
        window), start AdGuard, and add the new certificate to the browsers so sites don't
        show "Your connection is not private"."""
        self._ag_cert_tried = True
        self.ag_busy = True
        self.tray.showMessage("AdGuard", "AdGuard can't start without its certificate (for HTTPS "
                              "filtering). Creating one: enter your password when asked…",
                              QtWidgets.QSystemTrayIcon.Information, 10000)
        ag = self.ag

        def done(msg, err):
            self.ag_busy = False
            if isinstance(err, adguard.NeedsTerminal):
                script = adguard.shell_steps([(ag.argv("cert"), "&&"), (ag.argv("start"), ";")])
                self._prompt("AdGuard needs a certificate", "AdGuard can't start without its "
                             "certificate, and creating it needs your password in a terminal. "
                             "Afterwards run Check HTTPS filtering to add it to your browsers.",
                             "Create AdGuard's certificate in a terminal…",
                             lambda: adguard.open_terminal(ag.host, script, "AdGuard: certificate"))
            elif err:
                print(f"catflap: making AdGuard's certificate failed: {err}", file=sys.stderr)
                self._prompt("AdGuard isn't running", "AdGuard has no certificate and CatFlap "
                             "couldn't create one: " + friendly_error(err),
                             "Create AdGuard's certificate in a terminal…",
                             lambda: self._adguard_terminal(ag.argv("cert")))
            else:
                self._ag_restart_failures = 0
                self.tray.showMessage("AdGuard", msg, QtWidgets.QSystemTrayIcon.Information, 10000)
            self.poll_adguard()

        run_bg(lambda: adguard.make_cert(ag), done)

    def _adguard_offer_service(self) -> None:
        """Once: AdGuard is wanted on but won't start by itself after a restart. Offer the fix."""
        self._ag_service_checked = True
        host = self.ag.host

        def done(svc, err):
            if svc is False and not self.settings.get(adguard.SERVICE_OFFERED_KEY):
                self.set_setting(adguard.SERVICE_OFFERED_KEY, True)
                self.tray.showMessage(
                    "AdGuard: starting it with the computer",
                    "AdGuard's boot service isn't installed, so after a restart ads aren't "
                    "blocked until AdGuard is started by hand. CatFlap is installing it: enter "
                    "your password when asked.", QtWidgets.QSystemTrayIcon.Information, 10000)
                QtCore.QTimer.singleShot(3000, self.adguard_install_service)

        run_bg(lambda: adguard.service_installed(host), done)

    # -- notifications that ask for a click
    def _run_callable(self, fn) -> None:
        fn()

    def _prompt(self, title: str, body: str, button: str, action) -> None:
        """A warning with a button that works: sent over D-Bus with an action button (Qt's
        own click signal often never arrives on Linux), and also put in the tray menu
        until it's dealt with, so it's never only in a notification."""
        from . import notify

        def go():
            self._ag_pending = None
            self._render()
            action()

        self._ag_pending = (button, go)
        self._render()
        if notify.send(title, body, button.rstrip("…"), lambda: self._call_soon.emit(go)):
            return
        self._legacy_click = go
        self.tray.showMessage(title, body + f" Click, or use “{button}” in the tray menu.",
                              QtWidgets.QSystemTrayIcon.Warning, 20000)

    def set_adguard_keep_on(self, on: bool) -> None:
        self.set_setting(adguard.KEEP_ON_KEY, bool(on))

    def adguard_refresh_filters(self, quiet: bool = False, then_update: bool = False) -> None:
        """Update AdGuard's filters (daily, or from Update AdGuard), keeping AdGuard on."""
        if self._ag_refreshing:
            return
        self._ag_refreshing = True
        if not quiet:
            self.tray.showMessage("AdGuard", "Updating AdGuard's filters…",
                                  QtWidgets.QSystemTrayIcon.Information, 3000)

        def done(res, err):
            self._ag_refreshing = False
            self.set_setting(adguard.FILTERS_AT_KEY, time.time())
            if err:
                print(f"catflap: AdGuard filter update failed: {err}", file=sys.stderr)
                if not quiet:
                    self.tray.showMessage("AdGuard", "Couldn't update the filters: "
                                          + friendly_error(err), QtWidgets.QSystemTrayIcon.Warning)
                self.poll_adguard()
                return
            if res.update:
                self.ag_update = res.update
            if not res.running:
                self._prompt("AdGuard is off", "AdGuard stopped while updating its filters and "
                             "didn't start again. CatFlap keeps trying.",
                             "Start AdGuard in a terminal…",
                             lambda: self._adguard_terminal(self.ag.argv("start")))
            elif then_update and res.update:
                self._adguard_update_app()
            elif not quiet:
                self.tray.showMessage(
                    "AdGuard", "Filters updated." + (f" AdGuard {res.update} is available."
                                                     if res.update else " AdGuard is up to date.")
                    + (" (AdGuard had stopped; CatFlap started it again.)" if res.restarted else ""),
                    QtWidgets.QSystemTrayIcon.Information, 5000)
            self.poll_adguard()
            self._render()

        run_bg(lambda: adguard.refresh_filters(self.ag), done)

    def set_adguard_show(self, on: bool) -> None:
        self.set_setting(adguard.SHOW_KEY, bool(on))
        self._render()

    # One AdGuard entry, treated like a connection: a line that turns it on and off
    # (like Connect / Disconnect), and the same full menu everywhere it appears.
    def adguard_view_state(self) -> dict | None:
        """What the views show for AdGuard (None: not installed / not reachable)."""
        if not (self.adguard_shown or self.adguard_needs_permission):
            return None
        state = "attention" if not self.adguard_shown else self.ag_state
        return {"state": state, "busy": self.ag_busy, "update": self.ag_update,
                "label": ("CatFlap needs permission to control it" if state == "attention"
                          else adguard.describe(self.ag_state, self.settings)),
                "text": self.ag_text}

    @staticmethod
    def adguard_verb(state: str) -> str:
        return {adguard.ON: "Turn off", adguard.PAUSED: "Resume", "attention": "Allow…"}.get(
            state, "Turn on")

    def _build_adguard_tray_lines(self, m) -> None:
        v = self.adguard_view_state()
        state = v["state"]
        text = "working…" if v["busy"] else v["label"]
        a = m.addAction(shield_icon(state), f"AdGuard: {text}  ({self.adguard_verb(state)})")
        a.setEnabled(not v["busy"])
        if v["text"]:
            a.setToolTip(v["text"])
        a.triggered.connect(lambda: self.adguard_action("toggle"))
        if self._ag_pending:
            label, go = self._ag_pending
            m.addAction(f"    ⚠ {label}", go)
        if state == "attention":
            return
        if v["update"]:
            m.addAction(f"    ⬆ Update AdGuard to {v['update']}…", self.adguard_update)
        sub = m.addMenu("    AdGuard options")
        sub.aboutToShow.connect(lambda: self.fill_adguard_menu(sub))
        self.fill_adguard_menu(sub)

    def fill_adguard_menu(self, menu) -> None:
        """The full AdGuard menu: tray submenu, Basic card ⋯, Advanced and menu bar."""
        menu.clear()
        v = self.adguard_view_state()
        if v is None:
            menu.addAction("AdGuard for Linux isn't installed").setEnabled(False)
            return
        state, busy = v["state"], v["busy"]
        if state == "attention":
            menu.addAction(shield_icon("attention"), "Let CatFlap control AdGuard…",
                           self.adguard_flatpak_help)
            return
        head = menu.addAction(shield_icon(state), f"{self.adguard_verb(state)} AdGuard"
                              if state != adguard.PAUSED else "Resume AdGuard now")
        head.setEnabled(not busy)
        head.triggered.connect(lambda: self.adguard_action("toggle"))

        menu.addSection("Pause")
        for mins, text in ((5, "Pause for 5 minutes"), (30, "Pause for 30 minutes"),
                           (60, "Pause for 1 hour"), (None, "Pause until I resume")):
            a = menu.addAction(text, lambda mi=mins: self.adguard_do("pause", minutes=mi))
            a.setEnabled(state == adguard.ON and not busy)

        menu.addSection("Updates")
        menu.addAction(f"⬆ Update AdGuard to {v['update']} and its filters…" if v["update"]
                       else "Update AdGuard and its filters", self.adguard_update)
        at = self.settings.get(adguard.FILTERS_AT_KEY)
        info = menu.addAction("Filters update by themselves every day" + (
            time.strftime(" (last: %a %H:%M)", time.localtime(float(at))) if at else ""))
        info.setEnabled(False)

        menu.addSection("HTTPS filtering")
        menu.addAction("Why am I still seeing ads?…", self.adguard_ads_check)
        menu.addAction("Check HTTPS filtering…", self.adguard_https_check)
        menu.addAction("Exclude an app from HTTPS filtering…", self.adguard_exclude)
        menu.addAction("Set up the HTTPS filtering certificate…",
                       lambda: self._adguard_terminal(self.ag.argv("cert")))

        menu.addSection("More")
        menu.addAction("Show filter lists",
                       lambda: self.adguard_output("Filter lists", self.ag.filters_list))
        menu.addAction("Connect the AdGuard browser extension",
                       lambda: self.adguard_output("Browser extension", self.ag.install_browser_integration))
        menu.addAction("License information", lambda: self.adguard_output("License", self.ag.license))
        menu.addAction("Start AdGuard when the computer starts…", self.adguard_install_service)
        menu.addAction("Run AdGuard setup in a terminal…",
                       lambda: self._adguard_terminal(self.ag.argv("configure")))
        keep = menu.addAction("Keep AdGuard on (start it again if it stops)")
        keep.setCheckable(True)
        keep.setChecked(self.settings.get(adguard.KEEP_ON_KEY, True))
        keep.setToolTip("If AdGuard stops without you turning it off or pausing it in CatFlap "
                        "(an update, a crash), CatFlap starts it again.")
        keep.toggled.connect(self.set_adguard_keep_on)
        show = menu.addAction("Show AdGuard's shield on the tray icon")
        show.setCheckable(True)
        show.setChecked(self.settings.get(adguard.SHOW_KEY, True))
        show.toggled.connect(self.set_adguard_show)

    def adguard_action(self, act: str) -> None:
        """Clicks from the views and the tray line: toggle, pause:<min|forever>, update..."""
        if act == "toggle":
            if self.adguard_needs_permission and not self.adguard_shown:
                self.adguard_flatpak_help()
            elif self.ag_state == adguard.ON:
                self.adguard_do("off")
            elif self.ag_state == adguard.PAUSED:
                self.adguard_do("resume")
            else:
                self.adguard_do("on")
        elif act.startswith("pause:"):
            arg = act.split(":", 1)[1]
            self.adguard_do("pause", minutes=None if arg == "forever" else int(arg))
        elif act == "update":
            self.adguard_update()
        elif act == "https-check":
            self.adguard_https_check()
        elif act == "permission":
            self.adguard_flatpak_help()

    def adguard_do(self, what: str, minutes: int | None = None, notify: str = "") -> None:
        """Turn AdGuard on/off, pause or resume it, in the background."""
        if self.ag_busy:
            return
        ag = self.ag
        # Worker threads get a copy; the pause is recorded on the UI thread when it worked.
        settings = {k: v for k, v in self.settings.items()
                    if k in (adguard.PAUSE_KEY, adguard.WANTED_KEY)}

        def work():
            if what == "on":
                adguard.resume(ag, settings)
            elif what == "off":
                adguard.turn_off(ag, settings)
            elif what == "pause":
                adguard.pause(ag, settings, None if minutes is None else minutes * 60)
            elif what == "resume":
                adguard.resume(ag, settings)
            return ag.status()

        def done(st, err):
            self.ag_busy = False
            if err and notify:
                # The automatic end of a pause failed: don't retry (and ask) every 5 seconds.
                self.settings.pop(adguard.PAUSE_KEY, None)
                self.m.store.save()
                self.tray.showMessage("AdGuard", "Couldn't turn AdGuard back on after the pause: "
                                      + friendly_error(err) + " Use the tray menu to turn it on.",
                                      QtWidgets.QSystemTrayIcon.Warning)
            elif isinstance(err, adguard.NeedsTerminal):
                self._adguard_needs_terminal(err)
            elif err:
                self.tray.showMessage("AdGuard", friendly_error(err), QtWidgets.QSystemTrayIcon.Warning)
            else:
                if adguard.PAUSE_KEY in settings:
                    self.settings[adguard.PAUSE_KEY] = settings[adguard.PAUSE_KEY]
                else:
                    self.settings.pop(adguard.PAUSE_KEY, None)
                if adguard.WANTED_KEY in settings:
                    self.settings[adguard.WANTED_KEY] = settings[adguard.WANTED_KEY]
                self._ag_restart_failures = 0
                msg = notify or {
                    "on": "AdGuard protection is on.", "off": "AdGuard protection is off.",
                    "resume": "AdGuard protection is back on.",
                    "pause": ("AdGuard is paused until you resume it." if minutes is None else
                              f"AdGuard is paused for {minutes} minutes."),
                }[what]
                self.tray.showMessage("AdGuard", msg, QtWidgets.QSystemTrayIcon.Information, 3000)
            self.m.store.save()
            if st is not None:
                self.ag_text = st.text
                self.ag_state = adguard.effective_state(st.state, self.settings)
            self._render()
            if err:
                self.poll_adguard()             # show what state it was left in

        self.ag_busy = True
        self._render()
        run_bg(work, done)

    def _adguard_needs_terminal(self, err: "adguard.NeedsTerminal") -> None:
        box = QtWidgets.QMessageBox(self.window)
        box.setWindowTitle("AdGuard")
        box.setText("AdGuard needs your password for this, and asks for it in a terminal.")
        box.setInformativeText("Open a terminal to run it? Tip: installing ksshaskpass (KDE) "
                               "lets it ask in a window instead.")
        go = box.addButton("Open a terminal", QtWidgets.QMessageBox.AcceptRole)
        box.addButton(QtWidgets.QMessageBox.Cancel)
        self.run_dialog(box)
        if box.clickedButton() is go:
            self._adguard_terminal(err.argv)

    def _adguard_terminal(self, argv: list[str]) -> None:
        if not adguard.open_terminal(self.ag.host, argv):
            QtWidgets.QMessageBox.information(self.window, "AdGuard", "No terminal app found. Run "
                                              "this in a terminal:\n\n" + " ".join(argv))

    def adguard_update(self) -> None:
        """One action for everything: with a new AdGuard version, update the app and the
        filters in a terminal; otherwise update the filters (which also looks for a new
        version, and then installs it too). AdGuard is kept on throughout."""
        if self.ag_update:
            self._adguard_update_app()
        else:
            self.adguard_refresh_filters(then_update=True)

    def _adguard_update_app(self) -> None:
        """``adguard-cli update`` in a terminal (it may ask for a password and shows
        progress). It refuses while the proxy runs, so stop it first, start it after, and
        update the filters. The watchdog holds off meanwhile, then starts AdGuard if the
        terminal was closed before it was running again."""
        running = self.ag_state == adguard.ON
        self._ag_hold_until = time.time() + 600
        if not adguard.open_terminal(self.ag.host, adguard.update_script(self.ag, running),
                                     "AdGuard: update"):
            QtWidgets.QMessageBox.information(self.window, "AdGuard", "No terminal app found. Run "
                                              "this in a terminal:\n\n"
                                              + adguard.update_script(self.ag, running))
        self.ag.update_available = None             # re-learned from the next output if still due
        self.ag_update = None
        self._render()

    def adguard_output(self, title: str, fn) -> None:
        from .ui_adguard import TextDialog
        try:
            text = run_blocking(self.window, f"{title}…", fn)
        except adguard.NeedsTerminal as e:
            self._adguard_needs_terminal(e)
            return
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self.window, "AdGuard", friendly_error(e))
            return
        self.run_dialog(TextDialog(f"AdGuard: {title}", text, self.window))

    def _adguard_ready(self) -> bool:
        if self.ag.host.flatpak and not self.ag.host.has_access():
            self.adguard_flatpak_help()
            return False
        if not self.ag.path(refresh=True):
            QtWidgets.QMessageBox.information(
                self.window, "AdGuard", "AdGuard for Linux (adguard-cli) isn't installed. Get it "
                "from adguard.com, then CatFlap shows it in the tray menu.")
            return False
        return True

    def adguard_https_check(self) -> None:
        from .ui_adguard import HttpsCheckDialog
        if not self._adguard_ready():
            return
        gateways = self.m.store.gateways()
        while True:
            try:
                rep = run_blocking(self.window, "Checking HTTPS filtering…",
                                   lambda: adguard.https_report(self.ag, gateways))
            except Exception as e:  # noqa: BLE001
                QtWidgets.QMessageBox.warning(self.window, "AdGuard", friendly_error(e))
                return
            dlg = HttpsCheckDialog(self.ag, rep, self.window)
            self.run_dialog(dlg)
            if not dlg.rerun:
                return

    def adguard_ads_check(self) -> None:
        from . import adguard_ads
        from .ui_adguard import HttpsCheckDialog
        if not self._adguard_ready():
            return
        while True:
            try:
                rep = run_blocking(self.window, "Comparing AdGuard's settings…",
                                   lambda: adguard_ads.blocking_report(self.ag))
            except Exception as e:  # noqa: BLE001
                QtWidgets.QMessageBox.warning(self.window, "AdGuard", friendly_error(e))
                return
            dlg = HttpsCheckDialog(self.ag, rep, self.window, kind="ads")
            self.run_dialog(dlg)
            if not dlg.rerun:
                self.poll_adguard()
                return

    def adguard_exclude(self) -> None:
        from .ui_adguard import ExcludeDialog
        if not self._adguard_ready():
            return
        dlg = ExcludeDialog(self.window)
        if not self.run_dialog(dlg):
            return
        app = dlg.app.currentText().strip()
        if not app:
            return
        try:
            msg = run_blocking(self.window, f"Excluding {app}…",
                               lambda: adguard.exclude_app(self.ag, app, dlg.action))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self.window, "AdGuard", friendly_error(e))
            return
        QtWidgets.QMessageBox.information(self.window, "AdGuard", msg)

    def adguard_flatpak_help(self) -> None:
        from .ui_adguard import FlatpakPermissionDialog
        if getattr(self, "_perm_dialog_open", False):
            return
        self._perm_dialog_open = True
        try:
            dlg = FlatpakPermissionDialog(self.ag_in_sandbox_seen,
                                          bool(self.settings.get("adguard_flatpak_declined")),
                                          self.window)
            self.run_dialog(dlg)
        finally:
            self._perm_dialog_open = False
        self.set_setting("adguard_flatpak_declined", dlg.declined)
        self._render()
        if dlg.restart_now:
            self.restart_app()

    # -- restarting into a newly installed version
    def check_installed_version(self) -> None:
        if self._install_checking or self._restarting or sys.platform == "win32":
            return
        self._install_checking = True
        run_bg(update.installed_version, self._installed_version_checked)

    def _installed_version_checked(self, version, err) -> None:
        from .version import is_newer
        self._install_checking = False
        if err or not version or self._restarting:
            return
        try:
            newer = is_newer(version, __version__)
        except ValueError:
            return
        if not newer:
            return
        self.settings["pending_update"] = version
        self.m.store.save()
        self.tray.showMessage("CatFlap", f"CatFlap {version} is installed. Restarting into it… "
                              "Connected sites stay connected.",
                              QtWidgets.QSystemTrayIcon.Information, 3000)
        QtCore.QTimer.singleShot(2500, self.restart_app)

    def restart_app(self, info=None) -> None:
        """Start a fresh CatFlap (the latest installed version) and quit this one for sure."""
        if self._restarting:
            return
        self._restarting = True
        try:
            update.restart(info)
        except OSError as e:
            self._restarting = False
            QtWidgets.QMessageBox.warning(self.window, "CatFlap",
                                          f"Couldn't restart automatically ({e}). Start CatFlap "
                                          "again from your application menu.")
            return
        self.quit(force=True)

    # -- actions
    def _activated(self, reason) -> None:
        if reason in (QtWidgets.QSystemTrayIcon.Trigger, QtWidgets.QSystemTrayIcon.DoubleClick):
            if self.window.isVisible():
                self.window.hide()
            else:
                self.show_window()

    def _message_clicked(self) -> None:
        if self._legacy_click:
            fn, self._legacy_click = self._legacy_click, None
            fn()
            return
        stale, self._stale_prompt = self._stale_prompt, None
        if stale and stale in self.stale:
            self.reconnect(stale)
        elif self.update_status and self.update_status.available:
            self.check_updates(interactive=True)
        else:
            self.show_window()

    def show_window(self) -> None:
        self.window.refresh()
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()

    def first_run(self) -> None:
        from .ui_wizards import FirstRunWizard
        self.show_window()
        wiz = FirstRunWizard(self.window)
        ok = self.run_dialog(wiz)
        self.settings["first_run_done"] = True
        if ok:
            self.settings["ui_mode"] = wiz.mode
        self.m.store.save()
        self.window.set_mode(self.settings.get("ui_mode", "basic"), save=False)
        if ok and wiz.add_now.isChecked():
            self.add_site()

    def add_site(self) -> None:
        from .ui_wizards import SiteWizard
        self.show_window()
        wiz = SiteWizard(self.m, self.window)
        if self.run_dialog(wiz) and wiz.result is not None:
            name = wiz.result.profile.name
            self.profiles = self.m.store.profiles()
            self._render()
            if wiz.connect_after:
                self.toggle(name)

    def add_vpn(self) -> None:
        from .ui_wizards import SiteWizard
        self.show_window()
        wiz = SiteWizard(self.m, self.window, start_vpn=True)
        if self.run_dialog(wiz) and wiz.result is not None:
            name = wiz.result.profile.name
            self.profiles = self.m.store.profiles()
            self._render()
            if wiz.connect_after:
                self.toggle(name)

    def show_diagnostics(self) -> None:
        from . import diagnostics
        state = {}
        if self.settings.get("kill_switch_armed"):
            state["kill switch"] = f"armed for {self.settings.get('kill_switch_armed')}"
        try:
            text = run_blocking(self.window, "Collecting diagnostics…",
                                lambda: diagnostics.collect(self.m, self.errors,
                                                            self.ag_text or "", state))
        except Exception as e:  # noqa: BLE001
            QtWidgets.QMessageBox.warning(self.window, "CatFlap", friendly_error(e))
            return
        self.run_dialog(DiagnosticsDialog(self.window, text))

    def add_gateway(self) -> None:
        from .ui_wizards import GatewayWizard
        self.show_window()
        wiz = GatewayWizard(self.m, self.window)
        if self.run_dialog(wiz) and wiz.gateway:
            QtWidgets.QMessageBox.information(
                self.window, "CatFlap", "Gateway added. Use 'Add a site' to choose what to reach.")

    def toggle(self, name: str) -> None:
        if name in self.busy:
            return
        st = self.status.get(name)
        self.busy.add(name)
        self._render()
        p = self.profiles.get(name)
        if p is not None and p.is_vpn:
            autovpn.user_toggled(self.auto_state, connected=not (st and st.active))
        if st and st.active:
            run_bg(lambda: self.m.disconnect(name), lambda r, e: self._toggled(name, None, e, False))
        else:
            run_bg(lambda: self.m.connect(name), lambda r, e: self._toggled(name, r, e, True))

    def _toggled(self, name: str, res, err, connecting: bool) -> None:
        self.busy.discard(name)
        self.health.forget(name)
        self.stale.discard(name)
        p = self.profiles.get(name)
        label = p.display if p else name
        codes = {f.code: f for f in (res.findings if res is not None else [])}
        if err and offer_wireguard_install(self.window, err, self.m.backend):
            self.toggle(name)                       # WireGuard installed: try again
            return
        if connecting and not err and p is not None and p.gateway:
            # Connected to a gateway's site: now its API key can be checked for real.
            QtCore.QTimer.singleShot(30_000, self.check_gateway_keys)
        if err:
            self.errors[name] = friendly_error(err)
            self.tray.showMessage(f"CatFlap: {label}", self.errors[name], QtWidgets.QSystemTrayIcon.Critical)
        elif connecting and res is not None and not res.ok and "on-site" in codes:
            self.errors[name] = INFO + codes["on-site"].message
            self.checks[name] = res.findings
            self.tray.showMessage(f"CatFlap: {label}", codes["on-site"].message,
                                  QtWidgets.QSystemTrayIcon.Information, 6000)
        elif connecting and res is not None and not res.ok and self._offer_switch(name, label, res):
            return
        elif connecting and res is not None and not res.ok:
            bad = [f.message for f in res.findings if f.level == checks.ERROR]
            self.errors[name] = bad[0] if bad else "failed"
            self.checks[name] = res.findings
            self.tray.showMessage(f"CatFlap: couldn't connect to {label}", "\n".join(bad)[:400],
                                  QtWidgets.QSystemTrayIcon.Warning)
        else:
            self.errors.pop(name, None)
            if res is not None:
                self.checks[name] = res.findings
            if connecting and "local-overlap" in codes:
                self.errors[name] = (INFO + "Your current network uses the same addresses as "
                                     f"{label}; CatFlap is routing around it.")
                self.tray.showMessage(f"CatFlap: {label} connected", codes["local-overlap"].message,
                                      QtWidgets.QSystemTrayIcon.Information, 8000)
            elif connecting and (leak := leaks.summary(res.findings if res else [])) and not leak[0]:
                self.tray.showMessage(f"CatFlap: {label} connected, but…", leak[1],
                                      QtWidgets.QSystemTrayIcon.Warning, 10000)
            else:
                self.tray.showMessage("CatFlap", f"{label} {'connected' if connecting else 'disconnected'}",
                                      QtWidgets.QSystemTrayIcon.Information, 3000)
        self.poll()

    def _offer_switch(self, name: str, label: str, res) -> bool:
        """Two sites with the same addresses can't both be up: offer to switch."""
        errors = [f for f in res.findings if f.level == checks.ERROR]
        if not errors or any(f.code != "tunnel-overlap" for f in errors):
            return False
        others = sorted({f.other for f in errors if f.other})
        names = ", ".join(self.profiles[o].display if o in self.profiles else o for o in others)
        box = QtWidgets.QMessageBox(self.window)
        me = self.profiles.get(name)
        if me is not None and me.is_vpn:
            box.setWindowTitle("Switch VPN service?")
            box.setText(f"{names} is on. Only one VPN service can carry your internet at a time "
                        "(your sites keep working with either).")
        else:
            box.setWindowTitle("Switch sites?")
            box.setText(f"{label} and {names} use the same addresses, so only one of them can be "
                        "connected at a time.")
        box.setInformativeText(f"Disconnect {names} and connect {label}?")
        switch = box.addButton(f"Switch to {label}", QtWidgets.QMessageBox.AcceptRole)
        box.addButton(QtWidgets.QMessageBox.Cancel)
        box.setDefaultButton(switch)
        self.run_dialog(box)
        if box.clickedButton() is switch:
            self.busy.add(name)
            self._render()
            run_bg(lambda: self.m.connect(name, switch=True),
                   lambda r, e: self._toggled(name, r, e, True))
        else:
            self.poll()
        return True

    def check_updates(self, interactive: bool) -> None:
        # Always a fresh look at GitHub: at start-up, every few hours, and on request.
        run_bg(lambda: update.check(self.settings, force=True),
               lambda r, e: self._update_checked(r, e, interactive))

    def _periodic_update_check(self) -> None:
        if self.settings.get("update_check", True) and not self._restarting:
            self.check_updates(interactive=False)

    def _update_checked(self, st, err, interactive: bool, auto_tried: bool = False) -> None:
        self.m.store.save()
        self.update_status = st
        self._build_menu()
        if err or st is None:
            if interactive:
                QtWidgets.QMessageBox.warning(
                    self.window, "CatFlap",
                    "Couldn't check for updates: " + (friendly_error(err) if err else "no answer")
                    + "\n\nCheck your internet connection and try again.")
            return
        if not st.available:
            if interactive:
                QtWidgets.QMessageBox.information(self.window, "CatFlap",
                                                  st.error or f"CatFlap {st.current} is up to date.")
            return
        if (not interactive and not auto_tried and self.settings.get(update.AUTO_SETTING, True)
                and not self._auto_updating):
            self._auto_updating = True
            def silent() -> bool:
                import subprocess
                allowed = st.install.method == "flatpak" and update.host_commands_allowed(
                    lambda c: subprocess.call(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                return update.installs_silently(st.install, allowed)
            run_bg(silent, lambda ok, e: self._auto_update(st, bool(ok) and not e))
            return
        if not interactive:
            # The first time a version is seen, open the update window so it can't be
            # missed; after that, a notification and the tray menu item are enough.
            if self.settings.get("update_offered") != st.latest.version and not self.paused:
                self.set_setting("update_offered", st.latest.version)
            else:
                self.tray.showMessage("CatFlap update", f"Version {st.latest.version} is available. "
                                      "Click here, or use the tray menu, to update.",
                                      QtWidgets.QSystemTrayIcon.Information)
                return
        from .ui_update import UpdateDialog
        dlg = UpdateDialog(st, self.window, self.settings)
        self.run_dialog(dlg)
        self.m.store.save()
        if dlg.restart_requested and getattr(dlg, "quit_only", False):
            self.quit()
            return
        if dlg.restart_requested:
            self.restart_app(st.install)

    # -- automatic updates (setting, on by default)
    AUTO_UPDATE_WAIT_MS = 60_000

    def _auto_update(self, st, silent: bool) -> None:
        """Install ``st`` with no click where the platform allows it; otherwise fall back
        to the update window (RPM, .deb and system Flatpaks ask for a password)."""
        if not silent:
            self._auto_updating = False
            self._update_checked(st, None, interactive=False, auto_tried=True)
            return
        if self.paused or self.busy:
            # A dialog is open or something is connecting: try again in a minute.
            QtCore.QTimer.singleShot(self.AUTO_UPDATE_WAIT_MS, lambda: self._auto_update(st, True))
            return
        self.tray.showMessage("CatFlap", f"Installing CatFlap {st.latest.version}… Connected "
                              "sites stay connected.", QtWidgets.QSystemTrayIcon.Information, 4000)
        run_bg(lambda: update.apply_update(st), lambda r, e: self._auto_updated(st, r, e))

    def _auto_updated(self, st, res, err) -> None:
        self._auto_updating = False
        if err or res is None or not res.done:
            # Didn't work by itself: show the window with what's left to do.
            self._update_checked(st, None, interactive=False, auto_tried=True)
            return
        self.settings["pending_update"] = st.latest.version
        self.m.store.save()
        if res.quit_app:
            self.quit()                       # the Windows installer reopens CatFlap
        elif res.restart:
            QtCore.QTimer.singleShot(1500, lambda: self.restart_app(st.install))

    # -- old or duplicate installs (setting, on by default)
    def check_installs(self, manual: bool = False) -> None:
        if not manual and (not self.settings.get(installs.SETTING, True)
                           or self.settings.get("installs_scanned_version") == __version__):
            return
        self.settings["installs_scanned_version"] = __version__
        self.m.store.save()

        def work():
            done = installs.tidy_own_leftovers()
            host = installs.host_runner()
            if host is None:
                return done, None, [], False
            found = installs.others(installs.find(host), installs.current_kind())
            has_flatpak = installs.in_flatpak() or installs.tools_present("flatpak")
            return done, host, found, has_flatpak
        if manual:
            try:
                res = run_blocking(self.window, "Looking for other CatFlap installs…", work)
            except Exception as e:  # noqa: BLE001
                QtWidgets.QMessageBox.warning(self.window, "CatFlap", friendly_error(e))
                return
            self._installs_found(res, manual)
        else:
            run_bg(work, lambda r, e: None if e or r is None else self._installs_found(r, manual))

    def _installs_found(self, res, manual: bool) -> None:
        from .ui_update import CleanupDialog
        done, host, found, has_flatpak = res
        kept = set(self.settings.get("installs_kept") or [])
        if not manual:
            found = [i for i in found if f"{i.kind} {i.version}" not in kept]
        if host is None:
            if manual:
                QtWidgets.QMessageBox.information(
                    self.window, "CatFlap", "The Flatpak sandbox can't look at other installs "
                    "until it may run commands on your computer. Allow it once with:\n\n"
                    f"flatpak override --user --talk-name=org.freedesktop.Flatpak "
                    f"{update.FLATPAK_ID}\n\nthen restart CatFlap."
                    + ("\n\nDone anyway: " + "; ".join(done) + "." if done else ""))
            return
        if not found:
            if manual:
                QtWidgets.QMessageBox.information(
                    self.window, "CatFlap", "No other CatFlap installs found."
                    + (" Also " + "; ".join(done) + "." if done else ""))
            return
        dlg = CleanupDialog(found, has_flatpak, self.settings, self.window)
        ok = self.run_dialog(dlg)
        self.settings[installs.SETTING] = dlg.keep_looking.isChecked()
        self.a_cleanup_sync()
        if not ok:
            self.settings["installs_kept"] = sorted(kept | {f"{i.kind} {i.version}" for i in found})
            self.m.store.save()
            return
        self.settings["installs_kept"] = sorted(kept | {f"{i.kind} {i.version}" for i in dlg.unticked()})
        self.m.store.save()
        results, errors = [], []
        for inst in dlg.chosen():
            ok_, why = run_blocking(self.window, f"Removing {inst.label}…",
                                    lambda inst=inst: installs.remove(inst, host))
            (results if ok_ else errors).append(inst.label + ("" if ok_ else f": {why}"))
        if dlg.runtimes.isVisible() and dlg.runtimes.isChecked():
            ok_, why = run_blocking(self.window, "Removing unused Flatpak runtimes…",
                                    lambda: installs.remove_unused_runtimes(host))
            if ok_:
                results.append("unused Flatpak runtimes")
            else:
                errors.append(f"unused runtimes: {why}")
        text = ("Removed: " + ", ".join(results) + ".") if results else ""
        if errors:
            text += ("\n\n" if text else "") + "Couldn't remove:\n" + "\n".join(errors)
        QtWidgets.QMessageBox.information(self.window, "CatFlap", text or "Nothing removed.")

    def a_cleanup_sync(self) -> None:
        a = getattr(self.window, "a_cleanup", None)
        if a is not None:
            a.blockSignals(True)
            a.setChecked(self.settings.get(installs.SETTING, True))
            a.blockSignals(False)

    def check_conflicting_apps(self, manual: bool = False, found=None) -> None:
        """Look for other VPN software and list it with uninstall / don't-warn checkboxes.

        Automatic (first start and after every CatFlap update): skips software the user
        silenced at the same version. Manual (Settings menu): lists everything found."""
        from . import conflicts
        if not manual and found is None and self.settings.get("conflicts_scanned_version") == __version__:
            return
        if found is None:
            found = (run_blocking(self.window, "Looking for other VPN software…",
                                  lambda: conflicts.detect(self.m.backend, sys.platform))
                     if manual else conflicts.detect(self.m.backend, sys.platform))
        self.settings["conflicts_scanned_version"] = __version__
        show = found if manual else conflicts.to_warn(found, self.settings)
        self.m.store.save()
        if not show:
            if manual:
                QtWidgets.QMessageBox.information(
                    self.window, "Other VPN software",
                    "No other VPN software found." + ("" if sys.platform == "win32" else
                    "\n\nOn Linux CatFlap sees other VPNs only while they're running."))
            return
        from .ui_conflicts import ConflictsDialog
        dlg = ConflictsDialog(show, self.settings, manual, windows=sys.platform == "win32" or
                              any(f.info for f in show), parent=self.window)
        self.run_dialog(dlg)
        self.apply_conflict_choices(dlg)

    def apply_conflict_choices(self, dlg) -> None:
        from . import conflicts
        conflicts.unsilence(self.settings, dlg.unsilenced())
        conflicts.silence(self.settings, dlg.silenced())
        self.m.store.save()
        done, errors = [], []
        from .platform.windows import uninstall_program
        for f in dlg.uninstall():
            try:
                if f.needs_engine:                 # keep sites working without the app
                    run_blocking(self.window, "Downloading the WireGuard engine…",
                                 self.m.backend.install_wireguard)
                run_blocking(self.window, f"Uninstalling {f.label}…",
                             lambda f=f: uninstall_program(f.info, self.m.backend.run))
                done.append(f"{f.name} was uninstalled")
            except Exception as e:  # noqa: BLE001
                errors.append(f"{f.name}: {friendly_error(e)}")
        for f in dlg.hide_tray():
            try:
                run_blocking(self.window, "Hiding WireGuard's tray icon…",
                             self.m.backend.hide_wireguard_app_tray)
                done.append("WireGuard's tray icon is hidden")
            except Exception as e:  # noqa: BLE001
                errors.append(f"{f.name}: {friendly_error(e)}")
        if errors:
            QtWidgets.QMessageBox.warning(self.window, "CatFlap", "\n\n".join(errors))
        if done:
            self.tray.showMessage("CatFlap", ". ".join(done) + ".",
                                  QtWidgets.QSystemTrayIcon.Information, 5000)

    def show_after_restart(self) -> None:
        from .ui_update import after_restart_message
        msg = after_restart_message(self.settings)
        self.m.store.save()
        if not msg:
            return
        title, text = msg
        if title.startswith("Update not"):
            QtWidgets.QMessageBox.information(self.window, title, text)
        else:
            self.tray.showMessage(title, text, QtWidgets.QSystemTrayIcon.Information, 6000)

    def quit(self, force: bool = True) -> None:
        """Quit. ``force``: also end the process within a few seconds even if something
        (a stuck background job) would keep it alive, so a restart never leaves two."""
        # The single-instance socket stays open until this process has really ended
        # (it answers "quitting" meanwhile), so a CatFlap started now waits for that.
        self.quitting = True
        self.tray.hide()
        if force and not os.environ.get("CATFLAP_NO_FORCE_EXIT"):
            import threading
            t = threading.Timer(4.0, lambda: os._exit(0))
            t.daemon = True
            t.start()
        self.qapp.quit()


# ============================================================ one CatFlap at a time
# Starting CatFlap while it's already running (from the app menu, at login, or a
# restart racing the old copy) used to give two tray icons. Now the first copy
# listens on a local socket; a later one asks it to show its window and exits.
RESTART_FLAG = update.AFTER_RESTART  # started by a restart: wait for the old copy to go


def instance_socket_name() -> str:
    return single.default_name()


NO_INSTANCE = None        # ask_running_instance: nothing is listening
QUITTING = b"quitting"    # ...: a copy is closing down (or hung): wait for it to go


def ask_running_instance(name: str, message: bytes, timeout_ms: int = 1500) -> bytes | None:
    """Send ``message`` to the CatFlap already running. Returns its answer: b"ok <version>"
    when it's running normally, QUITTING when it's closing down, stuck or doesn't
    answer, or NO_INSTANCE (None) when no CatFlap is running."""
    reply = single.ask(name, message, timeout_ms / 1000)
    if reply is None:
        return NO_INSTANCE
    return reply if is_running_reply(reply) else QUITTING


def is_running_reply(reply: bytes | None) -> bool:
    """b"ok <version>" (2.6+) or a bare b"ok" (2.2-2.5): a copy running normally."""
    return reply is not None and (reply == b"ok" or reply.startswith(b"ok "))


def reply_version(reply: bytes) -> str | None:
    """The running copy's version from its answer, or None if it's too old to say."""
    return reply[3:].decode(errors="replace").strip() or None if reply.startswith(b"ok ") else None


def wait_for_other_copy(name: str, message: bytes, wait_s: float,
                        sleep=time.sleep, clock=time.monotonic) -> bytes | None:
    """Before starting: None if this copy should start, or the answer of the CatFlap
    that's already running (it was sent ``message``, e.g. to show its window). A copy that is still
    quitting (an update restart, or Quit then a quick start again) is waited for until
    its process has really gone: in the Flatpak every copy is process 2, so two at once
    would both claim the same tray-icon name and the new icon would break."""
    deadline = clock() + wait_s
    while True:
        reply = ask_running_instance(name, message)
        if reply is NO_INSTANCE:
            return None
        if is_running_reply(reply) and message != b"ping-restart":
            return reply
        if clock() >= deadline:
            # Still there after all this time: if it never answers it's hung, so start
            # anyway (claim_single_instance takes its socket over).
            return reply if is_running_reply(reply) else None
        sleep(0.25)


HEARTBEAT_S = 1.0     # the UI thread ticks this often...
STUCK_S = 6.0         # ...and a copy whose UI hasn't ticked for this long counts as stuck


class _ShowRequest(QtCore.QObject if QtCore else object):
    """Carries "show the window" from the listener thread to the UI thread."""
    if QtCore:
        requested = QtCore.Signal()


def claim_single_instance(app: "TrayApp", name: str) -> bool:
    """Become the CatFlap that later starts talk to. False if another one holds the name.
    The listener runs on its own thread; it answers "quitting" while this copy is
    closing down (until the process has ended) or when its UI thread is stuck."""
    if is_running_reply(ask_running_instance(name, b"ping")):
        return False
    beat = {"t": time.monotonic()}
    timer = QtCore.QTimer(app)
    timer.timeout.connect(lambda: beat.__setitem__("t", time.monotonic()))
    timer.start(int(HEARTBEAT_S * 1000))
    shower = _ShowRequest(app)
    shower.requested.connect(app.show_window)

    def handle(msg: bytes) -> bytes:
        if app.quitting or time.monotonic() - beat["t"] > STUCK_S:
            return QUITTING
        if msg == b"show":
            shower.requested.emit()          # queued onto the UI thread
        return b"ok " + __version__.encode()

    server = single.Server(name, handle)
    if not server.listen():
        server.remove_stale()               # left behind by a copy that crashed or hung
        if not server.listen():
            print(f"catflap: can't watch for a second copy of CatFlap at {name!r}", file=sys.stderr)
            return True
    app.instance_server = server
    return True


def other_copy_text(reply: bytes) -> str | None:
    """Why this CatFlap isn't starting, when the one in the way is older (or too old to
    say its version); None when it's the same or a newer version (it shows its window)."""
    from .version import is_newer
    theirs = reply_version(reply)
    try:
        if theirs and not is_newer(__version__, theirs):
            return None
    except ValueError:
        pass
    which = f"CatFlap {theirs}" if theirs else "an older CatFlap"
    if os.environ.get("FLATPAK_ID"):
        cmd = f"flatpak kill {os.environ['FLATPAK_ID']}"
    elif sys.platform == "win32":
        cmd = "taskkill /im CatFlap.exe /f"
    else:
        cmd = "pkill -f catflap-tray"
    return (f"{which[0].upper() + which[1:]} is still running, so CatFlap {__version__} can't "
            "start. It may have no working tray icon.\n\n"
            "If you can see its tray icon, right-click it and choose Quit. Otherwise close it "
            f"with this command in a terminal:\n\n    {cmd}\n\n"
            "Then start CatFlap again. (Connected sites stay connected.)")


def explain_other_copy(reply: bytes, quiet: bool = False) -> None:
    text = other_copy_text(reply)
    v = reply_version(reply) or "older version"
    print(f"catflap: CatFlap is already running ({v}); "
          + (("not starting another" if quiet else "showing its window") if text is None
             else "it has to be closed first"), file=sys.stderr)
    if text is not None:
        print(text, file=sys.stderr)
        if not quiet:
            box = QtWidgets.QMessageBox(QtWidgets.QMessageBox.Warning, "CatFlap", text)
            box.setTextInteractionFlags(QtCore.Qt.TextSelectableByMouse)
            box.exec()


def main(argv: list[str] | None = None) -> int:
    require_qt()
    argv = sys.argv[1:] if argv is None else argv
    QtWidgets.QApplication.setApplicationName("catflap")
    QtWidgets.QApplication.setApplicationDisplayName("CatFlap")
    QtWidgets.QApplication.setDesktopFileName(os.environ.get("FLATPAK_ID", "catflap"))
    qapp = QtWidgets.QApplication.instance() or QtWidgets.QApplication([sys.argv[0]])
    qapp.setQuitOnLastWindowClosed(False)
    qapp.setWindowIcon(app_icon())
    if not QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
        print("catflap: no system tray available; showing the window only", file=sys.stderr)
    name = instance_socket_name()
    try:
        if RESTART_FLAG in argv:
            other = wait_for_other_copy(name, b"ping-restart", 15)
        else:
            # Already running? Bring its window up (unless this is the quiet start at login).
            other = wait_for_other_copy(name, b"ping" if "--minimized" in argv else b"show", 10)
    except Exception as e:  # noqa: BLE001 - the one-copy check must never stop CatFlap starting
        print(f"catflap: couldn't check for another running CatFlap ({e}); starting anyway",
              file=sys.stderr)
        other = None
    if other is not None:
        explain_other_copy(other, quiet="--minimized" in argv)
        return 0
    app = TrayApp(qapp)
    try:
        claim_single_instance(app, name)
    except Exception as e:  # noqa: BLE001
        print(f"catflap: can't watch for a second copy of CatFlap ({e})", file=sys.stderr)
    # Quit cleanly on logout/SIGTERM/Ctrl+C: Python only handles signals while
    # it runs, so wake the interpreter regularly.
    import signal
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: app.quit())
    wake = QtCore.QTimer()
    wake.timeout.connect(lambda: None)
    wake.start(500)
    app.tray.show()
    QtCore.QTimer.singleShot(500, app.show_after_restart)
    QtCore.QTimer.singleShot(2500, app.check_conflicting_apps)
    QtCore.QTimer.singleShot(6000, app.check_installs)
    smoke = os.environ.get("CATFLAP_SMOKE_TEST")
    if smoke:
        # Release check: start fully, run for a few seconds, quit. A crash fails the release.
        def done() -> None:
            print(f"catflap: smoke test ok ({__version__})", file=sys.stderr)
            app.quit(force=False)
        QtCore.QTimer.singleShot(int(float(smoke) * 1000), done)
    elif not app.settings.get("first_run_done"):
        QtCore.QTimer.singleShot(0, app.first_run)
    elif "--minimized" not in argv:
        app.show_window()
    return qapp.exec()


if __name__ == "__main__":
    sys.exit(main())
