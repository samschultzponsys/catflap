"""Headless tests of the window, tray and wizards (skipped without PySide6)."""

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtWidgets = pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from catflap import tray, ui_wizards  # noqa: E402
from catflap.ui_common import make_icon  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


@pytest.fixture
def no_popups(monkeypatch):
    shown = []
    for kind in ("warning", "information", "critical"):
        monkeypatch.setattr(QtWidgets.QMessageBox, kind,
                            lambda *a, k=kind, **kw: shown.append((k, a[2] if len(a) > 2 else "")))
    monkeypatch.setattr(ui_wizards, "fetch_fingerprint", lambda url: "AA:BB")
    return shown


def wait_for(qapp, cond, timeout=5.0):
    end = time.monotonic() + timeout
    while not cond():
        qapp.processEvents()
        if time.monotonic() > end:
            raise AssertionError("timed out")
        time.sleep(0.01)


def test_icon_states(qapp):
    off = make_icon([]).pixmap(64, 64).toImage()
    on = make_icon(["#ff0000"]).pixmap(64, 64).toImage()          # default style: site color
    assert off != on
    tile = on.pixelColor(4, 32)
    assert tile.red() > 150 and tile.blue() < 100
    dot = on.pixelColor(51, 51)                                     # green status dot
    assert dot.green() > 150 and dot.red() < 100
    assert off.pixelColor(4, 32).alpha() == 0                      # disconnected: outline only
    err = make_icon([], error=True).pixmap(64, 64).toImage().pixelColor(51, 51)
    assert err.red() > 180 and err.green() < 100


def test_icon_styles_for_several_sites(qapp):
    red, blue = "#ff0000", "#0000ff"
    grad = make_icon([red, blue]).pixmap(64, 64).toImage()          # blend across both
    top_left, bottom_right = grad.pixelColor(6, 6), grad.pixelColor(58, 40)
    assert top_left.red() > top_left.blue() and bottom_right.blue() > bottom_right.red()
    c0 = make_icon([red, blue], style="cycle", phase=0.0).pixmap(64, 64).toImage().pixelColor(4, 32)
    c1 = make_icon([red, blue], style="cycle", phase=1.0).pixmap(64, 64).toImage().pixelColor(4, 32)
    assert c0.red() > c0.blue() and c1.blue() > c1.red()           # cycles from red to blue
    b = make_icon([red, blue], style="blue").pixmap(64, 64).toImage().pixelColor(4, 32)
    assert b.blue() > 150 and b.red() < 100                        # always the blue app icon


def test_tray_menu_and_basic_window(qapp, manager, backend):
    manager.provision("home-gw", "home", ["LAN"], device="d", color="#ff0000", label="Home Sweet Home")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.profiles = manager.store.profiles()
    app.status = manager.status()
    app._render()
    labels = [a.text() for a in app.menu.actions()]
    assert "Home Sweet Home: Not connected  (Connect)" in labels
    assert "Add a site…" in labels and "Open CatFlap" in labels and "Quit" in labels
    assert "Check for updates…" in labels
    backend.active.add("home")
    app.status = manager.status()
    app._render()
    assert "Home Sweet Home connected" in app.tray.toolTip()
    app.show_window()
    basic = app.window.basic
    assert len(basic.cards) == 1 and basic.cards[0].button.text() == "Disconnect"
    app.window.set_mode("advanced")
    assert app.settings["ui_mode"] == "advanced"
    assert app.window.advanced.sites.rowCount() == 1
    assert app.window.advanced.gws.rowCount() == 1
    app.settings["close_behavior"] = "tray"
    app.window.close()
    assert not app.window.isVisible() and not app.quitting   # closed to the tray


def test_basic_view_empty_state(qapp, manager):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.show_window()
    assert app.window.basic.stack.currentIndex() == 0          # "Add your first site"


def test_first_run_wizard_previews_and_choice(qapp):
    w = ui_wizards.FirstRunWizard()
    assert w.mode == "basic"
    w.group.button(1).setChecked(True)
    assert w.mode == "advanced"
    assert w.add_now.isChecked()


def pick(w, vendor):
    vp = w.page(ui_wizards.P_VENDOR)
    next(b for b in vp.group.buttons() if b.property("vendor") == vendor).setChecked(True)
    w.next()


CONSOLES = [{"id": "AA:11", "name": "Home UDM", "model": "UDM Pro", "online": True},
            {"id": "BB:22", "name": "Office UCG", "model": "", "online": True}]


def test_site_wizard_unifi_cloud(qapp, manager, no_popups, monkeypatch):
    from catflap.drivers import unifi
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: CONSOLES)
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    assert w.currentId() == ui_wizards.P_LOGIN
    access = w.currentPage()
    assert access.cloud.isChecked() and access.address.isHidden()   # no router address asked
    access.key.setText("CLOUDKEY")
    w.next()
    assert w.currentId() == ui_wizards.P_CONSOLE, no_popups
    cp = w.currentPage()
    assert cp.list.count() == 2
    cp.list.setCurrentRow(1)
    w.next()
    assert w.currentId() == ui_wizards.P_SITE, no_popups
    gw = manager.store.gateway(w.gateway)
    assert gw["url"] == "https://api.ui.com/v1/connector/consoles/BB:22"
    assert gw["options"]["mode"] == "cloud" and gw["options"]["console_name"] == "Office UCG"
    assert manager.secrets.get(f"gateway/{w.gateway}/api_key") == "CLOUDKEY"
    w.next()
    server = w.currentPage()
    wait_for(qapp, lambda: server.ok)
    w.next()
    assert w.currentPage().chosen() == ["192.168.1.0/24"]
    w.next()
    assert w.currentPage().name.text() == "Home"
    w.next()
    assert w.currentId() == ui_wizards.P_DONE, no_popups
    assert w.result.profile.gateway == w.gateway


def test_site_wizard_unifi_direct(qapp, manager, no_popups):
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    access = w.currentPage()
    access.direct.setChecked(True)
    assert not access.address.isHidden()
    access.address.setText("192.168.7.1")
    access.key.setText("LOCALKEY")
    w.next()
    assert w.currentId() == ui_wizards.P_SITE, no_popups
    assert manager.store.gateway(w.gateway)["url"] == "https://192.168.7.1"


def test_site_wizard_omada_typed_in(qapp, manager, no_popups):
    from catflap import keys
    _, srv_pub = keys.generate_keypair()
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "omada")
    assert w.currentId() == ui_wizards.P_METHOD
    assert w.currentPage().manual.isChecked()
    w.next()
    mp = w.currentPage()
    assert "Settings → VPN → WireGuard" in mp.help.toPlainText().replace("->", "→")
    mp.server_key.setText(srv_pub)
    mp.endpoint.setText("cabin.tplinkdns.com")
    mp.address.setText("10.250.3.2")
    w.next()
    assert w.currentId() == ui_wizards.P_SITE_NETS, no_popups
    nets = w.currentPage()
    nets.new.setText("192.168.50.0")
    nets._add()
    assert nets.chosen() == ["192.168.50.0/24"]
    w.next()
    w.currentPage().name.setText("Cabin")
    w.next()
    assert w.currentId() == ui_wizards.P_DONE, no_popups
    p = w.result.profile
    assert p.vendor == "omada" and p.routes == ["192.168.50.0/24"] and p.addresses == ["10.250.3.2/32"]
    assert p.endpoint_host == "cabin.tplinkdns.com"


def test_site_wizard_alta_file(qapp, manager, no_popups, unifi_conf):
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "alta")
    assert w.currentId() == ui_wizards.P_FILE
    fp = w.currentPage()
    assert "manage.alta.inc" in fp.help.toPlainText()
    fp.path.setText(str(unifi_conf))
    w.next()
    nets = w.currentPage()
    assert nets.chosen() == []               # the file only had a full tunnel; nothing pre-ticked
    assert not w.button(QtWidgets.QWizard.NextButton).isEnabled()
    nets.new.setText("10.20.0.0/24")
    nets._add()
    w.next()
    w.currentPage().name.setText("Lake house")
    w.next()
    assert w.currentId() == ui_wizards.P_DONE, no_popups
    assert w.result.profile.routes == ["10.20.0.0/24"]


def test_site_wizard_rejects_bad_file(qapp, manager, no_popups, tmp_path):
    bad = tmp_path / "x.conf"
    bad.write_text("not a wireguard file")
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "alta")
    w.currentPage().path.setText(str(bad))
    w.next()
    assert w.currentId() == ui_wizards.P_FILE
    assert any("doesn't look like a WireGuard" in m for _, m in no_popups)


def test_gateway_wizard_cloud_single_console(qapp, manager, no_popups, monkeypatch):
    from catflap.drivers import unifi
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: CONSOLES[:1])
    w = ui_wizards.GatewayWizard(manager)
    w.show()
    w.next()
    w.access_page.key.setText("K2")
    assert w.access_page.validatePage()
    assert manager.store.gateway(w.gateway)["options"]["console_id"] == "AA:11"
    # adding the same console again reuses it
    assert manager.add_unifi_cloud_gateway("K3", "AA:11", "Home UDM") == w.gateway


def test_site_wizard_reuses_saved_cloud_key(qapp, manager, no_popups, monkeypatch):
    from catflap.drivers import unifi
    asked = []
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: asked.append(key) or CONSOLES)
    first = manager.add_unifi_cloud_gateway("GROUPKEY", "AA:11", "Home UDM")
    manager.set_key_expiry(first, "2099-01-31")
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    access = w.currentPage()
    assert "Home UDM" in access.saved.currentText() and access.key_box.isHidden()
    assert access.isComplete()                       # nothing to paste
    w.next()
    cp = w.currentPage()
    assert w.currentId() == ui_wizards.P_CONSOLE and asked == ["GROUPKEY"]
    assert "already added" in cp.list.item(0).text()
    assert cp.list.currentRow() == 1                 # the first console that isn't added yet
    w.next()
    assert w.currentId() == ui_wizards.P_SITE, no_popups
    assert w.gateway != first
    assert manager.secrets.get(f"gateway/{w.gateway}/api_key") == "GROUPKEY"
    assert manager.key_expiry(w.gateway).isoformat() == "2099-01-31"


def test_unifi_page_can_still_paste_another_key(qapp, manager, no_popups, monkeypatch):
    from catflap.drivers import unifi
    asked = []
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: asked.append(key) or CONSOLES[1:])
    manager.add_unifi_cloud_gateway("GROUPKEY", "AA:11", "Home UDM")
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    access = w.currentPage()
    access.direct.setChecked(True)
    assert access.saved.isHidden() and not access.key_box.isHidden()   # cloud keys only
    access.cloud.setChecked(True)
    access.saved.setCurrentIndex(access.saved.count() - 1)
    assert not access.key_box.isHidden() and not access.isComplete()
    access.key.setText("OTHERGROUP")
    w.next()
    assert w.currentId() == ui_wizards.P_CONSOLE and asked == ["OTHERGROUP"]


def test_gateway_wizard_saved_key_with_nothing_new(qapp, manager, no_popups, monkeypatch):
    from catflap.drivers import unifi
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: CONSOLES[:1])
    manager.add_unifi_cloud_gateway("GROUPKEY", "AA:11", "Home UDM")
    w = ui_wizards.GatewayWizard(manager)
    w.show()
    w.next()
    assert not w.access_page.validatePage()
    assert any("already in CatFlap" in m for _, m in no_popups)


def test_change_key_updates_gateways_sharing_it(qapp, manager, monkeypatch):
    a = manager.add_unifi_cloud_gateway("OLD", "AA:11", "Home UDM")
    b = manager.add_unifi_cloud_gateway("OLD", "BB:22", "Office UCG")
    c = manager.add_unifi_cloud_gateway("OTHER", "CC:33", "Cabin")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.show_window()
    answers = iter([("NEW", True), ("2099-01-31", True)])
    monkeypatch.setattr(QtWidgets.QInputDialog, "getText", lambda *x, **k: next(answers))
    monkeypatch.setattr(QtWidgets.QMessageBox, "question", lambda *x, **k: QtWidgets.QMessageBox.Yes)
    monkeypatch.setattr(QtWidgets.QMessageBox, "information", lambda *x, **k: None)
    app.window.on_action("gw-key", a)
    assert [manager.secrets.get(f"gateway/{n}/api_key") for n in (a, b, c)] == ["NEW", "NEW", "OTHER"]
    assert manager.key_expiry(b).isoformat() == "2099-01-31" and manager.key_expiry(c) is None


def test_update_dialog_flatpak_manual_then_restart(qapp, monkeypatch, tmp_path):
    from catflap import update, ui_update
    rel = update.ReleaseInfo(version="9.9", url="https://x/releases/v9.9", notes="* new stuff",
                             assets={"catflap-9.9.flatpak": "https://dl/catflap-9.9.flatpak"})
    st = update.check({}, fetch=lambda: rel, install=update.InstallInfo("flatpak", "io.x.CatFlap", True))
    settings = {}
    d = ui_update.UpdateDialog(st, settings=settings)
    assert "curl -L -o ~/Downloads/catflap-9.9.flatpak https://dl/catflap-9.9.flatpak" in d.cmds.toPlainText()
    assert d.go.text() == "Download and install"
    bundle = tmp_path / "catflap-9.9.flatpak"
    monkeypatch.setattr(update, "apply_update", lambda s: update.UpdateResult(
        False, "Downloaded", restart=True, downloaded=bundle,
        commands=[f"flatpak install --user -y {bundle}"]))
    d.do_update()
    assert d.cmds.toPlainText() == f"flatpak install --user -y {bundle}"
    assert not d.restart_btn.isHidden()
    d.do_restart()
    assert d.restart_requested and settings["pending_update"] == "9.9"


def test_after_restart_messages(monkeypatch):
    from catflap import ui_update
    monkeypatch.setattr(ui_update, "__version__", "1.3")
    s = {"last_run_version": "1.2"}
    assert ui_update.after_restart_message(s)[0] == "CatFlap updated"
    assert s["last_run_version"] == "1.3"
    assert ui_update.after_restart_message(s) is None
    s["pending_update"] = "1.4"
    assert ui_update.after_restart_message(s)[0] == "Update not installed yet"


def test_update_dialog_restarts_once_installed(qapp, monkeypatch, tmp_path):
    from catflap import update, ui_update
    rel = update.ReleaseInfo(version="9.9", url="u", assets={"catflap-9.9.flatpak": "https://dl/x.flatpak"})
    st = update.check({}, fetch=lambda: rel, install=update.InstallInfo("flatpak", "io.x.CatFlap", True))
    d = ui_update.UpdateDialog(st, settings={})
    d.COUNTDOWN = 0
    d.WATCH_MS = 10
    monkeypatch.setattr(update, "apply_update", lambda s: update.UpdateResult(
        False, "x", restart=True, downloaded=tmp_path / "x.flatpak", commands=["flatpak install …"]))
    versions = iter(["0.6", "9.9"])          # first check: not yet installed; then installed
    monkeypatch.setattr(update, "installed_version", lambda info: next(versions, "9.9"))
    d.do_update()
    wait_for(qapp, lambda: d.restart_requested, timeout=5)
    assert d.restart_requested


def test_update_dialog_auto_restart_countdown_can_be_cancelled(qapp, monkeypatch):
    from catflap import update, ui_update
    rel = update.ReleaseInfo(version="9.9", url="u", assets={})
    st = update.check({}, fetch=lambda: rel, install=update.InstallInfo("rpm", automatic=True))
    d = ui_update.UpdateDialog(st, settings={})
    monkeypatch.setattr(update, "apply_update", lambda s: update.UpdateResult(True, "installed", restart=True))
    d.do_update()
    assert "Restarting CatFlap in" in d.status.text()
    d.reject()                                 # "Don't restart now"
    qapp.processEvents()
    assert not d.restart_requested and not d._tick_timer.isActive()


def test_site_wizard_unifi_cloud_refused_falls_back_to_file(qapp, manager, no_popups, monkeypatch, unifi_conf):
    from catflap.drivers import unifi
    from catflap.drivers.unifi import ConnectorRefused
    from conftest import FakeDriver
    monkeypatch.setattr(unifi, "list_cloud_consoles", lambda key: CONSOLES[:1])
    def refuse(self, site, name=None):
        raise ConnectorRefused("only the official API (Ubiquiti said: HTTP 403: insufficient permissions)")
    monkeypatch.setattr(FakeDriver, "get_wireguard_server", refuse)
    monkeypatch.setattr(FakeDriver, "wireguard_servers_official",
                        lambda self, site: [{"name": "WG", "enabled": True}], raising=False)
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    w.currentPage().key.setText("K")
    w.next()                      # console page
    w.next()                      # site page
    w.next()                      # server page
    server = w.currentPage()
    wait_for(qapp, lambda: not server.file_btn.isHidden())
    assert "official API" in server.text.toPlainText()
    assert "10.250.1.1" in server.text.toPlainText()       # a free VPN range to use
    assert not server.subnet_row.isHidden()
    copy = server.subnet_row.findChild(QtWidgets.QPushButton)
    copy.click()
    assert QtWidgets.QApplication.clipboard().text() == "10.250.1.1" and "Copied" in copy.text()
    wait_for(qapp, lambda: copy.text() == "Copy")          # and back, ready for another go
    server.file_btn.click()
    assert w.currentId() == ui_wizards.P_FILE
    w.currentPage().path.setText(str(unifi_conf))
    w.next()
    assert w.currentId() == ui_wizards.P_NETWORKS          # networks still come from the API
    assert w.currentPage().chosen() == ["192.168.1.0/24"]
    w.next()
    w.currentPage().name.setText("HQ")
    w.next()
    assert w.currentId() == ui_wizards.P_DONE, no_popups
    p = w.result.profile
    assert p.vendor == "unifi" and p.routes == ["192.168.1.0/24"] and p.peer_public_key


def test_color_picker(qapp, monkeypatch):
    from catflap.model import PALETTE
    from catflap.ui_common import ColorPicker
    from PySide6 import QtGui
    cp = ColorPicker()
    assert len(cp.group.buttons()) == len(PALETTE) == 24
    cp.first_unused({PALETTE[0], PALETTE[1]})
    assert cp.color() == PALETTE[2]
    monkeypatch.setattr(QtWidgets.QColorDialog, "getColor", lambda *a, **k: QtGui.QColor("#123456"))
    cp._pick_custom()
    assert cp.color() == "#123456"
    cp.set_color(PALETTE[5])
    assert cp.color() == PALETTE[5]


def test_tray_menu_status_is_short():
    from catflap.platform.base import TunnelStatus
    from catflap.ui_common import INFO, short_status
    up = TunnelStatus(active=True)
    assert short_status(up, INFO + "Your current network uses the same addresses as X; …") == "Connected (workaround)"
    assert short_status(up, None) == "Connected"
    assert short_status(None, INFO + "You're at X right now …") == "You're here"
    assert short_status(None, "Site network … a very long error message …") == "Couldn't connect"
    assert short_status(None, None) == "Not connected"


def test_offer_wireguard_install(qapp, monkeypatch, no_popups):
    from catflap.platform.windows import WireGuardMissing
    from catflap.ui_common import offer_wireguard_install
    installed = []

    class B:
        def install_wireguard(self):
            installed.append(True)
    monkeypatch.setattr(QtWidgets.QMessageBox, "question", lambda *a, **k: QtWidgets.QMessageBox.Yes)
    assert offer_wireguard_install(None, WireGuardMissing("missing"), B())
    assert installed == [True]
    assert not offer_wireguard_install(None, RuntimeError("other"), B())     # other errors: no offer


def _pia(version="3.6"):
    from catflap import conflicts
    return conflicts.match_programs([{"name": "Private Internet Access", "version": version,
                                      "uninstall": "pia-uninstall.exe", "per_user": False}])


def _capture(app, monkeypatch, choose=None):
    seen = []

    def fake_exec(dlg):
        seen.append([f.key for f, *_ in dlg.rows])
        if choose:
            choose(dlg)
        return 1
    monkeypatch.setattr(app, "run_dialog", fake_exec)
    return seen


def test_scans_after_each_update_and_respects_dont_warn_per_version(qapp, manager, monkeypatch):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    seen = _capture(app, monkeypatch, lambda d: d.set_choice("pia", quiet=True))
    app.check_conflicting_apps(found=_pia())
    assert seen == [["pia"]] and app.settings["conflicts_ignored"] == {"pia": "3.6"}
    app.check_conflicting_apps()                          # same CatFlap version: no new scan
    assert len(seen) == 1
    app.settings["conflicts_scanned_version"] = "1.0"     # CatFlap was updated
    monkeypatch.setattr("catflap.conflicts.detect", lambda b, p: _pia())
    app.check_conflicting_apps()
    assert len(seen) == 1                                 # silenced at this version
    app.settings["conflicts_scanned_version"] = "1.0"
    monkeypatch.setattr("catflap.conflicts.detect", lambda b, p: _pia("3.7"))
    app.check_conflicting_apps()
    assert seen[-1] == ["pia"]                            # newer PIA: warned again


def test_manual_check_lists_everything_even_silenced(qapp, manager, monkeypatch):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.settings["conflicts_ignored"] = {"pia": "3.6"}
    seen = _capture(app, monkeypatch)
    monkeypatch.setattr(tray, "run_blocking", lambda parent, text, fn: fn())
    monkeypatch.setattr("catflap.conflicts.detect", lambda b, p: _pia())
    app.check_conflicting_apps(manual=True)
    assert seen == [["pia"]]
    assert app.settings["conflicts_ignored"] == {"pia": "3.6"}   # box was pre-ticked, kept


def test_uninstall_checkbox_runs_the_uninstaller(qapp, manager, monkeypatch):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    ran = []
    monkeypatch.setattr(tray, "run_blocking", lambda parent, text, fn: fn())
    monkeypatch.setattr("catflap.platform.windows.uninstall_program", lambda info, run: ran.append(info["name"]))
    _capture(app, monkeypatch, lambda d: d.set_choice("pia", uninstall=True))
    app.check_conflicting_apps(found=_pia())
    assert ran == ["Private Internet Access"]


def test_uninstalling_wireguard_app_downloads_engine_first(qapp, manager, monkeypatch):
    from catflap import conflicts
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    order = []
    monkeypatch.setattr(tray, "run_blocking", lambda parent, text, fn: fn())
    monkeypatch.setattr("catflap.platform.windows.uninstall_program", lambda info, run: order.append("uninstall"))
    app.m.backend.install_wireguard = lambda: order.append("download")
    found = conflicts.match_programs([{"name": "WireGuard", "version": "1.1.1", "uninstall": "u"}])
    found[0].needs_engine = True
    _capture(app, monkeypatch, lambda d: d.set_choice("wireguard-app", uninstall=True))
    app.check_conflicting_apps(found=found)
    assert order == ["download", "uninstall"]


def test_old_dont_ask_settings_are_kept(qapp, manager, monkeypatch):
    from catflap import conflicts
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.settings["wifiman_prompt"] = "never"
    app.settings["conflicts_ignored"] = ["pia"]
    seen = _capture(app, monkeypatch)
    wifiman = conflicts.match_programs([{"name": "WiFiman Desktop", "version": "1.2.8", "uninstall": "u"}])
    app.check_conflicting_apps(found=wifiman + _pia())
    assert not seen                                       # both silenced before versions were kept
    assert app.settings["conflicts_ignored"] == {"pia": "3.6", "wifiman": "1.2.8"}


def test_wireguard_app_row_offers_hiding_the_tray_icon(qapp):
    from catflap import conflicts
    from catflap.ui_conflicts import ConflictsDialog
    found = conflicts.match_programs([{"name": "WireGuard", "version": "1.1.1", "uninstall": "MsiExec /X{X}"}])
    assert found[0].conflict is conflicts.WIREGUARD_APP
    d = ConflictsDialog(found, {}, manual=True, windows=True)
    d.set_choice("wireguard-app", hide=True)
    assert [f.key for f in d.hide_tray()] == ["wireguard-app"] and not d.uninstall()
    d.set_choice("wireguard-app", uninstall=True)        # uninstall unticks hide
    assert not d.hide_tray() and [f.key for f in d.uninstall()] == ["wireguard-app"]
    assert d.ok.text() == "Uninstall 1 and close"


# ============================================================ AdGuard for Linux
class FakeAdGuard:
    """Stands in for catflap.adguard.AdGuard."""

    def __init__(self, state="on"):
        from catflap import adguard
        self.state = state
        self.calls = []
        self.host = adguard.Host(flatpak=False)
        self.fail_start = None

    update = None

    def status(self):
        from catflap.adguard import CliStatus
        return CliStatus(self.state, f"status: {self.state}", self.update)

    def argv(self, *args):
        return ["adguard-cli", *args]

    def path(self, refresh=False):
        return "/usr/local/bin/adguard-cli"

    def start(self):
        self.calls.append("start")
        if self.fail_start:
            raise self.fail_start
        self.state = "on"

    def stop(self):
        self.calls.append("stop")
        self.state = "off"

    check_text = "Filters updated"
    check_stops = False
    update_available = None

    def run(self, *args, **kw):
        self.calls.append(" ".join(args))
        if args[:1] == ("check-update",) and self.check_stops:
            self.state = "off"
        import types
        return types.SimpleNamespace(rc=0, text=self.check_text)


def test_icon_adguard_shield(qapp):
    plain = make_icon([]).pixmap(64, 64).toImage()
    on = make_icon([], adguard="on").pixmap(64, 64).toImage().pixelColor(5, 12)
    paused = make_icon([], adguard="paused").pixmap(64, 64).toImage().pixelColor(5, 12)
    off = make_icon([], adguard="off").pixmap(64, 64).toImage().pixelColor(5, 12)
    assert plain.pixelColor(5, 12).alpha() == 0                     # no shield without AdGuard
    assert on.green() > 120 and on.red() < 100                      # green shield
    assert paused.red() > 200 and paused.green() > 120 and paused.blue() < 80   # amber
    assert off.red() > 200 and off.green() > 200 and off.blue() > 200          # white
    assert make_icon([], adguard="missing").pixmap(64, 64).toImage() == plain
    dot = make_icon(["#ff0000"], adguard="on").pixmap(64, 64).toImage().pixelColor(51, 51)
    assert dot.green() > 150 and dot.red() < 100                    # VPN dot unchanged


def _labels(menu):
    return [a.text() for a in menu.actions()]


linux_only = pytest.mark.skipif(__import__("sys").platform == "win32", reason="adguard-cli is Linux only")


@linux_only
def test_tray_adguard_menu_pause_and_auto_resume(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("on")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_state == "on")
    labels = _labels(app.menu)
    # One line like a connection, plus one options menu (the same as in the window).
    assert "AdGuard: Protecting  (Turn off)" in labels and "    AdGuard options" in labels
    assert "AdGuard: Protecting" in app.tray.toolTip()
    opts = next(a.menu() for a in app.menu.actions() if a.text() == "    AdGuard options")
    next(a for a in opts.actions() if a.text() == "Pause for 5 minutes").trigger()
    wait_for(qapp, lambda: not app.ag_busy)
    assert ag.calls == ["stop"] and app.ag_state == "paused"
    assert adguard.PAUSE_KEY in manager.store.settings()
    assert any(t.startswith("AdGuard: Paused, 5 min left") and t.endswith("(Resume)")
               for t in _labels(app.menu))
    opts = next(a.menu() for a in app.menu.actions() if a.text() == "    AdGuard options")
    assert "Resume AdGuard now" in _labels(opts)

    # Time's up: the next poll turns it back on.
    app.settings[adguard.PAUSE_KEY] = 1.0
    app.poll_adguard()
    wait_for(qapp, lambda: ag.calls == ["stop", "start"] and not app.ag_busy)
    assert app.ag_state == "on" and adguard.PAUSE_KEY not in app.settings


@linux_only
def test_tray_adguard_failed_auto_resume_gives_up(qapp, manager):
    from catflap import adguard
    ag = FakeAdGuard("off")
    ag.fail_start = adguard.NeedsTerminal(["adguard-cli", "start"], "sudo: a terminal is required")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    app.settings[adguard.PAUSE_KEY] = 1.0
    wait_for(qapp, lambda: not app._ag_polling)
    app.poll_adguard()
    wait_for(qapp, lambda: "start" in ag.calls and not app.ag_busy)
    wait_for(qapp, lambda: app.ag_state == "off")
    assert adguard.PAUSE_KEY not in app.settings                    # no retry loop
    assert ag.calls == ["start"]


@linux_only
def test_tray_adguard_toggle_and_hide_shield(qapp, manager):
    from catflap import adguard
    ag = FakeAdGuard("off")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_state == "off")
    toggle = next(a for a in app.menu.actions() if a.text().startswith("AdGuard:"))
    assert toggle.text() == "AdGuard: Turned off  (Turn on)"
    toggle.trigger()
    wait_for(qapp, lambda: app.ag_state == "on" and not app.ag_busy)
    app.set_adguard_show(False)
    assert manager.store.settings()[adguard.SHOW_KEY] is False
    assert app._tray_icon().pixmap(64, 64).toImage().pixelColor(5, 12).alpha() == 0


@linux_only
def test_tray_without_adguard_has_no_section(qapp, manager):
    ag = FakeAdGuard("missing")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: not app._ag_polling)
    assert not any("AdGuard" in t for t in _labels(app.menu))
    assert "AdGuard" not in app.tray.toolTip()


@linux_only
def test_tray_adguard_update_notice(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("on")
    ag.update = "1.5.1"
    opened = []
    monkeypatch.setattr(adguard, "open_terminal", lambda host, cmd, title="": opened.append(cmd) or True)
    shown = []
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    monkeypatch.setattr(app.tray, "showMessage", lambda *a, **k: shown.append(a[1]))
    wait_for(qapp, lambda: not app._ag_polling)
    app.poll_adguard()
    wait_for(qapp, lambda: "    ⬆ Update AdGuard to 1.5.1…" in _labels(app.menu))
    assert app.settings["adguard_update_notified"] == "1.5.1"
    app.poll_adguard()
    wait_for(qapp, lambda: not app._ag_polling)
    assert len([m for m in shown if "1.5.1" in m]) <= 1              # told once per version
    next(a for a in app.menu.actions() if a.text() == "    ⬆ Update AdGuard to 1.5.1…").trigger()
    assert opened == ["adguard-cli stop ; adguard-cli update ; adguard-cli start ; adguard-cli check-update"]
    assert app._ag_hold_until > time.time() + 500          # no restarting it mid-update


@linux_only
def test_tray_adguard_update_stops_and_restarts_adguard(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("on")
    opened = []
    monkeypatch.setattr(adguard, "open_terminal", lambda host, cmd, title="": opened.append(cmd) or True)
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_state == "on")
    ag.check_text = "Filters updated\n\n> AdGuard CLI v1.6.0 is now available\n"
    app.adguard_update()                     # filters first; that finds a new version: install it
    wait_for(qapp, lambda: opened)
    assert opened == ["adguard-cli stop ; adguard-cli update ; adguard-cli start ; adguard-cli check-update"]


@linux_only
def test_tray_filter_update_keeps_adguard_on(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("on")
    ag.check_stops = True                    # check-update leaves the proxy stopped
    monkeypatch.setattr(adguard, "wait_running",
                        lambda a, seconds=15, sleep=None: a.status())
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_state == "on")
    app.adguard_refresh_filters(quiet=True)
    wait_for(qapp, lambda: not app._ag_refreshing)
    assert ag.state == "on" and "start" in ag.calls
    assert adguard.FILTERS_AT_KEY in app.settings


@linux_only
def test_tray_watchdog_starts_adguard_again(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("on")
    monkeypatch.setattr(adguard, "wait_running",
                        lambda a, seconds=15, sleep=None: a.status())
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    app.settings[adguard.FILTERS_AT_KEY] = time.time()
    wait_for(qapp, lambda: app.ag_state == "on")
    assert app.settings[adguard.WANTED_KEY] == "on"
    ag.state = "off"                         # stopped behind CatFlap's back
    app.poll_adguard()
    wait_for(qapp, lambda: ag.state == "on")
    wait_for(qapp, lambda: not app.ag_busy)
    assert ag.calls.count("start") == 1
    app.adguard_do("off")                    # you turned it off: stays off
    wait_for(qapp, lambda: not app.ag_busy)
    assert app.settings[adguard.WANTED_KEY] == "off"
    app._ag_restart_try = 0
    app.poll_adguard()
    wait_for(qapp, lambda: not app._ag_polling)
    assert ag.state == "off"


@linux_only
def test_flatpak_without_permission_asks_as_soon_as_adguard_is_seen(qapp, manager, monkeypatch):
    from catflap import adguard, ui_adguard
    ag = FakeAdGuard("no-access")
    monkeypatch.setattr(adguard, "detect_from_sandbox", lambda: True)
    shown = []

    class FakeDialog:
        def __init__(self, seen, declined, parent=None):
            shown.append(seen)
            self.declined, self.restart_now = False, True

        def exec(self):
            return 1
    monkeypatch.setattr(ui_adguard, "FlatpakPermissionDialog", FakeDialog)
    restarted = []
    monkeypatch.setattr(tray.TrayApp, "restart_app", lambda self, info=None: restarted.append(1))
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: shown and restarted)
    assert shown == [True] and app.adguard_needs_permission
    assert "AdGuard: CatFlap needs permission to control it  (Allow…)" in _labels(app.menu)
    assert "needs permission" in app.tray.toolTip()
    red = app._tray_icon().pixmap(64, 64).toImage().pixelColor(13, 12)
    assert red.red() > 180 and red.green() < 100                     # red "!" shield
    app._ag_detect_at = 0
    app.poll_adguard()
    wait_for(qapp, lambda: not app._ag_polling)
    qapp.processEvents()
    assert shown == [True]                                           # once per start


@linux_only
def test_flatpak_permission_declined_stays_quiet(qapp, manager, monkeypatch):
    from catflap import adguard, ui_adguard
    manager.store.settings()["adguard_flatpak_declined"] = True
    monkeypatch.setattr(adguard, "detect_from_sandbox", lambda: True)
    monkeypatch.setattr(ui_adguard, "FlatpakPermissionDialog",
                        lambda *a, **k: pytest.fail("asked although declined"))
    app = tray.TrayApp(qapp, manager, adguard_cli=FakeAdGuard("no-access"))
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_in_sandbox_seen)
    assert "AdGuard: CatFlap needs permission to control it  (Allow…)" in _labels(app.menu)    # still reachable
    assert app._tray_icon().pixmap(64, 64).toImage().pixelColor(13, 12).alpha() == 0


def test_restarts_when_a_newer_version_is_installed(qapp, manager, monkeypatch):
    from catflap import update
    monkeypatch.setattr(tray.TrayApp, "INSTALL_CHECK_MS", 10_000_000)
    app = tray.TrayApp(qapp, manager, adguard_cli=FakeAdGuard("missing"))
    app.timer.stop()
    started, quits = [], []
    monkeypatch.setattr(update, "restart", lambda info=None: started.append(info))
    monkeypatch.setattr(app, "quit", lambda force=False: quits.append(force))
    monkeypatch.setattr(update, "installed_version", lambda info=None: tray.__version__)
    app.check_installed_version()
    wait_for(qapp, lambda: not app._install_checking)
    assert not started                                               # same version: nothing
    monkeypatch.setattr(update, "installed_version", lambda info=None: "99.0")
    monkeypatch.setattr(tray.QtCore.QTimer, "singleShot", lambda ms, fn: fn())
    app.check_installed_version()
    wait_for(qapp, lambda: started)
    assert quits == [True] and manager.store.settings()["pending_update"] == "99.0"


def test_update_check_is_fresh_and_opens_the_window_once_per_version(qapp, manager, monkeypatch):
    from catflap import update, ui_update
    from catflap.update import InstallInfo, ReleaseInfo, UpdateStatus
    calls, opened, shown = [], [], []

    def fake_check(settings, force=False, **kw):
        calls.append(force)
        st = UpdateStatus(current="1.9", install=InstallInfo("rpm"))
        st.latest = ReleaseInfo(version="2.0", url="u", notes="", assets={})
        st.available = True
        return st
    monkeypatch.setattr(update, "check", fake_check)

    class FakeDialog:
        restart_requested = False

        def __init__(self, st, parent, settings):
            opened.append(st.latest.version)

        def exec(self):
            return 0
    monkeypatch.setattr(ui_update, "UpdateDialog", FakeDialog)
    app = tray.TrayApp(qapp, manager, adguard_cli=FakeAdGuard("missing"))
    app.timer.stop()
    monkeypatch.setattr(app.tray, "showMessage", lambda *a, **k: shown.append(a[1]))
    app.check_updates(interactive=False)                       # e.g. at start-up
    wait_for(qapp, lambda: opened)
    assert calls == [True] and opened == ["2.0"]               # asked GitHub, not the cache
    assert manager.store.settings()["update_offered"] == "2.0"
    app._periodic_update_check()                               # hours later: same version
    wait_for(qapp, lambda: shown)
    assert opened == ["2.0"] and "2.0" in shown[0] and calls == [True, True]


def test_wizard_ignores_next_while_working(qapp, manager, no_popups):
    """A second click on Next while a step is still working must not run it again."""
    import threading
    from catflap import ui_common
    w = ui_wizards.SiteWizard(manager)
    w.show()
    nxt = w.button(QtWidgets.QWizard.NextButton)
    release = threading.Event()
    calls, seen = [], {}

    def slow():
        calls.append(1)
        release.wait(5)
        return "ok"

    def click_again():
        seen["busy"] = ui_common.is_busy(w)
        seen["next_enabled"] = nxt.isEnabled()
        seen["validated"] = w.validateCurrentPage()        # what Next would do
        nxt.click()                                         # a real second click
        release.set()

    from PySide6 import QtCore
    QtCore.QTimer.singleShot(50, click_again)
    assert ui_common.run_blocking(w.currentPage(), "Working…", slow) == "ok"
    assert calls == [1]
    assert seen == {"busy": True, "next_enabled": False, "validated": False}
    assert nxt.isEnabled() and not ui_common.is_busy(w)    # back to normal afterwards


def test_unifi_server_help_suggests_a_free_subnet(qapp, manager):
    from catflap.model import Network
    html = ui_wizards.unifi_server_help(manager, [Network("LAN", "10.250.1.0/24")])
    assert "Alternate Address for Clients" in html and "Manual" in html
    assert "10.250.2.1" in html                             # 10.250.1.x is the site's LAN


def test_file_page_warns_about_a_private_endpoint(qapp, manager, no_popups, unifi_conf, tmp_path,
                                                  monkeypatch):
    conf = tmp_path / "home.conf"
    conf.write_text(unifi_conf.read_text().replace("203.0.113.10:51820", "10.0.1.30:51821"))
    asked = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "exec", lambda self: asked.append(self.text()) or 0)
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "alta")
    fp = w.currentPage()
    fp.path.setText(str(conf))
    w.next()                                                # dialog "closed" without a choice
    assert asked and "10.0.1.30" in asked[0] and "UDP port 51821" in asked[0]
    fp.endpoint.setText("home.example.net")
    w.next()
    assert w.currentId() == ui_wizards.P_SITE_NETS and w.endpoint == "home.example.net"


def test_site_wizard_double_nat_asks_for_the_public_address(qapp, manager, no_popups, monkeypatch):
    """A UniFi gateway behind another router (e.g. a UDM Pro behind a UCG Fiber) reports a
    private WAN address; the site must be set up with the front router's public address."""
    from catflap.model import WanInfo
    from conftest import FakeDriver
    monkeypatch.setattr(FakeDriver, "get_wan_info", lambda self, site: WanInfo(wan_ip="10.0.1.30"))
    w = ui_wizards.SiteWizard(manager)
    w.gateway = "home-gw"
    w.setStartId(ui_wizards.P_SITE)
    w.restart()
    w.show()
    w.next()
    server = w.currentPage()
    wait_for(qapp, lambda: server.ok)
    assert not server.public_row.isHidden()
    assert "10.0.1.30" in server.text.toPlainText()
    server.public.setText("home.example.net")
    w.next()
    w.next()
    w.next()
    assert w.currentId() == ui_wizards.P_DONE, no_popups
    assert w.result.profile.endpoint_host == "home.example.net"


def test_friendly_timeout_blames_the_router_only_when_one_is_involved():
    from catflap.ui_common import friendly_error
    assert "router" not in friendly_error(TimeoutError()).lower()
    assert "router at 10.0.0.1" in friendly_error(TimeoutError(), "10.0.0.1")


def test_second_copy_shows_the_first_one_and_exits(qapp, manager, tmp_path, monkeypatch):
    """Starting CatFlap while it runs must not add a second tray icon."""
    name = str(tmp_path / "tray.sock")
    first = tray.TrayApp(qapp, manager)
    shown = []
    monkeypatch.setattr(first, "show_window", lambda: shown.append(1))
    assert tray.claim_single_instance(first, name)

    def in_other_process(expr):
        # Like a real second start: another process (a QLocalSocket in a plain thread
        # of this one doesn't reliably get its reply).
        import subprocess
        import sys
        code = ("import os; os.environ['QT_QPA_PLATFORM']='offscreen'; from catflap import tray; "
                f"name={name!r}; print(repr({expr}))")
        p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        wait_for(qapp, lambda: p.poll() is not None, timeout=20)
        return eval(p.stdout.read().strip())  # noqa: S307 - our own repr()

    def ask(msg):
        return in_other_process(f"tray.ask_running_instance(name, {msg!r})")

    assert ask(b"show") == b"ok " + tray.__version__.encode()
    wait_for(qapp, lambda: shown)

    # Another copy can't claim it while the first runs.
    second = tray.TrayApp(qapp, manager)
    assert tray.is_running_reply(in_other_process("tray.wait_for_other_copy(name, b'show', 0)"))
    assert len(shown) == 2

    # While the first is quitting it still answers, "quitting", so a restart waits for
    # the process to really end (Flatpak: both are PID 2 and share a tray-icon name).
    monkeypatch.setattr(first.qapp, "quit", lambda: None)
    first.quit()
    assert ask(b"ping-restart") == tray.QUITTING
    assert ask(b"show") == tray.QUITTING and len(shown) == 2     # no window from a quitting copy
    first.instance_server.close()                                # the process ends
    assert tray.ask_running_instance(name, b"ping", timeout_ms=200) is tray.NO_INSTANCE
    assert tray.claim_single_instance(second, name) is True
    second.instance_server.close()


class _Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_wait_for_other_copy(monkeypatch):
    clock = _Clock()

    def run(replies, msg=b"show", wait=10):
        it = iter(replies)
        monkeypatch.setattr(tray, "ask_running_instance", lambda name, m: next(it))
        clock.t = 0.0
        return tray.wait_for_other_copy("x", msg, wait, sleep=clock.sleep, clock=clock)

    ok = b"ok 2.6"
    assert run([None]) is None                                    # nothing running: start
    assert run([ok]) == ok                                        # running: it shows its window
    assert run([b"ok"]) == b"ok"                                  # ...an older one (2.2-2.5) too
    assert run([tray.QUITTING] * 3 + [None]) is None              # quitting: wait, then start
    assert run([tray.QUITTING] * 3 + [ok]) == ok                  # ...someone else won the race
    assert run([tray.QUITTING] * 100) is None and clock.t >= 10   # hung: start after the wait
    # An update restart waits for the old copy even while it still says "ok".
    assert run([ok, tray.QUITTING, None], b"ping-restart", 15) is None
    assert run([ok] * 100, b"ping-restart", 15) == ok             # a healthy copy stays alone


def test_explains_when_an_older_copy_is_in_the_way(monkeypatch):
    monkeypatch.setattr(tray, "__version__", "2.6")
    monkeypatch.setenv("FLATPAK_ID", "io.github.samschultzponsys.CatFlap")
    assert tray.other_copy_text(b"ok 2.6") is None                # same version: it shows itself
    assert tray.other_copy_text(b"ok 2.7") is None                # newer: same
    text = tray.other_copy_text(b"ok 2.5")
    assert "CatFlap 2.5 is still running" in text and "flatpak kill io.github.samschultzponsys.CatFlap" in text
    assert "An older CatFlap is still running" in tray.other_copy_text(b"ok")   # 2.2-2.5 don't say
    assert tray.reply_version(b"ok 2.6") == "2.6" and tray.reply_version(b"ok") is None

def test_tray_check_for_updates_says_when_it_fails(qapp, manager, no_popups):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app._update_checked(None, OSError("network is unreachable"), interactive=True)
    assert no_popups and no_popups[-1][0] == "warning" and "Couldn't check for updates" in no_popups[-1][1]
    shown = len(no_popups)
    app._update_checked(None, OSError("x"), interactive=False)   # background checks stay quiet
    assert len(no_popups) == shown


def test_keep_sites_in_system_vpn_list_setting(qapp, manager, backend):
    backend.os_vpn_list = True
    manager.provision("home-gw", "home", ["LAN"], device="d")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    act = app.window.a_keep_entries
    assert act.isChecked()                                  # on by default: keep them
    act.setChecked(False)
    wait_for(qapp, lambda: "home" not in backend.installed)
    assert manager.keeps_os_entries() is False
    act.setChecked(True)
    wait_for(qapp, lambda: "home" in backend.installed)


def test_no_system_vpn_list_setting_on_windows_style_backend(qapp, manager):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    assert not hasattr(app.window, "a_keep_entries")


@linux_only
def test_adguard_is_a_card_and_a_row(qapp, manager):
    from catflap.ui_views import ADGUARD
    ag = FakeAdGuard("on")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    wait_for(qapp, lambda: app.ag_state == "on")
    app.show_window()
    w = app.window
    w.set_mode("basic", save=False)
    card = w.basic.ag_card
    assert not card.isHidden() and card.button.text() == "Turn off" and not card.pause.isHidden()
    card.button.click()                                   # same as the tray line
    wait_for(qapp, lambda: app.ag_state == "off" and not app.ag_busy)
    assert card.button.text() == "Turn on" and card.pause.isHidden()
    w.set_mode("advanced", save=False)
    rows = [w.advanced.sites.item(r, 1).data(__import__("PySide6.QtCore", fromlist=["Qt"]).Qt.UserRole)
            for r in range(w.advanced.sites.rowCount())]
    assert ADGUARD in rows
    menu = tray.QtWidgets.QMenu()
    app.fill_adguard_menu(menu)                           # the one shared menu
    labels = _labels(menu)
    for want in ("Turn on AdGuard", "Pause for 5 minutes", "Update AdGuard and its filters",
                 "Keep AdGuard on (start it again if it stops)",
                 "Check HTTPS filtering…", "Show filter lists",
                 "Show AdGuard's shield on the tray icon"):
        assert want in labels
    assert w.ag_menu.menuAction().isVisible()
    w.hide()


def test_kill_switch_blocked_line_and_unblock(qapp, manager, backend, tmp_path, monkeypatch):
    from catflap import vpn
    from test_vpn import PROTON_CONF, write
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    tries = []
    monkeypatch.setattr(tray, "run_bg", lambda fn, cb: tries.append(fn))
    app.profiles = manager.store.profiles()
    app.status = manager.status()
    app._kill_switch_polled("proton")
    app._render()
    labels = [a.text() for a in app.menu.actions()]
    assert "Internet blocked: Proton VPN dropped  (Unblock)" in labels
    assert app.errors["proton"].endswith(vpn.KILL_SWITCH_NOTE) and "proton" in app.busy
    assert len(tries) == 1                          # one reconnect attempt...
    app.busy.discard("proton")
    app._kill_switch_polled("proton")
    assert len(tries) == 1                          # ...then it waits before the next
    app.show_window()
    card = app.window.basic.cards[0]
    assert "Unblock internet" in card.status.text()
    app._kill_switch_polled(None)
    assert "proton" not in app.errors


def test_auto_vpn_connects_on_untrusted_wifi(qapp, manager, backend, tmp_path, monkeypatch):
    from catflap import autovpn
    from test_vpn import PROTON_CONF, write
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    jobs = []
    monkeypatch.setattr(tray, "run_bg", lambda fn, cb: jobs.append((fn, cb)))
    app.settings.update({autovpn.SETTING: True, autovpn.PROFILE: "proton",
                         autovpn.TRUSTED: ["Home"]})
    app.profiles = manager.store.profiles()
    app.status = manager.status()
    app._auto_vpn("Home")
    assert not jobs
    app._auto_vpn("Cafe")
    assert "proton" in app.busy and len(jobs) == 1
    fn, cb = jobs.pop()
    cb(fn(), None)
    assert app.auto_state.auto_connected and "proton" in backend.active
    app.status = manager.status()
    app._auto_vpn("Home")
    fn, cb = jobs.pop()
    cb(fn(), None)
    assert "proton" not in backend.active


def test_servers_dialog_and_card_link(qapp, manager, backend, tmp_path, monkeypatch):
    from catflap.ui_vpn import ServersDialog
    from test_vpn import PROTON_CONF, write
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    host = manager.store.profile("proton").endpoint_host
    manager.add_server("proton", write(tmp_path, "CH-2.conf", PROTON_CONF.replace(host, "203.0.113.77")))
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.profiles = manager.store.profiles()
    app.status = manager.status()
    app.show_window()
    assert f"Server: {host} ▾" in app.window.basic.cards[0].status.text()
    import catflap.ui_common as uc
    monkeypatch.setattr(uc, "run_blocking", lambda parent, text, fn: fn())
    monkeypatch.setattr(manager, "latency", lambda h: 12.0)
    dlg = ServersDialog(app.window, app, "proton")
    assert dlg.table.rowCount() == 2 and dlg.table.item(0, 3).text() == "● in use"
    dlg.measure()
    assert dlg.table.item(1, 2).text() == "12 ms"
    dlg.table.selectRow(1)
    dlg.use()
    assert manager.store.profile("proton").endpoint_host == "203.0.113.77"
    assert dlg.table.item(1, 3).text() == "● in use"
    dlg.fastest.setChecked(True)
    assert manager.store.profile("proton").pick_fastest


def _status(method, installation=""):
    from catflap import update
    info = update.InstallInfo(method, "", True, installation=installation)
    rel = update.ReleaseInfo("99.0", "https://x", {})
    return update.UpdateStatus("3.6", info, rel, True)


def test_auto_update_installs_silently_and_restarts(qapp, manager, monkeypatch):
    from catflap import update
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    monkeypatch.setattr(tray, "run_bg", lambda fn, cb: cb(fn(), None))
    monkeypatch.setattr(update, "apply_update",
                        lambda st: update.UpdateResult(True, "ok", restart=True))
    restarted = []
    monkeypatch.setattr(app, "restart_app", lambda info=None: restarted.append(info))
    monkeypatch.setattr(tray.QtCore.QTimer, "singleShot", staticmethod(lambda ms, fn: fn()))
    app._update_checked(_status("pipx"), None, interactive=False)
    assert restarted and app.settings["pending_update"] == "99.0"


def test_auto_update_rpm_opens_window(qapp, manager, monkeypatch):
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    monkeypatch.setattr(tray, "run_bg", lambda fn, cb: cb(fn(), None))
    opened = []
    import catflap.ui_update as uu
    monkeypatch.setattr(uu.UpdateDialog, "exec", lambda self: opened.append(1) or 0)
    app._update_checked(_status("rpm"), None, interactive=False)
    assert opened                                   # needs a password: the window opens


def test_auto_update_off_respected(qapp, manager, monkeypatch):
    from catflap import update
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.settings[update.AUTO_SETTING] = False
    monkeypatch.setattr(tray, "run_bg", lambda fn, cb: cb(fn(), None))
    monkeypatch.setattr(update, "apply_update", lambda st: (_ for _ in ()).throw(AssertionError))
    import catflap.ui_update as uu
    monkeypatch.setattr(uu.UpdateDialog, "exec", lambda self: 0)
    app._update_checked(_status("pipx"), None, interactive=False)


def test_cleanup_dialog_removes_ticked(qapp, manager, monkeypatch):
    from catflap import installs
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    a = installs.Install("flatpak-system", "2.4", remove=["x"], admin=True)
    b = installs.Install("pipx", "2.0", remove=["y"])
    removed = []
    monkeypatch.setattr(installs, "remove", lambda inst, run: removed.append(inst.kind) or (True, ""))
    monkeypatch.setattr(tray, "run_blocking", lambda parent, text, fn: fn())
    monkeypatch.setattr(QtWidgets.QMessageBox, "information", lambda *a, **k: None)
    import catflap.ui_update as uu

    def fake_exec(self):
        self.boxes[1][0].setChecked(False)         # keep pipx
        return 1
    monkeypatch.setattr(uu.CleanupDialog, "exec", fake_exec)
    app._installs_found(([], lambda c: None, [a, b], False), manual=False)
    assert removed == ["flatpak-system"]
    assert app.settings["installs_kept"] == ["pipx 2.0"]
    # Next automatic look leaves the kept one alone.
    monkeypatch.setattr(uu.CleanupDialog, "exec", lambda self: (_ for _ in ()).throw(AssertionError))
    app._installs_found(([], lambda c: None, [b], False), manual=False)


def test_dead_tunnel_warns_and_reconnects(qapp, manager, backend, monkeypatch):
    from catflap.platform.base import TunnelStatus
    manager.provision("home-gw", "home", ["LAN"], device="d", label="Home")
    app = tray.TrayApp(qapp, manager)
    app.timer.stop()
    app.set_setting("auto_reconnect", False)
    msgs = []
    monkeypatch.setattr(app.tray, "showMessage", lambda *a, **k: msgs.append(a))
    clock = [1000.0]
    monkeypatch.setattr(tray.time, "time", lambda: clock[0])
    monkeypatch.setattr(tray.health.time, "time", lambda: clock[0])
    profiles = manager.store.profiles()
    app._polled((profiles, {"home": TunnelStatus(True, 100, 100)}, None, None), None)
    clock[0] += 200
    app._polled((profiles, {"home": TunnelStatus(True, 100, 900)}, None, None), None)
    assert app.stale == {"home"} and "stopped answering" in msgs[-1][0]
    labels = [a.text() for a in app.menu.actions()]
    assert "Home: ⚠ Not answering  (Connect)" in labels or any("Not answering" in t for t in labels)
    assert any(t.strip() == "Reconnect Home" for t in labels)
    asked = []
    monkeypatch.setattr(app, "reconnect", lambda n: asked.append(n))
    app._message_clicked()
    assert asked == ["home"]
    # With automatic reconnect on, it reconnects by itself (once per 10 minutes).
    app.stale = set()
    app.health.forget("home")
    app.set_setting("auto_reconnect", True)
    app._polled((profiles, {"home": TunnelStatus(True, 100, 100)}, None, None), None)
    clock[0] += 200
    app._polled((profiles, {"home": TunnelStatus(True, 100, 900)}, None, None), None)
    wait_for(qapp, lambda: asked == ["home", "home"])


@linux_only
def test_tray_watchdog_installs_the_boot_service_when_missing(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("off")
    ag.fail_start = adguard.NeedsTerminal(["adguard-cli", "start"], "sudo: a password is required")
    monkeypatch.setattr(adguard, "service_installed", lambda host: False)
    installed = []
    monkeypatch.setattr(adguard, "install_service", lambda a: installed.append(1) or
                        "AdGuard now starts with the computer and is running")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    shown = []
    monkeypatch.setattr(app.tray, "showMessage", lambda *a, **k: shown.append((a[0], a[1])))
    app.settings[adguard.FILTERS_AT_KEY] = time.time()
    app.settings[adguard.WANTED_KEY] = "on"             # it was on before this boot
    wait_for(qapp, lambda: not app._ag_polling)
    wait_for(qapp, lambda: shown)
    title, text = shown[0]
    assert title == "AdGuard isn't running" and "password" in text and "boot service" in text
    wait_for(qapp, lambda: installed and not app.ag_busy, timeout=10)
    assert app.settings[adguard.SERVICE_OFFERED_KEY] is True


@linux_only
def test_tray_prompt_has_a_working_button_and_a_menu_line(qapp, manager, monkeypatch):
    from catflap import adguard, notify
    ag = FakeAdGuard("off")
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    app.settings[adguard.KEEP_ON_KEY] = False
    wait_for(qapp, lambda: app.ag_state == "off")
    clicks = []
    monkeypatch.setattr(notify, "send", lambda t, b, button, on_click, **k: clicks.append(on_click) or True)
    done = []
    app._prompt("AdGuard isn't running", "why", "Start AdGuard in a terminal…", lambda: done.append(1))
    app._render()
    assert any("⚠ Start AdGuard in a terminal…" in t for t in _labels(app.menu))
    import threading
    threading.Thread(target=clicks[0]).start()         # the D-Bus button, from its thread
    wait_for(qapp, lambda: done)
    assert app._ag_pending is None
    monkeypatch.setattr(notify, "send", lambda *a, **k: False)   # no D-Bus: Qt's click
    app._prompt("t", "b", "Go…", lambda: done.append(2))
    app._message_clicked()
    assert done == [1, 2]


@linux_only
def test_tray_makes_a_certificate_when_adguard_has_none(qapp, manager, monkeypatch):
    from catflap import adguard
    ag = FakeAdGuard("off")
    said = ("Failed to start the AdGuard proxy server: No certificate\n"
            "You can generate a certificate by running `/usr/local/bin/adguard-cli cert`")
    monkeypatch.setattr(adguard, "try_start", lambda a, *x, **k: adguard.StartTry(False, said, needs_cert=True))
    monkeypatch.setattr(adguard, "service_installed", lambda host: True)
    made = []

    def make_cert(a):
        made.append(1)
        a.state = "on"
        return "AdGuard has a new certificate and is running. Added it to Google Chrome: restart those browsers."
    monkeypatch.setattr(adguard, "make_cert", make_cert)
    app = tray.TrayApp(qapp, manager, adguard_cli=ag)
    app.timer.stop()
    shown = []
    monkeypatch.setattr(app.tray, "showMessage", lambda *a, **k: shown.append(a[1]))
    app.settings[adguard.FILTERS_AT_KEY] = time.time()
    app.settings[adguard.WANTED_KEY] = "on"
    wait_for(qapp, lambda: made and not app.ag_busy)
    assert any("certificate" in m and "password" in m for m in shown)
    assert any("Added it to Google Chrome" in m for m in shown)
    assert app._ag_restart_failures == 0


def test_unifi_server_help_sets_subnet_before_client(manager):
    html = ui_wizards.unifi_server_help(manager)
    assert html.index("IPv4 Gateway/Subnet") < html.index("<b>Add Client:") < html.index("download")
    assert "before Save" not in html + ui_wizards.FILE_HELP["unifi"]
    assert "only be changed when no" in html                # what to do when it's locked


def test_paste_button_leaves_out_stray_spaces(qapp, manager):
    w = ui_wizards.SiteWizard(manager)
    w.show()
    pick(w, "unifi")
    access = w.currentPage()
    QtWidgets.QApplication.clipboard().setText("  KEY123 \n")
    next(b for b in access.key_box.findChildren(QtWidgets.QPushButton) if b.text() == "Paste").click()
    assert access.key.text() == "KEY123" and access.isComplete()
