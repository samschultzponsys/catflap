"""Add a phone or tablet: a client for another device, shown as a QR code (3.6)."""

import pytest

from catflap import qr, wgconf
from catflap.core import CatflapError


def test_provision_device_creates_client_and_keeps_nothing(manager):
    before = set(manager.store.profiles())
    text, msgs = manager.provision_device("home-gw", "Sam's phone", ["LAN"])
    cfg = wgconf.parse_text(text)
    assert cfg.allowed_ips == ["192.168.1.0/24", "10.250.1.1/32"]
    assert cfg.dns == ["10.250.1.1"] and cfg.endpoint_host == "home.example.net"
    assert set(manager.store.profiles()) == before            # nothing stored here
    from conftest import FakeDriver
    assert [c.name for c in FakeDriver.state["clients"]] == ["sam-s-phone"]
    assert any("sam-s-phone" in m for m in msgs)
    with pytest.raises(CatflapError, match="already has a client"):
        manager.provision_device("home-gw", "Sam's phone", ["LAN"])


def test_provision_device_all_traffic_no_dns(manager):
    text, _ = manager.provision_device("home-gw", "Tablet", all_traffic=True, use_site_dns=False)
    cfg = wgconf.parse_text(text)
    assert cfg.allowed_ips == ["0.0.0.0/0"] and cfg.dns == []
    with pytest.raises(CatflapError):
        manager.provision_device("home-gw", "Other", [])          # nothing to reach


def test_qr_png_and_terminal():
    pytest.importorskip("segno")
    assert qr.available()
    data = qr.png("[Interface]\nPrivateKey = x\n")
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert "█" in qr.terminal("hello") or "▀" in qr.terminal("hello")


def test_cli_device_add_saves_private_file(manager, tmp_path, capsys):
    import os
    from catflap import cli
    out = tmp_path / "phone.conf"
    assert cli.main(["device-add", "home-gw", "Phone", "--network", "LAN", "-o", str(out),
                     "--no-qr"], manager=manager) == 0
    assert out.read_text().startswith("[Interface]")
    if os.name != "nt":                                   # Windows has no Unix modes
        assert oct(os.stat(out).st_mode & 0o777) == "0o600"


def test_add_device_dialog(manager, monkeypatch):
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    pytest.importorskip("segno")
    import catflap.ui_common as uc
    monkeypatch.setattr(uc, "run_blocking", lambda parent, text, fn: fn())
    from catflap.ui_vpn import AddDeviceDialog
    dlg = AddDeviceDialog(None, manager)
    assert dlg.gateway.count() == 1 and dlg.site.count() == 1 and dlg.networks.count() == 2
    assert dlg.chosen() == ["LAN"]
    dlg.device.setText("Phone")
    dlg.make()
    assert dlg.stack.currentIndex() == 1 and not dlg.qr_label.pixmap().isNull()
    assert dlg.text.startswith("[Interface]")
