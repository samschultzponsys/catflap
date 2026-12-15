"""Auto-connect a VPN service on untrusted Wi-Fi (3.4)."""

import os

import pytest

from catflap import autovpn
from catflap.autovpn import CONNECT, DISCONNECT, State, decide, user_toggled
from catflap.platform.networkmanager import parse_nmcli_wifi
from catflap.platform.windows import parse_netsh_wifi

ON = {autovpn.SETTING: True, autovpn.PROFILE: "proton", autovpn.TRUSTED: ["Home"]}


def test_off_by_default_does_nothing():
    assert decide({}, "Cafe", False, State()) is None
    assert decide({autovpn.SETTING: True}, "Cafe", False, State()) is None   # no VPN chosen


def test_untrusted_connects_trusted_disconnects_only_if_auto():
    st = State()
    assert decide(ON, "Cafe", False, st) == CONNECT
    st.auto_connected = True
    assert decide(ON, "Cafe", True, st) is None
    assert decide(ON, "Home", True, st) == DISCONNECT
    st2 = State()
    assert decide(ON, "Home", True, st2) is None        # you connected it: left alone
    assert decide(ON, None, True, st) == DISCONNECT     # a cable counts as trusted


def test_manual_disconnect_is_respected_until_network_changes():
    st = State()
    decide(ON, "Cafe", False, st)
    user_toggled(st, connected=False)
    assert decide(ON, "Cafe", False, st) is None
    assert decide(ON, "Airport", False, st) == CONNECT


def test_manual_connect_is_never_auto_disconnected():
    st = State()
    decide(ON, "Cafe", False, st)
    st.auto_connected = True
    user_toggled(st, connected=True)
    assert decide(ON, "Home", True, st) is None


def test_parse_nmcli_wifi():
    assert parse_nmcli_wifi("no:Other\nyes:My\\:Net\n") == "My:Net"
    assert parse_nmcli_wifi("no:Other\n") is None
    assert parse_nmcli_wifi("") is None


def test_parse_netsh_wifi():
    out = ("    Name                   : Wi-Fi\n    Status                 : Verbunden\n"
           "    SSID                   : Café: 5G\n    BSSID                  : aa:bb:cc:dd:ee:ff\n")
    assert parse_netsh_wifi(out) == "Café: 5G"
    assert parse_netsh_wifi("    Name : Wi-Fi\n    State : disconnected\n") is None


def test_dialog_saves(monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    from catflap.ui_vpn import AutoVpnDialog
    settings = {autovpn.TRUSTED: ["Home"]}
    dlg = AutoVpnDialog(None, settings, {"proton": "Proton VPN"}, "Office")
    dlg.enabled.setChecked(True)
    dlg.add_here.click()
    dlg.add_here.click()                                  # no duplicates
    dlg.save(settings)
    assert settings == {autovpn.SETTING: True, autovpn.PROFILE: "proton",
                        autovpn.TRUSTED: ["Home", "Office"]}
    empty = AutoVpnDialog(None, {}, {}, None)
    s2 = {}
    empty.save(s2)
    assert s2[autovpn.SETTING] is False
