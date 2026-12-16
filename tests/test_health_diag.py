"""Dead-tunnel detection, diagnostics redaction and the start-up log."""

from __future__ import annotations

import sys

from catflap import health, launch
from catflap.platform.base import TunnelStatus


def st(rx, tx, hs=None, active=True):
    return TunnelStatus(active=active, rx_bytes=rx, tx_bytes=tx, last_handshake=hs)


def test_healthy_tunnel_is_never_stale():
    w = health.Watch()
    for t in range(0, 1200, 5):
        assert not w.update("a", st(1000 + (t // 120) * 92, 2000 + t * 10), now=t)


def test_router_stops_answering():
    w = health.Watch()
    assert not w.update("a", st(1000, 2000), now=0)
    assert not w.update("a", st(1000, 2500), now=100)
    assert w.update("a", st(1000, 3000), now=200)
    assert not w.update("a", st(1092, 3100), now=210)    # it answered again
    w.forget("a")
    assert not w.update("a", st(1092, 9000), now=500)    # starts afresh


def test_idle_tunnel_without_keepalive_isnt_stale():
    w = health.Watch()
    w.update("a", st(1000, 2000), now=0)
    assert not w.update("a", st(1000, 3000), now=1000, keepalive=0)
    w2 = health.Watch()                     # nothing sent either: nothing proven
    w2.update("a", st(1000, 2000), now=0)
    assert not w2.update("a", st(1000, 2000), now=1000)


def test_handshake_time_when_known():
    w = health.Watch()
    w.update("a", st(5, 5, hs=900), now=1000)
    assert not w.update("a", st(5, 9, hs=900), now=1050)
    assert w.update("a", st(5, 9, hs=900), now=1300)
    assert not w.update("a", st(5, 9, hs=900, active=False), now=1400)


def test_start_log_and_failure_text(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    out, err = sys.stdout, sys.stderr
    try:
        p = launch.start_log()
        print("hello from the test", file=sys.stderr)
    finally:
        sys.stdout, sys.stderr = out, err
    assert p is not None and "hello from the test" in p.read_text()
    assert "hello from the test" in launch.read_log()
    t = launch.failure_text(ImportError("cannot import name 'QtNetwork'"), p)
    assert "QtNetwork" in t and str(p) in t


def test_tray_failure_is_reported(tmp_path, monkeypatch):
    import builtins
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    told = []
    monkeypatch.setattr(launch, "notify", lambda t, b: told.append((t, b)) or True)
    real = builtins.__import__

    def imp(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "tray" and level == 1:
            raise ImportError("cannot import name 'QtNetwork' from 'PySide6'")
        return real(name, globals, locals, fromlist, level)
    out, err = sys.stdout, sys.stderr
    monkeypatch.setattr(builtins, "__import__", imp)
    try:
        assert launch.tray([]) == 1
    finally:
        sys.stdout, sys.stderr = out, err
    assert told and "QtNetwork" in told[0][1]
