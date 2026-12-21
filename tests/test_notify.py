"""Notifications with a working button (org.freedesktop.Notifications over D-Bus)."""

import sys
import threading
import types

import pytest

pytest.importorskip("jeepney")
from jeepney.low_level import HeaderFields, MessageType  # noqa: E402

from catflap import notify  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux desktops only")


class FakeConn:
    def __init__(self, signals):
        self.signals = list(signals)
        self.sent = []
        self.closed = False

    def send_and_get_reply(self, msg, timeout=None):
        self.sent.append(msg)
        body = (42,) if msg.header.fields.get(HeaderFields.member) == "Notify" else ()
        return types.SimpleNamespace(header=types.SimpleNamespace(
            message_type=MessageType.method_return, fields={}), body=body)

    def filter(self, rule):
        class Ctx:
            def __enter__(self_inner):
                return object()
        return Ctx()

    def recv_until_filtered(self, q, timeout=None):
        if not self.signals:
            raise TimeoutError
        member, nid = self.signals.pop(0)
        return types.SimpleNamespace(header=types.SimpleNamespace(fields={HeaderFields.member: member}),
                                     body=(nid, "go"))

    def close(self):
        self.closed = True


def run(signals):
    conn = FakeConn(signals)
    clicked = threading.Event()
    assert notify.send("t", "b", "Start", clicked.set, connect=lambda: conn)
    return conn, clicked


def test_button_runs_the_action():
    conn, clicked = run([("ActionInvoked", 7), ("ActionInvoked", 42)])   # 7: someone else's
    assert clicked.wait(2)
    notify_msg = next(m for m in conn.sent if m.header.fields.get(HeaderFields.member) == "Notify")
    assert notify_msg.body[5] == ["default", "Start", "go", "Start"]


def test_closed_without_click():
    conn, clicked = run([("NotificationClosed", 42)])
    assert not clicked.wait(0.5)


def test_no_bus_falls_back():
    def boom():
        raise OSError("no session bus")
    assert notify.send("t", "b", "x", lambda: None, connect=boom) is False
