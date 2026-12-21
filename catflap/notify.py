"""Desktop notifications with a button that really does something.

``QSystemTrayIcon.messageClicked`` often never fires on Linux (KDE and GNOME show the
message through org.freedesktop.Notifications and don't report clicks back to Qt,
least of all from a Flatpak). So a notification that asks for a click is sent over D-Bus
directly, with an action button, and a worker thread waits for ``ActionInvoked``.
"""

from __future__ import annotations

import sys
import threading
import time
from typing import Callable

BUS = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"
APP_ICON = "io.github.samschultzponsys.CatFlap"
WAIT_S = 3600            # stop listening after an hour (the server may never say "closed")


def _connect():
    from jeepney.io.blocking import open_dbus_connection
    return open_dbus_connection(bus="SESSION")


def send(title: str, body: str, button: str, on_click: Callable[[], None],
         icon: str = "dialog-warning", timeout_ms: int = 0,
         connect: Callable = _connect) -> bool:
    """Show a notification with a ``button``; ``on_click`` runs (on the worker thread) when
    it, or the notification itself, is clicked. False if notifications over D-Bus aren't
    available: show it some other way then."""
    if sys.platform == "win32":
        return False
    try:
        from jeepney import DBusAddress, MatchRule, message_bus, new_method_call
        from jeepney.io.blocking import Proxy
        conn = connect()
    except Exception:  # noqa: BLE001 - no jeepney, no session bus
        return False
    try:
        rule = MatchRule(type="signal", interface=BUS, path=PATH)
        Proxy(message_bus, conn).AddMatch(rule)
        q = conn.filter(rule).__enter__()
        addr = DBusAddress(PATH, bus_name=BUS, interface=BUS)
        msg = new_method_call(addr, "Notify", "susssasa{sv}i",
                              ("CatFlap", 0, icon or APP_ICON, title, body,
                               ["default", button, "go", button],
                               {"urgency": ("y", 2 if timeout_ms == 0 else 1)}, timeout_ms))
        nid = conn.send_and_get_reply(msg, timeout=5).body[0]
    except Exception as e:  # noqa: BLE001
        print(f"catflap: notification with a button failed: {e}", file=sys.stderr)
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
        return False

    def wait() -> None:
        end = time.monotonic() + WAIT_S
        try:
            while time.monotonic() < end:
                try:
                    sig = conn.recv_until_filtered(q, timeout=max(1.0, end - time.monotonic()))
                except TimeoutError:
                    break
                member = sig.header.fields.get(_member_field())
                if not sig.body or sig.body[0] != nid:
                    continue
                if member == "ActionInvoked":
                    on_click()
                    break
                if member == "NotificationClosed":
                    break
        except Exception as e:  # noqa: BLE001 - connection dropped: nothing to do
            print(f"catflap: stopped waiting for a notification click: {e}", file=sys.stderr)
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass

    threading.Thread(target=wait, name="catflap-notify", daemon=True).start()
    return True


def _member_field():
    from jeepney.low_level import HeaderFields
    return HeaderFields.member
