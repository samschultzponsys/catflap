"""Starting the tray app: a log file, and a visible message when start-up fails.

Started from a menu or at login, CatFlap has no terminal, so before this a crash
at start-up (like the Flatpak's missing QtNetwork in 2.2-2.6) left no trace at
all. :func:`tray` keeps a copy of everything CatFlap prints in a log file and,
if the tray app can't start, says so in a desktop notification (or a message
box on Windows) that points to the log.

This module imports nothing from Qt or the rest of CatFlap at the top, so it
still works when those are what's broken.
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
import traceback
from pathlib import Path

LOG_NAME = "catflap.log"
MAX_BYTES = 1_000_000            # the log is cut back to its last half when it gets bigger


def log_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "CatFlap" / "logs"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "catflap"


def log_path() -> Path:
    return log_dir() / LOG_NAME


def _trim(p: Path) -> None:
    try:
        if p.stat().st_size > MAX_BYTES:
            data = p.read_bytes()[-MAX_BYTES // 2:]
            cut = data.find(b"\n")
            p.write_bytes(data[cut + 1:] if cut >= 0 else data)
    except OSError:
        pass


class Tee:
    """Writes to the original stream (if any) and to the log file."""

    def __init__(self, stream, log):
        self.stream, self.log = stream, log

    def write(self, s: str) -> int:
        for f in (self.stream, self.log):
            if f is not None:
                try:
                    f.write(s)
                    f.flush()
                except (OSError, ValueError):
                    pass
        return len(s)

    def flush(self) -> None:
        for f in (self.stream, self.log):
            try:
                if f is not None:
                    f.flush()
            except (OSError, ValueError):
                pass

    def isatty(self) -> bool:
        return bool(self.stream is not None and getattr(self.stream, "isatty", lambda: False)())

    def fileno(self) -> int:
        if self.stream is None:
            raise OSError("no console")
        return self.stream.fileno()

    @property
    def encoding(self) -> str:
        return getattr(self.stream, "encoding", None) or "utf-8"


def start_log() -> Path | None:
    """Send stdout and stderr to the log file as well. Returns the log's path."""
    try:
        p = log_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        _trim(p)
        f = open(p, "a", encoding="utf-8", errors="replace", buffering=1)  # noqa: SIM115
    except OSError:
        return None
    from .version import __version__
    f.write(f"\n=== CatFlap {__version__} starting {dt.datetime.now().isoformat(timespec='seconds')}"
            f" (pid {os.getpid()}, {install_method()}) ===\n")
    sys.stdout = Tee(sys.stdout, f)
    sys.stderr = Tee(sys.stderr, f)
    return p


def install_method() -> str:
    if os.path.exists("/.flatpak-info"):
        return "flatpak"
    if getattr(sys, "frozen", False):
        return "windows-exe"
    return sys.platform


def read_log(lines: int = 200) -> str:
    try:
        text = log_path().read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


# ============================================================ telling the user
def failure_text(err: BaseException, log: Path | None) -> str:
    where = f"Details are in {log}" if log else "Run catflap-tray in a terminal to see why"
    return (f"CatFlap couldn't start: {type(err).__name__}: {err}\n\n{where}. "
            "Check for a newer CatFlap, or send that file with a bug report.")


def notify(title: str, body: str) -> bool:
    """Show a message without Qt (it may be the thing that's broken)."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, body, title, 0x10)   # MB_ICONERROR
            return True
        except Exception:  # noqa: BLE001
            return False
    try:                                  # freedesktop notification over D-Bus (works in the Flatpak)
        from jeepney import DBusAddress, new_method_call
        from jeepney.io.blocking import open_dbus_connection
        addr = DBusAddress("/org/freedesktop/Notifications", bus_name="org.freedesktop.Notifications",
                           interface="org.freedesktop.Notifications")
        msg = new_method_call(addr, "Notify", "susssasa{sv}i",
                              ("CatFlap", 0, "dialog-error", title, body, [], {}, 0))
        with open_dbus_connection(bus="SESSION") as conn:
            conn.send_and_get_reply(msg, timeout=5)
        return True
    except Exception:  # noqa: BLE001
        pass
    try:
        return subprocess.run(["notify-send", "-u", "critical", "-i", "dialog-error", title, body],
                              timeout=5, capture_output=True).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def tray(argv: list[str] | None = None) -> int:
    """The ``catflap-tray`` command."""
    log = start_log()
    try:
        from .tray import main
        return main(argv)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        return 130
    except BaseException as e:  # noqa: BLE001
        traceback.print_exc()
        text = failure_text(e, log)
        print(f"catflap: {text}", file=sys.stderr)
        notify("CatFlap couldn't start", text)
        return 1


if __name__ == "__main__":
    sys.exit(tray())
