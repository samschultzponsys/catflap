"""Find and remove old or duplicate CatFlap installs (setting "install_cleanup", on).

Seen in the wild, mostly with the Flatpak:

* CatFlap installed as a Flatpak twice, in the user and the system installation:
  two "CatFlap" entries in the app menu, and the older one keeps starting.
* A Flatpak next to an RPM, .deb, pip or pipx copy: same, plus two versions racing
  for the tray icon.
* The start-at-login entry pointing at a copy that's gone or isn't the one in use.
* Old Flatpak runtimes left behind after updates, and update files CatFlap
  downloaded earlier.

CatFlap only removes things you tick in the list (the one running is never
offered), except the last two kinds of leftovers, which are its own: a stale
start-at-login entry is pointed back at this copy, and old update downloads
are deleted.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable

from . import update
from . import version as _v

SETTING = "install_cleanup"
FLATPAK_ID = update.FLATPAK_ID

Run = Callable[[list[str]], "subprocess.CompletedProcess"]


@dataclass
class Install:
    kind: str                        # flatpak-user, flatpak-system, rpm, deb, pipx, pip
    version: str = ""
    where: str = ""
    remove: list[str] = field(default_factory=list)   # command that removes it
    admin: bool = False              # asks for the administrator password

    @property
    def label(self) -> str:
        names = {"flatpak-user": "Flatpak (your user)", "flatpak-system": "Flatpak (system-wide)",
                 "rpm": "RPM package", "deb": ".deb package", "pipx": "pipx", "pip": "pip"}
        v = f" {self.version}" if self.version else ""
        return f"CatFlap{v}: {names.get(self.kind, self.kind)}" + (f" ({self.where})" if self.where else "")


def current_kind(info: update.InstallInfo | None = None) -> str:
    info = info or update.detect_install()
    if info.method == "flatpak":
        return f"flatpak-{info.installation or 'user'}"
    return info.method


def in_flatpak() -> bool:
    return os.path.exists("/.flatpak-info")


def host_runner(run: Run | None = None) -> Run | None:
    """How to run commands on the computer itself: directly, or (in the Flatpak) through
    flatpak-spawn --host, which needs the one-time permission. None: not possible."""
    def default(cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    run = run or default
    if not in_flatpak():
        return run
    if not update.host_commands_allowed(lambda c: run(c).returncode):
        return None
    return lambda cmd: run(["flatpak-spawn", "--host"] + cmd)


def _out(run: Run, cmd: list[str]) -> str | None:
    try:
        r = run(cmd)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def find(run: Run, has: Callable[[str], bool] | None = None) -> list[Install]:
    """Every CatFlap install on this computer (``run`` runs on the host)."""
    has = has or (lambda tool: _out(run, ["sh", "-c", f"command -v {tool}"]) is not None)
    found: list[Install] = []
    if has("flatpak"):
        out = _out(run, ["flatpak", "list", "--app", "--columns=application,version,installation"]) or ""
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0] == FLATPAK_ID:
                inst = parts[2].strip() or "user"
                where = "user" if inst == "user" else "system"
                found.append(Install(f"flatpak-{where}", parts[1].strip(), "",
                                     ["flatpak", "uninstall", f"--{where}", "-y",
                                      "--noninteractive", FLATPAK_ID], admin=where == "system"))
    if has("rpm"):
        v = _out(run, ["rpm", "-q", "--qf", "%{VERSION}", "catflap"])
        if v and "not installed" not in v:
            found.append(Install("rpm", v.strip(), "", ["pkexec", "dnf", "remove", "-y", "catflap"],
                                 admin=True))
    if has("dpkg-query"):
        v = _out(run, ["dpkg-query", "-W", "-f=${Version}", "catflap"])
        if v:
            found.append(Install("deb", v.strip(), "", ["pkexec", "apt-get", "remove", "-y",
                                                        "catflap"], admin=True))
    if has("pipx"):
        out = _out(run, ["pipx", "list", "--short"]) or ""
        for line in out.splitlines():
            name, _, v = line.strip().partition(" ")
            if name == "catflap":
                found.append(Install("pipx", v.strip(), "", ["pipx", "uninstall", "catflap"]))
    if has("python3"):
        out = _out(run, ["python3", "-m", "pip", "show", "catflap"]) or ""
        meta = dict(line.split(": ", 1) for line in out.splitlines() if ": " in line)
        loc = meta.get("Location", "")
        # pipx venvs and the RPM/.deb copies show up here too; those are listed above.
        if (meta.get("Version") and "pipx" not in loc and "Editable project location" not in meta
                and not loc.startswith(("/usr/lib", "/usr/share"))):
            system = not loc.startswith(os.path.expanduser("~")) and "/home/" not in loc
            # (newer pip refuses to touch "externally managed" Pythons without this)
            cmd = ["env", "PIP_BREAK_SYSTEM_PACKAGES=1", "python3", "-m", "pip", "uninstall",
                   "-y", "catflap"]
            found.append(Install("pip", meta["Version"], loc,
                                 (["pkexec"] + cmd) if system else cmd, admin=system))
    return found


def others(found: list[Install], current: str) -> list[Install]:
    """Everything except the copy that's running (a source checkout counts as pip)."""
    cur = "pip" if current == "source" else current
    return [i for i in found if i.kind != cur]


def newest_first(found: list[Install]) -> list[Install]:
    def key(i: Install):
        try:
            return _v.parse(re.match(r"\d+\.\d+", i.version).group(0))
        except (AttributeError, ValueError):
            return (0, 0)
    return sorted(found, key=key, reverse=True)


def remove(inst: Install, run: Run) -> tuple[bool, str]:
    try:
        r = run(inst.remove)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    if r.returncode == 0:
        return True, ""
    return False, ((r.stderr or r.stdout or "").strip().splitlines() or [f"exit {r.returncode}"])[-1]


def remove_unused_runtimes(run: Run) -> tuple[bool, str]:
    """Flatpak runtimes no installed app uses any more (old ones pile up after updates)."""
    try:
        r = run(["flatpak", "uninstall", "--unused", "--user", "-y", "--noninteractive"])
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    return r.returncode == 0, (r.stdout or r.stderr or "").strip()


def fix_autostart() -> bool:
    """Start-at-login is on but points at another copy (or one that's gone): point it at
    this one. Returns True if it was changed."""
    from . import autostart
    if sys.platform == "win32" or not autostart.is_enabled():
        return False
    try:
        text = autostart._autostart_file().read_text(encoding="utf-8")
    except OSError:
        return False
    want = f"Exec={autostart._exec_cmd()} tray --minimized"
    if want in text.splitlines():
        return False
    exec_line = next((ln for ln in text.splitlines() if ln.startswith("Exec=")), "")
    prog = exec_line[5:].split(" ")[0]
    if prog == "flatpak" and in_flatpak():
        return False                 # another copy's flatpak run line we can't judge
    autostart.set_enabled(True)
    return True


def tidy_own_leftovers() -> list[str]:
    """The automatic part: old update downloads and a stale start-at-login entry."""
    done = []
    gone = update.remove_old_downloads(_v.__version__)
    if gone:
        done.append(f"removed {len(gone)} old update download(s)")
    try:
        if fix_autostart():
            done.append("pointed start-at-login at this copy")
    except OSError:
        pass
    return done


def tools_present(tool: str) -> bool:
    return shutil.which(tool) is not None
