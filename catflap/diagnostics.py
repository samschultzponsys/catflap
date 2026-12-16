"""'Copy diagnostics': what to paste into a bug report, with secrets taken out.

Includes CatFlap's version and how it was installed, the system, the VPN
backend, each site's state (no keys, no router addresses), AdGuard's state and
the end of the log file. Keys, passwords, API tokens and the routers' public
addresses are removed before anything is shown or copied.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import sys
import time
from typing import Any

from . import launch
from .version import __version__

# WireGuard keys (44 base64 chars ending '='), long tokens, password-ish key=value pairs.
_WG_KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])")
_TOKEN = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{32,}(?![A-Za-z0-9_\-])")
_SECRET_KV = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|private[_-]?key|"
                        r"preshared[_-]?key|authorization|x-api-key)(\s*[:=]\s*|\s+)(\S+)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def _hide_public_ip(m: re.Match) -> str:
    try:
        ip = ipaddress.ip_address(m.group(1))
    except ValueError:
        return m.group(0)
    return "<public-ip>" if ip.is_global else m.group(0)


def redact(text: str, extra: list[str] | None = None) -> str:
    """Remove keys, tokens and public addresses (and any of ``extra``, e.g. router hostnames)."""
    for s in sorted({e for e in (extra or []) if e and len(e) > 3}, key=len, reverse=True):
        text = text.replace(s, "<router>")
    text = _SECRET_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}<hidden>", text)
    text = _WG_KEY.sub("<key>", text)
    text = _TOKEN.sub("<token>", text)
    return _IPV4.sub(_hide_public_ip, text)


def _qt() -> str:
    try:
        import PySide6
        from PySide6 import QtCore
        return f"PySide6 {PySide6.__version__}, Qt {QtCore.qVersion()}"
    except Exception as e:  # noqa: BLE001
        return f"PySide6 not available ({type(e).__name__}: {e})"


def collect(manager=None, status: dict[str, Any] | None = None, adguard_state: str | None = None,
            errors: dict[str, str] | None = None, stale: set[str] | None = None,
            log_lines: int = 120) -> str:
    """The diagnostics text (already redacted)."""
    lines = [f"CatFlap {__version__} ({launch.install_method()})",
             f"System: {platform.system()} {platform.release()} · {platform.platform(terse=True)}"
             f" · Python {platform.python_version()} · {_qt()}",
             f"Time: {time.strftime('%Y-%m-%d %H:%M:%S %z')}"]
    if sys.platform.startswith("linux"):
        try:
            with open("/etc/os-release", encoding="utf-8") as f:
                rel = dict(line.rstrip().split("=", 1) for line in f if "=" in line)
            lines.append("Distribution: " + rel.get("PRETTY_NAME", "?").strip('"'))
        except OSError:
            pass
    hosts: list[str] = []
    if manager is not None:
        try:
            b = manager.backend
            lines.append(f"VPN backend: {type(b).__name__}"
                         + (f" · keeps sites in system list: {manager.keeps_os_entries()}"
                            if getattr(b, "os_vpn_list", False) else ""))
        except Exception as e:  # noqa: BLE001
            lines.append(f"VPN backend: unavailable ({e})")
        try:
            gws = manager.store.gateways()
            lines.append(f"Gateways: {len(gws)}")
            for name, gw in gws.items():
                url = gw.get("url") or ""
                m = re.match(r"\w+://([^/:]+)", url)
                if m:
                    hosts.append(m.group(1))
                lines.append(f"  - {name}: {gw.get('vendor', '?')}")
            profiles = manager.store.profiles()
            lines.append(f"Sites: {len(profiles)}")
            for n, p in sorted(profiles.items()):
                hosts.append(p.endpoint_host)
                st = (status or {}).get(n)
                state = ("connected" if st and st.active else "not connected") if st else "unknown"
                if stale and n in stale:
                    state += ", NOT ANSWERING"
                if st and st.active:
                    state += f", rx {st.rx_bytes} tx {st.tx_bytes}"
                    if st.last_handshake:
                        state += f", handshake {int(time.time() - st.last_handshake)} s ago"
                err = (errors or {}).get(n)
                lines.append(f"  - {n}: {p.vendor}, gateway {p.gateway or '(imported)'}, "
                             f"port {p.endpoint_port}, routes {', '.join(p.routes)}, "
                             f"keepalive {p.keepalive}, in system list: {bool(p.backend_id)}; {state}"
                             + (f"; last error: {err}" if err else ""))
        except Exception as e:  # noqa: BLE001
            lines.append(f"Sites: couldn't read ({e})")
    if adguard_state:
        lines.append(f"AdGuard: {adguard_state}")
    log = launch.read_log(log_lines)
    lines += ["", f"--- last {log_lines} lines of {launch.log_path()} ---", log or "(empty)"]
    return redact("\n".join(lines), hosts)
