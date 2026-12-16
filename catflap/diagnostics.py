"""A plain-text report for asking for help (Help → Copy diagnostics, `catflap diagnostics`).

It holds what's needed to see why a connection doesn't work (versions, each
connection's settings and state, the computer's routing rules and routes, DNS)
and never a secret: keys and passwords live in the keyring and aren't read, and
anything in command output that looks like a WireGuard key is blanked anyway.
"""

from __future__ import annotations

import platform
import re
import shutil
import sys
from typing import Any, Callable

from .version import __version__

_KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(?![A-Za-z0-9+/=])")
_SECRETISH = re.compile(r"(?im)^(\s*[\w.-]*(?:private-key|preshared-key|password|secret|psk)"
                        r"[\w.-]*\s*[:=]\s*).+$")
SKIP_SETTINGS = ("last_update_result",)        # long and not useful


def redact(text: str) -> str:
    """Blank anything that looks like a WireGuard key or a password line."""
    return _SECRETISH.sub(r"\1<hidden>", _KEY.sub("<key>", text))


def _cmd(run: Callable, argv: list[str]) -> str:
    if not shutil.which(argv[0]):
        return f"({argv[0]} not available here)"
    try:
        r = run(argv)
    except Exception as e:  # noqa: BLE001 - a report, not a failure
        return f"(failed: {e})"
    if r is None:
        return "(no output)"
    text = (getattr(r, "stdout", "") or "") + (getattr(r, "stderr", "") or "")
    return text.strip() or f"(no output, exit {getattr(r, 'returncode', '?')})"


def collect(m: Any, errors: dict[str, str] | None = None, adguard_text: str = "",
            extra: dict[str, str] | None = None) -> str:
    """The whole report, redacted. ``m``: a core.Manager."""
    from .update import detect_install
    lines: list[str] = []
    sec = lines.append

    def head(title: str) -> None:
        sec("")
        sec(f"== {title} ==")

    sec(f"CatFlap {__version__} diagnostics")
    try:
        inst = detect_install()
        sec(f"Installed via: {inst.method}" + (f" ({inst.detail})" if inst.detail else ""))
    except Exception as e:  # noqa: BLE001
        sec(f"Installed via: unknown ({e})")
    sec(f"System: {platform.system()} {platform.release()} · Python {platform.python_version()}")
    try:
        backend = m.backend
        sec(f"Backend: {backend.name} (fwmark {backend.fwmark or 'none'})")
    except Exception as e:  # noqa: BLE001
        backend = None
        sec(f"Backend: unavailable ({e})")

    head("Connections")
    profiles = m.store.profiles()
    if not profiles:
        sec("(none)")
    for name, p in sorted(profiles.items()):
        try:
            st = backend.status(p) if backend else None
            state = ("connected" if st.active else "not connected") if st else "?"
            if st and st.active:
                state += f" (rx {st.rx_bytes}, tx {st.tx_bytes})"
        except Exception as e:  # noqa: BLE001
            state = f"status failed: {e}"
        kind = f"VPN service, {p.tunnel}" if p.is_vpn else f"site, {p.vendor}"
        sec(f"- {p.display} [{name}] {kind}: {state}")
        sec(f"    interface {p.ifname}, endpoint {p.endpoint_host}:{p.endpoint_port}, "
            f"addresses {', '.join(p.addresses) or '-'}")
        sec(f"    routes {', '.join(p.installed_routes or p.routes) or '-'}")
        if p.dns_domain or p.dns_servers:
            sec(f"    DNS {', '.join(p.dns_servers) or '-'}"
                + (f" for {p.dns_domain}" if p.dns_domain else ""))
        sec(f"    os connection {p.backend_id or 'none'}, mark {p.installed_mark}, "
            f"MTU {p.mtu or 'auto'}")
        if p.is_vpn:
            sec(f"    provider {p.provider or '?'}, provider DNS {'on' if p.vpn_dns else 'off'}, "
                f"servers saved {len(p.servers)}")
        if errors and errors.get(name):
            sec(f"    last message: {errors[name]}")

    head("Settings")
    settings = m.store.settings()
    for k in sorted(settings):
        if k not in SKIP_SETTINGS:
            sec(f"{k} = {settings[k]!r}")
    if extra:
        head("CatFlap state")
        for k, v in extra.items():
            sec(f"{k}: {v}")

    if adguard_text:
        head("AdGuard")
        sec(adguard_text.strip())

    run = backend.run if backend else None
    if run and sys.platform != "win32":
        for title, argv in (("Routing rules (IPv4)", ["ip", "rule"]),
                            ("Routing rules (IPv6)", ["ip", "-6", "rule"]),
                            ("Routes (all tables, IPv4)", ["ip", "route", "show", "table", "all"]),
                            ("Routes (all tables, IPv6)", ["ip", "-6", "route", "show", "table", "all"]),
                            ("Active connections", ["nmcli", "-t", "-f",
                                                    "NAME,TYPE,DEVICE,STATE", "connection",
                                                    "show", "--active"]),
                            ("DNS", ["resolvectl", "status"])):
            head(title)
            out = _cmd(run, argv)
            if title.startswith("Routes"):
                out = "\n".join(line for line in out.splitlines()
                                if " table local " not in line and not line.startswith("local "))
            sec(out)
        try:
            dns = backend.dns_config()
        except Exception:  # noqa: BLE001
            dns = None
        if dns is not None:
            head("NetworkManager DNS")
            for e in dns:
                sec(f"{e['interface'] or '-'}: {', '.join(e['nameservers'])} "
                    f"(priority {e['priority']})")
    elif run:
        for title, argv in (("Routes", ["route", "print"]),
                            ("Interfaces", ["netsh", "interface", "ipv4", "show", "interfaces"]),
                            ("DNS servers", ["netsh", "interface", "ipv4", "show", "dnsservers"])):
            head(title)
            sec(_cmd(run, argv))
    from . import launch
    head(f"Log (last lines of {launch.log_path()})")
    sec(launch.read_log(150) or "(empty)")
    return redact("\n".join(lines)) + "\n"
