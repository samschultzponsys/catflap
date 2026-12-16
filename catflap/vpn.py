"""VPN services (Proton VPN, PIA, AirVPN, Mullvad...): config files and routing rules.

A *site* is a split tunnel to a place. A *VPN service* carries all internet
traffic. CatFlap lets one VPN service run alongside any number of sites:

* **Linux (NetworkManager).** The VPN's default route goes into its own routing
  table, chosen by policy rules (WireGuard's "improved rule-based routing", as
  wg-quick does it). The rule ``lookup main suppress_prefixlength 0`` keeps
  every more specific route in the main table, so the local network and the
  routes of connected sites still win. Every CatFlap WireGuard connection marks
  its own encrypted packets with :data:`FWMARK`, and marked packets skip the
  VPN's table: a site's tunnel goes straight to the site's router over the
  normal internet, not through the VPN.
* **Windows.** The VPN is installed with ``0.0.0.0/1`` and ``128.0.0.0/1``
  instead of ``0.0.0.0/0``. WireGuard binds each tunnel's own packets to the
  computer's real default route, so sites still go around the VPN, and the more
  specific routes of sites and the local network still win.

DNS: by default the provider's DNS servers answer everything (no DNS leaks),
while a site's split-DNS domain (``~office.lan``) keeps going to the site,
because a specific routing domain always beats the catch-all. A local DNS
filter that works on the computer (AdGuard for Linux) keeps working either way.
Turn the provider's DNS off to keep using your own resolver (AdGuard Home,
Pi-hole) for everything else.

OpenVPN files are turned into a NetworkManager connection (the
NetworkManager-openvpn plugin runs OpenVPN). Certificates and keys in the file
are written to ``~/.cert/catflap/<name>/`` (0600), which is where SELinux lets
OpenVPN read them on Fedora.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import netutil, wgconf
from .model import PeerConfig

# Marks CatFlap's own WireGuard packets (all connections) and numbers the VPN's
# routing table. 0xca7f; anything but 253-255 and wg-quick's 51820 is fine.
FWMARK = 51839
RULE_PRIORITY = 31600           # OpenVPN's policy rules (WireGuard's are NetworkManager's own)
DNS_PRIORITY = -50              # negative: the VPN's DNS replaces the default resolver
FALLBACK_PING = "1.1.1.1"

WIREGUARD, OPENVPN = "wireguard", "openvpn"

# Provider names, matched against the file name and the server's host name.
PROVIDERS = [
    (("protonvpn", "proton"), "Proton VPN"),
    (("privateinternetaccess", "privacy.network", "pia-", "pia_"), "Private Internet Access"),
    (("airvpn", "airservers"), "AirVPN"),
    (("mullvad",), "Mullvad"),
    (("nordvpn",), "NordVPN"),
    (("surfshark",), "Surfshark"),
    (("windscribe",), "Windscribe"),
    (("ivpn",), "IVPN"),
    (("expressvpn", "expressnetw"), "ExpressVPN"),
    (("cyberghost",), "CyberGhost"),
    (("torguard",), "TorGuard"),
]


class VpnFileError(ValueError):
    pass


def guess_provider(*texts: str) -> str:
    blob = " ".join(t.lower() for t in texts if t)
    for needles, name in PROVIDERS:
        if any(n in blob for n in needles):
            return name
    return ""


def detect_type(text: str) -> str:
    """WireGuard (.conf) or OpenVPN (.ovpn), from the content."""
    if re.search(r"^\s*\[Interface\]", text, re.M | re.I):
        return WIREGUARD
    if re.search(r"^\s*(remote|client|<ca>)\b", text, re.M | re.I):
        return OPENVPN
    raise VpnFileError("this isn't a WireGuard (.conf) or OpenVPN (.ovpn) file")


# ======================================================================= OpenVPN
INLINE_TAGS = ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret",
               "pkcs12", "crl-verify", "extra-certs")
FILE_OPTIONS = {"ca": "ca", "cert": "cert", "key": "key", "tls-auth": "tls-auth",
                "tls-crypt": "tls-crypt", "tls-crypt-v2": "tls-crypt-v2", "secret": "secret",
                "pkcs12": "pkcs12", "crl-verify": "crl-verify", "extra-certs": "extra-certs"}
# Options NetworkManager-openvpn can't express or that would run things on this computer.
UNSAFE = ("up", "down", "route-up", "route-pre-down", "ipchange", "client-connect",
          "client-disconnect", "learn-address", "auth-user-pass-verify", "tls-verify",
          "script-security", "plugin")


@dataclass
class Remote:
    host: str
    port: int
    proto: str                  # "udp" or "tcp"


@dataclass
class OvpnConfig:
    remotes: list[Remote]
    options: dict[str, list[str]] = field(default_factory=dict)   # option -> its arguments
    inline: dict[str, str] = field(default_factory=dict)          # tag -> PEM text
    needs_login: bool = False
    username: str = ""          # from an auth-user-pass file next to the .ovpn, if any
    password: str = ""
    ignored: list[str] = field(default_factory=list)

    def opt(self, name: str) -> list[str] | None:
        return self.options.get(name)


def _proto(value: str) -> str:
    return "tcp" if value.lower().startswith("tcp") else "udp"


def parse_ovpn(text: str, base_dir: str | Path | None = None) -> OvpnConfig:
    """Parse an OpenVPN client file. Files it refers to (``ca ca.crt``) are read from
    ``base_dir`` and kept inline, so the result is self-contained."""
    options: dict[str, list[str]] = {}
    inline: dict[str, str] = {}
    remote_lines: list[list[str]] = []
    ignored: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        i += 1
        if not raw or raw[0] in "#;":
            continue
        m = re.match(r"^<([a-z0-9-]+)>$", raw, re.I)
        if m:
            tag = m.group(1).lower()
            body = []
            while i < len(lines) and lines[i].strip().lower() != f"</{tag}>":
                body.append(lines[i])
                i += 1
            if i >= len(lines):
                raise VpnFileError(f"<{tag}> is never closed with </{tag}>")
            i += 1
            inline[tag] = "\n".join(body).strip() + "\n"
            continue
        parts = raw.split()
        name, args = parts[0].lower().lstrip("-"), parts[1:]
        if name in UNSAFE:
            ignored.append(name)
            continue
        if name == "remote":
            remote_lines.append(args)
            continue
        options[name] = args

    base = Path(base_dir) if base_dir else None
    for opt, tag in FILE_OPTIONS.items():
        args = options.get(opt)
        if tag in inline or not args or args[0] == "[inline]":
            continue
        if base is None:
            raise VpnFileError(f"'{opt} {args[0]}' refers to a separate file; pick the .ovpn "
                               "from the folder that has its other files")
        path = (base / args[0]) if not os.path.isabs(args[0]) else Path(args[0])
        try:
            inline[tag] = path.read_text(encoding="utf-8")
        except OSError:
            raise VpnFileError(f"the file refers to {args[0]}, which isn't next to it. Put "
                               "the provider's files in one folder, or download the version "
                               "with everything inside (\"inline\").") from None

    default_port = int((options.get("port") or ["1194"])[0])
    default_proto = _proto((options.get("proto") or ["udp"])[0])
    remotes = []
    for args in remote_lines:
        if not args:
            continue
        port = int(args[1]) if len(args) > 1 and args[1].isdigit() else default_port
        proto = _proto(args[2]) if len(args) > 2 else default_proto
        remotes.append(Remote(args[0], port, proto))
    if not remotes:
        raise VpnFileError("the OpenVPN file has no 'remote' (the server to connect to)")
    if "pkcs12" in inline:
        raise VpnFileError("PKCS#12 bundles aren't supported yet; download the provider's "
                           "file with separate certificates")
    if "secret" in inline:
        raise VpnFileError("static-key OpenVPN files aren't supported; VPN services use "
                           "certificates (TLS)")
    if "ca" not in inline:
        raise VpnFileError("the OpenVPN file has no CA certificate (<ca> or 'ca')")
    if "dev" in options and options["dev"] and options["dev"][0].startswith("tap"):
        raise VpnFileError("'dev tap' (layer 2) isn't supported; VPN services use 'dev tun'")

    cfg = OvpnConfig(remotes=remotes, options=options, inline=inline, ignored=ignored,
                     needs_login="auth-user-pass" in options)
    auth = options.get("auth-user-pass") or []
    if auth and base is not None:
        try:
            creds = (base / auth[0]).read_text(encoding="utf-8").splitlines()
            cfg.username, cfg.password = creds[0].strip(), (creds[1].strip() if len(creds) > 1 else "")
        except OSError:
            pass
    return cfg


def render_ovpn(cfg: OvpnConfig) -> str:
    """Self-contained .ovpn text (what CatFlap keeps, in the keyring)."""
    out = []
    for r in cfg.remotes:
        out.append(f"remote {r.host} {r.port} {r.proto}")
    for k, v in cfg.options.items():
        if k in FILE_OPTIONS:
            if k == "tls-auth" and len(v) > 1:
                out.append(f"key-direction {v[1]}")
            continue
        if k == "auth-user-pass":
            out.append("auth-user-pass")
            continue
        out.append(" ".join([k, *v]))
    for tag, body in cfg.inline.items():
        out += [f"<{tag}>", body.rstrip("\n"), f"</{tag}>"]
    return "\n".join(out) + "\n"


def cert_dir(profile_name: str) -> Path:
    return Path.home() / ".cert" / "catflap" / profile_name


def write_cert_files(profile_name: str, cfg: OvpnConfig) -> dict[str, str]:
    """Write the certificates and keys for NetworkManager-openvpn; returns tag -> path."""
    d = cert_dir(profile_name)
    d.mkdir(parents=True, exist_ok=True)
    for p in (d, d.parent, d.parent.parent):
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    out = {}
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify",
                "extra-certs"):
        body = cfg.inline.get(tag)
        if not body:
            continue
        path = d / f"{tag}.pem"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(body)
        out[tag] = str(path)
    return out


def remove_cert_files(profile_name: str) -> None:
    shutil.rmtree(cert_dir(profile_name), ignore_errors=True)


def nm_openvpn_data(cfg: OvpnConfig, files: dict[str, str], ifname: str,
                    username: str = "") -> dict[str, str]:
    """NetworkManager-openvpn's ``vpn.data`` for this file."""
    r0 = cfg.remotes[0]
    d: dict[str, str] = {
        "remote": ", ".join(f"{r.host}:{r.port}:{r.proto}" for r in cfg.remotes),
        "dev": ifname,
        "dev-type": "tun",
        "ca": files["ca"],
        "port": str(r0.port),
    }
    if r0.proto == "tcp":
        d["proto-tcp"] = "yes"
    has_cert = "cert" in files and "key" in files
    if has_cert:
        d["cert"], d["key"] = files["cert"], files["key"]
    if cfg.needs_login:
        d["connection-type"] = "password-tls" if has_cert else "password"
        d["username"] = username
        d["password-flags"] = "0"         # saved in the connection (readable by root only)
    else:
        d["connection-type"] = "tls"
    if "tls-crypt" in files:
        d["tls-crypt"] = files["tls-crypt"]
    elif "tls-crypt-v2" in files:
        d["tls-crypt-v2"] = files["tls-crypt-v2"]
    elif "tls-auth" in files:
        d["ta"] = files["tls-auth"]
        ta = cfg.opt("tls-auth") or []
        kd = cfg.opt("key-direction") or []
        direction = kd[0] if kd else (ta[1] if len(ta) > 1 else None)
        if direction in ("0", "1"):
            d["ta-dir"] = direction
    if "crl-verify" in files:
        d["crl-verify-file"] = files["crl-verify"]
    simple = {"cipher": "cipher", "data-ciphers": "data-ciphers",
              "data-ciphers-fallback": "data-ciphers-fallback", "auth": "auth",
              "tun-mtu": "tunnel-mtu", "fragment": "fragment-size", "mssfix": "mssfix",
              "reneg-sec": "reneg-seconds", "tls-cipher": "tls-cipher",
              "tls-version-min": "tls-version-min", "tls-version-max": "tls-version-max",
              "ping": "ping", "ping-restart": "ping-restart", "ping-exit": "ping-exit",
              "connect-timeout": "connect-timeout", "remote-cert-tls": "remote-cert-tls",
              "ns-cert-type": "ns-cert-type", "compress": "compress"}
    for opt, key in simple.items():
        v = cfg.opt(opt)
        if v:
            d[key] = v[0]
    if cfg.opt("comp-lzo") is not None:
        v = cfg.opt("comp-lzo") or ["adaptive"]
        d["comp-lzo"] = v[0] if v[0] in ("yes", "no", "adaptive") else "adaptive"
    if cfg.opt("compress") == []:
        d["compress"] = "yes"
    if cfg.opt("remote-random") is not None:
        d["remote-random"] = "yes"
    if cfg.opt("float") is not None:
        d["float"] = "yes"
    if cfg.opt("mssfix") == []:
        d["mssfix"] = "yes"
    v = cfg.opt("verify-x509-name")
    if v:
        kind = v[1] if len(v) > 1 else "subject"
        d["verify-x509-name"] = f"{kind}:{v[0]}"
    return d


def ovpn_summary(cfg: OvpnConfig) -> list[tuple[str, str]]:
    """What the wizard shows for an OpenVPN file."""
    rows = [("Type", "OpenVPN"),
            ("Server", f"{cfg.remotes[0].host}:{cfg.remotes[0].port} ({cfg.remotes[0].proto.upper()})")]
    if len(cfg.remotes) > 1:
        rows.append(("Other servers", ", ".join(f"{r.host}:{r.port}/{r.proto}" for r in cfg.remotes[1:])))
    rows.append(("Login", "username and password" if cfg.needs_login else "certificate only"))
    for opt, label in (("data-ciphers", "Ciphers"), ("cipher", "Cipher"), ("auth", "HMAC"),
                       ("remote-cert-tls", "Server certificate must be"),
                       ("verify-x509-name", "Server name check"), ("tun-mtu", "MTU")):
        if cfg.opt(opt):
            rows.append((label, " ".join(cfg.opt(opt) or [])))
    certs = [t for t in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2") if t in cfg.inline]
    rows.append(("Certificates and keys", ", ".join(certs) + " (kept in your keyring)"))
    if cfg.ignored:
        rows.append(("Ignored (unsafe)", ", ".join(sorted(set(cfg.ignored)))))
    return rows


# ===================================================================== WireGuard
def wg_summary(cfg: PeerConfig) -> list[tuple[str, str]]:
    v6 = [a for a in cfg.addresses if netutil.net(a).version == 6]
    rows = [("Type", "WireGuard"),
            ("Server", wgconf.format_endpoint(cfg.endpoint_host, cfg.endpoint_port)),
            ("Server public key", cfg.peer_public_key),
            ("This computer's address", ", ".join(cfg.addresses)),
            ("DNS servers", ", ".join(cfg.dns) or "none in the file"),
            ("Routed", ", ".join(cfg.allowed_ips)),
            ("Private key", "present (kept in your keyring)"),
            ("Pre-shared key", "yes (kept in your keyring)" if cfg.preshared_key else "no")]
    if cfg.mtu:
        rows.append(("MTU", str(cfg.mtu)))
    if not v6:
        rows.append(("IPv6", "not covered by this file: IPv6 traffic uses your normal "
                             "connection"))
    return rows


def windows_routes(routes: list[str]) -> list[str]:
    """Default routes as two halves (see the module docstring)."""
    out: list[str] = []
    for r in routes:
        n = netutil.net(r)
        if n.prefixlen == 0:
            out += ["0.0.0.0/1", "128.0.0.0/1"] if n.version == 4 else ["::/1", "8000::/1"]
        else:
            out.append(str(n))
    return out


# ---------------------------------------------------------------- kill switch
# Optional (setting "vpn_kill_switch", off by default): when a VPN service drops, the
# internet stays blocked until it's back or you unblock it.
#
# Linux: a NetworkManager "dummy" connection (interface cf-killswitch) holds the same
# two policy rules as the VPN service plus a catch-all route in the VPN's table (51839)
# with the worst possible metric, into the dummy interface, which drops everything. While
# the VPN is up its own default route wins; when it drops, everything not marked by a
# CatFlap tunnel ends in the dummy. The local network and connected sites keep working
# (more specific routes, and marked packets), and so do the VPN servers' addresses (a
# rule sends them to the main table), so it can reconnect.
#
# Windows: WireGuard's own "block untunneled traffic" (the VPN installed as 0.0.0.0/0
# and ::/0). Sites can't connect while it's on.
KILL_SWITCH_SETTING = "vpn_kill_switch"
KILL_SWITCH_ARMED = "kill_switch_armed"       # setting: the VPN service it's guarding
KILL_SWITCH_IFNAME = "cf-killswitch"
KILL_SWITCH_NOTE = "Internet blocked: the VPN dropped and the kill switch is on. Reconnecting…"
KILL_SWITCH_METRIC = 2_000_000_000
KILL_SWITCH_ALLOW_PRIORITY = RULE_PRIORITY - 1
KILL_SWITCH_ADDR4 = "192.0.2.1"               # documentation range: never on a real network
KILL_SWITCH_ADDR6 = "fdcf:f1a9:6b1c::1"


def kill_switch_routes(routes: list[str]) -> list[str]:
    """Windows with the kill switch: the VPN's routes as real /0s (IPv6 too, so it's
    blocked rather than leaked), which is what turns WireGuard's blocking on."""
    out = [str(netutil.net(r)) for r in routes if netutil.net(r).prefixlen != 0]
    return ["0.0.0.0/0", "::/0"] + out
