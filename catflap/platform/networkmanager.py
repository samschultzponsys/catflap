"""Linux backend: NetworkManager via nmcli.

Runs as the normal user; NetworkManager's polkit rules authorize the
connection changes (problem #13). The private key only touches disk inside a
0700 temp directory for the duration of the import.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from dataclasses import replace

from .. import netutil, vpn, wgconf
from ..model import PeerConfig, Profile
from .base import (Backend, BackendError, LocalAddress, LocalNetwork, LocalRoute,
                   TunnelStatus)

_UUID_RE = re.compile(r"\(([0-9a-f]{8}-[0-9a-f-]{27})\)")

# Settings applied to every catflap connection. Order matters for readability only.
SAFE_SETTINGS: list[tuple[str, str]] = [
    ("connection.autoconnect", "no"),            # #7 manual / on-demand
    ("ipv4.never-default", "yes"),               # #3 never the default route
    ("wireguard.ip4-auto-default-route", "0"),   # #3
    ("wireguard.ip6-auto-default-route", "0"),   # #3
    ("wireguard.peer-routes", "yes"),            # split-tunnel routes from AllowedIPs
    ("ipv4.ignore-auto-dns", "yes"),             # #4
    ("ipv4.dns", ""),                            # #4
    ("ipv4.dns-search", ""),                     # #4 no "~"
    ("ipv6.method", "disabled"),                 # #5 (also kills the IPv6 "~")
]


def check_settings(s: dict[str, str], profile: Profile) -> list[str]:
    """Check NetworkManager settings (nmcli-style keys) against the safe defaults."""
    problems = []
    if s.get("connection.autoconnect") not in ("no", "false"):
        problems.append("autoconnect is on")
    if profile.is_vpn:
        # A VPN service is meant to carry everything (its own routing table, see vpn.py).
        ifname = s.get("connection.interface-name")
        if ifname and ifname != profile.ifname:
            problems.append(f"interface name is {ifname!r}, expected {profile.ifname!r}")
        return problems
    if s.get("ipv4.never-default") not in ("yes", "true"):
        problems.append("IPv4 may become the default route")
    if s.get("ipv6.method") != "disabled":
        problems.append(f"IPv6 method is {s.get('ipv6.method')!r}, not disabled")
    for k in ("ipv4.dns-search", "ipv6.dns-search"):
        domains = [d for d in s.get(k, "").split(",") if d]
        if "~" in domains or "~." in domains:
            problems.append(f"{k} contains a catch-all '~' domain")
    ifname = s.get("connection.interface-name")
    if ifname and ifname != profile.ifname:
        problems.append(f"interface name is {ifname!r}, expected {profile.ifname!r}")
    return problems


def vpn_settings(profile: Profile, cfg: PeerConfig | None) -> list[tuple[str, str]]:
    """A VPN service over WireGuard: everything through it, in its own routing table.

    NetworkManager's "auto default route" puts the default route in table FWMARK
    with wg-quick's two policy rules (main table first, minus its default route),
    so the local network and connected sites still win (see vpn.py).
    """
    has_v6 = bool(cfg and any(netutil.net(a).version == 6 for a in cfg.addresses))
    dns4 = [d for d in (cfg.dns if cfg else profile.dns_servers)
            if netutil.is_ip(d) and ":" not in d] if profile.vpn_dns else []
    s = [("connection.id", f"catflap {profile.name}"),
         ("connection.autoconnect", "no"),
         ("ipv4.never-default", "no"),
         ("wireguard.fwmark", str(vpn.FWMARK)),
         ("wireguard.ip4-auto-default-route", "1"),
         ("wireguard.ip6-auto-default-route", "1" if has_v6 else "0"),
         ("wireguard.peer-routes", "yes"),
         ("ipv4.ignore-auto-dns", "yes"),
         ("ipv4.dns", ",".join(dns4)),
         ("ipv4.dns-search", "~." if dns4 else ""),
         ("ipv4.dns-priority", str(vpn.DNS_PRIORITY) if dns4 else "0")]
    if has_v6:
        s += [("ipv6.ignore-auto-dns", "yes"), ("ipv6.dns", ""), ("ipv6.dns-search", "")]
    else:
        s.append(("ipv6.method", "disabled"))
    if profile.mtu:
        s.append(("wireguard.mtu", str(profile.mtu)))
    return s


def parse_nmcli_wifi(out: str) -> str | None:
    """The SSID from ``nmcli -t -f ACTIVE,SSID device wifi list`` (":" is escaped as "\\:")."""
    for line in (out or "").splitlines():
        active, _, ssid = line.partition(":")
        if active == "yes" and ssid:
            return ssid.replace("\\:", ":").replace("\\\\", "\\")
    return None


class NetworkManagerBackend(Backend):
    name = "networkmanager"
    os_vpn_list = True

    def _nmcli(self, *args: str, check: bool = True) -> str:
        res = self.run(["nmcli", *args])
        if res.returncode == 127:
            raise BackendError("nmcli not found: install NetworkManager "
                               "(Fedora: dnf install NetworkManager; Debian: apt install network-manager)")
        if check and res.returncode == 124:
            raise BackendError(
                f"NetworkManager on this computer didn't reply in time (nmcli {' '.join(args[:2])}). "
                "This is a problem on this computer, not at the site or its router. To fix it: "
                "1) click Connect again; 2) if it fails again, Quit CatFlap from the tray and "
                "start it again; 3) if it still fails, restart NetworkManager (in a terminal: "
                "sudo systemctl restart NetworkManager) or sign out and back in.")
        if check and res.returncode != 0:
            msg = (res.stderr or res.stdout).strip()
            if "not authorized" in msg.lower() or "insufficient privileges" in msg.lower():
                msg += ("\nPolkit denied the change. catflap must run as your normal desktop user "
                        "in an active session; do not run it with sudo.")
            raise BackendError(f"nmcli {' '.join(args[:3])}: {msg}")
        return res.stdout

    # ---------------------------------------------------------------- lifecycle
    fwmark = vpn.FWMARK

    def settings_for(self, profile: Profile, cfg: PeerConfig | None = None) -> list[tuple[str, str]]:
        if profile.is_vpn:
            return vpn_settings(profile, cfg)
        s = list(SAFE_SETTINGS)
        s.insert(0, ("connection.id", f"catflap {profile.name}"))
        # Its own packets skip a VPN service's routing table: straight to the site.
        s.append(("wireguard.fwmark", str(vpn.FWMARK)))
        if profile.dns_domain and profile.dns_servers:
            # Split DNS: only <domain> is resolved through the tunnel. A routing
            # domain "~office.lan" is fine; a bare "~" is what hijacks all DNS.
            s = [x for x in s if x[0] not in ("ipv4.dns", "ipv4.dns-search")]
            s += [("ipv4.dns", ",".join(profile.dns_servers)),
                  ("ipv4.dns-search", f"~{profile.dns_domain}"),
                  ("ipv4.dns-priority", "100")]
        if profile.mtu:
            s.append(("wireguard.mtu", str(profile.mtu)))
        return s

    def install(self, profile: Profile, cfg: PeerConfig) -> str:
        if profile.backend_id:
            self._nmcli("connection", "delete", "uuid", profile.backend_id, check=False)
        else:  # stale connection with the same interface name (e.g. a manual import)
            self._delete_by_ifname(profile.ifname)
        with tempfile.TemporaryDirectory(prefix="catflap-") as d:
            os.chmod(d, 0o700)
            # NetworkManager names the interface after the file (problem #2).
            path = Path(d) / f"{profile.ifname}.conf"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(wgconf.render(replace(cfg, dns=[])))     # DNS is set below
            out = self._nmcli("connection", "import", "type", "wireguard", "file", str(path))
        m = _UUID_RE.search(out)
        if not m:
            raise BackendError(f"could not parse the new connection UUID from: {out.strip()!r}")
        uuid = m.group(1)
        args: list[str] = []
        for k, v in self.settings_for(profile, cfg):
            args += [k, v]
        try:
            self._nmcli("connection", "modify", "uuid", uuid, *args)
        except BackendError:
            self._nmcli("connection", "delete", "uuid", uuid, check=False)
            raise
        problems = self.verify(uuid, profile)
        if problems:
            self._nmcli("connection", "delete", "uuid", uuid, check=False)
            raise BackendError("NetworkManager did not keep the safe settings: " + "; ".join(problems))
        return uuid

    def install_openvpn(self, profile: Profile, ovpn_text: str, password: str | None) -> str:
        # NetworkManager has no command to create an OpenVPN connection from settings
        # without putting the password on a command line, so this goes over D-Bus
        # (jeepney comes with the keyring package on Linux).
        from .nm_dbus import NetworkManagerDBusBackend
        return NetworkManagerDBusBackend(self.run).install_openvpn(profile, ovpn_text, password)

    # The kill switch's dummy connection has routing rules, which nmcli can't set on
    # older NetworkManager versions; D-Bus can (jeepney comes with the keyring package).
    kill_switch = "rules"

    def _dbus(self):
        from .nm_dbus import NetworkManagerDBusBackend
        return NetworkManagerDBusBackend(self.run)

    def arm_kill_switch(self, allow: list[str]) -> None:
        self._dbus().arm_kill_switch(allow)

    def disarm_kill_switch(self) -> None:
        self._dbus().disarm_kill_switch()

    def kill_switch_on(self) -> bool:
        try:
            return self._dbus().kill_switch_on()
        except Exception:  # noqa: BLE001
            return False

    def current_wifi(self) -> str | None:
        return parse_nmcli_wifi(self._nmcli("-t", "-f", "ACTIVE,SSID", "device", "wifi", "list",
                                            "--rescan", "no", check=False))

    def dns_config(self) -> list[dict] | None:
        try:
            from .nm_dbus import NetworkManagerDBusBackend
            return NetworkManagerDBusBackend(self.run).dns_config()
        except Exception:  # noqa: BLE001 - no D-Bus: the leak test skips DNS
            return None

    def _delete_by_ifname(self, ifname: str) -> None:
        out = self._nmcli("-t", "-f", "UUID,TYPE,DEVICE,NAME", "connection", "show", check=False)
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[1] == "wireguard" and (parts[3] == ifname or parts[2] == ifname):
                self._nmcli("connection", "delete", "uuid", parts[0], check=False)

    def read_settings(self, uuid: str) -> dict[str, str]:
        fields = "connection.autoconnect,ipv4.never-default,ipv4.dns,ipv4.dns-search,ipv6.method,ipv6.dns-search,connection.interface-name"
        out = self._nmcli("-t", "-f", fields, "connection", "show", "uuid", uuid)
        res = {}
        for line in out.splitlines():
            k, _, v = line.partition(":")
            res[k] = v
        return res

    def verify(self, uuid: str, profile: Profile) -> list[str]:
        """Read the connection back and check the safety settings stuck (#4, #5, #7)."""
        return check_settings(self.read_settings(uuid), profile)

    def remove(self, profile: Profile) -> None:
        if profile.backend_id:
            self._nmcli("connection", "delete", "uuid", profile.backend_id, check=False)

    def _require(self, profile: Profile) -> str:
        if not profile.backend_id:
            raise BackendError(f"'{profile.name}' has no NetworkManager connection; run 'catflap apply {profile.name}'")
        return profile.backend_id

    def up(self, profile: Profile) -> None:
        self._nmcli("connection", "up", "uuid", self._require(profile))

    def down(self, profile: Profile) -> None:
        self._nmcli("connection", "down", "uuid", self._require(profile), check=False)

    # ---------------------------------------------------------------- status
    def _sys_stat(self, ifname: str, what: str) -> int | None:
        try:
            return int(Path(f"/sys/class/net/{ifname}/statistics/{what}").read_text())
        except (OSError, ValueError):
            return None

    def status(self, profile: Profile) -> TunnelStatus:
        if not profile.backend_id:
            return TunnelStatus(active=False, detail="not installed")
        out = self._nmcli("-t", "-f", "GENERAL.STATE", "connection", "show", "uuid",
                          profile.backend_id, check=False)
        active = "activated" in out
        st = TunnelStatus(active=active)
        if active:
            st.rx_bytes = self._sys_stat(profile.ifname, "rx_bytes")
            st.tx_bytes = self._sys_stat(profile.ifname, "tx_bytes")
            # `wg show` needs CAP_NET_ADMIN; it only works when run privileged.
            res = self.run(["wg", "show", profile.ifname, "latest-handshakes"])
            if res.returncode == 0 and res.stdout.strip():
                try:
                    ts = int(res.stdout.split()[-1])
                    st.last_handshake = ts or None
                except ValueError:
                    pass
        return st

    def local_network(self) -> LocalNetwork:
        ln = LocalNetwork()
        r = self.run(["ip", "-j", "-4", "route", "show", "table", "main"])
        if r.returncode == 0 and r.stdout.strip():
            for e in json.loads(r.stdout):
                dst = e.get("dst", "")
                if dst == "default":
                    dst = "0.0.0.0/0"
                elif "/" not in dst:
                    dst += "/32"
                ln.routes.append(LocalRoute(dest=dst, dev=e.get("dev", ""), gateway=e.get("gateway")))
        a = self.run(["ip", "-j", "-4", "addr", "show"])
        if a.returncode == 0 and a.stdout.strip():
            for iface in json.loads(a.stdout):
                for ai in iface.get("addr_info", []):
                    if ai.get("family") == "inet":
                        ln.addresses.append(LocalAddress(
                            cidr=f"{ai['local']}/{ai['prefixlen']}", dev=iface.get("ifname", "")))
        return ln
