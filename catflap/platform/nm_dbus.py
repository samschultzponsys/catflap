"""Linux backend: NetworkManager over D-Bus (no nmcli / iproute2 needed).

Used inside the Flatpak sandbox (which has no nmcli or ip) and anywhere nmcli
is missing. It talks to org.freedesktop.NetworkManager on the system bus with
``jeepney`` (pure Python). The sandbox only needs
``--system-talk-name=org.freedesktop.NetworkManager``; NetworkManager's polkit
rules authorize the changes for the desktop user, as with nmcli (problem #13).

The connection is created directly from settings, so no .conf (and no private
key) is ever written to disk by catflap.
"""

from __future__ import annotations

import socket
import struct
import uuid as _uuid
from pathlib import Path
from typing import Any, Protocol

from .. import netutil, vpn
from ..model import PeerConfig, Profile
from .base import (Backend, BackendError, LocalAddress, LocalNetwork, LocalRoute,
                   TunnelStatus, run)
from .networkmanager import check_settings

NM = "org.freedesktop.NetworkManager"
NM_PATH = "/org/freedesktop/NetworkManager"
SETTINGS_PATH = "/org/freedesktop/NetworkManager/Settings"
IF_SETTINGS = NM + ".Settings"
IF_CONN = NM + ".Settings.Connection"
IF_ACTIVE = NM + ".Connection.Active"
IF_DEVICE = NM + ".Device"
IF_IP4 = NM + ".IP4Config"
ACTIVATED = 2


class Bus(Protocol):
    def call(self, path: str, interface: str, method: str, signature: str = "",
             args: tuple = ()) -> tuple: ...

    def get(self, path: str, interface: str, prop: str) -> Any: ...


CALL_TIMEOUT = 30   # seconds to wait for NetworkManager to reply


def nm_timeout_text(method: str) -> str:
    """What to do when NetworkManager (on this computer) doesn't reply."""
    return (f"NetworkManager on this computer didn't reply within {CALL_TIMEOUT} seconds "
            f"({method}). This is a problem on this computer, not at the site or its router. "
            "To fix it: 1) click Connect again; 2) if it fails again, Quit CatFlap from the "
            "tray and start it again; 3) if it still fails, restart NetworkManager "
            "(in a terminal: sudo systemctl restart NetworkManager) or sign out and back in.")


class JeepneyBus:
    """Minimal blocking system-bus client for NetworkManager.

    jeepney's blocking connection is not thread-safe: when two threads wait for
    replies at once (the tray polls status while a site connects), one thread
    reads the other's reply and drops it, and that call then hangs until it
    times out. So calls are serialized with a lock, and after a timeout the
    connection is reopened, so one stuck reply can't poison later calls."""

    def __init__(self) -> None:
        import threading
        try:
            from jeepney.io.blocking import open_dbus_connection
        except ImportError:
            raise BackendError("the D-Bus backend needs the 'jeepney' package "
                               "(Fedora: python3-jeepney)") from None
        self._open = open_dbus_connection
        self._lock = threading.Lock()
        self._conn = self._connect()

    def _connect(self):
        try:
            return self._open(bus="SYSTEM")
        except OSError as e:
            raise BackendError(f"cannot reach the system D-Bus: {e}") from e

    def _reconnect(self) -> None:
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001 - it's being replaced anyway
            pass
        self._conn = self._connect()

    def call(self, path, interface, method, signature="", args=()):
        from jeepney import DBusAddress, new_method_call
        from jeepney.wrappers import DBusErrorResponse, unwrap_msg
        addr = DBusAddress(path, bus_name=NM, interface=interface)
        msg = new_method_call(addr, method, signature or None, tuple(args))
        try:
            with self._lock:
                try:
                    reply = self._conn.send_and_get_reply(msg, timeout=CALL_TIMEOUT)
                except TimeoutError:
                    self._reconnect()
                    raise BackendError(nm_timeout_text(method)) from None
                except (OSError, ValueError):
                    # Broken connection (e.g. NetworkManager restarted): reconnect, retry once.
                    self._reconnect()
                    reply = self._conn.send_and_get_reply(msg, timeout=CALL_TIMEOUT)
            return unwrap_msg(reply)
        except TimeoutError:
            raise BackendError(nm_timeout_text(method)) from None
        except DBusErrorResponse as e:
            text = " ".join(str(x) for x in (e.data or ()))
            if "PermissionDenied" in e.name or "NotAuthorized" in text:
                text += ("\nPolkit denied the change. catflap must run as your desktop user in "
                         "an active session; do not run it with sudo.")
            raise BackendError(f"NetworkManager {method}: {e.name}: {text}") from None

    def get(self, path, interface, prop):
        (sig, value), = self.call(path, "org.freedesktop.DBus.Properties", "Get", "ss",
                                  (interface, prop))
        return value


DNS_PATH = "/org/freedesktop/NetworkManager/DnsManager"
IF_DNS = "org.freedesktop.NetworkManager.DnsManager"


def dns_entries(conf) -> list[dict]:
    """NetworkManager's DnsManager Configuration (aa{sv}) as plain dicts."""
    out = []
    for e in conf or []:
        d = {k: (v[1] if isinstance(v, tuple) and len(v) == 2 else v) for k, v in e.items()}
        out.append({"interface": d.get("interface", ""), "nameservers": list(d.get("nameservers", [])),
                    "priority": int(d.get("priority", 0)), "vpn": bool(d.get("vpn", False))})
    return out


def _ip4_u32(ip: str) -> int:
    # NetworkManager's legacy "ipv4.dns" is an array of uint32 in network byte order.
    return struct.unpack("=I", socket.inet_aton(ip))[0]


def _plain(settings: dict) -> dict:
    """Strip D-Bus variant signatures: {'ipv6': {'method': ('s', 'x')}} -> {'ipv6': {'method': 'x'}}."""
    return {g: {k: (v[1] if isinstance(v, tuple) and len(v) == 2 else v) for k, v in d.items()}
            for g, d in settings.items()}


def build_settings(profile: Profile, cfg: PeerConfig, conn_uuid: str) -> dict:
    """The NetworkManager connection, with catflap's safe defaults (#3-#7)."""
    peer: dict[str, tuple] = {
        "public-key": ("s", cfg.peer_public_key),
        "endpoint": ("s", f"{cfg.endpoint_host}:{cfg.endpoint_port}" if ":" not in cfg.endpoint_host
                     else f"[{cfg.endpoint_host}]:{cfg.endpoint_port}"),
        "allowed-ips": ("as", list(cfg.allowed_ips)),
        "persistent-keepalive": ("u", int(cfg.keepalive or 25)),
    }
    if cfg.preshared_key:
        peer["preshared-key"] = ("s", cfg.preshared_key)
        peer["preshared-key-flags"] = ("u", 0)
    is_vpn = profile.is_vpn
    has_v6 = is_vpn and any(netutil.net(a).version == 6 for a in cfg.addresses)
    wg: dict[str, tuple] = {
        "private-key": ("s", cfg.private_key),
        "private-key-flags": ("u", 0),
        "peer-routes": ("b", True),
        # A VPN service: default route in its own table with wg-quick's policy rules.
        "ip4-auto-default-route": ("i", 1 if is_vpn else 0),
        "ip6-auto-default-route": ("i", 1 if has_v6 else 0),
        # Every CatFlap tunnel marks its own packets: they skip a VPN service's table.
        "fwmark": ("u", vpn.FWMARK),
        "peers": ("aa{sv}", [peer]),
    }
    if cfg.mtu:
        wg["mtu"] = ("u", int(cfg.mtu))
    addrs: dict[int, list] = {4: [], 6: []}
    for a in cfg.addresses:
        n = netutil.net(a)
        ip = a.split("/")[0]
        addrs[n.version].append({"address": ("s", ip), "prefix": ("u", n.prefixlen)})
    ipv4: dict[str, tuple] = {
        "method": ("s", "manual"),
        "address-data": ("aa{sv}", addrs[4]),
        "never-default": ("b", not is_vpn),
        "ignore-auto-dns": ("b", True),
        "dns": ("au", []),
        "dns-search": ("as", []),
    }
    ipv6: dict[str, tuple] = {"method": ("s", "disabled")}
    if is_vpn:
        dns4 = [d for d in cfg.dns if netutil.is_ip(d) and ":" not in d] if profile.vpn_dns else []
        if dns4:
            ipv4["dns"] = ("au", [_ip4_u32(d) for d in dns4])
            ipv4["dns-search"] = ("as", ["~."])
            ipv4["dns-priority"] = ("i", vpn.DNS_PRIORITY)
        if has_v6:
            ipv6 = {"method": ("s", "manual"), "address-data": ("aa{sv}", addrs[6]),
                    "ignore-auto-dns": ("b", True)}
    elif profile.dns_domain and profile.dns_servers:
        ipv4["dns"] = ("au", [_ip4_u32(s) for s in profile.dns_servers])
        ipv4["dns-search"] = ("as", [f"~{profile.dns_domain}"])
        ipv4["dns-priority"] = ("i", 100)
    return {
        "connection": {"id": ("s", f"catflap {profile.name}"), "uuid": ("s", conn_uuid),
                       "type": ("s", "wireguard"), "interface-name": ("s", profile.ifname),
                       "autoconnect": ("b", False)},
        "wireguard": wg,
        "ipv4": ipv4,
        "ipv6": ipv6,
    }


OPENVPN_SERVICE = "org.freedesktop.NetworkManager.openvpn"
OPENVPN_PLUGIN_FILES = ("/usr/lib/NetworkManager/VPN/nm-openvpn-service.name",
                        "/usr/lib64/NetworkManager/VPN/nm-openvpn-service.name",
                        "/etc/NetworkManager/VPN/nm-openvpn-service.name")
OPENVPN_MISSING = ("OpenVPN for NetworkManager isn't installed on this computer. Install it, "
                   "then try again:\n  Fedora: sudo dnf install NetworkManager-openvpn\n"
                   "  Debian/Ubuntu: sudo apt install network-manager-openvpn")


def _policy_rules(family: int) -> list[dict]:
    """wg-quick's two rules, for OpenVPN: the main table minus its default route first,
    then everything not marked by a CatFlap tunnel goes to the VPN's table."""
    return [
        {"family": ("i", family), "priority": ("u", vpn.RULE_PRIORITY), "table": ("u", 254),
         "suppress-prefixlength": ("i", 0)},
        {"family": ("i", family), "priority": ("u", vpn.RULE_PRIORITY + 1), "invert": ("b", True),
         "fwmark": ("u", vpn.FWMARK), "fwmask": ("u", 0xFFFFFFFF), "table": ("u", vpn.FWMARK)},
    ]


def build_openvpn_settings(profile: Profile, data: dict[str, str], password: str | None,
                           conn_uuid: str) -> dict:
    """An OpenVPN VPN service: NetworkManager-openvpn runs it, in its own routing table."""
    vpn_setting: dict[str, tuple] = {
        "service-type": ("s", OPENVPN_SERVICE),
        "data": ("a{ss}", dict(data)),
    }
    if password:
        vpn_setting["secrets"] = ("a{ss}", {"password": password})
    ipv4: dict[str, tuple] = {
        "method": ("s", "auto"),
        "never-default": ("b", False),
        "route-table": ("u", vpn.FWMARK),
        "routing-rules": ("aa{sv}", _policy_rules(2)),
        "ignore-auto-dns": ("b", not profile.vpn_dns),
    }
    if profile.vpn_dns:
        ipv4["dns-search"] = ("as", ["~."])
        ipv4["dns-priority"] = ("i", vpn.DNS_PRIORITY)
    ipv6: dict[str, tuple] = {
        "method": ("s", "auto"),
        "route-table": ("u", vpn.FWMARK),
        "routing-rules": ("aa{sv}", _policy_rules(10)),
        "ignore-auto-dns": ("b", not profile.vpn_dns),
    }
    return {
        "connection": {"id": ("s", f"catflap {profile.name}"), "uuid": ("s", conn_uuid),
                       "type": ("s", "vpn"), "autoconnect": ("b", False)},
        "vpn": vpn_setting,
        "ipv4": ipv4,
        "ipv6": ipv6,
    }


KILL_SWITCH_UUID = str(_uuid.uuid5(_uuid.NAMESPACE_URL, "catflap:kill-switch"))


def build_kill_switch_settings(allow: list[str]) -> dict:
    """The kill switch's blocking connection (see vpn.py)."""
    def family(ver: int, addr: str, default: str) -> dict:
        fam = 2 if ver == 4 else 10
        rules = _policy_rules(fam) + [
            {"family": ("i", fam), "priority": ("u", vpn.KILL_SWITCH_ALLOW_PRIORITY),
             "to": ("s", a), "to-len": ("y", 32 if ver == 4 else 128), "table": ("u", 254)}
            for a in allow if netutil.is_ip(a) and netutil.net(a).version == ver]
        return {
            "method": ("s", "manual"),
            "address-data": ("aa{sv}", [{"address": ("s", addr), "prefix": ("u", 32 if ver == 4 else 128)}]),
            "route-data": ("aa{sv}", [{"dest": ("s", default), "prefix": ("u", 0),
                                       "table": ("u", vpn.FWMARK),
                                       "metric": ("u", vpn.KILL_SWITCH_METRIC)}]),
            "routing-rules": ("aa{sv}", rules),
            "never-default": ("b", True),
            "ignore-auto-dns": ("b", True),
        }
    return {
        "connection": {"id": ("s", "catflap kill switch"), "uuid": ("s", KILL_SWITCH_UUID),
                       "type": ("s", "dummy"), "interface-name": ("s", vpn.KILL_SWITCH_IFNAME),
                       "autoconnect": ("b", False)},
        "ipv4": family(4, vpn.KILL_SWITCH_ADDR4, "0.0.0.0"),
        "ipv6": family(6, vpn.KILL_SWITCH_ADDR6, "::"),
    }


class NetworkManagerDBusBackend(Backend):
    name = "networkmanager-dbus"
    os_vpn_list = True
    fwmark = vpn.FWMARK
    kill_switch = "rules"

    def __init__(self, runner=run, bus: Bus | None = None):
        super().__init__(runner)
        self._bus = bus

    @property
    def bus(self) -> Bus:
        if self._bus is None:
            self._bus = JeepneyBus()
        return self._bus

    # ---------------------------------------------------------------- helpers
    def _conn_path(self, conn_uuid: str) -> str | None:
        try:
            (path,) = self.bus.call(SETTINGS_PATH, IF_SETTINGS, "GetConnectionByUuid", "s", (conn_uuid,))
            return path
        except BackendError:
            return None

    def _active_path(self, conn_uuid: str) -> str | None:
        for ap in self.bus.get(NM_PATH, NM, "ActiveConnections"):
            try:
                if self.bus.get(ap, IF_ACTIVE, "Uuid") == conn_uuid:
                    return ap
            except BackendError:
                continue  # went away while we looked
        return None

    def _delete_by_ifname(self, ifname: str) -> None:
        (paths,) = self.bus.call(SETTINGS_PATH, IF_SETTINGS, "ListConnections")
        for p in paths:
            try:
                (s,) = self.bus.call(p, IF_CONN, "GetSettings")
            except BackendError:
                continue
            c = _plain(s).get("connection", {})
            if c.get("type") == "wireguard" and c.get("interface-name") == ifname:
                self.bus.call(p, IF_CONN, "Delete")

    # ---------------------------------------------------------------- lifecycle
    def install(self, profile: Profile, cfg: PeerConfig) -> str:
        if profile.backend_id and (old := self._conn_path(profile.backend_id)):
            self.bus.call(old, IF_CONN, "Delete")
        else:
            self._delete_by_ifname(profile.ifname)
        conn_uuid = str(_uuid.uuid4())
        settings = build_settings(profile, cfg, conn_uuid)
        (path,) = self.bus.call(SETTINGS_PATH, IF_SETTINGS, "AddConnection", "a{sa{sv}}", (settings,))
        problems = self.verify_path(path, profile)
        if problems:
            self.bus.call(path, IF_CONN, "Delete")
            raise BackendError("NetworkManager did not keep the safe settings: " + "; ".join(problems))
        return conn_uuid

    def install_openvpn(self, profile: Profile, ovpn_text: str, password: str | None) -> str:
        import os
        if not os.path.exists("/.flatpak-info") and not any(
                os.path.exists(f) for f in OPENVPN_PLUGIN_FILES):
            raise BackendError(OPENVPN_MISSING)
        if profile.backend_id and (old := self._conn_path(profile.backend_id)):
            self.bus.call(old, IF_CONN, "Delete")
        cfg = vpn.parse_ovpn(ovpn_text)
        files = vpn.write_cert_files(profile.name, cfg)
        data = vpn.nm_openvpn_data(cfg, files, profile.ifname, profile.ovpn_username)
        conn_uuid = str(_uuid.uuid4())
        settings = build_openvpn_settings(profile, data, password, conn_uuid)
        (path,) = self.bus.call(SETTINGS_PATH, IF_SETTINGS, "AddConnection", "a{sa{sv}}", (settings,))
        (got,) = self.bus.call(path, IF_CONN, "GetSettings")
        if _plain(got).get("connection", {}).get("autoconnect", True):
            self.bus.call(path, IF_CONN, "Delete")
            raise BackendError("NetworkManager did not keep the safe settings: autoconnect is on")
        return conn_uuid

    def verify_path(self, path: str, profile: Profile) -> list[str]:
        (s,) = self.bus.call(path, IF_CONN, "GetSettings")
        p = _plain(s)
        flat = {
            "connection.autoconnect": "yes" if p.get("connection", {}).get("autoconnect", True) else "no",
            "ipv4.never-default": "yes" if p.get("ipv4", {}).get("never-default") else "no",
            "ipv6.method": p.get("ipv6", {}).get("method", "auto"),
            "ipv4.dns-search": ",".join(p.get("ipv4", {}).get("dns-search", [])),
            "ipv6.dns-search": ",".join(p.get("ipv6", {}).get("dns-search", [])),
            "connection.interface-name": p.get("connection", {}).get("interface-name", ""),
        }
        return check_settings(flat, profile)

    def remove(self, profile: Profile) -> None:
        if profile.backend_id and (path := self._conn_path(profile.backend_id)):
            self.bus.call(path, IF_CONN, "Delete")

    def up(self, profile: Profile) -> None:
        path = self._conn_path(profile.backend_id or "")
        if not path:
            raise BackendError(f"'{profile.name}' has no NetworkManager connection; "
                               f"run 'catflap apply {profile.name}'")
        self.bus.call(NM_PATH, NM, "ActivateConnection", "ooo", (path, "/", "/"))

    def down(self, profile: Profile) -> None:
        if profile.backend_id and (ap := self._active_path(profile.backend_id)):
            self.bus.call(NM_PATH, NM, "DeactivateConnection", "o", (ap,))

    # ---------------------------------------------------------------- status
    def status(self, profile: Profile) -> TunnelStatus:
        if not profile.backend_id:
            return TunnelStatus(active=False, detail="not installed")
        ap = self._active_path(profile.backend_id)
        if not ap or self.bus.get(ap, IF_ACTIVE, "State") != ACTIVATED:
            return TunnelStatus(active=False)
        st = TunnelStatus(active=True)
        base = Path(f"/sys/class/net/{profile.ifname}/statistics")
        try:
            st.rx_bytes = int((base / "rx_bytes").read_text())
            st.tx_bytes = int((base / "tx_bytes").read_text())
        except (OSError, ValueError):
            pass
        return st

    # ---------------------------------------------------------------- kill switch
    def arm_kill_switch(self, allow: list[str]) -> None:
        if old := self._conn_path(KILL_SWITCH_UUID):
            self.bus.call(old, IF_CONN, "Delete")
        settings = build_kill_switch_settings(allow)
        (path,) = self.bus.call(SETTINGS_PATH, IF_SETTINGS, "AddConnection", "a{sa{sv}}", (settings,))
        self.bus.call(NM_PATH, NM, "ActivateConnection", "ooo", (path, "/", "/"))

    def disarm_kill_switch(self) -> None:
        if path := self._conn_path(KILL_SWITCH_UUID):
            self.bus.call(path, IF_CONN, "Delete")      # also takes it down

    def kill_switch_on(self) -> bool:
        ap = self._active_path(KILL_SWITCH_UUID)
        return bool(ap) and self.bus.get(ap, IF_ACTIVE, "State") == ACTIVATED

    def current_wifi(self) -> str | None:
        try:
            for ap in self.bus.get(NM_PATH, NM, "ActiveConnections"):
                try:
                    if self.bus.get(ap, IF_ACTIVE, "Type") != "802-11-wireless":
                        continue
                    if self.bus.get(ap, IF_ACTIVE, "State") != ACTIVATED:
                        continue
                    conn = self.bus.get(ap, IF_ACTIVE, "Connection")
                    (s,) = self.bus.call(conn, IF_CONN, "GetSettings")
                except BackendError:
                    continue
                ssid = _plain(s).get("802-11-wireless", {}).get("ssid")
                if ssid:
                    return bytes(ssid).decode("utf-8", "replace")
        except BackendError:
            return None
        return None

    def dns_config(self) -> list[dict] | None:
        try:
            conf = self.bus.get(DNS_PATH, IF_DNS, "Configuration")
        except BackendError:
            return None
        return dns_entries(conf)

    def local_network(self) -> LocalNetwork:
        ln = LocalNetwork()
        (devices,) = self.bus.call(NM_PATH, NM, "GetDevices")
        for d in devices:
            try:
                ifname = self.bus.get(d, IF_DEVICE, "Interface")
                ip4 = self.bus.get(d, IF_DEVICE, "Ip4Config")
                if not ip4 or ip4 == "/":
                    continue
                for a in self.bus.get(ip4, IF_IP4, "AddressData"):
                    a = {k: v[1] for k, v in a.items()}
                    ln.addresses.append(LocalAddress(cidr=f"{a['address']}/{a['prefix']}", dev=ifname))
                for r in self.bus.get(ip4, IF_IP4, "RouteData"):
                    r = {k: v[1] for k, v in r.items()}
                    if r.get("table", 254) not in (0, 254):   # main table only
                        continue
                    dest = str(netutil.net(f"{r['dest']}/{r['prefix']}"))
                    ln.routes.append(LocalRoute(dest=dest, dev=ifname, gateway=r.get("next-hop")))
            except BackendError:
                continue
        return ln
