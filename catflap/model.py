"""Normalized, vendor-neutral data model.

Drivers translate vendor APIs/config files *into* these types; everything on
the client side (safety rules, preflight, NetworkManager/Windows backends, the
tray) only ever consumes these types.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from typing import Any


# Site colors (tray icon and window), in rows of 12: bright, then deep shades.
PALETTE = [
    "#22C55E", "#10B981", "#14B8A6", "#06B6D4", "#0EA5E9", "#3B82F6",
    "#6366F1", "#8B5CF6", "#A855F7", "#D946EF", "#EC4899", "#F43F5E",
    "#EF4444", "#F97316", "#F59E0B", "#EAB308", "#84CC16", "#64748B",
    "#15803D", "#047857", "#0F766E", "#1D4ED8", "#6D28D9", "#BE185D",
]


@dataclass
class Site:
    id: str                      # vendor's stable id (UniFi: integration UUID)
    name: str                    # human name
    ref: str = ""                # vendor's internal short ref (UniFi: "default")


@dataclass
class Network:
    name: str
    cidr: str                    # normalized network, e.g. "192.168.10.0/24"
    vlan: int | None = None
    gateway_ip: str | None = None  # the gateway's own address on that network
    id: str = ""
    purpose: str = ""            # "corporate", "guest", "vpn", ...

    @property
    def net(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return ipaddress.ip_network(self.cidr, strict=False)


@dataclass
class WireGuardServer:
    id: str
    name: str
    enabled: bool
    port: int | None = None
    subnet: str | None = None        # VPN client subnet, e.g. "10.250.1.0/28"
    server_address: str | None = None  # gateway's address inside the VPN subnet
    public_key: str | None = None
    created: bool = True             # False => configured in the UI but never "Created"/applied


@dataclass
class WanInfo:
    wan_ip: str | None = None        # IP the gateway itself sees on its WAN port
    ddns_hostname: str | None = None


@dataclass
class ClientRecord:
    """A peer as it exists on the gateway."""
    id: str
    name: str
    address: str                     # tunnel address, e.g. "10.250.1.2/32"
    public_key: str = ""


@dataclass
class PeerConfig:
    """Normalized WireGuard client config (what a .conf describes)."""
    private_key: str
    addresses: list[str]
    peer_public_key: str
    endpoint_host: str
    endpoint_port: int
    allowed_ips: list[str]
    preshared_key: str | None = None
    dns: list[str] = field(default_factory=list)
    keepalive: int | None = None
    mtu: int | None = None


@dataclass
class Profile:
    """A provisioned/imported site connection as catflap stores it.

    Secrets (private key, PSK) are NOT stored here; they live in the keyring.
    """
    name: str                        # user-facing name, e.g. "home"
    ifname: str                      # sanitized interface name, <= 15 chars
    vendor: str
    addresses: list[str]
    peer_public_key: str
    endpoint_host: str
    endpoint_port: int
    routes: list[str]                # split-tunnel AllowedIPs
    keepalive: int = 25
    gateway: str | None = None       # name of the configured gateway (if API-provisioned)
    site_id: str | None = None
    site_name: str | None = None
    client_id: str | None = None     # peer id on the gateway, for revocation
    device: str | None = None        # device this client belongs to
    vpn_subnet: str | None = None
    ping_target: str | None = None
    networks: list[dict[str, Any]] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)   # only used with dns_domain
    dns_domain: str | None = None    # routing domain, never "~"
    mtu: int | None = None
    has_psk: bool = False
    backend_id: str | None = None    # NM connection UUID / Windows tunnel name
    wan_ip: str | None = None
    warnings: list[str] = field(default_factory=list)
    created: str = ""
    color: str = ""                  # tray color for this connection, "#RRGGBB"
    label: str = ""                  # friendly display name, e.g. "Ponsys Office"
    installed_routes: list[str] = field(default_factory=list)  # routes in the OS connection now
    # "site": split tunnel to a place (the default). "vpn": a VPN service (Proton, PIA,
    # AirVPN...) that carries all internet traffic, alongside any connected sites.
    kind: str = "site"
    tunnel: str = "wireguard"        # "wireguard" or "openvpn" (VPN services only)
    provider: str = ""               # e.g. "Proton VPN", when CatFlap can tell
    vpn_dns: bool = True             # VPN services: use the provider's DNS servers
    ovpn_username: str = ""          # OpenVPN: login name (the password is in the keyring)
    installed_mark: int = 0          # fwmark the OS connection was created with (Linux)
    # VPN services: other server files of the same provider ({"id", "label", "host",
    # "port", "tunnel"}; each file is in the keyring), and whether to pick the fastest.
    servers: list[dict[str, Any]] = field(default_factory=list)
    server_id: str = ""              # the server in use (one of servers), "" if none saved
    pick_fastest: bool = False
    installed_full: bool = False     # Windows: installed with 0.0.0.0/0 (kill switch)

    @property
    def display(self) -> str:
        return self.label or self.name

    @property
    def is_vpn(self) -> bool:
        """A VPN service carrying all internet traffic (not a split-tunnel site)."""
        return self.kind == "vpn"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Profile":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in known})
