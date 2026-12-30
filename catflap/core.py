"""Application service layer shared by the CLI and the tray app.

All workflows live here (provision, import, connect, revoke, export...). The
CLI and tray only collect input and display results.
"""

from __future__ import annotations

import datetime as _dt
import socket
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

from . import bundle, checks, keys, leaks, netutil, safety, vpn, wgconf
from .drivers import DriverError, GatewayConfig, NotSupported, get_driver_class
from .drivers.base import Driver
from .http import HttpError
from .model import PALETTE, Network, PeerConfig, Profile, Site
from .platform.base import Backend, TunnelStatus, get_backend
from .secrets import SecretStore, gateway_key, profile_key
from .store import Store

GATEWAY_SECRETS = ("api_key", "password")
PROFILE_SECRETS = ("private_key", "preshared_key", "ovpn_config", "ovpn_password", "servers")


class CatflapError(RuntimeError):
    pass


@dataclass
class VpnFile:
    """A VPN service's config file, read and checked (what the wizard shows)."""
    path: str
    tunnel: str                      # vpn.WIREGUARD or vpn.OPENVPN
    config: Any                      # PeerConfig or vpn.OvpnConfig
    provider: str
    summary: list[tuple[str, str]]

    @property
    def needs_login(self) -> bool:
        return self.tunnel == vpn.OPENVPN and self.config.needs_login


def read_vpn_file(path: str | Path) -> VpnFile:
    """Read a VPN provider's WireGuard (.conf) or OpenVPN (.ovpn) file."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise CatflapError(f"couldn't read {path.name}: {e}") from None
    return read_vpn_text(text, path)


def read_vpn_text(text: str, path: str | Path) -> VpnFile:
    """Like read_vpn_file, for a file's text (``path``: its name, and the folder that
    files it refers to are in)."""
    path = Path(path)
    try:
        kind = vpn.detect_type(text)
        if kind == vpn.WIREGUARD:
            cfg: Any = wgconf.parse_text(text)
            if not keys.is_valid_key(cfg.private_key) or not keys.is_valid_key(cfg.peer_public_key):
                raise CatflapError("the WireGuard file has an invalid PrivateKey or PublicKey")
            host, summary = cfg.endpoint_host, vpn.wg_summary(cfg)
        else:
            cfg = vpn.parse_ovpn(text, path.parent)
            host, summary = cfg.remotes[0].host, vpn.ovpn_summary(cfg)
    except (vpn.VpnFileError, wgconf.ConfError) as e:
        raise CatflapError(str(e)) from None
    provider = vpn.guess_provider(path.name, host, text[:2000])
    if provider:
        summary.insert(1, ("Provider", provider))
    return VpnFile(str(path), kind, cfg, provider, summary)


@dataclass
class Outcome:
    ok: bool
    findings: list[checks.Finding] = field(default_factory=list)
    profile: Profile | None = None
    messages: list[str] = field(default_factory=list)


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def default_device_name() -> str:
    return netutil.sanitize_ifname(socket.gethostname().split(".")[0], prefix="")[:32] or "device"


class Manager:
    def __init__(self, store: Store | None = None, secrets: SecretStore | None = None,
                 backend: Backend | None = None,
                 driver_factory: Callable[[GatewayConfig, dict[str, str | None]], Driver] | None = None):
        self.store = store or Store()
        self.secrets = secrets or SecretStore()
        self._backend = backend
        self._driver_factory = driver_factory
        self.resolver: Callable[[str], list[str]] = checks.resolve
        # Held while a site connects or disconnects, so tidying up hidden system VPN
        # entries (from the tray's status poll) never removes one a connect just made.
        self._entries_lock = threading.RLock()

    @property
    def backend(self) -> Backend:
        if self._backend is None:
            self._backend = get_backend()
        return self._backend

    # ================================================================ gateways
    def add_gateway(self, name: str, vendor: str, url: str = "", api_key: str | None = None,
                    username: str | None = None, password: str | None = None,
                    fingerprint: str | None = None, ca_file: str | None = None,
                    insecure: bool = False, options: dict[str, Any] | None = None) -> GatewayConfig:
        get_driver_class(vendor)  # validates vendor
        if not name or netutil.slug(name, 64) != name.lower():
            raise CatflapError("gateway names may only use letters, digits, '-' and '_'")
        gw = GatewayConfig(name=name, vendor=vendor, url=url.rstrip("/"), username=username,
                           fingerprint=fingerprint, ca_file=ca_file, insecure=insecure,
                           options=options or {})
        self.store.put_gateway(name, gw.to_dict())
        if api_key:
            self.secrets.set(gateway_key(name, "api_key"), api_key)
        if password:
            self.secrets.set(gateway_key(name, "password"), password)
        self.store.save()
        return gw

    def add_unifi_cloud_gateway(self, api_key: str, console_id: str, console_name: str = "") -> str:
        """Save a UniFi console reached through unifi.ui.com's cloud connector.

        Re-adding the same console updates its key instead of duplicating it. A key that
        another console already uses brings its expiry date along.
        """
        from .drivers.unifi import cloud_url
        expires = next((k["expires"] for k in self.saved_unifi_cloud_keys()
                        if k["key"] == api_key), None)
        existing = self.unifi_cloud_gateway(console_id)
        if existing:
            if self.secrets.get(gateway_key(existing, "api_key")) != api_key:
                self.secrets.set(gateway_key(existing, "api_key"), api_key)
                self.set_key_expiry(existing, expires)      # the old key's date is meaningless now
            return existing
        name = self.unique_gateway_name(f"unifi-{console_name or console_id}")
        self.add_gateway(name, "unifi", cloud_url(console_id), api_key=api_key,
                         options={"mode": "cloud", "console_id": console_id,
                                  "console_name": console_name})
        if expires:
            self.set_key_expiry(name, expires)
        return name

    def unifi_cloud_gateway(self, console_id: str) -> str | None:
        """The gateway that is this UniFi console through the cloud, if it's been added."""
        return next((n for n, g in self.store.gateways().items()
                     if (g.get("options") or {}).get("console_id") == console_id), None)

    def saved_unifi_cloud_keys(self) -> list[dict[str, Any]]:
        """The different unifi.ui.com API keys already saved, each with the gateways using it:
        ``[{key, gateways, consoles, expires}]``. One key covers every console in its site
        group, so any of them can be used to add another console from that group."""
        out: dict[str, dict[str, Any]] = {}
        for n, g in self.store.gateways().items():
            opts = g.get("options") or {}
            if g.get("vendor") != "unifi" or opts.get("mode") != "cloud":
                continue
            key = self.secrets.get(gateway_key(n, "api_key"))
            if not key:
                continue
            k = out.setdefault(key, {"key": key, "gateways": [], "consoles": [], "expires": None})
            k["gateways"].append(n)
            k["consoles"].append(opts.get("console_name") or n)
            k["expires"] = k["expires"] or opts.get(self.KEY_EXPIRES)
        return list(out.values())

    def gateways_sharing_key(self, name: str) -> list[str]:
        """Other UniFi cloud gateways that use the same API key as ``name``."""
        for k in self.saved_unifi_cloud_keys():
            if name in k["gateways"]:
                return [n for n in k["gateways"] if n != name]
        return []

    def remove_gateway(self, name: str) -> None:
        users = [p.name for p in self.store.profiles().values() if p.gateway == name]
        if users:
            raise CatflapError(f"gateway {name!r} is used by: {', '.join(users)}; remove those first")
        self.store.gateway(name)
        for s in GATEWAY_SECRETS:
            self.secrets.delete(gateway_key(name, s))
        self.store.remove_gateway(name)
        self.store.save()

    def set_gateway_secret(self, name: str, what: str, value: str) -> None:
        self.store.gateway(name)
        self.secrets.set(gateway_key(name, what), value)

    def driver(self, gateway: str) -> Driver:
        gw = GatewayConfig.from_dict(gateway, self.store.gateway(gateway))
        sec = {s: self.secrets.get(gateway_key(gateway, s)) for s in GATEWAY_SECRETS}
        if self._driver_factory:
            return self._driver_factory(gw, sec)
        return get_driver_class(gw.vendor)(gw, sec)

    def list_sites(self, gateway: str) -> list[Site]:
        return self.driver(gateway).list_sites()

    # ---------------------------------------------------------------- API key health
    KEY_EXPIRES = "key_expires"         # gateway option: "YYYY-MM-DD", set by the user
    KEY_WARN_DAYS = 14

    def set_key_expiry(self, gateway: str, date: str | None) -> None:
        """Remember when a gateway's API key expires (UniFi shows it when the key is made;
        its API doesn't report it). ``None`` or "" = never/unknown."""
        cfg = dict(self.store.gateway(gateway))
        opts = dict(cfg.get("options") or {})
        if date:
            _dt.date.fromisoformat(date)            # validates
            opts[self.KEY_EXPIRES] = date
        else:
            opts.pop(self.KEY_EXPIRES, None)
        cfg["options"] = opts
        self.store.put_gateway(gateway, cfg)
        self.store.save()

    def key_expiry(self, gateway: str) -> _dt.date | None:
        v = (self.store.gateway(gateway).get("options") or {}).get(self.KEY_EXPIRES)
        try:
            return _dt.date.fromisoformat(v) if v else None
        except ValueError:
            return None

    def check_gateway_keys(self, today: _dt.date | None = None,
                           test: bool | set[str] = True) -> dict[str, str]:
        """Problems with gateways' API keys, by gateway: expired or expiring soon (from the
        date the user gave), or refused by the gateway right now (asked with a harmless
        read). Network failures aren't reported: they say nothing about the key.

        ``test``: ask every gateway (True), none (False) or only those named. The tray only
        asks gateways it can surely reach (their site is connected): away from the site,
        whatever answers at the gateway's address can refuse the request, which says nothing
        about the key."""
        today = today or _dt.date.today()
        out: dict[str, str] = {}
        for name, cfg in self.store.gateways().items():
            if not self.secrets.get(gateway_key(name, "api_key")):
                continue
            exp = self.key_expiry(name)
            if exp is not None:
                left = (exp - today).days
                if left < 0:
                    out[name] = f"its API key expired on {exp.isoformat()}"
                    continue
                if left <= self.KEY_WARN_DAYS:
                    out[name] = (f"its API key expires {'today' if left == 0 else 'tomorrow' if left == 1 else f'in {left} days'}"
                                 f" ({exp.isoformat()})")
            if not test or (not isinstance(test, bool) and name not in test):
                continue
            try:
                self.driver(name).list_sites()
            except (DriverError, HttpError) as e:
                text = str(e).lower()
                status = getattr(e, "status", None) or getattr(getattr(e, "__cause__", None), "status", None)
                if status in (401, 403) or ("api key" in text and any(
                        w in text for w in ("refused", "rejected", "expired", "invalid"))):
                    out[name] = "it refused the API key: it has probably expired or been deleted"
            except Exception:  # noqa: BLE001 - offline, DNS, TLS: not the key's fault
                pass
        return out

    def list_networks(self, gateway: str, site: str | None = None) -> tuple[Site, list[Network]]:
        d = self.driver(gateway)
        s = d.find_site(site)
        return s, d.list_networks(s)

    # ================================================================ helpers
    def unique_profile_name(self, label: str) -> str:
        """A CLI-safe profile name from a friendly label ("Ponsys Office" -> "ponsys-office")."""
        base = netutil.slug(label, 32) or "site"
        taken = set(self.store.profiles())
        name, i = base, 2
        while name in taken:
            name = f"{base}-{i}"
            i += 1
        return name

    def unique_gateway_name(self, label: str) -> str:
        base = netutil.slug(label, 32) or "gateway"
        taken = set(self.store.gateways())
        name, i = base, 2
        while name in taken:
            name = f"{base}-{i}"
            i += 1
        return name

    def _taken_ifnames(self, exclude: str | None = None) -> list[str]:
        return [p.ifname for p in self.store.profiles().values() if p.name != exclude]

    def _next_color(self) -> str:
        used = {p.color for p in self.store.profiles().values()}
        for c in PALETTE:
            if c not in used:
                return c
        return PALETTE[len(used) % len(PALETTE)]

    @staticmethod
    def select_networks(networks: list[Network], wanted: list[str]) -> list[Network]:
        """Match by name (case-insensitive), CIDR or VLAN id."""
        out: list[Network] = []
        for w in wanted:
            hit = [n for n in networks if w.lower() == n.name.lower() or w == n.cidr
                   or (n.vlan is not None and w == str(n.vlan))]
            if not hit:
                raise CatflapError(f"network {w!r} not found; available: "
                                   + ", ".join(f"{n.name} ({n.cidr})" for n in networks))
            out += [h for h in hit if h not in out]
        return out

    def _peer_config(self, p: Profile) -> PeerConfig:
        priv = self.secrets.get(profile_key(p.name, "private_key"))
        if not priv:
            raise CatflapError(f"private key for '{p.name}' is missing from the keyring "
                               f"({self.secrets.backend_name}); re-import or re-provision it")
        return PeerConfig(private_key=priv, addresses=p.addresses,
                          peer_public_key=p.peer_public_key, endpoint_host=p.endpoint_host,
                          endpoint_port=p.endpoint_port, allowed_ips=p.routes,
                          preshared_key=self.secrets.get(profile_key(p.name, "preshared_key")),
                          keepalive=p.keepalive, mtu=p.mtu,
                          dns=list(p.dns_servers) if p.is_vpn else [])

    def _finalize(self, p: Profile, cfg: PeerConfig, install: bool) -> Profile:
        """Store secrets + profile and install the OS connection."""
        others = {n: o.vpn_subnet for n, o in self.store.profiles().items()}
        p.warnings += safety.check_vpn_subnet_collisions(p.name, p.vpn_subnet, others)
        self.secrets.set(profile_key(p.name, "private_key"), cfg.private_key)
        if cfg.preshared_key:
            self.secrets.set(profile_key(p.name, "preshared_key"), cfg.preshared_key)
        if install:
            p.backend_id = self.backend.install(p, cfg)
            p.installed_routes = list(cfg.allowed_ips)
            p.installed_mark = self.backend.fwmark
        self.store.put_profile(p)
        self._hide_entry(p)
        self.store.save()
        return p

    def _install_vpn(self, p: Profile) -> Profile:
        """(Re)create a VPN service's OS connection from the stored profile and secrets."""
        if p.tunnel == vpn.OPENVPN:
            text = self.secrets.get(profile_key(p.name, "ovpn_config"))
            if not text:
                raise CatflapError(f"the OpenVPN settings for '{p.display}' are missing from the "
                                   f"keyring ({self.secrets.backend_name}); add it again")
            p.backend_id = self.backend.install_openvpn(
                p, text, self.secrets.get(profile_key(p.name, "ovpn_password")))
            p.installed_routes = list(p.routes)
        else:
            res = safety.make_safe_vpn(self._peer_config(p), p.vpn_dns)
            p.installed_full = self.backend.kill_switch == "full" and self.kill_switch_wanted()
            p.backend_id = self.backend.install(p, res.config)
            p.installed_routes = res.config.allowed_ips
        p.installed_mark = self.backend.fwmark
        self.store.put_profile(p)
        self.store.save()
        return p

    # ======================================================= system VPN list entries
    KEEP_ENTRIES = "keep_os_vpn_entries"

    def keeps_os_entries(self) -> bool:
        """True: each site stays in the system's VPN list (NetworkManager) all the time.
        False: a site's entry exists only while it's connected."""
        if self.store.settings().get(self.KEEP_ENTRIES, True):
            return True
        try:
            return not getattr(self.backend, "os_vpn_list", False)
        except Exception:  # noqa: BLE001 - no backend: nothing to hide
            return True

    def _hide_entry(self, p: Profile) -> None:
        """Remove a disconnected site's system entry when the user doesn't want them kept.
        It's re-created (from the stored profile) the next time the site connects."""
        if self.keeps_os_entries() or not p.backend_id:
            return
        if not self._entries_lock.acquire(blocking=False):
            return                     # a connect is running: leave it be, tidy later
        try:
            if self.backend.status(p).active:
                return
            self.backend.remove(p)
        except Exception:  # noqa: BLE001 - only tidying; the next connect re-creates it anyway
            return
        finally:
            self._entries_lock.release()
        p.backend_id = None
        p.installed_routes = []
        self.store.put_profile(p)
        self.store.save()

    def set_keep_os_entries(self, keep: bool) -> list[str]:
        """Change the setting and bring every site in line. Returns problems, if any."""
        self.store.settings()[self.KEEP_ENTRIES] = bool(keep)
        self.store.save()
        problems = []
        for name, p in self.store.profiles().items():
            try:
                if keep and not p.backend_id:
                    self.apply(p)
                elif not keep:
                    self._hide_entry(p)
            except Exception as e:  # noqa: BLE001
                problems.append(f"{p.display}: {e}")
        return problems

    def tidy_os_entries(self) -> None:
        """Remove the entries of disconnected sites when they aren't to be kept (e.g. a
        site disconnected from the system's own menu, or while CatFlap wasn't running)."""
        if self.keeps_os_entries():
            return
        for p in self.store.profiles().values():
            self._hide_entry(p)

    def _check_new_name(self, name: str, replace: bool) -> Profile | None:
        if not name or netutil.slug(name, 64) != name.lower():
            raise CatflapError("profile names may only use letters, digits, '-' and '_'")
        existing = self.store.profiles().get(name)
        if existing and not replace:
            raise CatflapError(f"profile {name!r} already exists (use --replace)")
        return existing

    # ================================================================ provision
    def provision(self, gateway: str, name: str, networks: list[str], site: str | None = None,
                  device: str | None = None, endpoint: str | None = None,
                  server: str | None = None, dns_domain: str | None = None,
                  dns_servers: list[str] | None = None, replace: bool = False,
                  install: bool = True, color: str | None = None,
                  label: str | None = None) -> Outcome:
        existing = self._check_new_name(name, replace)
        d = self.driver(gateway)
        s = d.find_site(site)
        srv, ep, wan, messages = self._server_and_endpoint(d, s, server, endpoint)
        all_nets = d.list_networks(s)
        chosen = self.select_networks(all_nets, networks)
        if not chosen:
            raise CatflapError("choose at least one site network to route (--network)")

        dev = device or default_device_name()
        client_name = f"catflap-{dev}-{name}"[:64]
        clients = d.list_clients(s, srv)
        dupes = [c for c in clients if c.name == client_name]
        if dupes and not replace:
            raise CatflapError(f"the gateway already has a client {client_name!r} for this device; "
                               "use --replace to revoke and recreate it")
        for c in dupes:
            d.revoke_client(s, srv, c.id)
            clients.remove(c)

        priv, pub = keys.generate_keypair()
        address = d.allocate_address(srv, [c.address for c in clients])
        rec = d.create_client(s, srv, client_name, pub, address)
        try:
            routes = [n.cidr for n in chosen]
            if srv.server_address:
                routes.append(f"{srv.server_address}/32")
            raw = PeerConfig(private_key=priv, addresses=[rec.address or address],
                             peer_public_key=srv.public_key, endpoint_host=ep,
                             endpoint_port=srv.port, allowed_ips=routes)
            res = safety.make_safe(raw, routes)
            if existing:
                already = {c.id for c in dupes} | {rec.id}
                self._teardown(existing, revoke=existing.gateway == gateway
                               and existing.client_id not in already)
            p = Profile(
                name=name, ifname=netutil.unique_ifname(name, self._taken_ifnames(name)),
                vendor=d.vendor, addresses=res.config.addresses,
                peer_public_key=srv.public_key, endpoint_host=ep, endpoint_port=srv.port,
                routes=res.config.allowed_ips, gateway=gateway, site_id=s.id, site_name=s.name,
                client_id=rec.id, device=dev, vpn_subnet=srv.subnet,
                ping_target=srv.server_address or chosen[0].gateway_ip,
                networks=[n.__dict__ for n in chosen], wan_ip=wan.wan_ip,
                warnings=res.warnings, created=_now(), color=color or self._next_color(),
                label=label or "",
            )
            self._apply_dns(p, dns_domain, dns_servers)
            p = self._finalize(p, res.config, install)
        except Exception:
            try:
                d.revoke_client(s, srv, rec.id)   # don't leave an orphaned peer behind
            except Exception:
                pass
            raise
        return Outcome(True, profile=p, messages=messages + res.warnings)

    @staticmethod
    def _server_and_endpoint(d: Driver, s: Site, server: str | None, endpoint: str | None):
        """The site's WireGuard server (checked usable) and its public address."""
        srv = d.get_wireguard_server(s, server) if server else d.get_wireguard_server(s)
        if not srv.enabled:
            raise CatflapError(f"WireGuard server '{srv.name}' is disabled on the gateway; enable it first")
        if not (srv.created and srv.public_key and srv.port):
            raise CatflapError(
                f"WireGuard server '{srv.name}' is not fully created (missing "
                + ", ".join(k for k, v in (("public key", srv.public_key), ("port", srv.port)) if not v)
                + "). Click 'Create'/'Apply Changes' for the server in the gateway UI first.")
        wan = d.get_wan_info(s)
        messages: list[str] = []
        ep = endpoint or wan.ddns_hostname or wan.wan_ip
        if not ep:
            raise CatflapError("could not determine the site's public address; pass --endpoint <ddns-host>")
        if not endpoint and wan.ddns_hostname:
            messages.append(f"Using the gateway's DDNS hostname {wan.ddns_hostname} as endpoint.")
        if wan.wan_ip and netutil.is_cgnat(wan.wan_ip):
            messages.append(f"WARNING: gateway WAN IP {wan.wan_ip} is CGNAT; the tunnel will not "
                            "be reachable from outside (problem #10).")
        return srv, ep, wan, messages

    def provision_device(self, gateway: str, device: str, networks: list[str] | None = None,
                         site: str | None = None, server: str | None = None,
                         endpoint: str | None = None, all_traffic: bool = False,
                         use_site_dns: bool = True) -> tuple[str, list[str]]:
        """Create a client on the gateway for ANOTHER device (a phone, a tablet) and return
        its WireGuard config text and messages. Nothing is kept on this computer: the
        private key exists only in the returned text (shown once as a QR code)."""
        d = self.driver(gateway)
        if not d.capabilities.create_client:
            raise CatflapError(f"{d.display_name} can't create clients through its API; create "
                               "the phone's client in the router's own app instead")
        s = d.find_site(site)
        srv, ep, _wan, messages = self._server_and_endpoint(d, s, server, endpoint)
        chosen = self.select_networks(d.list_networks(s), networks or [])
        if not chosen and not all_traffic:
            raise CatflapError("choose at least one network for the device to reach")
        device = device.strip()
        if not device:
            raise CatflapError("give the device a name, e.g. Sam's phone")
        client_name = netutil.slug(device, 64) or "device"
        clients = d.list_clients(s, srv)
        if any(c.name == client_name for c in clients):
            raise CatflapError(f"the gateway already has a client named {client_name!r}; pick "
                               "another name or remove that one in the router's app")
        priv, pub = keys.generate_keypair()
        address = d.allocate_address(srv, [c.address for c in clients])
        rec = d.create_client(s, srv, client_name, pub, address)
        routes = ["0.0.0.0/0"] if all_traffic else [n.cidr for n in chosen] + (
            [f"{srv.server_address}/32"] if srv.server_address else [])
        dns = []
        if use_site_dns:
            dns = [srv.server_address] if srv.server_address else (
                [chosen[0].gateway_ip] if chosen and chosen[0].gateway_ip else [])
        cfg = PeerConfig(private_key=priv, addresses=[rec.address or address],
                         peer_public_key=srv.public_key, endpoint_host=ep,
                         endpoint_port=srv.port, allowed_ips=routes, dns=dns, keepalive=25)
        messages.append(f"Created client {client_name!r} on {s.name}. To remove it later, delete "
                        "it in the router's app (or 'catflap gateway clients').")
        return wgconf.render(cfg), messages

    def _apply_dns(self, p: Profile, dns_domain: str | None, dns_servers: list[str] | None) -> None:
        if dns_domain:
            p.dns_domain = safety.validate_dns_domain(dns_domain)
            servers = dns_servers or ([n["gateway_ip"] for n in p.networks if n.get("gateway_ip")][:1])
            if not servers:
                raise CatflapError("--dns-domain needs --dns-server <ip>")
            for sv in servers:
                if not any(netutil.overlaps(f"{sv}/32", r) for r in p.routes):
                    raise CatflapError(f"DNS server {sv} is not inside a routed network; "
                                       "it would be unreachable through the tunnel")
            p.dns_servers = servers
        elif dns_servers:
            raise CatflapError("--dns-server requires --dns-domain (catflap never routes all DNS "
                               "through a tunnel)")

    # ================================================================ import .conf
    def import_conf(self, path: str | Path, name: str, vendor: str = "generic",
                    routes: list[str] | None = None, networks: list[str] | None = None,
                    gateway: str | None = None, site: str | None = None,
                    endpoint: str | None = None, dns_domain: str | None = None,
                    dns_servers: list[str] | None = None, replace: bool = False,
                    install: bool = True, color: str | None = None,
                    label: str | None = None) -> Outcome:
        if gateway:
            drv = self.driver(gateway)
            vendor = drv.vendor
        else:
            drv = get_driver_class(vendor)(GatewayConfig(name="", vendor=vendor), {})
        cfg = drv.parse_config(path)
        return self.import_peer(cfg, name, vendor=vendor, routes=routes, networks=networks,
                                gateway=gateway, site=site, endpoint=endpoint,
                                dns_domain=dns_domain, dns_servers=dns_servers, replace=replace,
                                install=install, color=color, label=label, _driver=drv)

    def manual_peer(self, private_key: str, server_public_key: str, endpoint: str, port: int,
                    address: str) -> PeerConfig:
        """Build a peer from details typed in by the user (routers without config files)."""
        ip = address.strip()
        if "/" not in ip:
            ip += "/32"
        try:
            netutil.net(ip)
        except ValueError:
            raise CatflapError(f"'{address}' isn't a valid IP address for this computer") from None
        if not keys.is_valid_key(server_public_key.strip()):
            raise CatflapError("the router's public key doesn't look right: it should be 44 "
                               "characters ending in '='")
        if not endpoint.strip():
            raise CatflapError("enter the site's internet address or DDNS name")
        return PeerConfig(private_key=private_key, addresses=[ip],
                          peer_public_key=server_public_key.strip(),
                          endpoint_host=endpoint.strip(), endpoint_port=int(port), allowed_ips=[])

    def import_peer(self, cfg: PeerConfig, name: str, vendor: str = "generic",
                    routes: list[str] | None = None, networks: list[str] | None = None,
                    gateway: str | None = None, site: str | None = None,
                    endpoint: str | None = None, dns_domain: str | None = None,
                    dns_servers: list[str] | None = None, replace: bool = False,
                    install: bool = True, color: str | None = None,
                    label: str | None = None, _driver: Driver | None = None) -> Outcome:
        """Create a site from a WireGuard peer config (parsed from a file or typed in)."""
        existing = self._check_new_name(name, replace)
        drv = _driver or (self.driver(gateway) if gateway else
                          get_driver_class(vendor)(GatewayConfig(name="", vendor=vendor), {}))
        if not keys.is_valid_key(cfg.private_key) or not keys.is_valid_key(cfg.peer_public_key):
            raise CatflapError("the WireGuard config has an invalid PrivateKey or peer PublicKey")

        # One client per device (#11): the same key must not be imported twice.
        my_pub = keys.public_from_private(cfg.private_key)
        for other in self.store.profiles().values():
            if other.name == name:
                continue
            opriv = self.secrets.get(profile_key(other.name, "private_key"))
            if opriv and keys.public_from_private(opriv) == my_pub:
                raise CatflapError(f"this client key is already used by profile '{other.name}'. "
                                   "Each device and site needs its own client; create a new one "
                                   "on the gateway.")

        chosen_nets: list[Network] = []
        s: Site | None = None
        if networks:
            if not gateway:
                raise CatflapError("--network needs --gateway (to look the networks up); "
                                   "use --route <cidr> otherwise")
            s = drv.find_site(site)
            chosen_nets = self.select_networks(drv.list_networks(s), networks)
        want = [n.cidr for n in chosen_nets] + list(routes or [])
        res = safety.make_safe(cfg, want or None)
        if endpoint:
            res.config.endpoint_host = endpoint

        vpn_subnet = None
        ping_target = chosen_nets[0].gateway_ip if chosen_nets else netutil.first_host(res.config.allowed_ips[0])
        if existing:
            self._teardown(existing, revoke=False)
        p = Profile(
            name=name, ifname=netutil.unique_ifname(name, self._taken_ifnames(name)), vendor=vendor,
            addresses=res.config.addresses, peer_public_key=res.config.peer_public_key,
            endpoint_host=res.config.endpoint_host, endpoint_port=res.config.endpoint_port,
            routes=res.config.allowed_ips, gateway=gateway, site_id=s.id if s else None,
            site_name=s.name if s else None, device=default_device_name(), vpn_subnet=vpn_subnet,
            ping_target=ping_target, networks=[n.__dict__ for n in chosen_nets],
            has_psk=bool(res.config.preshared_key), mtu=res.config.mtu,
            warnings=res.warnings, created=_now(), color=color or self._next_color(),
            label=label or "",
        )
        self._apply_dns(p, dns_domain, dns_servers)
        p = self._finalize(p, res.config, install)
        msgs = [f"Removed/fixed: {r}" for r in res.removed] + res.warnings
        return Outcome(True, profile=p, messages=msgs)

    # ================================================================ VPN services
    def import_vpn(self, path: str | Path, name: str, label: str | None = None,
                   color: str | None = None, username: str | None = None,
                   password: str | None = None, use_vpn_dns: bool = True,
                   replace: bool = False, install: bool = True,
                   vpn_file: VpnFile | None = None) -> Outcome:
        """Add a VPN service (Proton VPN, PIA, AirVPN...) from its WireGuard or OpenVPN file.

        Unlike a site it carries all internet traffic, and it runs alongside any
        connected sites, which keep going straight to their routers (see vpn.py).
        """
        existing = self._check_new_name(name, replace)
        vf = vpn_file or read_vpn_file(path)
        msgs: list[str] = []
        common = dict(name=name, vendor="generic", kind="vpn", tunnel=vf.tunnel,
                      provider=vf.provider, vpn_dns=use_vpn_dns, created=_now(),
                      color=color or self._next_color(), label=label or vf.provider or "",
                      device=default_device_name(),
                      ifname=netutil.unique_ifname(name, self._taken_ifnames(name)))
        if vf.tunnel == vpn.WIREGUARD:
            cfg: PeerConfig = vf.config
            my_pub = keys.public_from_private(cfg.private_key)
            for other in self.store.profiles().values():
                opriv = self.secrets.get(profile_key(other.name, "private_key"))
                if other.name != name and opriv and keys.public_from_private(opriv) == my_pub:
                    raise CatflapError(f"this key is already used by '{other.display}'. Each "
                                       "device needs its own key: create another WireGuard file "
                                       "in your VPN account.")
            res = safety.make_safe_vpn(cfg, use_vpn_dns)
            dns4 = [d for d in res.config.dns if ":" not in d]
            p = Profile(addresses=res.config.addresses, peer_public_key=cfg.peer_public_key,
                        endpoint_host=cfg.endpoint_host, endpoint_port=cfg.endpoint_port,
                        routes=res.config.allowed_ips, dns_servers=res.config.dns,
                        ping_target=dns4[0] if dns4 else vpn.FALLBACK_PING,
                        has_psk=bool(cfg.preshared_key), mtu=cfg.mtu, warnings=res.warnings,
                        **common)
            msgs += [f"Removed/fixed: {r}" for r in res.removed] + res.warnings
        else:
            ocfg: vpn.OvpnConfig = vf.config
            user = (username if username is not None else ocfg.username).strip()
            pw = password if password is not None else ocfg.password
            if ocfg.needs_login and not (user and pw):
                raise CatflapError("this OpenVPN file needs your VPN username and password (for "
                                   "most providers these are special VPN credentials from your "
                                   "account page, not your website login)")
            r0 = ocfg.remotes[0]
            p = Profile(addresses=[], peer_public_key="", endpoint_host=r0.host,
                        endpoint_port=r0.port, routes=["0.0.0.0/0"],
                        ping_target=vpn.FALLBACK_PING, ovpn_username=user, **common)
            if ocfg.ignored:
                msgs.append("Ignored (would run programs on this computer): "
                            + ", ".join(sorted(set(ocfg.ignored))))
        if existing:
            self._teardown(existing, revoke=False)
        if vf.tunnel == vpn.WIREGUARD:
            self.secrets.set(profile_key(name, "private_key"), vf.config.private_key)
            if vf.config.preshared_key:
                self.secrets.set(profile_key(name, "preshared_key"), vf.config.preshared_key)
        else:
            self.secrets.set(profile_key(name, "ovpn_config"), vpn.render_ovpn(vf.config))
            if pw:
                self.secrets.set(profile_key(name, "ovpn_password"), pw)
        self.store.put_profile(p)
        self.store.save()
        if install:
            try:
                p = self._install_vpn(p)
            except Exception:
                self._forget(name)
                raise
        self._hide_entry(p)
        return Outcome(True, profile=p, messages=msgs)

    # ================================================================ VPN servers
    def servers(self, name: str) -> list[dict]:
        """A VPN service's saved servers (each: id, label, host, port, tunnel)."""
        return list(self.store.profile(name).servers)

    def _server_texts(self, name: str) -> dict[str, str]:
        import json
        raw = self.secrets.get(profile_key(name, "servers"))
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def _save_server_texts(self, name: str, texts: dict[str, str]) -> None:
        import json
        self.secrets.set(profile_key(name, "servers"), json.dumps(texts))

    @staticmethod
    def _server_entry(sid: str, vf: VpnFile, label: str) -> dict:
        host = vf.config.endpoint_host if vf.tunnel == vpn.WIREGUARD else vf.config.remotes[0].host
        port = vf.config.endpoint_port if vf.tunnel == vpn.WIREGUARD else vf.config.remotes[0].port
        return {"id": sid, "label": label, "host": host, "port": port, "tunnel": vf.tunnel}

    def _current_server_text(self, p: Profile) -> str:
        if p.tunnel == vpn.OPENVPN:
            return self.secrets.get(profile_key(p.name, "ovpn_config")) or ""
        cfg = self._peer_config(p)
        cfg.allowed_ips = ["0.0.0.0/0"]
        return wgconf.render(cfg)

    def _seed_servers(self, p: Profile) -> Profile:
        """The server in use becomes the first saved one."""
        if p.servers:
            return p
        text = self._current_server_text(p)
        vf = read_vpn_text(text, "current.ovpn" if p.tunnel == vpn.OPENVPN else "current.conf")
        sid = "s1"
        p.servers = [self._server_entry(sid, vf, p.endpoint_host)]
        p.server_id = sid
        self._save_server_texts(p.name, {sid: text})
        self.store.put_profile(p)
        self.store.save()
        return p

    def add_server(self, name: str, path: str | Path, label: str | None = None) -> dict:
        """Save another server file of the same VPN service (the one in use doesn't change)."""
        p = self._seed_servers(self.store.profile(name))
        vf = read_vpn_file(path)
        text = (vpn.render_ovpn(vf.config) if vf.tunnel == vpn.OPENVPN
                else Path(path).read_text(encoding="utf-8"))
        if vf.tunnel == vpn.WIREGUARD:
            my_pub = keys.public_from_private(vf.config.private_key)
            for other in self.store.profiles().values():
                opriv = self.secrets.get(profile_key(other.name, "private_key"))
                if other.name != name and opriv and keys.public_from_private(opriv) == my_pub:
                    raise CatflapError(f"this key is already used by '{other.display}'.")
        texts = self._server_texts(name)
        n = 1
        while f"s{n}" in texts or any(sv["id"] == f"s{n}" for sv in p.servers):
            n += 1
        sid = f"s{n}"
        entry = self._server_entry(sid, vf, label or Path(path).stem)
        texts[sid] = text
        self._save_server_texts(name, texts)
        p.servers.append(entry)
        self.store.put_profile(p)
        self.store.save()
        return entry

    def remove_server(self, name: str, sid: str) -> None:
        p = self.store.profile(name)
        if sid == p.server_id:
            raise CatflapError("that server is in use; switch to another one first")
        p.servers = [sv for sv in p.servers if sv["id"] != sid]
        texts = self._server_texts(name)
        texts.pop(sid, None)
        self._save_server_texts(name, texts)
        self.store.put_profile(p)
        self.store.save()

    def use_server(self, name: str, sid: str, reconnect: bool = True) -> Profile:
        """Switch a VPN service to one of its saved servers (reconnecting if it was on)."""
        p = self._seed_servers(self.store.profile(name))
        text = self._server_texts(name).get(sid)
        if text is None or not any(sv["id"] == sid for sv in p.servers):
            raise CatflapError("that server isn't saved any more")
        if sid == p.server_id:
            return p
        was_on = self.backend.status(p).active
        kept = dict(servers=p.servers, server_id=sid, pick_fastest=p.pick_fastest,
                    created=p.created)
        entry = next(sv for sv in p.servers if sv["id"] == sid)
        vf = read_vpn_text(text, "server.ovpn" if entry["tunnel"] == vpn.OPENVPN else "server.conf")
        pw = self.secrets.get(profile_key(name, "ovpn_password"))
        if was_on:
            self.backend.down(p)
        out = self.import_vpn("", name, label=p.label, color=p.color, username=p.ovpn_username,
                              password=pw, use_vpn_dns=p.vpn_dns, replace=True, vpn_file=vf)
        np = out.profile
        for k, v in kept.items():
            setattr(np, k, v)
        if not np.label and p.label:
            np.label = p.label
        self.store.put_profile(np)
        self.store.save()
        if was_on and reconnect:
            self.connect(name)
        return np

    def set_pick_fastest(self, name: str, on: bool) -> None:
        p = self.store.profile(name)
        p.pick_fastest = bool(on)
        self.store.put_profile(p)
        self.store.save()

    def latency(self, host: str) -> float | None:
        """Milliseconds for one ping to ``host`` (None: no answer). Not every provider's
        servers answer ping; those are tried last."""
        import time
        t = time.monotonic()
        try:
            ok = self.backend.ping(host, 1, 1)
        except Exception:  # noqa: BLE001
            ok = False
        return round((time.monotonic() - t) * 1000, 1) if ok else None

    def measure_servers(self, name: str) -> dict[str, float | None]:
        import concurrent.futures as cf
        servers = self.store.profile(name).servers
        if not servers:
            return {}
        with cf.ThreadPoolExecutor(min(8, len(servers))) as ex:
            futs = {sv["id"]: ex.submit(self.latency, sv["host"]) for sv in servers}
            return {sid: f.result() for sid, f in futs.items()}

    def _pick_fastest(self, p: Profile) -> Profile:
        times = self.measure_servers(p.name)
        answered = {sid: ms for sid, ms in times.items() if ms is not None}
        if not answered:
            return p
        best = min(answered, key=answered.get)
        if best == p.server_id:
            return p
        return self.use_server(p.name, best, reconnect=False)

    def _forget(self, name: str) -> None:
        for s in PROFILE_SECRETS:
            self.secrets.delete(profile_key(name, s))
        self.store.remove_profile(name)
        self.store.save()

    # ================================================================ edit / apply
    def update_profile(self, name: str, endpoint: str | None = None,
                       routes: list[str] | None = None, color: str | None = None,
                       dns_domain: str | None = None, dns_servers: list[str] | None = None,
                       clear_dns: bool = False, ping_target: str | None = None,
                       label: str | None = None) -> Profile:
        p = self.store.profile(name)
        if p.is_vpn:
            # A VPN service always carries everything; only these can change.
            if color:
                p.color = color
            if label is not None:
                p.label = label
            if endpoint and p.tunnel == vpn.WIREGUARD:
                p.endpoint_host = endpoint
                return self.apply(p)
            self.store.put_profile(p)
            self.store.save()
            return p
        cfg = self._peer_config(p)
        if endpoint:
            p.endpoint_host = endpoint
        if routes is not None:
            res = safety.make_safe(cfg, routes)
            p.routes = res.config.allowed_ips
        if color:
            p.color = color
        if label is not None:
            p.label = label
        if ping_target:
            p.ping_target = ping_target
        if clear_dns:
            p.dns_domain, p.dns_servers = None, []
        elif dns_domain or dns_servers:
            self._apply_dns(p, dns_domain or p.dns_domain, dns_servers)
        needs_reinstall = bool(endpoint or routes is not None or dns_domain or dns_servers or clear_dns)
        if needs_reinstall:
            return self.apply(p)
        self.store.put_profile(p)
        self.store.save()
        return p

    def apply(self, p: Profile | str) -> Profile:
        """(Re)create the OS connection from the stored profile. Idempotent."""
        if isinstance(p, str):
            p = self.store.profile(p)
        if p.is_vpn:
            p = self._install_vpn(p)
            self._hide_entry(p)
            return p
        cfg = self._peer_config(p)
        cfg.allowed_ips = p.routes
        cfg.endpoint_host = p.endpoint_host
        res = safety.make_safe(cfg, p.routes)
        p.backend_id = self.backend.install(p, res.config)
        p.installed_routes = res.config.allowed_ips
        p.installed_mark = self.backend.fwmark
        self.store.put_profile(p)
        self.store.save()
        self._hide_entry(p)
        return p

    # ================================================================ connect
    def others_state(self) -> dict[str, tuple[Profile, bool]]:
        out = {}
        for n, p in self.store.profiles().items():
            try:
                active = self.backend.status(p).active
            except Exception:
                active = False
            out[n] = (p, active)
        return out

    def preflight(self, name: str, online_checks: bool = True) -> list[checks.Finding]:
        p = self.store.profile(name)
        ip_url = self.store.settings().get("public_ip_url", "https://api.ipify.org")
        my_ip = (lambda: checks.public_ip(ip_url)) if online_checks and ip_url else None
        reach = (lambda h: self.backend.ping(h, 1, 1)) if online_checks else None
        return checks.preflight(p, self.backend.local_network(), self.others_state(),
                                resolver=self.resolver, my_public_ip=my_ip, reachable=reach)

    def connect(self, name: str, force: bool = False, keep_on_failure: bool = False,
                switch: bool = False) -> Outcome:
        """Connect a site. With ``switch``, sites that can't be up at the same time
        (they use the same addresses) are disconnected first."""
        with self._entries_lock:
            return self._connect(name, force, keep_on_failure, switch)

    def _connect(self, name: str, force: bool, keep_on_failure: bool, switch: bool) -> Outcome:
        p = self.store.profile(name)
        if self.backend.status(p).active:
            return Outcome(True, [checks.Finding(checks.INFO, "already-up", f"'{name}' is already connected.")], p)
        findings = self.preflight(name)
        clashes = [f for f in findings if f.code == "tunnel-overlap" and f.level == checks.ERROR]
        if switch and clashes and all(f.code == "tunnel-overlap" for f in findings if f.level == checks.ERROR):
            for other in sorted({f.other for f in clashes if f.other}):
                self.disconnect(other)
            findings = self.preflight(name)
        if checks.has_errors(findings) and not force:
            return Outcome(False, findings, p)
        mark = self.backend.fwmark
        if p.is_vpn:
            if p.pick_fastest and len(p.servers) > 1:
                p = self._pick_fastest(p)
            settings = self.store.settings()
            leak_test = settings.get(leaks.SETTING, True)
            # The address websites see before the VPN is up, to compare with afterwards.
            before = self.public_addresses() if leak_test else None
            full = self.backend.kill_switch == "full" and self.kill_switch_wanted()
            if not p.backend_id or p.installed_mark != mark or (
                    self.backend.kill_switch == "full" and p.installed_full != full):
                p = self._install_vpn(p)
            self.backend.up(p)
            self.backend.wait_active(p, 30 if p.tunnel == vpn.OPENVPN else 10)
            out = self._after_up(p, findings, keep_on_failure, excluded=[])
            if out.ok and self.kill_switch_wanted():
                out.findings += self.arm_kill_switch(p)
            if out.ok and before is not None:
                out.findings += self.leak_test(p, before)
            return out
        # Same addresses here as at the site? Route around the local router (#8).
        routes, excluded = checks.conflict_safe_routes(p.routes, self.backend.local_network(), p.ifname)
        # Single addresses another connected site already routes (e.g. both sites' VPN
        # server at 192.168.3.1) stay with that tunnel.
        shared = {r for r in routes if netutil.net(r).prefixlen == netutil.net(r).max_prefixlen
                   and any(r in (o.installed_routes or o.routes)
                           for n, (o, act) in self.others_state().items() if act and n != name)}
        if shared:
            routes = [r for r in routes if r not in shared]
            excluded = sorted(set(excluded) | {r.split("/")[0] for r in shared})
        # Also re-created when it was made before CatFlap marked its tunnels' packets
        # (so they bypass a VPN service).
        if not p.backend_id or routes != (p.installed_routes or p.routes) or p.installed_mark != mark:
            p = self._install_routes(p, routes)     # also re-creates a hidden entry
        self.backend.up(p)
        self.backend.wait_active(p, 10)
        return self._after_up(p, findings, keep_on_failure, excluded)

    def _after_up(self, p: Profile, findings: list[checks.Finding], keep_on_failure: bool,
                  excluded: list[str]) -> Outcome:
        target = p.ping_target if p.ping_target not in excluded else None
        h = checks.health(replace(p, ping_target=target), self.backend,
                          wait=float(self.store.settings().get("health_wait", 8)))
        findings = [f for f in findings if f.code != "preflight-ok"] + h
        ok = not checks.has_errors(h)
        if not ok and not keep_on_failure:
            self.backend.down(p)
            self._hide_entry(p)
        return Outcome(ok, findings, p)

    # ================================================================ kill switch
    def kill_switch_wanted(self) -> bool:
        return bool(self.store.settings().get(vpn.KILL_SWITCH_SETTING, False))

    def kill_switch_armed(self) -> str | None:
        """The VPN service the kill switch is guarding, if any."""
        return self.store.settings().get(vpn.KILL_SWITCH_ARMED) or None

    def arm_kill_switch(self, p: Profile) -> list[checks.Finding]:
        """Turn the block on for VPN service ``p`` (it has just connected)."""
        kind = self.backend.kill_switch
        if kind == "full":
            return [checks.Finding(checks.OK, "kill-switch", "Kill switch on: if the VPN drops, "
                                   "the internet stays blocked until it's back. Sites can't "
                                   "connect while it's on.")]
        if kind != "rules":
            return [checks.Finding(checks.INFO, "kill-switch", "The kill switch isn't available "
                                   "on this computer.")]
        allow: list[str] = []
        if netutil.is_ip(p.endpoint_host):
            allow.append(p.endpoint_host)
        else:
            try:
                allow += self.resolver(p.endpoint_host)
            except OSError:
                pass
        if p.tunnel == vpn.OPENVPN:
            text = self.secrets.get(profile_key(p.name, "ovpn_config")) or ""
            try:
                for r in vpn.parse_ovpn(text).remotes:
                    allow += [r.host] if netutil.is_ip(r.host) else self.resolver(r.host)
            except (vpn.VpnFileError, OSError):
                pass
        try:
            self.backend.arm_kill_switch(sorted(set(allow)))
        except Exception as e:  # noqa: BLE001 - connected fine; just say the switch is off
            return [checks.Finding(checks.WARN, "kill-switch", f"Connected, but the kill switch "
                                   f"couldn't be turned on: {e}")]
        self.store.settings()[vpn.KILL_SWITCH_ARMED] = p.name
        self.store.save()
        return [checks.Finding(checks.OK, "kill-switch", "Kill switch on: if the VPN drops, the "
                               "internet stays blocked until it's back (your local network and "
                               "sites keep working).")]

    def unblock(self) -> None:
        """Turn the kill switch's block off (the VPN was disconnected, or the user asked)."""
        self.store.settings().pop(vpn.KILL_SWITCH_ARMED, None)
        self.store.save()
        if self.backend.kill_switch == "rules":
            self.backend.disarm_kill_switch()

    def kill_switch_blocking(self) -> bool:
        """Armed, its VPN service isn't connected, and the block is really there."""
        name = self.kill_switch_armed()
        if not name or name not in self.store.profiles():
            return False
        try:
            if self.backend.status(self.store.profile(name)).active:
                return False
            return self.backend.kill_switch_on()
        except Exception:  # noqa: BLE001
            return False

    def tidy_kill_switch(self) -> None:
        """At start-up: forget a block that's gone (after a restart the computer starts
        unblocked, since the blocking connection never starts by itself)."""
        name = self.kill_switch_armed()
        if not name:
            return
        if name not in self.store.profiles() or not self.backend.kill_switch_on():
            active = name in self.store.profiles() and self.backend.status(
                self.store.profile(name)).active
            if not active:
                self.unblock()

    def public_addresses(self) -> leaks.Addresses:
        settings = self.store.settings()
        return leaks.public_addresses(ip4_url=settings.get("public_ip_url", leaks.IP4_URL),
                                      ip6_url=settings.get("public_ip6_url", leaks.IP6_URL))

    def leak_test(self, p: Profile, before: leaks.Addresses) -> list[checks.Finding]:
        """Compare what websites see now with ``before`` and check DNS (see leaks.py)."""
        import time
        time.sleep(float(self.store.settings().get("leak_test_delay", 1)))  # DNS settles
        after = self.public_addresses()
        sites = {o.ifname for o in self.store.profiles().values() if not o.is_vpn}
        try:
            dns = self.backend.dns_config()
        except Exception:  # noqa: BLE001 - the DNS part is skipped, not the whole test
            dns = None
        return leaks.address_findings(p, before, after) + leaks.dns_findings(p, dns, sites)

    def _install_routes(self, p: Profile, routes: list[str]) -> Profile:
        """(Re)create the OS connection with these routes, keeping the profile's own."""
        cfg = self._peer_config(p)
        res = safety.make_safe(cfg, routes)
        p.backend_id = self.backend.install(p, res.config)
        p.installed_routes = res.config.allowed_ips
        p.installed_mark = self.backend.fwmark
        self.store.put_profile(p)
        self.store.save()
        return p

    def disconnect(self, name: str) -> None:
        with self._entries_lock:
            p = self.store.profile(name)
            if self.kill_switch_armed() == name:
                self.unblock()              # you turned it off: nothing to guard
            if p.backend_id or not getattr(self.backend, "os_vpn_list", False):
                self.backend.down(p)
            self._hide_entry(p)

    def status(self, name: str | None = None) -> dict[str, TunnelStatus]:
        names = [name] if name else list(self.store.profiles())
        return {n: self.backend.status(self.store.profile(n)) for n in names}

    # ================================================================ revoke / remove
    def _teardown(self, p: Profile, revoke: bool) -> list[str]:
        msgs = []
        if self.kill_switch_armed() == p.name:
            try:
                self.unblock()
            except Exception as e:  # noqa: BLE001
                msgs.append(f"could not remove the kill switch: {e}")
        try:
            self.backend.down(p)
            self.backend.remove(p)
        except Exception as e:  # keep going: the user wants it gone
            msgs.append(f"could not remove the local connection: {e}")
        if revoke and p.gateway and p.client_id:
            d = self.driver(p.gateway)
            s = d.find_site(p.site_id)
            srv = d.get_wireguard_server(s)
            d.revoke_client(s, srv, p.client_id)
            msgs.append(f"Revoked client {p.client_id} on gateway '{p.gateway}'.")
        return msgs

    def remove(self, name: str, revoke: bool = False) -> list[str]:
        p = self.store.profile(name)
        if revoke and not (p.gateway and p.client_id):
            raise CatflapError(f"'{name}' was imported from a .conf; catflap can't revoke it on the "
                               "gateway. Delete the client in the gateway UI, then run "
                               f"'catflap remove {name}'.")
        try:
            msgs = self._teardown(p, revoke)
        except (DriverError, NotSupported) as e:
            raise CatflapError(f"revoking on the gateway failed: {e}. Nothing was removed.") from e
        if p.tunnel == vpn.OPENVPN:
            vpn.remove_cert_files(name)
        self._forget(name)
        return msgs + [f"Removed profile '{name}'."]

    # ================================================================ export / import
    def export(self, passphrase: str | None, gateways_only: bool = False) -> str:
        data = self.store._data
        payload: dict[str, Any] = {
            "gateways": data["gateways"],
            "profiles": {} if gateways_only else data["profiles"],
            "settings": data.get("settings", {}),
            "secrets": {},
            "exported": _now(),
        }
        for g in data["gateways"]:
            for s in GATEWAY_SECRETS:
                v = self.secrets.get(gateway_key(g, s))
                if v:
                    payload["secrets"][gateway_key(g, s)] = v
        for n in payload["profiles"]:
            for s in PROFILE_SECRETS:
                v = self.secrets.get(profile_key(n, s))
                if v:
                    payload["secrets"][profile_key(n, s)] = v
        from .version import __version__
        payload["app_version"] = __version__
        return bundle.seal(payload, passphrase)

    # Fields that make two copies of a gateway / site "the same thing".
    _GW_KEYS = ("vendor", "url", "options", "username")
    _P_KEYS = ("peer_public_key", "endpoint_host", "endpoint_port", "routes", "addresses")

    def _same_gateway(self, name: str, cfg: dict, secrets: dict) -> bool:
        mine = self.store.gateways().get(name) or {}
        return (all(mine.get(k) == cfg.get(k) for k in self._GW_KEYS)
                and self.secrets.get(gateway_key(name, "api_key")) == secrets.get(gateway_key(name, "api_key")))

    def _same_profile(self, name: str, pd: dict, secrets: dict) -> bool:
        mine = self.store.profiles().get(name)
        if not mine:
            return False
        md = mine.to_dict()
        return (all(md.get(k) == pd.get(k) for k in self._P_KEYS)
                and self.secrets.get(profile_key(name, "private_key")) == secrets.get(profile_key(name, "private_key")))

    def preview_bundle(self, text: str, passphrase: str | None) -> dict[str, list[str]]:
        """What importing would do: new / identical / conflicting gateways and sites."""
        payload = bundle.open_bundle(text, passphrase)
        sec = payload.get("secrets", {})
        out: dict[str, list[str]] = {k: [] for k in ("new_gateways", "same_gateways", "conflict_gateways",
                                                     "new_sites", "same_sites", "conflict_sites")}
        for g, cfg in payload.get("gateways", {}).items():
            key = ("new_gateways" if g not in self.store.gateways() else
                   "same_gateways" if self._same_gateway(g, cfg, sec) else "conflict_gateways")
            out[key].append(g)
        for n, pd in payload.get("profiles", {}).items():
            key = ("new_sites" if n not in self.store.profiles() else
                   "same_sites" if self._same_profile(n, pd, sec) else "conflict_sites")
            out[key].append(pd.get("label") or n)
        return out

    def import_bundle(self, text: str, passphrase: str | None, overwrite: bool = False,
                      install: bool = True, on_conflict: str = "keep") -> list[str]:
        """Merge an export into this computer.

        New gateways and sites are added; identical ones are left alone. For ones
        with the same name but different settings, ``on_conflict`` decides:
        "keep" (keep this computer's), "replace" (use the imported one) or "both"
        (add the imported one under a new name). ``overwrite`` means "replace".
        """
        if overwrite:
            on_conflict = "replace"
        if on_conflict not in ("keep", "replace", "both"):
            raise CatflapError("on_conflict must be keep, replace or both")
        payload = bundle.open_bundle(text, passphrase)
        sec = payload.get("secrets", {})
        msgs: list[str] = []
        gw_renamed: dict[str, str] = {}

        for g, cfg in payload.get("gateways", {}).items():
            target = g
            if g in self.store.gateways():
                if self._same_gateway(g, cfg, sec):
                    msgs.append(f"Gateway '{g}' is already here.")
                    continue
                if on_conflict == "keep":
                    msgs.append(f"Kept this computer's gateway '{g}'.")
                    continue
                if on_conflict == "both":
                    target = self.unique_gateway_name(f"{g}-imported")
                    gw_renamed[g] = target
            self.store.put_gateway(target, cfg)
            for k in GATEWAY_SECRETS:
                v = sec.get(gateway_key(g, k))
                if v:
                    self.secrets.set(gateway_key(target, k), v)
            msgs.append(f"Imported gateway '{target}'." if target == g else
                        f"Imported gateway '{g}' as '{target}'.")

        for n, pd in payload.get("profiles", {}).items():
            p = Profile.from_dict(pd)
            target = n
            if n in self.store.profiles():
                if self._same_profile(n, pd, sec):
                    msgs.append(f"Site '{p.display}' is already here.")
                    continue
                if on_conflict == "keep":
                    msgs.append(f"Kept this computer's site '{p.display}'.")
                    continue
                if on_conflict == "both":
                    p.label = f"{p.display} (imported)"
                    target = self.unique_profile_name(p.label)
                elif on_conflict == "replace":
                    self._teardown(self.store.profile(n), revoke=False)
            p.name = target
            p.gateway = gw_renamed.get(p.gateway, p.gateway) if p.gateway else p.gateway
            p.backend_id = None          # belongs to the other machine
            p.installed_routes = []
            if p.ifname in self._taken_ifnames(target):
                p.ifname = netutil.unique_ifname(target, self._taken_ifnames(target))
            for k in PROFILE_SECRETS:
                v = sec.get(profile_key(n, k))
                if v:
                    self.secrets.set(profile_key(target, k), v)
            self.store.put_profile(p)
            self.store.save()
            if install:
                try:
                    self.apply(p)
                except Exception as e:
                    msgs.append(f"Site '{p.display}' imported, but its connection couldn't be "
                                f"created: {e}")
                    continue
            msgs.append(f"Imported site '{p.display}'.")
        if payload.get("profiles"):
            msgs.append("Note: imported sites use the other computer's keys. Don't connect the same "
                        "site on both computers at once; for a second computer, export only the "
                        "gateways and add the sites again there (one client per device).")
        self.store.settings().update({k: v for k, v in payload.get("settings", {}).items()
                                      if k not in self.store.settings()})
        self.store.save()
        return msgs
