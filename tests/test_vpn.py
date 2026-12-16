"""VPN services (Proton VPN, PIA, AirVPN...): files, routing around them, and the backends."""

from __future__ import annotations

import pytest

from catflap import checks, safety, vpn, wgconf
from catflap.core import CatflapError, read_vpn_file
from catflap.model import Profile
from catflap.platform.base import LocalNetwork, LocalRoute
from catflap.platform.networkmanager import NetworkManagerBackend, check_settings
from catflap.platform.nm_dbus import _plain, build_openvpn_settings, build_settings
from catflap.secrets import profile_key

PRIV = "0AazY1r6anQ28oc9YaNl4lyHE1eK0+uj3cR7q6m823s="
SPUB = "V2cdmO3dHDLJH53xG8+48K8xZlhhUFMN6BA9WY5y5WQ="

PROTON_CONF = f"""[Interface]
# Bouncing = 3
# NetShield = 1
# Moderate NAT = off
PrivateKey = {PRIV}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
# NL-FREE#12
PublicKey = {SPUB}
AllowedIPs = 0.0.0.0/0
Endpoint = 185.159.157.1:51820
"""

AIRVPN_CONF = f"""[Interface]
Address = 10.150.22.33/32, fd7d:76ee:e68f:a993:1234::1/128
PrivateKey = {PRIV}
MTU = 1320
DNS = 10.128.0.1, fd7d:76ee:e68f:a993::1

[Peer]
PublicKey = {SPUB}
PresharedKey = {SPUB}
Endpoint = nl3.vpn.airdns.org:1637
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15
"""

CA = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----"
PIA_OVPN = f"""client
dev tun
proto udp
remote nl-amsterdam.privacy.network 1198
resolv-retry infinite
nobind
persist-key
cipher aes-128-cbc
auth sha1
tls-client
remote-cert-tls server
auth-user-pass
compress
verb 1
reneg-sec 0
script-security 2
up /etc/openvpn/update-resolv-conf
<ca>
{CA}
</ca>
disable-occ
"""

AIR_OVPN = f"""client
dev tun
remote nl3.vpn.airdns.org 443 udp
remote nl3.vpn.airdns.org 80 tcp
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA512
key-direction 1
verify-x509-name server name-prefix
<ca>
{CA}
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBcert
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIBkey
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
abc
-----END OpenVPN Static key V1-----
</tls-crypt>
"""


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return p


def vpn_profile(**kw):
    d = dict(name="proton", ifname="cf-proton", vendor="generic", addresses=["10.2.0.2/32"],
             peer_public_key=SPUB, endpoint_host="185.159.157.1", endpoint_port=51820,
             routes=["0.0.0.0/0"], kind="vpn", dns_servers=["10.2.0.1"])
    d.update(kw)
    return Profile(**d)


# ------------------------------------------------------------------ reading files
def test_read_proton_wireguard_shows_everything(tmp_path):
    vf = read_vpn_file(write(tmp_path, "protonvpn-NL-FREE-12.conf", PROTON_CONF))
    assert vf.tunnel == vpn.WIREGUARD and vf.provider == "Proton VPN"
    rows = dict(vf.summary)
    assert rows["Server"] == "185.159.157.1:51820"
    assert rows["DNS servers"] == "10.2.0.1"
    assert rows["Server public key"] == SPUB
    assert PRIV not in str(vf.summary)                  # never shows the private key
    assert "IPv6" in rows                               # no IPv6 address: says so


def test_read_pia_openvpn_needs_login_and_drops_scripts(tmp_path):
    vf = read_vpn_file(write(tmp_path, "Netherlands.ovpn", PIA_OVPN))
    assert vf.tunnel == vpn.OPENVPN and vf.needs_login
    assert vf.provider == "Private Internet Access"
    assert set(vf.config.ignored) == {"up", "script-security"}
    assert "up" not in vf.config.options


def test_openvpn_external_files_are_inlined(tmp_path):
    (tmp_path / "ca.crt").write_text(CA + "\n")
    (tmp_path / "login.txt").write_text("p1234567\nsecret\n")
    text = PIA_OVPN.replace(f"<ca>\n{CA}\n</ca>\n", "ca ca.crt\n").replace(
        "auth-user-pass\n", "auth-user-pass login.txt\n")
    vf = read_vpn_file(write(tmp_path, "x.ovpn", text))
    assert vf.config.inline["ca"].startswith("-----BEGIN CERTIFICATE")
    assert (vf.config.username, vf.config.password) == ("p1234567", "secret")
    again = vpn.parse_ovpn(vpn.render_ovpn(vf.config))     # self-contained
    assert again.inline["ca"] == vf.config.inline["ca"] and again.needs_login


def test_openvpn_missing_file_is_explained(tmp_path):
    text = PIA_OVPN.replace(f"<ca>\n{CA}\n</ca>\n", "ca ca.crt\n")
    with pytest.raises(CatflapError, match="ca.crt"):
        read_vpn_file(write(tmp_path, "x.ovpn", text))


def test_not_a_vpn_file(tmp_path):
    with pytest.raises(CatflapError, match="isn't a WireGuard"):
        read_vpn_file(write(tmp_path, "x.txt", "hello\n"))


def test_nm_openvpn_data_airvpn(tmp_path):
    cfg = vpn.parse_ovpn(AIR_OVPN)
    files = {t: f"/c/{t}.pem" for t in cfg.inline}
    d = vpn.nm_openvpn_data(cfg, files, "cf-airvpn")
    assert d["remote"] == "nl3.vpn.airdns.org:443:udp, nl3.vpn.airdns.org:80:tcp"
    assert d["connection-type"] == "tls" and d["cert"] == "/c/cert.pem"
    assert d["tls-crypt"] == "/c/tls-crypt.pem" and "ta" not in d
    assert d["dev"] == "cf-airvpn" and d["dev-type"] == "tun"
    assert d["data-ciphers"] == "AES-256-GCM:AES-128-GCM"
    assert d["verify-x509-name"] == "name-prefix:server"


def test_nm_openvpn_data_password_only():
    cfg = vpn.parse_ovpn(PIA_OVPN)
    d = vpn.nm_openvpn_data(cfg, {"ca": "/c/ca.pem"}, "cf-pia", "p123")
    assert d["connection-type"] == "password" and d["username"] == "p123"
    assert d["password-flags"] == "0" and d["remote-cert-tls"] == "server"
    assert d["compress"] == "yes" and d["cipher"] == "aes-128-cbc"


# ------------------------------------------------------------------ safety
def test_make_safe_vpn_routes_everything_and_keeps_dns():
    res = safety.make_safe_vpn(wgconf.parse_text(AIRVPN_CONF))
    assert res.config.allowed_ips == ["0.0.0.0/0", "::/0"]
    assert res.config.dns == ["10.128.0.1", "fd7d:76ee:e68f:a993::1"]
    assert res.config.keepalive == 25 and not res.warnings


def test_make_safe_vpn_own_dns():
    res = safety.make_safe_vpn(wgconf.parse_text(PROTON_CONF), use_dns=False)
    assert res.config.dns == [] and res.config.allowed_ips == ["0.0.0.0/0"]
    assert any("own DNS" in r for r in res.removed)


def test_windows_routes_are_halves():
    assert vpn.windows_routes(["0.0.0.0/0", "::/0"]) == ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]


# ------------------------------------------------------------------ NetworkManager
def test_dbus_vpn_uses_own_table_and_dns():
    cfg = safety.make_safe_vpn(wgconf.parse_text(PROTON_CONF)).config
    s = _plain(build_settings(vpn_profile(), cfg, "u"))
    assert s["wireguard"]["ip4-auto-default-route"] == 1
    assert s["wireguard"]["fwmark"] == vpn.FWMARK
    assert s["wireguard"]["peers"][0]["allowed-ips"][1] == ["0.0.0.0/0"]
    assert s["ipv4"]["never-default"] is False
    assert s["ipv4"]["dns-search"] == ["~."] and s["ipv4"]["dns-priority"] < 0
    assert s["connection"]["autoconnect"] is False
    assert s["ipv6"]["method"] == "disabled"


def test_dbus_site_marks_its_packets_and_stays_split():
    p = vpn_profile(kind="site", routes=["192.168.1.0/24"], dns_servers=[])
    cfg = wgconf.parse_text(PROTON_CONF.replace("0.0.0.0/0", "192.168.1.0/24").replace("DNS = 10.2.0.1\n", ""))
    s = _plain(build_settings(p, cfg, "u"))
    assert s["wireguard"]["fwmark"] == vpn.FWMARK          # bypasses a VPN service's table
    assert s["wireguard"]["ip4-auto-default-route"] == 0
    assert s["ipv4"]["never-default"] is True and s["ipv4"]["dns-search"] == []


def test_dbus_vpn_ipv6():
    cfg = safety.make_safe_vpn(wgconf.parse_text(AIRVPN_CONF)).config
    s = _plain(build_settings(vpn_profile(), cfg, "u"))
    assert s["wireguard"]["ip6-auto-default-route"] == 1
    assert s["ipv6"]["method"] == "manual"


def test_openvpn_settings_policy_rules():
    p = vpn_profile(tunnel="openvpn")
    s = _plain(build_openvpn_settings(p, {"remote": "x:1194:udp"}, "pw", "u"))
    assert s["connection"]["type"] == "vpn" and s["connection"]["autoconnect"] is False
    assert s["vpn"]["secrets"] == {"password": "pw"}
    assert s["ipv4"]["route-table"] == vpn.FWMARK
    rules = [{k: v[1] for k, v in r.items()} for r in s["ipv4"]["routing-rules"]]
    assert rules[0]["table"] == 254 and rules[0]["suppress-prefixlength"] == 0
    assert rules[1]["invert"] is True and rules[1]["fwmark"] == vpn.FWMARK
    assert s["ipv4"]["dns-search"] == ["~."]


def test_nmcli_vpn_settings():
    p = vpn_profile()
    cfg = safety.make_safe_vpn(wgconf.parse_text(PROTON_CONF)).config
    s = dict(NetworkManagerBackend(lambda c: None).settings_for(p, cfg))
    assert s["ipv4.never-default"] == "no" and s["wireguard.ip4-auto-default-route"] == "1"
    assert s["wireguard.fwmark"] == str(vpn.FWMARK)
    assert s["ipv4.dns"] == "10.2.0.1" and s["ipv4.dns-search"] == "~."
    # Own DNS: nothing set, the normal resolver stays.
    s2 = dict(NetworkManagerBackend(lambda c: None).settings_for(vpn_profile(vpn_dns=False), cfg))
    assert s2["ipv4.dns"] == "" and s2["ipv4.dns-search"] == ""
    assert check_settings({"connection.autoconnect": "no", "ipv4.never-default": "no",
                           "ipv4.dns-search": "~."}, p) == []


def test_nmcli_site_settings_mark_packets():
    p = vpn_profile(kind="site", routes=["192.168.1.0/24"])
    s = dict(NetworkManagerBackend(lambda c: None).settings_for(p))
    assert s["wireguard.fwmark"] == str(vpn.FWMARK) and s["ipv4.never-default"] == "yes"


# ------------------------------------------------------------------ checks
def test_site_checks_ignore_a_vpn_service():
    site = Profile(name="home", ifname="cf-home", vendor="unifi", addresses=["10.250.1.2/32"],
                   peer_public_key="P", endpoint_host="203.0.113.10", endpoint_port=51820,
                   routes=["192.168.1.0/24"])
    local = LocalNetwork(routes=[LocalRoute("0.0.0.0/0", "eth0", "10.0.0.1"),
                                 LocalRoute("10.0.0.0/24", "eth0"),
                                 LocalRoute("0.0.0.0/1", "cf-proton"),      # Windows VPN halves
                                 LocalRoute("128.0.0.0/1", "cf-proton")])
    others = {"proton": (vpn_profile(installed_routes=["0.0.0.0/0"]), True)}
    f = checks.preflight(site, local, others, resolver=lambda h: [h])
    assert not checks.has_errors(f)
    assert not {"tunnel-overlap", "local-overlap"} & {x.code for x in f}


def test_only_one_vpn_service_at_a_time():
    others = {"air": (vpn_profile(name="air", ifname="cf-air"), True)}
    f = checks.preflight(vpn_profile(), LocalNetwork(), others, resolver=lambda h: [h])
    clash = [x for x in f if x.code == "tunnel-overlap"]
    assert clash and clash[0].level == checks.ERROR and clash[0].other == "air"


def test_vpn_ok_alongside_sites():
    site = Profile(name="home", ifname="cf-home", vendor="unifi", addresses=["10.250.1.2/32"],
                   peer_public_key="P", endpoint_host="h", endpoint_port=51820,
                   routes=["192.168.1.0/24"])
    f = checks.preflight(vpn_profile(), LocalNetwork(), {"home": (site, True)}, resolver=lambda h: [h])
    assert not checks.has_errors(f)


# ------------------------------------------------------------------ core
def test_import_and_connect_vpn_with_a_site(manager, backend, tmp_path):
    manager.provision("home-gw", "home", ["LAN"], device="d")
    res = manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    p = res.profile
    assert p.is_vpn and p.label == "Proton VPN" and p.ping_target == "10.2.0.1"
    cfg = backend.installed["proton"]
    assert cfg.allowed_ips == ["0.0.0.0/0"] and cfg.dns == ["10.2.0.1"]
    assert manager.connect("home").ok
    out = manager.connect("proton")
    assert out.ok, out.findings
    assert backend.active == {"home", "proton"}


def test_second_vpn_offers_switch(manager, backend, tmp_path):
    from catflap import keys
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    other_priv, _ = keys.generate_keypair()
    manager.import_vpn(write(tmp_path, "airvpn.conf", AIRVPN_CONF.replace(PRIV, other_priv)), "air")
    assert manager.connect("proton").ok
    res = manager.connect("air")
    assert not res.ok and any(f.code == "tunnel-overlap" for f in res.findings)
    assert manager.connect("air", switch=True).ok
    assert backend.active == {"air"}


def test_vpn_key_reuse_is_refused(manager, tmp_path):
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    with pytest.raises(CatflapError, match="already used"):
        manager.import_vpn(write(tmp_path, "again.conf", PROTON_CONF), "again")


def test_openvpn_import_needs_login(manager, tmp_path):
    with pytest.raises(CatflapError, match="username and password"):
        manager.import_vpn(write(tmp_path, "pia.ovpn", PIA_OVPN), "pia")
    assert "pia" not in manager.store.profiles()


def test_openvpn_import_stores_secrets_and_installs(manager, backend, tmp_path, monkeypatch):
    got = {}

    def install_openvpn(profile, text, password):
        got.update(text=text, password=password, user=profile.ovpn_username)
        return "uuid-ovpn"
    monkeypatch.setattr(backend, "install_openvpn", install_openvpn, raising=False)
    res = manager.import_vpn(write(tmp_path, "pia.ovpn", PIA_OVPN), "pia",
                             username="p123", password="pw")
    p = res.profile
    assert p.tunnel == "openvpn" and p.backend_id == "uuid-ovpn"
    assert got["password"] == "pw" and got["user"] == "p123" and "<ca>" in got["text"]
    assert manager.secrets.get(profile_key("pia", "ovpn_password")) == "pw"
    assert any("Ignored" in m for m in res.messages)
    manager.remove("pia")
    assert manager.secrets.get(profile_key("pia", "ovpn_config")) is None


def test_openvpn_unsupported_backend_forgets_profile(manager, tmp_path):
    with pytest.raises(Exception, match="OpenVPN"):
        manager.import_vpn(write(tmp_path, "pia.ovpn", PIA_OVPN), "pia",
                           username="p", password="pw")
    assert "pia" not in manager.store.profiles()
    assert manager.secrets.get(profile_key("pia", "ovpn_config")) is None


def test_old_site_reinstalled_once_to_mark_packets(manager, backend):
    manager.provision("home-gw", "home", ["LAN"], device="d")
    backend.fwmark = vpn.FWMARK                  # e.g. after updating CatFlap on Linux
    backend.calls.clear()
    assert manager.connect("home").ok
    assert ("install", "home") in backend.calls
    assert manager.store.profile("home").installed_mark == vpn.FWMARK
    manager.disconnect("home")
    backend.calls.clear()
    assert manager.connect("home").ok
    assert ("install", "home") not in backend.calls


# ---------------------------------------------------------------- leak test (3.2)
from catflap import diagnostics, leaks  # noqa: E402


def test_leak_addresses_changed_and_ipv6_leak():
    p = vpn_profile()
    f = leaks.address_findings(p, leaks.Addresses("1.1.1.1", "2001:db8::1"),
                               leaks.Addresses("9.9.9.9", "2001:db8::1"))
    codes = {x.code: x.level for x in f}
    assert codes == {"leak-ip": "ok", "leak-ipv6": "warning"}
    ok, line = leaks.summary(f)
    assert not ok and "IPv6 leak" in line


def test_leak_same_address_warns():
    f = leaks.address_findings(vpn_profile(), leaks.Addresses("1.1.1.1"), leaks.Addresses("1.1.1.1"))
    assert f[0].level == "warning" and "real address" in f[0].message


def test_leak_summary_passed():
    p = vpn_profile()
    f = leaks.address_findings(p, leaks.Addresses("1.1.1.1"), leaks.Addresses("9.9.9.9"))
    f += leaks.dns_findings(p, [{"interface": p.ifname, "nameservers": ["10.2.0.1"], "priority": -50},
                                {"interface": "wlan0", "nameservers": ["192.168.1.1"], "priority": 600}],
                            set())
    assert leaks.summary(f) == (True, "Leak test passed · websites see 9.9.9.9")


def test_leak_dns():
    p = vpn_profile()
    assert leaks.dns_findings(p, None, set()) == []
    assert leaks.dns_findings(p, [], set())[0].level == "warning"
    rival = [{"interface": p.ifname, "nameservers": ["10.2.0.1"], "priority": 50},
             {"interface": "wlan0", "nameservers": ["192.168.1.1"], "priority": 50},
             {"interface": "wg-site", "nameservers": ["10.0.0.1"], "priority": -100}]
    assert "wlan0" in leaks.dns_findings(p, rival, {"wg-site"})[0].message
    assert leaks.dns_findings(vpn_profile(vpn_dns=False), [], set())[0].level == "info"


def test_public_addresses_ignores_ipv4_answer_for_ipv6():
    a = leaks.public_addresses(lambda url: "5.5.5.5")
    assert a.ip4 == "5.5.5.5" and a.ip6 is None


def test_redact_keys_and_passwords():
    key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
    text = diagnostics.redact(f"peer {key} x\nvpn.secrets.password: hunter2\n")
    assert key not in text and "hunter2" not in text and "<key>" in text


def test_connect_runs_leak_test(manager, tmp_path, monkeypatch):
    manager.import_vpn(write(tmp_path, "protonvpn-NL-1.conf", PROTON_CONF), "proton")
    manager.store.settings()["vpn_leak_test"] = True
    seen = iter([leaks.Addresses("1.1.1.1"), leaks.Addresses("9.9.9.9")])
    monkeypatch.setattr(manager, "public_addresses", lambda: next(seen))
    out = manager.connect("proton")
    assert out.ok
    assert leaks.summary(out.findings)[0] is True


def test_diagnostics_collect(manager, tmp_path):
    manager.import_vpn(write(tmp_path, "protonvpn-NL-1.conf", PROTON_CONF), "proton")
    text = diagnostics.collect(manager, {"proton": "boom"})
    assert "CatFlap" in text and "VPN service, wireguard" in text and "boom" in text
    from catflap.secrets import profile_key
    assert manager.secrets.get(profile_key("proton", "private_key")) not in text


def test_both_linux_backends_mark_packets():
    from catflap.platform.nm_dbus import NetworkManagerDBusBackend
    assert NetworkManagerDBusBackend(lambda c: None, bus=object()).fwmark == vpn.FWMARK
    assert NetworkManagerBackend(lambda c: None).fwmark == vpn.FWMARK


# ---------------------------------------------------------------- kill switch (3.3)
def ks_backend(backend, kind="rules"):
    backend.kill_switch = kind
    backend.ks = None
    backend.arm_kill_switch = lambda allow: setattr(backend, "ks", list(allow))
    backend.disarm_kill_switch = lambda: setattr(backend, "ks", None)
    backend.kill_switch_on = lambda: backend.ks is not None
    return backend


def test_kill_switch_off_by_default(manager, backend, tmp_path):
    ks_backend(backend)
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    assert manager.connect("proton").ok
    assert backend.ks is None and manager.kill_switch_armed() is None


def test_kill_switch_arms_blocks_and_unblocks(manager, backend, tmp_path):
    ks_backend(backend)
    manager.store.settings()[vpn.KILL_SWITCH_SETTING] = True
    p = manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton").profile
    out = manager.connect("proton")
    assert out.ok and any(f.code == "kill-switch" and f.level == "ok" for f in out.findings)
    assert backend.ks == [p.endpoint_host] and manager.kill_switch_armed() == "proton"
    assert not manager.kill_switch_blocking()
    backend.active.discard("proton")                  # the VPN dropped
    assert manager.kill_switch_blocking()
    assert manager.connect("proton").ok               # reconnecting keeps it armed
    manager.disconnect("proton")                      # you turned it off: unblocked
    assert backend.ks is None and manager.kill_switch_armed() is None


def test_kill_switch_removed_with_its_vpn(manager, backend, tmp_path):
    ks_backend(backend)
    manager.store.settings()[vpn.KILL_SWITCH_SETTING] = True
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    manager.connect("proton")
    manager.remove("proton")
    assert backend.ks is None and manager.kill_switch_armed() is None


def test_kill_switch_forgotten_after_restart(manager, backend, tmp_path):
    ks_backend(backend)
    manager.store.settings()[vpn.KILL_SWITCH_SETTING] = True
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    manager.connect("proton")
    backend.active.clear()
    backend.ks = None                                 # the computer restarted
    manager.tidy_kill_switch()
    assert manager.kill_switch_armed() is None


def test_kill_switch_windows_full_routes_and_blocks_sites(manager, backend, tmp_path):
    ks_backend(backend, "full")
    manager.store.settings()[vpn.KILL_SWITCH_SETTING] = True
    manager.provision("home-gw", "home", ["LAN"], device="d")
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    assert manager.connect("proton").ok
    assert manager.store.profile("proton").installed_full
    res = manager.connect("home")
    assert not res.ok and res.findings[0].code == "kill-switch-blocks"
    assert vpn.kill_switch_routes(["0.0.0.0/0", "10.0.0.0/8"]) == ["0.0.0.0/0", "::/0", "10.0.0.0/8"]


def test_kill_switch_nm_settings():
    from catflap.platform.nm_dbus import build_kill_switch_settings
    s = _plain(build_kill_switch_settings(["185.159.157.1", "2001:db8::5", "not-an-ip"]))
    assert s["connection"]["type"] == "dummy" and s["connection"]["autoconnect"] is False
    r4 = s["ipv4"]["route-data"][0]
    assert r4["table"][1] == vpn.FWMARK and r4["metric"][1] == vpn.KILL_SWITCH_METRIC
    allow4 = [r for r in s["ipv4"]["routing-rules"] if "to" in r]
    assert [r["to"][1] for r in allow4] == ["185.159.157.1"]
    assert [r["to"][1] for r in s["ipv6"]["routing-rules"] if "to" in r] == ["2001:db8::5"]


# ---------------------------------------------------------------- several servers (3.5)
def test_servers_add_switch_remove(manager, backend, tmp_path):
    manager.import_vpn(write(tmp_path, "protonvpn-NL-1.conf", PROTON_CONF), "proton")
    first_host = manager.store.profile("proton").endpoint_host
    other = PROTON_CONF.replace(first_host, "203.0.113.77")
    entry = manager.add_server("proton", write(tmp_path, "protonvpn-CH-2.conf", other))
    p = manager.store.profile("proton")
    assert [sv["label"] for sv in p.servers] == [first_host, "protonvpn-CH-2"]
    assert p.server_id == "s1" and entry["host"] == "203.0.113.77"
    assert manager.connect("proton").ok
    p = manager.use_server("proton", entry["id"])
    assert p.endpoint_host == "203.0.113.77" and p.server_id == entry["id"]
    assert "proton" in backend.active                      # reconnected
    assert len(p.servers) == 2 and p.label == "Proton VPN"
    with pytest.raises(CatflapError):
        manager.remove_server("proton", entry["id"])        # in use
    manager.remove_server("proton", "s1")
    assert [sv["id"] for sv in manager.servers("proton")] == [entry["id"]]
    manager.remove("proton")
    from catflap.secrets import profile_key
    assert manager.secrets.get(profile_key("proton", "servers")) is None


def test_pick_fastest_on_connect(manager, backend, tmp_path, monkeypatch):
    manager.import_vpn(write(tmp_path, "protonvpn-NL-1.conf", PROTON_CONF), "proton")
    first_host = manager.store.profile("proton").endpoint_host
    entry = manager.add_server("proton", write(tmp_path, "ch.conf",
                                                PROTON_CONF.replace(first_host, "203.0.113.77")))
    manager.set_pick_fastest("proton", True)
    monkeypatch.setattr(manager, "latency", lambda h: 5.0 if h == "203.0.113.77" else 80.0)
    assert manager.connect("proton").ok
    assert manager.store.profile("proton").server_id == entry["id"]
    assert manager.measure_servers("proton") == {"s1": 80.0, entry["id"]: 5.0}


def test_cli_vpn_server_and_diagnostics(manager, tmp_path, capsys):
    from catflap import cli
    manager.import_vpn(write(tmp_path, "protonvpn.conf", PROTON_CONF), "proton")
    host = manager.store.profile("proton").endpoint_host
    f = write(tmp_path, "CH.conf", PROTON_CONF.replace(host, "203.0.113.77"))
    assert cli.main(["vpn-server", "proton", "add", str(f), "--label", "Zurich"], manager=manager) == 0
    assert cli.main(["vpn-server", "proton", "use", "s2"], manager=manager) == 0
    assert cli.main(["vpn-server", "proton", "fastest", "on"], manager=manager) == 0
    out = capsys.readouterr().out
    assert "Zurich" in out and "* s2" in out
    assert manager.store.profile("proton").pick_fastest
    assert cli.main(["diagnostics"], manager=manager) == 0
    assert "CatFlap" in capsys.readouterr().out


def test_diagnostics_survive_a_runner_that_returns_nothing(manager, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda t: "/usr/bin/" + t)   # as if ip etc. exist
    text = diagnostics.collect(manager)
    assert "(no output)" in text
