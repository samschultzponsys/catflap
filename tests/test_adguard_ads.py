"""'Why am I still seeing ads?': AdGuard for Linux settings compared with the Windows app."""

from __future__ import annotations

import json
import sys

import pytest

from catflap import adguard, adguard_ads
from catflap.adguard import BAD, INFO, OK

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="adguard-cli is Linux only")

ALL_FILTERS = """\x1b[1m    |           ID | Title                                   Last update        \x1b[0m
\x1b[1mAd blocking\x1b[0m
[x] |            2 | AdGuard Base filter                     2026-07-29 20:24:45
[ ] |           10 | AdGuard Useful Ads filter               2026-07-29 20:24:45
[ ] |           24 | AdGuard Quick Fixes filter              2026-07-29 20:24:45
\x1b[1mPrivacy\x1b[0m
[x] |            3 | AdGuard Tracking Protection filter      2026-07-29 20:24:45
[ ] |           17 | AdGuard URL Tracking filter             2026-07-29 20:24:45
"""
DNS_ALL = """[ ] |            1 | AdGuard DNS filter                      2026-07-29 20:24:45
[ ] |            2 | AdAway Default Blocklist                2026-07-29 20:24:45
"""
PROXY_YAML = """proxy_mode: manual
apps:
  - name: '*'
    action: bypass_https
"""


class FakeHost(adguard.Host):
    def __init__(self, home, procs=()):
        super().__init__(flatpak=False)
        self._home, self.procs = home, set(procs)

    def home(self):
        return self._home


class FakeAg(adguard.AdGuard):
    """adguard-cli as it comes out of the box on Linux."""

    def __init__(self, host, cfg_path):
        super().__init__(host)
        self.cfg_path = str(cfg_path)
        self.state = adguard.ON
        self.config = {"proxy_mode": "manual", "ad_blocking_enabled": "true",
                       "https_filtering.enabled": "true",
                       "https_filtering.http3_filtering_enabled": "true",
                       "dns_filtering.enabled": "false", "dns_filtering.block_ech": "false"}
        self.filters = {r.id: r for r in adguard_ads.parse_list(ALL_FILTERS)}
        self.installed = {"2", "3"}
        self.dns = {r.id: r for r in adguard_ads.parse_list(DNS_ALL)}
        self.extra = False
        self.calls: list[tuple] = []

    def path(self, refresh=False):
        return "/usr/local/bin/adguard-cli"

    def status(self):
        return adguard.CliStatus(self.state, "", None, {"auto": self.config["proxy_mode"] == "auto"})

    def config_location(self):
        return self.cfg_path

    def run(self, *args, timeout=30):
        self.calls.append(args)
        R = adguard.Result
        if args[:2] == ("config", "get"):
            v = self.config.get(args[2])
            return R(0, f"{args[2]} = {v}" if v is not None else f"'{args[2]}' not found")
        if args[:2] == ("config", "set"):
            self.config[args[2]] = args[3]
            return R(0, f"{args[2]} = {args[3]}")
        if args[0] == "filters":
            if args[1] == "list":
                rows = self.filters.values() if "--all" in args else \
                    [r for r in self.filters.values() if r.id in self.installed]
                return R(0, "\n".join(f"[{'x' if r.enabled else ' '}] | {r.id:>12} | {r.title:<40}2026-01-01"
                                      for r in rows))
            for i in args[2:]:
                if args[1] in ("add", "enable"):
                    self.installed.add(i)
                    self.filters[i].enabled = True
                elif args[1] == "disable":
                    self.filters[i].enabled = False
            return R(0, "ok")
        if args[0] == "userscripts":
            if args[1] == "list":
                return R(0, f"[{'x' if self.extra else ' '}] | Title: AdGuard Extra        2026-08-15 11:44:02")
            self.extra = args[1] == "enable"
            return R(0, "ok")
        if args[:2] == ("dns", "filters"):
            if args[2] == "list":
                rows = self.dns.values() if "--all" in args else [r for r in self.dns.values() if r.enabled]
                return R(0, "\n".join(f"[{'x' if r.enabled else ' '}] | {r.id:>12} | {r.title:<40}2026-01-01"
                                      for r in rows))
            self.dns[args[3]].enabled = True
            return R(0, "ok")
        if args[0] in ("restart", "start"):
            self.state = adguard.ON
            return R(0, "Restarted")
        return R(2, "", f"unknown {args}")


@pytest.fixture(autouse=True)
def trusted(monkeypatch):
    """Browsers trust AdGuard's certificate unless a test says otherwise."""
    state = {"missing": []}
    monkeypatch.setattr(adguard, "find_ca", lambda ag, st=None, *a, **k: object())
    monkeypatch.setattr(adguard, "untrusting_browsers", lambda host, ca: list(state["missing"]))
    monkeypatch.setattr(adguard, "service_installed", lambda host: state.get("service", True))
    return state


@pytest.fixture
def setup(tmp_path):
    home = tmp_path / "home"
    prof = home / ".mozilla/firefox/abc.default-release"
    prof.mkdir(parents=True)
    (prof / "prefs.js").write_text('user_pref("doh-rollout.mode", 2);\n'
                                   'user_pref("browser.startup.page", 3);\n')
    chrome = home / ".config/google-chrome"
    chrome.mkdir(parents=True)
    (chrome / "Local State").write_text(json.dumps({"dns_over_https": {"mode": "secure"}}))
    cfgdir = tmp_path / "ag"
    cfgdir.mkdir()
    (cfgdir / "proxy.yaml").write_text(PROXY_YAML)
    (cfgdir / "browsers.yaml").write_text("apps:\n  - name: firefox\n    action: default\n"
                                          "  - name: 'chrom*'\n    action: default\n")
    host = FakeHost(home)
    ag = FakeAg(host, cfgdir / "proxy.yaml")
    return ag, prof


def ps(_host):
    return {"firefox", "zen-bin", "chromium", "bash"}


def by_key(rep):
    out: dict[str, list] = {}
    for c in rep.checks:
        out.setdefault(c.key, []).append(c)
    return out


def test_parse_lists():
    rows = adguard_ads.parse_list(ALL_FILTERS)
    assert [(r.id, r.title, r.enabled) for r in rows][:2] == [
        ("2", "AdGuard Base filter", True), ("10", "AdGuard Useful Ads filter", False)]
    extra = adguard_ads.parse_list("[x] | Title: AdGuard Extra        2026-08-15 11:44:02")
    assert extra[0].title == "AdGuard Extra" and extra[0].enabled


def test_out_of_the_box_linux_shows_every_gap(setup):
    ag, _ = setup
    ag.config["proxy_mode"] = "manual"
    rep = adguard_ads.blocking_report(ag, ps=ps)
    k = by_key(rep)
    assert k["mode"][0].result == BAD and k["mode"][0].target == "proxy_mode=auto"
    assert k["filters"][0].result == BAD
    assert "URL Tracking" in k["filters"][0].detail and "Quick Fixes" in k["filters"][0].detail
    assert k["extra"][0].result == BAD
    assert k["dns"][0].result == BAD and k["ech"][0].result == BAD
    # In manual mode the browser list doesn't apply, and HTTP/3 is covered by the mode row.
    assert "browser" not in k and "http3" not in k
    doh = {c.title: c for c in k["doh"]}
    assert doh["Firefox · profile default-release"].fix == "firefox_doh"
    assert doh["Google Chrome"].result == BAD and not doh["Google Chrome"].fix


def test_auto_mode_flags_http3_and_unknown_browsers(setup):
    ag, _ = setup
    ag.config["proxy_mode"] = "auto"
    k = by_key(adguard_ads.blocking_report(ag, ps=ps))
    assert k["mode"][0].result == OK
    assert k["http3"][0].result == BAD
    assert [c.target for c in k["browser"]] == ["zen-bin"]       # firefox and chrom* are listed


def test_fix_all_turns_everything_on(setup):
    ag, prof = setup
    rep = adguard_ads.blocking_report(ag, ps=ps)
    lines = adguard_ads.apply_all(ag, rep)
    assert lines[-1].startswith("AdGuard restarted")
    assert ag.config["proxy_mode"] == "auto"
    assert ag.config["dns_filtering.enabled"] == "true" and ag.config["dns_filtering.block_ech"] == "true"
    assert {"17", "24"} <= ag.installed and ag.filters["17"].enabled
    assert ag.dns["1"].enabled and ag.extra
    assert "network.trr.mode\", 5" in (prof / "user.js").read_text()
    assert sum(1 for c in ag.calls if c[0] == "restart") == 1        # once, at the end
    # Second pass: auto mode now, so HTTP/3 and the unknown browser show up; fix those too.
    rep = adguard_ads.blocking_report(ag, ps=ps)
    assert {c.key for c in rep.problems} == {"http3", "browser", "doh"}
    adguard_ads.apply_all(ag, rep)
    rep = adguard_ads.blocking_report(ag, ps=ps)
    assert [c.title for c in rep.problems] == ["Google Chrome"]      # only the user can change that
    assert "zen-bin" in open(ag.cfg_path).read()


def test_useful_ads_is_info_and_can_be_turned_off(setup):
    ag, _ = setup
    ag.installed.add("10")
    ag.filters["10"].enabled = True
    k = by_key(adguard_ads.blocking_report(ag, ps=ps))
    c = k["useful_ads"][0]
    assert c.result == INFO
    adguard_ads.apply(ag, c)
    assert not ag.filters["10"].enabled


def test_firefox_doh_detection():
    f = adguard_ads.firefox_uses_doh
    assert f({"network.trr.mode": "2"}) and f({"network.trr.mode": "3"})
    assert not f({"network.trr.mode": "5"}) and not f({})
    assert f({"doh-rollout.mode": "2"})
    assert not f({"network.trr.mode": "5", "doh-rollout.mode": "2"})


def test_stopped_adguard_offers_to_start(setup):
    ag, _ = setup
    ag.state = adguard.OFF
    c = by_key(adguard_ads.blocking_report(ag, ps=ps))["adguard"][0]
    assert c.result == BAD and c.fix == "start"


def test_filters_found_by_id_when_titles_differ(setup):
    """The catalogue's names can differ from AdGuard's usual ones; its ids don't."""
    ag, _ = setup
    for r in ag.filters.values():
        r.title = r.title.replace("AdGuard ", "").upper()        # e.g. "URL TRACKING FILTER"
    rep = adguard_ads.blocking_report(ag, ps=ps)
    c = by_key(rep)["filters"][0]
    assert c.result == BAD and "URL Tracking" in c.detail and "Base" not in c.detail
    adguard_ads.apply(ag, c, restart=False)
    assert {"17", "24"} <= ag.installed and ag.filters["24"].enabled


def test_filters_added_by_id_when_the_catalogue_cant_be_read(setup, monkeypatch):
    ag, _ = setup
    real = ag.run

    def run(*args, timeout=30):
        if args[:3] == ("filters", "list", "--all"):
            return adguard.Result(1, "", "something went wrong")
        return real(*args, timeout=timeout)
    monkeypatch.setattr(ag, "run", run)
    c = by_key(adguard_ads.blocking_report(ag, ps=ps))["filters"][0]
    adguard_ads.apply(ag, c, restart=False)
    assert ("filters", "add", "17", "24") in ag.calls


def test_adguard_not_coming_back_is_reported_and_started_in_a_terminal(setup, monkeypatch):
    ag, _ = setup
    opened = []
    monkeypatch.setattr(adguard, "open_terminal", lambda host, argv, title="": opened.append(argv) or True)
    monkeypatch.setattr(adguard_ads, "wait_on", lambda ag, seconds=15, sleep=None: adguard.CliStatus(
        adguard.OFF, "The AdGuard proxy server is not running"))
    rep = adguard_ads.blocking_report(ag, ps=ps)
    lines = adguard_ads.apply_all(ag, rep)
    assert "didn't stay on" in lines[-1] and "not running" in lines[-1]
    assert opened and opened[0][-1] == "start"


def test_wait_on_waits_for_it_to_come_up(setup):
    ag, _ = setup
    states = [adguard.OFF, adguard.OFF, adguard.ON]
    ag.status = lambda: adguard.CliStatus(states.pop(0) if len(states) > 1 else states[0])
    slept = []
    assert adguard_ads.wait_on(ag, 30, sleep=slept.append).state == adguard.ON
    assert len(slept) == 2


def test_filter_missing_from_catalogue_is_info_not_a_fix(setup):
    ag, _ = setup
    del ag.filters["24"]                                   # this AdGuard has no Quick Fixes
    k = by_key(adguard_ads.blocking_report(ag, ps=ps))
    assert "Quick Fixes" not in k["filters"][0].detail
    assert k["filters_absent"][0].result == INFO and "Quick Fixes" in k["filters_absent"][0].detail
    adguard_ads.apply(ag, k["filters"][0], restart=False)   # URL Tracking only
    k = by_key(adguard_ads.blocking_report(ag, ps=ps))
    assert k["filters"][0].result == OK


def test_filter_that_wont_turn_on_says_what_adguard_said(setup, monkeypatch):
    ag, _ = setup
    real = ag.run

    def run(*args, timeout=30):
        if args[:2] == ("filters", "add"):
            ag.calls.append(args)
            return adguard.Result(0, "Filter 24 is not available in this version")   # exit 0!
        return real(*args, timeout=timeout)
    monkeypatch.setattr(ag, "run", run)
    c = by_key(adguard_ads.blocking_report(ag, ps=ps))["filters"][0]
    with pytest.raises(adguard.AdGuardError, match="Still off: .*Quick Fixes.*not available"):
        adguard_ads.apply(ag, c, restart=False)


# ============================================================ the browsers must trust AdGuard first
def test_https_isnt_turned_on_while_chrome_doesnt_trust_adguard(setup, trusted, monkeypatch):
    ag, _ = setup
    ag.config["https_filtering.enabled"] = "false"
    chrome = adguard.NssStore("/home/u/.pki/nssdb", "Chrome, Chromium, Brave, Edge, Vivaldi",
                              False, True)
    trusted["missing"] = [chrome]
    monkeypatch.setattr(ag.host, "which", lambda n: None)          # no certutil: can't add it
    rep = adguard_ads.blocking_report(ag, ps)
    row = by_key(rep)["trust"][0]
    assert row.result == BAD and "ERR_CERT_AUTHORITY_INVALID" in row.detail and not row.fix
    lines = adguard_ads.apply_all(ag, rep)
    assert ag.config["https_filtering.enabled"] == "false"         # left off: would break every site
    assert ag.config["proxy_mode"] == "manual"
    assert any("Your connection is not private" in line for line in lines)


def test_fix_all_adds_the_certificate_to_chrome_first(setup, trusted, monkeypatch):
    ag, _ = setup
    chrome = adguard.NssStore("/home/u/.pki/nssdb", "Chrome, Chromium, Brave, Edge, Vivaldi",
                              False, True)
    trusted["missing"] = [chrome]
    monkeypatch.setattr(ag.host, "which", lambda n: "/usr/bin/certutil" if n == "certutil" else None)
    added = []

    def fix_nss(host, path, pem):
        added.append(path)
        trusted["missing"] = []

    monkeypatch.setattr(adguard, "fix_nss", fix_nss)
    monkeypatch.setattr(adguard, "save_ca", lambda ca: "/tmp/ca.pem")
    rep = adguard_ads.blocking_report(ag, ps)
    assert rep.problems[0].key in ("adguard", "trust")
    adguard_ads.apply_all(ag, rep)
    assert added == ["/home/u/.pki/nssdb"] and ag.config["proxy_mode"] == "auto"


def test_chrome_doesnt_count_on_the_system_store():
    chrome = adguard.NssStore("/h/.pki/nssdb", "Chrome", False, True)
    firefox = adguard.NssStore("/h/.mozilla/firefox/x", "Firefox", False, False)
    flat = adguard.NssStore("/h/.var/app/org.mozilla.firefox/x", "Firefox (Flatpak)", True, False)
    assert adguard.uses_system_store(firefox, True)
    assert not adguard.uses_system_store(chrome, True)
    assert not adguard.uses_system_store(flat, True)
    assert not adguard.uses_system_store(firefox, False)


def test_boot_service_row_and_fix(setup, trusted, monkeypatch):
    ag, _ = setup
    trusted["service"] = False
    rep = adguard_ads.blocking_report(ag, ps)
    row = by_key(rep)["service"][0]
    assert row.result == BAD and row.fix == "service"
    monkeypatch.setattr(adguard, "install_service", lambda a: "AdGuard now starts with the computer")
    assert "starts with the computer" in adguard_ads.apply(ag, row)
    trusted["service"] = True
    assert by_key(adguard_ads.blocking_report(ag, ps))["service"][0].result == OK
