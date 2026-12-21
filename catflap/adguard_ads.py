"""Why AdGuard for Linux lets through ads that AdGuard for Windows blocks.

AdGuard for Windows works out of the box: it filters every browser automatically,
blocks the browsers' own encrypted DNS, comes with its recommended filter lists on
and keeps QUIC (HTTP/3) from slipping past. ``adguard-cli`` on Linux ships with
much less switched on. :func:`blocking_report` checks each difference and says
how to close it, and :func:`apply` does the fixes, using ``adguard-cli``'s own
commands (``config set``, ``filters add/enable``, ``userscripts enable``,
``dns filters add``) wherever it has one.

The differences, roughly in order of how many ads they let through:

* **Manual proxy mode** (adguard-cli's default): only apps set to use AdGuard's
  proxy are filtered. Browsers normally aren't, so they get every ad. Automatic
  mode filters the whole computer the way the Windows app does.
* **Ad blocking or HTTPS filtering switched off**: nearly every ad comes over HTTPS.
* **Filter lists**: the Windows app turns on AdGuard Base, Tracking Protection,
  URL Tracking and Quick Fixes. Quick Fixes in particular matters for YouTube.
* **AdGuard Extra** (a userscript that stops sites from re-inserting ads).
* **HTTP/3**: Chrome-family browsers refuse AdGuard's certificate over QUIC, so
  filtering it isn't possible. Blocking it makes them use HTTP/2, which is filtered.
* **DNS filtering and ECH**: with Encrypted Client Hello a browser hides which
  site it's opening, and AdGuard has to pass the connection through unfiltered.
  DNS filtering with ``block_ech`` stops sites from offering ECH.
* **The browsers' own encrypted DNS** (Firefox DNS over HTTPS, Chrome "Secure
  DNS"): goes around AdGuard's DNS filtering and brings ECH back.
* **Browsers AdGuard doesn't know** (Zen, Floorp, Thorium, ...): AdGuard filters
  HTTPS only for the browsers in its ``browsers.yaml``; the rest are left alone.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Callable

from . import adguard
from .adguard import BAD, INFO, OK, AdGuard, AdGuardError, Report

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Filters the Windows app has on by default (matched by title, so ids needn't be known).
RECOMMENDED_FILTERS = (
    ("AdGuard Base filter", "removes ads"),
    ("AdGuard Tracking Protection filter", "blocks trackers"),
    ("AdGuard URL Tracking filter", "strips tracking from links"),
    ("AdGuard Quick Fixes filter", "AdGuard's fast fixes for ad-blocking breakage, YouTube included"),
)
USEFUL_ADS = "AdGuard Useful Ads filter"         # unblocks search ads and self-promotion
# AdGuard's own filter ids (stable across versions and languages). Used when a title in
# the catalogue reads differently, and to add filters by id, which adguard-cli prefers.
FILTER_IDS = {"AdGuard Base filter": "2", "AdGuard Tracking Protection filter": "3",
              "AdGuard URL Tracking filter": "17", "AdGuard Quick Fixes filter": "24",
              USEFUL_ADS: "10"}
EXTRA = "AdGuard Extra"
DNS_FILTER = "AdGuard DNS filter"

# Process names of browsers (as ``ps -o comm`` shows them: at most 15 characters).
BROWSER_PROCESSES = (
    "firefox", "firefox-bin", "firefox-esr", "librewolf", "waterfox", "floorp", "zen", "zen-bin",
    "mullvadbrowser", "chrome", "google-chrome", "chromium", "chromium-browse", "brave",
    "brave-browser", "vivaldi-bin", "opera", "msedge", "thorium", "helium", "cromite",
    "yandex_browser", "epiphany", "falkon", "qutebrowser", "palemoon", "basilisk",
)

# Firefox-family profile folders (prefs.js lives next to cert9.db).
FIREFOX_PROFILES = (
    "~/.mozilla/firefox/*/prefs.js", "~/.config/mozilla/firefox/*/prefs.js",
    "~/.librewolf/*/prefs.js", "~/.floorp/*/prefs.js", "~/.zen/*/prefs.js",
    "~/.waterfox/*/prefs.js", "~/.var/app/*/.mozilla/firefox/*/prefs.js",
    "~/.var/app/*/config/mozilla/firefox/*/prefs.js", "~/.var/app/*/.librewolf/*/prefs.js",
    "~/.var/app/*/.floorp/*/prefs.js", "~/.var/app/*/.zen/*/prefs.js",
)
CHROME_LOCAL_STATE = (
    ("~/.config/google-chrome/Local State", "Google Chrome"),
    ("~/.config/chromium/Local State", "Chromium"),
    ("~/.config/BraveSoftware/Brave-Browser/Local State", "Brave"),
    ("~/.config/microsoft-edge/Local State", "Microsoft Edge"),
    ("~/.config/vivaldi/Local State", "Vivaldi"),
    ("~/.var/app/com.google.Chrome/config/google-chrome/Local State", "Google Chrome (Flatpak)"),
    ("~/.var/app/org.chromium.Chromium/config/chromium/Local State", "Chromium (Flatpak)"),
    ("~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Local State", "Brave (Flatpak)"),
)
FIREFOX_DOH_OFF = ('user_pref("network.trr.mode", 5);\n'
                   'user_pref("doh-rollout.disable-heuristics", true);\n')


# ============================================================ reading adguard-cli
def clean(text: str) -> str:
    return _ANSI.sub("", adguard.split_notice(text)[0])


def config_value(ag: AdGuard, key: str) -> str | None:
    """A scalar from proxy.yaml (``adguard-cli config get``), or None if it has no such key.

    adguard-cli prints ``key = value``; older versions print only the value."""
    text = clean(ag.config_get(key))
    if not text or "not found" in text.lower() or "not a separate setting" in text.lower():
        return None
    m = re.search(r"^\s*" + re.escape(key) + r"\s*[=:]\s*(.*?)\s*$", text, re.M)
    value = m.group(1) if m else text.strip().splitlines()[-1].strip()
    return value.strip("'\"")


def config_bool(ag: AdGuard, key: str) -> bool | None:
    v = config_value(ag, key)
    if v is None:
        return None
    v = v.lower()
    return True if v in ("true", "yes", "on", "1") else False if v in ("false", "no", "off", "0") else None


@dataclass
class Listed:
    id: str
    title: str
    enabled: bool


_ROW = re.compile(r"^\s*\[(x|X| )\]\s*\|\s*(?:(-?\d+)\s*\|\s*)?(?:Title:\s*)?(.+?)(?:\s{2,}\S.*)?$")


def parse_list(text: str) -> list[Listed]:
    """Rows of ``filters list``, ``dns filters list`` or ``userscripts list``:
    ``[x] |  2 | AdGuard Base filter   2026-07-29 20:24:45`` or
    ``[x] | Title: AdGuard Extra   2026-08-15 11:44:02``."""
    out = []
    for line in clean(text).splitlines():
        m = _ROW.match(line)
        if m:
            out.append(Listed(m.group(2) or "", m.group(3).strip(), m.group(1) != " "))
    return out


def _norm(title: str) -> str:
    t = re.sub(r"\s+", " ", title.lower()).strip()
    return re.sub(r" (filter|list)$", "", t)


def find(rows: list[Listed], title: str) -> Listed | None:
    """The row for ``title``: by name (ignoring case, spacing and a trailing "filter"),
    else by AdGuard's usual id for it."""
    t = _norm(title)
    hit = next((r for r in rows if _norm(r.title) == t), None)
    fid = FILTER_IDS.get(title)
    if hit is None and fid:
        hit = next((r for r in rows if r.id == fid), None)
    return hit


def _list(ag: AdGuard, *args: str) -> list[Listed]:
    r = ag.run(*args, timeout=60)
    rows = parse_list(r.out) if r.rc == 0 else []
    if not rows:     # into CatFlap's log, so Copy diagnostics shows what AdGuard said
        print(f"catflap: adguard-cli {' '.join(args)} gave no rows (exit {r.rc}): "
              f"{clean(r.text)[:600]!r}", file=sys.stderr)
    return rows


def wait_on(ag: AdGuard, seconds: float = 15, sleep=time.sleep) -> adguard.CliStatus:
    """AdGuard's status once it's running, or after ``seconds`` if it doesn't come up."""
    end = time.monotonic() + seconds
    while True:
        st = ag.status()
        if st.state == adguard.ON or time.monotonic() >= end:
            return st
        sleep(1)


def not_running(ag: AdGuard, st: adguard.CliStatus) -> str:
    """AdGuard didn't come (back) up: start it in a terminal, where its reason (or a
    password prompt) is visible, and say so."""
    said = clean(st.text).strip()
    print(f"catflap: AdGuard isn't running after a fix: {said[:600]!r}", file=sys.stderr)
    head = "AdGuard didn't stay on" + (f" (it says: “{said[:200]}”)" if said else "") + ". "
    if adguard.open_terminal(ag.host, ag.argv("start"), "AdGuard: start"):
        return (head + "A terminal opened running 'adguard-cli start' so you can see why, or "
                "type your password if it asks. When it's running, click Check again.")
    return head + "Run 'adguard-cli start' in a terminal to see why."


# ============================================================ browsers
def running_processes(host: adguard.Host) -> set[str]:
    r = host.run(["ps", "-eo", "comm="], timeout=10)
    return {line.strip() for line in r.out.splitlines() if line.strip()} if r.rc == 0 else set()


def app_names(yaml_text: str) -> list[str]:
    return [m.group(1) for m in re.finditer(r"^\s*-?\s*name:\s*['\"]?([^'\"\n#]+?)['\"]?\s*$",
                                            yaml_text, re.M)]


def unlisted_browsers(running: set[str], known: list[str]) -> list[str]:
    """Running browsers no rule names (``*`` doesn't count: it's the catch-all)."""
    pats = [k for k in known if k.strip() != "*"]
    return sorted(p for p in running if p in BROWSER_PROCESSES
                  and not any(fnmatch.fnmatch(p, k) for k in pats))


_PREF = re.compile(r'user_pref\("([^"]+)",\s*([^)]*?)\);')


def firefox_prefs(text: str) -> dict[str, str]:
    return {m.group(1): m.group(2).strip().strip('"') for m in _PREF.finditer(text)}


def firefox_uses_doh(prefs: dict[str, str]) -> bool:
    mode = prefs.get("network.trr.mode")
    if mode is not None:
        return mode in ("2", "3")
    # Firefox's own rollout turns DoH on without setting network.trr.mode.
    return prefs.get("doh-rollout.mode") in ("2", "3") or (
        prefs.get("doh-rollout.enabled") == "true" and prefs.get("doh-rollout.disable-heuristics") != "true")


def profile_label(path: str) -> str:
    d = os.path.dirname(path)
    prof = os.path.basename(d)
    if "/.var/app/" in d:
        app = d.split("/.var/app/", 1)[1].split("/", 1)[0]
        name = adguard.FLATPAK_NAMES.get(app, f"{app} (Flatpak)")
    else:
        name = next((n for k, n in (("librewolf", "LibreWolf"), ("floorp", "Floorp"), ("/.zen/", "Zen"),
                                    ("waterfox", "Waterfox")) if k in d), "Firefox")
    return f"{name} · profile {prof.split('.', 1)[-1] if '.' in prof else prof}"


# ============================================================ the report
TRUST_GUARDED = ("proxy_mode=auto", "https_filtering.enabled=true")


def trust_row(ag: AdGuard, rep: Report, st: adguard.CliStatus) -> bool:
    """Add the "browsers trust AdGuard's certificate" row. True if nothing's missing."""
    host = ag.host
    try:
        ca = adguard.find_ca(ag, st)
    except Exception as e:  # noqa: BLE001
        print(f"catflap: couldn't read AdGuard's certificate: {e}", file=sys.stderr)
        ca = None
    if ca is None:
        rep.add("trust", "Browsers trust AdGuard's certificate", BAD,
                "AdGuard's certificate couldn't be found, so browsers can't trust it: with HTTPS "
                "filtering on, every site would show \"Your connection is not private\". "
                "Create and install it first.", fix="cert", fix_label="Run AdGuard's certificate setup")
        return False
    missing = adguard.untrusting_browsers(host, ca)
    if not missing:
        rep.add("trust", "Browsers trust AdGuard's certificate", OK, "Yes.")
        return True
    certutil = host.which("certutil")
    rep.add("trust", "Browsers trust AdGuard's certificate", BAD,
            "Not yet: " + ", ".join(s.name for s in missing) + ". With HTTPS filtering on, these "
            "show \"Your connection is not private\" (NET::ERR_CERT_AUTHORITY_INVALID) on every "
            "site. Chrome-family browsers only trust certificates in their own list (~/.pki/nssdb), "
            "not the system's." + ("" if certutil else " Adding it needs 'certutil': install "
                                    "nss-tools (Fedora) or libnss3-tools (Debian/Ubuntu)."),
            fix="trust" if certutil else "", fix_label="Add it to these browsers",
            target="|".join(s.path for s in missing))
    return False


def blocking_report(ag: AdGuard, ps: Callable[[adguard.Host], set[str]] = running_processes) -> Report:
    """Every setting that makes AdGuard for Linux block less than AdGuard for Windows."""
    rep = Report()
    host = ag.host
    st = ag.status()
    if st.state in (adguard.MISSING, adguard.NO_ACCESS):
        rep.add("adguard", "AdGuard for Linux", BAD, adguard.LABELS[st.state])
        return rep
    rep.add("adguard", "AdGuard protection", OK if st.state == adguard.ON else BAD,
            "Running." if st.state == adguard.ON else
            adguard.LABELS.get(st.state, st.state) + ": nothing is blocked until it's turned on.",
            fix="" if st.state == adguard.ON else "start", fix_label="Turn on")

    # 0. Browsers must trust AdGuard's certificate before it filters their HTTPS, or every
    #    site shows "Your connection is not private".
    trust_row(ag, rep, st)

    # 0b. Starting with the computer (AdGuard for Windows does; adguard-cli only with its
    #     boot service, and in automatic mode it needs root to start at all)
    try:
        svc = adguard.service_installed(host)
    except Exception:  # noqa: BLE001
        svc = None
    if svc is True:
        rep.add("service", "Starts with the computer", OK, "AdGuard's boot service is installed.")
    elif svc is False:
        rep.add("service", "Starts with the computer", BAD,
                "AdGuard's boot service isn't installed, so after every restart nothing blocks ads "
                "until AdGuard is started by hand (in automatic mode that needs your password). "
                "Installing it asks for your password once.",
                fix="service", fix_label="Start it with the computer")

    # 1. Proxy mode
    mode = ag.proxy_mode()
    auto = st.details.get("auto")
    if mode == "manual" or (not mode and auto is False):
        rep.add("mode", "Filtering the whole computer", BAD,
                "AdGuard is in manual proxy mode (its default on Linux): only apps set up to use its "
                "proxy are filtered, so your browsers aren't, and HTTP/3 goes around it completely. "
                "The Windows app filters everything automatically. Automatic mode does the same here.",
                fix="config", fix_label="Switch to automatic", target="proxy_mode=auto")
    else:
        rep.add("mode", "Filtering the whole computer", OK, "Automatic mode: all browsers are filtered.")

    # 2. Master switches
    for key, title, why in (("ad_blocking_enabled", "Ad blocking", "ads aren't removed at all"),
                            ("https_filtering.enabled", "HTTPS filtering",
                             "AdGuard can't see inside HTTPS, which carries nearly every ad")):
        on = config_bool(ag, key)
        if on is False:
            rep.add(key, title, BAD, f"Switched off: {why}.", fix="config", fix_label="Turn on",
                    target=f"{key}=true")
        elif on:
            rep.add(key, title, OK, "On.")

    # 3. Filter lists
    catalog = _list(ag, "filters", "list", "--all")
    installed = _list(ag, "filters", "list")
    rows = catalog or installed
    if rows:
        def on(title: str) -> bool:
            return any(r is not None and r.enabled for r in (find(installed, title), find(catalog, title)))
        # A list this AdGuard's catalogue doesn't have can't be turned on: say so, don't nag.
        absent = [t for t, _ in RECOMMENDED_FILTERS
                  if catalog and not on(t) and find(catalog, t) is None and find(installed, t) is None]
        missing = [(t, why) for t, why in RECOMMENDED_FILTERS if not on(t) and t not in absent]
        if absent:
            rep.add("filters_absent", "Filter lists AdGuard doesn't offer here", INFO,
                    "Not in this AdGuard's catalogue (adguard-cli filters list --all), so they "
                    "can't be turned on: " + ", ".join(absent) + ".")
        if missing:
            names = "; ".join(f"{t} ({why})" for t, why in missing)
            rep.add("filters", "Filter lists", BAD,
                    f"Not on (the Windows app has them on): {names}.", fix="filters",
                    fix_label="Turn them on", target="|".join(t for t, _ in missing))
        else:
            have = [t.replace("AdGuard ", "").replace(" filter", "") for t, _ in RECOMMENDED_FILTERS
                    if t not in absent]
            rep.add("filters", "Filter lists", OK, ", ".join(have) + " are on.")
        ua = find(rows, USEFUL_ADS)
        if ua and ua.enabled:
            rep.add("useful_ads", "Search ads", INFO,
                    "The Useful Ads filter is on, so ads in search results and sites' own promotions "
                    "are allowed through on purpose. Turn it off to block those too.",
                    fix="filter_off", fix_label="Block them too", target=USEFUL_ADS)
    else:
        rep.add("filters", "Filter lists", INFO, "Couldn't read AdGuard's filter lists "
                "(adguard-cli filters list).")

    # 4. AdGuard Extra
    scripts = _list(ag, "userscripts", "list")
    extra = next((s for s in scripts if s.title.lower().startswith(EXTRA.lower())), None)
    if extra and not extra.enabled:
        rep.add("extra", EXTRA, BAD, "Off. It stops sites that re-insert ads after they're blocked "
                "and that complain about ad blockers.", fix="userscript", fix_label="Turn on",
                target=EXTRA)
    elif extra:
        rep.add("extra", EXTRA, OK, "On.")

    # 5. HTTP/3
    h3 = config_bool(ag, "https_filtering.http3_filtering_enabled")
    if h3 and mode != "manual":
        rep.add("http3", "HTTP/3 (QUIC)", BAD,
                "AdGuard tries to filter HTTP/3, but Chrome, Brave, Edge and other Chrome-family "
                "browsers won't accept its certificate there. Blocking HTTP/3 makes every browser "
                "use HTTP/2, which AdGuard filters reliably.", fix="config",
                fix_label="Block HTTP/3", target="https_filtering.http3_filtering_enabled=false")
    elif h3 is False:
        rep.add("http3", "HTTP/3 (QUIC)", OK, "Blocked, so browsers use HTTP/2, which is filtered.")

    # 6. DNS filtering and ECH
    dns = config_bool(ag, "dns_filtering.enabled")
    if dns is False:
        rep.add("dns", "DNS filtering", BAD,
                "Off (its default on Linux; the Windows app has it on). It blocks ad and tracker "
                "servers for every app, not only browsers, and lets AdGuard stop sites from using "
                "Encrypted Client Hello, which hides pages from HTTPS filtering.",
                fix="dns", fix_label="Turn on", target="")
    elif dns:
        dns_rows = _list(ag, "dns", "filters", "list")
        f = find(dns_rows, DNS_FILTER)
        if dns_rows and not (f and f.enabled):
            rep.add("dns", "DNS filtering", BAD, f"On, but the {DNS_FILTER} isn't, so it blocks "
                    "nothing.", fix="dns", fix_label=f"Turn on {DNS_FILTER}")
        else:
            rep.add("dns", "DNS filtering", OK, "On.")
    if dns is not None:
        ech = config_bool(ag, "dns_filtering.block_ech")
        if ech is False:
            rep.add("ech", "Encrypted Client Hello", BAD,
                    "Not blocked. Sites that offer it (many on Cloudflare) can hide which page the "
                    "browser opens, and AdGuard then passes them through without removing ads.",
                    fix="config", fix_label="Block it", target="dns_filtering.block_ech=true")
        elif ech:
            rep.add("ech", "Encrypted Client Hello", OK, "Blocked, so pages stay filterable.")

    # 7. Browsers AdGuard doesn't know
    cfg = ag.config_location()
    text = (host.read(cfg) or b"").decode(errors="replace") if cfg else ""
    if text and adguard.browsers_only(text) and mode != "manual":
        known = app_names(text)
        listed = os.path.join(os.path.dirname(cfg), "browsers.yaml")
        known += app_names((host.read(listed) or b"").decode(errors="replace"))
        for name in unlisted_browsers(ps(host), known):
            rep.add("browser", f"Browser '{name}'", BAD,
                    "Running, but not in AdGuard's list of browsers, so its HTTPS (and the ads in "
                    "it) isn't filtered.", fix="app", fix_label="Filter it", target=name)

    # 8. Browsers' own encrypted DNS
    for path in host.glob(list(FIREFOX_PROFILES)):
        d = os.path.dirname(path)
        prefs = firefox_prefs((host.read(path) or b"").decode(errors="replace"))
        prefs.update(firefox_prefs((host.read(os.path.join(d, "user.js")) or b"").decode(errors="replace")))
        if firefox_uses_doh(prefs):
            rep.add("doh", profile_label(path), BAD,
                    "Uses its own encrypted DNS (DNS over HTTPS), which goes around AdGuard's DNS "
                    "filtering and lets sites hide pages from it with Encrypted Client Hello.",
                    fix="firefox_doh", fix_label="Use AdGuard's DNS", target=d)
    for path, name in CHROME_LOCAL_STATE:
        full = str(host.home()) + path[1:]
        raw = host.read(full)
        if not raw:
            continue
        try:
            mode_ = (json.loads(raw).get("dns_over_https") or {}).get("mode")
        except (ValueError, AttributeError):
            continue
        if mode_ == "secure":
            rep.add("doh", name, BAD,
                    "\"Use secure DNS\" is set to a fixed provider, which goes around AdGuard's DNS "
                    "filtering. Turn it off in Settings → Privacy and security → Security → Use "
                    "secure DNS (CatFlap can't change it while the browser may be running).")
    return rep


# ============================================================ fixes
def _set(ag: AdGuard, target: str) -> None:
    key, value = target.split("=", 1)
    ag._act("config", "set", key, value, timeout=60)


def apply(ag: AdGuard, check: adguard.Check, restart: bool = True) -> str:
    """Do what a check's fix button says. Returns a message for the user."""
    f, t = check.fix, check.target
    if f == "trust":
        ca = adguard.find_ca(ag)
        if ca is None:
            raise AdGuardError("AdGuard's certificate couldn't be found: run 'adguard-cli cert'.")
        pem = adguard.save_ca(ca)
        for path in t.split("|"):
            adguard.fix_nss(ag.host, path, pem)
        return "Added. Restart those browsers (close every window) for it to take effect."
    if f == "cert":
        try:
            return adguard.make_cert(ag)
        except adguard.NeedsTerminal:
            pass
        if not adguard.open_terminal(ag.host, ag.argv("cert"), "AdGuard: certificate"):
            raise AdGuardError("no terminal app found: run 'adguard-cli cert' in a terminal.")
        return "Finish the certificate setup in the terminal, then run this check again."
    if f == "config" and t in TRUST_GUARDED:
        st = ag.status()
        ca = adguard.find_ca(ag, st)
        missing = adguard.untrusting_browsers(ag.host, ca) if ca is not None else None
        if missing is None or missing:
            raise AdGuardError(
                "not changed: " + ("AdGuard's certificate wasn't found" if missing is None else
                                   "these browsers don't trust AdGuard's certificate yet: "
                                   + ", ".join(s.name for s in missing))
                + ", so every site would show \"Your connection is not private\". Fix "
                "\"Browsers trust AdGuard's certificate\" first.")
    if f == "service":
        return adguard.install_service(ag)
    if f == "start":
        ag.start()
        st = wait_on(ag)
        return "AdGuard is on." if st.state == adguard.ON else not_running(ag, st)
    if f == "config":
        _set(ag, t)
        msg = f"Set {t.replace('=', ' to ')}."
    elif f == "filters":
        rows = _list(ag, "filters", "list", "--all")
        installed = _list(ag, "filters", "list")
        add, enable = [], []
        for title in t.split("|"):
            r = find(installed, title) or find(rows, title)
            fid = (r.id if r and r.id else "") or FILTER_IDS.get(title, "")
            if not fid:
                raise AdGuardError(f"AdGuard doesn't offer '{title}' (adguard-cli filters list --all).")
            (enable if find(installed, title) else add).append(fid)
        said = []
        for verb, ids in (("add", add), ("enable", enable)):
            if ids:
                try:
                    said.append(clean(ag._act("filters", verb, *ids, timeout=300)).strip())
                except AdGuardError as e:
                    raise AdGuardError(f"adguard-cli filters {verb} {' '.join(ids)} failed: {e}") from e
        # adguard-cli reports many failures with exit code 0, so look at the result.
        now = _list(ag, "filters", "list")
        off = [title for title in t.split("|") if not ((r := find(now, title)) and r.enabled)]
        done = [title for title in t.split("|") if title not in off]
        if off:
            print(f"catflap: filters still off after adding: {off}; adguard-cli said {said!r}",
                  file=sys.stderr)
            raise AdGuardError(
                ("Turned on: " + ", ".join(done) + ". " if done else "")
                + "Still off: " + ", ".join(off) + ". AdGuard said: “"
                + (" ".join(x for x in said if x)[:300] or "nothing") + "”.")
        msg = "Turned on: " + ", ".join(done) + "."
    elif f == "filter_off":
        r = find(_list(ag, "filters", "list"), t)
        if r is None:
            return f"{t} is already off."
        ag._act("filters", "disable", r.id, timeout=120)
        msg = f"Turned off {t}."
    elif f == "userscript":
        ag._act("userscripts", "enable", t, timeout=60)
        msg = f"Turned on {t}."
    elif f == "dns":
        _set(ag, "dns_filtering.enabled=true")
        rows = _list(ag, "dns", "filters", "list")
        have = find(rows, DNS_FILTER)
        if have is None:
            r = find(_list(ag, "dns", "filters", "list", "--all"), DNS_FILTER)
            if r is None:
                raise AdGuardError(f"AdGuard doesn't offer the {DNS_FILTER} "
                                   "(adguard-cli dns filters list --all).")
            ag._act("dns", "filters", "add", r.id, timeout=300)
        elif not have.enabled:
            ag._act("dns", "filters", "enable", have.id, timeout=120)
        msg = f"DNS filtering is on, with the {DNS_FILTER}."
    elif f == "app":
        adguard.exclude_app(ag, t, "default")
        return f"AdGuard now filters {t} like its other browsers. Restart {t}."
    elif f == "firefox_doh":
        path = os.path.join(t, "user.js")
        old = ag.host.read(path) or b""
        if FIREFOX_DOH_OFF.encode() not in old:
            sep = b"" if not old or old.endswith(b"\n") else b"\n"
            ag.host.write(path, old + sep + b"// Added by CatFlap: let AdGuard filter DNS\n"
                          + FIREFOX_DOH_OFF.encode())
        return "Done. Restart that browser for it to take effect."
    else:
        raise AdGuardError(f"nothing to fix for {check.title}")
    if restart and ag.status().state == adguard.ON:
        ag.restart()
        msg += " AdGuard restarted to use it."
    return msg


def apply_all(ag: AdGuard, rep: Report) -> list[str]:
    """Every fix in the report, restarting AdGuard once at the end."""
    out = []
    for c in rep.problems:
        if c.fix:
            try:
                out.append(f"{c.title}: {apply(ag, c, restart=False)}")
            except AdGuardError as e:
                out.append(f"{c.title}: couldn't fix ({e})")
    if out and ag.status().state == adguard.ON:
        ag.restart()
        st = wait_on(ag)
        if st.state == adguard.ON:
            out.append("AdGuard restarted to use the changes. Restart your browsers too.")
        else:
            out.append(not_running(ag, st))
    return out
