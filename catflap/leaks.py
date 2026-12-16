"""Leak test after a VPN service connects (setting "vpn_leak_test", on by default).

Three questions, answered in plain words on the connection's card:

* Did the public address change? (The address websites see, before and after.)
* IPv6: do websites that use IPv6 still see the real address? (Most VPN files
  carry IPv4 only; the computer's own IPv6 then goes around the VPN.)
* DNS (Linux): are names looked up through the VPN provider's DNS servers?

Nothing here changes the connection: a failed test is a warning, never a
disconnect, so turning the test off only removes the report.
"""

from __future__ import annotations

import concurrent.futures as _cf
from dataclasses import dataclass
from typing import Callable

from . import checks
from .checks import OK, WARN, INFO, Finding
from .model import Profile

SETTING = "vpn_leak_test"
IP4_URL = "https://api.ipify.org"
IP6_URL = "https://api6.ipify.org"

Lookup = Callable[[str], "str | None"]


@dataclass
class Addresses:
    ip4: str | None = None
    ip6: str | None = None


def public_addresses(lookup: Lookup | None = None, ip4_url: str = IP4_URL,
                     ip6_url: str = IP6_URL) -> Addresses:
    """The public IPv4 and IPv6 addresses websites see right now (None: no answer).
    Both are asked at once, so this takes as long as the slower answer (5 s at most)."""
    fetch = lookup or (lambda url: checks.public_ip(url, timeout=5))

    def get(url: str) -> str | None:
        return fetch(url) if url else None
    with _cf.ThreadPoolExecutor(2) as ex:
        f4, f6 = ex.submit(get, ip4_url), ex.submit(get, ip6_url)
        ip4, ip6 = f4.result(), f6.result()
    if ip6 and ":" not in ip6:
        ip6 = None                    # answered over IPv4: no IPv6 here
    return Addresses(ip4, ip6)


def address_findings(p: Profile, before: Addresses, after: Addresses) -> list[Finding]:
    out: list[Finding] = []
    name = p.display
    if after.ip4 is None:
        out.append(Finding(WARN, "leak-ip", "Leak test: couldn't look up your public address "
                           f"through {name}. Websites may not load; try another server."))
    elif before.ip4 and after.ip4 == before.ip4:
        out.append(Finding(WARN, "leak-ip", f"Leak test: websites still see your real address "
                           f"({after.ip4}), so traffic isn't going through {name}. Disconnect "
                           "and connect again; if it stays the same, run Copy diagnostics "
                           "(Help menu)."))
    else:
        was = f" (was {before.ip4})" if before.ip4 else ""
        out.append(Finding(OK, "leak-ip", f"Leak test: websites now see {after.ip4}{was}."))
    if before.ip6 and after.ip6 == before.ip6:
        out.append(Finding(WARN, "leak-ipv6", "Leak test: IPv6 leak. Websites that use IPv6 "
                           f"still see your real address ({before.ip6}) because this VPN file "
                           "has no IPv6. Download a file with IPv6 from your provider, or turn "
                           "IPv6 off for this network."))
    elif before.ip6:
        out.append(Finding(OK, "leak-ipv6", "Leak test: no IPv6 leak."))
    return out


def dns_findings(p: Profile, entries: list[dict] | None, site_ifnames: set[str]) -> list[Finding]:
    """``entries``: the system's DNS servers per interface (NetworkManager's DnsManager
    Configuration: interface, nameservers, priority), or None when unknown."""
    if not p.vpn_dns:
        return [Finding(INFO, "leak-dns", "Leak test: DNS isn't checked; this VPN service is set "
                        "to use your own DNS servers.")]
    if entries is None:
        return []
    mine = [e for e in entries if e.get("interface") == p.ifname and e.get("nameservers")]
    if not mine:
        return [Finding(WARN, "leak-dns", f"Leak test: DNS leak. {p.display}'s DNS servers "
                        "aren't in use, so websites' names are looked up by your normal DNS "
                        "server (your internet provider can see them). Use Re-apply settings, "
                        "then connect again.")]
    best = min(e.get("priority", 0) for e in mine)
    rivals = [e for e in entries if e.get("interface") not in site_ifnames | {p.ifname}
              and e.get("nameservers") and e.get("priority", 100) <= best]
    if rivals:
        who = ", ".join(sorted({e.get("interface") or "?" for e in rivals}))
        return [Finding(WARN, "leak-dns", f"Leak test: possible DNS leak. Your normal DNS "
                        f"servers ({who}) are used as well as {p.display}'s.")]
    return [Finding(OK, "leak-dns", f"Leak test: names are looked up through {p.display}.")]


def summary(findings: list[Finding]) -> tuple[bool, str] | None:
    """(passed, one line) for the card and tray, or None when no leak test ran."""
    leak = [f for f in findings if f.code.startswith("leak-")]
    if not leak:
        return None
    bad = [f for f in leak if f.level == WARN]
    if bad:
        return False, bad[0].message.replace("Leak test: ", "")
    ip = next((f for f in leak if f.code == "leak-ip"), None)
    tail = ip.message.replace("Leak test: websites now see ", "").split(" (was")[0].rstrip(".") \
        if ip else ""
    return True, "Leak test passed" + (f" · websites see {tail}" if tail else "")
