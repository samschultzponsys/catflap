"""Spotting a tunnel that says "connected" but no longer gets answers.

WireGuard has no connection to lose: when the router stops answering (its
address changed, it rebooted, the internet at either end dropped), the tunnel
stays "connected" and traffic silently goes nowhere.

With a keepalive (CatFlap sets 25 s) a healthy tunnel renews its session with
the router every two minutes, so the router's answers keep arriving. So a
tunnel is *stale* when:

* the last handshake is known (Linux, when ``wg`` may read it) and is older
  than WireGuard's 3-minute session lifetime, or
* otherwise, nothing has been received for 3 minutes while this computer kept
  sending (keepalives and handshake attempts that get no answer).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

STALE_S = 180          # WireGuard's REJECT_AFTER_TIME: a session older than this is dead


@dataclass
class _Seen:
    rx: int | None
    tx: int | None
    rx_changed: float          # when rx last went up (or when we started watching)
    tx_then: int | None        # tx at that moment


class Watch:
    def __init__(self, stale_s: float = STALE_S):
        self.stale_s = stale_s
        self._seen: dict[str, _Seen] = {}

    def forget(self, name: str) -> None:
        """Start afresh (after connecting or reconnecting)."""
        self._seen.pop(name, None)

    def update(self, name: str, st, now: float | None = None, keepalive: int = 25) -> bool:
        """Record a status reading; True if the tunnel looks dead."""
        now = time.time() if now is None else now
        if st is None or not st.active:
            self._seen.pop(name, None)
            return False
        s = self._seen.get(name)
        if s is None or (st.rx_bytes is not None and s.rx is not None and st.rx_bytes < s.rx):
            s = self._seen[name] = _Seen(st.rx_bytes, st.tx_bytes, now, st.tx_bytes)     # new or restarted
        elif st.rx_bytes is not None and st.rx_bytes != s.rx:
            s.rx, s.rx_changed, s.tx_then = st.rx_bytes, now, st.tx_bytes
        s.tx = st.tx_bytes
        if not keepalive:
            return False       # nothing is sent while idle, so silence proves nothing
        if st.last_handshake:
            return now - st.last_handshake > self.stale_s and now - s.rx_changed > self.stale_s
        if st.rx_bytes is None or st.tx_bytes is None:
            return False
        sent_since = s.tx_then is not None and st.tx_bytes > s.tx_then
        return sent_since and now - s.rx_changed > self.stale_s


def ago(seconds: float) -> str:
    m = int(seconds // 60)
    return f"{m} minute{'s' if m != 1 else ''}" if m else f"{int(seconds)} seconds"
