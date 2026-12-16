"""Connect a VPN service by itself on Wi-Fi you don't trust (optional, off by default).

Settings: "auto_vpn" (on/off), "auto_vpn_profile" (which VPN service) and
"trusted_wifi" (network names where it isn't needed, e.g. home and work).

* On any other Wi-Fi, the VPN service is connected.
* Back on a trusted network (or a cable), it's disconnected again, but only if
  CatFlap connected it by itself: a VPN you connected stays connected.
* Disconnect it yourself on an untrusted network and CatFlap leaves it off
  until you join a different network.
"""

from __future__ import annotations

from dataclasses import dataclass

SETTING = "auto_vpn"
PROFILE = "auto_vpn_profile"
TRUSTED = "trusted_wifi"

CONNECT, DISCONNECT = "connect", "disconnect"


@dataclass
class State:
    ssid: str | None = None              # the Wi-Fi network last seen (None: none / cable)
    seen: bool = False                   # ssid has been looked at at least once
    auto_connected: bool = False         # the VPN is on because CatFlap turned it on
    left_off: str | None = None          # network where the user turned it off (or it failed)


def trusted(settings: dict, ssid: str | None) -> bool:
    """Not on Wi-Fi counts as trusted (a cable, or nothing)."""
    return ssid is None or ssid in (settings.get(TRUSTED) or [])


def decide(settings: dict, ssid: str | None, vpn_active: bool, state: State) -> str | None:
    """What to do now: CONNECT, DISCONNECT or None. Updates ``state``'s network."""
    if not state.seen or ssid != state.ssid:
        state.seen, state.ssid, state.left_off = True, ssid, None
    if not settings.get(SETTING) or not settings.get(PROFILE):
        return None
    if trusted(settings, ssid):
        if vpn_active and state.auto_connected:
            return DISCONNECT
        if not vpn_active:
            state.auto_connected = False
        return None
    if not vpn_active and state.left_off != ssid:
        return CONNECT
    return None


def user_toggled(state: State, connected: bool) -> None:
    """The user connected or disconnected the VPN service by hand."""
    state.auto_connected = False
    if not connected:
        state.left_off = state.ssid
