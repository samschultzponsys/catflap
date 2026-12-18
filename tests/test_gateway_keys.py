"""Gateways' API keys: expiry dates the user gives, and keys the gateway refuses."""

from __future__ import annotations

import datetime as dt

import pytest

from catflap.cli import main as cli
from catflap.drivers import DriverError
from catflap.http import HttpError

TODAY = dt.date(2027, 3, 1)


def test_key_ok(manager):
    assert manager.check_gateway_keys(TODAY) == {}


def test_expiry_warnings(manager):
    manager.set_key_expiry("home-gw", "2027-03-10")
    assert "in 9 days" in manager.check_gateway_keys(TODAY, test=False)["home-gw"]
    manager.set_key_expiry("home-gw", "2027-02-20")
    assert "expired on 2027-02-20" in manager.check_gateway_keys(TODAY, test=False)["home-gw"]
    manager.set_key_expiry("home-gw", "2027-06-01")
    assert manager.check_gateway_keys(TODAY, test=False) == {}
    manager.set_key_expiry("home-gw", None)
    assert manager.key_expiry("home-gw") is None
    with pytest.raises(ValueError):
        manager.set_key_expiry("home-gw", "next tuesday")


@pytest.mark.parametrize("err,bad", [
    (DriverError("UniFi rejected the API key. Create one under Settings"), True),
    (HttpError(401, "Unauthorized", "/x"), True),
    (DriverError("couldn't reach the gateway: timed out"), False),
    (OSError("network unreachable"), False),
])
def test_refused_key(manager, monkeypatch, err, bad):
    class D:
        def list_sites(self):
            raise err
    monkeypatch.setattr(manager, "driver", lambda name: D())
    got = manager.check_gateway_keys(TODAY)
    assert ("home-gw" in got) is bad
    if bad:
        assert "refused the API key" in got["home-gw"]


def test_cli(manager, monkeypatch, capsys):
    monkeypatch.setenv("CATFLAP_API_KEY", "NEWKEY")
    assert cli(["gateway", "set-key", "home-gw", "--expires", "2099-01-31"], manager=manager) == 0
    assert manager.key_expiry("home-gw") == dt.date(2099, 1, 31)
    assert cli(["gateway", "check-keys"], manager=manager) == 0
    assert "API key OK (expires 2099-01-31)" in capsys.readouterr().out


def test_only_reachable_gateways_are_asked(manager, monkeypatch):
    asked = []

    class D:
        def list_sites(self):
            asked.append(1)
            raise HttpError(401, "Unauthorized", "/x")
    monkeypatch.setattr(manager, "driver", lambda name: D())
    assert manager.check_gateway_keys(TODAY, test=set()) == {}      # site not connected
    assert asked == []
    assert "home-gw" in manager.check_gateway_keys(TODAY, test={"home-gw"})
