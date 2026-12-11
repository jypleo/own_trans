import json
import os
from dataclasses import replace

import pytest
import yaml

from own_trans.errors import ConfigError
from own_trans.service import SubscriptionService
from tests.conftest import FakeProvider
from tests.test_service import Clock


def service(settings, provider=None, *, wall=1000, mono=0):
    clock = Clock()
    clock.value = mono
    return SubscriptionService(settings, provider or FakeProvider(), clock, wall_clock=lambda: wall)


def test_restart_serves_before_network_and_reapplies_local_changes(settings):
    first = service(settings)
    assert first.refresh()
    body = first.get()[0]
    second = service(settings, wall=1060, mono=200)
    assert second.get() == (body, True)
    assert second.status()["age_seconds"] == 60
    assert second.provider.calls == 0
    (settings.config_dir / "extra-rules.yaml").write_text('rules: ["DOMAIN,example.org,DIRECT"]')
    third = service(settings, wall=1070)
    assert yaml.safe_load(third.get()[0])["rules"][0] == "DOMAIN,example.org,DIRECT"
    assert third.status()["age_seconds"] == 70
    assert third.refresh()
    assert third.get()[1] is False


def test_cache_expiry_and_clock_rollback_fail_closed(settings):
    service(settings).refresh()
    for now in (1000 + settings.max_stale_seconds + 1, 999):
        restarted = service(settings, wall=now)
        assert not restarted.status()["ready"]
        with pytest.raises(ConfigError):
            restarted.get()


def test_failed_refresh_and_invalid_local_edits_keep_persisted_good(settings):
    original = service(settings)
    original.refresh()
    expected = original.get()[0]
    (settings.config_dir / "extra-rules.yaml").write_text("rules: [invalid]")
    original.refresh()
    restarted = service(settings, wall=1100)
    assert restarted.get() == (expected, True)
    assert restarted.status()["age_seconds"] == 100
    restarted.provider.error = ConfigError("network_failed")
    assert not restarted.refresh()
    assert restarted.get() == (expected, True)


def test_cache_private_no_login_secrets_and_account_isolated(settings):
    first = service(settings)
    first.refresh()
    path = settings.config_dir / ".last-good.json"
    assert path.stat().st_mode & 0o777 == 0o600
    text = path.read_text()
    assert settings.password not in text
    assert settings.email not in text
    assert settings.token not in text
    assert "AUTH_SECRET" not in text
    for changes in (
        {"email": "other"},
        {"password": "other"},
        {"token": "x" * 40},
        {"api_base": "https://other.example"},
    ):
        assert not service(replace(settings, **changes)).status()["ready"]


def test_corrupt_cache_does_not_prevent_refresh(settings):
    path = settings.config_dir / ".last-good.json"
    path.write_text("{bad")
    os.chmod(path, 0o600)
    restarted = service(settings)
    assert not restarted.status()["ready"]
    assert restarted.refresh()
    assert restarted.status()["ready"]
    assert json.loads(path.read_text())["version"] == 1


def test_cache_write_failure_does_not_break_available_config(settings, monkeypatch):
    current = service(settings)

    def fail(*args, **kwargs):
        raise ConfigError("cache_write_failed")

    monkeypatch.setattr(current.cache, "save", fail)
    assert current.refresh()
    assert current.status()["ready"]
    assert current.status()["cache_error"] == "cache_write_failed"


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "public"])
def test_unsafe_cache_rejected(settings, kind):
    service(settings).refresh()
    path = settings.config_dir / ".last-good.json"
    if kind == "public":
        path.chmod(0o644)
    else:
        target = settings.config_dir / "other"
        path.rename(target)
        if kind == "symlink":
            path.symlink_to(target)
        elif kind == "hardlink":
            os.link(target, path)
        else:
            os.mkfifo(path)
    assert not service(settings).status()["ready"]


def test_repeated_restart_and_local_edits_never_renew_expiry(settings):
    service(settings).refresh()
    (settings.config_dir / "extra-rules.yaml").write_text('rules: ["DOMAIN,changed.example,DIRECT"]')
    service(settings, wall=1100).get()
    later = service(settings, wall=1200)
    assert later.status()["age_seconds"] == 200
    assert not service(settings, wall=1000 + settings.max_stale_seconds + 1).status()["ready"]


def test_interrupted_replace_preserves_previous_snapshot(settings, monkeypatch):
    from own_trans import cache

    original = service(settings)
    original.refresh()
    path = settings.config_dir / ".last-good.json"
    before = path.read_bytes()
    monkeypatch.setattr(cache.os, "replace", lambda *args, **kwargs: (_ for _ in ()).throw(OSError("SECRET")))
    original.provider.config["rules"] = ["DOMAIN,changed.example,DIRECT", "MATCH,🚀 节点选择"]
    assert original.refresh()
    assert path.read_bytes() == before
    assert not list(settings.config_dir.glob(".own-trans-cache-*"))
    assert original.status()["cache_error"] == "cache_write_failed"


def test_http_subscription_ready_on_restart_without_upstream(settings):
    from fastapi.testclient import TestClient

    from own_trans.app import create_app

    first = SubscriptionService(settings, FakeProvider())
    first.refresh()
    provider = FakeProvider()
    provider.error = ConfigError("network_failed")
    app = create_app(settings, provider, start_background=False)
    with TestClient(app) as client:
        assert client.get("/subscription.yaml").status_code == 401
        response = client.get("/subscription.yaml", headers={"Authorization": "Bearer " + settings.token})
        assert response.status_code == 200
        assert response.headers["X-Subscription-Degraded"] == "true"
        assert provider.calls == 0
