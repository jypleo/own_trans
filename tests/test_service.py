import threading
import time

import pytest
import yaml

from own_trans.errors import ConfigError
from own_trans.service import SubscriptionService
from tests.conftest import LINK, FakeProvider


class Clock:
    value = 0

    def __call__(self):
        return self.value


def test_first_failure_and_last_good_expiry(settings):
    clock, p = Clock(), FakeProvider()
    s = SubscriptionService(settings, p, clock)
    p.error = ConfigError("upstream_http_403")
    assert not s.refresh()
    with pytest.raises(ConfigError, match="not_ready"):
        s.get()
    p.error = None
    assert s.refresh()
    original, _ = s.get()
    clock.value = 100
    p.error = ConfigError("network_failed")
    assert not s.refresh()
    assert s.get() == (original, True)
    clock.value = settings.max_stale_seconds + 1
    with pytest.raises(ConfigError, match="expired"):
        s.get()


def test_hot_reload_no_login_and_invalid_edit_keeps_old(settings):
    clock, p = Clock(), FakeProvider()
    s = SubscriptionService(settings, p, clock)
    assert s.refresh()
    original, _ = s.get()
    path = settings.config_dir / "extra-nodes.yaml"
    path.write_text(yaml.safe_dump({"links": [LINK]}))
    new, degraded = s.get()
    assert not degraded and len(yaml.safe_load(new)["proxies"]) == 2 and p.calls == 1
    path.write_text("links: [invalid]")
    assert s.get() == (new, True)
    path.write_text("links: []")
    assert s.get() == (original, False)
    assert p.calls == 1
    # An edit must not make stale upstream data appear fresh.
    clock.value = settings.max_stale_seconds + 1
    (settings.config_dir / "extra-rules.yaml").write_text('rules: ["DOMAIN,a,DIRECT"]')
    with pytest.raises(ConfigError, match="expired"):
        s.get()


def test_missing_file_restore_clears_degraded(settings):
    s = SubscriptionService(settings, FakeProvider())
    s.refresh()
    path = settings.config_dir / "extra-rules.yaml"
    path.unlink()
    assert s.get()[1] is True
    path.write_text("rules: []\n")
    assert s.get()[1] is False


def test_bad_local_file_on_new_upstream_keeps_old_age(settings):
    clock, p = Clock(), FakeProvider()
    s = SubscriptionService(settings, p, clock)
    s.refresh()
    clock.value = 100
    (settings.config_dir / "extra-rules.yaml").write_text('rules: ["MATCH,DIRECT"]')
    s.refresh()
    assert s.status()["age_seconds"] == 100
    assert s.get()[1] is True
    (settings.config_dir / "extra-rules.yaml").write_text("rules: []")
    s.get()
    assert s.status()["age_seconds"] == 0


def test_concurrent_refresh_is_single_flight(settings):
    p = FakeProvider()
    started, release = threading.Event(), threading.Event()
    fetch = p.fetch

    def blocked():
        started.set()
        release.wait(2)
        return fetch()

    p.fetch = blocked
    s = SubscriptionService(settings, p)
    t = threading.Thread(target=s.refresh)
    t.start()
    assert started.wait(1)
    assert s.refresh() is False
    release.set()
    t.join(2)
    assert p.calls == 1


def test_background_lifecycle(settings):
    p = FakeProvider()
    s = SubscriptionService(settings, p)
    s.start()
    for _ in range(50):
        if s.status()["ready"]:
            break
        time.sleep(0.01)
    s.stop()
    assert s.status()["ready"] and not s.thread.is_alive()
