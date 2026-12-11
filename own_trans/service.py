"""Cached refresh + local-file composition, with last-known-good publication."""

import hashlib
import logging
import threading
import time
from pathlib import Path

import yaml

from .cache import SnapshotCache
from .errors import ConfigError
from .merge import compose
from .yaml_io import MAX_BYTES, load_yaml

log = logging.getLogger("own_trans")


class SubscriptionService:
    def __init__(self, settings, provider, clock=time.monotonic, *, wall_clock=time.time):
        self.settings = settings
        self.provider = provider
        self.clock = clock
        self.wall_clock = wall_clock
        self.cache = SnapshotCache(settings)
        self.cache_error = None
        self.restored_cache = False
        self.base_wall = None
        self.lock = threading.RLock()
        self.refresh_lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread = None
        self.base = None
        self.base_at = None
        self.body = None
        self.published_at = None
        self.last_attempt = None
        self.last_error = None
        self.local_error = None
        self.file_key = None
        self.generation = 0
        self.next_refresh = self.clock()
        self.restore_cache()

    def restore_cache(self):
        try:
            snapshot = self.cache.load(self.wall_clock())
            if snapshot is None:
                return
            base, merged, fetched, age = snapshot
            body = yaml.safe_dump(merged, allow_unicode=True, sort_keys=False).encode()
            if len(body) > 2 * MAX_BYTES:
                raise ConfigError("cache_too_large")
            self.base, self.body = base, body
            self.base_wall = fetched
            self.base_at = self.clock() - age
            self.published_at = self.base_at
            self.generation += 1
            self.restored_cache = True
            # Apply current local files; invalid edits retain the saved final output.
            self.rebuild()
            log.info("cache_restored")
        except ConfigError as error:
            self.cache_error = str(error)
            log.warning("cache_restore_failed code=%s", error)
        except Exception:
            self.cache_error = "cache_load_failed"
            log.warning("cache_restore_failed code=cache_load_failed")

    def persist(self, merged):
        try:
            self.cache.save(self.base, merged, self.base_wall)
            self.cache_error = None
        except ConfigError as error:
            if self.cache_error != str(error):
                log.warning("cache_save_failed code=%s", error)
            self.cache_error = str(error)

    def read_file(self, name):
        try:
            with (Path(self.settings.config_dir) / name).open("rb") as f:
                raw = f.read(MAX_BYTES + 1)
        except OSError:
            raise ConfigError("mounted_file_unreadable") from None
        if len(raw) > MAX_BYTES:
            raise ConfigError("mounted_file_too_large")
        return raw

    def rebuild(self):
        """Called under lock. Failed edits cannot overwrite a valid publication."""
        if self.base is None:
            return
        try:
            raw_nodes = self.read_file("extra-nodes.yaml")
            raw_rules = self.read_file("extra-rules.yaml")
            digest = hashlib.sha256(raw_nodes + b"\x00" + raw_rules).digest()
            key = (self.generation, digest)
            if key == self.file_key:
                self.local_error = None
                return
            merged = compose(self.base, load_yaml(raw_nodes), load_yaml(raw_rules))
            body = yaml.safe_dump(merged, allow_unicode=True, sort_keys=False).encode()
            if len(body) > 2 * MAX_BYTES:
                raise ConfigError("generated_config_too_large")
            self.file_key = key
            self.body = body
            # Editing local files must not renew the upstream freshness clock.
            self.published_at = self.base_at
            self.local_error = None
            self.persist(merged)
        except ConfigError as error:
            if self.local_error != str(error):
                log.warning("local_config_failed code=%s", error)
            self.local_error = str(error)
        except Exception:
            self.local_error = "local_config_unexpected_error"
            log.warning("local_config_failed code=local_config_unexpected_error")

    def refresh(self):
        if not self.refresh_lock.acquire(blocking=False):
            return False
        success = False
        try:
            started = self.clock()
            with self.lock:
                self.last_attempt = started
            candidate = self.provider.fetch()
            with self.lock:
                self.base = candidate
                self.base_at = self.clock()
                self.base_wall = self.wall_clock()
                self.restored_cache = False
                self.generation += 1
                self.rebuild()
                self.last_error = None
                success = True
            log.info("upstream_refreshed")
        except ConfigError as error:
            with self.lock:
                self.last_error = str(error)
            log.warning("upstream_refresh_failed code=%s", error)
        except Exception:
            with self.lock:
                self.last_error = "upstream_unexpected_error"
            log.warning("upstream_refresh_failed code=upstream_unexpected_error")
        finally:
            with self.lock:
                delay = self.settings.refresh_seconds if success else self.settings.retry_seconds
                self.next_refresh = self.clock() + delay
            self.refresh_lock.release()
        return success

    def get(self):
        with self.lock:
            self.rebuild()
            if self.body is None or self.published_at is None:
                raise ConfigError("subscription_not_ready")
            if self.clock() - self.published_at > self.settings.max_stale_seconds:
                raise ConfigError("subscription_cache_expired")
            return self.body, bool(
                self.last_error or self.local_error or self.cache_error or self.restored_cache
            )

    def status(self):
        with self.lock:
            ready = (
                self.body is not None
                and self.published_at is not None
                and self.clock() - self.published_at <= self.settings.max_stale_seconds
            )
            return {
                "ready": ready,
                "degraded": bool(
                    self.last_error or self.local_error or self.cache_error or self.restored_cache
                ),
                "upstream_error": self.last_error,
                "local_error": self.local_error,
                "cache_error": self.cache_error,
                "using_persistent_cache": self.restored_cache,
                "age_seconds": None if self.published_at is None else int(self.clock() - self.published_at),
            }

    def start(self):
        def loop():
            while not self.stop_event.is_set():
                if self.clock() >= self.next_refresh:
                    self.refresh()
                self.stop_event.wait(0.5)

        self.thread = threading.Thread(target=loop, name="upstream-refresh", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=1)
