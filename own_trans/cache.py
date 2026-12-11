"""Bounded, private, atomic last-good snapshots; never store login credentials."""

import hashlib
import hmac
import json
import math
import os
import secrets
import stat

from .errors import ConfigError
from .merge import compose
from .yaml_io import MAX_BYTES

CACHE_NAME = ".last-good.json"
CACHE_LIMIT = 4 * MAX_BYTES


class SnapshotCache:
    def __init__(self, settings):
        self.settings = settings
        # Keyed identity prevents account/config changes reusing another snapshot;
        # neither credentials nor an unkeyed password hash are persisted.
        identity = json.dumps(
            [
                settings.api_base,
                settings.email,
                settings.password,
                settings.allowed_hosts,
                settings.user_agent,
            ]
        ).encode()
        self.binding = hmac.new(settings.token.encode(), identity, hashlib.sha256).hexdigest()

    def load(self, now):
        try:
            directory = os.open(self.settings.config_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                try:
                    fd = os.open(CACHE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                except FileNotFoundError:
                    return None
                with os.fdopen(fd, "rb") as file:
                    info = os.fstat(file.fileno())
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_nlink != 1
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o077
                    ):
                        raise ConfigError("cache_unsafe_permissions_or_file")
                    raw = file.read(CACHE_LIMIT + 1)
            finally:
                os.close(directory)
            if len(raw) > CACHE_LIMIT:
                raise ConfigError("cache_too_large")
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("version") != 1 or data.get("binding") != self.binding:
                raise ConfigError("cache_invalid_or_account_changed")
            fetched = data.get("fetched_at")
            if type(fetched) not in (int, float) or not math.isfinite(fetched):
                raise ConfigError("cache_invalid_timestamp")
            age = now - fetched
            if age < 0 or age > self.settings.max_stale_seconds:
                raise ConfigError("cache_expired_or_clock_changed")
            base, merged = data["base"], data["merged"]
            if not isinstance(base, dict) or not isinstance(merged, dict):
                raise ConfigError("cache_invalid_config")
            # Validate cached policies and references before exposing credentials.
            compose(base, {}, {})
            compose(merged, {}, {})
            return base, merged, fetched, age
        except ConfigError:
            raise
        except (OSError, ValueError, TypeError, KeyError, RecursionError, UnicodeError):
            raise ConfigError("cache_load_failed") from None

    def save(self, base, merged, fetched):
        temp = ".own-trans-cache-" + secrets.token_hex(12)
        try:
            raw = json.dumps(
                {
                    "version": 1,
                    "binding": self.binding,
                    "fetched_at": fetched,
                    "base": base,
                    "merged": merged,
                },
                allow_nan=False,
            ).encode()
            if len(raw) > CACHE_LIMIT:
                raise ConfigError("cache_too_large")
            directory = os.open(self.settings.config_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                try:
                    fd = os.open(
                        temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory
                    )
                    with os.fdopen(fd, "wb") as file:
                        file.write(raw)
                        file.flush()
                        os.fsync(file.fileno())
                    # Atomic replace never follows an existing destination symlink.
                    os.replace(temp, CACHE_NAME, src_dir_fd=directory, dst_dir_fd=directory)
                    os.fsync(directory)
                finally:
                    try:
                        os.unlink(temp, dir_fd=directory)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(directory)
        except ConfigError:
            raise
        except (OSError, ValueError, TypeError, RecursionError):
            raise ConfigError("cache_write_failed") from None
