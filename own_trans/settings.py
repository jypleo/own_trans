import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .errors import ConfigError


def secret(name: str) -> str:
    value = os.environ.get(name, "")
    path = os.environ.get(name + "_FILE", "")
    if value and path:
        raise ConfigError("secret_source_conflict")
    if path:
        try:
            value = Path(path).read_text().rstrip("\r\n")
        except (OSError, UnicodeError):
            raise ConfigError("secret_file_unreadable") from None
    return value


@dataclass(frozen=True)
class Settings:
    email: str = field(repr=False)
    password: str = field(repr=False)
    token: str = field(repr=False)
    api_base: str = field(repr=False)
    allowed_hosts: tuple[str, ...] = field(repr=False)
    user_agent: str = field(default="own-trans/0.1", repr=False)
    config_dir: Path = Path("/config")
    refresh_seconds: int = 3600
    retry_seconds: int = 60
    max_stale_seconds: int = 86400
    timeout_seconds: int = 120

    def __post_init__(self):
        if not self.email or not self.password:
            raise ConfigError("account_required")
        if (
            not self.user_agent
            or len(self.user_agent) > 256
            or any(not 32 <= ord(c) < 127 for c in self.user_agent)
        ):
            raise ConfigError("invalid_provider_user_agent")
        if len(self.token) < 32 or any(not (33 <= ord(c) <= 126) for c in self.token):
            raise ConfigError("token_requires_32_printable_ascii_characters")
        try:
            if any(ord(c) < 33 or ord(c) > 126 for c in self.api_base) or "\\" in self.api_base:
                raise ValueError
            u = urlsplit(self.api_base)
            if (
                u.scheme != "https"
                or not u.hostname
                or u.username is not None
                or u.password is not None
                or u.path not in ("", "/")
                or u.query
                or u.fragment
                or u.port not in (None, 443)
            ):
                raise ValueError
        except ValueError:
            raise ConfigError("invalid_api_base") from None
        if not self.allowed_hosts or any(
            "/" in h or ":" in h or "*" in h or not h for h in self.allowed_hosts
        ):
            raise ConfigError("invalid_subscription_allowed_hosts")
        if min(self.refresh_seconds, self.retry_seconds, self.max_stale_seconds, self.timeout_seconds) < 1:
            raise ConfigError("intervals_must_be_positive")

    @classmethod
    def from_env(cls):
        try:
            return cls(
                email=secret("PROVIDER_EMAIL"),
                password=secret("PROVIDER_PASSWORD"),
                token=secret("SUBSCRIPTION_TOKEN"),
                api_base=os.getenv("PROVIDER_API_BASE", "").rstrip("/"),
                allowed_hosts=tuple(
                    h.strip().lower()
                    for h in os.getenv("SUBSCRIPTION_ALLOWED_HOSTS", "").split(",")
                    if h.strip()
                ),
                user_agent=os.getenv("PROVIDER_USER_AGENT", "own-trans/0.1"),
                config_dir=Path(os.getenv("CONFIG_DIR", "/config")),
                refresh_seconds=int(os.getenv("REFRESH_INTERVAL_SECONDS", "3600")),
                retry_seconds=int(os.getenv("RETRY_INTERVAL_SECONDS", "60")),
                max_stale_seconds=int(os.getenv("MAX_STALE_SECONDS", "86400")),
                timeout_seconds=int(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "120")),
            )
        except (ValueError, OSError):
            raise ConfigError("invalid_environment") from None
