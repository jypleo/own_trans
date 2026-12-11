import pytest

from own_trans.errors import ConfigError
from own_trans.settings import Settings
from tests.conftest import TOKEN


def test_env_and_file_secrets(monkeypatch, tmp_path):
    secret = tmp_path / "password"
    secret.write_text("password\n")
    monkeypatch.setenv("PROVIDER_EMAIL", "test@example.invalid")
    monkeypatch.setenv("PROVIDER_PASSWORD_FILE", str(secret))
    monkeypatch.setenv("SUBSCRIPTION_TOKEN", TOKEN)
    monkeypatch.setenv("PROVIDER_API_BASE", "https://api.provider.test")
    monkeypatch.setenv("SUBSCRIPTION_ALLOWED_HOSTS", "subscription.test")
    s = Settings.from_env()
    assert s.password == "password"
    assert "password" not in repr(s) and TOKEN not in repr(s)
    monkeypatch.setenv("PROVIDER_PASSWORD", "conflict")
    with pytest.raises(ConfigError, match="conflict"):
        Settings.from_env()


@pytest.mark.parametrize(
    "changes",
    [
        {"token": "short"},
        {"email": ""},
        {"api_base": "http://example.com"},
        {"api_base": "https://user:pass@example.com"},
        {"api_base": "https://example.com/path"},
        {"api_base": "https://example.com:8443"},
        {"allowed_hosts": ("*",)},
        {"refresh_seconds": 0},
        {"user_agent": "invalid\r\nHeader: injected"},
        {"api_base": ""},
        {"allowed_hosts": ()},
    ],
)
def test_invalid_settings(changes):
    values = dict(
        email="a",
        password="b",
        token=TOKEN,
        api_base="https://api.provider.test",
        allowed_hosts=("subscription.test",),
    )
    values.update(changes)
    with pytest.raises(ConfigError):
        Settings(**values)


def test_provider_endpoints_have_no_builtin_defaults(monkeypatch):
    monkeypatch.setenv("PROVIDER_EMAIL", "test@example.invalid")
    monkeypatch.setenv("PROVIDER_PASSWORD", "test-password")
    monkeypatch.setenv("SUBSCRIPTION_TOKEN", TOKEN)
    for name in (
        "PROVIDER_EMAIL_FILE",
        "PROVIDER_PASSWORD_FILE",
        "SUBSCRIPTION_TOKEN_FILE",
        "PROVIDER_API_BASE",
        "SUBSCRIPTION_ALLOWED_HOSTS",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError, match="invalid_api_base"):
        Settings.from_env()
    monkeypatch.setenv("PROVIDER_API_BASE", "https://api.provider.test")
    with pytest.raises(ConfigError, match="invalid_subscription_allowed_hosts"):
        Settings.from_env()
    monkeypatch.setenv("SUBSCRIPTION_ALLOWED_HOSTS", "subscription.test")
    monkeypatch.setenv("PROVIDER_USER_AGENT", "private-client/2.0")
    assert Settings.from_env().user_agent == "private-client/2.0"
