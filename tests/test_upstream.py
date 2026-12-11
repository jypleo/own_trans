import json

import httpx
import pytest
import yaml

from own_trans.errors import ConfigError
from own_trans.transport import PublicTransport
from own_trans.upstream import Provider, safe_subscription_url
from tests.conftest import UUID, base_config


def provider_handler(calls):
    def handle(request):
        calls.append(request)
        path = request.url.path
        if path.endswith("/login"):
            assert json.loads(request.content)["password"] == "PASSWORD_SECRET"
            return httpx.Response(
                200,
                json={"data": {"auth_data": "Bearer AUTH_SECRET"}},
                headers={"set-cookie": "private=COOKIE_SECRET; Path=/"},
            )
        if path.endswith("/getSubscribe"):
            return httpx.Response(
                200,
                json={
                    "data": {"uuid": UUID, "subscribe_url": "http://subscription.test/sub?token=SUB_SECRET"}
                },
            )
        if path.endswith("/fetch"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"name": "normal", "type": "trojan"},
                        {
                            "name": "extra-客户端",
                            "type": "v2node",
                            "protocol": "anytls",
                            "host": "client.test",
                            "port": 443,
                            "network": "tcp",
                            "tls": 1,
                        },
                    ]
                },
            )
        return httpx.Response(200, content=yaml.safe_dump(base_config(), allow_unicode=True))

    return handle


def test_login_download_conversion_no_auth_or_cookies_leak(settings):
    calls = []
    p = Provider(settings, httpx.MockTransport(provider_handler(calls)))
    result = p.fetch()
    assert len(calls) == 4 and len(result["proxies"]) == 2
    assert result["proxies"][1]["name"] == "extra-客户端"
    assert calls[1].headers["Authorization"] == "Bearer AUTH_SECRET"
    assert "Authorization" not in calls[3].headers
    assert "Cookie" not in calls[3].headers
    assert calls[3].url.scheme == "https"
    assert calls[0].headers["User-Agent"] == settings.user_agent
    assert result["dns"] == base_config()["dns"]


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.test/sub",
        "https://subscription.test:444/sub",
        "https://user:password@subscription.test/sub",
        "https://subscription.test/sub#frag",
        "file:///etc/passwd",
        "http://subscription.test:443/sub",
        "https://subscription.test/sub\n",
    ],
)
def test_unsafe_subscription(settings, url):
    with pytest.raises(ConfigError):
        safe_subscription_url(url, settings)


def test_upstream_no_redirect_or_error_echo(settings):
    secret_url = "https://api.test/login?secret=DO_NOT_LOG"
    for code in (302, 401, 403, 500):
        p = Provider(
            settings,
            httpx.MockTransport(
                lambda req, code=code: httpx.Response(
                    code, text="PASSWORD_SECRET", headers={"location": "https://evil.test"}
                )
            ),
        )
        with p.client() as client, pytest.raises(ConfigError) as e:
            p.read(client, "GET", secret_url)
        assert str(code) in str(e.value)
        assert "PASSWORD_SECRET" not in str(e.value) and "DO_NOT_LOG" not in str(e.value)


def test_upstream_invalid_account_stops(settings):
    p = Provider(settings, httpx.MockTransport(lambda req: httpx.Response(200, json={"data": {}})))
    with pytest.raises(ConfigError, match="login_missing"):
        p.fetch()


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fd00::1", "0.0.0.0"])
def test_public_transport_blocks_private(ip):
    def resolver(*args, **kwargs):
        return [(None, None, None, None, (ip, 443))]

    transport = PublicTransport(
        inner=httpx.MockTransport(lambda req: pytest.fail("must not connect")), resolver=resolver
    )
    with httpx.Client(transport=transport) as client, pytest.raises(ConfigError, match="not_public"):
        client.get("https://example.com/secret")


def test_public_transport_pins_ip_and_sni():
    calls = []

    def handle(req):
        calls.append(req)
        return httpx.Response(200, text="ok")

    def resolver(*args, **kwargs):
        return [(None, None, None, None, ("1.1.1.1", 443))]

    with httpx.Client(transport=PublicTransport(httpx.MockTransport(handle), resolver)) as client:
        assert client.get("https://example.com/path").text == "ok"
    assert calls[0].url.host == "1.1.1.1"
    assert calls[0].headers["host"] == "example.com"
    assert calls[0].extensions["sni_hostname"] == "example.com"
