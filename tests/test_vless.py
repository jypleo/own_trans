from urllib.parse import quote

import pytest

from own_trans.errors import ConfigError
from own_trans.vless import parse_vless
from tests.conftest import LINK, UUID


def link(query, host="example.com", name="我的节点"):
    return f"vless://{UUID}@{host}:443?{query}#{quote(name)}"


def test_tls_and_name():
    n = parse_vless(LINK)
    assert n["type"] == "vless" and n["uuid"] == UUID
    assert n["tls"] is True and n["skip-cert-verify"] is False
    assert n["servername"] == "example.com" and n["name"] == "MyVLESS"


def test_reality_vision():
    n = parse_vless(
        link(
            "type=tcp&security=reality&sni=example.org&pbk="
            + "A" * 43
            + "&sid=abcd&flow=xtls-rprx-vision&fp=chrome"
        )
    )
    assert n["reality-opts"] == {"public-key": "A" * 43, "short-id": "abcd"}
    assert n["flow"] == "xtls-rprx-vision"


def test_websocket():
    n = parse_vless(
        link("type=ws&security=tls&sni=example.org&host=cdn.example&path=%2Fws%3Fed%3D2048&alpn=h2,http/1.1")
    )
    assert n["ws-opts"] == {"path": "/ws?ed=2048", "headers": {"Host": "cdn.example"}}
    assert n["alpn"] == ["h2", "http/1.1"]


def test_grpc_and_ipv6():
    n = parse_vless(link("type=grpc&security=tls&serviceName=service&mode=gun", host="[2001:db8::1]"))
    assert n["server"] == "2001:db8::1"
    assert n["grpc-opts"]["grpc-service-name"] == "service"


def test_http_transport_and_plain():
    n = parse_vless(link("type=http&security=none&path=%2Fx&host=a.example,b.example"))
    assert n["http-opts"] == {"path": ["/x"], "headers": {"Host": ["a.example", "b.example"]}}
    assert parse_vless(link("encryption=none"))["tls"] is False


@pytest.mark.parametrize(
    "query",
    [
        "type=xhttp",
        "type=tcp&unknown=secret",
        "type=tcp&type=ws",
        "security=reality&pbk=bad",
        "security=tls&pbk=unused",
        "security=none&sni=x",
        "encryption=bad",
        "headerType=http",
        "type=grpc&mode=multi",
        "type=ws&flow=xtls-rprx-vision&security=tls",
        "security=tls&spx=%2F",
        "security=tls&allowInsecure=maybe",
        "security=tls&fp=unknown",
        "type=tcp&path=%2F",
        "type=ws&serviceName=unused",
        "type=ws&host=%0A",
        "security=tls&sni=a&serverName=b",
        "security=tls&alpn=",
        "security=reality&sni=x&pbk=" + "A" * 43 + "&sid=1",
        "security=reality&sni=x&pbk=" + "A" * 43 + "&allowInsecure=1",
    ],
)
def test_unsupported_or_conflicting_options_fail(query):
    with pytest.raises(ConfigError):
        parse_vless(link(query))


@pytest.mark.parametrize(
    "bad",
    [
        "https://example.com",
        "vless://bad@host:443#n",
        f"vless://{UUID}:pass@host:443",
        f"vless://{UUID}@host:0",
        f"vless://{UUID}@host:443#bad%ZZ",
        f"vless://{UUID}@host:443#bad%0A",
    ],
)
def test_bad_links_redacted(bad):
    with pytest.raises(ConfigError) as e:
        parse_vless(bad)
    assert UUID not in str(e.value) and bad not in str(e.value)
