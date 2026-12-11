import pytest

from own_trans.errors import ConfigError
from own_trans.hysteria2 import parse_hysteria2
from own_trans.merge import compose
from own_trans.share_links import parse_share_link
from tests.conftest import LINK, base_config

HY2 = "hysteria2://secret%40pass@hy.example:8443/?sni=tls.example#Original"


def test_mixed_links_custom_names_groups_and_rules():
    cfg = compose(
        base_config(),
        {
            "links": [
                LINK,
                {"name": "自定义 VLESS", "link": LINK},
                {"name": "自定义 HY2", "link": HY2},
            ]
        },
        {"rules": ["DOMAIN,example.org,自定义 HY2"]},
    )
    assert cfg["proxy-groups"][0]["proxies"] == ["normal", "MyVLESS", "自定义 VLESS", "自定义 HY2"]
    assert cfg["proxies"][-1]["password"] == "secret@pass"
    assert cfg["proxies"][-1]["sni"] == "tls.example"
    assert cfg["proxies"][-1]["skip-cert-verify"] is False
    assert cfg["rules"][0] == "DOMAIN,example.org,自定义 HY2"


def test_renamed_node_conflict():
    with pytest.raises(ConfigError, match="extra_node_name_conflict"):
        compose(base_config(), {"links": [{"name": "normal", "link": HY2}]}, {})


@pytest.mark.parametrize(
    "entry",
    [
        None,
        1,
        {},
        {"name": "x"},
        {"link": LINK},
        {"name": "", "link": LINK},
        {"name": "  ", "link": LINK},
        {"name": "x\ny", "link": LINK},
        {"name": "x" * 257, "link": LINK},
        {"name": "x", "link": None},
        {"name": "x", "link": LINK, "typo": 1},
        "trojan://SECRET@host:443",
    ],
)
def test_invalid_entries_redacted(entry):
    with pytest.raises(ConfigError) as error:
        parse_share_link(entry)
    assert "SECRET" not in str(error.value)


@pytest.mark.parametrize("scheme", ["hysteria2", "hy2"])
def test_hy2_alias_default_port_and_userpass(scheme):
    node = parse_hysteria2(f"{scheme}://user:pass@hy.example")
    assert node["password"] == "user:pass"
    assert node["port"] == 443
    assert node["type"] == "hysteria2"
    assert node["name"] == "HY2-hy.example-443"


def test_hy2_ipv6_hopping_and_tls_options():
    pin = "AB" * 32
    node = parse_hysteria2(
        "hy2://auth@[2001:db8::1]:443,5000-6000/?"
        "insecure=1&obfs=salamander&obfs-password=hello%2Bworld&alpn=h3&pinSHA256="
        + pin
        + "#%E6%97%A5%E6%9C%AC"
    )
    assert node["server"] == "2001:db8::1"
    assert node["ports"] == "443,5000-6000"
    assert node["port"] == 443
    assert node["name"] == "日本"
    assert node["skip-cert-verify"] is True
    assert node["fingerprint"] == pin
    assert node["alpn"] == ["h3"]
    assert node["obfs-password"] == "hello+world"


def test_hy2_optional_auth():
    assert parse_hysteria2("hy2://host")["password"] == ""


@pytest.mark.parametrize(
    "suffix",
    [
        ":0",
        ":65536",
        ":",
        ":443-1",
        ":1,",
        ":1-2-3",
        ":abc",
        "/bad",
        ":443#bad%ZZ",
        ":443#bad%0A",
        ":443?insecure=maybe",
        ":443?insecure=0&insecure=1",
        ":443?insecure=1&allowInsecure=0",
        ":443?obfs=salamander",
        ":443?obfs-password=x",
        ":443?obfs=unknown&obfs-password=x",
        ":443?pinSHA256=bad",
        ":443?sni=%0A",
        ":443?unknown=SECRET",
        ":443?alpn=",
        ":443?sni=",
        ":443?ech=x",
    ],
)
def test_hy2_invalid_options_redacted(suffix):
    with pytest.raises(ConfigError) as error:
        parse_hysteria2("hy2://SECRET@host" + suffix)
    assert "SECRET" not in str(error.value)


@pytest.mark.parametrize(
    "link",
    [
        "hy2://",
        "hy2://a@b@host",
        "hy2://host:443\n",
        "hy2://a%ZZ@host",
        "hy2://a%0A@host",
        "https://host",
        "hy2://[broken",
    ],
)
def test_hy2_invalid_authority_redacted(link):
    with pytest.raises(ConfigError):
        parse_hysteria2(link)
