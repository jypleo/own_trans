import copy

import pytest

from own_trans.errors import ConfigError
from own_trans.merge import compose
from own_trans.yaml_io import load_yaml
from tests.conftest import LINK, base_config


def test_full_merge_preserves_source_dns_and_rules():
    original = base_config()
    before = copy.deepcopy(original)
    result = compose(original, {"links": [LINK]}, {"rules": ["DOMAIN-SUFFIX,example.org,MyVLESS"]})
    assert original == before
    assert len(result["proxies"]) == 2
    assert result["proxy-groups"][0]["proxies"] == ["normal", "MyVLESS"]
    assert result["rules"] == ["DOMAIN-SUFFIX,example.org,MyVLESS", "MATCH,🚀 节点选择"]
    assert result["dns"] == original["dns"]


def test_extra_groups_and_append_members():
    nodes = {
        "links": [LINK],
        "target-groups": ["Custom"],
        "proxy-groups": [
            {"name": "Custom", "type": "select", "proxies": ["DIRECT"]},
            {"name": "🚀 节点选择", "proxies": ["Custom"]},
        ],
    }
    cfg = compose(base_config(), nodes, {"rules": ["DOMAIN,example.com,Custom"]})
    assert cfg["proxy-groups"][0]["proxies"] == ["normal", "Custom"]
    assert cfg["proxy-groups"][1]["proxies"] == ["DIRECT", "MyVLESS"]


def test_dedup_and_logical_rule():
    rule = "AND,((DOMAIN,example.com),(NETWORK,TCP)),DIRECT"
    cfg = compose(base_config(), {}, {"rules": [rule, rule]})
    assert cfg["rules"].count(rule) == 1


@pytest.mark.parametrize(
    "nodes,rules",
    [
        ({"links": [LINK, LINK]}, {}),
        ({"links": [LINK], "target-groups": ["Missing"]}, {}),
        ({"links": [LINK], "target-groups": []}, {}),
        ({"links": "not-array"}, {}),
        ({"unsupported": 1}, {}),
        ({"proxy-groups": [{"name": "New"}]}, {}),
        ({"proxy-groups": [{"name": "🚀 节点选择", "type": "url-test"}]}, {}),
        ({"proxy-groups": [{"name": "Loop", "type": "select", "proxies": ["Loop"]}]}, {}),
        ({"proxy-groups": [{"name": "Bad", "type": "select", "proxies": ["Missing"]}]}, {}),
        ({}, {"rules": ["DOMAIN,a,Missing"]}),
        ({}, {"rules": ["MATCH,DIRECT"]}),
        ({}, {"rules": ["IP-CIDR,bad,DIRECT"]}),
        ({}, {"rules": ["RULE-SET,missing,DIRECT"]}),
        ({}, {"rules": ["OR,((DOMAIN,a),DIRECT"]}),
        ({}, {"rules": ["DOMAIN,a,DIRECT,no-resolve"]}),
        ({}, {"dns": {}}),
    ],
)
def test_invalid_customizations_fail(nodes, rules):
    with pytest.raises(ConfigError):
        compose(base_config(), nodes, rules)


@pytest.mark.parametrize(
    "raw",
    [
        b"links: []\nlinks: []",
        b"!!python/object:unsafe {}",
        b"links: &x [*x]",
        b"[1, 2]",
        b"links: [unterminated",
        b"\xff",
    ],
)
def test_strict_yaml(raw):
    with pytest.raises(ConfigError):
        load_yaml(raw)


def test_service_groups_default_to_global_direct_and_keep_other_choices():
    base = base_config()
    base["proxy-groups"].extend(
        [
            {"name": "🎯 全球直连", "type": "select", "proxies": ["normal", "DIRECT"]},
            *[
                {"name": name, "type": "select", "proxies": ["🚀 节点选择", "DIRECT", "🎯 全球直连"]}
                for name in ["🐟 漏网之鱼", "Ⓜ️ 微软服务", "🍎 苹果服务"]
            ],
        ]
    )
    before = copy.deepcopy(base)
    result = compose(base, {}, {})
    assert base == before
    for group in result["proxy-groups"][2:]:
        assert group["proxies"] == ["🎯 全球直连", "🚀 节点选择", "DIRECT"]
    assert result["proxy-groups"][1]["proxies"] == ["DIRECT", "normal"]
    assert result["proxy-groups"][0] == base["proxy-groups"][0]
    assert result["rules"] == base["rules"]
    assert compose(result, {}, {}) == result


def test_service_defaults_missing_direct_group_use_builtin_direct():
    base = base_config()
    base["proxy-groups"].append({"name": "微软服务", "type": "select", "proxies": ["normal"]})
    group = compose(base, {}, {})["proxy-groups"][-1]
    assert group["proxies"] == ["DIRECT", "normal"]


def test_service_defaults_do_not_match_unrelated_names_or_nonselect():
    base = base_config()
    base["proxy-groups"].extend(
        [
            {"name": "我的苹果服务", "type": "select", "proxies": ["normal"]},
            {"name": "苹果服务", "type": "url-test", "proxies": ["normal"]},
        ]
    )
    assert compose(base, {}, {}) == base


def test_default_does_not_create_group_reference_cycle():
    base = base_config()
    base["proxy-groups"].extend(
        [
            {"name": "全球直连", "type": "select", "proxies": ["苹果服务", "DIRECT"]},
            {"name": "苹果服务", "type": "select", "proxies": ["normal"]},
        ]
    )
    assert compose(base, {}, {})["proxy-groups"][-1]["proxies"][0] == "DIRECT"
