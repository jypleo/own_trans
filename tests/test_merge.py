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
