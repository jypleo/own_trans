import base64
import copy
import hashlib
import unittest

from own_trans import provider_nodes as m

UUID = "12345678-1234-4123-8123-123456789abc"


def fixture():
    base = {
        "proxies": [
            {"name": "normal", "type": "trojan", "server": "official.example", "port": 443, "password": UUID}
        ],
        "proxy-groups": [
            {"name": "🚀 节点选择", "type": "select", "proxies": ["normal"]},
            {"name": "auto", "type": "url-test", "proxies": ["normal"]},
        ],
        "rules": ["MATCH,🚀 节点选择"],
    }
    node = {
        "id": 2,
        "name": "special-客户端",
        "type": "v2node",
        "protocol": "anytls",
        "host": "api.example",
        "port": 8443,
        "server_port": 12345,
        "tls": 1,
        "tls_settings": {"allow_insecure": "0", "server_name": "sni.example"},
        "network": "tcp",
    }
    snap = {
        "format": "provider-account-nodes-v1",
        "account": {"uuid": UUID},
        "nodes": [
            {
                "id": 1,
                "name": "normal",
                "type": "v2node",
                "protocol": "trojan",
                "host": "different-api.example",
                "port": 443,
            },
            node,
        ],
    }
    return snap, base, node


class Tests(unittest.TestCase):
    def test_preserve_base_append_missing(self):
        snap, base, node = fixture()
        original = copy.deepcopy(base)
        config, report = m.build_complete(snap, base)
        self.assertEqual(len(config["proxies"]), 2)
        self.assertEqual(config["proxies"][0], base["proxies"][0])
        self.assertEqual(base, original)
        self.assertEqual(config["proxies"][1]["port"], 8443)
        self.assertEqual(config["proxies"][1]["password"], UUID)
        self.assertFalse(config["proxies"][1]["skip-cert-verify"])
        self.assertIn("special-客户端", config["proxy-groups"][0]["proxies"])
        self.assertEqual(config["proxy-groups"][1]["proxies"], ["normal"])
        self.assertEqual(config["rules"], base["rules"])
        self.assertEqual(report["added"], 1)

    def test_string_bool_false(self):
        snap, base, node = fixture()
        node["tls_settings"]["allow_insecure"] = "false"
        result, _ = m.build_complete(snap, base)
        self.assertFalse(result["proxies"][-1]["skip-cert-verify"])

    def test_stale_reality_not_enabled_for_tls1(self):
        snap, base, node = fixture()
        node["protocol"] = "trojan"
        node["flow"] = "xtls-rprx-vision"
        node["tls_settings"].update(public_key="stale", short_id="12")
        result, _ = m.build_complete(snap, base)
        self.assertNotIn("reality-opts", result["proxies"][-1])
        self.assertNotIn("flow", result["proxies"][-1])

    def test_reality_only_when_explicit(self):
        snap, base, node = fixture()
        node["protocol"] = "trojan"
        node["tls"] = 2
        node["tls_settings"].update(public_key="key", short_id="12")
        result, _ = m.build_complete(snap, base)
        self.assertEqual(result["proxies"][-1]["reality-opts"], {"public-key": "key", "short-id": "12"})

    def test_ss2022_reference_formula(self):
        snap, base, node = fixture()
        node.update(
            type="shadowsocks", cipher="2022-blake3-aes-128-gcm", created_at=1700000000, parent_id=None
        )
        result, report = m.build_complete(snap, base)
        ss = result["proxies"][-1]
        expected = (
            base64.b64encode(hashlib.md5(b"1700000000").hexdigest()[:16].encode()).decode()
            + ":"
            + base64.b64encode(UUID[:16].encode()).decode()
        )
        self.assertEqual(ss["password"], expected)
        self.assertEqual(ss["type"], "ss")
        self.assertEqual(report["ss2022_derived"], 1)

    def test_account_mismatch_blocks(self):
        snap, base, node = fixture()
        base["proxies"][0]["password"] = "another-account"
        with self.assertRaises(m.ConversionError):
            m.build_complete(snap, base)

    def test_unsupported_not_silently_skipped(self):
        snap, base, node = fixture()
        node["protocol"] = "unsupported"
        with self.assertRaises(m.ConversionError):
            m.build_complete(snap, base)

    def test_parent_missing_blocks_ss_derivation(self):
        snap, base, node = fixture()
        node.update(
            type="shadowsocks", cipher="2022-blake3-aes-128-gcm", created_at=1700000000, parent_id=1234
        )
        with self.assertRaises(m.ConversionError):
            m.build_complete(snap, base)

    def test_idempotent(self):
        snap, base, node = fixture()
        result, _ = m.build_complete(snap, base)
        again, report = m.build_complete(snap, result)
        self.assertEqual(result, again)
        self.assertEqual(report["added"], 0)

    def test_duplicate_names_block(self):
        snap, base, node = fixture()
        snap["nodes"].append(dict(node))
        with self.assertRaises(m.ConversionError):
            m.build_complete(snap, base)


if __name__ == "__main__":
    unittest.main()
