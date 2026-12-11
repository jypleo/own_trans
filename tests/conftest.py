import copy
from pathlib import Path

import pytest

from own_trans.settings import Settings

UUID = "12345678-1234-4123-8123-123456789abc"
LINK = f"vless://{UUID}@example.com:443?type=tcp&security=tls&sni=example.com#MyVLESS"
TOKEN = "test-token-0123456789-0123456789-0123456789"


def base_config():
    return {
        "proxies": [
            {"name": "normal", "type": "trojan", "server": "base.test", "port": 443, "password": UUID}
        ],
        "proxy-groups": [{"name": "🚀 节点选择", "type": "select", "proxies": ["normal"]}],
        "dns": {"enable": True, "nameserver": ["https://dns.example/dns-query"]},
        "rules": ["MATCH,🚀 节点选择"],
    }


@pytest.fixture
def settings(tmp_path):
    (tmp_path / "extra-nodes.yaml").write_text("links: []\n")
    (tmp_path / "extra-rules.yaml").write_text("rules: []\n")
    return Settings(
        email="EMAIL_SECRET",
        password="PASSWORD_SECRET",
        token=TOKEN,
        config_dir=Path(tmp_path),
        api_base="https://api.provider.test",
        allowed_hosts=("subscription.test",),
        user_agent="private-provider-client/1.0",
    )


class FakeProvider:
    def __init__(self):
        self.calls = 0
        self.error = None
        self.config = base_config()

    def fetch(self):
        self.calls += 1
        if self.error:
            raise self.error
        return copy.deepcopy(self.config)
