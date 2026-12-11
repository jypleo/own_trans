"""Mounted share links and optional display names; errors never contain credentials."""

from .errors import ConfigError
from .hysteria2 import parse_hysteria2
from .vless import parse_vless


def valid_name(value):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= 256
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)
    )


def parse_share_link(entry):
    name = None
    if isinstance(entry, dict):
        if set(entry) != {"name", "link"} or not valid_name(entry.get("name")):
            raise ConfigError("invalid_extra_node_name_or_fields")
        name, link = entry["name"], entry["link"]
    else:
        link = entry
    if not isinstance(link, str) or not link.strip():
        raise ConfigError("invalid_extra_node_link")
    scheme = link.partition(":")[0].lower()
    if scheme == "vless":
        node = parse_vless(link)
    elif scheme in {"hysteria2", "hy2"}:
        node = parse_hysteria2(link)
    else:
        raise ConfigError("unsupported_extra_node_protocol")
    if name is not None:
        node["name"] = name
    return node
