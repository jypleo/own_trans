"""Strict Hysteria 2 URI to Mihomo node adapter."""

import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .errors import ConfigError

ALLOWED = {"sni", "insecure", "allowInsecure", "obfs", "obfs-password", "pinSHA256", "alpn"}


def parse_hysteria2(link):
    try:
        return _parse(link)
    except (ValueError, TypeError, UnicodeError, AttributeError):
        raise ConfigError("invalid_hysteria2_link") from None


def _parse(link):
    if not isinstance(link, str) or len(link) > 32768 or any(ord(c) <= 32 or ord(c) == 127 for c in link):
        raise ConfigError("invalid_hysteria2_link")
    if re.search(r"%(?![0-9a-fA-F]{2})", link):
        raise ConfigError("invalid_hysteria2_encoding")
    u = urlsplit(link)
    if u.scheme not in {"hysteria2", "hy2"} or not u.hostname or u.path not in {"", "/"}:
        raise ConfigError("invalid_hysteria2_authority")
    userinfo, separator, authority = u.netloc.rpartition("@")
    if not separator:
        userinfo, authority = "", u.netloc
    if "@" in userinfo:
        raise ConfigError("invalid_hysteria2_authority")
    auth = unquote(userinfo, errors="strict")
    if authority.startswith("["):
        suffix = authority[authority.index("]") + 1 :]
        if suffix and not suffix.startswith(":"):
            raise ConfigError("invalid_hysteria2_port")
        ports = suffix[1:] if suffix else "443"
    else:
        if authority.count(":") > 1:
            raise ConfigError("invalid_hysteria2_authority")
        ports = authority.split(":", 1)[1] if ":" in authority else "443"
    first_port = None
    for part in ports.split(","):
        if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", part):
            raise ConfigError("invalid_hysteria2_port")
        bounds = [int(x) for x in part.split("-")]
        if any(not 1 <= p <= 65535 for p in bounds) or bounds[0] > bounds[-1]:
            raise ConfigError("invalid_hysteria2_port")
        if first_port is None:
            first_port = bounds[0]
    pairs = parse_qsl(
        u.query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=40
    )
    q = dict(pairs)
    if len(q) != len(pairs) or set(q) - ALLOWED:
        raise ConfigError("hysteria2_duplicate_or_unsupported_parameter")
    name = unquote(u.fragment, errors="strict") or f"HY2-{u.hostname}-{first_port}"
    if len(name) > 256 or not name.strip():
        raise ConfigError("invalid_hysteria2_name")
    if any(any(ord(c) < 32 or ord(c) == 127 for c in text) for text in [auth, name, *q.values()]):
        raise ConfigError("invalid_hysteria2_parameter")
    if "insecure" in q and "allowInsecure" in q and q["insecure"] != q["allowInsecure"]:
        raise ConfigError("conflicting_hysteria2_insecure")
    insecure = q.get("insecure", q.get("allowInsecure", "0"))
    if insecure not in {"0", "1", "true", "false"}:
        raise ConfigError("invalid_hysteria2_insecure")
    node = {
        "name": name,
        "type": "hysteria2",
        "server": u.hostname,
        "port": first_port,
        "password": auth,
        "skip-cert-verify": insecure in {"1", "true"},
    }
    if "," in ports or "-" in ports:
        node["ports"] = ports
    if "sni" in q:
        if not q["sni"]:
            raise ConfigError("invalid_hysteria2_sni")
        node["sni"] = q["sni"]
    if "obfs" in q or "obfs-password" in q:
        if q.get("obfs") != "salamander" or not q.get("obfs-password"):
            raise ConfigError("invalid_hysteria2_obfs")
        node["obfs"], node["obfs-password"] = q["obfs"], q["obfs-password"]
    if "pinSHA256" in q:
        pin = q["pinSHA256"]
        if not re.fullmatch(r"[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}", pin):
            raise ConfigError("invalid_hysteria2_certificate_pin")
        node["fingerprint"] = pin
    if "alpn" in q:
        alpn = q["alpn"].split(",")
        if any(not value for value in alpn):
            raise ConfigError("invalid_hysteria2_alpn")
        node["alpn"] = alpn
    return node
