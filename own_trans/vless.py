"""Strict VLESS share-link adapter; unsupported options fail instead of disappearing."""

import base64
import re
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID

from .errors import ConfigError

ALLOWED = {
    "type",
    "security",
    "encryption",
    "flow",
    "sni",
    "serverName",
    "fp",
    "pbk",
    "sid",
    "alpn",
    "allowInsecure",
    "insecure",
    "host",
    "path",
    "serviceName",
    "mode",
    "headerType",
    "spx",
}


def parse_vless(link: str) -> dict:
    try:
        return _parse(link)
    except (ValueError, TypeError, UnicodeError, AttributeError):
        raise ConfigError("invalid_vless_link") from None


def _parse(link):
    if not isinstance(link, str) or len(link) > 32768 or any(ord(c) < 32 or ord(c) == 127 for c in link):
        raise ConfigError("invalid_vless_link")
    if re.search(r"%(?![0-9a-fA-F]{2})", link):
        raise ConfigError("invalid_vless_encoding")
    u = urlsplit(link)
    if (
        u.scheme != "vless"
        or not u.hostname
        or u.password is not None
        or not u.username
        or u.path not in ("", "/")
    ):
        raise ConfigError("invalid_vless_authority")
    uuid = str(UUID(unquote(u.username, errors="strict")))
    if not u.port or not 1 <= u.port <= 65535:
        raise ConfigError("invalid_vless_port")
    pairs = parse_qsl(
        u.query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=40
    )
    q = dict(pairs)
    if len(q) != len(pairs) or set(q) - ALLOWED:
        raise ConfigError("vless_duplicate_or_unsupported_parameter")
    if any(any(ord(c) < 32 or ord(c) == 127 for c in value) for value in q.values()):
        raise ConfigError("invalid_vless_parameter")
    network = q.get("type", "tcp")
    security = q.get("security", "none")
    if network not in ("tcp", "ws", "grpc", "http") or security not in ("none", "tls", "reality"):
        raise ConfigError("unsupported_vless_transport_or_security")
    if q.get("encryption", "none") != "none" or q.get("headerType", "none") != "none":
        raise ConfigError("unsupported_vless_encryption_or_header")
    if q.get("spx"):
        raise ConfigError("unsupported_vless_spiderx")
    name = unquote(u.fragment, errors="strict")
    if not name:
        name = f"VLESS-{u.hostname}-{u.port}"
    if len(name) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ConfigError("invalid_vless_name")
    node = {
        "name": name,
        "type": "vless",
        "server": u.hostname,
        "port": u.port,
        "uuid": uuid,
        "network": network,
        "udp": True,
        "tls": security != "none",
    }
    if "sni" in q and "serverName" in q and q["sni"] != q["serverName"]:
        raise ConfigError("conflicting_vless_sni")
    sni = q.get("sni") or q.get("serverName")
    if security == "none" and any(
        k in q for k in ("sni", "serverName", "fp", "alpn", "pbk", "sid", "allowInsecure", "insecure")
    ):
        raise ConfigError("tls_options_without_tls")
    if sni:
        node["servername"] = sni
    if "allowInsecure" in q and "insecure" in q and q["allowInsecure"] != q["insecure"]:
        raise ConfigError("conflicting_vless_insecure")
    insecure = q.get("allowInsecure", q.get("insecure", "0"))
    if insecure not in ("0", "1", "true", "false"):
        raise ConfigError("invalid_vless_insecure")
    if security != "none":
        node["skip-cert-verify"] = insecure in ("1", "true")
    if q.get("fp"):
        if q["fp"] not in (
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
        ):
            raise ConfigError("unsupported_vless_fingerprint")
        node["client-fingerprint"] = q["fp"]
    if "alpn" in q:
        alpn = q["alpn"].split(",")
        if any(not x for x in alpn):
            raise ConfigError("invalid_vless_alpn")
        node["alpn"] = alpn
    if security == "reality":
        key = q.get("pbk", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key) or len(base64.urlsafe_b64decode(key + "=")) != 32:
            raise ConfigError("invalid_vless_reality_public_key")
        sid = q.get("sid", "")
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", sid):
            raise ConfigError("invalid_vless_reality_short_id")
        if not sni or insecure in ("1", "true"):
            raise ConfigError("reality_requires_sni_and_verification")
        node["reality-opts"] = {"public-key": key, "short-id": sid}
        node.setdefault("client-fingerprint", "chrome")
    elif "pbk" in q or "sid" in q:
        raise ConfigError("reality_options_without_reality")
    if q.get("flow"):
        if q["flow"] != "xtls-rprx-vision" or network != "tcp" or security == "none":
            raise ConfigError("unsupported_vless_flow")
        node["flow"] = q["flow"]
    if network == "ws":
        opts = {"path": q.get("path", "/")}
        if q.get("host"):
            opts["headers"] = {"Host": q["host"]}
        node["ws-opts"] = opts
    elif network == "grpc":
        if q.get("mode", "gun") != "gun" or "host" in q or "path" in q:
            raise ConfigError("unsupported_grpc_options")
        node["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
    elif network == "http":
        node["http-opts"] = {"path": [q.get("path", "/")]}
        if q.get("host"):
            node["http-opts"]["headers"] = {"Host": q["host"].split(",")}
    elif "path" in q or "host" in q:
        raise ConfigError("unused_vless_transport_options")
    if network != "grpc" and ("serviceName" in q or "mode" in q):
        raise ConfigError("unused_vless_grpc_options")
    return node
