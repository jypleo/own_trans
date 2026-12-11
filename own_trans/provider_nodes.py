#!/usr/bin/env python3
"""Merge missing API nodes into an official Clash config without rewriting existing nodes.

SS2022 reference (upstream convention, not proof of the provider's deployment):
https://raw.githubusercontent.com/cedar2025/Xboard/master/app/Models/Server.php
https://raw.githubusercontent.com/cedar2025/Xboard/master/app/Utils/Helper.php
TLS mode is authoritative: stale Reality keys with tls=1 do not enable Reality.
"""

import base64
import copy
import hashlib
import re


class ConversionError(Exception):
    """Fixed, nonsensitive diagnostic only."""


def flag(value, default=False):
    if value is None:
        return default
    if value in (True, 1, "1", "true", "True"):
        return True
    if value in (False, 0, "0", "false", "False", ""):
        return False
    raise ConversionError("未知布尔参数，停止转换。")


def required_string(value):
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ConversionError("缺少有效字符串参数；未输出参数内容。")
    return value


def ss_password(node, uuid, nodes):
    cipher = node.get("cipher")
    if cipher not in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"):
        raise ConversionError("当前仅适配 API 中已确认的 AES SS2022；其他 SS cipher 暂不猜测。")
    root = node
    if node.get("parent_id"):
        parents = [n for n in nodes if n.get("id") == node["parent_id"] and n.get("type") == "shadowsocks"]
        if len(parents) != 1 or parents[0].get("parent_id"):
            raise ConversionError("SS2022 父节点不可唯一确定，无法推导服务端密钥。")
        root = parents[0]
    timestamp = root.get("created_at")
    if type(timestamp) is not int or timestamp <= 0:
        raise ConversionError("SS2022 缺少整数创建时间，无法推导服务端密钥。")
    size = 16 if cipher == "2022-blake3-aes-128-gcm" else 32
    user_bytes = uuid.encode("ascii")
    if len(user_bytes) < size:
        raise ConversionError("账户 UUID 长度不满足 SS2022 密钥要求。")
    server_key = hashlib.md5(str(timestamp).encode("ascii")).hexdigest()[:size].encode("ascii")
    return base64.b64encode(server_key).decode() + ":" + base64.b64encode(user_bytes[:size]).decode()


def convert_node(node, uuid, all_nodes):
    kind = node.get("type")
    protocol = node.get("protocol") if kind == "v2node" else kind
    if protocol not in ("anytls", "trojan", "shadowsocks"):
        raise ConversionError("缺失节点使用尚未适配的协议；停止而不是静默遗漏节点。")
    port = node.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ConversionError("节点外部 port 不是有效整数；不使用 server_port 代替。")
    result = {
        "name": required_string(node.get("name")),
        "type": protocol,
        "server": required_string(node.get("host")),
        "port": port,
        "udp": True,
    }
    if protocol == "shadowsocks":
        if node.get("obfs") or node.get("obfs_settings"):
            raise ConversionError("SS2022 存在未适配混淆设置，停止转换。")
        result.update(type="ss", cipher=node["cipher"], password=ss_password(node, uuid, all_nodes))
        return result
    if node.get("network") not in (None, "", "tcp"):
        raise ConversionError("新增 TLS 节点的传输非 TCP，暂不猜测传输参数。")
    result["password"] = uuid
    tls = node.get("tls_settings") or {}
    if not isinstance(tls, dict):
        raise ConversionError("TLS 设置不是对象。")
    if kind == "v2node" and node.get("tls") not in (1, 2, "1", "2"):
        raise ConversionError("新增 TLS 节点未明确启用 TLS，停止转换。")
    sni = tls.get("server_name") or node.get("server_name")
    if sni:
        result["sni"] = required_string(sni)
    if flag(node.get("disable_sni")):
        raise ConversionError("新增节点要求关闭 SNI，尚未适配，停止转换。")
    result["skip-cert-verify"] = flag(tls.get("allow_insecure", node.get("allow_insecure")))
    fp = tls.get("fingerprint")
    if fp:
        if fp not in ("chrome", "firefox", "safari", "ios", "edge", "qq", "random"):
            raise ConversionError("未知 TLS 客户端指纹，停止转换。")
        result["client-fingerprint"] = fp
    elif protocol == "anytls":
        result["client-fingerprint"] = "chrome"
    pin = tls.get("pinned_peer_cert_sha256")
    if pin:
        if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", pin.replace(":", "")):
            raise ConversionError("证书指纹格式未适配，停止转换。")
        result["fingerprint"] = pin
    if node.get("tls") in (2, "2"):
        if protocol != "trojan":
            raise ConversionError("此协议的 Reality 模式尚未适配。")
        result["reality-opts"] = {
            "public-key": required_string(tls.get("public_key")),
            "short-id": tls.get("short_id") or "",
        }
    # Do not copy stale public_key/short_id/flow under standard TLS.
    return result


def build_complete(snapshot, official):
    if not isinstance(snapshot, dict) or snapshot.get("format") != "provider-account-nodes-v1":
        raise ConversionError("API 数据快照格式不匹配。")
    account = snapshot.get("account")
    uuid = required_string(account.get("uuid") if isinstance(account, dict) else None)
    if not re.fullmatch(r"[A-Za-z0-9-]{16,64}", uuid):
        raise ConversionError("账户 UUID 格式异常。")
    nodes = snapshot.get("nodes")
    if not isinstance(nodes, list) or not all(isinstance(n, dict) for n in nodes):
        raise ConversionError("API 节点列表格式不匹配。")
    if not isinstance(official, dict) or not isinstance(official.get("proxies"), list):
        raise ConversionError("官方配置缺少 proxies。")
    proxies = official["proxies"]
    if not all(isinstance(p, dict) and isinstance(p.get("name"), str) for p in proxies):
        raise ConversionError("官方节点结构异常。")
    names = [required_string(n.get("name")) for n in nodes]
    proxy_names = [p["name"] for p in proxies]
    if len(set(names)) != len(names) or len(set(proxy_names)) != len(proxy_names):
        raise ConversionError("存在重名节点，无法可靠合并。")
    by_name = {p["name"]: p for p in proxies}
    evidence = 0
    for n in nodes:
        p = by_name.get(n["name"])
        if p is None:
            continue
        protocol = n.get("protocol") if n.get("type") == "v2node" else n.get("type")
        if protocol in ("anytls", "trojan", "hysteria2", "vmess", "vless"):
            key = "uuid" if protocol in ("vmess", "vless") else "password"
            if p.get("type") != protocol or p.get(key) != uuid:
                raise ConversionError("同名官方节点的协议或账户凭据不匹配，停止跨账户合并。")
            evidence += 1
    if not evidence:
        raise ConversionError("没有同名官方节点可校验账户凭据，停止推测。")
    result = copy.deepcopy(official)
    added = []
    derived = 0
    for n in nodes:
        if n["name"] in by_name:
            continue
        converted = convert_node(n, uuid, nodes)
        result["proxies"].append(converted)
        added.append(n["name"])
        derived += converted["type"] == "ss"
    if added:
        groups = result.get("proxy-groups")
        if not isinstance(groups, list):
            raise ConversionError("配置没有可加入新增节点的策略组。")
        targets = [
            g
            for g in groups
            if isinstance(g, dict)
            and g.get("type") == "select"
            and g.get("name") in ("🚀 节点选择", "🚀 手动切换")
        ]
        if not targets:
            raise ConversionError("未找到节点选择或手动切换组，停止生成不可选节点。")
        for group in targets:
            if not isinstance(group.get("proxies"), list):
                raise ConversionError("策略组成员格式异常。")
            group["proxies"].extend(name for name in added if name not in group["proxies"])
    return result, {
        "api_nodes": len(nodes),
        "official_nodes": len(proxies),
        "added": len(added),
        "total": len(result["proxies"]),
        "credential_matches": evidence,
        "ss2022_derived": derived,
    }
