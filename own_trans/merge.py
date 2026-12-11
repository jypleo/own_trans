"""Pure composition seam: official config + mounted YAML -> validated config."""

import copy
import ipaddress
import re

from .errors import ConfigError
from .share_links import parse_share_link

BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
RULE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
    "GEOIP",
    "SRC-IP-CIDR",
    "SRC-GEOIP",
    "SRC-IP-ASN",
    "SRC-PORT",
    "DST-PORT",
    "IN-PORT",
    "IN-TYPE",
    "IN-USER",
    "IN-NAME",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "NETWORK",
    "UID",
    "DSCP",
    "RULE-SET",
    "AND",
    "OR",
    "NOT",
    "MATCH",
}


def string_list(value):
    if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
        raise ConfigError("expected_nonempty_strings")
    return value


def split_rule(rule):
    if not isinstance(rule, str) or any(ord(c) < 32 for c in rule):
        raise ConfigError("invalid_rule")
    depth = 0
    start = 0
    parts = []
    for i, c in enumerate(rule):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if depth < 0:
            raise ConfigError("unbalanced_rule")
        if c == "," and depth == 0:
            parts.append(rule[start:i].strip())
            start = i + 1
    parts.append(rule[start:].strip())
    if depth or not all(parts):
        raise ConfigError("invalid_rule")
    return parts


def validate_rule(rule, policies, providers):
    parts = split_rule(rule)
    kind = parts[0]
    if kind not in RULE_TYPES:
        raise ConfigError("unsupported_extra_rule_type")
    if parts[-1] == "no-resolve":
        if kind not in {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "RULE-SET"}:
            raise ConfigError("invalid_no_resolve")
        parts.pop()
    if len(parts) != (2 if kind == "MATCH" else 3) or parts[-1] not in policies:
        raise ConfigError("invalid_rule_or_unknown_policy")
    if kind == "RULE-SET" and parts[1] not in providers:
        raise ConfigError("unknown_rule_provider")
    if kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        try:
            ipaddress.ip_network(parts[1], strict=False)
        except ValueError:
            raise ConfigError("invalid_rule_cidr") from None
    return kind


def validate_config(config):
    proxies = config.get("proxies")
    groups = config.get("proxy-groups")
    if not isinstance(proxies, list) or not proxies or not isinstance(groups, list):
        raise ConfigError("missing_nodes_or_groups")
    names = []
    for node in proxies:
        if not isinstance(node, dict) or not isinstance(node.get("name"), str) or not node["name"]:
            raise ConfigError("invalid_node")
        if (
            not isinstance(node.get("server"), str)
            or not node["server"]
            or type(node.get("port")) is not int
            or not 1 <= node["port"] <= 65535
        ):
            raise ConfigError("invalid_node_endpoint")
        names.append(node["name"])
    group_names = []
    for group in groups:
        if (
            not isinstance(group, dict)
            or not isinstance(group.get("name"), str)
            or not group["name"]
            or not group.get("type")
        ):
            raise ConfigError("invalid_group")
        group_names.append(group["name"])
    all_names = names + group_names
    if len(set(all_names)) != len(all_names) or set(all_names) & BUILTINS:
        raise ConfigError("node_or_group_name_conflict")
    policies = set(all_names) | BUILTINS
    proxy_providers = config.get("proxy-providers", {})
    graph = {}
    for group in groups:
        members = string_list(group.get("proxies", []))
        if any(x not in policies for x in members):
            raise ConfigError("unknown_group_member")
        if any(p not in proxy_providers for p in string_list(group.get("use", []))):
            raise ConfigError("unknown_proxy_provider")
        if (
            not members
            and not group.get("use")
            and not group.get("include-all")
            and not group.get("include-all-proxies")
            and not group.get("include-all-providers")
        ):
            raise ConfigError("empty_group")
        graph[group["name"]] = [x for x in members if x in group_names]
    visiting, visited = set(), set()

    def visit(name):
        if name in visiting:
            raise ConfigError("cyclic_group_reference")
        if name in visited:
            return
        visiting.add(name)
        for target in graph[name]:
            visit(target)
        visiting.remove(name)
        visited.add(name)

    for name in graph:
        visit(name)
    if not isinstance(config.get("rules"), list) or any(not isinstance(r, str) for r in config["rules"]):
        raise ConfigError("invalid_rules_list")
    return policies


def apply_direct_defaults(groups):
    """Select defaults by member order, tolerating decorative emoji prefixes."""

    def label(group):
        return re.sub(r"^[^A-Za-z0-9\u4e00-\u9fff]+", "", group["name"]).strip()

    targets = [
        g for g in groups if g["type"] == "select" and label(g) in {"漏网之鱼", "微软服务", "苹果服务"}
    ]
    if not targets:
        return
    direct = next((g for g in groups if g["type"] == "select" and label(g) == "全球直连"), None)
    by_name = {g["name"]: g for g in groups}
    target_names = {g["name"] for g in targets}

    def reaches_target(name, seen):
        if name in target_names:
            return True
        if name in seen or name not in by_name:
            return False
        seen.add(name)
        return any(reaches_target(member, seen) for member in by_name[name].get("proxies", []))

    # Never introduce a cycle if an unusual upstream direct group points back.
    if direct and reaches_target(direct["name"], set()):
        direct = None

    def prefer(group, member):
        group["proxies"] = [member] + [x for x in group.get("proxies", []) if x != member]

    if direct:
        prefer(direct, "DIRECT")
    for group in targets:
        prefer(group, direct["name"] if direct else "DIRECT")


def compose(base, nodes_file, rules_file):
    if set(nodes_file) - {"links", "target-groups", "proxy-groups"}:
        raise ConfigError("unknown_extra_nodes_key")
    if set(rules_file) - {"rules"}:
        raise ConfigError("unknown_extra_rules_key")
    result = copy.deepcopy(base)
    policies = validate_config(result)
    links = nodes_file.get("links", [])
    if not isinstance(links, list):
        raise ConfigError("invalid_extra_links_list")
    extra = []
    for index, link in enumerate(links, 1):
        try:
            node = parse_share_link(link)
        except ConfigError as error:
            raise ConfigError(f"extra_nodes_item_{index}:{error}") from None
        if node["name"] in policies:
            raise ConfigError("extra_node_name_conflict")
        policies.add(node["name"])
        extra.append(node)
    result["proxies"].extend(extra)
    groups = result["proxy-groups"]
    additions = nodes_file.get("proxy-groups", [])
    if not isinstance(additions, list):
        raise ConfigError("invalid_extra_groups")
    for addition in additions:
        if not isinstance(addition, dict) or not isinstance(addition.get("name"), str):
            raise ConfigError("invalid_extra_group")
        existing = next((g for g in groups if g["name"] == addition["name"]), None)
        if existing:
            if set(addition) - {"name", "proxies"}:
                raise ConfigError("existing_group_only_accepts_members")
            members = existing.setdefault("proxies", [])
            for member in string_list(addition.get("proxies", [])):
                if member not in members:
                    members.append(member)
        else:
            if not addition.get("type"):
                raise ConfigError("new_group_requires_type")
            groups.append(copy.deepcopy(addition))
    if extra:
        targets = string_list(nodes_file.get("target-groups", ["🚀 节点选择"]))
        if not targets:
            raise ConfigError("extra_nodes_require_target_groups")
        for name in targets:
            group = next((g for g in groups if g["name"] == name and g["type"] == "select"), None)
            if group is None:
                raise ConfigError("target_select_group_not_found")
            members = group.setdefault("proxies", [])
            for node in extra:
                if node["name"] not in members:
                    members.append(node["name"])
    apply_direct_defaults(groups)
    policies = validate_config(result)
    extra_rules = string_list(rules_file.get("rules", []))
    seen, prefix = set(), []
    for rule in extra_rules:
        kind = validate_rule(rule, policies, result.get("rule-providers", {}))
        if kind == "MATCH":
            raise ConfigError("extra_match_would_shadow_official_rules")
        if rule not in seen:
            prefix.append(rule)
            seen.add(rule)
    result["rules"] = prefix + [r for r in result["rules"] if r not in seen]
    # Official complex rules are preserved; validate ordinary policy references too.
    for rule in result["rules"]:
        parts = split_rule(rule)
        if parts[0] in RULE_TYPES:
            validate_rule(rule, policies, result.get("rule-providers", {}))
    return result
