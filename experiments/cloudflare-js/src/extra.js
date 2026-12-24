import {
  SafeError, fail, object, parseIPv4, parseYamlStrict, validateConfig, directDefaults, prependRules,
} from './core.js';

const EXTRA_YAML_LIMIT = 64 * 1024;
const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);

const RULE_TYPES = new Set([
  'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX', 'GEOSITE',
  'IP-CIDR', 'IP-CIDR6', 'IP-ASN', 'GEOIP',
  'SRC-IP-CIDR', 'SRC-GEOIP', 'SRC-IP-ASN',
  'SRC-PORT', 'DST-PORT', 'IN-PORT', 'IN-TYPE', 'IN-USER', 'IN-NAME',
  'PROCESS-NAME', 'PROCESS-PATH', 'PROCESS-NAME-REGEX', 'PROCESS-PATH-REGEX',
  'NETWORK', 'UID', 'DSCP', 'RULE-SET', 'AND', 'OR', 'NOT', 'MATCH',
]);
const NO_RESOLVE_TYPES = new Set(['IP-CIDR', 'IP-CIDR6', 'IP-ASN', 'GEOIP', 'RULE-SET']);
const CIDR_TYPES = new Set(['IP-CIDR', 'IP-CIDR6', 'SRC-IP-CIDR']);
const PROVIDER_TYPES = new Set(['http', 'file', 'inline']);
const PROVIDER_BEHAVIORS = new Set(['domain', 'ipcidr', 'classical']);
const PROVIDER_FORMATS = new Set(['yaml', 'text', 'mrs']);
const OWN_RULE_PRIORITY = [
  { key: 'reject', providerName: 'own-reject', defaultPolicy: 'REJECT' },
  { key: 'direct', providerName: 'own-direct', defaultPolicy: 'DIRECT' },
  { key: 'proxy', providerName: 'own-proxy', defaultPolicy: null },
];

const VLESS_ALLOWED_KEYS = new Set([
  'type', 'security', 'encryption', 'flow', 'sni', 'serverName', 'fp',
  'pbk', 'sid', 'alpn', 'allowInsecure', 'insecure', 'host', 'path',
  'serviceName', 'mode', 'headerType', 'spx',
]);
const VLESS_FINGERPRINTS = new Set([
  'chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized',
]);
const HY2_ALLOWED_KEYS = new Set([
  'sni', 'insecure', 'allowInsecure', 'obfs', 'obfs-password', 'pinSHA256', 'alpn',
]);

const hasControl = s => /[\x00-\x1f\x7f]/.test(s);
const validDisplayName = v => typeof v === 'string' && Boolean(v.trim()) && v.length <= 256 && !hasControl(v);

function decodeUriPart(raw, errorCode) {
  try { return decodeURIComponent(raw); }
  catch { fail(errorCode); }
}

function decodeQueryPart(raw, errorCode) {
  try { return decodeURIComponent(raw.replaceAll('+', ' ')); }
  catch { fail(errorCode); }
}

// 按 RFC 3986 拆分 URI，兼容 Hysteria2 端口跳跃语法（如 443,5000-6000）与 IPv6 字面量
function splitCustomUri(link, errorCode) {
  const hashIdx = link.indexOf('#');
  const fragment = hashIdx >= 0 ? link.slice(hashIdx + 1) : '';
  const beforeHash = hashIdx >= 0 ? link.slice(0, hashIdx) : link;
  const qIdx = beforeHash.indexOf('?');
  const query = qIdx >= 0 ? beforeHash.slice(qIdx + 1) : '';
  const beforeQuery = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
  const schemeSep = beforeQuery.indexOf('://');
  if (schemeSep <= 0) fail(errorCode);
  const scheme = beforeQuery.slice(0, schemeSep).toLowerCase();
  const rest = beforeQuery.slice(schemeSep + 3);
  const slashIdx = rest.indexOf('/');
  const netloc = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
  const path = slashIdx >= 0 ? rest.slice(slashIdx) : '';
  return { scheme, netloc, path, query, fragment };
}

// 严格解析查询字符串：禁止无等号项、空键名、重复参数或超过 40 个字段
function parseStrictQuery(query, allowedKeys, invalidCode, dupOrUnsupportedCode) {
  const map = new Map();
  if (!query) return map;
  const parts = query.split('&');
  if (parts.length > 40) fail(invalidCode);
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq <= 0) fail(invalidCode);
    const key = decodeQueryPart(part.slice(0, eq), invalidCode);
    const val = decodeQueryPart(part.slice(eq + 1), invalidCode);
    if (!key || !allowedKeys.has(key) || map.has(key)) fail(dupOrUnsupportedCode);
    map.set(key, val);
  }
  return map;
}

// 校验 IPv6 地址语法（不含首尾方括号）
export function isValidIPv6(addr) {
  if (!addr || addr.length > 45 || !/^[0-9a-fA-F:.]+$/.test(addr) || addr.includes(':::')) return false;
  const doubleParts = addr.split('::');
  if (doubleParts.length > 2) return false;
  const expandSide = side => (side ? side.split(':') : []);
  const left = expandSide(doubleParts[0]);
  const right = doubleParts.length === 2 ? expandSide(doubleParts[1]) : [];
  if ((doubleParts[0].startsWith(':') || doubleParts[0].endsWith(':')) && doubleParts[0] !== '') return false;
  if (doubleParts.length === 2 && (doubleParts[1].startsWith(':') || doubleParts[1].endsWith(':')) && doubleParts[1] !== '') return false;

  let groups = 0;
  const all = [...left, ...right];
  for (let i = 0; i < all.length; i++) {
    const seg = all[i];
    if (seg.includes('.')) {
      if (i !== all.length - 1 || !parseIPv4(seg)) return false;
      groups += 2;
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return false;
      groups += 1;
    }
  }
  return doubleParts.length === 2 ? groups < 8 : groups === 8;
}

// 解析 authority 中的主机与端口串，将 IPv6 去括号并转小写
function splitHostAndPortSpec(authority, errorCode) {
  if (!authority) fail(errorCode);
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close <= 1) fail(errorCode);
    const ipv6 = authority.slice(1, close).toLowerCase();
    if (!isValidIPv6(ipv6)) fail(errorCode);
    const suffix = authority.slice(close + 1);
    if (suffix && !suffix.startsWith(':')) fail(errorCode);
    return { host: ipv6, portSpec: suffix ? suffix.slice(1) : null, hasColon: Boolean(suffix) };
  }
  const firstColon = authority.indexOf(':');
  if (firstColon >= 0 && authority.indexOf(':', firstColon + 1) >= 0) fail(errorCode);
  const host = (firstColon >= 0 ? authority.slice(0, firstColon) : authority).toLowerCase();
  if (!host || /[\s/?#@[\]\\]/.test(host)) fail(errorCode);
  return {
    host,
    portSpec: firstColon >= 0 ? authority.slice(firstColon + 1) : null,
    hasColon: firstColon >= 0,
  };
}

// 规范化并校验标准 UUID（支持 36 位带连字符或 32 位纯十六进制）
function normalizeUuid(value, errorCode) {
  const hex = value.replaceAll('-', '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) fail(errorCode);
  if (value.includes('-') && !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(value)) {
    fail(errorCode);
  }
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

// 解析并严格校验 VLESS 分享链接
export function parseVless(link) {
  if (typeof link !== 'string' || !link || link.length > 32768 || hasControl(link)) fail('invalid_vless_link');
  if (/%(?![0-9a-fA-F]{2})/.test(link)) fail('invalid_vless_encoding');
  const u = splitCustomUri(link, 'invalid_vless_authority');
  if (u.scheme !== 'vless' || (u.path !== '' && u.path !== '/')) fail('invalid_vless_authority');
  const atIdx = u.netloc.indexOf('@');
  if (atIdx <= 0 || u.netloc.indexOf('@', atIdx + 1) >= 0) fail('invalid_vless_authority');
  const rawUser = u.netloc.slice(0, atIdx);
  if (rawUser.includes(':')) fail('invalid_vless_authority');
  const uuid = normalizeUuid(decodeUriPart(rawUser, 'invalid_vless_link'), 'invalid_vless_link');
  const { host, portSpec, hasColon } = splitHostAndPortSpec(u.netloc.slice(atIdx + 1), 'invalid_vless_authority');
  if (!hasColon || !portSpec || !/^[0-9]{1,5}$/.test(portSpec)) fail('invalid_vless_port');
  const port = Number(portSpec);
  if (port < 1 || port > 65535) fail('invalid_vless_port');

  const q = parseStrictQuery(u.query, VLESS_ALLOWED_KEYS, 'invalid_vless_link', 'vless_duplicate_or_unsupported_parameter');
  for (const val of q.values()) if (hasControl(val)) fail('invalid_vless_parameter');

  const network = q.get('type') ?? 'tcp';
  const security = q.get('security') ?? 'none';
  if (!['tcp', 'ws', 'grpc', 'http'].includes(network) || !['none', 'tls', 'reality'].includes(security)) {
    fail('unsupported_vless_transport_or_security');
  }
  if ((q.get('encryption') ?? 'none') !== 'none' || (q.get('headerType') ?? 'none') !== 'none') {
    fail('unsupported_vless_encryption_or_header');
  }
  if (q.get('spx')) fail('unsupported_vless_spiderx');

  let name = decodeUriPart(u.fragment, 'invalid_vless_link');
  if (!name) name = `VLESS-${host}-${port}`;
  if (name.length > 256 || hasControl(name)) fail('invalid_vless_name');

  const node = {
    name, type: 'vless', server: host, port, uuid, network, udp: true, tls: security !== 'none',
  };
  if (q.has('sni') && q.has('serverName') && q.get('sni') !== q.get('serverName')) fail('conflicting_vless_sni');
  const sni = q.get('sni') || q.get('serverName') || '';
  if (security === 'none') {
    for (const k of ['sni', 'serverName', 'fp', 'alpn', 'pbk', 'sid', 'allowInsecure', 'insecure']) {
      if (q.has(k)) fail('tls_options_without_tls');
    }
  }
  if (sni) node.servername = sni;
  if (q.has('allowInsecure') && q.has('insecure') && q.get('allowInsecure') !== q.get('insecure')) {
    fail('conflicting_vless_insecure');
  }
  const insecure = q.get('allowInsecure') ?? q.get('insecure') ?? '0';
  if (!['0', '1', 'true', 'false'].includes(insecure)) fail('invalid_vless_insecure');
  if (security !== 'none') node['skip-cert-verify'] = insecure === '1' || insecure === 'true';

  const fp = q.get('fp');
  if (fp) {
    if (!VLESS_FINGERPRINTS.has(fp)) fail('unsupported_vless_fingerprint');
    node['client-fingerprint'] = fp;
  }
  if (q.has('alpn')) {
    const alpn = q.get('alpn').split(',');
    if (alpn.some(x => !x)) fail('invalid_vless_alpn');
    node.alpn = alpn;
  }
  if (security === 'reality') {
    const key = q.get('pbk') ?? '';
    let keyBytesLen = 0;
    if (/^[A-Za-z0-9_-]{43}$/.test(key)) {
      try { keyBytesLen = atob(key.replaceAll('-', '+').replaceAll('_', '/') + '=').length; } catch { keyBytesLen = 0; }
    }
    if (keyBytesLen !== 32) fail('invalid_vless_reality_public_key');
    const sid = q.get('sid') ?? '';
    if (!/^(?:[0-9a-fA-F]{2}){0,8}$/.test(sid)) fail('invalid_vless_reality_short_id');
    if (!sni || insecure === '1' || insecure === 'true') fail('reality_requires_sni_and_verification');
    node['reality-opts'] = { 'public-key': key, 'short-id': sid };
    if (!node['client-fingerprint']) node['client-fingerprint'] = 'chrome';
  } else if (q.has('pbk') || q.has('sid')) {
    fail('reality_options_without_reality');
  }
  const flow = q.get('flow');
  if (flow) {
    if (flow !== 'xtls-rprx-vision' || network !== 'tcp' || security === 'none') fail('unsupported_vless_flow');
    node.flow = flow;
  }
  if (network === 'ws') {
    const opts = { path: q.get('path') ?? '/' };
    if (q.get('host')) opts.headers = { Host: q.get('host') };
    node['ws-opts'] = opts;
  } else if (network === 'grpc') {
    if ((q.get('mode') ?? 'gun') !== 'gun' || q.has('host') || q.has('path')) fail('unsupported_grpc_options');
    node['grpc-opts'] = { 'grpc-service-name': q.get('serviceName') ?? '' };
  } else if (network === 'http') {
    const opts = { path: [q.get('path') ?? '/'] };
    if (q.get('host')) opts.headers = { Host: q.get('host').split(',') };
    node['http-opts'] = opts;
  } else if (q.has('path') || q.has('host')) {
    fail('unused_vless_transport_options');
  }
  if (network !== 'grpc' && (q.has('serviceName') || q.has('mode'))) fail('unused_vless_grpc_options');
  return node;
}

// 解析并严格校验 Hysteria2 / hy2 分享链接
export function parseHysteria2(link) {
  if (typeof link !== 'string' || !link || link.length > 32768 || /[\x00-\x20\x7f]/.test(link)) fail('invalid_hysteria2_link');
  if (/%(?![0-9a-fA-F]{2})/.test(link)) fail('invalid_hysteria2_encoding');
  const u = splitCustomUri(link, 'invalid_hysteria2_authority');
  if ((u.scheme !== 'hysteria2' && u.scheme !== 'hy2') || (u.path !== '' && u.path !== '/')) {
    fail('invalid_hysteria2_authority');
  }
  const atIdx = u.netloc.lastIndexOf('@');
  const rawUserinfo = atIdx >= 0 ? u.netloc.slice(0, atIdx) : '';
  const authority = atIdx >= 0 ? u.netloc.slice(atIdx + 1) : u.netloc;
  if (rawUserinfo.includes('@')) fail('invalid_hysteria2_authority');
  const auth = decodeUriPart(rawUserinfo, 'invalid_hysteria2_link');
  const { host, portSpec, hasColon } = splitHostAndPortSpec(authority, 'invalid_hysteria2_authority');
  if (hasColon && !portSpec) fail('invalid_hysteria2_port');
  const ports = portSpec ?? '443';

  let firstPort = null;
  for (const part of ports.split(',')) {
    if (!/^[0-9]{1,5}(?:-[0-9]{1,5})?$/.test(part)) fail('invalid_hysteria2_port');
    const bounds = part.split('-').map(Number);
    const start = bounds[0], end = bounds.length === 2 ? bounds[1] : bounds[0];
    if (start < 1 || start > 65535 || end < 1 || end > 65535 || start > end) fail('invalid_hysteria2_port');
    if (firstPort === null) firstPort = start;
  }

  const q = parseStrictQuery(u.query, HY2_ALLOWED_KEYS, 'invalid_hysteria2_link', 'hysteria2_duplicate_or_unsupported_parameter');
  const decodedFrag = decodeUriPart(u.fragment, 'invalid_hysteria2_link');
  const name = decodedFrag || `HY2-${host}-${firstPort}`;
  if (name.length > 256 || !name.trim()) fail('invalid_hysteria2_name');
  if (hasControl(auth) || hasControl(name)) fail('invalid_hysteria2_parameter');
  for (const val of q.values()) if (hasControl(val)) fail('invalid_hysteria2_parameter');

  if (q.has('insecure') && q.has('allowInsecure') && q.get('insecure') !== q.get('allowInsecure')) {
    fail('conflicting_hysteria2_insecure');
  }
  const insecure = q.get('insecure') ?? q.get('allowInsecure') ?? '0';
  if (!['0', '1', 'true', 'false'].includes(insecure)) fail('invalid_hysteria2_insecure');

  const node = {
    name, type: 'hysteria2', server: host, port: firstPort, password: auth,
    'skip-cert-verify': insecure === '1' || insecure === 'true',
  };
  if (ports.includes(',') || ports.includes('-')) node.ports = ports;
  if (q.has('sni')) {
    const sni = q.get('sni');
    if (!sni) fail('invalid_hysteria2_sni');
    node.sni = sni;
  }
  if (q.has('obfs') || q.has('obfs-password')) {
    if (q.get('obfs') !== 'salamander' || !q.get('obfs-password')) fail('invalid_hysteria2_obfs');
    node.obfs = 'salamander';
    node['obfs-password'] = q.get('obfs-password');
  }
  if (q.has('pinSHA256')) {
    const pin = q.get('pinSHA256');
    if (!/^(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})$/.test(pin)) {
      fail('invalid_hysteria2_certificate_pin');
    }
    node.fingerprint = pin;
  }
  if (q.has('alpn')) {
    const alpn = q.get('alpn').split(',');
    if (alpn.some(x => !x)) fail('invalid_hysteria2_alpn');
    node.alpn = alpn;
  }
  return node;
}

// 解析单条分享链接项（支持纯字符串或 { name, link } 字典）
export function parseShareLink(entry) {
  let customName = null, link = entry;
  if (object(entry)) {
    const keys = Object.keys(entry);
    if (keys.length !== 2 || !Object.hasOwn(entry, 'name') || !Object.hasOwn(entry, 'link') || !validDisplayName(entry.name)) {
      fail('invalid_extra_node_name_or_fields');
    }
    customName = entry.name;
    link = entry.link;
  }
  if (typeof link !== 'string' || !link.trim()) fail('invalid_extra_node_link');
  const colon = link.indexOf(':');
  const scheme = (colon >= 0 ? link.slice(0, colon) : '').toLowerCase();
  let node;
  if (scheme === 'vless') node = parseVless(link);
  else if (scheme === 'hysteria2' || scheme === 'hy2') node = parseHysteria2(link);
  else fail('unsupported_extra_node_protocol');
  if (customName !== null) node.name = customName;
  return node;
}

// 校验直接书写的 Mihomo 原始节点字典
function validateRawProxyNode(entry) {
  if (!object(entry)) fail('invalid_extra_proxy_object');
  if (!validDisplayName(entry.name)) fail('invalid_extra_proxy_name');
  if (typeof entry.type !== 'string' || !entry.type.trim() || hasControl(entry.type)) fail('invalid_extra_proxy_type');
  if (typeof entry.server !== 'string' || !entry.server.trim() || hasControl(entry.server)) fail('invalid_extra_proxy_server');
  if (!Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535) fail('invalid_extra_proxy_port');
  return structuredClone(entry);
}

function stringList(value, errorCode = 'expected_nonempty_strings') {
  if (!Array.isArray(value) || value.some(x => typeof x !== 'string' || !x.trim() || hasControl(x))) fail(errorCode);
  return value;
}

// 括号平衡切分 Mihomo 规则（兼容 AND/OR/NOT 嵌套逻辑规则）
export function splitRule(rule) {
  if (typeof rule !== 'string' || /[\x00-\x1f\x7f]/.test(rule)) fail('invalid_extra_rule');
  let depth = 0, start = 0;
  const parts = [];
  for (let i = 0; i < rule.length; i++) {
    const c = rule.charCodeAt(i);
    if (c === 40) depth++;
    else if (c === 41) {
      depth--;
      if (depth < 0) fail('unbalanced_extra_rule');
    } else if (c === 44 && depth === 0) {
      parts.push(rule.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(rule.slice(start).trim());
  if (depth !== 0 || parts.some(p => !p)) fail('invalid_extra_rule');
  return parts;
}

export function isValidCidr(value) {
  const slash = value.indexOf('/');
  if (slash <= 0 || value.indexOf('/', slash + 1) >= 0) return false;
  const addr = value.slice(0, slash);
  const maskStr = value.slice(slash + 1);
  if (!/^(?:0|[1-9][0-9]{0,2})$/.test(maskStr)) return false;
  const mask = Number(maskStr);
  if (parseIPv4(addr)) return mask >= 0 && mask <= 32;
  if (isValidIPv6(addr)) return mask >= 0 && mask <= 128;
  return false;
}

export function validateExtraRule(rule, policies, ruleProviders) {
  const parts = splitRule(rule);
  const kind = parts[0];
  if (!RULE_TYPES.has(kind)) fail('unsupported_extra_rule_type');
  if (kind === 'MATCH') fail('extra_match_would_shadow_official_rules');
  if (parts.at(-1) === 'no-resolve') {
    if (!NO_RESOLVE_TYPES.has(kind)) fail('invalid_extra_rule_no_resolve');
    parts.pop();
  }
  if (parts.length !== 3 || !policies.has(parts[2])) fail('invalid_extra_rule_or_unknown_policy');
  if (kind === 'RULE-SET' && !Object.hasOwn(ruleProviders, parts[1])) fail('unknown_extra_rule_provider');
  if (CIDR_TYPES.has(kind) && !isValidCidr(parts[1])) fail('invalid_extra_rule_cidr');
  return kind;
}

// 校验 classical 格式 rule-provider 内的单条规则（不含策略名）
export function validateClassicalProviderRule(rule) {
  const parts = splitRule(rule);
  const kind = parts[0];
  if (!RULE_TYPES.has(kind)) fail('unsupported_provider_rule_type');
  if (kind === 'MATCH' || kind === 'RULE-SET') fail('disallowed_provider_rule_type');
  if (parts.at(-1) === 'no-resolve') {
    if (!NO_RESOLVE_TYPES.has(kind)) fail('invalid_provider_rule_no_resolve');
    parts.pop();
  }
  if (parts.length !== 2) fail('provider_rule_must_not_include_policy');
  if (CIDR_TYPES.has(kind) && !isValidCidr(parts[1])) fail('invalid_provider_rule_cidr');
  return kind;
}

// 校验 rule-provider 名称与定义，确保可安全用于 RULE-SET 与客户端拉取
function validateProviderPath(value) {
  if (typeof value !== 'string' || !value.trim() || value.length > 512 || hasControl(value)) {
    fail('invalid_rule_provider_path');
  }
  if (value.includes('\\') || value.split('/').includes('..')) fail('invalid_rule_provider_path');
}

function validateProviderHttpUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 2048 || /[\x00-\x20\x7f\\]/.test(value)) {
    fail('invalid_rule_provider_url');
  }
  let parsed;
  try { parsed = new URL(value); } catch { fail('invalid_rule_provider_url'); }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:')
    || parsed.username || parsed.password || parsed.hash) {
    fail('invalid_rule_provider_url');
  }
}

export function validateRuleProvider(name, entry) {
  if (typeof name !== 'string' || !name.trim() || name.length > 128 || hasControl(name) || name.includes(',')) {
    fail('invalid_rule_provider_name');
  }
  if (!object(entry)) fail('invalid_rule_provider_object');
  if (!PROVIDER_TYPES.has(entry.type)) fail('invalid_rule_provider_type');
  if (!PROVIDER_BEHAVIORS.has(entry.behavior)) fail('invalid_rule_provider_behavior');
  if (entry.format !== undefined && !PROVIDER_FORMATS.has(entry.format)) fail('invalid_rule_provider_format');
  if (entry.interval !== undefined && (!Number.isInteger(entry.interval) || entry.interval < 60 || entry.interval > 604800)) {
    fail('invalid_rule_provider_interval');
  }
  if (entry.path !== undefined) validateProviderPath(entry.path);
  if (entry.type === 'http') {
    validateProviderHttpUrl(entry.url);
  } else if (entry.type === 'file') {
    if (entry.path === undefined) fail('invalid_rule_provider_path');
  } else if (entry.type === 'inline') {
    stringList(entry.payload, 'invalid_rule_provider_payload');
  }
  return structuredClone(entry);
}

// 根据内置规则集清单与运行时配置生成自动注入的 rule-providers 与前置规则
function resolveOwnRules(ownRulesOptions) {
  if (!ownRulesOptions || !ownRulesOptions.enabled) return { ruleProviders: {}, rules: [], count: 0 };
  const manifest = ownRulesOptions.manifest;
  const providersList = Array.isArray(manifest?.providers) ? manifest.providers : [];
  if (!providersList.length) return { ruleProviders: {}, rules: [], count: 0 };
  const baseUrl = String(ownRulesOptions.baseUrl ?? '').replace(/\/+$/, '');
  validateProviderHttpUrl(baseUrl);
  const proxyPolicy = ownRulesOptions.proxyPolicy || '🚀 节点选择';

  const byName = new Map(providersList.map(item => [item.name, item]));
  const ruleProviders = {};
  const rules = [];
  let count = 0;

  for (const spec of OWN_RULE_PRIORITY) {
    const item = byName.get(spec.providerName);
    if (!item || !Number.isInteger(item.count) || item.count <= 0) continue;
    const format = item.format || 'yaml';
    const behavior = item.behavior || 'classical';
    const policy = spec.defaultPolicy ?? proxyPolicy;
    ruleProviders[spec.providerName] = {
      type: 'http',
      behavior,
      format,
      url: `${baseUrl}/${item.file}`,
      path: `./rule_provider/${spec.providerName}.${format}`,
      interval: 86400,
    };
    rules.push(`RULE-SET,${spec.providerName},${policy}`);
    count++;
  }
  return { ruleProviders, rules, count };
}

// 判断 YAML 环境变量是否为空或仅含注释行
function isEffectivelyEmptyYaml(raw) {
  if (raw === undefined || raw === null) return true;
  if (typeof raw !== 'string') fail('invalid_extra_yaml_type');
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (trimmed && !trimmed.startsWith('#')) return false;
  }
  return true;
}

function parseBoundedExtraYaml(raw, errorCode) {
  if (isEffectivelyEmptyYaml(raw)) return {};
  if (raw.length > EXTRA_YAML_LIMIT) fail(errorCode);
  return parseYamlStrict(raw);
}

const EMPTY_NODES_SPEC = Object.freeze({ nodes: [], groups: [], targetGroups: null });
const EMPTY_RULES_SPEC = Object.freeze({ rules: [], ruleProviders: Object.freeze({}) });

let cachedNodesSpecEntry = null;
let cachedRulesSpecEntry = null;

// 解析并缓存 EXTRA_NODES_YAML（支持 links、proxies、target-groups、proxy-groups）
export function compileExtraNodes(rawYaml) {
  if (isEffectivelyEmptyYaml(rawYaml)) return EMPTY_NODES_SPEC;
  if (cachedNodesSpecEntry && cachedNodesSpecEntry.raw === rawYaml) return cachedNodesSpecEntry.spec;

  const doc = parseBoundedExtraYaml(rawYaml, 'extra_nodes_yaml_too_large');
  for (const key of Object.keys(doc)) {
    if (key !== 'links' && key !== 'proxies' && key !== 'target-groups' && key !== 'proxy-groups') {
      fail('unknown_extra_nodes_key');
    }
  }
  const links = doc.links ?? [];
  if (!Array.isArray(links)) fail('invalid_extra_links_list');
  const parsedNodes = [];
  for (let i = 0; i < links.length; i++) {
    try { parsedNodes.push(parseShareLink(links[i])); }
    catch (err) {
      const code = err instanceof SafeError ? err.message : 'invalid_extra_node_link';
      fail(`extra_nodes_item_${i + 1}_${code}`);
    }
  }
  const rawProxies = doc.proxies ?? [];
  if (!Array.isArray(rawProxies)) fail('invalid_extra_proxies_list');
  for (let i = 0; i < rawProxies.length; i++) {
    try { parsedNodes.push(validateRawProxyNode(rawProxies[i])); }
    catch (err) {
      const code = err instanceof SafeError ? err.message : 'invalid_extra_proxy_object';
      fail(`extra_proxies_item_${i + 1}_${code}`);
    }
  }
  const extraGroups = doc['proxy-groups'] ?? [];
  if (!Array.isArray(extraGroups)) fail('invalid_extra_groups');
  for (const g of extraGroups) {
    if (!object(g) || !validDisplayName(g.name)) fail('invalid_extra_group');
  }
  const targetGroups = Object.hasOwn(doc, 'target-groups')
    ? stringList(doc['target-groups'], 'invalid_extra_target_groups').slice()
    : null;
  if (parsedNodes.length && targetGroups !== null && !targetGroups.length) {
    fail('extra_nodes_require_target_groups');
  }
  const spec = { nodes: parsedNodes, groups: extraGroups, targetGroups };
  cachedNodesSpecEntry = { raw: rawYaml, spec };
  return spec;
}

// 解析并缓存 EXTRA_RULES_YAML（支持 rules 与 rule-providers，预去重与基础语法校验）
export function compileExtraRules(rawYaml) {
  if (isEffectivelyEmptyYaml(rawYaml)) return EMPTY_RULES_SPEC;
  if (cachedRulesSpecEntry && cachedRulesSpecEntry.raw === rawYaml) return cachedRulesSpecEntry.spec;

  const doc = parseBoundedExtraYaml(rawYaml, 'extra_rules_yaml_too_large');
  for (const key of Object.keys(doc)) {
    if (key !== 'rules' && key !== 'rule-providers') fail('unknown_extra_rules_key');
  }
  const rawProviders = doc['rule-providers'] ?? {};
  if (!object(rawProviders)) fail('invalid_extra_rule_providers');
  const ruleProviders = {};
  for (const [name, entry] of Object.entries(rawProviders)) {
    try { ruleProviders[name] = validateRuleProvider(name, entry); }
    catch (err) {
      const code = err instanceof SafeError ? err.message : 'invalid_rule_provider_object';
      fail(`extra_rule_provider_${code}`);
    }
  }
  const rawRules = stringList(doc.rules ?? [], 'invalid_extra_rules_list');
  const seen = new Set();
  const deduped = [];
  for (const r of rawRules) {
    splitRule(r);
    if (!seen.has(r)) { seen.add(r); deduped.push(r); }
  }
  const spec = { rules: deduped, ruleProviders };
  cachedRulesSpecEntry = { raw: rawYaml, spec };
  return spec;
}

// 将预编译的自定义节点、策略组、自定义规则集与前置规则合并到官方完整配置中
export function applyExtras(config, nodesSpec, rulesSpec, ownRulesOptions = null) {
  const ownAdditions = resolveOwnRules(ownRulesOptions);
  const extraProviderEntries = Object.entries(rulesSpec.ruleProviders ?? {});
  if (!nodesSpec.nodes.length && !nodesSpec.groups.length
    && !rulesSpec.rules.length && !extraProviderEntries.length && !ownAdditions.count) {
    return { extra_nodes: 0, extra_rules: 0, extra_rule_providers: 0, own_rule_providers: 0 };
  }
  const policies = new Set(BUILTIN_POLICIES);
  for (const p of config.proxies) policies.add(p.name);
  for (const g of config['proxy-groups']) policies.add(g.name);

  const clonedNodes = [];
  for (const node of nodesSpec.nodes) {
    if (policies.has(node.name)) fail('extra_node_name_conflict');
    policies.add(node.name);
    clonedNodes.push(structuredClone(node));
  }
  if (clonedNodes.length) config.proxies.push(...clonedNodes);

  const groups = config['proxy-groups'];
  for (const addition of nodesSpec.groups) {
    const existing = groups.find(g => g.name === addition.name);
    if (existing) {
      for (const k of Object.keys(addition)) {
        if (k !== 'name' && k !== 'proxies') fail('existing_group_only_accepts_members');
      }
      if (!Array.isArray(existing.proxies)) existing.proxies = [];
      const memberSet = new Set(existing.proxies);
      for (const member of stringList(addition.proxies ?? [], 'invalid_extra_group_members')) {
        if (!memberSet.has(member)) { existing.proxies.push(member); memberSet.add(member); }
      }
    } else {
      if (typeof addition.type !== 'string' || !addition.type.trim()) fail('new_group_requires_type');
      groups.push(structuredClone(addition));
      policies.add(addition.name);
    }
  }

  if (clonedNodes.length) {
    const targets = nodesSpec.targetGroups ?? ['🚀 节点选择'];
    for (const targetName of targets) {
      const group = groups.find(g => g.name === targetName && g.type === 'select');
      if (!group) fail('target_select_group_not_found');
      if (!Array.isArray(group.proxies)) group.proxies = [];
      const memberSet = new Set(group.proxies);
      for (const node of clonedNodes) {
        if (!memberSet.has(node.name)) { group.proxies.push(node.name); memberSet.add(node.name); }
      }
    }
  }

  if (clonedNodes.length || nodesSpec.groups.length) {
    directDefaults(groups);
    validateConfig(config);
  }

  let ruleProviders = object(config['rule-providers']) ? config['rule-providers'] : {};
  if (ownAdditions.count || extraProviderEntries.length) {
    ruleProviders = { ...ruleProviders };
    for (const [name, entry] of Object.entries(ownAdditions.ruleProviders)) {
      if (Object.hasOwn(ruleProviders, name)) fail('own_rule_provider_name_conflict');
      ruleProviders[name] = entry;
    }
    for (const [name, entry] of extraProviderEntries) {
      if (Object.hasOwn(ruleProviders, name)) fail('extra_rule_provider_name_conflict');
      ruleProviders[name] = structuredClone(entry);
    }
    config['rule-providers'] = ruleProviders;
  }

  const combinedRules = [];
  const seenCombined = new Set();
  for (const r of rulesSpec.rules) {
    validateExtraRule(r, policies, ruleProviders);
    if (!seenCombined.has(r)) { combinedRules.push(r); seenCombined.add(r); }
  }
  for (const r of ownAdditions.rules) {
    try { validateExtraRule(r, policies, ruleProviders); }
    catch { fail('own_rules_proxy_policy_not_found'); }
    if (!seenCombined.has(r)) { combinedRules.push(r); seenCombined.add(r); }
  }
  if (combinedRules.length) prependRules(config, combinedRules);

  return {
    extra_nodes: clonedNodes.length,
    extra_rules: rulesSpec.rules.length,
    ...(extraProviderEntries.length ? { extra_rule_providers: extraProviderEntries.length } : {}),
    ...(ownAdditions.count ? { own_rule_providers: ownAdditions.count } : {}),
  };
}
