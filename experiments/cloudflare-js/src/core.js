import { createHash } from 'node:crypto';
import {
  CORE_SCHEMA, defineMappingTag, mapTag, parseEvents, constructFromEvents, dump, EVENT_DOCUMENT,
} from 'js-yaml';

export const ENGINE = 'event-yaml-v5-passthrough';

const UTF8_ENCODER = new TextEncoder();
const RAW_RULES = Symbol('rawRules');

// O(1) lookup table for ASCII characters that make a plain rule scalar ambiguous.
const PLAIN_FORBIDDEN = new Uint8Array(128);
for (let i = 0; i <= 0x1f; i++) PLAIN_FORBIDDEN[i] = 1;
PLAIN_FORBIDDEN[0x7f] = 1;
for (const ch of '[]{}\'"&#*!|>%@`') PLAIN_FORBIDDEN[ch.charCodeAt(0)] = 1;

const isHex = c => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);

// Construct directly from parser events: avoid a second, fully populated YAML AST.
// The default object map coerces numeric keys; explicitly keep our stricter contract.
const STRICT_SCHEMA = CORE_SCHEMA.withTags(defineMappingTag(mapTag.tagName, {
  ...mapTag,
  addPair(container, key, value) {
    if (typeof key !== 'string') fail('yaml_non_string_key');
    return mapTag.addPair(container, key, value);
  },
}));

export class SafeError extends Error {}
export const fail = code => { throw new SafeError(code); };
export const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const encodeUtf8 = value => UTF8_ENCODER.encode(value);

// UTF-8 takes at most 3 bytes per UTF-16 code unit; avoid scanning 200KB strings
// when character length already proves the payload is safely within bounds.
function assertMaxUtf8Bytes(value, limit, errorCode) {
  if (value.length > limit) fail(errorCode);
  if (value.length * 3 <= limit) return;
  if (UTF8_ENCODER.encode(value).byteLength > limit) fail(errorCode);
}

export const text = value => {
  if (typeof value !== 'string' || !value || /[\x00-\x1f\x7f]/.test(value)) fail('invalid_required_string');
  return value;
};
export function flag(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  if (value === true || value === 1 || value === '1' || value === 'true' || value === 'True') return true;
  if (value === false || value === 0 || value === '0' || value === 'false' || value === 'False' || value === '') return false;
  fail('invalid_boolean');
}

function validRuleScalar(raw, sStart, sEnd) {
  const first = raw.charCodeAt(sStart);
  if (first >= 65 && first <= 90) {
    // Plain rule scalar: must start with /^[A-Z][A-Z0-9-]*,/ and carry no YAML indicators.
    let i = sStart + 1;
    while (i < sEnd) {
      const c = raw.charCodeAt(i);
      if ((c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45) i++;
      else break;
    }
    if (i >= sEnd || raw.charCodeAt(i) !== 44) return false;
    for (let k = i + 1; k < sEnd; k++) {
      const c = raw.charCodeAt(k);
      if (c < 128) {
        if (PLAIN_FORBIDDEN[c] || (c === 58 && (k + 1 === sEnd || raw.charCodeAt(k + 1) === 32))) return false;
      } else {
        if (c <= 0x9f || c === 0x2028 || c === 0x2029 || c >= 0xfffe) return false;
        if (c >= 0xd800 && c <= 0xdfff) {
          if (c > 0xdbff || k + 1 >= sEnd) return false;
          const low = raw.charCodeAt(k + 1);
          if (low < 0xdc00 || low > 0xdfff) return false;
          k++;
        }
      }
    }
    return true;
  }
  if (first === 34) {
    // JSON-compatible double-quoted scalar without substring allocation or JSON.parse.
    if (sEnd - sStart < 2 || raw.charCodeAt(sEnd - 1) !== 34) return false;
    const limit = sEnd - 1;
    for (let k = sStart + 1; k < limit; k++) {
      const c = raw.charCodeAt(k);
      if (c === 34) return false;
      if (c === 92) {
        k++;
        if (k >= limit) return false;
        const esc = raw.charCodeAt(k);
        if (esc === 117) {
          if (k + 4 >= limit) return false;
          const h0 = raw.charCodeAt(k + 1), h1 = raw.charCodeAt(k + 2);
          if (!isHex(h0) || !isHex(h1) || !isHex(raw.charCodeAt(k + 3)) || !isHex(raw.charCodeAt(k + 4))) return false;
          // Defer surrogate escapes (\uD800..\uDFFF) to the strict parser.
          if ((h0 === 68 || h0 === 100) && ((h1 >= 56 && h1 <= 57) || (h1 >= 65 && h1 <= 70) || (h1 >= 97 && h1 <= 102))) return false;
          k += 4;
        } else if (esc !== 34 && esc !== 92 && esc !== 47 && esc !== 98 && esc !== 102 && esc !== 110 && esc !== 114 && esc !== 116) {
          return false;
        }
      } else if (c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c === 0x2028 || c === 0x2029 || c >= 0xfffe) {
        return false;
      } else if (c >= 0xd800 && c <= 0xdfff) {
        if (c > 0xdbff || k + 1 >= limit) return false;
        const low = raw.charCodeAt(k + 1);
        if (low < 0xdc00 || low > 0xdfff) return false;
        k++;
      }
    }
    return true;
  }
  if (first === 39) {
    // Single-quoted YAML scalar with doubled '' escapes.
    if (sEnd - sStart < 2 || raw.charCodeAt(sEnd - 1) !== 39) return false;
    const limit = sEnd - 1;
    for (let k = sStart + 1; k < limit; k++) {
      const c = raw.charCodeAt(k);
      if (c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c === 0x2028 || c === 0x2029 || c >= 0xfffe) return false;
      if (c === 39) {
        if (k + 1 >= limit || raw.charCodeAt(k + 1) !== 39) return false;
        k++;
      } else if (c >= 0xd800 && c <= 0xdfff) {
        if (c > 0xdbff || k + 1 >= limit) return false;
        const low = raw.charCodeAt(k + 1);
        if (low < 0xdc00 || low > 0xdfff) return false;
        k++;
      }
    }
    return true;
  }
  return false;
}

// Materialize rules array on demand only when caller reads config.rules directly.
function materializeRules(rawSlice, prefixLen) {
  const rules = [];
  let pos = 7; // Skip leading "rules:\n"
  while (pos < rawSlice.length) {
    let lineEnd = rawSlice.indexOf('\n', pos);
    if (lineEnd === -1) lineEnd = rawSlice.length;
    if (pos < lineEnd) {
      let sStart = pos + prefixLen, sEnd = lineEnd;
      if (sStart <= lineEnd && rawSlice.charCodeAt(pos + prefixLen - 2) === 45) {
        while (sEnd > sStart && rawSlice.charCodeAt(sEnd - 1) === 32) sEnd--;
        const first = rawSlice.charCodeAt(sStart);
        if (first === 34) {
          rules.push(JSON.parse(rawSlice.slice(sStart, sEnd)));
        } else if (first === 39) {
          const inner = rawSlice.slice(sStart + 1, sEnd - 1);
          rules.push(inner.includes("'") ? inner.replaceAll("''", "'") : inner);
        } else {
          rules.push(rawSlice.slice(sStart, sEnd));
        }
      }
    }
    pos = lineEnd + 1;
  }
  return rules;
}

// Restricted zero-allocation cursor scan for a trailing root rules list.
// Validated raw rules text passes straight through to serialize() unless mutated.
function trailingRules(raw) {
  const offset = raw.startsWith('rules:\n') ? 0 : raw.lastIndexOf('\nrules:\n') + 1;
  if (offset === 0 && !raw.startsWith('rules:\n')) return null;
  let pos = offset + 7, indent = -1, count = 0;
  while (pos < raw.length) {
    let lineEnd = raw.indexOf('\n', pos);
    if (lineEnd === -1) lineEnd = raw.length;
    if (pos < lineEnd) {
      let spaces = pos;
      while (spaces < lineEnd && raw.charCodeAt(spaces) === 32) spaces++;
      if (spaces < lineEnd) {
        const width = spaces - pos;
        if (indent === -1) indent = width;
        else if (width !== indent) return null;
        if (spaces + 2 >= lineEnd || raw.charCodeAt(spaces) !== 45 || raw.charCodeAt(spaces + 1) !== 32) return null;
        let sStart = spaces + 2, sEnd = lineEnd;
        while (sEnd > sStart && raw.charCodeAt(sEnd - 1) === 32) sEnd--;
        if (sStart === sEnd || !validRuleScalar(raw, sStart, sEnd)) return null;
        count++;
      }
    }
    pos = lineEnd + 1;
  }
  if (!count) return null;
  let value;
  try { value = parseYamlStrictUnchecked(raw.slice(0, offset) + 'rules: []\n'); }
  catch { return null; }
  if (!Object.hasOwn(value, 'rules') || !Array.isArray(value.rules) || value.rules.length) return null;
  const rawSlice = raw.endsWith('\n') ? raw.slice(offset) : raw.slice(offset) + '\n';
  attachRawRules(value, rawSlice, indent);
  return value;
}

function attachRawRules(target, rawSlice, indent) {
  const prefixLen = indent + 2;
  const lazyGetter = function getRules() {
    const materialized = materializeRules(rawSlice, prefixLen);
    this[RAW_RULES] = null;
    Object.defineProperty(this, 'rules', { value: materialized, writable: true, enumerable: true, configurable: true });
    return materialized;
  };
  Object.defineProperty(target, RAW_RULES, {
    value: { raw: rawSlice, indent, getter: lazyGetter }, writable: true, configurable: true,
  });
  Object.defineProperty(target, 'rules', {
    enumerable: true,
    configurable: true,
    get: lazyGetter,
    set(next) {
      this[RAW_RULES] = null;
      Object.defineProperty(this, 'rules', { value: next, writable: true, enumerable: true, configurable: true });
    },
  });
}

// 校验 RAW_RULES 仍绑定在未被删除或重定义的原始惰性枚举属性上
function rawRulesStateOf(config) {
  if (!object(config)) return null;
  const state = config[RAW_RULES];
  if (!state) return null;
  const desc = Object.getOwnPropertyDescriptor(config, 'rules');
  return desc && desc.enumerable && desc.get === state.getter ? state : null;
}

function rawRulesOf(config) {
  return rawRulesStateOf(config)?.raw ?? null;
}

export function parseYaml(raw, onPath = () => {}) {
  assertMaxUtf8Bytes(raw, 512 * 1024, 'experiment_yaml_too_large');
  const fast = trailingRules(raw);
  if (fast) { onPath('trailing-rules'); return fast; }
  onPath('strict');
  return parseYamlStrictUnchecked(raw);
}

export function parseYamlStrict(raw) {
  assertMaxUtf8Bytes(raw, 512 * 1024, 'experiment_yaml_too_large');
  return parseYamlStrictUnchecked(raw);
}

function parseYamlStrictUnchecked(raw) {
  try {
    const events = parseEvents(raw, { maxDepth: 100 });
    let documents = 0;
    for (const event of events) {
      if (event.anchorStart >= 0) fail('yaml_anchors_not_supported');
      if (event.type === EVENT_DOCUMENT) {
        documents++;
        // Do not silently accept unsupported version directives.
        for (const directive of event.directives) {
          if (directive.kind === 'yaml' && directive.version !== '1.1' && directive.version !== '1.2') fail('invalid_yaml');
        }
      }
    }
    if (documents !== 1) fail('invalid_yaml');
    const [value] = constructFromEvents(events, {
      source: raw, schema: STRICT_SCHEMA, maxAliases: 0, json: false,
    });
    if (!object(value)) fail('yaml_root_must_be_mapping');
    return value;
  } catch (error) {
    if (error instanceof SafeError) throw error;
    fail('invalid_yaml');
  }
}

function ssPassword(node, uuid, nodes) {
  if (node.cipher !== '2022-blake3-aes-128-gcm' && node.cipher !== '2022-blake3-aes-256-gcm') fail('unsupported_ss_cipher');
  let root = node;
  if (node.parent_id) {
    let parent = null;
    for (const n of nodes) {
      if (n.id === node.parent_id && n.type === 'shadowsocks') {
        if (parent) fail('invalid_ss_parent');
        parent = n;
      }
    }
    if (!parent || parent.parent_id) fail('invalid_ss_parent');
    root = parent;
  }
  if (!Number.isSafeInteger(root.created_at) || root.created_at <= 0) fail('invalid_ss_timestamp');
  const size = node.cipher === '2022-blake3-aes-128-gcm' ? 16 : 32;
  if (uuid.length < size) fail('invalid_ss_account');
  const key = createHash('md5').update(String(root.created_at), 'ascii').digest('hex').slice(0, size);
  return btoa(key) + ':' + btoa(uuid.slice(0, size));
}

export function convertNode(node, uuid, nodes) {
  const protocol = node.type === 'v2node' ? node.protocol : node.type;
  if (protocol !== 'anytls' && protocol !== 'trojan' && protocol !== 'shadowsocks') fail('unsupported_missing_node_protocol');
  if (!Number.isInteger(node.port) || node.port < 1 || node.port > 65535) fail('invalid_node_port');
  const result = { name: text(node.name), type: protocol, server: text(node.host), port: node.port, udp: true };
  if (protocol === 'shadowsocks') {
    if (node.obfs || node.obfs_settings) fail('unsupported_ss_obfs');
    return { ...result, type: 'ss', cipher: node.cipher, password: ssPassword(node, uuid, nodes) };
  }
  if (node.network !== undefined && node.network !== null && node.network !== '' && node.network !== 'tcp') fail('unsupported_node_network');
  result.password = uuid;
  const tls = node.tls_settings || {};
  if (!object(tls)) fail('invalid_tls_settings');
  if (node.type === 'v2node' && node.tls !== 1 && node.tls !== 2 && node.tls !== '1' && node.tls !== '2') fail('node_requires_explicit_tls');
  const sni = tls.server_name || node.server_name;
  if (sni) result.sni = text(sni);
  if (flag(node.disable_sni)) fail('unsupported_disable_sni');
  result['skip-cert-verify'] = flag(tls.allow_insecure ?? node.allow_insecure);
  if (tls.fingerprint) {
    if (!['chrome', 'firefox', 'safari', 'ios', 'edge', 'qq', 'random'].includes(tls.fingerprint)) fail('unsupported_fingerprint');
    result['client-fingerprint'] = tls.fingerprint;
  } else if (protocol === 'anytls') result['client-fingerprint'] = 'chrome';
  const pin = tls.pinned_peer_cert_sha256;
  if (pin) {
    if (typeof pin !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pin.replaceAll(':', ''))) fail('invalid_certificate_pin');
    result.fingerprint = pin;
  }
  if (node.tls === 2 || node.tls === '2') {
    if (protocol !== 'trojan') fail('unsupported_reality_protocol');
    result['reality-opts'] = { 'public-key': text(tls.public_key), 'short-id': tls.short_id || '' };
  }
  return result;
}

export function buildComplete(uuid, nodes, official) {
  if (typeof uuid !== 'string' || !/^[A-Za-z0-9-]{16,64}$/.test(uuid)) fail('invalid_account_uuid');
  if (!Array.isArray(nodes) || !nodes.length || !nodes.every(object)) fail('invalid_api_nodes');
  if (!object(official) || !Array.isArray(official.proxies) || !official.proxies.every(object)) fail('invalid_official_nodes');
  const seenApi = new Set();
  for (const n of nodes) {
    const name = text(n.name);
    if (seenApi.has(name)) fail('duplicate_node_name');
    seenApi.add(name);
  }
  const known = new Map();
  for (const p of official.proxies) {
    const name = text(p.name);
    if (known.has(name)) fail('duplicate_node_name');
    known.set(name, p);
  }
  let matches = 0;
  const missing = [];
  for (const node of nodes) {
    const existing = known.get(node.name);
    if (existing) {
      const protocol = node.type === 'v2node' ? node.protocol : node.type;
      if (protocol === 'anytls' || protocol === 'trojan' || protocol === 'hysteria2' || protocol === 'vmess' || protocol === 'vless') {
        const credKey = (protocol === 'vmess' || protocol === 'vless') ? 'uuid' : 'password';
        if (existing.type !== protocol || existing[credKey] !== uuid) fail('account_credential_mismatch');
        matches++;
      }
    } else {
      missing.push(node);
    }
  }
  if (!matches) fail('no_account_credential_evidence');

  // Targeted shallow copy preserves own descriptors (including __proto__ and lazy
  // RAW_RULES getter) without cloning thousands of untouched rule strings.
  const config = Object.defineProperties({}, Object.getOwnPropertyDescriptors(official));
  config.proxies = official.proxies.slice();
  if (Array.isArray(official['proxy-groups'])) {
    config['proxy-groups'] = official['proxy-groups'].map(g =>
      object(g) ? { ...g, ...(Array.isArray(g.proxies) ? { proxies: g.proxies.slice() } : {}) } : g);
  }

  const added = missing.map(n => convertNode(n, uuid, nodes));
  let ssDerived = 0;
  for (const n of added) if (n.type === 'ss') ssDerived++;
  config.proxies.push(...added);
  if (added.length) {
    if (!Array.isArray(config['proxy-groups'])) fail('missing_groups');
    const targets = config['proxy-groups'].filter(g => object(g) && g.type === 'select' && (g.name === '🚀 节点选择' || g.name === '🚀 手动切换'));
    if (!targets.length) fail('missing_target_select_group');
    for (const group of targets) {
      if (!Array.isArray(group.proxies)) fail('invalid_group_members');
      const existingNames = new Set(group.proxies);
      for (const node of added) {
        if (!existingNames.has(node.name)) {
          group.proxies.push(node.name);
          existingNames.add(node.name);
        }
      }
    }
  }
  validateConfig(config);
  // directDefaults only reorders existing policies or prepends builtin DIRECT
  // after verifying cycle safety, preserving all validateConfig invariants.
  directDefaults(config['proxy-groups']);
  return { config, report: { api_nodes: nodes.length, official_nodes: official.proxies.length,
    added: added.length, total: config.proxies.length, credential_matches: matches,
    ss2022_derived: ssDerived } };
}

const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);

export function validateConfig(config) {
  const hasValidatedRawRules = rawRulesOf(config) !== null;
  if (!Array.isArray(config.proxies) || !config.proxies.length || !Array.isArray(config['proxy-groups'])
    || (!hasValidatedRawRules && (!Array.isArray(config.rules) || !config.rules.every(r => typeof r === 'string')))) {
    fail('invalid_config_structure');
  }
  const groups = config['proxy-groups'];
  const policies = new Set(BUILTIN_POLICIES);
  for (const n of config.proxies) {
    if (!object(n) || !Number.isInteger(n.port) || n.port < 1 || n.port > 65535) fail('invalid_node_endpoint');
    text(n.server);
    const name = text(n.name);
    if (policies.has(name)) fail('node_or_group_name_conflict');
    policies.add(name);
  }
  const byName = new Map();
  for (const g of groups) {
    if (!object(g)) fail('invalid_group');
    text(g.type);
    const name = text(g.name);
    if (policies.has(name)) fail('node_or_group_name_conflict');
    policies.add(name);
    byName.set(name, g);
  }
  const providerObj = config['proxy-providers'] ?? {};
  for (const group of groups) {
    const members = group.proxies ?? [];
    if (!Array.isArray(members) || members.some(m => !policies.has(m))) fail('unknown_group_member');
    const providers = group.use ?? [];
    if (!Array.isArray(providers) || providers.some(p => !Object.hasOwn(providerObj, p))) fail('unknown_proxy_provider');
    if (!members.length && !providers.length && !group['include-all'] && !group['include-all-proxies'] && !group['include-all-providers']) fail('empty_group');
  }
  const visiting = new Set(), visited = new Set();
  function check(name) {
    if (visiting.has(name)) fail('cyclic_group_reference');
    if (visited.has(name)) return;
    visiting.add(name);
    for (const member of byName.get(name).proxies ?? []) if (byName.has(member)) check(member);
    visiting.delete(name); visited.add(name);
  }
  for (const name of byName.keys()) check(name);
}

export function directDefaults(groups) {
  const label = g => g.name.replace(/^[^A-Za-z0-9\u4e00-\u9fff]+/u, '').trim();
  const targets = groups.filter(g => g.type === 'select' && ['漏网之鱼', '微软服务', '苹果服务'].includes(label(g)));
  if (!targets.length) return;
  const direct = groups.find(g => g.type === 'select' && label(g) === '全球直连');
  const byName = new Map(groups.map(g => [g.name, g]));
  const targetNames = new Set(targets.map(g => g.name));
  function reachesTarget(name, seen = new Set()) {
    if (targetNames.has(name)) return true;
    if (seen.has(name) || !byName.has(name)) return false;
    seen.add(name);
    return (byName.get(name).proxies ?? []).some(m => reachesTarget(m, seen));
  }
  const safeDirect = direct && !reachesTarget(direct.name);
  const prefer = (g, name) => { g.proxies = [name, ...(g.proxies ?? []).filter(m => m !== name)]; };
  if (safeDirect) prefer(direct, 'DIRECT');
  for (const group of targets) prefer(group, safeDirect ? direct.name : 'DIRECT');
}

// Well-formed JSON.stringify escapes quotes, slashes, controls, and lone UTF-16 surrogates
// (paired surrogates like 🚀 are valid UTF-8 and stay on the fast direct-concat path).
const NEEDS_JSON_ESCAPE = /["\\\x00-\x1f\u0085\u2028\u2029]|[\ud800-\udbff](?![\udc00-\udfff])|(?:[^\ud800-\udbff]|^)[\udc00-\udfff]/;
const YAML_UNICODE_BREAKS = /[\u0085\u2028\u2029]/g;
const escapeBreak = ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0');

function copyWithoutRules(config) {
  const rest = {};
  let hasKeys = false;
  for (const key of Object.keys(config)) {
    if (key === 'rules') continue;
    hasKeys = true;
    Object.defineProperty(rest, key, {
      value: config[key], writable: true, enumerable: true, configurable: true,
    });
  }
  return hasKeys ? rest : null;
}

function formatQuotedRuleLine(rule, itemPrefix) {
  if (NEEDS_JSON_ESCAPE.test(rule)) {
    return itemPrefix + JSON.stringify(rule).replace(YAML_UNICODE_BREAKS, escapeBreak) + '\n';
  }
  return itemPrefix + '"' + rule + '"\n';
}

function serializeRulesArray(rules) {
  if (!rules.length) return 'rules: []\n';
  let out = 'rules:\n';
  for (let i = 0; i < rules.length; i++) out += formatQuotedRuleLine(rules[i], '  - ');
  return out;
}

// 解析单行已校验规则标量，用于直通模式下的精确重复项比对
function decodeValidatedScalar(rawSlice, sStart, sEnd) {
  while (sEnd > sStart && rawSlice.charCodeAt(sEnd - 1) === 32) sEnd--;
  const first = rawSlice.charCodeAt(sStart);
  if (first === 34) return JSON.parse(rawSlice.slice(sStart, sEnd));
  if (first === 39) {
    const inner = rawSlice.slice(sStart + 1, sEnd - 1);
    return inner.includes("'") ? inner.replaceAll("''", "'") : inner;
  }
  return rawSlice.slice(sStart, sEnd);
}

// 在不物化数千条官方规则的前提下前置自定义规则并精确剔除完全相同的重复规则
export function prependRules(config, prefixRules) {
  if (!prefixRules.length) return;
  const seen = new Set(prefixRules);
  const state = rawRulesStateOf(config);
  if (!state) {
    config.rules = [...prefixRules, ...config.rules.filter(r => !seen.has(r))];
    return;
  }
  const { raw: rawSlice, indent } = state;
  const itemPrefix = ' '.repeat(indent) + '- ';
  let prefixBlock = '';
  for (const r of prefixRules) prefixBlock += formatQuotedRuleLine(r, itemPrefix);

  // 仅当官方规则文本可能包含相同条目（或存在转义写法）时才逐行解码去重
  let mayOverlap = rawSlice.includes('\\u') || rawSlice.includes("''");
  if (!mayOverlap) {
    for (const r of prefixRules) {
      if (NEEDS_JSON_ESCAPE.test(r) || rawSlice.includes(r)) { mayOverlap = true; break; }
    }
  }

  let body = rawSlice.slice(7);
  if (mayOverlap) {
    const kept = [];
    const prefixLen = indent + 2;
    let pos = 7;
    while (pos < rawSlice.length) {
      let lineEnd = rawSlice.indexOf('\n', pos);
      if (lineEnd === -1) lineEnd = rawSlice.length;
      if (pos < lineEnd) {
        const sStart = pos + prefixLen;
        if (sStart <= lineEnd && rawSlice.charCodeAt(pos + indent) === 45) {
          const decoded = decodeValidatedScalar(rawSlice, sStart, lineEnd);
          if (!seen.has(decoded)) kept.push(rawSlice.slice(pos, lineEnd));
        } else {
          kept.push(rawSlice.slice(pos, lineEnd));
        }
      }
      pos = lineEnd + 1;
    }
    body = kept.length ? kept.join('\n') + '\n' : '';
  }
  attachRawRules(config, 'rules:\n' + prefixBlock + body, indent);
}

export function serialize(config) {
  const options = { schema: CORE_SCHEMA, noRefs: true, lineWidth: -1 };
  let yaml;
  const rawRules = rawRulesOf(config);
  if (rawRules !== null) {
    // Zero-serialize passthrough: rules block was already validated line-by-line
    // and its original lazy descriptor was never accessed, deleted or redefined.
    const rest = copyWithoutRules(config);
    yaml = (rest ? dump(rest, options) : '') + rawRules;
  } else if (object(config) && Object.prototype.propertyIsEnumerable.call(config, 'rules')
    && Array.isArray(config.rules) && config.rules.every(r => typeof r === 'string')) {
    const rest = copyWithoutRules(config);
    yaml = (rest ? dump(rest, options) : '') + serializeRulesArray(config.rules);
  } else {
    yaml = dump(config, options);
  }
  assertMaxUtf8Bytes(yaml, 1024 * 1024, 'experiment_output_too_large');
  return yaml;
}

export function parseIPv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    const p = parts[i];
    if (!p || p.length > 3 || (p.length > 1 && p.charCodeAt(0) === 48)) return null;
    let n = 0;
    for (let j = 0; j < p.length; j++) {
      const d = p.charCodeAt(j) - 48;
      if (d < 0 || d > 9) return null;
      n = n * 10 + d;
    }
    if (n > 255) return null;
    nums[i] = n;
  }
  return nums;
}

export function publicHostname(host) {
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host)) return false;
  return !/(?:^|\.)(?:localhost|local|internal|invalid|test)$/i.test(host);
}
