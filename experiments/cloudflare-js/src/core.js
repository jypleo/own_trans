import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import {
  CORE_SCHEMA, defineMappingTag, mapTag, parseEvents, constructFromEvents, dump, EVENT_DOCUMENT,
} from 'js-yaml';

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
export const text = value => {
  if (typeof value !== 'string' || !value || /[\x00-\x1f\x7f]/.test(value)) fail('invalid_required_string');
  return value;
};
export function flag(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  if ([true, 1, '1', 'true', 'True'].includes(value)) return true;
  if ([false, 0, '0', 'false', 'False', ''].includes(value)) return false;
  fail('invalid_boolean');
}

// Restricted fast path for a trailing root rules list. Anything ambiguous uses
// the complete parser. Parse the header with a real placeholder mapping entry,
// so quoted/multiline content, duplicate keys and directives stay validated.
function trailingRules(raw) {
  const offset = raw.startsWith('rules:\n') ? 0 : raw.lastIndexOf('\nrules:\n') + 1;
  if (offset === 0 && !raw.startsWith('rules:\n')) return null;
  const rules = [];
  let prefix;
  for (const line of raw.slice(offset + 7).split('\n')) {
    if (!line) continue;
    if (prefix === undefined) {
      let width = 0;
      while (line.charCodeAt(width) === 32) width++;
      if (width === line.length) continue;
      prefix = line.slice(0, width) + '- ';
    }
    if (!line.startsWith(prefix)) {
      if (/^ *$/.test(line)) continue;
      return null;
    }
    let scalar = line.slice(prefix.length);
    if (scalar.endsWith(' ')) scalar = scalar.replace(/ +$/, '');
    const first = scalar.charCodeAt(0);
    if (first >= 65 && first <= 90) {
      // Merge safety scans; no match arrays and no quoted-scalar work for the
      // common plain rule case. Preserve the complete parser on ambiguity.
      if (!/^[A-Z][A-Z0-9-]*,/.test(scalar)
        || /[\x00-\x1f\x7f-\x9f\u2028\u2029\[\]{}'"&#*!|>%@`]|:(?: |$)/.test(scalar)) return null;
      rules.push(scalar);
    } else {
      if (/[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(scalar)) return null;
      if (first === 34) {
        try {
          const value = JSON.parse(scalar);
          if (typeof value !== 'string') return null;
          rules.push(value);
        } catch { return null; }
      } else if (first === 39 && scalar.endsWith("'")) {
        const inner = scalar.slice(1, -1);
        if (!inner.includes("'")) rules.push(inner);
        else if (/^(?:[^']|'')*$/.test(inner)) rules.push(inner.replace(/''/g, "'"));
        else return null;
      } else return null;
    }
  }
  if (!rules.length) return null;
  let value;
  try { value = parseYamlStrict(raw.slice(0, offset) + 'rules: []\n'); }
  catch { return null; }
  if (!Object.hasOwn(value, 'rules') || !Array.isArray(value.rules) || value.rules.length) return null;
  value.rules = rules;
  return value;
}

export function parseYaml(raw, onPath = () => {}) {
  if (Buffer.byteLength(raw) > 512 * 1024) fail('experiment_yaml_too_large');
  const fast = trailingRules(raw);
  if (fast) { onPath('trailing-rules'); return fast; }
  onPath('strict');
  return parseYamlStrict(raw);
}

export function parseYamlStrict(raw) {
  if (Buffer.byteLength(raw) > 512 * 1024) fail('experiment_yaml_too_large');
  try {
    const events = parseEvents(raw, { maxDepth: 100 });
    let documents = 0;
    for (const event of events) {
      if (event.anchorStart >= 0) fail('yaml_anchors_not_supported');
      if (event.type === EVENT_DOCUMENT) {
        documents++;
        // Do not silently accept unsupported version directives.
        for (const directive of event.directives) {
          if (directive.kind === 'yaml' && !['1.1', '1.2'].includes(directive.version)) fail('invalid_yaml');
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
  if (!['2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm'].includes(node.cipher)) fail('unsupported_ss_cipher');
  let root = node;
  if (node.parent_id) {
    const parents = nodes.filter(n => n.id === node.parent_id && n.type === 'shadowsocks');
    if (parents.length !== 1 || parents[0].parent_id) fail('invalid_ss_parent');
    root = parents[0];
  }
  if (!Number.isSafeInteger(root.created_at) || root.created_at <= 0) fail('invalid_ss_timestamp');
  const size = node.cipher === '2022-blake3-aes-128-gcm' ? 16 : 32;
  if (uuid.length < size) fail('invalid_ss_account');
  const key = createHash('md5').update(String(root.created_at), 'ascii').digest('hex').slice(0, size);
  return Buffer.from(key, 'ascii').toString('base64') + ':' + Buffer.from(uuid.slice(0, size), 'ascii').toString('base64');
}

export function convertNode(node, uuid, nodes) {
  const protocol = node.type === 'v2node' ? node.protocol : node.type;
  if (!['anytls', 'trojan', 'shadowsocks'].includes(protocol)) fail('unsupported_missing_node_protocol');
  if (!Number.isInteger(node.port) || node.port < 1 || node.port > 65535) fail('invalid_node_port');
  const result = { name: text(node.name), type: protocol, server: text(node.host), port: node.port, udp: true };
  if (protocol === 'shadowsocks') {
    if (node.obfs || node.obfs_settings) fail('unsupported_ss_obfs');
    return { ...result, type: 'ss', cipher: node.cipher, password: ssPassword(node, uuid, nodes) };
  }
  if (![undefined, null, '', 'tcp'].includes(node.network)) fail('unsupported_node_network');
  result.password = uuid;
  const tls = node.tls_settings || {};
  if (!object(tls)) fail('invalid_tls_settings');
  if (node.type === 'v2node' && ![1, 2, '1', '2'].includes(node.tls)) fail('node_requires_explicit_tls');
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
  if ([2, '2'].includes(node.tls)) {
    if (protocol !== 'trojan') fail('unsupported_reality_protocol');
    result['reality-opts'] = { 'public-key': text(tls.public_key), 'short-id': tls.short_id || '' };
  }
  return result;
}

export function buildComplete(uuid, nodes, official) {
  if (typeof uuid !== 'string' || !/^[A-Za-z0-9-]{16,64}$/.test(uuid)) fail('invalid_account_uuid');
  if (!Array.isArray(nodes) || !nodes.length || !nodes.every(object)) fail('invalid_api_nodes');
  if (!object(official) || !Array.isArray(official.proxies) || !official.proxies.every(object)) fail('invalid_official_nodes');
  const names = nodes.map(n => text(n.name));
  const officialNames = official.proxies.map(p => text(p.name));
  if (new Set(names).size !== names.length || new Set(officialNames).size !== officialNames.length) fail('duplicate_node_name');
  const known = new Map(official.proxies.map(p => [p.name, p]));
  let matches = 0;
  for (const node of nodes) {
    const existing = known.get(node.name);
    const protocol = node.type === 'v2node' ? node.protocol : node.type;
    if (existing && ['anytls', 'trojan', 'hysteria2', 'vmess', 'vless'].includes(protocol)) {
      if (existing.type !== protocol || existing[['vmess', 'vless'].includes(protocol) ? 'uuid' : 'password'] !== uuid) fail('account_credential_mismatch');
      matches++;
    }
  }
  if (!matches) fail('no_account_credential_evidence');
  const config = structuredClone(official);
  const added = nodes.filter(n => !known.has(n.name)).map(n => convertNode(n, uuid, nodes));
  config.proxies.push(...added);
  if (added.length) {
    if (!Array.isArray(config['proxy-groups'])) fail('missing_groups');
    const targets = config['proxy-groups'].filter(g => object(g) && g.type === 'select' && ['🚀 节点选择', '🚀 手动切换'].includes(g.name));
    if (!targets.length) fail('missing_target_select_group');
    for (const group of targets) {
      if (!Array.isArray(group.proxies)) fail('invalid_group_members');
      for (const node of added) if (!group.proxies.includes(node.name)) group.proxies.push(node.name);
    }
  }
  validateConfig(config);
  directDefaults(config['proxy-groups']);
  validateConfig(config);
  return { config, report: { api_nodes: nodes.length, official_nodes: official.proxies.length,
    added: added.length, total: config.proxies.length, credential_matches: matches,
    ss2022_derived: added.filter(n => n.type === 'ss').length } };
}

export function validateConfig(config) {
  if (!Array.isArray(config.proxies) || !config.proxies.length || !Array.isArray(config['proxy-groups']) || !Array.isArray(config.rules) || !config.rules.every(r => typeof r === 'string')) fail('invalid_config_structure');
  const groups = config['proxy-groups'];
  const names = config.proxies.map(n => {
    if (!object(n) || !Number.isInteger(n.port) || n.port < 1 || n.port > 65535) fail('invalid_node_endpoint');
    text(n.server); return text(n.name);
  });
  const builtins = ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'];
  const groupNames = groups.map(g => { if (!object(g)) fail('invalid_group'); text(g.type); return text(g.name); });
  const all = [...names, ...groupNames];
  if (new Set(all).size !== all.length || all.some(n => builtins.includes(n))) fail('node_or_group_name_conflict');
  const policies = new Set([...all, ...builtins]);
  const byName = new Map(groups.map(g => [g.name, g]));
  for (const group of groups) {
    const members = group.proxies ?? [];
    if (!Array.isArray(members) || members.some(m => !policies.has(m))) fail('unknown_group_member');
    const providers = group.use ?? [];
    if (!Array.isArray(providers) || providers.some(p => !Object.hasOwn(config['proxy-providers'] ?? {}, p))) fail('unknown_proxy_provider');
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
  for (const name of groupNames) check(name);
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

export function serialize(config) {
  const options = { schema: CORE_SCHEMA, noRefs: true, lineWidth: -1 };
  let yaml;
  if (object(config) && Array.isArray(config.rules) && config.rules.every(r => typeof r === 'string')) {
    // Rules are already validated strings. JSON double-quoted scalars are valid
    // YAML 1.2; use native escaping instead of building YAML nodes per rule.
    const { rules, ...rest } = config;
    const quote = r => JSON.stringify(r).replace(/[\u0085\u2028\u2029]/g,
      ch => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
    yaml = (Object.keys(rest).length ? dump(rest, options) : '')
      + (rules.length ? 'rules:\n' + rules.map(r => '  - ' + quote(r) + '\n').join('') : 'rules: []\n');
  } else {
    yaml = dump(config, options);
  }
  if (Buffer.byteLength(yaml) > 1024 * 1024) fail('experiment_output_too_large');
  return yaml;
}

export function publicHostname(host) {
  if (isIP(host.replace(/^\[|\]$/g, '')) || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host)) return false;
  return !/(?:^|\.)(?:localhost|local|internal|invalid|test)$/i.test(host);
}
