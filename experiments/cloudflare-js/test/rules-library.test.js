import assert from 'node:assert/strict';
import test from 'node:test';
import { parse } from 'yaml';
import { SafeError, parseYaml, serialize, buildComplete } from '../src/core.js';
import {
  compileExtraNodes, compileExtraRules, applyExtras, validateClassicalProviderRule, validateRuleProvider,
} from '../src/extra.js';
import { buildRuleFile } from '../scripts/build-rules.js';
import { createWorker, settings } from '../src/worker.js';
import { env as baseEnv } from './worker.test.js';

const UUID = '12345678-1234-4123-8123-123456789abc';

test('buildRuleFile validates classical provider rules, deduplicates, and handles empty payload', () => {
  const empty = buildRuleFile('direct.yaml', '# comment only\npayload: []\n');
  assert.equal(empty.meta.name, 'own-direct');
  assert.equal(empty.meta.count, 0);
  assert.equal(empty.meta.defaultPolicy, 'DIRECT');
  assert.equal(empty.yaml, 'payload: []\n');

  const built = buildRuleFile('proxy.yaml', [
    'payload:',
    '  - DOMAIN-SUFFIX,example.com',
    '  - IP-CIDR,203.0.113.0/24,no-resolve',
    '  - DOMAIN-SUFFIX,example.com',
    '  - AND,((DOMAIN,api.example.com),(NETWORK,TCP))',
  ].join('\n'));
  assert.equal(built.meta.name, 'own-proxy');
  assert.equal(built.meta.count, 3);
  assert.deepEqual(parse(built.yaml).payload, [
    'DOMAIN-SUFFIX,example.com',
    'IP-CIDR,203.0.113.0/24,no-resolve',
    'AND,((DOMAIN,api.example.com),(NETWORK,TCP))',
  ]);

  const custom = buildRuleFile('media.yaml', 'payload:\n  - DOMAIN-SUFFIX,stream.example\n');
  assert.equal(custom.meta.name, 'own-media');
  assert.equal(Object.hasOwn(custom.meta, 'defaultPolicy'), false);
});

for (const [fileName, content] of [
  ['../escape.yaml', 'payload: []'],
  ['BadName.yaml', 'payload: []'],
  ['direct.yaml', 'rules: []'],
  ['direct.yaml', 'payload: not-a-list'],
  ['direct.yaml', 'payload:\n  - ""'],
  ['direct.yaml', 'payload:\n  - MATCH'],
  ['direct.yaml', 'payload:\n  - RULE-SET,other'],
  ['direct.yaml', 'payload:\n  - DOMAIN-SUFFIX,example.com,DIRECT'],
  ['direct.yaml', 'payload:\n  - IP-CIDR,not-a-cidr'],
  ['direct.yaml', 'payload:\n  - DOMAIN,example.com,no-resolve'],
  ['direct.yaml', 'payload:\n  - UNKNOWN-TYPE,example.com'],
]) {
  test(`buildRuleFile rejects invalid input: ${fileName} ${content.replace(/\n/g, ' ')}`, () => {
    assert.throws(() => buildRuleFile(fileName, content), SafeError);
  });
}

test('validateClassicalProviderRule and validateRuleProvider enforce strict schemas', () => {
  assert.equal(validateClassicalProviderRule('DOMAIN-SUFFIX,example.org'), 'DOMAIN-SUFFIX');
  assert.equal(validateClassicalProviderRule('IP-CIDR6,2001:db8::/32,no-resolve'), 'IP-CIDR6');

  const httpProvider = validateRuleProvider('custom-http', {
    type: 'http',
    behavior: 'classical',
    format: 'yaml',
    url: 'https://rules.example/rules/direct.yaml',
    path: './rule_provider/custom-http.yaml',
    interval: 86400,
  });
  assert.equal(httpProvider.type, 'http');

  const inlineProvider = validateRuleProvider('custom-inline', {
    type: 'inline',
    behavior: 'domain',
    payload: ['+.example.org'],
  });
  assert.deepEqual(inlineProvider.payload, ['+.example.org']);

  for (const [name, entry] of [
    ['bad,name', { type: 'http', behavior: 'classical', url: 'https://rules.example/a.yaml' }],
    ['bad-type', { type: 'ftp', behavior: 'classical', url: 'https://rules.example/a.yaml' }],
    ['bad-behavior', { type: 'http', behavior: 'regex', url: 'https://rules.example/a.yaml' }],
    ['bad-format', { type: 'http', behavior: 'classical', format: 'json', url: 'https://rules.example/a.yaml' }],
    ['bad-interval', { type: 'http', behavior: 'classical', interval: 10, url: 'https://rules.example/a.yaml' }],
    ['bad-url-cred', { type: 'http', behavior: 'classical', url: 'https://user:pass@rules.example/a.yaml' }],
    ['bad-url-hash', { type: 'http', behavior: 'classical', url: 'https://rules.example/a.yaml#frag' }],
    ['bad-path', { type: 'file', behavior: 'classical', path: '../secret.yaml' }],
    ['missing-path', { type: 'file', behavior: 'classical' }],
    ['bad-inline', { type: 'inline', behavior: 'domain', payload: [''] }],
  ]) {
    assert.throws(() => validateRuleProvider(name, entry), SafeError);
  }
});

test('applyExtras merges own rule-providers and EXTRA_RULES_YAML rule-providers while keeping raw rules passthrough', () => {
  const apiNodes = [{ name: 'normal', type: 'trojan' }];
  const rawOfficial = [
    'proxies:',
    `  - {name: normal, type: trojan, server: official.example, port: 443, password: ${UUID}}`,
    'proxy-groups:',
    '  - {name: "🚀 节点选择", type: select, proxies: [normal]}',
    'rule-providers:',
    '  official-list:',
    '    type: http',
    '    behavior: domain',
    '    url: https://official.example/list.yaml',
    '    path: ./official.yaml',
    '    interval: 86400',
    'rules:',
    '  - RULE-SET,official-list,DIRECT',
    '  - MATCH,🚀 节点选择',
    '',
  ].join('\n');

  let parsePath;
  const official = parseYaml(rawOfficial, p => { parsePath = p; });
  assert.equal(parsePath, 'trailing-rules');
  const { config } = buildComplete(UUID, apiNodes, official);

  const manifest = {
    version: 1,
    digest: 'abc123',
    providers: [
      { name: 'own-reject', file: 'reject.yaml', behavior: 'classical', format: 'yaml', count: 2, hash: 'h1' },
      { name: 'own-direct', file: 'direct.yaml', behavior: 'classical', format: 'yaml', count: 0, hash: 'h2' },
      { name: 'own-proxy', file: 'proxy.yaml', behavior: 'classical', format: 'yaml', count: 1, hash: 'h3' },
    ],
  };
  const extraRulesYaml = `
rule-providers:
  extra-media:
    type: http
    behavior: classical
    format: yaml
    url: https://worker.example/rules/media.yaml
    path: ./rule_provider/extra-media.yaml
    interval: 3600
rules:
  - "RULE-SET,extra-media,🚀 节点选择"
`;

  const counts = applyExtras(
    config,
    compileExtraNodes(''),
    compileExtraRules(extraRulesYaml),
    { enabled: true, manifest, baseUrl: 'https://worker.example/rules', proxyPolicy: '🚀 节点选择' },
  );
  assert.deepEqual(counts, {
    extra_nodes: 0,
    extra_rules: 1,
    extra_rule_providers: 1,
    own_rule_providers: 2,
  });

  const out = parse(serialize(config));
  assert.ok(out['rule-providers']['official-list']);
  assert.ok(out['rule-providers']['own-reject']);
  assert.equal(out['rule-providers']['own-direct'], undefined);
  assert.equal(out['rule-providers']['own-proxy'].url, 'https://worker.example/rules/proxy.yaml');
  assert.equal(out['rule-providers']['extra-media'].url, 'https://worker.example/rules/media.yaml');
  assert.deepEqual(out.rules, [
    'RULE-SET,extra-media,🚀 节点选择',
    'RULE-SET,own-reject,REJECT',
    'RULE-SET,own-proxy,🚀 节点选择',
    'RULE-SET,official-list,DIRECT',
    'MATCH,🚀 节点选择',
  ]);
});

test('applyExtras rejects rule-provider name conflicts and missing own proxy policy', () => {
  const apiNodes = [{ name: 'normal', type: 'trojan' }];
  const official = {
    proxies: [{ name: 'normal', type: 'trojan', server: 'official.example', port: 443, password: UUID }],
    'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: ['normal'] }],
    'rule-providers': {
      'own-direct': { type: 'http', behavior: 'classical', url: 'https://official.example/d.yaml' },
    },
    rules: ['MATCH,🚀 节点选择'],
  };
  const manifestConflict = {
    version: 1,
    digest: 'd1',
    providers: [{ name: 'own-direct', file: 'direct.yaml', behavior: 'classical', format: 'yaml', count: 1, hash: 'h' }],
  };
  assert.throws(
    () => applyExtras(
      buildComplete(UUID, apiNodes, official).config,
      compileExtraNodes(''),
      compileExtraRules(''),
      { enabled: true, manifest: manifestConflict, baseUrl: 'https://worker.example/rules', proxyPolicy: '🚀 节点选择' },
    ),
    err => err instanceof SafeError && err.message === 'own_rule_provider_name_conflict',
  );

  const manifestProxy = {
    version: 1,
    digest: 'd2',
    providers: [{ name: 'own-proxy', file: 'proxy.yaml', behavior: 'classical', format: 'yaml', count: 1, hash: 'h' }],
  };
  assert.throws(
    () => applyExtras(
      buildComplete(UUID, apiNodes, official).config,
      compileExtraNodes(''),
      compileExtraRules(''),
      { enabled: true, manifest: manifestProxy, baseUrl: 'https://worker.example/rules', proxyPolicy: '不存在的分组' },
    ),
    err => err instanceof SafeError && err.message === 'own_rules_proxy_policy_not_found',
  );

  assert.throws(
    () => applyExtras(
      buildComplete(UUID, apiNodes, official).config,
      compileExtraNodes(''),
      compileExtraRules('rule-providers:\n  own-proxy:\n    type: http\n    behavior: classical\n    url: https://x.example/p.yaml\n'),
      { enabled: true, manifest: manifestProxy, baseUrl: 'https://worker.example/rules', proxyPolicy: '🚀 节点选择' },
    ),
    err => err instanceof SafeError && err.message === 'extra_rule_provider_name_conflict',
  );
});

test('worker injects own rule-providers, updates cache key on config/manifest change, and validates settings', async () => {
  assert.throws(() => settings({ ...baseEnv, OWN_RULES_ENABLED: 'maybe' }), SafeError);
  assert.throws(() => settings({ ...baseEnv, RULES_BASE_URL: 'ftp://rules.example' }), SafeError);
  assert.throws(() => settings({ ...baseEnv, OWN_RULES_PROXY_POLICY: 'bad,name' }), SafeError);

  let calls = 0;
  const store = new Map();
  const cache = {
    async match(req) { return store.get(req.url)?.clone(); },
    async put(req, res) { store.set(req.url, res.clone()); },
  };
  const manifest = {
    version: 1,
    digest: 'digest-v1',
    providers: [
      { name: 'own-direct', file: 'direct.yaml', behavior: 'classical', format: 'yaml', count: 1, hash: 'h1' },
      { name: 'own-proxy', file: 'proxy.yaml', behavior: 'classical', format: 'yaml', count: 1, hash: 'h2' },
    ],
  };
  const fetcher = async url => {
    calls++;
    if (url.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer AUTH_SECRET' } });
    if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: 'https://subscription.provider.example/sub?token=SUB_SECRET' } });
    if (url.endsWith('/fetch')) return Response.json({ data: [{ name: 'normal', type: 'trojan' }] });
    return new Response(serialize({
      proxies: [{ name: 'normal', type: 'trojan', server: 'official.example', port: 443, password: UUID }],
      'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: ['normal'] }],
      rules: ['MATCH,🚀 节点选择'],
    }));
  };
  const worker = createWorker(fetcher, cache, manifest);
  const authReq = (path = '/subscription.yaml', method = 'GET') => new Request('https://my-worker.workers.dev' + path, {
    method, headers: { Authorization: 'Bearer ' + baseEnv.SUBSCRIPTION_TOKEN },
  });

  const enabledEnv = { ...baseEnv, OWN_RULES_ENABLED: 'true' };
  const res1 = await worker.fetch(authReq(), enabledEnv);
  assert.equal(res1.status, 200);
  assert.equal(res1.headers.get('X-Subscription-Source'), 'live');
  const doc1 = parse(await res1.text());
  assert.equal(doc1['rule-providers']['own-direct'].url, 'https://my-worker.workers.dev/rules/direct.yaml');
  assert.deepEqual(doc1.rules, ['RULE-SET,own-direct,DIRECT', 'RULE-SET,own-proxy,🚀 节点选择', 'MATCH,🚀 节点选择']);
  assert.equal(calls, 4);

  // Second request hits edge cache.
  const res2 = await worker.fetch(authReq(), enabledEnv);
  assert.equal(res2.headers.get('X-Subscription-Source'), 'edge-cache');
  assert.equal(calls, 4);

  // Changing RULES_BASE_URL busts cache immediately.
  const customBaseEnv = { ...enabledEnv, RULES_BASE_URL: 'https://rules.custom.example/r/' };
  const res3 = await worker.fetch(authReq(), customBaseEnv);
  assert.equal(res3.headers.get('X-Subscription-Source'), 'live');
  const doc3 = parse(await res3.text());
  assert.equal(doc3['rule-providers']['own-proxy'].url, 'https://rules.custom.example/r/proxy.yaml');
  assert.equal(calls, 8);

  // /probe includes own_rule_providers count without leaking URL.
  const probe = await (await worker.fetch(authReq('/probe', 'POST'), customBaseEnv)).json();
  assert.equal(probe.ok, true);
  assert.equal(probe.report.own_rule_providers, 2);
  assert.ok(!JSON.stringify(probe).includes('rules.custom.example'));

  // Disabling OWN_RULES_ENABLED busts cache and omits rule-providers.
  const res4 = await worker.fetch(authReq(), { ...baseEnv, OWN_RULES_ENABLED: 'false' });
  assert.equal(res4.headers.get('X-Subscription-Source'), 'live');
  const doc4 = parse(await res4.text());
  assert.equal(doc4['rule-providers'], undefined);
  assert.deepEqual(doc4.rules, ['MATCH,🚀 节点选择']);
});
