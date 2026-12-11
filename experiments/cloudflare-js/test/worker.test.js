import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { createWorker, settings, subscriptionUrl, generate } from '../src/worker.js';
import { buildComplete, parseYaml, SafeError, serialize } from '../src/core.js';

const UUID = '12345678-1234-4123-8123-123456789abc';
export const env = { PROVIDER_EMAIL: 'EMAIL_SECRET', PROVIDER_PASSWORD: 'PASSWORD_SECRET',
  PROVIDER_API_BASE: 'https://api.provider.example', SUBSCRIPTION_ALLOWED_HOSTS: 'subscription.provider.example',
  SUBSCRIPTION_ALLOWED_PORTS: '443', SUBSCRIPTION_TOKEN: 'secret-token-at-least-32-characters-123', PROVIDER_USER_AGENT: 'private-client/1.0' };
const base = () => ({ proxies: [{ name: 'normal', type: 'trojan', server: 'official.example', port: 443, password: UUID }],
  'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: ['normal'] }], rules: ['MATCH,🚀 节点选择'],
  dns: { enable: true, nameserver: ['https://dns.example/dns-query'] } });
const apiNodes = () => [{ name: 'normal', type: 'trojan' }, { name: 'special', type: 'v2node', protocol: 'anytls',
  host: 'api.example', port: 8443, server_port: 12345, network: 'tcp', tls: 1, tls_settings: { server_name: 'sni.example', allow_insecure: 'false' } }];
const req = (path = '/subscription.yaml', token = env.SUBSCRIPTION_TOKEN, method = 'GET') => new Request('https://worker.example' + path,
  { method, headers: { Authorization: 'Bearer ' + token } });
function fakeFetch(calls = [], override = () => null) {
  return async (url, options) => {
    calls.push({ url, options });
    const custom = override(url, options);
    if (custom) return custom;
    if (url.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer AUTH_SECRET' } }, { headers: { 'Set-Cookie': 'COOKIE_SECRET' } });
    if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: 'https://subscription.provider.example/sub?token=SUB_SECRET' } });
    if (url.endsWith('/fetch')) return Response.json({ data: apiNodes() });
    return new Response(serialize(base()));
  };
}

test('live subscription adds missing nodes and preserves DNS, rules and official nodes', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls));
  const response = await worker.fetch(req(), env);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('X-Experiment-Engine'), 'event-yaml-v5-passthrough');
  const value = parse(await response.text());
  assert.equal(value.proxies.length, 2);
  assert.deepEqual(value.proxies[0], base().proxies[0]);
  assert.deepEqual(value.dns, base().dns);
  assert.deepEqual(value.rules, base().rules);
  assert.equal(value.proxies[1].port, 8443);
  assert.equal(value.proxies[1]['skip-cert-verify'], false);
  assert.deepEqual(value['proxy-groups'][0].proxies, ['normal', 'special']);
  assert.equal(calls.length, 4);
  assert.equal(calls[0].options.headers['User-Agent'], env.PROVIDER_USER_AGENT);
  assert.equal(JSON.parse(calls[0].options.body).password, env.PROVIDER_PASSWORD);
  assert.equal(calls[1].options.headers.Authorization, 'Bearer AUTH_SECRET');
  assert.equal(calls[3].options.headers.Authorization, undefined);
  assert.equal(calls[3].options.headers.Cookie, undefined);
  assert.equal(calls[3].options.headers['User-Agent'], 'Clash.Meta');
  assert.ok(calls[3].url.startsWith('https://'));
  assert.ok(calls.every(c => c.options.redirect === 'manual' && c.options.credentials === 'omit'));
  assert.equal(response.headers.get('Cache-Control'), 'no-store, private');
  await worker.fetch(req(), env);
  assert.equal(calls.length, 8, 'every request must fetch live, not reuse a cache');
});

test('probe returns counters only, never credentials or subscription URL', async () => {
  const response = await createWorker(fakeFetch()).fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), env);
  assert.equal(response.status, 200);
  const raw = await response.text();
  assert.equal(JSON.parse(raw).report.added, 1);
  assert.match(JSON.parse(raw).timing_note, /NOT.*CPU/);
  for (const secret of ['EMAIL_SECRET', 'PASSWORD_SECRET', 'AUTH_SECRET', 'SUB_SECRET', 'COOKIE_SECRET', UUID]) assert.ok(!raw.includes(secret));
});

test('health and unauthorized routes do not contact upstream', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls));
  assert.equal((await worker.fetch(new Request('https://worker.example/healthz'), {})).status, 200);
  for (const request of [req('/subscription.yaml', 'wrong'), req('/subscription.yaml?token=x'),
    req('/subscription.yaml?token=x&token=y'), new Request('https://worker.example/subscription.yaml'),
    new Request('https://worker.example/probe?token=' + env.SUBSCRIPTION_TOKEN, { method: 'POST' })]) {
    assert.equal((await worker.fetch(request, env)).status, 401);
  }
  assert.equal((await worker.fetch(req('/probe'), env)).status, 405);
  assert.equal((await worker.fetch(req('/unknown'), env)).status, 404);
  assert.equal(calls.length, 0);
});

test('subscription query token accepted only without header', async () => {
  const request = new Request('https://worker.example/subscription.yaml?token=' + env.SUBSCRIPTION_TOKEN);
  assert.equal((await createWorker(fakeFetch()).fetch(request, env)).status, 200);
});

for (const [suffix, stage] of [['/login', 'login'], ['/getSubscribe', 'subscription_info'], ['/fetch', 'node_list'], ['SUB_SECRET', 'subscription_download']]) {
  test(`safe HTTP errors identify ${stage} without following redirects`, async () => {
    const worker = createWorker(fakeFetch([], url => url.includes(suffix) ? new Response('PASSWORD_SECRET', { status: 302, headers: { Location: 'https://evil.example' } }) : null));
    const response = await worker.fetch(req(), env);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: `upstream_http_302_stage_${stage}` });
  });
}

for (const url of ['https://evil.example/sub', 'https://subscription.provider.example:444/sub', 'https://user:pass@subscription.provider.example/sub',
  'file:///tmp/private', 'https://subscription.provider.example/sub#frag', 'https://subscription.provider.example/sub\n']) {
  test('unsafe subscription URL rejected: ' + url.replace(/\/sub.*/, ''), () => {
    assert.throws(() => subscriptionUrl(url, settings(env)), SafeError);
  });
}

for (const change of [{ SUBSCRIPTION_TOKEN: 'short' }, { PROVIDER_API_BASE: 'http://api.example' },
  { PROVIDER_API_BASE: 'https://127.0.0.1' }, { PROVIDER_API_BASE: 'https://localhost' },
  { SUBSCRIPTION_ALLOWED_HOSTS: '*.example' }, { SUBSCRIPTION_ALLOWED_HOSTS: 'host.example:443' },
  { PROVIDER_USER_AGENT: 'bad\nSECRET' }]) {
  test('invalid environment safely rejected: ' + Object.keys(change)[0], async () => {
    const calls = [];
    assert.equal((await createWorker(fakeFetch(calls)).fetch(req(), { ...env, ...change })).status, 503);
    assert.equal(calls.length, 0);
  });
}

for (const input of ['a: 1\na: 2', 'a: &x [1]\nb: *x', '!!python/object:unsafe {}', '[1,2]', 'a: [unterminated', '1: value']) {
  test('strict YAML rejects unsafe or ambiguous input: ' + input.slice(0, 16), () => assert.throws(() => parseYaml(input), SafeError));
}

test('network exceptions never echo raw error', async () => {
  const worker = createWorker(async () => { throw new Error('PASSWORD_SECRET SUB_SECRET'); });
  const response = await worker.fetch(req(), env);
  assert.deepEqual(await response.json(), { error: 'upstream_network_or_tls_error_stage_login' });
});

test('total request timeout includes streamed body', async () => {
  const fetcher = async (_, options) => new Response(new ReadableStream({ start(controller) {
    options.signal.addEventListener('abort', () => controller.error(new Error('SUB_SECRET')));
  } }));
  await assert.rejects(() => generate(env, { ...settings(env), timeout: 0.005 }, fetcher), { message: 'upstream_timeout_stage_login' });
});

test('oversized upstream response rejected before reading', async () => {
  const worker = createWorker(async () => new Response('SECRET', { headers: { 'Content-Length': String(3 * 1024 * 1024) } }));
  const response = await worker.fetch(req(), env);
  assert.deepEqual(await response.json(), { error: 'upstream_response_too_large_stage_login' });
});

test('account mismatch and missing protocols fail rather than return partial configuration', () => {
  const wrong = base(); wrong.proxies[0].password = 'other';
  assert.throws(() => buildComplete(UUID, apiNodes(), wrong), { message: 'account_credential_mismatch' });
  const nodes = apiNodes(); nodes[1].protocol = 'unknown';
  assert.throws(() => buildComplete(UUID, nodes, base()), { message: 'unsupported_missing_node_protocol' });
});

test('group defaults prefer direct without introducing cycles', () => {
  const original = base();
  original['proxy-groups'].push({ name: '🎯 全球直连', type: 'select', proxies: ['normal', 'DIRECT'] });
  for (const name of ['🐟 漏网之鱼', 'Ⓜ️ 微软服务', '🍎 苹果服务']) original['proxy-groups'].push({ name, type: 'select', proxies: ['normal'] });
  const { config } = buildComplete(UUID, apiNodes(), original);
  for (const group of config['proxy-groups'].slice(2)) assert.equal(group.proxies[0], '🎯 全球直连');
  assert.equal(config['proxy-groups'][1].proxies[0], 'DIRECT');
  original['proxy-groups'][1].proxies.push('🍎 苹果服务');
  const fallback = buildComplete(UUID, apiNodes(), original);
  assert.equal(fallback.config['proxy-groups'][2].proxies[0], 'DIRECT');
});

const fixtures = JSON.parse(readFileSync(new URL('./parity.json', import.meta.url), 'utf8'));
for (const fixture of fixtures) {
  test('Python conversion parity: ' + fixture.name, () => {
    const { config, report } = buildComplete(fixture.uuid, fixture.nodes, fixture.official);
    assert.deepEqual(config, fixture.expected);
    assert.deepEqual(report, fixture.report);
  });
}

// Strict boundaries must survive the faster event-based parser and YAML writer.
for (const input of [
  'outer: {nested: {a: 1, a: 2}}',
  'a: &unused value',
  'outer: {1: value}',
  '? [a, b]\n: value',
  'a: 1\n---\nb: 2',
  'a: !!binary SGVsbG8=',
  '%YAML 1.3\n---\na: 1',
  'outer: ' + '['.repeat(101) + '0' + ']'.repeat(101),
]) {
  test('parser retains strict boundaries: ' + input.slice(0, 40), () => {
    assert.throws(() => parseYaml(input), SafeError);
  });
}

test('YAML round trip preserves scalar types, rules, Unicode and dangerous-looking strings', () => {
  const value = base();
  value.rules = ['MATCH,DIRECT', 'DOMAIN,x.example,DIRECT # literal', 'a: b',
    'line\nbreak', 'quote" slash\\ tab\t', 'null', 'true', '001', '中文 😀', '\u0085\u2028\u2029'];
  value.dns.extra = { literal: '001', enabled: false, nil: null, count: 5, ratio: 1.5, empty: '' };
  value['proxy-providers'] = { custom: { type: 'http', url: 'https://provider.example/a?x=1&y=2' } };
  const encoded = serialize(value);
  assert.deepEqual(parse(encoded), value);
  assert.deepEqual(parseYaml(encoded), value);
  assert.ok(!encoded.includes('&ref_'));
});

test('parser preserves own prototype-looking keys without prototype pollution', () => {
  const value = parseYaml('__proto__: {polluted: true}\nconstructor: value\ntoString: literal');
  assert.equal(Object.hasOwn(value, '__proto__'), true);
  assert.equal(value.__proto__.polluted, true);
  assert.equal({}.polluted, undefined);
  assert.deepEqual(parse(serialize(value)), value);
});

test('parse and output byte limits remain enforced', () => {
  assert.throws(() => parseYaml('a: ' + 'x'.repeat(512 * 1024)), { message: 'experiment_yaml_too_large' });
  assert.throws(() => serialize({ rules: ['x'.repeat(1024 * 1024)] }), { message: 'experiment_output_too_large' });
});

test('fast rule output is escaped YAML and retains empty and long rule arrays', () => {
  for (const rules of [[], ['MATCH,DIRECT'], Array.from({ length: 2001 }, (_, i) => `DOMAIN,x-${i}.example,DIRECT`)]) {
    const config = { ...base(), rules };
    const raw = serialize(config);
    assert.deepEqual(parse(raw), config);
    assert.deepEqual(parseYaml(raw), config);
    if (rules.length) assert.match(raw, /rules:\n  - "/);
  }
});

test('cross-parser configuration parity for quoted strings, block text, flow maps and scalar types', () => {
  const input = `proxies: []
proxy-groups: []
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - 'DOMAIN,x.example,DIRECT # literal'
dns: {enable: true, ipv6: false, port: 53, nameserver: [1.1.1.1]}
quoted: {yes: "yes", on: 'on', leading: '0123', nil: null, off: false}
text: |
  first line
  中文 second line
`;
  assert.deepEqual(parseYaml(input), parse(input));
});

const invalidSubscriptionCases = [
  ['missing', undefined, 'invalid_subscription_url_missing'],
  ['null', null, 'invalid_subscription_url_missing'],
  ['empty', '', 'invalid_subscription_url_missing'],
  ['wrong type', { private: 'SUB_SECRET' }, 'invalid_subscription_url_invalid_type'],
  ['newline', 'https://subscription.provider.example/PRIVATE_PATH?token=SUB_SECRET\n', 'invalid_subscription_url_control_character'],
  ['space', ' https://subscription.provider.example/PRIVATE_PATH?token=SUB_SECRET', 'invalid_subscription_url_whitespace'],
  ['backslash', 'https://subscription.provider.example/PRIVATE_PATH\\SUB_SECRET', 'invalid_subscription_url_backslash'],
  ['malformed', 'https://[PRIVATE_PATH?token=SUB_SECRET', 'invalid_subscription_url_parse_failed'],
  ['scheme', 'ftp://subscription.provider.example/PRIVATE_PATH?token=SUB_SECRET', 'invalid_subscription_url_scheme_not_supported'],
  ['credentials', 'https://USER_SECRET:PASS_SECRET@subscription.provider.example/PRIVATE_PATH?token=SUB_SECRET', 'invalid_subscription_url_credentials_not_allowed'],
  ['fragment', 'https://subscription.provider.example/PRIVATE_PATH?token=SUB_SECRET#FRAGMENT_SECRET', 'invalid_subscription_url_fragment_not_allowed'],
  ['HTTPS port', 'https://subscription.provider.example:8443/PRIVATE_PATH?token=SUB_SECRET', 'invalid_subscription_url_port_not_supported'],
  ['host', 'https://unlisted-secret.example/PRIVATE_PATH?token=SUB_SECRET', 'subscription_host_not_allowlisted'],
];
for (const [label, value, code] of invalidSubscriptionCases) {
  test('subscription URL diagnosis identifies ' + label + ' without disclosing the returned URL', async () => {
    assert.throws(() => subscriptionUrl(value, settings(env)), { message: code });
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
      ? Response.json({ data: { uuid: UUID, subscribe_url: value } }) : null));
    const response = await worker.fetch(req(), env);
    assert.equal(response.status, 503);
    const raw = await response.text();
    assert.deepEqual(JSON.parse(raw), { error: code });
    assert.equal(calls.length, 3, 'invalid URL must never start subscription download');
    for (const secret of ['USER_SECRET', 'PASS_SECRET', 'SUB_SECRET', 'PRIVATE_PATH', 'FRAGMENT_SECRET', 'UNLISTED_SECRET', UUID, env.SUBSCRIPTION_TOKEN]) {
      assert.ok(!raw.includes(secret));
    }
  });
}

test('subscription URL diagnostics preserve allowed protocols and explicit ports', () => {
  const config = settings({ ...env, SUBSCRIPTION_ALLOWED_PORTS: '80,443' });
  for (const value of ['https://subscription.provider.example/sub?token=x',
    'https://subscription.provider.example:443/sub?token=x',
    'http://subscription.provider.example/sub?token=x',
    'http://subscription.provider.example:443/sub?token=x',
    'http://subscription.provider.example:80/sub?token=x']) {
    assert.equal(subscriptionUrl(value, config), new URL(value).href);
  }
});

for (const [mode, finalStage] of [['download', 'subscription_download'], ['parse', 'yaml_parse'], ['merge', 'node_merge'], ['full', 'yaml_serialize']]) {
  test('diagnostic mode ' + mode + ' stops after requested stage and returns no configuration', async () => {
    const calls = [];
    const response = await createWorker(fakeFetch(calls)).fetch(req('/probe?mode=' + mode, env.SUBSCRIPTION_TOKEN, 'POST'), env);
    assert.equal(response.status, 200);
    const value = await response.json();
    assert.equal(value.mode, mode);
    assert.equal(value.completed_stages.at(-1), finalStage);
    assert.equal(calls.length, 4);
    assert.ok(value.input_bytes > 0);
    assert.equal(value.output_bytes > 0, mode === 'full');
    assert.ok(value.timings.login_body_wall_ms >= 0);
    assert.ok(value.upstream_bytes.login > 0);
    assert.equal(value.yaml, undefined);
    const raw = JSON.stringify(value);
    for (const secret of [UUID, 'SUB_SECRET', 'AUTH_SECRET', 'special', 'official.example', env.SUBSCRIPTION_TOKEN]) assert.ok(!raw.includes(secret));
  });
}

test('partial probes do not parse or merge when not requested', async () => {
  const fetcher = fakeFetch([], url => url.includes('SUB_SECRET') ? new Response('[invalid yaml') : null);
  const worker = createWorker(fetcher);
  assert.equal((await worker.fetch(req('/probe?mode=download', env.SUBSCRIPTION_TOKEN, 'POST'), env)).status, 200);
  const response = await worker.fetch(req('/probe?mode=parse', env.SUBSCRIPTION_TOKEN, 'POST'), env);
  assert.equal(response.status, 503);
  const data = await response.json();
  assert.equal(data.diagnostics.active_stage, 'yaml_parse');
  assert.ok(!data.diagnostics.completed_stages.includes('yaml_parse'));
  assert.ok(data.diagnostics.completed_stages.includes('subscription_download'));
});

test('invalid and duplicate diagnostic modes are rejected without upstream calls', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls));
  for (const query of ['mode=unknown', 'mode=download&mode=full', 'mode=']) {
    assert.equal((await worker.fetch(req('/probe?' + query, env.SUBSCRIPTION_TOKEN, 'POST'), env)).status, 400);
  }
  assert.equal(calls.length, 0);
});

test('diagnostics static assets are credential-free with restrictive CSP', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls));
  for (const path of ['/diagnostics', '/diagnostics.js', '/diagnostics.css']) {
    const response = await worker.fetch(new Request('https://worker.example' + path), {});
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('Cache-Control'), 'no-store, private');
    assert.match(response.headers.get('Content-Security-Policy'), /default-src 'none'/);
    const raw = await response.text();
    assert.ok(!raw.includes(env.SUBSCRIPTION_TOKEN));
    assert.ok(!raw.includes('localStorage'));
    assert.ok(!raw.includes('innerHTML'));
  }
  const page = await worker.fetch(new Request('https://worker.example/diagnostics'), {});
  assert.match(page.headers.get('Content-Security-Policy'), /connect-src 'self'/);
  assert.equal((await worker.fetch(new Request('https://worker.example/diagnostics', { method: 'POST' }), {})).status, 405);
  assert.equal(calls.length, 0);
});

test('probe errors retain only safe partial diagnostics', async () => {
  const worker = createWorker(fakeFetch([], url => url.endsWith('/getSubscribe')
    ? Response.json({ data: { uuid: UUID, subscribe_url: null } }) : null));
  const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), env);
  assert.equal(response.status, 503);
  const result = await response.json();
  assert.equal(result.error, 'invalid_subscription_url_missing');
  assert.equal(result.diagnostics.active_stage, 'subscription_url_validation');
  assert.equal(result.diagnostics.stages.subscription_info, 200);
  const raw = JSON.stringify(result);
  assert.ok(!raw.includes(UUID));
  assert.ok(!raw.includes('SUB_SECRET'));
});

test('port failure probe exposes only allowlisted target metadata, never URL secrets', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
    ? Response.json({ data: { uuid: UUID, subscribe_url: 'https://subscription.provider.example:8443/PRIVATE_PATH?token=SUB_SECRET' } }) : null));
  const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), env);
  const data = await response.json();
  assert.equal(response.status, 503);
  assert.deepEqual(data.diagnostics.subscription_target, { scheme: 'https', hostname: 'subscription.provider.example', port: 8443 });
  assert.equal(calls.length, 3);
  assert.ok(!JSON.stringify(data).includes('SUB_SECRET'));
  assert.ok(!JSON.stringify(data).includes('PRIVATE_PATH'));
});

test('explicit HTTPS port allowlist permits download without forwarding account authorization', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
    ? Response.json({ data: { uuid: UUID, subscribe_url: 'https://subscription.provider.example:8443/sub?token=SUB_SECRET' } }) : null));
  const response = await worker.fetch(req(), { ...env, SUBSCRIPTION_ALLOWED_PORTS: '443,8443' });
  assert.equal(response.status, 200);
  assert.equal(calls.length, 4);
  assert.match(calls[3].url, /^https:\/\/subscription\.provider\.example:8443\//);
  assert.equal(calls[3].options.headers.Authorization, undefined);
  assert.equal(calls[3].options.headers.Cookie, undefined);
  assert.throws(() => subscriptionUrl('https://evil.example:8443/sub', settings({ ...env, SUBSCRIPTION_ALLOWED_PORTS: '443,8443' })), SafeError);
});

for (const ports of ['0', '65536', '443,', '443,*', '443,abc', '4.43', '0443', '443\n8443']) {
  test('invalid port allowlist rejected: ' + JSON.stringify(ports), () => {
    assert.throws(() => settings({ ...env, SUBSCRIPTION_ALLOWED_PORTS: ports }), { message: 'invalid_subscription_allowed_ports' });
  });
}

for (const value of ['http://subscription.provider.example:8443/sub', 'https://subscription.provider.example:8443/sub']) {
  test('allowlisted custom port preserves provider protocol: ' + value, () => {
    assert.equal(subscriptionUrl(value, settings({ ...env, SUBSCRIPTION_ALLOWED_PORTS: '443,8443' })), value);
  });
}
test('untrusted hosts and credential-bearing URLs do not expose target metadata', async () => {
  for (const value of ['https://unlisted-secret.example:8443/PRIVATE_PATH', 'https://USER_SECRET:PASS_SECRET@subscription.provider.example:8443/sub']) {
    const worker = createWorker(fakeFetch([], url => url.endsWith('/getSubscribe') ? Response.json({ data: { uuid: UUID, subscribe_url: value } }) : null));
    const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), env);
    const data = await response.json();
    assert.equal(data.diagnostics.subscription_target, undefined);
    for (const secret of ['UNLISTED_SECRET', 'USER_SECRET', 'PASS_SECRET', 'PRIVATE_PATH']) assert.ok(!JSON.stringify(data).includes(secret));
  }
});

const automaticEnv = () => {
  const value = { ...env };
  delete value.SUBSCRIPTION_ALLOWED_HOSTS;
  delete value.SUBSCRIPTION_ALLOWED_PORTS;
  return value;
};
test('automatic download accepts rotating public host and HTTP port with no account headers', async () => {
  for (const extra of [{}, { SUBSCRIPTION_ALLOWED_HOSTS: ' ', SUBSCRIPTION_ALLOWED_PORTS: '' }]) {
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
      ? Response.json({ data: { uuid: UUID, subscribe_url: 'http://rotating.provider.example:8443/sub?token=SUB_SECRET' } }) : null));
    const response = await worker.fetch(req('/probe?mode=download', env.SUBSCRIPTION_TOKEN, 'POST'), { ...automaticEnv(), ...extra });
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.subscription_target.hostname, 'rotating.provider.example');
    assert.equal(calls[3].url, 'http://rotating.provider.example:8443/sub?token=SUB_SECRET');
    assert.equal(calls[3].options.headers.Authorization, undefined);
    assert.equal(calls[3].options.headers.Cookie, undefined);
    assert.equal(calls[3].options.redirect, 'manual');
  }
});
for (const host of ['127.0.0.1', '2130706433', '0x7f000001', '10.0.0.1', '169.254.169.254', '[::1]', '[::ffff:127.0.0.1]', 'localhost', 'host.local', 'host.internal', 'host.home.arpa', 'service.onion']) {
  test('automatic download rejects non-public target syntax: ' + host, async () => {
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
      ? Response.json({ data: { uuid: UUID, subscribe_url: 'https://' + host + '/PRIVATE?token=SUB_SECRET' } }) : null));
    const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), automaticEnv());
    assert.equal(response.status, 503);
    const data = await response.json();
    assert.equal(data.error, 'invalid_subscription_url_host_not_public');
    assert.equal(data.diagnostics.subscription_target, undefined);
    assert.equal(calls.length, 3);
    assert.ok(!JSON.stringify(data).includes('SUB_SECRET'));
  });
}
test('host and port strict modes are independently optional', () => {
  assert.throws(() => subscriptionUrl('https://new.example/sub', settings({ ...automaticEnv(), SUBSCRIPTION_ALLOWED_HOSTS: 'subscription.provider.example' })), { message: 'subscription_host_not_allowlisted' });
  assert.throws(() => subscriptionUrl('https://new.example:8443/sub', settings({ ...automaticEnv(), SUBSCRIPTION_ALLOWED_PORTS: '443' })), { message: 'invalid_subscription_url_port_not_supported' });
  assert.equal(subscriptionUrl('https://new.example/sub', settings({ ...automaticEnv(), SUBSCRIPTION_ALLOWED_PORTS: '443' })), 'https://new.example/sub');
});

test('automatic mode still rejects credentials, fragments, schemes and redirects', async () => {
  const config = settings(automaticEnv());
  for (const value of ['https://user:pass@new.example/sub', 'https://new.example/sub#fragment', 'file:///tmp/sub', 'https://new.example/sub\n']) assert.throws(() => subscriptionUrl(value, config), SafeError);
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => url.includes('SUB_SECRET') ? new Response('', { status: 302, headers: { Location: 'https://127.0.0.1/sub' } }) : null));
  const response = await worker.fetch(req(), automaticEnv());
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: 'upstream_http_302_stage_subscription_download' });
  assert.equal(calls.length, 4);
});

for (const [hostname, reason, normalized] of [
  ['127.0.0.1', 'ip_literal', '127.0.0.1'],
  ['198.18.0.1', 'ip_literal', '198.18.0.1'],
  ['2130706433', 'ip_literal', '127.0.0.1'],
  ['[::1]', 'ip_literal', '[::1]'],
  ['download_host.example', 'hostname_syntax', 'download_host.example'],
  ['host.local', 'local_or_reserved_suffix', 'host.local'],
  ['service.onion', 'local_or_reserved_suffix', 'service.onion'],
]) {
  test('rejected host probe reports normalized host and reason only: ' + hostname, async () => {
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe') ? Response.json({ data: {
      uuid: UUID, subscribe_url: 'https://' + hostname + ':8443/PRIVATE_PATH?token=SUB_SECRET',
    } }) : null));
    const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), automaticEnv());
    const data = await response.json();
    assert.equal(response.status, 503);
    assert.deepEqual(data.diagnostics.rejected_subscription_host, { reason, hostname: normalized });
    for (const secret of ['PRIVATE_PATH', 'SUB_SECRET', UUID]) assert.ok(!JSON.stringify(data).includes(secret));
    assert.equal(calls.length, 3);
    const ordinary = await worker.fetch(req(), automaticEnv());
    assert.deepEqual(await ordinary.json(), { error: 'invalid_subscription_url_host_not_public' });
  });
}

test('automatic subscription accepts public IPv4 with nondefault HTTPS port', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
    ? Response.json({ data: { uuid: UUID, subscribe_url: 'https://93.184.216.34:8443/PRIVATE_PATH?token=SUB_SECRET' } }) : null));
  const response = await worker.fetch(req('/probe?mode=parse', env.SUBSCRIPTION_TOKEN, 'POST'), automaticEnv());
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.subscription_target.hostname, '93.184.216.34');
  assert.equal(data.completed_stages.at(-1), 'yaml_parse');
  assert.equal(calls.length, 4);
  assert.equal(calls[3].options.headers.Authorization, undefined);
  assert.equal(calls[3].options.headers.Cookie, undefined);
  assert.equal(calls[3].options.redirect, 'manual');
  assert.ok(!JSON.stringify(data).includes('SUB_SECRET'));
});
for (const host of ['0.0.0.0', '10.255.255.255', '100.64.0.1', '100.127.255.255', '127.255.255.255', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.0.0.1', '192.0.2.1', '192.88.99.1', '192.168.255.255', '198.18.0.1', '198.19.255.255', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255']) {
  test('special IPv4 remains rejected: ' + host, () => {
    assert.throws(() => subscriptionUrl('https://' + host + '/sub', settings(automaticEnv())), { message: 'invalid_subscription_url_host_not_public' });
  });
}

test('strict whitelist continues to restrict public IP targets', () => {
  assert.throws(() => subscriptionUrl('https://93.184.216.34/sub', settings(env)), { message: 'subscription_host_not_allowlisted' });
  assert.equal(subscriptionUrl('https://93.184.216.34/sub', settings({ ...automaticEnv(), SUBSCRIPTION_ALLOWED_HOSTS: '93.184.216.34' })), 'https://93.184.216.34/sub');
});
test('TLS or certificate errors for public IP are not bypassed or retried', async () => {
  const calls = [];
  const fetcher = fakeFetch(calls, url => {
    if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: 'https://93.184.216.34/sub' } });
    if (url.startsWith('https://93.184.216.34/')) throw new Error('private TLS error');
  });
  const response = await createWorker(fetcher).fetch(req(), automaticEnv());
  assert.deepEqual(await response.json(), { error: 'upstream_network_or_tls_error_stage_subscription_download' });
  assert.equal(calls.length, 4);
});

function memoryEdgeCache() {
  const store = new Map();
  return {
    store,
    async match(request) {
      const entry = store.get(request.url);
      return entry ? entry.clone() : undefined;
    },
    async put(request, response) {
      if ((response.headers.get('Cache-Control') || '').includes('public')) {
        store.set(request.url, response.clone());
      }
    },
  };
}

test('edge cache is enabled by default after auth, keeps probe live, isolates secrets and can be disabled with 0', async () => {
  assert.equal(settings(env).cacheTtl, 180);
  assert.equal(settings({ ...env, CACHE_TTL_SECONDS: '0' }).cacheTtl, 0);

  const calls = [];
  const cache = memoryEdgeCache();
  const worker = createWorker(fakeFetch(calls), cache);

  // Unauthorized requests must never read or populate edge cache.
  assert.equal((await worker.fetch(req('/subscription.yaml', 'wrong-token-at-least-32-chars-000'), env)).status, 401);
  assert.equal(cache.store.size, 0);
  assert.equal(calls.length, 0);

  // Default env (no CACHE_TTL_SECONDS override) populates cache while keeping external Cache-Control private.
  const first = await worker.fetch(req(), env);
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('X-Subscription-Source'), 'live');
  assert.equal(first.headers.get('Cache-Control'), 'no-store, private');
  assert.equal(first.headers.get('X-Experiment-Added-Nodes'), '1');
  const firstText = await first.text();
  assert.equal(calls.length, 4);
  assert.equal(cache.store.size, 1);

  // Synthetic cache key must never contain raw credentials or token.
  const [cacheKeyUrl] = [...cache.store.keys()];
  for (const secret of [env.SUBSCRIPTION_TOKEN, env.PROVIDER_EMAIL, env.PROVIDER_PASSWORD, 'SUB_SECRET']) {
    assert.ok(!cacheKeyUrl.includes(secret));
  }

  // Second authorized request hits edge cache by default without contacting upstream.
  const second = await worker.fetch(req(), env);
  assert.equal(second.status, 200);
  assert.equal(second.headers.get('X-Subscription-Source'), 'edge-cache');
  assert.equal(second.headers.get('Cache-Control'), 'no-store, private');
  assert.equal(second.headers.get('X-Experiment-Added-Nodes'), '1');
  assert.equal(await second.text(), firstText);
  assert.equal(calls.length, 4);

  // /probe always runs live even when default edge cache is active.
  const probe = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), env);
  assert.equal(probe.status, 200);
  assert.equal(calls.length, 8);

  // Explicitly setting CACHE_TTL_SECONDS=0 bypasses edge cache.
  const uncached = await worker.fetch(req(), { ...env, CACHE_TTL_SECONDS: '0' });
  assert.equal(uncached.status, 200);
  assert.equal(uncached.headers.get('X-Subscription-Source'), 'live');
  assert.equal(calls.length, 12);

  // Shortening CACHE_TTL_SECONDS must not keep serving a longer-lived old cache entry.
  const shortenedTtl = await worker.fetch(req(), { ...env, CACHE_TTL_SECONDS: '1' });
  assert.equal(shortenedTtl.status, 200);
  assert.equal(shortenedTtl.headers.get('X-Subscription-Source'), 'live');
  assert.equal(calls.length, 16);
  assert.equal(cache.store.size, 2);
  const shortenedHit = await worker.fetch(req(), { ...env, CACHE_TTL_SECONDS: '1' });
  assert.equal(shortenedHit.headers.get('X-Subscription-Source'), 'edge-cache');
  assert.equal(calls.length, 16);

  // Changing account credentials isolates cache namespace.
  const otherAccount = await worker.fetch(req(), { ...env, PROVIDER_EMAIL: 'OTHER_EMAIL' });
  assert.equal(otherAccount.status, 200);
  assert.equal(otherAccount.headers.get('X-Subscription-Source'), 'live');
  assert.equal(cache.store.size, 3);
});

for (const badTtl of ['-1', '3601', '1.5', 'abc', '01']) {
  test('invalid CACHE_TTL_SECONDS safely rejected: ' + badTtl, () => {
    assert.throws(() => settings({ ...env, CACHE_TTL_SECONDS: badTtl }), { message: 'invalid_cache_ttl' });
  });
}

for (const source of [
  'http://subscription.provider.example/sub?token=SUB_SECRET',
  'http://subscription.provider.example:80/sub?token=SUB_SECRET',
  'http://subscription.provider.example:443/sub?token=SUB_SECRET',
  'http://subscription.provider.example:3690/sub?token=SUB_SECRET',
  'http://93.184.216.34:3690/sub?token=SUB_SECRET',
  'https://subscription.provider.example/sub?token=SUB_SECRET',
  'https://subscription.provider.example:80/sub?token=SUB_SECRET',
  'https://93.184.216.34:8443/sub?token=SUB_SECRET',
]) {
  test('provider scheme is preserved through full generation: ' + new URL(source).origin, async () => {
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => {
      if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: source } });
      // Model an endpoint that rejects a different protocol or port.
      if (url.includes('SUB_SECRET') && url !== new URL(source).href) return new Response('', { status: 403 });
      return null;
    }), null);
    const response = await worker.fetch(req(), automaticEnv());
    assert.equal(response.status, 200, await response.clone().text());
    assert.equal(parse(await response.text()).proxies.length, 2);
    assert.equal(calls.length, 4);
    assert.equal(calls[3].url, new URL(source).href);
    for (const call of calls.slice(0, 3)) assert.equal(new URL(call.url).protocol, 'https:');
    const download = calls[3].options;
    assert.equal(download.headers.Authorization, undefined);
    assert.equal(download.headers.Cookie, undefined);
    assert.equal(download.body, undefined);
    assert.equal(download.redirect, 'manual');
    assert.equal(download.credentials, 'omit');
  });
}

test('provider scheme determines the default port checked by the allowlist', () => {
  const http = 'http://subscription.provider.example/sub?token=x';
  const https = 'https://subscription.provider.example/sub?token=x';
  const config80 = settings({ ...env, SUBSCRIPTION_ALLOWED_PORTS: '80' });
  const config443 = settings(env);
  assert.equal(subscriptionUrl(http, config80), http);
  assert.throws(() => subscriptionUrl(http, config443), { message: 'invalid_subscription_url_port_not_supported' });
  assert.equal(subscriptionUrl(https, config443), https);
  assert.throws(() => subscriptionUrl(https, config80), { message: 'invalid_subscription_url_port_not_supported' });
});

for (const host of ['127.0.0.1', '2130706433', '0x7f000001', '10.0.0.1', '169.254.169.254', '[::1]', 'host.internal']) {
  test('HTTP subscription still rejects a non-public target: ' + host, async () => {
    const calls = [];
    const worker = createWorker(fakeFetch(calls, url => url.endsWith('/getSubscribe')
      ? Response.json({ data: { uuid: UUID, subscribe_url: 'http://' + host + ':3690/sub?token=SUB_SECRET' } }) : null));
    const response = await worker.fetch(req(), automaticEnv());
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'invalid_subscription_url_host_not_public' });
    assert.equal(calls.length, 3);
  });
}

for (const status of [301, 302, 307, 308]) {
  test('HTTP subscription refuses redirect without forwarding credentials: ' + status, async () => {
    const calls = [];
    const source = 'http://subscription.provider.example:3690/sub?token=SUB_SECRET';
    const worker = createWorker(fakeFetch(calls, url => {
      if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: source } });
      if (url.includes('SUB_SECRET')) return new Response('', { status, headers: { Location: 'https://127.0.0.1/private' } });
      return null;
    }));
    const response = await worker.fetch(req(), automaticEnv());
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: `upstream_http_${status}_stage_subscription_download` });
    assert.equal(calls.length, 4);
    assert.equal(calls[3].url, source);
    assert.equal(calls[3].options.headers.Authorization, undefined);
    assert.equal(calls[3].options.headers.Cookie, undefined);
    assert.equal(calls[3].options.redirect, 'manual');
  });
}

test('download 403 on rotating bare-IP target re-polls getSubscribe without re-login or duplicate 403 downloads', async () => {
  const pool = [
    'http://139.162.80.238:3690/sub?token=SUB_SECRET',
    'http://139.162.80.238:3690/sub?token=SUB_SECRET',
    'https://wm1855.999631.xyz/sub?token=SUB_SECRET',
  ];
  let subIdx = 0;
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => {
    if (url.endsWith('/getSubscribe')) {
      const pick = pool[Math.min(subIdx++, pool.length - 1)];
      return Response.json({ data: { uuid: UUID, subscribe_url: pick } });
    }
    if (url.startsWith('http://139.162.80.238:3690/')) return new Response('error code: 1003', { status: 403 });
    return null;
  }), null);

  const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), automaticEnv());
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.subscription_info_attempts, 3);
  assert.deepEqual(data.subscription_target, { scheme: 'https', hostname: 'wm1855.999631.xyz', port: 443 });
  assert.equal(calls.filter(c => c.url.endsWith('/login')).length, 1, 'must never re-login');
  assert.equal(calls.filter(c => c.url.endsWith('/fetch')).length, 1, 'must not re-fetch node_list');
  assert.equal(calls.filter(c => c.url.endsWith('/getSubscribe')).length, 3);
  assert.equal(calls.filter(c => c.url.startsWith('http://139.162.80.238:3690/')).length, 1, 'must skip known-403 URL');
  assert.equal(calls.filter(c => c.url.startsWith('https://wm1855.999631.xyz/')).length, 1);
});

test('download 403 stops cleanly after bounded getSubscribe retries when all targets return 403', async () => {
  const calls = [];
  const worker = createWorker(fakeFetch(calls, url => {
    if (url.endsWith('/getSubscribe')) {
      return Response.json({ data: { uuid: UUID, subscribe_url: 'http://139.162.80.238:3690/sub?token=SUB_SECRET' } });
    }
    if (url.startsWith('http://139.162.80.238:3690/')) return new Response('error code: 1003', { status: 403 });
    return null;
  }), null);

  const response = await worker.fetch(req('/probe', env.SUBSCRIPTION_TOKEN, 'POST'), automaticEnv());
  assert.equal(response.status, 503);
  const data = await response.json();
  assert.equal(data.error, 'upstream_http_403_stage_subscription_download');
  assert.equal(data.diagnostics.subscription_info_attempts, 5);
  assert.equal(data.diagnostics.stages.subscription_download, 403);
  assert.equal(calls.filter(c => c.url.endsWith('/login')).length, 1);
  assert.equal(calls.filter(c => c.url.endsWith('/getSubscribe')).length, 5);
  assert.equal(calls.filter(c => c.url.startsWith('http://139.162.80.238:3690/')).length, 1);
  assert.ok(!JSON.stringify(data).includes('SUB_SECRET'));
});
