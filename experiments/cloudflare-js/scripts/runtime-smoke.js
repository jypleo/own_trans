// Execute the bundled Worker in workerd/Miniflare. All upstream calls are synthetic.
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { parse, stringify } from 'yaml';

const fixtures = JSON.parse(readFileSync(new URL('../test/parity.json', import.meta.url), 'utf8'));
const large = structuredClone(fixtures[0]);
large.name = '2001-rules';
large.official.rules = [...Array.from({ length: 2000 }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,DIRECT`), 'MATCH,DIRECT'];
large.expected.rules = large.official.rules;
const realistic = structuredClone(large);
realistic.name = '3501-rules-near-192kb';
realistic.official.rules = [...Array.from({ length: 3500 }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,🚀 节点选择`), 'MATCH,DIRECT'];
realistic.expected.rules = realistic.official.rules;
const workloads = [...fixtures, large, realistic];
let fixture = fixtures[0], calls = 0, invalidSubscription = false;
let downloadSource = 'https://93.184.216.34:8443/sub?token=synthetic';
const token = 'synthetic-token-at-least-32-characters';
const mf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
  compatibilityDate: '2026-12-11',
  compatibilityFlags: ['nodejs_compat'],
  bindings: { PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
    SUBSCRIPTION_TOKEN: token, CACHE_TTL_SECONDS: '0' },
  outboundService: async request => {
    calls++;
    const url = new URL(request.url);
    if (url.hostname === 'api.provider.example') {
      assert.equal(url.protocol, 'https:');
      if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
      if (url.pathname.endsWith('/getSubscribe')) return Response.json({ data: { uuid: fixture.uuid, subscribe_url: invalidSubscription ? 'https://127.0.0.1/PRIVATE_PATH?token=SUB_SECRET' : downloadSource } });
      if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixture.nodes });
    }
    assert.equal(url.href, new URL(downloadSource).href);
    assert.equal(request.headers.get('Authorization'), null);
    assert.equal(request.headers.get('Cookie'), null);
    assert.equal(request.method, 'GET');
    assert.equal(request.body, null);
    return new Response(stringify(fixture.official));
  },
}));
try {
  assert.equal((await mf.dispatchFetch('https://worker.example/healthz')).status, 200);
  assert.equal((await mf.dispatchFetch('https://worker.example/subscription.yaml')).status, 401);
  assert.equal(calls, 0);
  for (const entry of workloads) {
    fixture = entry;
    const response = await mf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
    assert.equal(response.status, 200, await response.clone().text());
    assert.equal(response.headers.get('X-Experiment-Engine'), 'event-yaml-v5-passthrough');
    assert.deepEqual(parse(await response.text()), fixture.expected);
    console.log('workerd parity OK:', entry.name);
  }
  assert.equal(calls, workloads.length * 4);
  for (const source of [
    'http://93.184.216.34:3690/sub?token=synthetic',
    'http://subscription.provider.example/sub?token=synthetic',
    'http://subscription.provider.example:443/sub?token=synthetic',
  ]) {
    downloadSource = source;
    const before = calls;
    const response = await mf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
    assert.equal(response.status, 200, await response.clone().text());
    assert.deepEqual(parse(await response.text()), fixture.expected);
    assert.equal(calls - before, 4);
    const probe = await mf.dispatchFetch('https://worker.example/probe?mode=download', {
      method: 'POST', headers: { Authorization: 'Bearer ' + token },
    });
    assert.equal(probe.status, 200);
    const target = new URL(source);
    assert.deepEqual((await probe.json()).subscription_target, {
      scheme: 'http', hostname: target.hostname, port: Number(target.port || 80),
    });
  }
  console.log('workerd preserves provider HTTP scheme/ports with HTTPS-only account API');
  const response = await mf.dispatchFetch('https://worker.example/probe', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).report.added, fixture.report.added);
  for (const mode of ['download', 'parse', 'merge', 'full']) {
    const probe = await mf.dispatchFetch('https://worker.example/probe?mode=' + mode, {
      method: 'POST', headers: { Authorization: 'Bearer ' + token },
    });
    assert.equal(probe.status, 200);
    const data = await probe.json();
    assert.equal(data.mode, mode);
    if (mode !== 'download') assert.equal(data.yaml_parse_path, 'trailing-rules');
    assert.equal(data.output_bytes > 0, mode === 'full');
    assert.equal(data.yaml, undefined);
  }
  const page = await mf.dispatchFetch('https://worker.example/diagnostics');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /订阅诊断/);
  const scriptResponse = await mf.dispatchFetch('https://worker.example/diagnostics.js');
  assert.equal(scriptResponse.status, 200);
  const elements = new Map();
  vm.runInNewContext(await scriptResponse.text(), {
    document: { getElementById(id) {
      if (!elements.has(id)) elements.set(id, { value: '', addEventListener() {} });
      return elements.get(id);
    } },
    window: { addEventListener() {} },
  });
  assert.equal(elements.get('token').value, '');
  assert.equal((await mf.dispatchFetch('https://worker.example/diagnostics.css')).status, 200);
  console.log('workerd diagnostic assets and four probe modes OK');
  invalidSubscription = true;
  const before = calls;
  const invalid = await mf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
  assert.equal(invalid.status, 503);
  assert.deepEqual(await invalid.json(), { error: 'invalid_subscription_url_host_not_public' });
  assert.equal(calls - before, 3, 'invalid URL must not trigger download');
  const failedProbe = await mf.dispatchFetch('https://worker.example/probe', {
    method: 'POST', headers: { Authorization: 'Bearer ' + token },
  });
  assert.equal(failedProbe.status, 503);
  const partial = await failedProbe.json();
  assert.equal(partial.diagnostics.active_stage, 'subscription_url_validation');
  assert.deepEqual(partial.diagnostics.rejected_subscription_host, { reason: 'ip_literal', hostname: '127.0.0.1' });
  assert.ok(!JSON.stringify(partial).includes('SUB_SECRET'));
  console.log('workerd redacted URL diagnosis OK');
} finally { await mf.dispose(); }

// Verify default-enabled short-lived edge cache (caches.default, default 180s) inside real workerd runtime,
// plus automatic getSubscribe re-polling when a rotating bare-IP target returns Cloudflare 403.
let cachedCalls = 0, subscribePolls = 0;
const cachedMf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
  compatibilityDate: '2026-12-11',
  compatibilityFlags: ['nodejs_compat'],
  bindings: {
    PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
    SUBSCRIPTION_TOKEN: token,
  },
  outboundService: async request => {
    cachedCalls++;
    const url = new URL(request.url);
    if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
    if (url.pathname.endsWith('/getSubscribe')) {
      subscribePolls++;
      const target = subscribePolls === 1
        ? 'http://139.162.80.238:3690/sub?token=synthetic'
        : 'https://wm1855.999631.xyz/sub?token=synthetic';
      return Response.json({ data: { uuid: fixtures[0].uuid, subscribe_url: target } });
    }
    if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixtures[0].nodes });
    if (url.hostname === '139.162.80.238') return new Response('error code: 1003', { status: 403 });
    return new Response(stringify(fixtures[0].official));
  },
}));
try {
  assert.equal((await cachedMf.dispatchFetch('https://worker.example/subscription.yaml')).status, 401);
  assert.equal(cachedCalls, 0);
  const miss = await cachedMf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
  assert.equal(miss.status, 200);
  assert.equal(miss.headers.get('X-Subscription-Source'), 'live');
  assert.equal(miss.headers.get('Cache-Control'), 'no-store, private');
  const firstYaml = await miss.text();
  // 1 login + 1 getSubscribe (bare IP) + 1 fetch + 1 403 download + 1 re-polled getSubscribe + 1 200 download = 6
  assert.equal(cachedCalls, 6);
  const hit = await cachedMf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
  assert.equal(hit.status, 200);
  assert.equal(hit.headers.get('X-Subscription-Source'), 'edge-cache');
  assert.equal(hit.headers.get('Cache-Control'), 'no-store, private');
  assert.equal(await hit.text(), firstYaml);
  assert.equal(cachedCalls, 6);

  // Lowering CACHE_TTL_SECONDS invalidates the previous longer-TTL cache entry in workerd.
  await cachedMf.setOptions(convertV4MiniflareOptions({
    modules: true,
    scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
    compatibilityDate: '2026-12-11',
    compatibilityFlags: ['nodejs_compat'],
    bindings: {
      PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
      SUBSCRIPTION_TOKEN: token, CACHE_TTL_SECONDS: '1',
    },
    outboundService: async request => {
      cachedCalls++;
      const url = new URL(request.url);
      if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
      if (url.pathname.endsWith('/getSubscribe')) return Response.json({ data: { uuid: fixtures[0].uuid, subscribe_url: 'https://wm1855.999631.xyz/sub?token=synthetic' } });
      if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixtures[0].nodes });
      return new Response(stringify(fixtures[0].official));
    },
  }));
  const shortened = await cachedMf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
  assert.equal(shortened.status, 200);
  assert.equal(shortened.headers.get('X-Subscription-Source'), 'live');
  assert.equal(cachedCalls, 10);

  // Verify EXTRA_NODES_YAML (VLESS + HY2 + raw proxy) & EXTRA_RULES_YAML inside real workerd runtime.
  await cachedMf.setOptions(convertV4MiniflareOptions({
    modules: true,
    scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
    compatibilityDate: '2026-12-11',
    compatibilityFlags: ['nodejs_compat'],
    bindings: {
      PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
      SUBSCRIPTION_TOKEN: token,
      EXTRA_NODES_YAML: [
        'links:',
        '  - "vless://12345678-1234-4123-8123-123456789abc@vless.example:443?type=tcp&security=tls&sni=vless.example#SmokeVLESS"',
        '  - name: "SmokeHY2"',
        '    link: "hy2://pass@hy2.example:8443/?sni=hy2.example"',
        'proxies:',
        '  - {name: SmokeRawSS, type: ss, server: ss.example, port: 8388, cipher: aes-256-gcm, password: secret}',
      ].join('\n'),
      EXTRA_RULES_YAML: 'rules:\n  - "DOMAIN-SUFFIX,smoke-custom.example,SmokeVLESS"\n',
    },
    outboundService: async request => {
      cachedCalls++;
      const url = new URL(request.url);
      if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
      if (url.pathname.endsWith('/getSubscribe')) return Response.json({ data: { uuid: fixtures[0].uuid, subscribe_url: 'https://wm1855.999631.xyz/sub?token=synthetic' } });
      if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixtures[0].nodes });
      return new Response(stringify(fixtures[0].official));
    },
  }));
  const withExtras = await cachedMf.dispatchFetch('https://worker.example/subscription.yaml', { headers: { Authorization: 'Bearer ' + token } });
  assert.equal(withExtras.status, 200);
  const parsedExtras = parse(await withExtras.text());
  assert.equal(parsedExtras.rules[0], 'DOMAIN-SUFFIX,smoke-custom.example,SmokeVLESS');
  assert.deepEqual(parsedExtras.proxies.slice(-3).map(p => p.name), ['SmokeVLESS', 'SmokeHY2', 'SmokeRawSS']);
  console.log('workerd caches.default, 403 re-poll, TTL fingerprint & extra nodes/rules OK');

  // Verify built static rules files exist and parse as valid Mihomo classical rule-providers.
  const manifest = JSON.parse(readFileSync(new URL('../public/rules/manifest.json', import.meta.url), 'utf8'));
  assert.equal(manifest.version, 1);
  assert.ok(Array.isArray(manifest.providers) && manifest.providers.length >= 3);
  for (const provider of manifest.providers) {
    const content = readFileSync(new URL('../public/rules/' + provider.file, import.meta.url), 'utf8');
    const doc = parse(content);
    assert.ok(Array.isArray(doc.payload));
    assert.equal(doc.payload.length, provider.count);
  }
  console.log('built static rules assets & manifest OK');
  console.log('workerd live-route smoke passed; zero external upstream requests');
} finally { await cachedMf.dispose(); }
