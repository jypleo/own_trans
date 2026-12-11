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
const token = 'synthetic-token-at-least-32-characters';
const mf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
  compatibilityDate: '2026-12-11',
  compatibilityFlags: ['nodejs_compat'],
  bindings: { PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
    SUBSCRIPTION_TOKEN: token },
  outboundService: async request => {
    calls++;
    const url = new URL(request.url);
    if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
    if (url.pathname.endsWith('/getSubscribe')) return Response.json({ data: { uuid: fixture.uuid, subscribe_url: invalidSubscription ? 'https://127.0.0.1/PRIVATE_PATH?token=SUB_SECRET' : 'https://93.184.216.34:8443/sub?token=synthetic' } });
    if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixture.nodes });
    assert.equal(url.hostname, '93.184.216.34');
    assert.equal(url.protocol, 'https:');
    assert.equal(url.port, '8443');
    assert.equal(request.headers.get('Authorization'), null);
    assert.equal(request.headers.get('Cookie'), null);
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
    assert.equal(response.headers.get('X-Experiment-Engine'), 'event-yaml-v4-scan');
    assert.deepEqual(parse(await response.text()), fixture.expected);
    console.log('workerd parity OK:', entry.name);
  }
  assert.equal(calls, workloads.length * 4);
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
  console.log('workerd live-route smoke passed; zero external upstream requests');
} finally { await mf.dispose(); }
