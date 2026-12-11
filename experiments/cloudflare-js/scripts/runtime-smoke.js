// Execute the bundled Worker in workerd/Miniflare. All upstream calls are synthetic.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { parse, stringify } from 'yaml';

const fixtures = JSON.parse(readFileSync(new URL('../test/parity.json', import.meta.url), 'utf8'));
const large = structuredClone(fixtures[0]);
large.name = '2001-rules';
large.official.rules = [...Array.from({ length: 2000 }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,DIRECT`), 'MATCH,DIRECT'];
large.expected.rules = large.official.rules;
const workloads = [...fixtures, large];
let fixture = fixtures[0], calls = 0;
const token = 'synthetic-token-at-least-32-characters';
const mf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  scriptPath: fileURLToPath(new URL('../dist/worker.js', import.meta.url)),
  compatibilityDate: '2026-12-11',
  compatibilityFlags: ['nodejs_compat'],
  bindings: { PROVIDER_EMAIL: 'synthetic', PROVIDER_PASSWORD: 'synthetic', PROVIDER_API_BASE: 'https://api.provider.example',
    SUBSCRIPTION_ALLOWED_HOSTS: 'subscription.provider.example', SUBSCRIPTION_TOKEN: token },
  outboundService: async request => {
    calls++;
    const url = new URL(request.url);
    if (url.pathname.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer SYNTHETIC_AUTH' } });
    if (url.pathname.endsWith('/getSubscribe')) return Response.json({ data: { uuid: fixture.uuid, subscribe_url: 'https://subscription.provider.example/sub?token=synthetic' } });
    if (url.pathname.endsWith('/fetch')) return Response.json({ data: fixture.nodes });
    assert.equal(url.hostname, 'subscription.provider.example');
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
    assert.equal(response.headers.get('X-Experiment-Engine'), 'event-yaml-v2');
    assert.deepEqual(parse(await response.text()), fixture.expected);
    console.log('workerd parity OK:', entry.name);
  }
  assert.equal(calls, workloads.length * 4);
  const response = await mf.dispatchFetch('https://worker.example/probe', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).report.added, fixture.report.added);
  console.log('workerd live-route smoke passed; zero external upstream requests');
} finally { await mf.dispose(); }
