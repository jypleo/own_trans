import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { CLIENT_JS } from '../src/diagnostics-page.js';

class Element {
  value = ''; disabled = false; textContent = ''; children = []; listeners = {};
  addEventListener(name, fn) { this.listeners[name] = fn; }
  append(child) { this.children.push(child); }
  replaceChildren() { this.children = []; }
  focus() {}
  async click() { if (!this.disabled) return this.listeners.click?.(); }
}
function harness(fetcher) {
  const ids = ['token', 'mode', 'status', 'results', 'report', 'run', 'batch', 'health', 'stop', 'copy'];
  const els = Object.fromEntries(ids.map(id => [id, new Element()]));
  els.mode.value = 'full';
  const calls = [], waits = [], copied = [], events = {};
  vm.runInNewContext(CLIENT_JS, {
    document: { getElementById: id => els[id], createElement: () => new Element() },
    window: { addEventListener: (name, fn) => { events[name] = fn; } },
    navigator: { clipboard: { writeText: async v => { copied.push(v); } } },
    fetch: async (url, options) => { calls.push({ url, options }); return fetcher(url, options); },
    performance, AbortController, DOMException,
    setTimeout: (fn, ms) => { if (ms === 30000) waits.push(ms); return setTimeout(fn, ms === 30000 ? 0 : ms); },
    clearTimeout,
  });
  return { els, calls, waits, copied, events, report: () => JSON.parse(els.report.textContent) };
}
const result = () => Response.json({ ok: true, engine: 'event-yaml-v4-scan', input_bytes: 100, output_bytes: 120,
  active_stage: 'yaml_serialize', completed_stages: ['login', 'yaml_serialize'], stages: { login: 200 },
  timings: { login_wall_ms: 12 }, report: { total: 41 } });

test('client requires token and runs nothing on page load', async () => {
  const h = harness(result);
  await h.els.run.click();
  assert.equal(h.calls.length, 0);
  assert.match(h.els.status.textContent, /Token/);
});

test('client uses Bearer only, copies only allowed metadata and never persists or echoes token', async () => {
  const h = harness(() => Response.json({ ok: true, engine: 'event-yaml-v4-scan', input_bytes: 12, secret: 'PAYLOAD_SECRET',
    report: { total: 41, secret: 'PAYLOAD_SECRET' }, stages: { login: 200, secret: 'PAYLOAD_SECRET' },
    timings: { login_wall_ms: 12, secret: 'PAYLOAD_SECRET' } }));
  h.els.token.value = 'TOKEN_SECRET';
  h.els.mode.value = 'parse';
  await h.els.run.click();
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0].url, '/probe?mode=parse');
  assert.equal(h.calls[0].options.headers.Authorization, 'Bearer TOKEN_SECRET');
  assert.equal(h.calls[0].options.credentials, 'omit');
  await h.els.copy.click();
  assert.equal(h.copied.length, 1);
  assert.ok(!h.copied[0].includes('TOKEN_SECRET'));
  assert.ok(!h.copied[0].includes('PAYLOAD_SECRET'));
  assert.equal(h.report().results[0].diagnostics.report.total, 41);
  h.events.pagehide();
  assert.equal(h.els.token.value, '');
});

test('health sends no authorization and batches are three serial requests with gaps', async () => {
  const h = harness(url => url === '/healthz' ? Response.json({ status: 'ok' }) : result());
  h.els.token.value = 'TOKEN_SECRET';
  await h.els.health.click();
  assert.equal(h.calls[0].options.headers.Authorization, undefined);
  await h.els.batch.click();
  assert.equal(h.calls.length, 4);
  assert.deepEqual(h.waits, [30000, 30000]);
  assert.equal(h.report().results.length, 4);
});

test('batch stops at failure, surfaces safe reason and never exposes raw gateway HTML', async () => {
  const h = harness(() => Response.json({ error: 'invalid_subscription_url_port_not_supported', diagnostics: {
    active_stage: 'subscription_url_validation', completed_stages: ['login'], secret: 'SECRET_RAW' } }, { status: 503 }));
  h.els.token.value = 'TOKEN_SECRET';
  await h.els.batch.click();
  assert.equal(h.calls.length, 1);
  assert.equal(h.report().results[0].error, 'invalid_subscription_url_port_not_supported');
  assert.equal(h.report().results[0].diagnostics.active_stage, 'subscription_url_validation');
  assert.ok(!h.els.report.textContent.includes('SECRET_RAW'));
  const html = harness(() => new Response('<html>SECRET_RAW</html>', { status: 503, headers: { 'Content-Type': 'text/html' } }));
  html.els.token.value = 'TOKEN_SECRET';
  await html.els.run.click();
  assert.equal(html.report().results[0].error, 'unrecognized_error');
  assert.ok(!html.els.report.textContent.includes('SECRET_RAW'));
});

test('stop cancels in-flight waiting and does not initiate the rest of a batch', async () => {
  const h = harness((_, options) => new Promise((resolve, reject) => {
    options.signal.addEventListener('abort', () => reject(new DOMException('SECRET_RAW', 'AbortError')));
  }));
  h.els.token.value = 'TOKEN_SECRET';
  const running = h.els.batch.click();
  await h.els.stop.click();
  await running;
  assert.equal(h.calls.length, 1);
  assert.equal(h.report().results[0].error, 'cancelled');
  assert.equal(h.els.run.disabled, false);
  assert.ok(!h.els.report.textContent.includes('SECRET_RAW'));
});

test('target diagnostics retain only scheme hostname port and reject injected URL values', async () => {
  for (const hostname of ['subscription.provider.example', 'subscription.provider.example/PRIVATE_PATH?token=SECRET']) {
    const h = harness(() => Response.json({ error: 'invalid_subscription_url_port_not_supported', diagnostics: {
      subscription_target: { scheme: 'https', hostname, port: 8443, url: 'SECRET', token: 'SECRET' },
    } }, { status: 503 }));
    h.els.token.value = 'TOKEN_SECRET';
    await h.els.run.click();
    await h.els.copy.click();
    const target = h.report().results[0].diagnostics.subscription_target;
    if (hostname.includes('/')) assert.equal(target, undefined);
    else assert.deepEqual(target, { scheme: 'https', hostname, port: 8443 });
    assert.ok(!h.copied[0].includes('SECRET'));
  }
});

test('rejected host metadata is safely copied without raw URL or unknown fields', async () => {
  for (const hostname of ['download_host.example', '[::1]', 'host.example/PRIVATE?token=SECRET']) {
    const h = harness(() => Response.json({ error: 'invalid_subscription_url_host_not_public', diagnostics: {
      rejected_subscription_host: { reason: 'hostname_syntax', hostname, url: 'SECRET', token: 'SECRET' },
    } }, { status: 503 }));
    h.els.token.value = 'TOKEN_SECRET';
    await h.els.run.click();
    await h.els.copy.click();
    const rejected = h.report().results[0].diagnostics.rejected_subscription_host;
    assert.equal(rejected.reason, 'hostname_syntax');
    assert.equal(rejected.hostname, hostname.includes('/') ? undefined : hostname);
    assert.ok(!h.copied[0].includes('SECRET'));
  }
});

test('client retains the new engine and parser path without arbitrary metadata', async () => {
  const h = harness(() => Response.json({ ok: true, engine: 'event-yaml-v5-passthrough', yaml_parse_path: 'trailing-rules', subscription_info_attempts: 2, secret: 'SECRET' }));
  h.els.token.value = 'TOKEN_SECRET';
  await h.els.run.click();
  const value = h.report().results[0].diagnostics;
  assert.equal(value.engine, 'event-yaml-v5-passthrough');
  assert.equal(value.yaml_parse_path, 'trailing-rules');
  assert.equal(value.subscription_info_attempts, 2);
  assert.equal(value.secret, undefined);
});
