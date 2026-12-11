// Offline only: synthetic data; no real provider, token, subscription or network.
// Run with node --cpu-prof --cpu-prof-dir=/tmp/... scripts/profile-local.js parse
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import { parse } from 'yaml';
import { parseYaml, buildComplete, serialize } from '../src/core.js';

const current = { parseYaml, buildComplete, serialize };
const baseline = process.env.PERF_BASELINE_MODULE
  ? await import(pathToFileURL(process.env.PERF_BASELINE_MODULE).href) : null;
const uuid = '12345678-1234-4123-8123-123456789abc';
const nodes = Array.from({ length: 41 }, (_, i) => ({ name: `node-${i}`, type: 'v2node', protocol: i < 30 ? 'trojan' : 'anytls',
  host: `node-${i}.example`, port: 443, tls: 1, network: 'tcp', tls_settings: { server_name: `node-${i}.example` } }));
const official = { proxies: nodes.slice(0, 30).map(n => ({ name: n.name, type: 'trojan', server: n.host, port: 443, password: uuid })),
  'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: nodes.slice(0, 30).map(n => n.name) }],
  rules: Array.from({ length: 3501 }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,🚀 节点选择`) };
const mode = process.argv[2] ?? 'parse';
if (!['parse', 'full'].includes(mode)) throw new Error('Expected parse or full');
for (const style of ['plain', 'double-quoted', 'single-quoted']) {
  const header = serialize({ ...official, rules: [] }).replace(/rules: \[\]\n$/, '');
  const quote = style === 'plain' ? r => r : style === 'double-quoted' ? JSON.stringify : r => "'" + r + "'";
  const raw = header + 'rules:\n' + official.rules.map(r => '  - ' + quote(r) + '\n').join('');
  function measure(core) {
    const run = () => {
      const config = core.parseYaml(raw);
      return mode === 'parse' ? config : core.serialize(core.buildComplete(uuid, nodes, config).config);
    };
    for (let i = 0; i < 30; i++) run();
    const usage = process.cpuUsage(), start = performance.now(), iterations = 1000;
    let output;
    for (let i = 0; i < iterations; i++) output = run();
    const cpu = process.cpuUsage(usage);
    return { output, local_cpu_mean_ms: (cpu.user + cpu.system) / 1000 / iterations,
      local_wall_mean_ms: (performance.now() - start) / iterations };
  }
  const before = baseline ? measure(baseline) : undefined;
  const after = measure(current);
  if (before) {
    assert.deepEqual(mode === 'full' ? parse(after.output) : after.output,
      mode === 'full' ? parse(before.output) : before.output);
    delete before.output;
  }
  delete after.output;
  console.log(JSON.stringify({ mode, style, input_bytes: Buffer.byteLength(raw), before, after,
    note: 'synthetic hot Node only; NOT Cloudflare billed CPU; no network' }));
}
