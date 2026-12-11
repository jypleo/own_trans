// Synthetic offline comparison. Local Node CPU is NOT Workers billed CPU.
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { parseDocument, stringify, visit } from 'yaml';
import { parseYaml, parseYamlStrict, buildComplete, serialize } from '../src/core.js';

const uuid = '12345678-1234-4123-8123-123456789abc';
function fixture(rules) {
  const nodes = Array.from({ length: 41 }, (_, i) => ({ name: `node-${i}`, type: 'v2node', protocol: i < 30 ? 'trojan' : 'anytls',
    host: `node-${i}.example`, port: 443, tls: 1, network: 'tcp', tls_settings: { server_name: `node-${i}.example` } }));
  const base = { proxies: nodes.slice(0, 30).map(n => ({ name: n.name, type: 'trojan', server: n.host, port: n.port, password: uuid })),
    'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: nodes.slice(0, 30).map(n => n.name) }],
    rules: [...Array.from({ length: rules }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,🚀 节点选择`), 'MATCH,🚀 节点选择'] };
  // Fixed input for both implementations; don't let a writer change the workload.
  return { nodes, raw: legacySerialize(base) };
}
const legacySerialize = value => stringify(value, { aliasDuplicateObjects: false, lineWidth: 0 });
function legacyParse(raw) {
  const doc = parseDocument(raw, { schema: 'core', uniqueKeys: true, strict: true });
  assert.equal(doc.errors.length + doc.warnings.length, 0);
  visit(doc, {
    Node(_, n) { assert.ok(!n.anchor); },
    Alias() { assert.fail('alias'); },
    Pair(_, p) { assert.equal(typeof p.key?.value, 'string'); },
  });
  return doc.toJS({ maxAliasCount: 0 });
}
const percentile = (values, fraction) => values.toSorted((a, b) => a - b)[Math.floor((values.length - 1) * fraction)];
const rounded = v => Number(v.toFixed(2));
function measure(nodes, raw, parse, write) {
  const phases = { parse: [], merge: [], serialize: [] }, cpu = [], wall = [];
  const run = (record = false) => {
    const t = performance.now(), u = process.cpuUsage();
    const parsed = parse(raw), a = performance.now();
    const config = buildComplete(uuid, nodes, parsed).config, b = performance.now();
    const result = write(config), c = performance.now();
    if (record) {
      const usage = process.cpuUsage(u);
      cpu.push((usage.user + usage.system) / 1000); wall.push(c - t);
      phases.parse.push(a - t); phases.merge.push(b - a); phases.serialize.push(c - b);
    }
    return result;
  };
  for (let i = 0; i < 10; i++) run();
  for (let i = 0; i < 30; i++) run(true);
  return { local_cpu_median_ms: rounded(percentile(cpu, 0.5)), local_cpu_p95_ms: rounded(percentile(cpu, 0.95)),
    local_wall_median_ms: rounded(percentile(wall, 0.5)),
    phase_wall_medians_ms: Object.fromEntries(Object.entries(phases).map(([k, v]) => [k, rounded(percentile(v, 0.5))])),
    output: run() };
}
for (const rules of [50, 500, 2000, 3500]) {
  const { nodes, raw } = fixture(rules);
  const baseline = measure(nodes, raw, legacyParse, legacySerialize);
  const previous_event_v2 = measure(nodes, raw, parseYamlStrict, serialize);
  const optimized = measure(nodes, raw, parseYaml, serialize);
  assert.deepEqual(legacyParse(optimized.output), legacyParse(baseline.output));
  assert.deepEqual(legacyParse(optimized.output), legacyParse(previous_event_v2.output));
  delete previous_event_v2.output;
  delete baseline.output; delete optimized.output;
  console.log(JSON.stringify({ api_nodes: 41, official_nodes: 30, rules: rules + 1, input_bytes: Buffer.byteLength(raw), baseline, previous_event_v2, optimized,
    note: 'synthetic hot local Node benchmark only; not Cloudflare CPU, cold-start or real upstream validation' }));
}
