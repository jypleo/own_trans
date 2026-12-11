// Synthetic offline workload. Local Node CPU is NOT Workers billed CPU.
import { performance } from 'node:perf_hooks';
import { parseYaml, buildComplete, serialize } from '../src/core.js';

const uuid = '12345678-1234-4123-8123-123456789abc';
function fixture(rules) {
  const nodes = Array.from({ length: 41 }, (_, i) => ({ name: `node-${i}`, type: 'v2node', protocol: i < 30 ? 'trojan' : 'anytls',
    host: `node-${i}.example`, port: 443, tls: 1, network: 'tcp', tls_settings: { server_name: `node-${i}.example` } }));
  const base = { proxies: nodes.slice(0, 30).map(n => ({ name: n.name, type: 'trojan', server: n.host, port: n.port, password: uuid })),
    'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: nodes.slice(0, 30).map(n => n.name) }],
    rules: [...Array.from({ length: rules }, (_, i) => `DOMAIN-SUFFIX,site-${i}.example,🚀 节点选择`), 'MATCH,🚀 节点选择'] };
  return { nodes, raw: serialize(base) };
}
const percentile = (values, fraction) => values.toSorted((a, b) => a - b)[Math.floor((values.length - 1) * fraction)];
for (const rules of [50, 500, 2000]) {
  const { nodes, raw } = fixture(rules);
  const run = () => serialize(buildComplete(uuid, nodes, parseYaml(raw)).config);
  for (let i = 0; i < 10; i++) run();
  const wall = [], cpu = [];
  for (let i = 0; i < 30; i++) {
    const started = performance.now(), usage = process.cpuUsage();
    run();
    const elapsed = process.cpuUsage(usage);
    wall.push(performance.now() - started);
    cpu.push((elapsed.user + elapsed.system) / 1000);
  }
  console.log(JSON.stringify({ api_nodes: 41, official_nodes: 30, rules: rules + 1, input_bytes: Buffer.byteLength(raw),
    local_cpu_median_ms: Number(percentile(cpu, 0.5).toFixed(2)), local_cpu_p95_ms: Number(percentile(cpu, 0.95).toFixed(2)),
    local_wall_median_ms: Number(percentile(wall, 0.5).toFixed(2)), note: 'synthetic local Node benchmark only; verify actual Workers CPU in Cloudflare' }));
}
