// Synthetic streamed-response benchmark; no upstream requests or credentials.
import assert from 'node:assert/strict';
import { readBoundedText } from '../src/body.js';

// Reference for the previous implementation: unconditional copy + re-encoding
// text to obtain bytes. Keep only in offline tooling, never the Worker bundle.
async function previous(response, limit) {
  const reader = response.body.getReader(), chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) throw new Error('synthetic limit');
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const joined = new Uint8Array(total); let offset = 0;
  for (const chunk of chunks) { joined.set(chunk, offset); offset += chunk.byteLength; }
  const text = new TextDecoder('utf-8', { fatal: true }).decode(joined);
  return { text, bytes: Buffer.byteLength(text) };
}
const bytes = new TextEncoder().encode('规则🚀'.repeat(19200));
const make = count => new Response(new ReadableStream({ start(c) {
  const width = Math.ceil(bytes.length / count);
  for (let i = 0; i < bytes.length; i += width) c.enqueue(bytes.subarray(i, i + width));
  c.close();
} }));
for (const chunks of [1, 8]) {
  assert.deepEqual(await readBoundedText(make(chunks), 524288), await previous(make(chunks), 524288));
  for (const fn of [previous, readBoundedText]) for (let i = 0; i < 30; i++) await fn(make(chunks), 524288);
  const times = { before: [], after: [] };
  for (let round = 0; round < 6; round++) {
    const order = round % 2 ? [['after', readBoundedText], ['before', previous]] : [['before', previous], ['after', readBoundedText]];
    for (const [label, fn] of order) {
      const usage = process.cpuUsage();
      for (let i = 0; i < 200; i++) await fn(make(chunks), 524288);
      const cpu = process.cpuUsage(usage);
      times[label].push((cpu.user + cpu.system) / 1000 / 200);
    }
  }
  console.log(JSON.stringify({ bytes: bytes.length, chunks,
    local_cpu_median_ms: Object.fromEntries(Object.entries(times).map(([k, a]) => [k, a.toSorted((a, b) => a - b)[2]])),
    note: 'includes synthetic stream construction; local Node only, NOT Cloudflare CPU' }));
}
