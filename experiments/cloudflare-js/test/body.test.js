import test from 'node:test';
import assert from 'node:assert/strict';
import { readBoundedText } from '../src/body.js';

const response = chunks => new Response(new ReadableStream({ start(controller) {
  for (const chunk of chunks) controller.enqueue(Uint8Array.from(chunk));
  controller.close();
} }));

test('bounded UTF-8 reader handles single chunk, split multibyte, empty body and BOM', async () => {
  const bytes = new TextEncoder().encode('规则🚀');
  for (const chunks of [[bytes], [bytes.slice(0, 2), bytes.slice(2, 5), bytes.slice(5)], [[], bytes]]) {
    assert.deepEqual(await readBoundedText(response(chunks), bytes.length), { text: '规则🚀', bytes: bytes.length });
  }
  assert.deepEqual(await readBoundedText(new Response(null), 10), { text: '', bytes: 0 });
  assert.deepEqual(await readBoundedText(response([[]]), 10), { text: '', bytes: 0 });
  assert.deepEqual(await readBoundedText(response([[0xef, 0xbb, 0xbf, 65]]), 4), { text: 'A', bytes: 4 });
});
test('body limit enforced on actual bytes even with absent or false content-length', async () => {
  for (const claimed of [undefined, '1']) {
    let cancelled = false;
    const stream = new ReadableStream({ start(c) { c.enqueue(new Uint8Array(5)); }, cancel() { cancelled = true; } });
    const value = new Response(stream, { headers: claimed ? { 'Content-Length': claimed } : {} });
    await assert.rejects(() => readBoundedText(value, 4), { message: 'upstream_response_too_large' });
    assert.ok(cancelled);
  }
});
test('oversize content-length rejected without reading bytes', async () => {
  let cancelled = false;
  const value = new Response(new ReadableStream({ cancel() { cancelled = true; } }), { headers: { 'Content-Length': '99' } });
  await assert.rejects(() => readBoundedText(value, 4), { message: 'upstream_response_too_large' });
  assert.ok(cancelled);
});
test('invalid UTF-8 is rejected and does not contaminate the next decode', async () => {
  for (const chunks of [[[0xff]], [[0xe4], [0xb8]], [[0xc0, 0xaf]]]) {
    await assert.rejects(() => readBoundedText(response(chunks), 10), { message: 'upstream_invalid_encoding' });
  }
  assert.equal((await readBoundedText(response([[65]]), 1)).text, 'A');
});
test('stream errors propagate without a partial decoded success', async () => {
  const value = new Response(new ReadableStream({ start(c) { c.error(new Error('synthetic stream error')); } }));
  await assert.rejects(() => readBoundedText(value, 10), /synthetic stream error/);
});
