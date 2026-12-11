import { fail } from './core.js';

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

// Always bound actual streamed bytes. Decode only after the full body passes
// the limit so split UTF-8 sequences keep strict, non-lossy decoding semantics.
export async function readBoundedText(response, limit) {
  const size = response.headers.get('Content-Length');
  if (size && Number(size) > limit) { await response.body?.cancel(); fail('upstream_response_too_large'); }
  if (!response.body) return { text: '', bytes: 0 };
  const reader = response.body.getReader();
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) { await reader.cancel(); fail('upstream_response_too_large'); }
      if (value.byteLength) chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  // Most local/Workers fetch responses arrive in one chunk; don't allocate and
  // copy that buffer a second time. Multiple chunks still use a bounded merge.
  let combined = chunks[0] ?? new Uint8Array(0);
  if (chunks.length > 1) {
    combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { combined.set(chunk, offset); offset += chunk.byteLength; }
  }
  try { return { text: UTF8_DECODER.decode(combined), bytes: total }; }
  catch { fail('upstream_invalid_encoding'); }
}
