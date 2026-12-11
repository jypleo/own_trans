import test from 'node:test';
import assert from 'node:assert/strict';
import { parse } from 'yaml';
import { parseYaml, parseYamlStrict, SafeError } from '../src/core.js';

const prefix = 'proxies: []\nproxy-groups: []\n';
const samples = [
  'rules:\n  - DOMAIN-SUFFIX,example.com,🚀 节点选择\n  - MATCH,DIRECT\n',
  'rules:\n- MATCH,DIRECT\n',
  'rules:\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - DOMAIN-REGEX,^test.*$,DIRECT\n',
  'rules:\n  - "DOMAIN,example.com,节点选择"\n  - "MATCH,DIRECT"\n',
  "rules:\n  - 'MATCH,DIRECT'\n",
  'rules:\n  - MATCH,DIRECT # comment\n',
  'rules:\n  - MATCH,DIRECT\nother: true\n',
  'rules: [MATCH,DIRECT]\n',
  'rules:\n  - DOMAIN,example.com,DIRECT\n    continued\n',
  'rules:\n  - "DOMAIN,x,DIRECT\\nextra"\n',
  'rules:\n  - !!str MATCH,DIRECT\n',
  'rules:\n  - MATCH,DIRECT\n...\n',
  'rules:\r\n  - MATCH,DIRECT\r\n',
  'rules:\n  - "DOMAIN,x,DIRECT\\Nextra"\n',
  'rules:\n  - DOMAIN,x,DIRECT\u2028continued\n',
  'rules:\n  - MATCH,DIRECT:\n',
  'rules:\n  - \"MATCH,DIRECT\\u0000\"\n',
];
for (const [i, rules] of samples.entries()) {
  test('rules parser preserves strict YAML semantics fixture ' + i, () => {
    const raw = prefix + rules;
    assert.deepEqual(parseYaml(raw), parseYamlStrict(raw));
    assert.deepEqual(parseYaml(raw), parse(raw));
  });
}
for (const raw of [
  'rules: []\nrules:\n  - MATCH,DIRECT\n',
  '"rules": []\nrules:\n  - MATCH,DIRECT\n',
  'a: &x [1]\nrules:\n  - MATCH,DIRECT\n',
  'a: *x\nrules:\n  - MATCH,DIRECT\n',
  '1: value\nrules:\n  - MATCH,DIRECT\n',
  'rules:\n  - &x MATCH,DIRECT\n',
  'rules:\n  - *x\n',
  '%YAML 1.3\n---\nrules:\n  - MATCH,DIRECT\n',
  '---\na: 1\n---\nrules:\n  - MATCH,DIRECT\n',
]) {
  test('fast path keeps strict rejection: ' + raw.slice(0, 30), () => {
    assert.throws(() => parseYamlStrict(raw), SafeError);
    assert.throws(() => parseYaml(raw), SafeError);
  });
}
test('rules-looking content inside multiline quotes must not become a mapping', () => {
  for (const raw of ['a: "hello\nrules:\n  - MATCH,DIRECT\nworld"\n', 'a: "hello\nrules:\n  - MATCH,DIRECT"\n']) {
    let expected;
    try { expected = parseYamlStrict(raw); } catch { assert.throws(() => parseYaml(raw), SafeError); continue; }
    assert.deepEqual(parseYaml(raw), expected);
  }
});
test('synthetic randomized single-line rules preserve values and duplicates', () => {
  for (let i = 0; i < 100; i++) {
    const rules = Array.from({ length: 40 }, (_, n) => `DOMAIN-SUFFIX,site-${i}-${n}.example,🚀 节点选择`);
    const raw = prefix + 'rules:\n' + rules.map(r => '  - ' + (i % 2 ? JSON.stringify(r) : r)).join('\n') + '\n';
    assert.deepEqual(parseYaml(raw), parseYamlStrict(raw));
  }
});

test('fast path is actually selected for plain and quoted trailing rules', () => {
  for (const scalar of ['MATCH,DIRECT', '"MATCH,DIRECT"', "'MATCH,DIRECT'", "'DOMAIN,x,it''s'", '"MATCH,DIRECT\\u2028extra"']) {
    let path;
    const raw = prefix + 'rules:\n    - ' + scalar + '\n';
    assert.deepEqual(parseYaml(raw, p => { path = p; }), parseYamlStrict(raw));
    assert.equal(path, 'trailing-rules');
  }
});
test('complex rule syntax uses the complete parser instead of guessing', () => {
  let path;
  const raw = prefix + 'rules:\n  - MATCH,DIRECT # comment\n';
  assert.deepEqual(parseYaml(raw, p => { path = p; }), parseYamlStrict(raw));
  assert.equal(path, 'strict');
});

test('10,000 deterministic scalar mutations agree with the strict parser', () => {
  let seed = 42;
  const chars = 'abcXYZ09 :#[]{}&*!|>\\\'"%,?/+-\t\r\u0085\u2028\u2029';
  for (let i = 0; i < 10000; i++) {
    let value = 'MATCH,';
    for (let j = 0; j < 16; j++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      value += chars[seed % chars.length];
    }
    const raw = 'a: 1\nrules:\n  - ' + value + '\n';
    const outcome = parser => { try { return { value: parser(raw) }; } catch (e) { return { error: e.message }; } };
    assert.deepEqual(outcome(parseYaml), outcome(parseYamlStrict), JSON.stringify(value));
  }
});

test('untouched trailing rules pass through verbatim and invalidate safely on mutation', async () => {
  const { serialize } = await import('../src/core.js');
  const raw = prefix + "rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - 'MATCH,DIRECT'\n";
  const untouched = parseYaml(raw);
  const passthroughOut = serialize(untouched);
  assert.ok(passthroughOut.endsWith("rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - 'MATCH,DIRECT'\n"));
  assert.deepEqual(parse(passthroughOut), parse(raw));

  const mutatedInPlace = parseYaml(raw);
  mutatedInPlace.rules.push('DOMAIN,added.example,DIRECT');
  const mutatedOut = serialize(mutatedInPlace);
  assert.deepEqual(parse(mutatedOut).rules, [
    'DOMAIN-SUFFIX,example.com,DIRECT', 'MATCH,DIRECT', 'DOMAIN,added.example,DIRECT',
  ]);

  const reassigned = parseYaml(raw);
  reassigned.rules = ['MATCH,REJECT'];
  assert.deepEqual(parse(serialize(reassigned)).rules, ['MATCH,REJECT']);

  const redefined = parseYaml(raw);
  Object.defineProperty(redefined, 'rules', {
    value: ['DOMAIN,redefined.example,DIRECT'], writable: true, enumerable: true, configurable: true,
  });
  assert.deepEqual(parse(serialize(redefined)).rules, ['DOMAIN,redefined.example,DIRECT']);

  const deleted = parseYaml(raw);
  delete deleted.rules;
  assert.equal(parse(serialize(deleted)).rules, undefined);
  const { validateConfig } = await import('../src/core.js');
  const validDeleted = parseYaml('proxies:\n  - {name: n, type: trojan, server: s.example, port: 443}\nproxy-groups:\n  - {name: g, type: select, proxies: [n]}\nrules:\n  - MATCH,g\n');
  delete validDeleted.rules;
  assert.throws(() => validateConfig(validDeleted), { message: 'invalid_config_structure' });
});

test('lone UTF-16 surrogates survive YAML serialize and UTF-8 encoding without U+FFFD replacement', async () => {
  const { serialize, encodeUtf8 } = await import('../src/core.js');
  // Escaped lone surrogates in YAML double-quoted rules must round-trip intact through UTF-8 bytes.
  const rawEscaped = prefix + 'rules:\n  - "MATCH,\\ud800"\n  - "DOMAIN,a.example,\\udfff"\n  - "MATCH,🚀"\n';
  const parsed = parseYaml(rawEscaped);
  assert.deepEqual(parsed, parseYamlStrict(rawEscaped));
  const utf8Text = new TextDecoder().decode(encodeUtf8(serialize(parsed)));
  assert.ok(!utf8Text.includes('\ufffd'));
  const roundTripped = parseYaml(utf8Text);
  assert.equal(roundTripped.rules[0].charCodeAt(6), 0xd800);
  assert.equal(roundTripped.rules[1].charCodeAt(17), 0xdfff);
  assert.equal(roundTripped.rules[2], 'MATCH,🚀');

  // Unquoted bare lone surrogate must match strict parser rejection.
  const rawBarePlain = prefix + 'rules:\n  - MATCH,\ud800\n';
  assert.throws(() => parseYamlStrict(rawBarePlain), SafeError);
  assert.throws(() => parseYaml(rawBarePlain), SafeError);
});
