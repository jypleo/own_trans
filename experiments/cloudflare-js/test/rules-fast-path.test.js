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
