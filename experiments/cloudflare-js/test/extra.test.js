import assert from 'node:assert/strict';
import test from 'node:test';
import { parse } from 'yaml';
import { SafeError, parseYaml, serialize, buildComplete } from '../src/core.js';
import {
  parseVless, parseHysteria2, parseShareLink, compileExtraNodes, compileExtraRules, applyExtras,
} from '../src/extra.js';
import { createWorker } from '../src/worker.js';
import { env as baseEnv } from './worker.test.js';

const UUID = '12345678-1234-4123-8123-123456789abc';
const VLESS_LINK = `vless://${UUID}@example.com:443?type=tcp&security=tls&sni=example.com#MyVLESS`;
const HY2_LINK = 'hysteria2://secret%40pass@hy.example:8443/?sni=tls.example#Original';
const vless = (query, host = 'example.com', name = '我的节点') =>
  `vless://${UUID}@${host}:443?${query}#${encodeURIComponent(name)}`;

test('VLESS parser supports TLS, Reality+vision, WebSocket, gRPC+IPv6 and HTTP transports', () => {
  const tlsNode = parseVless(VLESS_LINK);
  assert.equal(tlsNode.type, 'vless');
  assert.equal(tlsNode.uuid, UUID);
  assert.equal(tlsNode.tls, true);
  assert.equal(tlsNode['skip-cert-verify'], false);
  assert.equal(tlsNode.servername, 'example.com');
  assert.equal(tlsNode.name, 'MyVLESS');

  const reality = parseVless(vless(
    'type=tcp&security=reality&sni=example.org&pbk=' + 'A'.repeat(43) + '&sid=abcd&flow=xtls-rprx-vision&fp=chrome',
  ));
  assert.deepEqual(reality['reality-opts'], { 'public-key': 'A'.repeat(43), 'short-id': 'abcd' });
  assert.equal(reality.flow, 'xtls-rprx-vision');

  const ws = parseVless(vless('type=ws&security=tls&sni=example.org&host=cdn.example&path=%2Fws%3Fed%3D2048&alpn=h2,http/1.1'));
  assert.deepEqual(ws['ws-opts'], { path: '/ws?ed=2048', headers: { Host: 'cdn.example' } });
  assert.deepEqual(ws.alpn, ['h2', 'http/1.1']);

  const grpc = parseVless(vless('type=grpc&security=tls&serviceName=service&mode=gun', '[2001:db8::1]'));
  assert.equal(grpc.server, '2001:db8::1');
  assert.equal(grpc['grpc-opts']['grpc-service-name'], 'service');

  const http = parseVless(vless('type=http&security=none&path=%2Fx&host=a.example,b.example'));
  assert.deepEqual(http['http-opts'], { path: ['/x'], headers: { Host: ['a.example', 'b.example'] } });
  assert.equal(parseVless(vless('encryption=none')).tls, false);
});

for (const badQuery of [
  'type=xhttp', 'type=tcp&unknown=secret', 'type=tcp&type=ws', 'security=reality&pbk=bad',
  'security=tls&pbk=unused', 'security=none&sni=x', 'encryption=bad', 'headerType=http',
  'type=grpc&mode=multi', 'type=ws&flow=xtls-rprx-vision&security=tls', 'security=tls&spx=%2F',
  'security=tls&allowInsecure=maybe', 'security=tls&fp=unknown', 'type=tcp&path=%2F',
  'type=ws&serviceName=unused', 'type=ws&host=%0A', 'security=tls&sni=a&serverName=b',
  'security=tls&alpn=', 'security=reality&sni=x&pbk=' + 'A'.repeat(43) + '&sid=1',
  'security=reality&sni=x&pbk=' + 'A'.repeat(43) + '&allowInsecure=1',
]) {
  test('VLESS unsupported or conflicting option fails safely: ' + badQuery.slice(0, 32), () => {
    assert.throws(() => parseVless(vless(badQuery)), SafeError);
  });
}

for (const badLink of [
  'https://example.com', 'vless://bad@host:443#n', `vless://${UUID}:pass@host:443`,
  `vless://${UUID}@host:0`, `vless://${UUID}@host:443#bad%ZZ`, `vless://${UUID}@host:443#bad%0A`,
]) {
  test('VLESS invalid link error never echoes credentials: ' + badLink.slice(0, 24), () => {
    assert.throws(() => parseVless(badLink), err => {
      assert.ok(err instanceof SafeError);
      assert.ok(!err.message.includes(UUID) && !err.message.includes(badLink));
      return true;
    });
  });
}

test('Hysteria2 parser supports hy2 alias, port hopping, IPv6, salamander obfs and pinSHA256', () => {
  for (const scheme of ['hysteria2', 'hy2']) {
    const n = parseHysteria2(`${scheme}://user:pass@hy.example`);
    assert.equal(n.password, 'user:pass');
    assert.equal(n.port, 443);
    assert.equal(n.type, 'hysteria2');
    assert.equal(n.name, 'HY2-hy.example-443');
  }
  assert.equal(parseHysteria2('hy2://host').password, '');

  const pin = 'AB'.repeat(32);
  const hop = parseHysteria2(
    `hy2://auth@[2001:db8::1]:443,5000-6000/?insecure=1&obfs=salamander&obfs-password=hello%2Bworld&alpn=h3&pinSHA256=${pin}#%E6%97%A5%E6%9C%AC`,
  );
  assert.equal(hop.server, '2001:db8::1');
  assert.equal(hop.ports, '443,5000-6000');
  assert.equal(hop.port, 443);
  assert.equal(hop.name, '日本');
  assert.equal(hop['skip-cert-verify'], true);
  assert.equal(hop.fingerprint, pin);
  assert.deepEqual(hop.alpn, ['h3']);
  assert.equal(hop['obfs-password'], 'hello+world');
});

for (const suffix of [
  ':0', ':65536', ':', ':443-1', ':1,', ':1-2-3', ':abc', '/bad', ':443#bad%ZZ', ':443#bad%0A',
  ':443?insecure=maybe', ':443?insecure=0&insecure=1', ':443?insecure=1&allowInsecure=0',
  ':443?obfs=salamander', ':443?obfs-password=x', ':443?obfs=unknown&obfs-password=x',
  ':443?pinSHA256=bad', ':443?sni=%0A', ':443?unknown=SECRET', ':443?alpn=', ':443?sni=', ':443?ech=x',
]) {
  test('Hysteria2 invalid option fails without leaking password: ' + suffix, () => {
    assert.throws(() => parseHysteria2('hy2://SECRET@host' + suffix), err => {
      assert.ok(err instanceof SafeError && !err.message.includes('SECRET'));
      return true;
    });
  });
}

for (const entry of [
  null, 1, {}, { name: 'x' }, { link: VLESS_LINK }, { name: '', link: VLESS_LINK },
  { name: '  ', link: VLESS_LINK }, { name: 'x\ny', link: VLESS_LINK },
  { name: 'x'.repeat(257), link: VLESS_LINK }, { name: 'x', link: null },
  { name: 'x', link: VLESS_LINK, typo: 1 }, 'trojan://SECRET@host:443',
]) {
  test('share link entry rejects malformed objects safely', () => {
    assert.throws(() => parseShareLink(entry), err => {
      assert.ok(err instanceof SafeError && !err.message.includes('SECRET'));
      return true;
    });
  });
}

test('extra nodes, raw Mihomo proxies, custom groups and extra rules merge while preserving raw rules passthrough', () => {
  const apiNodes = [{ name: 'normal', type: 'trojan' }];
  const rawOfficial = [
    'proxies:',
    `  - {name: normal, type: trojan, server: official.example, port: 443, password: ${UUID}}`,
    'proxy-groups:',
    '  - {name: "🚀 节点选择", type: select, proxies: [normal]}',
    'rules:',
    '    - DOMAIN-SUFFIX,duplicate.example,DIRECT',
    '    - DOMAIN-SUFFIX,keep.example,🚀 节点选择',
    '    - MATCH,🚀 节点选择',
    '',
  ].join('\n');

  let parsePath;
  const official = parseYaml(rawOfficial, p => { parsePath = p; });
  assert.equal(parsePath, 'trailing-rules');
  const { config } = buildComplete(UUID, apiNodes, official);

  const extraNodesYaml = `
links:
  - "${VLESS_LINK}"
  - name: "自定义 HY2"
    link: "${HY2_LINK}"
proxies:
  - name: "自建 AnyTLS"
    type: anytls
    server: custom-anytls.example
    port: 8443
    password: "custom-secret-password"
    udp: true
target-groups:
  - "🏠 自建分组"
proxy-groups:
  - name: "🏠 自建分组"
    type: select
    proxies: [DIRECT]
  - name: "🚀 节点选择"
    proxies: ["🏠 自建分组"]
`;
  const extraRulesYaml = `
rules:
  - "DOMAIN-SUFFIX,my-nas.example,🏠 自建分组"
  - "AND,((DOMAIN,api.example),(NETWORK,TCP)),自建 AnyTLS"
  - "IP-CIDR,192.168.50.0/24,DIRECT,no-resolve"
  - "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve"
  - "DOMAIN-SUFFIX,duplicate.example,DIRECT"
  - "DOMAIN-SUFFIX,duplicate.example,DIRECT"
`;

  const counts = applyExtras(config, compileExtraNodes(extraNodesYaml), compileExtraRules(extraRulesYaml));
  assert.deepEqual(counts, { extra_nodes: 3, extra_rules: 5 });

  const outYaml = serialize(config);
  const finalDoc = parse(outYaml);
  assert.equal(finalDoc.proxies.length, 4);
  assert.equal(finalDoc.proxies[3].name, '自建 AnyTLS');
  assert.deepEqual(finalDoc['proxy-groups'][0].proxies, ['normal', '🏠 自建分组']);
  assert.deepEqual(finalDoc['proxy-groups'][1].proxies, ['DIRECT', 'MyVLESS', '自定义 HY2', '自建 AnyTLS']);
  assert.deepEqual(finalDoc.rules, [
    'DOMAIN-SUFFIX,my-nas.example,🏠 自建分组',
    'AND,((DOMAIN,api.example),(NETWORK,TCP)),自建 AnyTLS',
    'IP-CIDR,192.168.50.0/24,DIRECT,no-resolve',
    'IP-CIDR6,2001:db8::/32,DIRECT,no-resolve',
    'DOMAIN-SUFFIX,duplicate.example,DIRECT',
    'DOMAIN-SUFFIX,keep.example,🚀 节点选择',
    'MATCH,🚀 节点选择',
  ]);
});

for (const [nodesYaml, rulesYaml] of [
  [`links:\n  - "${VLESS_LINK}"\n  - "${VLESS_LINK}"`, ''],
  [`links:\n  - "${VLESS_LINK}"\ntarget-groups: [Missing]`, ''],
  [`links:\n  - "${VLESS_LINK}"\ntarget-groups: []`, ''],
  ['unsupported: 1', ''],
  ['proxy-groups:\n  - {name: New}', ''],
  ['proxy-groups:\n  - {name: "🚀 节点选择", type: url-test}', ''],
  ['proxy-groups:\n  - {name: Loop, type: select, proxies: [Loop]}', ''],
  ['proxies:\n  - {name: BadPort, type: ss, server: x.example, port: 70000}', ''],
  ['', 'rules:\n  - "DOMAIN,a.example,MissingPolicy"'],
  ['', 'rules:\n  - "MATCH,DIRECT"'],
  ['', 'rules:\n  - "IP-CIDR,bad-cidr,DIRECT"'],
  ['', 'rules:\n  - "RULE-SET,missing_provider,DIRECT"'],
  ['', 'rules:\n  - "OR,((DOMAIN,a.example),DIRECT"'],
  ['', 'rules:\n  - "DOMAIN,a.example,DIRECT,no-resolve"'],
  ['', 'dns: {}'],
]) {
  test('invalid extra nodes or rules rejected: ' + (nodesYaml || rulesYaml).replace(/\n/g, ' ').slice(0, 36), () => {
    const apiNodes = [{ name: 'normal', type: 'trojan' }];
    const official = {
      proxies: [{ name: 'normal', type: 'trojan', server: 'official.example', port: 443, password: UUID }],
      'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: ['normal'] }],
      rules: ['MATCH,🚀 节点选择'],
    };
    const { config } = buildComplete(UUID, apiNodes, official);
    assert.throws(() => applyExtras(config, compileExtraNodes(nodesYaml), compileExtraRules(rulesYaml)), SafeError);
  });
}

test('worker serves extra nodes & rules, fails fast before login on bad extra YAML, and busts edge cache on update', async () => {
  const calls = [];
  const store = new Map();
  const cache = {
    async match(req) { return store.get(req.url)?.clone(); },
    async put(req, res) { store.set(req.url, res.clone()); },
  };
  const fetcher = async url => {
    calls.push(url);
    if (url.endsWith('/login')) return Response.json({ data: { auth_data: 'Bearer AUTH_SECRET' } });
    if (url.endsWith('/getSubscribe')) return Response.json({ data: { uuid: UUID, subscribe_url: 'https://subscription.provider.example/sub?token=SUB_SECRET' } });
    if (url.endsWith('/fetch')) return Response.json({ data: [{ name: 'normal', type: 'trojan' }] });
    return new Response(serialize({
      proxies: [{ name: 'normal', type: 'trojan', server: 'official.example', port: 443, password: UUID }],
      'proxy-groups': [{ name: '🚀 节点选择', type: 'select', proxies: ['normal'] }],
      rules: ['MATCH,🚀 节点选择'],
    }));
  };
  const worker = createWorker(fetcher, cache);
  const authReq = (path = '/subscription.yaml', method = 'GET') => new Request('https://worker.example' + path, {
    method, headers: { Authorization: 'Bearer ' + baseEnv.SUBSCRIPTION_TOKEN },
  });

  // Malformed EXTRA_NODES_YAML fails at extra_config stage with ZERO upstream login calls.
  const badRes = await worker.fetch(authReq('/probe', 'POST'), {
    ...baseEnv, EXTRA_NODES_YAML: 'links:\n  - "vless://BAD_SECRET@host:443"',
  });
  assert.equal(badRes.status, 503);
  const badJson = await badRes.json();
  assert.equal(badJson.diagnostics.active_stage, 'extra_config');
  assert.equal(calls.length, 0);
  assert.ok(!JSON.stringify(badJson).includes('BAD_SECRET'));

  // Valid EXTRA_NODES_YAML & EXTRA_RULES_YAML generate merged YAML and populate edge cache.
  const customEnv = {
    ...baseEnv,
    EXTRA_NODES_YAML: `links:\n  - "${VLESS_LINK}"\n`,
    EXTRA_RULES_YAML: 'rules:\n  - "DOMAIN-SUFFIX,home.arpa.example,MyVLESS"\n',
  };
  const first = await worker.fetch(authReq(), customEnv);
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('X-Subscription-Source'), 'live');
  const doc1 = parse(await first.text());
  assert.equal(doc1.proxies.at(-1).name, 'MyVLESS');
  assert.equal(doc1.rules[0], 'DOMAIN-SUFFIX,home.arpa.example,MyVLESS');
  assert.equal(calls.length, 4);

  // Second request hits edge cache.
  const second = await worker.fetch(authReq(), customEnv);
  assert.equal(second.headers.get('X-Subscription-Source'), 'edge-cache');
  assert.equal(calls.length, 4);

  // Updating EXTRA_RULES_YAML immediately busts edge cache without waiting for old TTL.
  const updatedEnv = {
    ...customEnv,
    EXTRA_RULES_YAML: 'rules:\n  - "DOMAIN-SUFFIX,new-rule.example,MyVLESS"\n',
  };
  const third = await worker.fetch(authReq(), updatedEnv);
  assert.equal(third.headers.get('X-Subscription-Source'), 'live');
  assert.equal(parse(await third.text()).rules[0], 'DOMAIN-SUFFIX,new-rule.example,MyVLESS');
  assert.equal(calls.length, 8);

  // /probe reports extra_nodes & extra_rules counts without leaking node hosts or rules.
  const probeRes = await worker.fetch(authReq('/probe', 'POST'), updatedEnv);
  const probeData = await probeRes.json();
  assert.equal(probeData.ok, true);
  assert.equal(probeData.report.extra_nodes, 1);
  assert.equal(probeData.report.extra_rules, 1);
  assert.ok(!JSON.stringify(probeData).includes('new-rule.example'));
  assert.ok(!JSON.stringify(probeData).includes('MyVLESS'));
});
