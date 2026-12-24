import { timingSafeEqual, createHash } from 'node:crypto';
import { readBoundedText } from './body.js';
import { diagnosticAsset } from './diagnostics-page.js';
import { compileExtraNodes, compileExtraRules, applyExtras } from './extra.js';
import generatedRules from './generated-rules.json' with { type: 'json' };
import {
  ENGINE, SafeError, fail, object, text, parseIPv4, publicHostname, encodeUtf8, parseYaml, buildComplete, serialize,
} from './core.js';

const SECURITY = {
  'Cache-Control': 'no-store, private',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { ...SECURITY, 'Content-Type': 'application/json; charset=utf-8' },
});

const safeEqual = typeof crypto !== 'undefined' && typeof crypto.subtle?.timingSafeEqual === 'function'
  ? (a, b) => crypto.subtle.timingSafeEqual(a, b)
  : timingSafeEqual;
const sha256 = value => createHash('sha256').update(value).digest();

// Conservative globally routable IPv4 policy. URL() normalizes integer/hex
// forms before this check, so alternate spellings cannot bypass blocked ranges.
function publicIPv4(host) {
  const ip = parseIPv4(host);
  if (!ip) return false;
  const [a, b, c] = ip;
  return !(a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && ((b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99) || b === 168))
    || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100)))
    || (a === 203 && b === 0 && c === 113));
}

const isNormalizedIpLiteral = hostname =>
  Boolean(parseIPv4(hostname)) || (hostname.startsWith('[') && hostname.endsWith(']'));

const MAX_SUBSCRIBE_ATTEMPTS = 5;

let cachedSettingsEntry = null;

export function settings(env) {
  if (cachedSettingsEntry
    && cachedSettingsEntry.token === env.SUBSCRIPTION_TOKEN
    && cachedSettingsEntry.apiBase === env.PROVIDER_API_BASE
    && cachedSettingsEntry.allowedHosts === env.SUBSCRIPTION_ALLOWED_HOSTS
    && cachedSettingsEntry.allowedPorts === env.SUBSCRIPTION_ALLOWED_PORTS
    && cachedSettingsEntry.timeoutRaw === env.UPSTREAM_TIMEOUT_SECONDS
    && cachedSettingsEntry.uaRaw === env.PROVIDER_USER_AGENT
    && cachedSettingsEntry.cacheTtlRaw === env.CACHE_TTL_SECONDS
    && cachedSettingsEntry.ownRulesEnabledRaw === env.OWN_RULES_ENABLED
    && cachedSettingsEntry.ownRulesProxyPolicyRaw === env.OWN_RULES_PROXY_POLICY
    && cachedSettingsEntry.rulesBaseUrlRaw === env.RULES_BASE_URL) {
    return cachedSettingsEntry.config;
  }
  const token = env.SUBSCRIPTION_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || !/^[\x21-\x7e]+$/.test(token)) fail('invalid_subscription_token');
  if (typeof env.PROVIDER_API_BASE !== 'string' || /[\x00-\x20\x7f\\]/.test(env.PROVIDER_API_BASE)) fail('invalid_api_base');
  let api;
  try { api = new URL(env.PROVIDER_API_BASE); } catch { fail('invalid_api_base'); }
  if (api.protocol !== 'https:' || api.username || api.password || api.port || api.pathname !== '/' || api.search || api.hash || !publicHostname(api.hostname)) fail('invalid_api_base');
  const hosts = (env.SUBSCRIPTION_ALLOWED_HOSTS ?? '').split(',').map(h => h.trim().toLowerCase()).filter(Boolean);
  if (hosts.some(h => !publicHostname(h) && !publicIPv4(h))) fail('invalid_subscription_allowed_hosts');
  const portValues = String(env.SUBSCRIPTION_ALLOWED_PORTS ?? '').trim()
    ? String(env.SUBSCRIPTION_ALLOWED_PORTS).split(',').map(p => p.trim()) : [];
  if (portValues.some(p => !/^[1-9][0-9]{0,4}$/.test(p) || Number(p) > 65535)) fail('invalid_subscription_allowed_ports');
  const ports = [...new Set(portValues.map(Number))];
  const timeout = Number(env.UPSTREAM_TIMEOUT_SECONDS ?? 120);
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 180) fail('invalid_upstream_timeout');
  const ua = env.PROVIDER_USER_AGENT ?? 'own-trans-js-experiment/0.1';
  if (!ua || ua.length > 256 || !/^[\x20-\x7e]+$/.test(ua)) fail('invalid_provider_user_agent');
  const rawTtl = env.CACHE_TTL_SECONDS;
  const ttlStr = rawTtl === undefined || rawTtl === null ? '' : String(rawTtl).trim();
  const cacheTtl = ttlStr === '' ? 180 : Number(ttlStr);
  if ((ttlStr !== '' && !/^(?:0|[1-9][0-9]{0,3})$/.test(ttlStr)) || !Number.isInteger(cacheTtl) || cacheTtl < 0 || cacheTtl > 3600) {
    fail('invalid_cache_ttl');
  }
  const rawOwnEnabled = String(env.OWN_RULES_ENABLED ?? '').trim().toLowerCase();
  let ownRulesEnabled = false;
  if (rawOwnEnabled === '' || rawOwnEnabled === 'false' || rawOwnEnabled === '0') ownRulesEnabled = false;
  else if (rawOwnEnabled === 'true' || rawOwnEnabled === '1') ownRulesEnabled = true;
  else fail('invalid_own_rules_enabled');
  const rawProxyPolicy = env.OWN_RULES_PROXY_POLICY;
  const ownRulesProxyPolicy = rawProxyPolicy === undefined || rawProxyPolicy === null || String(rawProxyPolicy).trim() === ''
    ? '🚀 节点选择' : String(rawProxyPolicy).trim();
  if (ownRulesProxyPolicy.length > 256 || /[\x00-\x1f\x7f,]/.test(ownRulesProxyPolicy)) {
    fail('invalid_own_rules_proxy_policy');
  }
  const rawRulesBaseUrl = env.RULES_BASE_URL;
  const rulesBaseUrl = rawRulesBaseUrl === undefined || rawRulesBaseUrl === null
    ? '' : String(rawRulesBaseUrl).trim().replace(/\/+$/, '');
  if (rulesBaseUrl) {
    if (rulesBaseUrl.length > 2048 || /[\x00-\x20\x7f\\]/.test(rulesBaseUrl)) fail('invalid_rules_base_url');
    let parsedBase;
    try { parsedBase = new URL(rulesBaseUrl); } catch { fail('invalid_rules_base_url'); }
    if ((parsedBase.protocol !== 'https:' && parsedBase.protocol !== 'http:')
      || parsedBase.username || parsedBase.password || parsedBase.search || parsedBase.hash) {
      fail('invalid_rules_base_url');
    }
  }
  const config = {
    token, tokenHash: sha256(token), api: api.origin, hosts, ports, timeout, ua, cacheTtl,
    ownRulesEnabled, ownRulesProxyPolicy, rulesBaseUrl,
  };
  cachedSettingsEntry = {
    token: env.SUBSCRIPTION_TOKEN,
    apiBase: env.PROVIDER_API_BASE,
    allowedHosts: env.SUBSCRIPTION_ALLOWED_HOSTS,
    allowedPorts: env.SUBSCRIPTION_ALLOWED_PORTS,
    timeoutRaw: env.UPSTREAM_TIMEOUT_SECONDS,
    uaRaw: env.PROVIDER_USER_AGENT,
    cacheTtlRaw: env.CACHE_TTL_SECONDS,
    ownRulesEnabledRaw: env.OWN_RULES_ENABLED,
    ownRulesProxyPolicyRaw: env.OWN_RULES_PROXY_POLICY,
    rulesBaseUrlRaw: env.RULES_BASE_URL,
    config,
  };
  return config;
}

export function authorized(request, config, queryAllowed, parsedUrl = new URL(request.url)) {
  const tokens = parsedUrl.searchParams.getAll('token');
  const header = request.headers.get('Authorization');
  if (tokens.length > 1 || (tokens.length && (!queryAllowed || header))) return false;
  let candidate = tokens[0] ?? '';
  if (header) {
    if (!header.startsWith('Bearer ')) return false;
    candidate = header.slice(7);
  }
  if (!candidate || candidate.length > 4096) return false;
  const expected = config.tokenHash ?? sha256(config.token);
  return safeEqual(sha256(candidate), expected);
}

let cachedEdgeKeyEntry = null;

// Private synthetic cache key derived from secret, provider, extras, rules manifest & TTL fingerprint; never embeds raw secrets.
function buildEdgeCacheRequest(env, config, rulesOrigin = '', rulesDigest = '') {
  const email = String(env.PROVIDER_EMAIL ?? '');
  const password = String(env.PROVIDER_PASSWORD ?? '');
  const extraNodes = String(env.EXTRA_NODES_YAML ?? '');
  const extraRules = String(env.EXTRA_RULES_YAML ?? '');
  const effectiveBase = config.ownRulesEnabled ? (config.rulesBaseUrl || (rulesOrigin ? `${rulesOrigin}/rules` : '')) : '';
  if (!cachedEdgeKeyEntry || cachedEdgeKeyEntry.config !== config
    || cachedEdgeKeyEntry.email !== email || cachedEdgeKeyEntry.password !== password
    || cachedEdgeKeyEntry.extraNodes !== extraNodes || cachedEdgeKeyEntry.extraRules !== extraRules
    || cachedEdgeKeyEntry.effectiveBase !== effectiveBase || cachedEdgeKeyEntry.rulesDigest !== rulesDigest) {
    const fingerprint = createHash('sha256')
      // Invalidate entries generated before provider HTTP URLs were preserved.
      .update(ENGINE).update('\0provider-scheme-v1')
      .update('\0').update(config.token)
      .update('\0').update(config.api)
      .update('\0').update(email)
      .update('\0').update(password)
      .update('\0').update(config.hosts.join(','))
      .update('\0').update(config.ports.join(','))
      .update('\0').update(config.ua)
      .update('\0').update(String(config.cacheTtl))
      .update('\0').update(extraNodes)
      .update('\0').update(extraRules)
      .update('\0').update(String(config.ownRulesEnabled))
      .update('\0').update(config.ownRulesProxyPolicy)
      .update('\0').update(effectiveBase)
      .update('\0').update(rulesDigest)
      .digest('hex');
    cachedEdgeKeyEntry = {
      config, email, password, extraNodes, extraRules, effectiveBase, rulesDigest,
      url: 'https://cache.own-trans.internal/v1/subscription/' + fingerprint,
    };
  }
  return new Request(cachedEdgeKeyEntry.url, { method: 'GET' });
}

export function subscriptionUrl(value, config, onTarget = () => {}, onRejectedHost = () => {}) {
  // Fixed reason codes only: never include the upstream value, host, port or token.
  if (value === undefined || value === null || value === '') fail('invalid_subscription_url_missing');
  if (typeof value !== 'string') fail('invalid_subscription_url_invalid_type');
  if (/[\x00-\x1f\x7f]/.test(value)) fail('invalid_subscription_url_control_character');
  if (value.includes(' ')) fail('invalid_subscription_url_whitespace');
  if (value.includes('\\')) fail('invalid_subscription_url_backslash');
  let url;
  try { url = new URL(value, config.api + '/'); } catch { fail('invalid_subscription_url_parse_failed'); }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') fail('invalid_subscription_url_scheme_not_supported');
  if (url.username || url.password) fail('invalid_subscription_url_credentials_not_allowed');
  if (url.hash) fail('invalid_subscription_url_fragment_not_allowed');
  if ((!publicHostname(url.hostname) && !publicIPv4(url.hostname)) || /(?:^|\.)(?:home\.arpa|onion)$/i.test(url.hostname)) {
    const hostname = url.hostname.toLowerCase();
    const ip = isNormalizedIpLiteral(hostname);
    const reserved = /(?:^|\.)(?:localhost|local|internal|invalid|test|home\.arpa|onion)\.?$/i.test(hostname);
    onRejectedHost({ reason: ip ? 'ip_literal' : reserved ? 'local_or_reserved_suffix' : 'hostname_syntax',
      ...(/^[a-z0-9_.:\[\]-]{1,253}$/.test(hostname) ? { hostname } : {}) });
    fail('invalid_subscription_url_host_not_public');
  }
  if (config.hosts.length && !config.hosts.includes(url.hostname.toLowerCase())) fail('subscription_host_not_allowlisted');
  // Only expose validated download target fields, never arbitrary upstream strings.
  onTarget({ scheme: url.protocol.slice(0, -1), hostname: url.hostname.toLowerCase(),
    port: Number(url.port || (url.protocol === 'https:' ? 443 : 80)) });
  // Preserve the provider's protocol and explicit port: an HTTP endpoint need
  // not offer the same service over TLS. Account API calls remain HTTPS-only;
  // downloads never receive account authorization/cookies or follow redirects.
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
  if (config.ports.length && !config.ports.includes(port)) fail('invalid_subscription_url_port_not_supported');
  return url.href;
}

export async function generate(env, config, fetcher = fetch, mode = 'full', runtimeOptions = {}) {
  text(env.PROVIDER_EMAIL); text(env.PROVIDER_PASSWORD);
  const rulesManifest = runtimeOptions.rulesManifest ?? generatedRules;
  const rulesOrigin = runtimeOptions.rulesOrigin ?? '';
  const ownRulesOptions = config.ownRulesEnabled ? {
    enabled: true,
    manifest: rulesManifest,
    baseUrl: config.rulesBaseUrl || (rulesOrigin ? `${rulesOrigin}/rules` : ''),
    proxyPolicy: config.ownRulesProxyPolicy,
  } : null;
  const stages = {}, timings = {}, upstreamBytes = {}, completed = [];
  let activeStage = 'login', inputBytes = 0, outputBytes = 0, subscribeAttempts = 0;
  let report, subscriptionTarget, parsePath, rejectedHost;
  const completeOnce = stage => { if (!completed.includes(stage)) completed.push(stage); };
  const snapshot = () => ({ engine: ENGINE, mode, active_stage: activeStage,
    completed_stages: [...completed], stages: { ...stages }, timings: { ...timings },
    upstream_bytes: { ...upstreamBytes }, input_bytes: inputBytes, output_bytes: outputBytes,
    ...(subscribeAttempts ? { subscription_info_attempts: subscribeAttempts } : {}),
    ...(report ? { report } : {}),
    ...(rejectedHost ? { rejected_subscription_host: { ...rejectedHost } } : {}),
    ...(parsePath ? { yaml_parse_path: parsePath } : {}),
    ...(subscriptionTarget ? { subscription_target: { ...subscriptionTarget } } : {}),
    timing_note: 'wall-clock durations, NOT Cloudflare billed CPU time; compute timings may be zero in Workers' });
  async function read(stage, url, { auth, body, subscription = false } = {}) {
    activeStage = stage;
    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.timeout * 1000);
    try {
      const headers = {
        'User-Agent': subscription ? 'Clash.Meta' : config.ua,
        Accept: subscription ? 'application/yaml, text/plain' : 'application/json',
      };
      if (auth !== undefined) {
        if (subscription || typeof auth !== 'string' || !auth || auth.length > 16384 || !/^[\x20-\x7e]+$/.test(auth)) fail('invalid_upstream_authorization');
        headers.Authorization = auth;
      }
      if (body) headers['Content-Type'] = 'application/json';
      const response = await fetcher(url, { method: body ? 'POST' : 'GET', headers,
        body: body ? JSON.stringify(body) : undefined,
        redirect: 'manual', credentials: 'omit', signal: controller.signal });
      timings[stage + '_headers_wall_ms'] = (timings[stage + '_headers_wall_ms'] ?? 0) + (performance.now() - start);
      stages[stage] = response.status;
      if (response.status < 200 || response.status >= 300) {
        await response.body?.cancel();
        fail(`upstream_http_${response.status}`);
      }
      const bodyStart = performance.now();
      const decoded = await readBoundedText(response, subscription ? 512 * 1024 : 2 * 1024 * 1024);
      const raw = decoded.text;
      timings[stage + '_body_wall_ms'] = (timings[stage + '_body_wall_ms'] ?? 0) + (performance.now() - bodyStart);
      upstreamBytes[stage] = (upstreamBytes[stage] ?? 0) + decoded.bytes;
      if (subscription) { completeOnce(stage); return raw; }
      const jsonStart = performance.now();
      let value;
      try { value = JSON.parse(raw); } catch { fail('upstream_invalid_json'); }
      if (!object(value) || value.success === false || value.status === false) fail('upstream_rejected_request');
      timings[stage + '_json_wall_ms'] = (timings[stage + '_json_wall_ms'] ?? 0) + (performance.now() - jsonStart);
      completeOnce(stage);
      return value.data;
    } catch (error) {
      if (error instanceof SafeError) fail(`${error.message}_stage_${stage}`);
      fail(`${controller.signal.aborted ? 'upstream_timeout' : 'upstream_network_or_tls_error'}_stage_${stage}`);
    } finally { clearTimeout(timer); timings[stage + '_wall_ms'] = (timings[stage + '_wall_ms'] ?? 0) + (performance.now() - start); }
  }
  try {
    // 发起上游登录前先校验并缓存 EXTRA_NODES_YAML 与 EXTRA_RULES_YAML，配置有误时 0 网络请求快速失败
    activeStage = 'extra_config';
    const extraNodesSpec = compileExtraNodes(env.EXTRA_NODES_YAML);
    const extraRulesSpec = compileExtraRules(env.EXTRA_RULES_YAML);

    const login = await read('login', config.api + '/api/v1/passport/auth/login', {
      body: { email: env.PROVIDER_EMAIL, password: env.PROVIDER_PASSWORD },
    });
    if (!object(login) || typeof login.auth_data !== 'string') fail('login_missing_authorization');
    subscribeAttempts = 1;
    let info = await read('subscription_info', config.api + '/api/v1/user/getSubscribe', { auth: login.auth_data });
    const nodes = await read('node_list', config.api + '/api/v1/user/server/fetch', { auth: login.auth_data });
    if (!object(info)) fail('invalid_subscription_info');

    // Rotating upstream subscribe pools occasionally return a bare IP / custom port
    // (e.g. http://IP:3690) that Cloudflare Workers blocks locally with HTTP 403.
    // On download 403, re-poll getSubscribe reusing the same auth_data (no extra
    // login or node_list fetch, and never re-requesting an already-403 URL).
    const failedDownloadUrls = new Set();
    let raw;
    while (true) {
      activeStage = 'subscription_url_validation';
      subscriptionTarget = undefined;
      const downloadUrl = subscriptionUrl(info.subscribe_url, config, target => { subscriptionTarget = target; },
        rejected => { rejectedHost = rejected; });
      completeOnce('subscription_url_validation');

      if (!failedDownloadUrls.has(downloadUrl)) {
        try {
          raw = await read('subscription_download', downloadUrl, { subscription: true });
          break;
        } catch (error) {
          if (!(error instanceof SafeError)
            || error.message !== 'upstream_http_403_stage_subscription_download'
            || subscribeAttempts >= MAX_SUBSCRIBE_ATTEMPTS) {
            throw error;
          }
          failedDownloadUrls.add(downloadUrl);
        }
      } else if (subscribeAttempts >= MAX_SUBSCRIBE_ATTEMPTS) {
        activeStage = 'subscription_download';
        fail('upstream_http_403_stage_subscription_download');
      }

      subscribeAttempts++;
      info = await read('subscription_info', config.api + '/api/v1/user/getSubscribe', { auth: login.auth_data });
      if (!object(info)) fail('invalid_subscription_info');
    }
    inputBytes = upstreamBytes.subscription_download;
    if (mode === 'download') return { diagnostics: snapshot() };
    activeStage = 'yaml_parse';
    let start = performance.now();
    const official = parseYaml(raw, path => { parsePath = path; });
    timings.yaml_parse_wall_ms = performance.now() - start;
    completed.push('yaml_parse');
    if (mode === 'parse') return { diagnostics: snapshot() };
    activeStage = 'node_merge';
    start = performance.now();
    const built = buildComplete(info.uuid, nodes, official);
    const full = built.config;
    const extraCounts = applyExtras(full, extraNodesSpec, extraRulesSpec, ownRulesOptions);
    const hasExtraCounts = extraCounts.extra_nodes || extraCounts.extra_rules
      || extraCounts.extra_rule_providers || extraCounts.own_rule_providers;
    report = {
      ...built.report,
      total: full.proxies.length,
      ...(hasExtraCounts ? {
        extra_nodes: extraCounts.extra_nodes,
        extra_rules: extraCounts.extra_rules,
        ...(extraCounts.extra_rule_providers ? { extra_rule_providers: extraCounts.extra_rule_providers } : {}),
        ...(extraCounts.own_rule_providers ? { own_rule_providers: extraCounts.own_rule_providers } : {}),
      } : {}),
    };
    timings.node_merge_wall_ms = performance.now() - start;
    completeOnce('node_merge');
    if (mode === 'merge') return { diagnostics: snapshot() };
    activeStage = 'yaml_serialize';
    start = performance.now();
    const yaml = serialize(full);
    const yamlBytes = encodeUtf8(yaml);
    timings.yaml_serialize_wall_ms = performance.now() - start;
    outputBytes = yamlBytes.byteLength;
    completed.push('yaml_serialize');
    return { yaml, yamlBytes, diagnostics: snapshot() };
  } catch (error) {
    // Only explicitly safe failures receive bounded, metadata-only diagnostics.
    if (error instanceof SafeError) error.diagnostics = snapshot();
    throw error;
  }
}

export function createWorker(fetcher = fetch, cacheOverride, rulesManifestOverride) {
  return {
    async fetch(request, env, ctx) {
      const url = new URL(request.url);
      const asset = diagnosticAsset(url.pathname, request.method);
      if (asset) return asset;
      if (url.pathname === '/healthz' && request.method === 'GET') return json({ status: 'ok', experimental: true });
      if (url.pathname !== '/probe' && url.pathname !== '/subscription.yaml') return json({ error: 'not_found' }, 404);
      if ((url.pathname === '/probe' && request.method !== 'POST') || (url.pathname === '/subscription.yaml' && request.method !== 'GET')) return json({ error: 'method_not_allowed' }, 405);
      try {
        const config = settings(env);
        const isSubscription = url.pathname === '/subscription.yaml';
        if (!authorized(request, config, isSubscription, url)) return json({ error: 'unauthorized' }, 401);
        const modes = url.searchParams.getAll('mode');
        if (!isSubscription && (modes.length > 1 || (modes.length && !['download', 'parse', 'merge', 'full'].includes(modes[0])))) {
          return json({ error: 'invalid_diagnostic_mode' }, 400);
        }

        const rulesManifest = rulesManifestOverride ?? generatedRules;
        const rulesDigest = config.ownRulesEnabled ? String(rulesManifest?.digest ?? '') : '';

        // Optional short-lived PoP edge cache (opt-in via CACHE_TTL_SECONDS > 0).
        // Checked strictly AFTER token authentication; /probe always runs live.
        const edgeCache = cacheOverride !== undefined ? cacheOverride : (globalThis.caches?.default ?? null);
        let cacheReq = null;
        if (isSubscription && config.cacheTtl > 0 && edgeCache) {
          cacheReq = buildEdgeCacheRequest(env, config, url.origin, rulesDigest);
          try {
            const hit = await edgeCache.match(cacheReq);
            if (hit) {
              return new Response(hit.body, {
                headers: {
                  ...SECURITY,
                  'Content-Type': 'application/yaml; charset=utf-8',
                  'Content-Disposition': 'inline; filename="subscription.yaml"',
                  'X-Subscription-Source': 'edge-cache',
                  'X-Experiment-Engine': ENGINE,
                  ...(hit.headers.get('X-Experiment-Added-Nodes')
                    ? { 'X-Experiment-Added-Nodes': hit.headers.get('X-Experiment-Added-Nodes') } : {}),
                },
              });
            }
          } catch { /* cache errors fall back transparently to live generation */ }
        }

        const result = await generate(
          env,
          config,
          fetcher,
          isSubscription ? 'full' : (modes[0] ?? 'full'),
          { rulesOrigin: url.origin, rulesManifest },
        );
        if (!isSubscription) return json({ ok: true, ...result.diagnostics });

        const addedHeader = String(result.diagnostics.report.added);
        if (cacheReq && edgeCache) {
          const cacheable = new Response(result.yamlBytes, {
            headers: {
              'Content-Type': 'application/yaml; charset=utf-8',
              'Cache-Control': `public, max-age=${config.cacheTtl}`,
              'X-Experiment-Added-Nodes': addedHeader,
            },
          });
          const putTask = edgeCache.put(cacheReq, cacheable).catch(() => {});
          if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(putTask);
          else await putTask;
        }

        return new Response(result.yamlBytes, {
          headers: {
            ...SECURITY,
            'Content-Type': 'application/yaml; charset=utf-8',
            'Content-Disposition': 'inline; filename="subscription.yaml"',
            'X-Subscription-Source': 'live',
            'X-Experiment-Engine': ENGINE,
            'X-Experiment-Added-Nodes': addedHeader,
          },
        });
      } catch (error) {
        // Never log exception messages, URLs, headers, credentials or YAML.
        return json({ error: error instanceof SafeError ? error.message : 'internal_error',
          ...(url.pathname === '/probe' && error instanceof SafeError && error.diagnostics ? { diagnostics: error.diagnostics } : {}) }, 503);
      }
    },
  };
}
export default createWorker();
