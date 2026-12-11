import { timingSafeEqual, createHash } from 'node:crypto';
import { SafeError, fail, object, text, publicHostname, parseYaml, buildComplete, serialize } from './core.js';

const SECURITY = {
  'Cache-Control': 'no-store, private',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { ...SECURITY, 'Content-Type': 'application/json; charset=utf-8' },
});

export function settings(env) {
  const token = env.SUBSCRIPTION_TOKEN;
  if (typeof token !== 'string' || token.length < 32 || !/^[\x21-\x7e]+$/.test(token)) fail('invalid_subscription_token');
  if (typeof env.PROVIDER_API_BASE !== 'string' || /[\x00-\x20\x7f\\]/.test(env.PROVIDER_API_BASE)) fail('invalid_api_base');
  let api;
  try { api = new URL(env.PROVIDER_API_BASE); } catch { fail('invalid_api_base'); }
  if (api.protocol !== 'https:' || api.username || api.password || api.port || api.pathname !== '/' || api.search || api.hash || !publicHostname(api.hostname)) fail('invalid_api_base');
  const hosts = (env.SUBSCRIPTION_ALLOWED_HOSTS ?? '').split(',').map(h => h.trim().toLowerCase()).filter(Boolean);
  if (!hosts.length || hosts.some(h => !publicHostname(h))) fail('invalid_subscription_allowed_hosts');
  const timeout = Number(env.UPSTREAM_TIMEOUT_SECONDS ?? 120);
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 180) fail('invalid_upstream_timeout');
  const ua = env.PROVIDER_USER_AGENT ?? 'own-trans-js-experiment/0.1';
  if (!ua || ua.length > 256 || !/^[\x20-\x7e]+$/.test(ua)) fail('invalid_provider_user_agent');
  return { token, api: api.origin, hosts, timeout, ua };
}

export function authorized(request, config, queryAllowed) {
  const url = new URL(request.url);
  const tokens = url.searchParams.getAll('token');
  const header = request.headers.get('Authorization');
  if (tokens.length > 1 || (tokens.length && (!queryAllowed || header))) return false;
  let candidate = tokens[0] ?? '';
  if (header) {
    if (!header.startsWith('Bearer ')) return false;
    candidate = header.slice(7);
  }
  if (!candidate || candidate.length > 4096) return false;
  const hash = value => createHash('sha256').update(value).digest();
  return timingSafeEqual(hash(candidate), hash(config.token));
}

export function subscriptionUrl(value, config) {
  if (typeof value !== 'string' || !value || /[\x00-\x20\x7f\\]/.test(value)) fail('invalid_subscription_url');
  let url;
  try { url = new URL(value, config.api + '/'); } catch { fail('invalid_subscription_url'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash || url.port) fail('invalid_subscription_url');
  if (!config.hosts.includes(url.hostname.toLowerCase())) fail('subscription_host_not_allowlisted');
  // Same-host upgrade, exactly as Docker: no plaintext request or redirects.
  url.protocol = 'https:';
  return url.href;
}

async function boundedBody(response, limit) {
  const size = response.headers.get('Content-Length');
  if (size && Number(size) > limit) { await response.body?.cancel(); fail('upstream_response_too_large'); }
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = []; let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) { await reader.cancel(); fail('upstream_response_too_large'); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { combined.set(chunk, offset); offset += chunk.byteLength; }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(combined); }
  catch { fail('upstream_invalid_encoding'); }
}

export async function generate(env, config, fetcher = fetch) {
  text(env.PROVIDER_EMAIL); text(env.PROVIDER_PASSWORD);
  const stages = {}, timings = {};
  async function read(stage, url, { auth, body, subscription = false } = {}) {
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
      stages[stage] = response.status;
      if (response.status < 200 || response.status >= 300) {
        await response.body?.cancel();
        fail(`upstream_http_${response.status}`);
      }
      const raw = await boundedBody(response, subscription ? 512 * 1024 : 2 * 1024 * 1024);
      if (subscription) return raw;
      let value;
      try { value = JSON.parse(raw); } catch { fail('upstream_invalid_json'); }
      if (!object(value) || value.success === false || value.status === false) fail('upstream_rejected_request');
      return value.data;
    } catch (error) {
      if (error instanceof SafeError) fail(`${error.message}_stage_${stage}`);
      fail(`${controller.signal.aborted ? 'upstream_timeout' : 'upstream_network_or_tls_error'}_stage_${stage}`);
    } finally { clearTimeout(timer); timings[stage + '_wall_ms'] = performance.now() - start; }
  }
  const login = await read('login', config.api + '/api/v1/passport/auth/login', {
    body: { email: env.PROVIDER_EMAIL, password: env.PROVIDER_PASSWORD },
  });
  if (!object(login) || typeof login.auth_data !== 'string') fail('login_missing_authorization');
  const info = await read('subscription_info', config.api + '/api/v1/user/getSubscribe', { auth: login.auth_data });
  const nodes = await read('node_list', config.api + '/api/v1/user/server/fetch', { auth: login.auth_data });
  if (!object(info)) fail('invalid_subscription_info');
  const raw = await read('subscription_download', subscriptionUrl(info.subscribe_url, config), { subscription: true });
  let start = performance.now();
  const official = parseYaml(raw);
  timings.yaml_parse_wall_ms = performance.now() - start;
  start = performance.now();
  const { config: full, report } = buildComplete(info.uuid, nodes, official);
  timings.node_merge_wall_ms = performance.now() - start;
  start = performance.now();
  const yaml = serialize(full);
  timings.yaml_serialize_wall_ms = performance.now() - start;
  return { yaml, diagnostics: { engine: 'event-yaml-v2', report, stages, timings, input_bytes: Buffer.byteLength(raw),
    output_bytes: Buffer.byteLength(yaml), timing_note: 'wall-clock durations, NOT Cloudflare billed CPU time' } };
}

export function createWorker(fetcher = fetch) {
  return {
    async fetch(request, env) {
      const url = new URL(request.url);
      if (url.pathname === '/healthz' && request.method === 'GET') return json({ status: 'ok', experimental: true });
      if (!['/probe', '/subscription.yaml'].includes(url.pathname)) return json({ error: 'not_found' }, 404);
      if ((url.pathname === '/probe' && request.method !== 'POST') || (url.pathname === '/subscription.yaml' && request.method !== 'GET')) return json({ error: 'method_not_allowed' }, 405);
      try {
        const config = settings(env);
        if (!authorized(request, config, url.pathname === '/subscription.yaml')) return json({ error: 'unauthorized' }, 401);
        // Every authorized invocation requests fresh upstream data; no KV, cron or stale fallback.
        const result = await generate(env, config, fetcher);
        if (url.pathname === '/probe') return json({ ok: true, ...result.diagnostics });
        return new Response(result.yaml, { headers: { ...SECURITY, 'Content-Type': 'application/yaml; charset=utf-8',
          'Content-Disposition': 'inline; filename="subscription.yaml"', 'X-Subscription-Source': 'live',
          'X-Experiment-Engine': 'event-yaml-v2', 'X-Experiment-Added-Nodes': String(result.diagnostics.report.added) } });
      } catch (error) {
        // Never log exception messages, URLs, headers, credentials or YAML.
        return json({ error: error instanceof SafeError ? error.message : 'internal_error' }, 503);
      }
    },
  };
}
export default createWorker();
