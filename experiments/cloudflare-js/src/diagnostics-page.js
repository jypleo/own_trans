// Static, credential-free shell. All actual diagnostics require a Bearer token.
const BASE_HEADERS = {
  'Cache-Control': 'no-store, private',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

const PAGE = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>订阅诊断 · 实验版</title><link rel="stylesheet" href="/diagnostics.css"><script src="/diagnostics.js" defer></script></head>
<body><main>
<header><span class="badge">OWN TRANS / 实验诊断</span><h1>让每一次请求，都有迹可循。</h1><p>检查实时获取链路，定位失败阶段，对照性能变化。</p></header>
<section class="notice"><strong>这里显示的是请求耗时，不是 CPU 时间。</strong><p>网络等待包含在耗时里。Workers 计算阶段可能显示 0 ms，并不代表零 CPU。实际 CPU 请查看 Cloudflare 指标或生产 CPU Profiler。</p></section>
<section><h2>01 / 授权与测试</h2>
<label for="token">订阅访问 Token</label><input id="token" type="password" autocomplete="off" spellcheck="false" placeholder="填写 SUBSCRIPTION_TOKEN，不是账号密码">
<p class="hint">仅保留在本页内存中，刷新即清除。不读取网址中的 Token，不使用浏览器持久存储。请勿在不可信设备上输入。</p>
<label for="mode">测试范围（每次均实时获取）</label><select id="mode"><option value="full">完整流程：登录 → 下载 → 解析 → 补全 → 输出</option><option value="download">对照 A：仅获取和下载，不解析 YAML</option><option value="parse">对照 B：获取、下载与 YAML 解析</option><option value="merge">对照 C：获取、解析与节点补全，不输出 YAML</option></select>
<div class="actions"><button id="run" class="primary" type="button">运行一次</button><button id="batch" type="button">串行测试 3 次</button><button id="health" type="button">健康检查</button><button id="stop" type="button" disabled>停止等待</button></div>
<p class="hint">批量测试间隔 30 秒，每次重新登录上游；没有自动重试。停止只取消浏览器等待，不保证服务器立刻停止处理。</p>
<p id="status" role="status" aria-live="polite">等待开始 · 不会自动发起测试</p></section>
<section><div class="section-head"><h2>02 / 脱敏结果</h2><button id="copy" type="button" disabled>复制诊断报告</button></div>
<div class="table-wrap"><table><thead><tr><th>时间</th><th>范围</th><th>HTTP</th><th>浏览器总耗时</th><th>结果 / 失败阶段</th></tr></thead><tbody id="results"></tbody></table></div>
<pre id="report" tabindex="0">暂无报告</pre><p class="hint">最多保留最近 30 条。仅增加下载域名、协议和端口诊断；不展示或复制密码、Token、完整订阅地址、节点名称及连接参数。上游返回的原始正文不会出现在报告里。</p></section>
<section><h2>如何定位 CPU？</h2><ol><li>先运行一次完整流程，检查错误码、输入大小和阶段耗时。</li><li>分别选择对照 A / B / C，在不同时段手动测试；记录测试时间，到 Cloudflare 筛选同一部署版本及对应时段。</li><li>纯计算阶段耗时可能为 0，不要相减后当作 CPU。需要函数级 CPU 定位时，在 Cloudflare 启动生产 CPU Profiler，再在本页运行一次完整流程。</li><li>分阶段测试每次都是独立实时响应，数据大小、网络和冷启动可能变化；结果只作线索，不是严格 CPU 基准。</li></ol></section>
<footer>实时获取 · 无缓存回退 · 不改变原订阅链接或 Docker 版</footer>
</main></body></html>`;

const CSS = `:root{color-scheme:light;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#172c36;background:#f2f6f5}*{box-sizing:border-box}body{margin:0}main{max-width:980px;margin:0 auto;padding:42px 22px}header{padding:12px 0 28px}h1{font-size:clamp(27px,4vw,40px);letter-spacing:-1px;margin:15px 0}header p,.hint,footer{color:#586b74}p{line-height:1.7}.badge{font-size:12px;font-weight:700;letter-spacing:2px;color:#167161}section{background:#fff;border:1px solid #dce5e2;border-radius:14px;padding:24px;margin-bottom:20px}.notice{background:#eaf4ef;border-left:4px solid #18836a}.notice p{margin-bottom:0}h2{font-size:17px;margin:0 0 22px}label{display:block;font-size:14px;font-weight:650;margin:18px 0 9px}input,select{width:100%;padding:13px;border:1px solid #b7c7c4;border-radius:8px;background:#fff;font:inherit;color:inherit}.hint{font-size:12px;margin:10px 0;line-height:1.7}.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}button{border:1px solid #bdcbc7;border-radius:8px;padding:10px 15px;background:#fff;color:#24493f;font:inherit;font-size:13px;cursor:pointer}button.primary{background:#176d58;color:white;border-color:#176d58}button:disabled{opacity:.45;cursor:not-allowed}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #79b9a5;outline-offset:2px}#status{font-size:14px;padding-top:8px;margin-bottom:0}.section-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}.section-head h2{margin:0}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:12px;text-align:left}th,td{border-bottom:1px solid #e5ece9;padding:12px 9px;vertical-align:top;overflow-wrap:anywhere}th{color:#526860;font-weight:600;white-space:nowrap}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f8f7;padding:16px;border-radius:8px;font-size:12px;line-height:1.65;max-height:450px;overflow:auto}ol{padding-left:20px;font-size:14px;line-height:1.9}li{padding-bottom:8px}footer{text-align:center;font-size:12px;padding:12px}@media(max-width:600px){main{padding:24px 14px}section{padding:18px}.section-head{align-items:flex-start}button{padding:10px 12px}}`;

// Keep browser code as literal text so bundler name helpers cannot leak into it.
// The exact shipped source also runs in isolated DOM tests.
export const CLIENT_JS = String.raw`(function diagnosticClient() {
  'use strict';
  const $ = id => document.getElementById(id);
  const rows = [];
  const labels = { full: '完整流程', download: '仅获取下载', parse: '含 YAML 解析', merge: '含节点补全', health: '健康检查' };
  const errors = {
    invalid_subscription_url_missing: '上游未返回订阅地址',
    invalid_subscription_url_invalid_type: '上游订阅地址类型错误',
    invalid_subscription_url_control_character: '订阅地址含控制字符',
    invalid_subscription_url_whitespace: '订阅地址含空格',
    invalid_subscription_url_backslash: '订阅地址含反斜杠',
    invalid_subscription_url_parse_failed: '订阅地址无法解析',
    invalid_subscription_url_port_not_supported: '订阅地址端口不受支持',
    invalid_subscription_url_host_not_public: '下载地址不是允许的公网域名格式',
    subscription_host_not_allowlisted: '下载域名不在允许列表',
    extra_node_name_conflict: '自定义节点与现有节点或策略组重名',
    extra_match_would_shadow_official_rules: '自定义规则不允许添加 MATCH',
    target_select_group_not_found: '未找到自定义节点指定的目标 select 策略组',
    invalid_extra_rule_or_unknown_policy: '自定义规则格式错误或引用了不存在的策略组/节点',
    unauthorized: 'Token 不正确或未提供',
  };
  let controller = null;
  const status = value => { $('status').textContent = value; };
  const n = value => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
  const stages = ['extra_config', 'login', 'subscription_info', 'node_list', 'subscription_url_validation', 'subscription_download', 'yaml_parse', 'node_merge', 'yaml_serialize'];
  const reportKeys = ['api_nodes', 'official_nodes', 'added', 'extra_nodes', 'extra_rules', 'total', 'credential_matches', 'ss2022_derived'];
  function safeDetails(value) {
    if (!value || typeof value !== 'object') return undefined;
    const out = { timing_note: '墙钟耗时，不是 Cloudflare CPU 时间；计算阶段可能显示 0 ms。' };
    if (['event-yaml-v5-passthrough', 'event-yaml-v4-scan'].includes(value.engine)) out.engine = value.engine;
    if (['trailing-rules', 'strict'].includes(value.yaml_parse_path)) out.yaml_parse_path = value.yaml_parse_path;
    if (stages.includes(value.active_stage)) out.active_stage = value.active_stage;
    out.completed_stages = Array.isArray(value.completed_stages) ? value.completed_stages.filter(s => stages.includes(s)).slice(0, 9) : [];
    for (const key of ['input_bytes', 'output_bytes', 'subscription_info_attempts']) {
      if (n(value[key]) !== undefined) out[key] = value[key];
    }
    out.stages = {}; out.timings = {}; out.upstream_bytes = {};
    for (const stage of stages) {
      if (n(value.stages?.[stage]) !== undefined) out.stages[stage] = value.stages[stage];
      if (n(value.upstream_bytes?.[stage]) !== undefined) out.upstream_bytes[stage] = value.upstream_bytes[stage];
      for (const suffix of ['_wall_ms', '_headers_wall_ms', '_body_wall_ms', '_json_wall_ms']) {
        const key = stage + suffix;
        if (n(value.timings?.[key]) !== undefined) out.timings[key] = Math.round(value.timings[key] * 100) / 100;
      }
    }
    const rejected = value.rejected_subscription_host;
    if (rejected && ['ip_literal', 'local_or_reserved_suffix', 'hostname_syntax'].includes(rejected.reason)) {
      out.rejected_subscription_host = { reason: rejected.reason };
      if (typeof rejected.hostname === 'string' && /^[a-z0-9_.:\[\]-]{1,253}$/.test(rejected.hostname)) {
        out.rejected_subscription_host.hostname = rejected.hostname;
      }
    }
    const target = value.subscription_target;
    if (target && ['http', 'https'].includes(target.scheme)
      && typeof target.hostname === 'string' && target.hostname.length <= 253
      && /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(target.hostname)
      && Number.isInteger(target.port) && target.port >= 1 && target.port <= 65535) {
      out.subscription_target = { scheme: target.scheme, hostname: target.hostname, port: target.port };
    }
    if (value.report && typeof value.report === 'object') {
      out.report = {};
      for (const key of reportKeys) if (n(value.report[key]) !== undefined) out.report[key] = value.report[key];
    }
    return out;
  }
  function safeError(value) {
    return typeof value === 'string' && /^(?:invalid_[a-z_]+|upstream_[a-z0-9_]+|subscription_host_not_allowlisted|unauthorized|internal_error|login_missing_authorization|yaml_[a-z_]+|unsupported_[a-z_]+|duplicate_node_name|account_credential_mismatch|no_account_credential_evidence|missing_[a-z_]+|unknown_[a-z_]+|cyclic_group_reference|empty_group|node_or_group_name_conflict|experiment_[a-z_]+|extra_[a-z0-9_]+|vless_[a-z_]+|hysteria2_[a-z_]+|conflicting_[a-z_]+|tls_options_without_tls|reality_[a-z_]+|unused_[a-z_]+|expected_nonempty_strings|unbalanced_extra_rule|existing_group_only_accepts_members|new_group_requires_type|target_select_group_not_found)$/.test(value) && value.length <= 160
      ? value : 'unrecognized_error';
  }
  function render() {
    $('results').replaceChildren();
    for (const row of rows) {
      const tr = document.createElement('tr');
      const detail = row.ok ? '成功' : ((errors[row.error] || row.error) + (row.diagnostics?.active_stage ? ' / ' + row.diagnostics.active_stage : ''));
      for (const value of [row.at, labels[row.mode], row.http_status ?? '—', row.browser_wall_ms + ' ms', detail]) {
        const td = document.createElement('td'); td.textContent = String(value); tr.append(td);
      }
      $('results').append(tr);
    }
    $('report').textContent = JSON.stringify({ warning: '耗时不是 CPU；报告不含授权或配置。', results: rows }, null, 2);
    $('copy').disabled = !rows.length;
  }
  function busy(value) {
    for (const id of ['run', 'batch', 'health', 'token', 'mode']) $(id).disabled = value;
    $('stop').disabled = !value;
  }
  function wait(ms, signal) {
    return new Promise((resolve, reject) => {
      const cancel = () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); };
      const timer = setTimeout(() => { signal.removeEventListener('abort', cancel); resolve(); }, ms);
      signal.addEventListener('abort', cancel, { once: true });
      if (signal.aborted) cancel();
    });
  }
  async function one(mode, token, signal) {
    const at = new Date().toISOString(), started = performance.now();
    let timeout = false;
    const requestController = new AbortController();
    const abort = () => requestController.abort();
    signal.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(() => { timeout = true; requestController.abort(); }, 750000);
    let result;
    try {
      const response = await fetch(mode === 'health' ? '/healthz' : '/probe?mode=' + mode, {
        method: mode === 'health' ? 'GET' : 'POST',
        headers: mode === 'health' ? {} : { Authorization: 'Bearer ' + token },
        cache: 'no-store', credentials: 'omit', redirect: 'error', signal: requestController.signal,
      });
      // Never display or copy a gateway HTML page, raw response or exception message.
      const type = response.headers.get('Content-Type') || '';
      let data = {};
      if (type.includes('application/json')) { try { data = await response.json(); } catch { /* fixed fallback below */ } }
      const ok = response.ok && (mode === 'health' ? data.status === 'ok' : data.ok === true);
      result = { ok, http_status: response.status,
        ...(ok ? {} : { error: safeError(data.error || 'unrecognized_error') }),
        ...(mode === 'health' ? {} : { diagnostics: safeDetails(ok ? data : data.diagnostics) }) };
    } catch {
      result = { ok: false, error: signal.aborted ? 'cancelled' : timeout ? 'browser_timeout' : 'network_or_gateway_error' };
    } finally {
      clearTimeout(timer); signal.removeEventListener('abort', abort);
    }
    rows.push({ at, mode, ...result, browser_wall_ms: Math.round(performance.now() - started) });
    if (rows.length > 30) rows.shift();
    render();
    return result.ok;
  }
  async function run(count, mode) {
    if (controller) return;
    const token = $('token').value;
    if (mode !== 'health' && !token) { status('请先填写订阅访问 Token。'); $('token').focus(); return; }
    controller = new AbortController(); const signal = controller.signal;
    busy(true);
    try {
      let successful = 0;
      for (let i = 0; i < count; i++) {
        if (signal.aborted) break;
        status('正在运行：' + labels[mode] + '（' + (i + 1) + '/' + count + '）…');
        const ok = await one(mode, token, signal);
        if (ok) successful++;
        // Failure stops the sequence: don't repeatedly log in to a failing upstream.
        if (!ok || signal.aborted) break;
        if (i + 1 < count) { status('本次完成，等待 30 秒后继续；可点击停止。'); await wait(30000, signal); }
      }
      status(signal.aborted ? '已停止浏览器等待，服务器可能仍在处理。' : '测试结束：成功 ' + successful + ' 次。详见下方报告。');
    } catch {
      status('已停止等待。已完成的报告仍保留在本页。');
    } finally { controller = null; busy(false); }
  }
  $('run').addEventListener('click', () => run(1, $('mode').value));
  $('batch').addEventListener('click', () => run(3, $('mode').value));
  $('health').addEventListener('click', () => run(1, 'health'));
  $('stop').addEventListener('click', () => controller?.abort());
  $('copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('report').textContent); status('已复制脱敏报告。'); }
    catch { status('剪贴板不可用，请手动选中下方报告复制。'); }
  });
  window.addEventListener('pagehide', () => { controller?.abort(); $('token').value = ''; });
  $('token').value = '';
})();`;

export function diagnosticAsset(path, method) {
  const assets = {
    '/diagnostics': [PAGE, 'text/html; charset=utf-8'],
    '/diagnostics.js': [CLIENT_JS, 'text/javascript; charset=utf-8'],
    '/diagnostics.css': [CSS, 'text/css; charset=utf-8'],
  };
  if (!Object.hasOwn(assets, path)) return null;
  if (method !== 'GET') return new Response(null, { status: 405, headers: { ...BASE_HEADERS, Allow: 'GET' } });
  const [body, type] = assets[path];
  return new Response(body, { headers: { ...BASE_HEADERS, 'Content-Type': type } });
}
