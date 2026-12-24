// 从仓库根目录 rules/ 校验并构建 Cloudflare Workers 静态规则资源与内置清单
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CORE_SCHEMA, dump } from 'js-yaml';
import { parseYamlStrict, SafeError } from '../src/core.js';
import { validateClassicalProviderRule } from '../src/extra.js';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const WORKER_ROOT = resolve(SCRIPT_DIR, '..');
const DEFAULT_RULES_DIR = resolve(WORKER_ROOT, '../../rules');
const PUBLIC_DIR = join(WORKER_ROOT, 'public');
const PUBLIC_RULES_DIR = join(PUBLIC_DIR, 'rules');
const GENERATED_MANIFEST_PATH = join(WORKER_ROOT, 'src/generated-rules.json');

const BUILTIN_POLICY_MAP = {
  reject: 'REJECT',
  direct: 'DIRECT',
  proxy: null,
};

function isSafeRuleFilename(name) {
  return /^[a-z0-9][a-z0-9_-]*\.yaml$/.test(name);
}

function sha256Short(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16);
}

// 校验并构建单个规则文件，返回规范化 YAML 与元信息
export function buildRuleFile(fileName, rawContent) {
  if (!isSafeRuleFilename(fileName)) {
    throw new SafeError(`invalid_rule_filename:${fileName}`);
  }
  const doc = parseYamlStrict(rawContent);
  for (const key of Object.keys(doc)) {
    if (key !== 'payload') {
      throw new SafeError(`unknown_rule_file_key:${fileName}:${key}`);
    }
  }
  const rawPayload = doc.payload ?? [];
  if (!Array.isArray(rawPayload)) {
    throw new SafeError(`invalid_rule_payload:${fileName}`);
  }
  const seen = new Set();
  const payload = [];
  for (let i = 0; i < rawPayload.length; i++) {
    const item = rawPayload[i];
    if (typeof item !== 'string' || !item.trim()) {
      throw new SafeError(`invalid_rule_item:${fileName}:${i + 1}`);
    }
    const rule = item.trim();
    try {
      validateClassicalProviderRule(rule);
    } catch (err) {
      const code = err instanceof SafeError ? err.message : 'invalid_rule';
      throw new SafeError(`rule_validation_failed:${fileName}:${i + 1}:${code}`);
    }
    if (!seen.has(rule)) {
      seen.add(rule);
      payload.push(rule);
    }
  }

  const baseName = fileName.slice(0, -5);
  const providerName = `own-${baseName}`;
  const yaml = payload.length
    ? dump({ payload }, { schema: CORE_SCHEMA, noRefs: true, lineWidth: -1 })
    : 'payload: []\n';
  const hash = sha256Short(yaml);
  return {
    meta: {
      name: providerName,
      file: fileName,
      behavior: 'classical',
      format: 'yaml',
      ...(Object.hasOwn(BUILTIN_POLICY_MAP, baseName)
        ? { defaultPolicy: BUILTIN_POLICY_MAP[baseName] }
        : {}),
      count: payload.length,
      hash,
    },
    yaml,
  };
}

export function buildAllRules(rulesDir = DEFAULT_RULES_DIR) {
  const files = existsSync(rulesDir)
    ? readdirSync(rulesDir).filter(name => name.endsWith('.yaml')).sort()
    : [];

  const built = [];
  for (const fileName of files) {
    const raw = readFileSync(join(rulesDir, fileName), 'utf8');
    built.push(buildRuleFile(fileName, raw));
  }

  const digestInput = built.map(item => `${item.meta.name}:${item.meta.hash}`).join('\n');
  const digest = sha256Short(digestInput);
  const manifest = {
    version: 1,
    digest,
    providers: built.map(item => item.meta),
  };

  rmSync(PUBLIC_RULES_DIR, { recursive: true, force: true });
  mkdirSync(PUBLIC_RULES_DIR, { recursive: true });

  for (const item of built) {
    writeFileSync(join(PUBLIC_RULES_DIR, item.meta.file), item.yaml, 'utf8');
  }
  writeFileSync(
    join(PUBLIC_RULES_DIR, 'manifest.json'),
    JSON.stringify(manifest, null, 2) + '\n',
    'utf8',
  );
  writeFileSync(
    join(PUBLIC_DIR, '_headers'),
    [
      '/rules/*.yaml',
      '  Content-Type: application/yaml; charset=utf-8',
      '  Cache-Control: public, max-age=300',
      '  Access-Control-Allow-Origin: *',
      '  X-Content-Type-Options: nosniff',
      '',
      '/rules/manifest.json',
      '  Content-Type: application/json; charset=utf-8',
      '  Cache-Control: public, max-age=300',
      '  Access-Control-Allow-Origin: *',
      '  X-Content-Type-Options: nosniff',
      '',
    ].join('\n'),
    'utf8',
  );
  writeFileSync(GENERATED_MANIFEST_PATH, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return manifest;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const manifest = buildAllRules();
  const summary = manifest.providers.map(p => `${p.name}(${p.count})`).join(', ') || 'none';
  console.log(`rules built OK: ${summary} [digest=${manifest.digest}]`);
}
