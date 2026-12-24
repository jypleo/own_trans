# 统一规则库（OpenClash / Mihomo）

本目录是所有路由器 OpenClash 与 `own_trans` Cloudflare Worker 共享的**唯一规则源（Single Source of Truth）**。请勿在此目录存放家庭/公司内网地址、私网域名或任何敏感信息。

## 1. 规则文件格式

每个 `*.yaml` 都是无策略名的标准 Mihomo `classical` 格式 `rule-provider`（仅包含顶层 `payload` 字符串数组），因此可直接被不同策略组命名的路由器复用：

| 文件 | 托管地址 | `own_trans` 默认策略映射 |
| --- | --- | --- |
| `reject.yaml` | `https://你的Worker域名/rules/reject.yaml` | `own-reject` → `REJECT` |
| `direct.yaml` | `https://你的Worker域名/rules/direct.yaml` | `own-direct` → `DIRECT` |
| `proxy.yaml` | `https://你的Worker域名/rules/proxy.yaml` | `own-proxy` → `🚀 节点选择`（可通过 `OWN_RULES_PROXY_POLICY` 自定义） |

你也可以按需新增其他 `*.yaml`（例如 `media.yaml`、`ai.yaml`）：构建脚本会自动校验并发布到 `/rules/<文件名>`，同时写入 `/rules/manifest.json`，供其他路由器或 `EXTRA_RULES_YAML` 的 `rule-providers:` 引用。

### 校验规则

运行 `cd experiments/cloudflare-js && npm run build:rules`（`npm test`、`npm run smoke` 和 CI 都会自动执行）会严格检查：

- 仅允许顶层键 `payload`，且为无控制字符的字符串数组。
- **不带策略名**：例如写 `DOMAIN-SUFFIX,example.com` 或 `IP-CIDR,203.0.113.0/24,no-resolve`；误写 `DOMAIN-SUFFIX,example.com,DIRECT` 会被拦截报错。
- 禁止 `MATCH`、`RULE-SET`；CIDR 类型会验证 IPv4/IPv6 格式。
- 自动去重并生成规范化静态文件与校验摘要 `manifest.json`。

## 2. 其他机场订阅的 OpenClash 路由器怎么用

只需在对应路由器的 OpenClash **「配置覆写」** 里一次性添加以下片段（把 `你的Worker域名` 和策略组名 `PROXY` 换成该路由器实际的值）：

```yaml
rule-providers:
  own-reject:
    type: http
    behavior: classical
    format: yaml
    url: https://你的Worker域名/rules/reject.yaml
    path: ./rule_provider/own-reject.yaml
    interval: 86400
  own-direct:
    type: http
    behavior: classical
    format: yaml
    url: https://你的Worker域名/rules/direct.yaml
    path: ./rule_provider/own-direct.yaml
    interval: 86400
  own-proxy:
    type: http
    behavior: classical
    format: yaml
    url: https://你的Worker域名/rules/proxy.yaml
    path: ./rule_provider/own-proxy.yaml
    interval: 86400

rules:
  - RULE-SET,own-reject,REJECT
  - RULE-SET,own-direct,DIRECT
  - RULE-SET,own-proxy,PROXY
```

以后只需要修改本目录的 YAML 并 `git push`（配合 Cloudflare 自动部署），所有路由器会在 `interval` 周期内自动拉取最新规则，不再需要逐台修改覆写。

## 3. 使用 `own_trans` Cloudflare Worker 订阅的路由器

在 Cloudflare Worker 的环境变量（或 `experiments/cloudflare-js/wrangler.jsonc`）中设置：

- `OWN_RULES_ENABLED`: `"true"`
- `OWN_RULES_PROXY_POLICY`: 可选，默认 `"🚀 节点选择"`
- `RULES_BASE_URL`: 可选，默认自动使用当前 Worker 的 `https://你的Worker域名/rules`

开启后，`own_trans` 下发的订阅会自动注入非空的 `own-reject`、`own-direct`、`own-proxy` 规则集及前置 `RULE-SET` 规则（按 `reject` → `direct` → `proxy` 顺序），新路由器直接导入订阅即可，连一次性覆写都不用配。

如果还需要额外挂接自定义规则集（如上面新增的 `media.yaml` 或第三方规则集），可以在 `EXTRA_RULES_YAML` Secret 中使用 `rule-providers:` 字段直接合并。
