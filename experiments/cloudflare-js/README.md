# Cloudflare 纯 JS 实时实验（不替换 Docker）

目标只有一个：验证 **Cloudflare 出口 → 实时登录 → 官方订阅/API 节点补全 → 返回全量配置** 能否在免费 Workers 上运行。

- 实时访问上游生成完整配置（不用 GitHub Actions、不用 Cron、不用 KV），并**默认开启 180 秒 `caches.default` 短时边缘缓存**（可通过 `CACHE_TTL_SECONDS=0` 关闭）。
- `/subscription.yaml` 返回完整配置（缓存命中时响应头 `X-Subscription-Source: edge-cache`）；`POST /probe` 始终执行实时四阶段全过程（不走缓存），仅返回脱敏计数和分阶段耗时。
- 补全逻辑移植自 Python：AnyTLS、Trojan、AES SS2022（含父节点）、标准 TLS/Reality、同名节点账户凭据核对。未知缺失协议会明确失败，绝不静默少节点。
- 保留官方 DNS/规则/节点/其他设置；「漏网之鱼」「微软服务」「苹果服务」默认全球直连。
- 支持通过加密 Secrets `EXTRA_NODES_YAML` 与 `EXTRA_RULES_YAML` 配置自定义节点（`vless://`、`hysteria2://` 分享链接、原生 Mihomo `proxies` 字典及自定义策略组）与前置自定义规则，预编译结果在内存中缓存且保留官方数千条规则的零物化直通。
- **暂不包含后台管理页面、自动部署。** 官方订阅里已有的 VLESS/Hysteria2 等节点原样保留。
- 不访问或修改 NAS，也不修改 Docker 镜像入口。可以使用另一个 Worker 名称/域名并行测试。

## 1. 本地安装和离线验证

需要 Node.js **22.12+**。在仓库根目录执行：

```bash
cd experiments/cloudflare-js
npm ci
npm test
npm run smoke
npm run bench
```

`smoke` 会打包并启动本地 workerd/Miniflare，六组 Python 参考结果全部使用假账号和模拟上游，不访问真实供应商。`bench` 模拟 41 个 API 节点、30 个官方节点、不同规则量，输出本机 Node CPU 和墙钟时间；不是 Cloudflare 的 CPU 计费数据。

## 2. 部署独立实验 Worker

首次需在浏览器完成 Cloudflare 登录，不需要把 Cloudflare API Token 或账户密码发给任何人。

```bash
npx wrangler login
npm run deploy
```

默认名称 `own-trans-js-experiment`，部署命令会输出实际的 `workers.dev` 地址。需要更名时先编辑 `wrangler.jsonc` 的 `name`，不要覆盖其他已有 Worker。不开通付费套餐、不创建 KV/R2/Containers；若平台要求升级套餐，先停止操作并核对设置。

首次部署还没设置 Secrets，订阅接口返回 `503` 是预期行为。接着逐项设置 Secrets，命令会提示输入，**不要直接把真实值写进命令、仓库或 wrangler.jsonc**：

```bash
npx wrangler secret put PROVIDER_EMAIL
npx wrangler secret put PROVIDER_PASSWORD
npx wrangler secret put PROVIDER_API_BASE
npx wrangler secret put SUBSCRIPTION_TOKEN
npx wrangler secret put PROVIDER_USER_AGENT
```

| Secret | 填什么 |
| --- | --- |
| `PROVIDER_EMAIL` | 现有 Docker 的供应商登录邮箱 |
| `PROVIDER_PASSWORD` | 同一账号的密码 |
| `PROVIDER_API_BASE` | 同 Docker 的完整 HTTPS API origin，不带 `/api/v1/...` 路径 |
| `SUBSCRIPTION_ALLOWED_PORTS` | 可选严格模式：逗号分隔，如 `80,443,3690,8443`；不填或空白时不限制下载端口。按官方返回的协议检查有效端口（HTTP 默认 80，HTTPS 默认 443）；非 Worker 反代端口 |
| `SUBSCRIPTION_ALLOWED_HOSTS` | 可选严格模式：逗号分隔，不带协议、路径或端口；不填或空白时自动使用官方接口返回的公网域名格式地址 |
| `SUBSCRIPTION_TOKEN` | 建议另生成一个独立随机 Token，至少 32 位可打印 ASCII 字符；它不是登录授权或供应商订阅令牌 |
| `PROVIDER_USER_AGENT` | 使用 Docker 中已验证可用的值；若省略，默认实验标识可能被供应商拒绝 |
| `CACHE_TTL_SECONDS` | 短时边缘缓存有效期（`0`–`3600` 秒）：**默认开启，为 `180` 秒（3 分钟）**，利用 `caches.default` 缓存最终生成的 YAML（仅鉴权后读取，`/probe` 始终实时；设为 `0` 可关闭缓存） |
| `EXTRA_NODES_YAML` | 可选：自定义节点与策略组 YAML（与 Docker 版 `extra-nodes.yaml` 相同，额外支持 `proxies:` 原始 Mihomo 节点字典）；含节点密码/UUID，**请选 Secret 类型** |
| `EXTRA_RULES_YAML` | 可选：自定义前置规则 YAML（与 Docker 版 `extra-rules.yaml` 相同，按顺序前置到官方规则顶部并自动去重）；可设为 Secret 类型 |

可以在 Cloudflare 网页的 Worker → Settings → Variables and Secrets 页面设置，类型选 **Secret**，不是普通明文变量。

`UPSTREAM_TIMEOUT_SECONDS` 默认为 120 秒，可在 `wrangler.jsonc` 中调整（允许 1–180）。它是每个请求的总时限，覆盖响应正文读取，不是 CPU 配额。每次完整请求依次访问四个上游接口；失败不自动重试，避免实验期间反复登录触发供应商风控。

## 3. 先做诊断，再导入客户端

在终端设置自己的 Worker 地址，然后隐藏输入上一步生成的访问 Token：

```bash
BASE='https://你的实际Worker地址.workers.dev'
read -r -s TOKEN
printf '\n'
curl --fail-with-body --max-time 600 -X POST \
  -H "Authorization: Bearer $TOKEN" "$BASE/probe"
```

输入 Token 后回车。正常结果形状如下，**所有数字都只是示例，不是实际测试结论**：

```json
{
  "ok": true,
  "report": { "api_nodes": 41, "official_nodes": 30, "added": 11, "total": 41, "credential_matches": 30, "ss2022_derived": 0 },
  "stages": { "login": 200, "subscription_info": 200, "node_list": 200, "subscription_download": 200 },
  "timings": { "login_wall_ms": 100 },
  "input_bytes": 10000,
  "output_bytes": 12000,
  "timing_note": "wall-clock durations, NOT Cloudflare billed CPU time"
}
```

`/probe` 的成功结果不含密码、登录授权、订阅地址、节点名称或连接凭据，可以用于诊断；不要分享请求中的 Token。

成功后再单独实时下载一次：

```bash
umask 077
curl --fail-with-body --max-time 600 \
  -H "Authorization: Bearer $TOKEN" \
  "$BASE/subscription.yaml" -o own-trans-js.yaml
unset TOKEN
```

不要上传下载的文件。FlClash 可使用 `https://你的Worker地址/subscription.yaml?token=你的访问Token`；这个链接等同于密码。首次测试建议先下载本地文件验证，不立即替换 NAS 订阅。

## 4. 怎么判断免费方案可不可用

1. `/probe` 是否完成四阶段，API 节点是否被全部核对和补齐。上游可能拒绝 Cloudflare 出口，Node 离线测试不能证明真实网络可达。
2. Cloudflare 的 Worker Metrics 中查看 CPU 时间、错误和 `Exceeded CPU Time Limits` / 错误 `1102`。用实际账号配置做少量重复测试，不要高频刷新。
3. `/probe` 的 `*_wall_ms` 包括网络等待，**不是 CPU 时间**。Workers 运行时的时钟精度还可能使某些本地计算阶段显示为 `0`；不能据此声称低于 10ms。
4. 官方免费限制目前为每次 HTTP 请求 10ms CPU、每日 10 万次请求；等待网络不计 CPU。规则量较大时，JS YAML 解析/输出依然可能超限。实验不承诺任意配置都能免费稳定运行。
5. `npm run bench` 对相同 YAML 输入比较原版与优化版，并分别显示解析、补全、输出的本地阶段耗时。**不可外推为 Cloudflare 实测或免费可用证明**。

### 性能优化版（event-yaml-v2）

- 使用固定版本 `js-yaml` 的事件式构建，避免额外创建完整 YAML AST；原来的 `yaml` 仅保留为开发测试中的独立对照解析器。
- 大量规则字符串使用原生 JSON 转义，作为 YAML 双引号标量逐行输出；其余字段仍由 YAML 输出器处理。最终仍是 YAML，不是改为 JSON 订阅，不删除规则或改写规则内容。
- 保留重复键、非字符串键、锚点/别名、未知标签和多文档拒绝策略；新增最大集合嵌套深度 100，显式非 Core 标签（例如 `!!binary`）也拒绝。原有账号核对、TLS、允许域名、字节上限等检查不变。
- 本地一次热运行对照（41 API / 30 官方节点，30 次测量中位数）：

  | 规则数 | 原版 CPU | 优化版 CPU |
  | --- | --- | --- |
  | 51 | 2.94 ms | 0.90 ms |
  | 501 | 5.98 ms | 0.90 ms |
  | 2001 | 15.65 ms | 2.15 ms |

  这些数据只比较模拟输入的转换阶段，不含真实上游、冷启动和 Workers 计费 CPU；每次运行会有波动。不能承诺免费版一定低于 10ms。
- 下载响应头 `X-Experiment-Engine: event-yaml-v2`、`/probe` 的 `engine` 可确认新代码已部署；`/probe` 继续给出各阶段 `*_wall_ms`，只代表墙钟耗时，不是计费 CPU。
- 部署后保留原来的 Secrets 和订阅链接。暂停健康检查干扰，在只下载订阅的时间段内少量、间隔测试；按新版本筛选 Cloudflare CPU 图表，最终以实际 CPU 和错误数决定是否可用。
- 实时获取仍是每次登录、查询、下载四阶段；没有增加缓存、定时生成或修改 Docker 版。

实验有意限制：官方 YAML 最多 512KiB、API 单个响应最多 2MiB、输出最多 1MiB；超出会明确报错，不做截断。过大的规则文件需要后续做优化，而不是隐藏问题。

## 5. 安全与当前边界

- API 仍固定为配置的合法 HTTPS 域名/443，账号密码仅通过 HTTPS 提交。订阅使用该 API 登录后返回的下载地址，**保留 HTTP / HTTPS 协议和有效端口，不强制升级或降级**。显式填写下载白名单变量时仍启用对应限制。
- **HTTP 风险：订阅 URL 中的令牌和返回的完整配置（含节点凭据）会明文传输，可能被链路上的第三方读取或篡改。** 仅在接受服务商 HTTP 链接风险时使用。需要拒绝所有 HTTP 下载的用户不应使用此策略；仅配置端口白名单不能替代协议限制。
- 上游重定向一律拒绝；下载不携带 API 的 Authorization、Cookie 或登录密码；HTTPS 下载的 TLS 校验不关闭，失败后也不会改用 HTTP 重试。
- Worker 只使用固定官方 API 登录后返回的下载地址，不提供外部 URL 代理。允许公网 IPv4 字面量；拒绝私网、回环、链路本地、共享地址、文档/基准测试、组播和保留 IPv4 范围，以及全部 IPv6 字面量、本机及常见内网域名后缀。非常规数字 IP 先按 URL 标准规范化再判断。使用 Workers 原生 fetch，不做 DNS 解析/IP 固定：仅校验域名格式，不能保证域名不会解析到私网或发生 DNS 重绑定。隔离环境不等于没有 SSRF 风险；自动模式更信任供应商，建议仅自用，不绑定私人网络能力。
- 无 KV、无日志输出、不保留原始上游响应。wrangler 配置默认关闭 Workers Observability 日志；仍需检查账户/域名的其他请求日志、代理和监控，避免记录完整 query Token。
- 下载接口支持 query Token 或 Bearer（两者不能同时存在，重复 Token 拒绝）；诊断仅允许 `POST` + Bearer。无 CORS 授权，不允许陌生网站读取结果。
- 实验暂无全局限频/并发锁；持有 Token 的每一次调用都会登录供应商，请勿公开链接或做压力测试。
- `.dev.vars`、`node_modules`、`dist`、`.wrangler` 均已忽略；本地用 `.dev.vars.example` 复制模板填写，不把真实文件提交 GitHub。
- 仓库新增的实验 CI **只用模拟数据测试和打包，不部署，也不会读取供应商 Secrets**。

官方参考：
- [Workers CPU / 免费限制](https://developers.cloudflare.com/workers/platform/limits/)
- [原生 Fetch](https://developers.cloudflare.com/workers/runtime-apis/fetch/)
- [Node crypto 兼容](https://developers.cloudflare.com/workers/runtime-apis/nodejs/crypto/)
- [Secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

## 6. 订阅地址校验的脱敏错误码

这组错误来自上游 `getSubscribe` 返回的 `subscribe_url`，不是访问 Worker 的 Token 链接。接口仍返回 HTTP 503 和固定 `error` 字段；普通订阅错误不会附加地址、域名、端口值、路径、参数、令牌或原始异常信息。仅 Bearer 授权的 `/probe` 在协议、凭据、fragment 和域名检查通过后，返回 `diagnostics.subscription_target`（`scheme`、`hostname`、`port`）；绝不返回完整 URL、路径或参数。仅通过公网域名格式检查（以及可选白名单）的目标会显示；内嵌凭据不会显示。

| 错误码 | 原因 |
| --- | --- |
| `invalid_subscription_url_missing` | 字段缺失、null 或空字符串 |
| `invalid_subscription_url_invalid_type` | 字段不是字符串 |
| `invalid_subscription_url_control_character` | 含换行、制表符等控制字符 |
| `invalid_subscription_url_whitespace` | 含空格 |
| `invalid_subscription_url_backslash` | 含反斜杠 |
| `invalid_subscription_url_parse_failed` | URL 解析失败（例如无效端口或主机语法） |
| `invalid_subscription_url_scheme_not_supported` | 不是 HTTP / HTTPS |
| `invalid_subscription_url_credentials_not_allowed` | URL 内嵌账号密码 |
| `invalid_subscription_url_fragment_not_allowed` | 含非空 fragment |
| `invalid_subscription_url_port_not_supported` | 按官方原协议计算的有效端口未列入 `SUBSCRIPTION_ALLOWED_PORTS` |
| `invalid_subscription_url_host_not_public` | 非公网域名格式、受限制的 IP 字面量或本机/内网后缀 |
| `subscription_host_not_allowlisted` | 下载域名不在预配置允许列表中（沿用原错误码） |

多个问题同时存在时只报告第一个。默认端口按 URL 标准规范化；下载保留官方返回的 HTTP / HTTPS 协议，不增加协议切换重试。HTTP 默认端口为 80，HTTPS 默认端口为 443；HTTP 显式 443 仍是 HTTP/443，非默认端口（例如 HTTP/3690）也保持不变。默认不维护下载域名和端口白名单；填写可选变量时，域名及端口白名单分别生效。诊断字段表示实际使用的协议和有效端口，不是完整 URL。短时边缘缓存行为见第 10 节，`/probe` 始终实时执行。

已有部署迁移：在 Cloudflare 的 Worker → Settings → Variables and Secrets 删除 `SUBSCRIPTION_ALLOWED_HOSTS` 和 `SUBSCRIPTION_ALLOWED_PORTS` 后部署保存（仅推送代码不会自动删除已有 Secret）。不填/空白即自动模式；保留旧值就继续严格限制。其他账号、密码、API、UA 和访问 Token 均保留。Docker 版不受影响。域名/端口检查分别可选，不支持 `*`。

部署后运行网页串行测试；若仍失败，只分享错误码和脱敏报告，切勿分享完整订阅链接或 YAML。

## 7. 网页诊断（无需命令行）

部署后打开 Worker 的 `/diagnostics`，在页面内输入已有 `SUBSCRIPTION_TOKEN`。不要把 Token 加到诊断页面的网址里。页面外壳及静态资源公开，但所有实际诊断结果都需要 Bearer 授权；不在页面或源码中嵌入服务器配置。

- 「运行一次」：默认实时完成登录、查询、下载、解析、补全及输出，仅返回脱敏报告，不返回 YAML。
- 「对照 A / B / C」：分别在下载后、解析后或节点补全后停止；每次都是独立实时请求，不能保证输入相同。
- 「串行测试 3 次」：间隔 30 秒，失败即停止，无自动重试。不要高频测试上游。
- 「健康检查」：不向上游请求，也不发送 Token，不能代表生成订阅的性能。
- 「停止等待」：取消浏览器请求和后续批量测试，不保证 Worker / 上游立即停止运行。
- 「复制诊断报告」：复制最近最多 30 条结果，包含测试 UTC 时间、HTTP 状态、浏览器耗时、各阶段状态、字节数和节点计数；不含账号、Token、订阅 URL、节点名称或连接参数。503 时保留安全的部分阶段数据；网关 HTML 和原始异常不会显示。

Token 仅留在页面内存，不放入 URL、不使用浏览器持久存储；刷新页面需重新输入。请勿在不可信设备、被扩展注入的浏览器或会记录请求授权的代理中使用。页面不需要 Cloudflare API Token。

`/probe` 默认或 `?mode=full` 保持完整流程；新增 `download` / `parse` / `merge` 模式，均只接受 POST + Bearer。普通订阅接口始终生成完整配置，不受 mode 参数影响。

**所有页面及服务端阶段耗时都是墙钟耗时，不是 Cloudflare 计费 CPU。** Workers 对计时器有限制，纯计算阶段可能显示 0 ms。需要结合 Cloudflare 对应版本/时段的 CPU 指标或生产 CPU Profiler；不同请求的阶段耗时不可直接相减当成 CPU，也不据此承诺免费版可用。

## 8. 第二轮 CPU 优化：尾部规则快速路径

`event-yaml-v3-rules` 针对末尾顶层 `rules:` 的单行字符串列表增加受限快速路径，避免为每条普通规则分配完整 YAML 事件。普通规则、JSON 双引号字符串及 YAML 单引号字符串受支持；规则顺序、重复条目和转义值不变。剩余配置仍由原严格解析器处理，使用真实 `rules: []` 占位以验证上下文、根类型和重复键。注释、复杂结构、多行标量、特殊语法或不确定上下文自动回退完整解析，文件大小、锚点/别名、重复键、非字符串键和多文档限制保持。

诊断新增 `yaml_parse_path`：`trailing-rules` 表示命中快速路径，`strict` 表示回退。此字段不含任何配置内容；不要为了命中快路径修改供应商规则含义。

离线 `npm run bench` 额外保留上一版事件解析器作为 `previous_event_v2`，同一份输入和相同输出进行比较。一次本地热运行、3,501 条规则、192,296 字节的合成样本：解析墙钟中位数 1.96 → 1.24 ms，完整流水线 Node CPU 中位数 3.40 → 2.65 ms。仅代表本机合成热基准，不是线上 CPU，不承诺免费限额内运行。真实订阅若不符合快速路径会回退，需要部署后通过 `yaml_parse_path` 确认；本轮没有持有或使用真实订阅配置。

### 主机名格式被拒绝时的诊断

`invalid_subscription_url_host_not_public` 表示地址未通过本地格式策略，不等于已确认解析到私网。策略允许公网 IPv4，但拒绝受限制的 IPv4、IPv6 字面量及非标准域名格式。授权 `/probe` 新增 `rejected_subscription_host`：固定 `reason` 为 `ip_literal`、`local_or_reserved_suffix` 或 `hostname_syntax`；仅在主机名符合受限字符集且不超过 253 字符时显示规范化 `hostname`。例如整数 IP 会显示 URL 标准化后的点分 IP。路径、query、账号密码、fragment 不显示，凭据/fragment 校验早于此诊断；普通订阅错误仍只返回固定错误码。此改动不放宽地址策略，需根据报告决定下一步，而非自动认定为内网或自动放行。

### 公网 IPv4 下载支持

若官方 API 返回公网 IPv4 而非域名，自动模式允许按其原 HTTP / HTTPS 协议下载（可带非默认端口），不要求预知域名。仍拒绝私网、回环、链路本地、CGNAT、文档、基准测试、组播及保留范围；IPv6 字面量暂不支持。显式填写白名单时仍分别校验目标和端口。对于 HTTPS 地址，平台 TLS 验证不关闭：如果服务商证书不支持 IP 地址，仍会出现网络/TLS 错误，不使用 HTTP 降级或跳过验证。服务商直接返回 HTTP 时则保持 HTTP，存在第 5 节所述的明文风险。

## 9. 第三轮 CPU 优化与本地采样

新引擎 `event-yaml-v4-scan`，诊断仍保留 `yaml_parse_path`。仅修改 Cloudflare 实验版，Docker、实时获取、账号核对、规则内容及错误处理策略不变。

- 规则列表仅在第一行确定缩进；后续用 `startsWith` 校验一致性，不再逐行分配正则捕获数组。
- 普通规则合并控制字符/危险语法扫描，按首字符区分普通/双引号/单引号路径。仅在确有尾空格或单引号转义时处理；保留复杂情况回退和严格校验。
- 有界读取提取到 `src/body.js`。单个非空分片直接解码，避免额外缓冲区复制；多分片仍按总量有界合并后严格 UTF-8 解码。诊断字节数直接使用已读取字节数，不再反复编码文本计数；带 UTF-8 BOM 时计数包含线上 BOM 字节（解码文本仍去掉 BOM）。

本轮使用本机 Node CPU 采样确认了规则扫描及其正则操作的热点，并非拿网络墙钟当 CPU。约 192–199 KB、3,501 条合成规则、预热后各 1,000 次，对比上一版：

|规则写法|上一版解析 CPU 均值|新解析 CPU 均值|
|---|---:|---:|
|普通单行|1.406 ms|0.764 ms|
|双引号|1.405 ms|0.959 ms|
|单引号|1.472 ms|0.716 ms|

同一次测量的完整处理 CPU 均值分别为 3.061 → 2.387 ms、2.989 → 2.539 ms、2.969 → 2.187 ms。响应读取的交替顺序合成基准改善较小（192 KB 单分片约 0.732 → 0.702 ms，多分片约 0.720 → 0.711 ms）；不把它列为主要收益。以上均为合成热运行，本地 CPU 和采样栈不能代表 Cloudflare 线上 CPU、冷启动或其运行时开销，也不保证低于免费限额。没有访问真实上游或持有真实配置。

离线工具（仅产生合成数据）：

```bash
npm run profile:local -- parse
npm run profile:local -- full
npm run bench:body
# 保存函数级 Node CPU 采样到临时目录，不入库：
node --cpu-prof --cpu-prof-dir=/tmp scripts/profile-local.js parse
```

`PERF_BASELINE_MODULE` 可指向上一版 `core.js` 的本地 ES module 快照用于 A/B；该快照需要能解析项目依赖。未指定时仅测当前实现，不伪造历史对照。完整 `npm run bench` 仍保留原始 YAML 库及 v2 严格解析对照；新增工具无需部署、不请求供应商、不保存账号或配置。部署后只需确认 engine 版本与路径，再按同一模式/相近输入大小核对线上 CPU；不要直接相减不同样本的分位数。

## 10. 第四轮 CPU 优化与默认短时边缘缓存

新引擎 `event-yaml-v5-passthrough`，进一步压低单次实时生成的计算与冷启动 CPU，并**默认开启 180 秒短时 `caches.default` 边缘缓存**。

- **零分配游标规则扫描与原文直通**：`trailingRules` 改用纯 `charCodeAt` 游标原地扫描（消除 `.slice().split('\n')` 数组分配、正则回溯与逐行 `JSON.parse`），并通过惰性物化属性保留已校验的 `rules:` 原文切片。在未读取或篡改 `config.rules` 的线上主路径中，`serialize` 仅序列化头部节点/分组并直接拼接已校验的 `rules:` 原文；若外部代码读取或修改 `config.rules`，自动物化为标准数组并降级到快速双引号输出，杜绝原地变异风险。
- **定向浅拷贝与单次校验**：`buildComplete` 用属性描述符定向浅拷贝替代整树 `structuredClone`（避免深拷贝数千条只读规则），消除 `directDefaults` 后的第二次冗余 `validateConfig` 遍历。
- **编码与兼容层减负**：复用模块级 `TextDecoder` / `TextEncoder` 单例，基于字符长度快速短路 UTF-8 字节上限检查；输出端仅编码一次 `Uint8Array` 同时用于字节统计与二进制 `Response` 返回；使用纯 JS 点分 IPv4 解析替代 `node:net`，缓存已校验的 `settings(env)` 与 Token SHA-256 摘要，并开启 Wrangler `minify: true`（打包体积从约 175 KiB 降至约 101 KiB / gzip 33.8 KiB，降低冷启动解析开销）。
- **默认开启短时 `caches.default` 边缘缓存**：环境变量 `CACHE_TTL_SECONDS`（整数 `0`–`3600`）在代码与 `wrangler.jsonc` 中均**默认设为 `180`（3 分钟）**；如需纯实时无缓存模式可显式设为 `0`。开启期间：
  - 仅在 `authorized()` 鉴权通过后，使用账户与配置指纹的 SHA-256 构造私有虚拟 Key 查询当前 Cloudflare 边缘机房的 `caches.default`（Key 中不含明文 Token、密码或订阅 URL）；
  - 命中时跳过上游请求与 YAML 解析/序列化，直接返回缓存的完整 YAML（响应头 `X-Subscription-Source: edge-cache`，对外仍保持 `Cache-Control: no-store, private`）；
  - `POST /probe` 诊断接口始终实时请求上游，不受边缘缓存影响。
- **轮换裸 IP / 403 下载地址自动重抽**：部分上游面板在 `getSubscribe` 中配置了随机轮换池，偶发下发裸 IP + 非标端口（如 `http://IP:3690`），会被 Cloudflare Workers 生产 `fetch()` 本地直接拦截为 `HTTP 403`（Error 1003）。现在当 `subscription_download` 返回 `403` 时，Worker 会记住该失败地址（不再重复请求它），并**复用当前已获取的 `auth_data`（不重复调用 `/login`、不重复拉取 `node_list`）**自动重抽 `getSubscribe`（最多尝试 5 次），直至抽中可用域名地址完成下载；`/probe` 诊断新增 `subscription_info_attempts` 显示实际抽取次数。

约 192–199 KB、3,501 条合成规则，本地热运行 1,000 次完整流水线（`npm run profile:local -- full`）对比上一版 `v4`：

| 规则写法 | v4 完整处理 CPU 均值 | v5 完整处理 CPU 均值 |
| --- | ---: | ---: |
| 普通单行 | 2.394 ms | 0.886 ms |
| 双引号 | 2.545 ms | 0.883 ms |
| 单引号 | 2.222 ms | 0.902 ms |

`npm run bench` 3,501 条规则本地 CPU 中位数从约 2.16 ms 降至 0.79 ms（其中 `merge` 0.21 → 0.02 ms，`serialize` 1.15 → 0.25 ms）。以上仍为本机 Node 合成热基准，不代表 Cloudflare 计费 CPU。

## 11. 自定义节点与自定义规则（Cloudflare Secrets 配置指南）

无需绑定 KV，直接通过两个可选 Secret **`EXTRA_NODES_YAML`** 和 **`EXTRA_RULES_YAML`** 即可实现与 Docker 版一致的自定义节点与前置分流规则（不填或空白时跳过，零额外开销）：

### 1. 在哪里填写 / 修改？

* **方式一（推荐，网页直接粘贴）**：
  进入 Cloudflare 控制台 → **Workers & Pages** → 选择你的 Worker → **Settings** → **Variables and Secrets** → 点击 **Add**，类型选择 **Secret**，名称填 `EXTRA_NODES_YAML`（或 `EXTRA_RULES_YAML`），将下方多行 YAML 直接粘贴进输入框并点击 **Deploy / Save**。保存后会立即创建新版本并**自动使旧的 180 秒边缘缓存失效**，客户端下次刷新即刻生效。
* **方式二（命令行从本地私密文件上传，切勿把私密文件提交 Git）**：
  ```bash
  npx wrangler secret put EXTRA_NODES_YAML < /path/to/my-extra-nodes.yaml
  npx wrangler secret put EXTRA_RULES_YAML < /path/to/my-extra-rules.yaml
  ```

### 2. `EXTRA_NODES_YAML` 格式示例

完全兼容 Docker 版 `config/extra-nodes.yaml`，并额外支持直接编写现成的 Mihomo `proxies:` 节点字典：

```yaml
# 1) VLESS / Hysteria2 (hy2) 分享链接（可选，支持纯字符串或带自定义名称的对象）
links:
  - "vless://你的UUID@vless.example.com:443?type=tcp&security=tls&sni=vless.example.com#自建VLESS"
  - name: "回家 HY2"
    link: "hysteria2://你的密码@hy2.example.com:8443/?sni=hy2.example.com"

# 2) 直接写现成的 Mihomo 节点对象（可选，支持 anytls / ss / trojan / socks5 / wireguard 等任意协议）
proxies:
  - name: "自建 AnyTLS"
    type: anytls
    server: anytls.example.com
    port: 443
    password: "你的密码"
    udp: true

# 3) 新增节点自动加入的目标 select 策略组（默认 "🚀 节点选择"）
target-groups:
  - "🏠 自建节点"

# 4) 新建策略组（需含 type）或向已有策略组追加成员（仅填 name 和 proxies）
proxy-groups:
  - name: "🏠 自建节点"
    type: select
    proxies: [DIRECT]
  - name: "🚀 节点选择"
    proxies: ["🏠 自建节点"]
```

### 3. `EXTRA_RULES_YAML` 格式示例

完全兼容 Docker 版 `config/extra-rules.yaml`（按顺序插入到官方规则最顶部并自动去重；禁止写 `MATCH` 以免屏蔽官方规则；策略必须指向已存在的策略组、节点或 `DIRECT`/`REJECT`）：

```yaml
rules:
  - "DOMAIN-SUFFIX,nas.myhome.example,🏠 自建节点"
  - "IP-CIDR,192.168.50.0/24,回家 HY2,no-resolve"
  - "DOMAIN-KEYWORD,internal-corp,DIRECT"
```

### 4. 验证与低 CPU 保障

- **快速校验**：保存后打开 `/diagnostics` 页面点击「运行一次」，若报告成功且 `report` 中显示 `"extra_nodes": N, "extra_rules": M`，即代表全部自定义配置已合并生效；若语法或链接参数有误，会在发起上游登录前（`active_stage: "extra_config"`）或合并阶段直接给出精确到第几项的脱敏错误码（如 `extra_nodes_item_2_...`），不触发上游登录风控。
- **CPU 表现**：两个 YAML 在 Isolate 内存中按文本自动缓存预编译结果，且前置规则直接拼接在已校验的官方 `rules:` 文本块头部，数千条官方规则依然保持零数组物化、零 `JSON.stringify` 原文直通。

## 12. 统一静态规则库与 `rule-providers` 自动注入（路线 B）

仓库根目录的 `rules/` 目录作为所有 OpenClash 路由器与本 Worker 共享的**唯一规则源**（请勿提交家庭/公司内网等敏感信息），完整维护说明见 [rules/README.md](../../rules/README.md)。

### 1. 同域名零 CPU 静态托管

`scripts/build-rules.js` 会在 `npm test`、`npm run build`、`npm run deploy`、`wrangler dev` 之前自动校验 `rules/*.yaml`，生成：

- `public/rules/*.yaml` 和 `public/rules/manifest.json`（通过 Wrangler `assets` 部署为 Cloudflare Workers Static Assets，免鉴权、边缘缓存、不消耗 Worker CPU）
- `src/generated-rules.json`（仅记录元信息与哈希摘要，供 Worker 零网络请求读取）

任何使用**其他机场订阅**的 OpenClash 路由器，只需在配置覆写里一次性引用：

- `https://你的Worker域名/rules/reject.yaml`
- `https://你的Worker域名/rules/direct.yaml`
- `https://你的Worker域名/rules/proxy.yaml`

### 2. `own_trans` Cloudflare 版自动注入

| 变量 | 说明 |
| --- | --- |
| `OWN_RULES_ENABLED` | 默认 `"false"`（保持旧行为不变）；设为 `"true"` 后，自动向订阅注入非空的 `own-reject`、`own-direct`、`own-proxy` `rule-providers` 及前置 `RULE-SET` 规则 |
| `OWN_RULES_PROXY_POLICY` | 可选，默认 `"🚀 节点选择"`，控制 `own-proxy` 指向的策略组或节点 |
| `RULES_BASE_URL` | 可选，默认自动使用当前 Worker 请求的 `https://你的Worker域名/rules` |

此外，`EXTRA_RULES_YAML` Secret 现在也支持顶层 `rule-providers:` 字段，可直接合并自定义或第三方 `rule-provider`，并在 `rules:` 中通过 `RULE-SET` 引用（`EXTRA_RULES_YAML` 中的规则优先级高于自动注入的 `own-*` 规则）。

### 3. 开启 GitHub Actions 自动部署（可选）

仓库已提供 `.github/workflows/cloudflare-deploy.yml`。默认不会在无 Secret 时触发失败；需要 `git push` 改规则后自动部署到 Cloudflare 时：

1. 在 GitHub 仓库 → **Settings → Secrets and variables → Actions → Secrets** 添加 `CLOUDFLARE_API_TOKEN`（需 Workers Scripts 编辑权限）和 `CLOUDFLARE_ACCOUNT_ID`。
2. 在 **Variables** 添加 `CF_DEPLOY_ENABLED` = `true`。

之后每次修改 `rules/` 或 `experiments/cloudflare-js/` 并推送到 `main`，都会自动校验、测试、冒烟并发布到 Cloudflare。
