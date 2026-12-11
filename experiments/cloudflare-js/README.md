# Cloudflare 纯 JS 实时实验（不替换 Docker）

目标只有一个：验证 **Cloudflare 出口 → 实时登录 → 官方订阅/API 节点补全 → 返回全量配置** 能否在免费 Workers 上运行。

- 每次授权请求都实时访问上游，不用 GitHub Actions 生成配置、不用 Cron、不用 KV、没有缓存兜底。
- `/subscription.yaml` 返回完整配置；`POST /probe` 执行同样的全过程，但仅返回脱敏计数和分阶段耗时。
- 补全逻辑移植自 Python：AnyTLS、Trojan、AES SS2022（含父节点）、标准 TLS/Reality、同名节点账户凭据核对。未知缺失协议会明确失败，绝不静默少节点。
- 保留官方 DNS/规则/节点/其他设置；「漏网之鱼」「微软服务」「苹果服务」默认全球直连。
- **实验暂不包含额外 VLESS/Hysteria2 分享链接文件、额外规则编辑、管理页面、缓存、自动部署。** 官方订阅里已有的 VLESS/Hysteria2 等节点原样保留。验证可行后再移植这些功能。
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
npx wrangler secret put SUBSCRIPTION_ALLOWED_HOSTS
npx wrangler secret put SUBSCRIPTION_TOKEN
npx wrangler secret put PROVIDER_USER_AGENT
```

| Secret | 填什么 |
| --- | --- |
| `PROVIDER_EMAIL` | 现有 Docker 的供应商登录邮箱 |
| `PROVIDER_PASSWORD` | 同一账号的密码 |
| `PROVIDER_API_BASE` | 同 Docker 的完整 HTTPS API origin，不带 `/api/v1/...` 路径 |
| `SUBSCRIPTION_ALLOWED_HOSTS` | 同 Docker 的订阅下载域名白名单，逗号分隔，不带协议、路径或端口 |
| `SUBSCRIPTION_TOKEN` | 建议另生成一个独立随机 Token，至少 32 位可打印 ASCII 字符；它不是登录授权或供应商订阅令牌 |
| `PROVIDER_USER_AGENT` | 使用 Docker 中已验证可用的值；若省略，默认实验标识可能被供应商拒绝 |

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

- API 必须是合法 HTTPS 域名/443，订阅必须是预先允许的下载域名/443；同主机 HTTP 地址只会升级为 HTTPS，不发送明文请求。
- 上游重定向一律拒绝；下载不携带 API 的 Authorization、Cookie 或密码；TLS 校验不关闭。
- Worker 只使用可信 Secrets 指定的上游，不提供任意 URL 代理。该实验使用 Workers 原生 fetch，不复制 Docker 的 DNS 解析和 IP 固定策略；不能将域名允许列表描述成完整的 DNS 重绑定防护。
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
