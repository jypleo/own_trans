# own_trans

私有的 **Mihomo / FlClash 全量订阅生成服务**。服务器自动登录 上游服务商，合并官方订阅、API 缺失的客户端节点、手工 VLESS 分享链接和额外规则。客户端只订阅一个地址，不再需要扩展 JS。

命名已通用化；当前适配器仍针对现有 `/api/v1/...` 接口和节点格式，不表示兼容所有服务商。真实 API 地址、订阅下载域名和必要的请求标识仅在服务器的私有环境变量中配置。

## 独立 Cloudflare JS 实验

需要验证免费 Workers 实时获取配置时，参见 [实验部署与验证说明](experiments/cloudflare-js/README.md)。这是独立的按请求实时获取方案，不依赖定时生成，不替换 Docker/NAS；暂不包含额外分享链接/规则编辑。先验证真实上游可达性和 Cloudflare CPU，再决定是否继续迁移。

## 工作方式

```text
账号密码 → 官方登录 → 官方订阅 + API 节点 → 补齐缺失节点
                                          ↓
/config/extra-nodes.yaml  → VLESS 链接解析、节点/策略组合并
/config/extra-rules.yaml  → 额外规则前置
                                          ↓
                         带 Token 鉴权的完整 YAML 订阅
```

- API 缺失节点默认全部转换，保持官方同名节点不变；不保证所有节点可连接，不自动测速。
- 启动时自动创建缺失的两个配置文件，已有文件保持原样；随后以 UID/GID `10001:10001` 运行服务。
- 两个挂载文件热加载：修改后，下次**客户端更新订阅**时生效，不重启容器，不重新登录。
- 原有 DNS、规则和其他官方设置保留；本项目不会自动加入内网或 linux.do 逻辑。
- 后台定时刷新，失败时在期限内提供上一份有效配置；首次没有可用配置时返回 `503`。
- 登录账号密码及上游登录授权仅在内存中使用；成功配置会私密保存到挂载目录，重启可先提供未过期的最后成功配置。缓存含节点连接凭据，必须按秘密文件保护。
- 默认仅允许 HTTPS 公网目标，不跟随重定向，订阅下载不携带登录 Authorization / Cookie。

## 1. GitHub 自动构建

仓库：`jypleo/own_trans`。提交并推送后，`.github/workflows/docker.yml` 自动执行：

1. 安装固定版本依赖，运行 Ruff 和离线测试。
2. 在 Linux 上构建 `linux/amd64` 镜像。
3. 运行容器冒烟测试：空目录初始化、重启不覆盖文件、服务非 root 且无有效 capabilities、只读根文件系统、健康检查、鉴权、首次失败 `503`。
4. 测试通过后发布到 **GHCR**：`ghcr.io/jypleo/own_trans`。

触发方式：

| 事件 | 行为 |
| --- | --- |
| 推送 `main` | 测试并发布 `latest`、完整提交 SHA 标签 |
| 推送 `v1.2.3` 标签 | 测试并发布 `1.2.3`、`1.2`、SHA 标签；语义版本可同时更新 latest |
| Pull request | 运行测试与镜像冒烟，不登录镜像仓库、不发布 |
| Actions 页面手工运行 | 测试并发布对应引用标签 |

不需要将 上游服务商 账号密码配置到 GitHub Secrets。CI 用保留的 `.invalid` 域名和假凭据，不请求真实账号。
发布使用 GitHub 自动提供的 `GITHUB_TOKEN`，需要仓库允许 Actions 写入 Packages。第三方 Actions 已固定到提交 SHA。

> 工作流和服务器 `docker pull` 尚需你推送代码、运行 Actions 后才会有真实镜像。代码创建不等于已经发布。

### 镜像访问权限

首次发布后，在 GitHub 的 Packages 中检查镜像可见性。公开镜像可以直接拉取；私有镜像需先在服务器执行 `docker login ghcr.io`，使用有 `read:packages` 权限的个人访问令牌。Docker 登录令牌与本服务的订阅 Token **不是同一个东西**。

生产环境建议固定 `sha-<完整提交SHA>` 标签或镜像 digest，而不是一直使用可变的 `latest`。

## 2. 服务器部署

服务器需要 Docker + Compose，架构为 x86_64。已有反向代理的情况下，不需要在容器中配置证书。

将仓库中的 `compose.yaml`、`.env.example` 复制到服务器同一目录，或克隆仓库，然后：

```bash
cp .env.example .env
openssl rand -hex 32  # 将结果填写为 SUBSCRIPTION_TOKEN
chmod 600 .env
```

编辑 `.env`：

```dotenv
PROVIDER_EMAIL='你的邮箱'
PROVIDER_PASSWORD='你的密码'
PROVIDER_API_BASE=https://api.provider.example
PROVIDER_USER_AGENT=own-trans/0.1
SUBSCRIPTION_TOKEN='刚生成的随机值'
SUBSCRIPTION_ALLOWED_HOSTS=subscription.provider.example
```

**上面的 `.example` 域名仅用于文档展示，必须替换为真实地址。** 仓库不包含真实 API / 下载域名或服务商专属请求标识。若上游对客户端请求标识敏感，请将 `PROVIDER_USER_AGENT` 设置为此前验证可用的值，不能保证默认通用值能通过上游防护。

密码包含 `$`、`#` 等字符时，用 Compose dotenv 的**单引号**字面值语法，避免变量插值；特殊引号按 Compose 的转义规则处理。不把真实 `.env` 上传仓库。

无需手动创建目录下的 YAML 文件。Compose 创建挂载目录后，容器启动时补齐缺失文件，已有文件内容不变。启动器会将专用挂载目录及两个配置文件归属调整为 `10001:10001`，给目录所有者补齐访问权限，并将两个文件权限设为 `600`；不递归修改其他文件。新文件为 `10001:10001` 所有，权限 `600`；在宿主机编辑时可能需要 `sudo`。

```bash
docker compose pull
docker compose up -d
```

**从旧版迁移：**将挂载从 `:ro` 改为 `:rw`，保留 `cap_drop: [ALL]` 并添加以下启动权限（仓库 Compose 已更新）：

```yaml
volumes:
  - /volume2/ssd/dockerData/wmsxwd:/config:rw
cap_add:
  - CHOWN
  - DAC_OVERRIDE
  - SETUID
  - SETGID
```

启动器短暂以 root 创建文件并修复挂载目录及两个文件的权限，随后清空附加组并降至 UID/GID `10001:10001`，服务不以 root 运行，Linux 下有效 capabilities 清零。配置目录需要可写挂载，根文件系统仍可保持只读。不要在旧版 `USER 10001` 或自定义 `user:` 覆盖下期待初始化有 root 权限；自定义非 root 启动仅适用于已授予该用户目录写入权限的情况。

**不需要在 Compose 注入 `chown` / `chmod` 命令。** 从临时修复方案迁移时，删除自定义 `entrypoint` 和 `command`，恢复镜像默认入口；额外添加的 `FOWNER` 权限也可删除，仍仅需上述四项 capability。请挂载本服务专用目录，不要挂载整个共享文件夹。

权限修复只处理目录本身及两个普通配置文件，不递归、不修改内容；拒绝配置文件的符号链接、硬链接及特殊文件。重启会再次修复宿主机编辑器造成的归属变化。自定义非 root 启动不执行权限修复。

群晖 ACL、NFS root-squash 或只读挂载可能禁止容器修改权限，这种情况无法保证自动解决。启动日志 `config_permission_repair_failed_check_mount_or_nas_acl` 表示需要在 NAS 文件管理界面调整专用目录权限；修复后普通用户仍不可读则报 `config_files_unreadable_by_application_user`。只读挂载缺文件时报 `config_initialization_requires_writable_mount`。不要同时运行多个容器共享修改配置目录。

容器默认绑定宿主机 **`127.0.0.1:8080`**。宿主机上的反向代理将该域名转发到 `http://127.0.0.1:8080`。

如果反向代理也在 Docker 中，`127.0.0.1` 指向的是它自己的容器：应把两个容器接入同一个自定义网络，转发到 `http://own-trans:8000`，并按需移除宿主机端口映射。

更新镜像：

```bash
docker compose pull
docker compose up -d
```

不要把 `.env`、`config/`、真实订阅或节点链接提交到 GitHub，均已默认忽略。

## 3. 额外节点（VLESS / Hysteria2）

编辑 `config/extra-nodes.yaml`，链接需加引号：

```yaml
links:
  - name: "我的 VLESS"
    link: "vless://实际UUID@你的服务器:443?type=tcp&security=tls&sni=你的域名#原名称"
  - name: "我的 HY2"
    link: "hysteria2://实际密码@你的服务器:443/?sni=你的域名#原名称"

target-groups:
  - "🚀 节点选择"

proxy-groups: []
```

空节点列表写为 `links: []`。文件缺失时会在下次容器启动自动补齐；运行过程中删除文件不会立即重新初始化，此时会保留此前有效配置并报告读取失败。`links` 支持混用纯字符串链接和 `{name, link}` 对象。对象中的 `name` 优先于链接名称，策略组和规则引用也使用此名称；名称不可为空、超过 256 字符或包含控制字符。纯字符串链接沿用 `#` 后 URL 解码的名称，没有名称时按服务器和端口生成。重名时停止发布新结果，而不是静默覆盖。

VLESS 支持：

- TCP、WebSocket、gRPC（gun 模式）、HTTP 传输。
- 普通 TLS、Reality、`xtls-rprx-vision`，以及 SNI、客户端指纹、ALPN 等受支持参数。
- IPv6 地址、URL 编码的名称/路径。
- 分享链接明确设置 `allowInsecure=1` 时保留其含义；不自动关闭证书校验。Reality 必须有合法公钥及 SNI。

**不支持的参数会报错而不是丢弃**，例如 xhttp、非 none 加密、TCP HTTP 伪装、Reality spiderX、gRPC multi。接口或协议发生变化需要适配；不保证任意来源的 VLESS 链接都兼容。

Hysteria2 支持：

- `hysteria2://` 和 `hy2://`；未写端口时使用 443，支持 IPv6、端口列表和范围（如 `443,5000-6000`）。
- URI 用户信息映射为 `password`，包括 URL 编码的密码及 `username:password` 格式。
- `sni`、`insecure=0/1`（兼容 `true/false` 和 `allowInsecure`）、`alpn`、`pinSHA256`（映射为证书 `fingerprint`）。默认保持证书校验，不自动放宽。
- `obfs=salamander` 与 `obfs-password`。
- 未支持的参数（例如 ECH）、重复参数、无效端口或混淆参数会拒绝本次合并，不静默丢弃。

格式依据：[Hysteria2 URI 规范](https://v2.hysteria.network/docs/developers/URI-Scheme/) 和 [Mihomo Hysteria2 配置](https://wiki.metacubex.one/en/config/proxies/hysteria2/)。参数转换测试不代表已验证实际节点连通性。

`target-groups` 必须指向已有或本文件新建的 `select` 策略组。默认 `🚀 节点选择`；若官方订阅组名不同，按实际组名填写。

可新建组，并把新组加入官方选择组：

```yaml
links:
  - "vless://实际UUID@你的服务器:443?type=ws&security=tls&host=你的域名&path=%2Fws#我的VLESS"
target-groups:
  - "自建节点"
proxy-groups:
  - name: "自建节点"
    type: select
    proxies: [DIRECT]
  - name: "🚀 节点选择"
    proxies: ["自建节点"]
```

新建组需指定 `type`；合并已有组只允许 `name` 和 `proxies`，防止意外替换整组其他属性。

### 内置策略组默认选择

生成配置时，将「漏网之鱼」「微软服务」「苹果服务」这三个 `select` 组的「全球直连」排到第一项，保留其余候选及原有分流规则。匹配时兼容组名前的图标；缺少可安全引用的「全球直连」选择组时回退到内置 `DIRECT`。全球直连组自身优先 `DIRECT`，避免首次使用时默认选中代理。

此设置只控制生成配置中的默认顺序，不强制覆盖 FlClash 等客户端保存的历史选择。更新订阅后如果仍显示旧选项，请在这三个组中手动切换一次「全球直连」。

## 4. 额外规则

编辑 `config/extra-rules.yaml`：

```yaml
rules:
  - "DOMAIN-SUFFIX,example.org,自建节点"
  - "DOMAIN-SUFFIX,example.net,DIRECT"
```

- 额外规则按文件顺序放到官方规则前面，完全相同的规则去重。
- 策略可指向已存在的策略组、节点或内置动作；引用不存在的名称会拒绝发布。
- 不允许在额外文件中添加 `MATCH`，避免屏蔽全部官方规则。
- `RULE-SET` 必须引用官方配置中已定义的 rule-provider。本版本不能在额外文件中新增 provider 或任意顶层配置。
- 支持常见 DOMAIN / IP / PROCESS / 逻辑规则；这不是完整 Mihomo 语义校验器，规则表达式及协议的最终兼容性仍以客户端核心为准。
- 直连规则不等于设置内网 DNS；当前不提供额外 DNS 合并功能。
- 建议原子替换文件，避免保存过程中短暂读到半份文件；请将**整个目录以读写方式挂载**，不要单独挂载文件。

## 5. 客户端订阅与排查

在 FlClash 中填写（将域名和 Token 替换成自己的）：

```text
https://你的域名/subscription.yaml?token=你的随机Token
```

其他请求可使用 Header 鉴权，不能同时使用 query 和 Header：

```bash
# 先在当前终端安全设置 TOKEN；这里不把真实 Token 写进示例。
curl -fsS -H "Authorization: Bearer $TOKEN" https://你的域名/status
```

| 接口 | 用途 |
| --- | --- |
| `/healthz` | 无鉴权，仅进程存活；不意味着上游获取成功 |
| `/status` | 需鉴权，返回是否可用、缓存年龄、脱敏错误码 |
| `/subscription.yaml` | 需鉴权，返回完整 YAML；无可用配置时 `503` |

`X-Subscription-Degraded: true` 表示当前返回的是保留的有效配置，需要检查 `/status`。

- `401`：检查订阅 Token，不是账号密码。Token 至少 32 个可打印 ASCII 字符，推荐 64 位十六进制随机值。
- `subscription_not_ready`：首次获取/转换尚未成功。检查容器日志及鉴权后的 `/status`。
- `upstream_http_403_check_provider_access`：服务器 IP 或请求被上游拒绝；Mac 上成功不代表服务器一定可用。本项目不实现验证码或防护绕过。
- `subscription_host_not_allowlisted`：官方订阅下载域名改变，确认新域名后更新允许列表并重启。可以列出多个精确主机名，不支持通配符。
- `provider_node_conversion_failed_check_protocol_and_account`：API 协议或字段变化、跨账户凭据不匹配、缺少可验证节点或目标策略组，均会停止发布。
- `extra_nodes_item_N:...`：第 N 条分享链接有问题，错误正文不回显节点链接。
- `mounted_file_unreadable`：运行时文件被删除或权限改变；确认 `/config` 挂载及权限，缺文件可重启容器自动补齐。
- `subscription_cache_expired`：上游成功数据年龄超过 `MAX_STALE_SECONDS`。

应用禁用访问日志，隐藏 HTTP 客户端日志，不打印凭据和原始异常。但**反向代理、CDN、浏览器历史、监控**仍可能记录 URL Token：务必关闭此路径的完整 URI 访问日志/请求采样，禁用 CDN 缓存，并使用 HTTPS。Nginx 可对相关 location 设置 `access_log off;`，同时检查上游代理和错误日志策略。把订阅链接视为密码。

## 6. 环境变量

| 变量 | 默认值 / 说明 |
| --- | --- |
| `PROVIDER_EMAIL` | 必填；上游登录账号 |
| `PROVIDER_PASSWORD` | 必填；上游登录密码 |
| `SUBSCRIPTION_TOKEN` | 必填；独立的订阅鉴权 Token |
| `PROVIDER_API_BASE` | 必填，无默认服务商域名；只支持 HTTPS 443 的 origin |
| `PROVIDER_USER_AGENT` | `own-trans/0.1`；上游请求标识，可在私有环境中填写此前已验证可用的值 |
| `SUBSCRIPTION_ALLOWED_HOSTS` | 必填，无默认值；英文逗号分隔的精确下载域名 |
| `REFRESH_INTERVAL_SECONDS` | `3600`，成功获取后再次刷新间隔 |
| `RETRY_INTERVAL_SECONDS` | `60`，上游失败后重试间隔 |
| `MAX_STALE_SECONDS` | `86400`，**自上游数据成功获取起**的最大可用年龄，不是失败后的额外宽限 |
| `UPSTREAM_TIMEOUT_SECONDS` | `120`，每次上游请求的网络超时及响应读取总时限 |
| `CONFIG_DIR` | `/config`，两个挂载文件的位置 |
| `OWN_TRANS_IMAGE` | Compose 使用的镜像引用 |

三个秘密变量也支持 `PROVIDER_EMAIL_FILE`、`PROVIDER_PASSWORD_FILE`、`SUBSCRIPTION_TOKEN_FILE`；相应直接变量和 `_FILE` 不能同时设置。使用 Docker secrets 时，挂载文件并设置 `_FILE=/run/secrets/...`，同时从 `.env` 移除对应直接变量。

只使用一个服务进程/一个副本，不支持多个实例共同写同一缓存。成功获取上游不代表本地文件校验成功；本地错误不会续期旧配置的年龄。

### 重启与持久缓存

- 首次成功获取并合并配置后，自动原子写入 `/config/.last-good.json`，文件权限 `600`。仍使用原来的 `/config:rw` 挂载，无需新增挂载、手动创建文件或配置启动命令。
- 重启时先读取未过期的缓存，并用当前节点/规则文件重新合并，再后台立即刷新上游。此时 `using_persistent_cache: true`、`degraded: true`；成功刷新后恢复正常。
- 当前本地文件损坏时保留上次成功输出，并通过 `local_error` 报告；上游或本地配置失败不会覆盖磁盘中的最后成功结果。
- 有效期仍从上游数据获取时间计算，默认 `MAX_STALE_SECONDS=86400`（24 小时）。重启或修改本地规则不会续期。时钟回退导致时间戳在未来时拒绝缓存；请保持 NAS 系统时间正确。
- 账号、密码、API 站点、允许的订阅站点、User-Agent 或订阅访问 Token 变化时拒绝复用旧缓存。缓存不包含登录密码、登录授权或访问 Token 本身，但含节点凭据、规则和上游配置，请勿公开、上传 GitHub 或放在可公开下载的目录。
- 首次部署、没有缓存、缓存过期/损坏/权限不安全时，仍需等首次上游成功才可下载，期间可能返回 `503`。缓存写入失败不阻断当前内存中的有效配置，通过 `/status` 的 `cache_error` 和安全日志报告。
- 日志 `cache_restored` 表示已加载；`cache_restore_failed` / `cache_save_failed` 表示读取或保存失败，不打印原始内容。删除 `.last-good.json` 并重新创建容器可强制冷启动。
- 新默认超时为 120 秒；如果 NAS 已显式设置 `UPSTREAM_TIMEOUT_SECONDS: "25"` 或 `"60"`，仍需在部署页面改为 `"120"`，现有环境变量优先。


## 7. 本地开发

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
ruff check own_trans tests
ruff format --check own_trans tests
pytest -q
```

本地启动需自行安全注入环境变量，服务不会自动读取 `.env`（Compose 会读取）：

```bash
CONFIG_DIR="$PWD/config" python -m own_trans
```

测试只使用虚构凭据、保留域名和 MockTransport，不读取真实 `.env`，不调用真实账号。API 缺失节点转换沿用已验证的 AnyTLS / Trojan / SS2022 适配；缺少对应协议适配时明确失败，不会伪造完整结果。SS2022 推导并不保证服务商当前连接可用。
