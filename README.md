# S5-SAI-009 企业工商公开信息查询适配器与官网公开页抓取

会员空间平台「招商 AI」模块的企业信息补全数据源。AI 只做归一与摘要，**所有事实都来自公开来源**：
一份工商登记数据 + 线索已登记官网上的公开页面。

- 适配器一：`BusinessRegistryClient` —— 按企业名称或统一社会信用代码查询登记名称、信用代码、成立日期、
  登记状态、企业类型、所属行业、登记机关所在城市、经营范围、参保人数区间。
- 适配器二：`WebsiteFetcher` —— 只抓线索已登记官网域名下的首页与「关于我们」类页面。
- 统一数据结构：`SourceDoc(source_type, ref, fetched_at, content_hash, text)`。
- 编排：`EnrichmentService` —— 合并两类来源，任一来源失败只置 `partial=True`，完整结果按企业缓存 7 天。

实现文件按工单要求放在 `app/modules/sai/enrich/sources.py`，只依赖 Python 3.11+ 标准库。

## 运行与测试

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

# 质量门：ruff(0) + mypy(strict, 0) + pytest
sh scripts/test.sh

# 可选：真实 Redis 7 上的缓存用例（AC3）；不设则自动 skip
REDIS_URL=redis://127.0.0.1:6379/0 sh scripts/test.sh

# 真实公网页演示（需要出网；展示 SSRF / robots / 限额全链路）
python -m scripts.demo_enrich --url https://example.com
python -m scripts.demo_enrich --blocked http://169.254.169.254/latest/meta-data/
```

测试数量：**141 个用例**（离线 139 + Redis 2）。`docs/test-results.txt` 记录了本机实际命令与原始输出，
GitHub Actions（`.github/workflows/ci.yml`）在 Python 3.11 / 3.12 上复跑同一质量门，并用
`redis:7-alpine` 服务容器跑真实 Redis 用例。

## 验收标准 → 机制与测试

| AC | 机制 | 测试（全部为本仓库真实可运行用例） |
| --- | --- | --- |
| **1** 请求 `127.0.0.1`、`10.0.0.0/8`、`169.254.169.254` 及解析到内网 IP 的域名时拒绝（≥6 条） | URL 解析 → 主机归一 → 端口/协议白名单 → DNS 全部 A/AAAA 逐条校验（任一非公网即整体拒绝）→ 只把校验过的 IP 交给连接层 | `tests/test_ssrf.py` 共 52 条：13 条字面地址参数化（含 `127.1.2.3`、`100.64.0.1`、`[::1]`、`[::ffff:127.0.0.1]`）、私有 A 记录域名、公私混合记录 fail-closed、`metadata.google.internal`、7 种端口/协议不匹配、URL 花招、DNS rebinding、重定向到 metadata、跨域重定向、重定向环、真实 glibc 数字型 IP |
| **2** 单页 >2 MB 或 >10 秒中止，`partial=true` | 传输层 `Content-Length` 预检 + 64 KiB 分块读取累计超过 2 MiB 立即抛 `ResponseTooLarge`；每次读前用剩余预算设置 socket 超时，超时抛 `FetchTimeout`；抓取器再按单调时钟复核 | `tests/test_fetch_limits.py`：正好 2 MiB 通过 / 2 MiB+1 拒绝、声明超限预检拒绝、慢响应 0.2 s 预算中止、真实 socket 上 3 MiB 与实际 0.5 s 超时、最多 5 页、8000 字截断、脚本/样式/注释剥离、GBK 解码 |
| **3** 同一企业 7 天内第二次查询命中缓存，外部调用次数 = 1 | 缓存键 = `sha256(company_key, name, uscc, website)`；值 = 不含密钥的 JSON；`SET ... EX 604800`；**partial 结果不写入**，避免一次瞬时故障冻结该企业 7 天 | `tests/test_cache.py`：`StubRegistryTransport.calls == 1` 且页面抓取次数不变、恰好 7 天过期、partial 不缓存（登记为空 / 页面超时两种）、同 key 不同企业不串数据、脏缓存视为 miss、Redis 宕机退化直连、真实 Redis 的 `TTL` 断言 |
| **4** README 附依赖审查清单，不引入任何境外服务商 SDK | 运行时零第三方依赖；`tests/test_dependencies.py` 用 AST 扫描 `app/` 的全部 import，对 `requirements*.txt` 做禁用 SDK 黑名单，并检查 README 清单存在 | `tests/test_dependencies.py` 7 条，见下节 |

## 依赖审查清单（AC4）

**运行时依赖：无。** 只使用 Python 3.11+ 标准库（`http.client`、`ssl`、`ipaddress`、`socket`、
`urllib.parse`、`re`、`json`、`hashlib`、`html`）。`requirements.txt` 因此没有任何包条目，
`tests/test_dependencies.py::test_runtime_requirements_has_no_third_party_package` 会拒绝任何新增行。

- **不引入**任何境外服务商 SDK：`openai`、`anthropic`、`google-generativeai`、`boto3`/`botocore`、
  `azure-ai*`、`cohere`、`mistralai`、`groq`、`together`、`replicate`、`huggingface*`、`langchain`、
  `llamaindex` 等；`test_no_banned_sdk_in_any_requirement_file` 同时扫描 `requirements*.txt` 与 `pyproject.toml`。
- 工商接口**只允许境内服务商**：`RegistryConfig.from_env()` 要求 `SAI_REGISTRY_BASE_URL` 为 **https**，
  且主机必须在 `SAI_REGISTRY_ALLOWED_HOSTS` 显式白名单内，或属于 `.cn` 域；`api.crunchbase.com`
  这类境外端点会直接 `RegistryConfigError`（`test_foreign_endpoint_is_rejected`）。
- 抓取器不使用任何第三方代理、无头浏览器渲染服务或境外 API；全部走本机 `http.client`。
- 密钥只从环境变量读取，不落盘、不进日志、不进缓存值、不出现在 `repr()`（`test_api_key_is_never_embedded_in_the_document`、
  `test_cached_payload_contains_no_secret`）。
- 注解与测试工具（`pytest`、`ruff`、`mypy`、`redis` 客户端）只在 `requirements-dev.txt`，不进运行时。
- 全部依赖均为开源、可私有化部署：标准库 + 上述开发工具；生产环境复用平台已有的 Redis 7 与 `redis-py` 客户端，
  本模块通过 `RedisSourceCache(client)` 注入，不新增强制依赖。

## SSRF 防护模型（AC1 的实现细节）

1. **协议白名单**：仅 `http` / `https`；`ftp`、`file`、`gopher`、`javascript`、`data`、协议相对 URL 一律拒绝。
2. **主机归一**：去尾点、转小写、IDNA 转 ASCII；拒绝空主机、含空白/控制字符/反斜杠、UserInfo（`user:pass@`）。
3. **端口白名单**：只允许 80/443，且必须与协议匹配；`8080`、`22`、`0`、`abc`、`70000` 全部拒绝。
4. **IP 字面量校验**：`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`100.64/10`（CGNAT）、
   `0/8`、`240/4`、组播、文档网段，以及 `::1`、`fe80::/10`、`fc00::/7`、`::ffff:0:0/96`、NAT64 `64:ff9b::/96` 等。
5. **DNS 全部答案校验（fail closed）**：只要任一 A/AAAA 落在非公网，整体拒绝，避免轮询到内网记录。
6. **DNS rebinding 防护**：解析结果只有一次，校验后把 **IP 固定**在 `ResolvedTarget.ip` 上，连接层直接用该 IP；
   HTTPS 通过自定义 `HTTPSConnection` 固定 IP、但 SNI 与证书校验仍针对原始域名，安全强度不降。
7. **重定向逐跳复检**：最多 3 跳，每一跳重新走完 1–6；跨域重定向在「已登记域名」集合外一律拒绝；
   任一页面被 `blocked:` 拒绝时立即停止该站点的后续抓取。

`test_dns_rebinding_cannot_reach_a_second_answer` 用「第一次返回公网、第二次返回 10.0.0.5」的解析器证明解析只发生一次；
`test_private_literal_addresses_are_refused_without_any_transport_call` 证明被拦截目标**零传输层调用**。

## 抓取语义与限制

- **域名约束**：`EnrichmentService` 把线索官网解析成 `{host, www.host}` 白名单，抓取器只访问该集合，
  重定向到其他域名会被拒绝（`test_redirect_to_another_domain_is_refused_...`）。
- **页面集合**：默认 `/`、`/about`、`/about-us`、`/company`、`/contact` 中最先可取到的 **5 页**；
  robots 禁止的路径跳过并记录在 `skipped`。
- **robots.txt**：每次运行按主机取一次；自研解析器支持 `*` 与行尾 `$` 通配、UA 分组、最长匹配优先、
  同长时 Allow 优先（标准库 `urllib.robotparser` 不支持通配，故未采用）。`404/410` 与其它 4xx 视为允许，
  `401/403`、`5xx`、超时或不可达视为**全站禁止**并置 `partial=true`（保守策略）。
- **正文**：去 `script/style/noscript/template/svg`、HTML 注释与标签，反转义实体，压缩空白后截断到 8000 字。
- **失败语义**：任一登记或页面失败都不抛给调用方，结果带 `partial=true` 与可读的 `errors[]`；
  传输层即便抛未知异常也被折算为 `transport: unexpected …`（`test_transport_crash_is_reported_as_partial_not_raised`）。

## 缓存（Redis 7 天）

```
sai:enrich:v1:<sha256(company_key \0 name \0 USCC \0 website)>
```

- 值：`{"docs":[...],"partial":false,"errors":[],"cached":false,"cache_key":"..."}`，`SET key value EX 604800`。
- 键包含调用方 key **与企业身份**（名称/信用代码/官网），避免同一 key 换企业后读到上一家的登记信息（缓存污染）。
- `partial=true` 永不写入：一次登记接口抖动或一页超时不会让该企业 7 天内无法重新采集。
- 缓存脏值、Redis 故障都退化为直连来源，不影响本次结果（`test_corrupted_cache_value_is_treated_as_a_miss`、
  `test_cache_outage_degrades_to_live_sources`）。
- 生产接线：`RedisSourceCache(redis.Redis.from_url(os.environ["REDIS_URL"]))`；测试用真实 Redis 断言 TTL。
- `InMemorySourceCache` 是 Redis 语义的内存实现（可注入时钟），供离线测试与无 Redis 环境使用。

## 工商适配器配置

```sh
SAI_REGISTRY_BASE_URL=https://api.<境内服务商>.cn/v1/company
SAI_REGISTRY_API_KEY=<密钥>
SAI_REGISTRY_ALLOWED_HOSTS=api.<境内服务商>.com   # 可选：非 .cn 的境内厂商需显式白名单
```

- `RegistryConfig.from_env()` 缺变量时报错只列**变量名**，不回显值；`api_key` 设为 `repr=False`。
- 默认注入 `StubRegistryTransport`：`stub_registry.json` 10 家**虚构**企业（名称含「（示例）」，信用代码为
  格式合法的编造值），支持按名称（全角空格/括号归一）或信用代码（大小写不敏感）匹配，并记录调用次数供 AC3 断言。
- 真实传输层 `HttpRegistryTransport` 只访问部署方配置的端点（`X-API-Key` 头、1 MiB 响应上限、404→无记录、5xx→失败），
  不接受任何用户输入 URL。

## 交付物对照

| 交付要求 | 位置 |
| --- | --- |
| 两个适配器 + `SourceDoc` | `app/modules/sai/enrich/sources.py` |
| 工商接口桩 + 10 家虚构企业 | `StubRegistryTransport` + `app/modules/sai/enrich/stub_registry.json` |
| SSRF 防护测试 | `tests/test_ssrf.py`（25 条） |
| README（运行/测试/依赖审查） | 本文件 |
| 测试结果原始输出 | `docs/test-results.txt` |
| CI | `.github/workflows/ci.yml` |

## 与平台集成（对接点）

本模块是纯库，不新增 HTTP 路由；由招商 AI 的 worker 调用：

```python
from app.modules.sai.enrich import BusinessRegistryClient, EnrichmentService, RedisSourceCache, WebsiteFetcher

service = EnrichmentService(
    registry=BusinessRegistryClient.from_env()[0],   # 生产：HttpRegistryTransport + 环境变量配置
    fetcher=WebsiteFetcher(),                        # 默认 StdlibTransport + 系统 DNS
    cache=RedisSourceCache(redis_client),            # 平台已有 Redis 7
)
result = service.enrich(lead.company_id, name=lead.name, uscc=lead.uscc, website=lead.website)
# result.docs -> 写入线索资料；result.partial=true 时 UI 提示「部分公开来源暂不可用」
```

与其它工单的接口约定：线索表提供 `company_id / name / uscc / website`；本模块不写库、不发消息，
只返回 `SourceDoc` 列表，便于后续「AI 归一与摘要」工单消费。

## 已知限制（诚实边界）

- 未接真实工商服务商：桩数据覆盖字段与查询形态，真实厂商的签名/配额/字段差异需在联调时适配传输层。
- robots.txt 规则按进程内缓存，不随对方更新实时失效；对高频站点可在部署层加短 TTL。
- 单进程内存缓存仅用于测试；生产必须使用 Redis 实现。
- TLS 仅做标准证书校验，不校验证书钉扎（未配置目标站点时无钉扎对象）。
- 页面「关于我们」类路径使用固定候选集，不做站点内链接发现；如需扩展可在 `page_paths` 注入。
- 10 秒预算是单页「连接 + 传输 + 解压」的预算；DNS 解析由系统解析器完成，其超时受系统配置控制，不单独计入。
