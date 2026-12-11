"""S5-SAI-009 企业工商公开信息查询适配器与官网公开页抓取。

本模块承担线索企业信息补全的「公开来源」一侧，只取公开数据，不做任何生成：

* :class:`BusinessRegistryClient` —— 按企业名称或统一社会信用代码查询工商登记信息。
  端点与密钥只从环境变量 ``SAI_REGISTRY_BASE_URL`` / ``SAI_REGISTRY_API_KEY`` 读取，
  只允许境内服务商（显式白名单 + ``.cn`` 域名双重约束），默认注入接口桩与 10 家虚构企业。
* :class:`WebsiteFetcher` —— 只抓取线索已登记官网域名下的首页与「关于我们」类页面。
  DNS 解析后逐 IP 校验并**把校验过的 IP 固定到连接上**（DNS rebinding 防护），
  只允许 http(s) / 80 / 443，拒绝内网、环回、链路本地、CGNAT 与云 metadata 地址；
  遵守 robots.txt；最多 5 页、单页 2 MB、单页 10 秒；正文去掉脚本与样式后截断到 8000 字。
* :class:`EnrichmentService` —— 合并两类来源，任一来失败只置 ``partial=True``，不向调用方抛错；
  完整结果按企业写入 Redis 7 天。

两类结果统一为 :class:`SourceDoc`（``source_type`` / ``ref`` / ``fetched_at`` /
``content_hash`` / ``text``）。
"""

from __future__ import annotations

import gzip
import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import zlib
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

__all__ = [
    "BLOCKED_NETWORKS",
    "CACHE_TTL_S",
    "DEFAULT_PAGE_PATHS",
    "MAX_BYTES",
    "MAX_PAGES",
    "MAX_REDIRECTS",
    "MAX_SECONDS",
    "TEXT_LIMIT",
    "BusinessRegistryClient",
    "EnrichmentResult",
    "EnrichmentService",
    "FetchOutcome",
    "FetchResponse",
    "HttpRegistryTransport",
    "InMemorySourceCache",
    "LookupResult",
    "RedisSourceCache",
    "RegistryConfig",
    "RegistryConfigError",
    "RegistryRecord",
    "ResolvedTarget",
    "ResponseTooLarge",
    "SiteFetchResult",
    "SourceDoc",
    "StdlibTransport",
    "StubRegistryTransport",
    "TransportFailure",
    "UnsafeTargetError",
    "WebsiteFetcher",
    "default_resolve",
    "html_to_text",
    "resolve_target",
]

MAX_BYTES = 2 * 1024 * 1024
MAX_SECONDS = 10.0
MAX_PAGES = 5
TEXT_LIMIT = 8000
CACHE_TTL_S = 7 * 24 * 3600
MAX_REDIRECTS = 3
ROBOTS_MAX_BYTES = 512 * 1024
REGISTRY_MAX_BYTES = 1024 * 1024

DEFAULT_PAGE_PATHS: tuple[str, ...] = ("/", "/about", "/about-us", "/company", "/contact")
ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
USER_AGENT = "sai-enrich/1.0 (+https://example.invalid/sai-enrich)"
USER_AGENT_TOKEN = "sai-enrich"

_RegistrableHost = str

# 明确拒绝的网段。ipaddress 的 is_private 已覆盖大部分，但 CGNAT（100.64/10）、
# 文档网段与 NAT64 / 6to4 前缀在 3.12 上并非全部为 private，这里逐一列出，避免依赖解释器版本。
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/96",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")
_USCC_RE = re.compile(r"^[0-9A-HJ-NPQRTUWXY]{18}$")
_SCRIPT_RE = re.compile(r"(?is)<(script|style|noscript|template|svg)\b[^>]*>.*?</\1\s*>")
_COMMENT_RE = re.compile(r"(?s)<!--.*?-->")
_TAG_RE = re.compile(r"(?s)<[^>]*>")
_SPACE_RE = re.compile(r"\s+")
_CHARSET_RE = re.compile(r"charset\s*=\s*\"?([\w.:-]+)", re.IGNORECASE)
_JSON_ERROR_HINTS = ("transport_error", "invalid_response", "timeout", "not_configured")

Resolver = Callable[[str], Sequence[str]]


# --------------------------------------------------------------------------- #
# 公共数据结构
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SourceDoc:
    """统一来源文档。text 已去脚本/样式并截断到 8000 字。"""

    source_type: str
    ref: str
    fetched_at: str
    content_hash: str
    text: str

    def as_dict(self) -> dict[str, str]:
        return {
            "source_type": self.source_type,
            "ref": self.ref,
            "fetched_at": self.fetched_at,
            "content_hash": self.content_hash,
            "text": self.text,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceDoc:
        return cls(
            source_type=str(data["source_type"]),
            ref=str(data["ref"]),
            fetched_at=str(data["fetched_at"]),
            content_hash=str(data["content_hash"]),
            text=str(data["text"]),
        )


# --------------------------------------------------------------------------- #
# SSRF 防护：URL 校验、DNS 解析、IP 固定
# --------------------------------------------------------------------------- #
class UnsafeTargetError(Exception):
    """目标不是公网 http(s)、端口越界，或解析结果含非公网地址。"""


@dataclass(frozen=True)
class ResolvedTarget:
    """一次抓取的最终目标：主机名用于 Host/SNI，IP 已校验并固定。"""

    url: str
    scheme: str
    host: str
    port: int
    path: str
    ip: str

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        return self.host if self.port == default else f"{self.host}:{self.port}"


def default_resolve(host: str) -> list[str]:
    """A/AAAA 全部解析结果；失败时抛 OSError。"""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    results: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in results:
            results.append(address)
    return results


def is_public_address(address: str) -> bool:
    """地址是否可以安全访问：必须能被解析为 IP，且不在任何拒绝网段内。"""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return False
    return not any(ip in network for network in BLOCKED_NETWORKS)


def _literal_ip(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host:
        raise UnsafeTargetError("missing host")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:  # pragma: no cover - 触发条件依赖具体域名
            raise UnsafeTargetError("host is not a valid IDN") from exc
    return host


def resolve_target(url: str, resolver: Resolver = default_resolve) -> ResolvedTarget:
    """校验 URL 并把解析出的公网 IP 固定下来，后续连接只用这个 IP。

    任何一步不通过都抛 :class:`UnsafeTargetError`，调用方不得退化为「再解析一次」。
    """
    if not isinstance(url, str) or not url.strip():
        raise UnsafeTargetError("empty url")
    if any(ord(ch) < 0x21 or ch in "\\" for ch in url):
        raise UnsafeTargetError("control character or backslash in url")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeTargetError(f"malformed url: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError(f"scheme {scheme or '(none)'} is not allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("credentials in url are not allowed")
    try:
        port = parts.port
    except ValueError:
        raise UnsafeTargetError("invalid port") from None
    try:
        raw_host = parts.hostname or ""
    except ValueError as exc:
        raise UnsafeTargetError(f"malformed host: {exc}") from None
    host = _normalize_host(raw_host)
    if _literal_ip(host) is None and not _HOST_RE.match(host):
        raise UnsafeTargetError("invalid host syntax")
    if port is not None and port not in ALLOWED_PORTS:
        raise UnsafeTargetError(f"port {port} is not allowed")
    if port is not None and (port == 80) != (scheme == "http"):
        raise UnsafeTargetError(f"port {port} does not match scheme {scheme}")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)

    literal = _literal_ip(host)
    if literal is not None:
        addresses: list[str] = [literal]
    else:
        try:
            addresses = list(resolver(host))
        except (OSError, UnicodeError) as exc:
            raise UnsafeTargetError(f"dns resolution failed for {host}") from exc
    if not addresses:
        raise UnsafeTargetError(f"{host} resolved to no address")
    # fail closed：只要有任一解析结果落在非公网，就整体拒绝，避免轮询到内网 A 记录。
    for address in addresses:
        if not is_public_address(address):
            raise UnsafeTargetError(f"{host} resolves to non-public address {address}")

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return ResolvedTarget(
        url=url,
        scheme=scheme,
        host=host,
        port=effective_port,
        path=path,
        ip=addresses[0],
    )


# --------------------------------------------------------------------------- #
# 传输层
# --------------------------------------------------------------------------- #
class FetchTimeout(Exception):
    """单页超过 10 秒（总预算）被中止。"""


class ResponseTooLarge(Exception):
    """单页超过 2 MB 被中止。"""


class TransportFailure(Exception):
    """连接、TLS 或协议层错误。"""


@dataclass(frozen=True)
class FetchResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class Transport(Protocol):
    def get(self, target: ResolvedTarget, *, deadline: float, max_bytes: int) -> FetchResponse: ...


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """连接固定 IP，但 TLS 校验与 SNI 仍针对原始主机名（防 DNS rebinding 且不削弱证书校验）。"""

    def __init__(
        self,
        ip: str,
        port: int,
        *,
        server_hostname: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(ip, port, timeout=timeout, context=context)
        self._server_hostname = server_hostname
        self._pin_context = context

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._pin_context.wrap_socket(sock, server_hostname=self._server_hostname)
        except Exception:
            sock.close()
            raise


class StdlibTransport:
    """标准库 http.client 实现的传输层：固定 IP、流式读取、按预算中止。"""

    def __init__(
        self,
        *,
        user_agent: str = USER_AGENT,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._user_agent = user_agent
        self._ssl_context = ssl_context

    def get(self, target: ResolvedTarget, *, deadline: float, max_bytes: int) -> FetchResponse:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchTimeout("deadline exceeded before connect")
        headers = {
            "Host": target.host_header,
            "User-Agent": self._user_agent,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        conn: http.client.HTTPConnection
        if target.scheme == "https":
            context = self._ssl_context or ssl.create_default_context()
            conn = _PinnedHTTPSConnection(
                target.ip,
                target.port,
                server_hostname=target.host,
                timeout=remaining,
                context=context,
            )
        else:
            conn = http.client.HTTPConnection(target.ip, target.port, timeout=remaining)
        try:
            try:
                conn.request("GET", target.path, headers=headers)
                response = conn.getresponse()
            except TimeoutError as exc:
                raise FetchTimeout(f"timeout: {exc}") from exc
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                raise TransportFailure(type(exc).__name__) from exc

            declared = response.getheader("Content-Length")
            if declared is not None and declared.strip().isdigit() and int(declared) > max_bytes:
                raise ResponseTooLarge(f"content-length {declared} > {max_bytes}")

            chunks: list[bytes] = []
            total = 0
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise FetchTimeout("deadline exceeded while reading body")
                if conn.sock is not None:
                    conn.sock.settimeout(left)
                try:
                    chunk = response.read(65536)
                except TimeoutError as exc:
                    raise FetchTimeout(f"timeout while reading: {exc}") from exc
                except (OSError, http.client.HTTPException) as exc:
                    raise TransportFailure(type(exc).__name__) from exc
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ResponseTooLarge(f"body exceeds {max_bytes} bytes")
                chunks.append(chunk)
            headers = {key.lower(): value for key, value in response.getheaders()}
            body = _decompress(b"".join(chunks), headers.get("content-encoding", ""), max_bytes)
            return FetchResponse(status=response.status, headers=headers, body=body)
        finally:
            conn.close()


def _decompress(body: bytes, encoding: str, max_bytes: int) -> bytes:
    """服务端无视 identity 仍然压缩时正确解码；解压后再按 2 MB 预算校验，防压缩炸弹。"""
    encoding = encoding.strip().lower()
    if not encoding or encoding == "identity":
        return body
    try:
        if encoding in {"gzip", "x-gzip"}:
            data = gzip.decompress(body)
        elif encoding == "deflate":
            try:
                data = zlib.decompress(body)
            except zlib.error:
                data = zlib.decompress(body, -zlib.MAX_WBITS)
        else:
            raise TransportFailure(f"unsupported content-encoding {encoding}")
    except (OSError, EOFError, zlib.error) as exc:
        raise TransportFailure(f"invalid {encoding} body") from exc
    if len(data) > max_bytes:
        raise ResponseTooLarge(f"decompressed body exceeds {max_bytes} bytes")
    return data


# --------------------------------------------------------------------------- #
# 正文抽取
# --------------------------------------------------------------------------- #
def _decode(body: bytes, content_type: str | None) -> str:
    charset = "utf-8"
    if content_type:
        match = _CHARSET_RE.search(content_type)
        if match:
            charset = match.group(1)
    try:
        return body.decode(charset, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def html_to_text(body: bytes, content_type: str | None = None, *, limit: int = TEXT_LIMIT) -> str:
    """去脚本、样式、注释与标签，反转义实体，压缩空白并截断到 limit 个字。"""
    raw = _decode(body, content_type)
    raw = _SCRIPT_RE.sub(" ", raw)
    raw = _COMMENT_RE.sub(" ", raw)
    raw = _TAG_RE.sub(" ", raw)
    text = html.unescape(raw)
    text = _SPACE_RE.sub(" ", text).strip()
    return text[:limit]


def _is_textual(content_type: str) -> bool:
    mime = content_type.split(";", 1)[0].strip().lower()
    return mime.startswith("text/") or mime in {"application/xhtml+xml", "application/xml", "application/json"}


def utc_now_iso() -> str:
    return datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# 工商登记适配器
# --------------------------------------------------------------------------- #
class RegistryConfigError(Exception):
    """配置缺失或端点不是允许的境内服务商。"""


class RegistryTransport(Protocol):
    def fetch(
        self,
        *,
        base_url: str,
        api_key: str,
        params: Mapping[str, str],
        timeout_s: float,
    ) -> Mapping[str, Any] | None: ...


def _parse_http_url(url: str) -> tuple[str, str, int, str]:
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeTargetError(f"malformed url: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise RegistryConfigError("registry endpoint must be http(s)")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise RegistryConfigError("registry endpoint has no host")
    try:
        port = parts.port
    except ValueError:
        raise RegistryConfigError("registry endpoint has an invalid port") from None
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return scheme, host, port or (443 if scheme == "https" else 80), path


def assert_domestic_endpoint(base_url: str, allowlist: Iterable[str] = ()) -> str:
    """只允许境内服务商：显式白名单，或 ICP 备案的 ``.cn`` 域名；且必须 https。

    白名单来自部署方配置（``SAI_REGISTRY_ALLOWED_HOSTS``），不是代码常量，
    因此不会把某个具体厂商写死；未列入白名单的境外域名一律拒绝。
    """
    scheme, host, _, _ = _parse_http_url(base_url)
    if scheme != "https":
        raise RegistryConfigError("registry endpoint must use https")
    allowed = {item.strip().lower().rstrip(".") for item in allowlist if item.strip()}
    if host in allowed or host.endswith(".cn"):
        return host
    raise RegistryConfigError(
        "registry endpoint host is not an approved domestic provider "
        "(set SAI_REGISTRY_ALLOWED_HOSTS for a domestic .com/.net provider)"
    )


@dataclass(frozen=True)
class RegistryConfig:
    base_url: str
    api_key: str = field(repr=False)
    timeout_s: float = 10.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> RegistryConfig:
        source = os.environ if env is None else env
        missing = [
            name
            for name in ("SAI_REGISTRY_BASE_URL", "SAI_REGISTRY_API_KEY")
            if not source.get(name, "").strip()
        ]
        if missing:
            raise RegistryConfigError(f"missing required environment variables: {', '.join(missing)}")
        base_url = source["SAI_REGISTRY_BASE_URL"].strip()
        api_key = source["SAI_REGISTRY_API_KEY"].strip()
        allowlist = [item for item in source.get("SAI_REGISTRY_ALLOWED_HOSTS", "").split(",") if item.strip()]
        assert_domestic_endpoint(base_url, allowlist)
        return cls(base_url=base_url, api_key=api_key)


@dataclass(frozen=True)
class RegistryRecord:
    name: str
    uscc: str
    established_on: str
    status: str
    company_type: str
    industry: str
    registry_city: str
    business_scope: str
    insured_persons: str

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> RegistryRecord:
        record = cls(
            name=str(payload.get("name", "")).strip(),
            uscc=str(payload.get("uscc", "")).strip().upper(),
            established_on=str(payload.get("established_on", "")).strip(),
            status=str(payload.get("status", "")).strip(),
            company_type=str(payload.get("company_type", "")).strip(),
            industry=str(payload.get("industry", "")).strip(),
            registry_city=str(payload.get("registry_city", "")).strip(),
            business_scope=str(payload.get("business_scope", "")).strip(),
            insured_persons=str(payload.get("insured_persons", "")).strip(),
        )
        if not record.name or not record.uscc:
            raise ValueError("registry payload is missing name or uscc")
        if not _USCC_RE.match(record.uscc):
            raise ValueError("registry payload has a malformed uscc")
        return record

    def as_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "uscc": self.uscc,
            "established_on": self.established_on,
            "status": self.status,
            "company_type": self.company_type,
            "industry": self.industry,
            "registry_city": self.registry_city,
            "business_scope": self.business_scope,
            "insured_persons": self.insured_persons,
        }


class StubRegistryTransport:
    """接口桩：读取 10 家虚构企业，按名称（归一化后）或信用代码匹配，并记录调用次数。"""

    def __init__(self, records: Iterable[Mapping[str, Any]] | None = None, *, path: str | None = None) -> None:
        if records is None:
            if path is None:
                path = os.path.join(os.path.dirname(__file__), "stub_registry.json")
            with open(path, encoding="utf-8") as handle:
                payload = json.load(handle)
            raw = payload["companies"]
            if not isinstance(raw, list):  # pragma: no cover - 数据文件错误
                raise ValueError("stub_registry.json must contain a companies list")
            records = raw
        self.calls = 0
        self._records: list[Mapping[str, Any]] = list(records)

    def fetch(
        self,
        *,
        base_url: str,
        api_key: str,
        params: Mapping[str, str],
        timeout_s: float,
    ) -> Mapping[str, Any] | None:
        self.calls += 1
        name = normalize_company_name(params.get("name", ""))
        uscc = params.get("uscc", "").strip().upper()
        for record in self._records:
            record_name = normalize_company_name(str(record.get("name", "")))
            record_uscc = str(record.get("uscc", "")).strip().upper()
            if uscc and record_uscc == uscc:
                return record
            if name and record_name == name:
                return record
        return None


class HttpRegistryTransport:
    """真实工商服务商传输层（只被部署方配置的端点调用，不接收用户输入 URL）。"""

    def __init__(self, *, user_agent: str = USER_AGENT) -> None:
        self._user_agent = user_agent

    def fetch(
        self,
        *,
        base_url: str,
        api_key: str,
        params: Mapping[str, str],
        timeout_s: float,
    ) -> Mapping[str, Any] | None:
        scheme, host, port, path = _parse_http_url(base_url)
        query = "&".join(f"{key}={quote_value(value)}" for key, value in sorted(params.items()))
        full_path = f"{path}?{query}" if query else path
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=timeout_s, context=ssl.create_default_context()
            )
        else:  # 仅用于部署方自建的内网/测试端点；from_env 只接受 https。
            conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
        try:
            conn.request(
                "GET",
                full_path,
                headers={
                    "Host": host,
                    "User-Agent": self._user_agent,
                    "Accept": "application/json",
                    "X-API-Key": api_key,
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            body = response.read(REGISTRY_MAX_BYTES + 1)
            if len(body) > REGISTRY_MAX_BYTES:
                raise TransportFailure("registry response too large")
            if response.status == 404:
                return None
            if response.status != 200:
                raise TransportFailure(f"registry http {response.status}")
            payload = json.loads(body.decode("utf-8"))
            if isinstance(payload, Mapping) and isinstance(payload.get("data"), Mapping):
                data = payload["data"]
                return data if isinstance(data, Mapping) else None
            return payload if isinstance(payload, Mapping) else None
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
            raise TransportFailure(type(exc).__name__) from exc
        finally:
            conn.close()


def quote_value(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")


def normalize_company_name(name: str) -> str:
    """全角空格、大小写、括号与多余空白归一，便于桩与真实接口的模糊匹配。"""
    text = name.strip().replace("\u3000", " ")
    text = text.replace("（", "(").replace("）", ")")
    text = _SPACE_RE.sub("", text)
    return text.casefold()


@dataclass(frozen=True)
class LookupResult:
    doc: SourceDoc | None
    error: str | None


class BusinessRegistryClient:
    """按名称或统一社会信用代码查询登记信息；配置只来自环境变量。"""

    def __init__(
        self,
        *,
        transport: RegistryTransport | None = None,
        config: RegistryConfig | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self._transport: RegistryTransport = transport or StubRegistryTransport()
        self._config = config
        self._timeout_s = config.timeout_s if config is not None else timeout_s

    @classmethod
    def from_env(
        cls,
        *,
        transport: RegistryTransport | None = None,
        env: Mapping[str, str] | None = None,
    ) -> tuple[BusinessRegistryClient, RegistryConfig]:
        config = RegistryConfig.from_env(env)
        return cls(transport=transport or HttpRegistryTransport(), config=config), config

    @property
    def base_url(self) -> str:
        return self._config.base_url if self._config is not None else "stub://local"

    def query(self, *, name: str | None = None, uscc: str | None = None) -> LookupResult:
        clean_name = (name or "").strip()
        clean_uscc = (uscc or "").strip().upper()
        if bool(clean_name) == bool(clean_uscc):
            raise ValueError("provide exactly one of name or uscc")
        base_url = self._config.base_url if self._config is not None else "stub://local"
        api_key = self._config.api_key if self._config is not None else ""
        try:
            payload = self._transport.fetch(
                base_url=base_url,
                api_key=api_key,
                params={"name": clean_name, "uscc": clean_uscc},
                timeout_s=self._timeout_s,
            )
            if payload is None:
                return LookupResult(None, "registry: no matching record")
            record = RegistryRecord.from_payload(payload)
        except (RegistryConfigError, TransportFailure, ValueError) as exc:
            return LookupResult(None, f"registry: {type(exc).__name__}")
        except Exception as exc:  # noqa: BLE001 - 任一来源失败都不得抛给用户
            return LookupResult(None, f"registry: unexpected {type(exc).__name__}")
        return LookupResult(_record_to_doc(record), None)


def _record_to_doc(record: RegistryRecord) -> SourceDoc:
    canonical = json.dumps(record.as_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    text = (
        f"登记名称：{record.name} | 统一社会信用代码：{record.uscc} | 成立日期：{record.established_on} | "
        f"登记状态：{record.status} | 企业类型：{record.company_type} | 所属行业：{record.industry} | "
        f"登记机关所在城市：{record.registry_city} | 经营范围：{record.business_scope} | "
        f"参保人数区间：{record.insured_persons}"
    )
    return SourceDoc(
        source_type="registry",
        ref=record.uscc,
        fetched_at=utc_now_iso(),
        content_hash=_sha256_hex(canonical.encode("utf-8")),
        text=text[:TEXT_LIMIT],
    )


# --------------------------------------------------------------------------- #
# 官网抓取
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class FetchOutcome:
    doc: SourceDoc | None
    partial: bool
    error: str | None
    status: int | None = None
    url: str | None = None


@dataclass(frozen=True)
class SiteFetchResult:
    docs: tuple[SourceDoc, ...] = ()
    partial: bool = False
    errors: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    pages_fetched: int = 0


@dataclass(frozen=True)
class _Page:
    target: ResolvedTarget
    status: int
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class _RobotsRule:
    pattern: str
    allow: bool
    matcher: re.Pattern[str] = field(compare=False)

    @property
    def weight(self) -> int:
        return len(self.pattern)


def _compile_robots_pattern(pattern: str) -> re.Pattern[str]:
    """支持 ``*`` 与行尾 ``$``（RFC 9309 的 wildcard），而不是只做 startswith。"""
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    expression = ".*".join(re.escape(part) for part in body.split("*"))
    return re.compile("^" + expression + ("$" if anchored else ""), re.DOTALL)


class RobotsRules:
    """robots.txt 规则集：按 UA 分组、最长匹配优先、同长时 Allow 优先。"""

    def __init__(self, rules: Sequence[_RobotsRule]) -> None:
        self._rules = tuple(rules)

    @property
    def rules(self) -> tuple[_RobotsRule, ...]:
        return self._rules

    @classmethod
    def parse(cls, text: str, *, product: str = USER_AGENT_TOKEN) -> RobotsRules:
        groups: list[tuple[list[str], list[_RobotsRule]]] = []
        agents: list[str] = []
        rules: list[_RobotsRule] = []
        seen_rule = False
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            name, _, value = line.partition(":")
            name = name.strip().lower()
            value = value.strip()
            if name == "user-agent":
                if seen_rule:
                    groups.append((agents, rules))
                    agents, rules, seen_rule = [], [], False
                if value:
                    agents.append(value.lower())
            elif name in {"allow", "disallow"} and agents:
                seen_rule = True
                if not value:
                    continue  # 空 Disallow = 不限制；空 Allow 无意义
                pattern = value if value.startswith(("/", "*")) else f"/{value}"
                rules.append(_RobotsRule(pattern, name == "allow", _compile_robots_pattern(pattern)))
        if agents:
            groups.append((agents, rules))
        product = product.lower()
        specific = [
            group_rules
            for group_agents, group_rules in groups
            if any(agent == product or agent.split("/")[0] == product for agent in group_agents)
        ]
        if not specific:
            specific = [group_rules for group_agents, group_rules in groups if "*" in group_agents]
        return cls([rule for group_rules in specific for rule in group_rules])

    def allows(self, path: str) -> bool:
        target = path or "/"
        best: _RobotsRule | None = None
        for rule in self._rules:
            if not rule.matcher.match(target):
                continue
            if best is None or rule.weight > best.weight or (rule.weight == best.weight and rule.allow):
                best = rule
        return True if best is None else best.allow


@dataclass
class _RobotsRules:
    rules: RobotsRules | None
    deny_all: bool
    error: str | None

    def allows(self, path: str) -> bool:
        if self.deny_all:
            return False
        if self.rules is None:
            return True
        return self.rules.allows(path)


class WebsiteFetcher:
    """只抓登记官网域名下的公开页；所有网络访问都经过 :func:`resolve_target`。"""

    def __init__(
        self,
        *,
        transport: Transport | None = None,
        resolver: Resolver = default_resolve,
        max_bytes: int = MAX_BYTES,
        max_seconds: float = MAX_SECONDS,
        max_pages: int = MAX_PAGES,
        max_redirects: int = MAX_REDIRECTS,
        text_limit: int = TEXT_LIMIT,
    ) -> None:
        self._transport: Transport = transport or StdlibTransport()
        self._resolver = resolver
        self._max_bytes = max_bytes
        self._max_seconds = max_seconds
        self._max_pages = max_pages
        self._max_redirects = max_redirects
        self._text_limit = text_limit
        self._robots: dict[tuple[str, str, int], _RobotsRules] = {}

    # -- 单页 ------------------------------------------------------------- #
    def fetch_page(self, url: str, *, allowed_hosts: Collection[str] | None = None) -> FetchOutcome:
        page, error, partial = self._request(url, max_bytes=self._max_bytes, allowed_hosts=allowed_hosts)
        if page is None:
            return FetchOutcome(None, partial, error, None, url)
        if not 200 <= page.status < 300:
            return FetchOutcome(None, True, f"http_{page.status}", page.status, page.target.url)
        content_type = page.headers.get("content-type", "")
        if content_type and not _is_textual(content_type):
            return FetchOutcome(None, True, f"unsupported_content_type:{content_type.split(';')[0].strip()}",
                                page.status, page.target.url)
        text = html_to_text(page.body, content_type, limit=self._text_limit)
        if not text:
            return FetchOutcome(None, True, "empty_body", page.status, page.target.url)
        doc = SourceDoc(
            source_type="website",
            ref=page.target.url,
            fetched_at=utc_now_iso(),
            content_hash=_sha256_hex(page.body),
            text=text,
        )
        return FetchOutcome(doc, False, None, page.status, page.target.url)

    # -- 整站（首页 + 关于我们类页面） ------------------------------------ #
    def fetch_site(
        self,
        website: str,
        *,
        allowed_hosts: Collection[str] | None = None,
        paths: Sequence[str] = DEFAULT_PAGE_PATHS,
    ) -> SiteFetchResult:
        base = normalize_website(website)
        if base is None:
            return SiteFetchResult(partial=True, errors=("website: invalid url",))
        base_host = (urlsplit(base).hostname or "").lower()
        allowed = {host.lower().rstrip(".") for host in (allowed_hosts or ())}
        if allowed and not ({base_host, _www_variant(base_host)} & allowed):
            return SiteFetchResult(
                partial=True,
                errors=(f"website: host {base_host} is not the registered domain",),
            )
        base_parts = urlsplit(base)
        origin = f"{base_parts.scheme}://{base_parts.netloc}"
        base_dir = base if base.endswith("/") else base.rsplit("/", 1)[0] + "/"
        robots = self._robots_for(origin, allowed_hosts=allowed_hosts)
        errors: list[str] = []
        skipped: list[str] = []
        docs: list[SourceDoc] = []
        partial = False
        if robots.error:
            partial = True
            errors.append(robots.error)
        attempts = 0
        for path in paths:
            if attempts >= self._max_pages:
                break
            attempts += 1
            page_url = urljoin(base_dir, path.lstrip("/"))
            split = urlsplit(page_url)
            page_path = split.path or "/"
            if split.query:
                page_path = f"{page_path}?{split.query}"
            if not robots.allows(page_path):
                skipped.append(f"robots_disallow:{page_path}")
                continue
            outcome = self.fetch_page(
                page_url,
                allowed_hosts=allowed if allowed else None,
            )
            if outcome.doc is not None:
                docs.append(outcome.doc)
            elif outcome.error:
                errors.append(f"website{page_path}: {outcome.error}")
                if outcome.error.startswith("blocked:"):
                    partial = True
                    break
            partial = partial or outcome.partial
        return SiteFetchResult(
            docs=tuple(docs),
            partial=partial,
            errors=tuple(errors),
            skipped=tuple(skipped),
            pages_fetched=len(docs),
        )

    # -- 内部 ------------------------------------------------------------- #
    def _request(
        self,
        url: str,
        *,
        max_bytes: int,
        allowed_hosts: Collection[str] | None = None,
    ) -> tuple[_Page | None, str | None, bool]:
        current = url
        allowed = {host.lower().rstrip(".") for host in (allowed_hosts or ())}
        for hop in range(self._max_redirects + 1):
            try:
                target = resolve_target(current, self._resolver)
            except UnsafeTargetError as exc:
                return None, f"blocked: {exc}", True
            if allowed:
                hosts = {target.host, _www_variant(target.host)}
                if not (hosts & allowed):
                    return None, f"blocked: host {target.host} is outside the registered domain", True
            deadline = time.monotonic() + self._max_seconds
            try:
                response = self._transport.get(target, deadline=deadline, max_bytes=max_bytes)
            except FetchTimeout:
                return None, "timeout", True
            except ResponseTooLarge:
                return None, "too_large", True
            except TransportFailure as exc:
                return None, f"transport: {exc}", True
            except Exception as exc:  # noqa: BLE001 - 传输层异常一律折算为 partial
                return None, f"transport: unexpected {type(exc).__name__}", True
            if time.monotonic() - (deadline - self._max_seconds) > self._max_seconds:
                return None, "timeout", True
            if len(response.body) > max_bytes:
                return None, "too_large", True
            if response.status in REDIRECT_STATUSES:
                location = response.headers.get("location")
                if not location:
                    return None, "redirect_without_location", True
                if hop >= self._max_redirects:
                    return None, "too_many_redirects", True
                current = urljoin(target.url, location)
                continue
            return _Page(target, response.status, response.headers, response.body), None, False
        return None, "too_many_redirects", True

    def _robots_for(self, origin: str, *, allowed_hosts: Collection[str] | None = None) -> _RobotsRules:
        parts = urlsplit(origin)
        key = (parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80))
        cached = self._robots.get(key)
        if cached is not None:
            return cached
        page, error, _ = self._request(
            f"{origin}/robots.txt",
            max_bytes=ROBOTS_MAX_BYTES,
            allowed_hosts=allowed_hosts,
        )
        rules: _RobotsRules
        if page is None:
            if error and error.startswith("blocked:"):
                rules = _RobotsRules(None, True, f"robots: {error}")
            elif error == "timeout":
                rules = _RobotsRules(None, True, "robots: timeout")
            else:
                rules = _RobotsRules(None, True, f"robots: {error or 'unavailable'}")
        elif page.status in {401, 403}:
            rules = _RobotsRules(None, True, f"robots: http_{page.status}")
        elif page.status in {404, 410} or 400 <= page.status < 500:
            rules = _RobotsRules(None, False, None)
        elif page.status != 200:
            rules = _RobotsRules(None, True, f"robots: http_{page.status}")
        else:
            robots_text = _decode(page.body, page.headers.get("content-type"))
            rules = _RobotsRules(RobotsRules.parse(robots_text), False, None)
        self._robots[key] = rules
        return rules


def _www_variant(host: str) -> str:
    return host[4:] if host.startswith("www.") else f"www.{host}"


def normalize_website(website: str) -> str | None:
    """把线索里的官网补全为绝对 URL；明显不是 http(s) 的返回 None。"""
    text = (website or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = f"https://{text}"
    parts = urlsplit(text)
    if parts.scheme.lower() not in ALLOWED_SCHEMES or not parts.hostname:
        return None
    if parts.username or parts.password:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        return None
    netloc = f"{host}:{port}" if port else host
    path = parts.path or "/"
    return f"{parts.scheme.lower()}://{netloc}{path}"


# --------------------------------------------------------------------------- #
# 缓存
# --------------------------------------------------------------------------- #
class SourceCache(Protocol):
    def get(self, key: str) -> str | None: ...

    def set(self, key: str, value: str, ttl_s: int) -> None: ...


class RedisLike(Protocol):
    def get(self, name: str) -> bytes | str | None: ...

    def set(self, name: str, value: str, *, ex: int) -> object: ...


class InMemorySourceCache:
    """Redis 语义的内存实现（可注入时钟），用于单测与无 Redis 的离线环境。"""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._data: dict[str, tuple[str, float]] = {}

    def get(self, key: str) -> str | None:
        item = self._data.get(key)
        if item is None:
            return None
        value, expires = item
        if expires <= self._clock():
            self._data.pop(key, None)
            return None
        return value

    def set(self, key: str, value: str, ttl_s: int) -> None:
        self._data[key] = (value, self._clock() + ttl_s)

    def ttl(self, key: str) -> float:
        item = self._data.get(key)
        if item is None:
            return -2.0
        return max(0.0, item[1] - self._clock())


class RedisSourceCache:
    """Redis 7 天缓存：``SET key value EX 604800``，值是不含密钥的 JSON。"""

    def __init__(self, client: RedisLike) -> None:
        self._client = client

    def get(self, key: str) -> str | None:
        value = self._client.get(key)
        if value is None:
            return None
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return value

    def set(self, key: str, value: str, ttl_s: int) -> None:
        self._client.set(key, value, ex=ttl_s)


# --------------------------------------------------------------------------- #
# 编排
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class EnrichmentResult:
    docs: tuple[SourceDoc, ...] = ()
    partial: bool = False
    errors: tuple[str, ...] = ()
    cached: bool = False
    cache_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "docs": [doc.as_dict() for doc in self.docs],
            "partial": self.partial,
            "errors": list(self.errors),
            "cached": self.cached,
            "cache_key": self.cache_key,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EnrichmentResult:
        docs = tuple(SourceDoc.from_dict(item) for item in data.get("docs", []))
        return cls(
            docs=docs,
            partial=bool(data.get("partial", False)),
            errors=tuple(str(item) for item in data.get("errors", [])),
            cached=bool(data.get("cached", False)),
            cache_key=str(data.get("cache_key", "")),
        )


class EnrichmentService:
    """线索企业补全：工商登记 + 官网公开页，合并成 SourceDoc 列表并写 7 天缓存。"""

    def __init__(
        self,
        *,
        registry: BusinessRegistryClient,
        fetcher: WebsiteFetcher | None = None,
        cache: SourceCache | None = None,
        ttl_s: int = CACHE_TTL_S,
        page_paths: Sequence[str] = DEFAULT_PAGE_PATHS,
        max_pages: int = MAX_PAGES,
    ) -> None:
        self._registry = registry
        self._fetcher = fetcher or WebsiteFetcher()
        self._cache = cache if cache is not None else InMemorySourceCache()
        self._ttl_s = ttl_s
        self._page_paths = tuple(page_paths)
        self._max_pages = max_pages

    @staticmethod
    def cache_key_for(company_key: str, *, name: str, uscc: str, website: str | None) -> str:
        site = normalize_website(website or "") or (website or "").strip()
        identity = "\x00".join([company_key.strip(), name.strip(), uscc.strip().upper(), site])
        return f"sai:enrich:v1:{_sha256_hex(identity.encode('utf-8'))}"

    def enrich(
        self,
        company_key: str,
        *,
        name: str,
        uscc: str,
        website: str | None = None,
    ) -> EnrichmentResult:
        key = self.cache_key_for(company_key, name=name, uscc=uscc, website=website)
        cached = self._read_cache(key)
        if cached is not None:
            return cached

        docs: list[SourceDoc] = []
        errors: list[str] = []
        partial = False
        lookup: LookupResult | None
        if uscc.strip():
            lookup = self._registry.query(uscc=uscc)
        elif name.strip():
            lookup = self._registry.query(name=name)
        else:
            lookup = None
            partial = True
            errors.append("query: name and uscc are both empty")
        if lookup is not None and lookup.doc is None and uscc.strip() and name.strip():
            lookup = self._registry.query(name=name)
        if lookup is not None:
            if lookup.doc is not None:
                docs.append(lookup.doc)
            if lookup.error:
                partial = True
                errors.append(lookup.error)

        if website:
            # 登记信息不可用时仍抓官网：两者互不阻塞。
            site = self._fetch_site_safely(website)
            docs.extend(site.docs)
            partial = partial or site.partial
            errors.extend(site.errors)

        result = EnrichmentResult(tuple(docs), partial, tuple(errors), False, key)
        if not partial:
            self._write_cache(key, result)
        return result

    def _fetch_site_safely(self, website: str) -> SiteFetchResult:
        try:
            return self._fetcher.fetch_site(
                website,
                allowed_hosts=_registered_hosts(website),
                paths=self._page_paths,
            )
        except Exception as exc:  # noqa: BLE001 - 抓取器自身缺陷也不得抛给用户
            return SiteFetchResult(partial=True, errors=(f"website: unexpected {type(exc).__name__}",))

    def _read_cache(self, key: str) -> EnrichmentResult | None:
        try:
            raw = self._cache.get(key)
        except Exception:  # noqa: BLE001 - 缓存不可用时退化为直连来源
            return None
        if not raw:
            return None
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if (
            not isinstance(payload, Mapping)
            or payload.get("partial")
            or not isinstance(payload.get("docs"), list)
            or not payload["docs"]
        ):
            return None
        try:
            result = EnrichmentResult.from_dict(payload)
        except (KeyError, TypeError, ValueError):
            return None
        return EnrichmentResult(result.docs, result.partial, result.errors, True, key)

    def _write_cache(self, key: str, result: EnrichmentResult) -> None:
        payload = json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        try:
            self._cache.set(key, payload, self._ttl_s)
        except Exception:  # noqa: BLE001 - 缓存写失败不影响本次结果
            return


def _registered_hosts(website: str) -> set[str]:
    normalized = normalize_website(website)
    if normalized is None:
        return set()
    host = (urlsplit(normalized).hostname or "").lower().rstrip(".")
    if not host:
        return set()
    return {host, _www_variant(host)}
