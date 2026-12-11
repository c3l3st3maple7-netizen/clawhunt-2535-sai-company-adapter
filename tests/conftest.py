"""共享测试夹具：假传输层、假解析器与本地 HTTP 服务器。"""

from __future__ import annotations

import http.server
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.modules.sai.enrich.sources import FetchResponse, ResolvedTarget

PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_2 = "93.184.216.35"


def make_resolver(mapping: Mapping[str, str | list[str]] | None = None, default: tuple[str, ...] = (PUBLIC_IP,)) -> Any:
    """可记录调用次数的解析器；mapping 可把任意主机名映射到内网地址。"""
    calls: list[str] = []

    def resolve(host: str) -> list[str]:
        calls.append(host)
        if mapping and host in mapping:
            value = mapping[host]
            return [value] if isinstance(value, str) else list(value)
        return list(default)

    resolve.calls = calls  # type: ignore[attr-defined]
    return resolve


@dataclass
class FakePage:
    body: bytes = b"<html><body><h1>Example</h1><p>Hello world</p></body></html>"
    status: int = 200
    headers: Mapping[str, str] = field(
        default_factory=lambda: {"content-type": "text/html; charset=utf-8"}
    )
    delay: float = 0.0
    error: Exception | None = None


class FakeTransport:
    """按路径返回预置响应；robots.txt 默认 404（= 允许全部）。"""

    def __init__(self, routes: Mapping[str, FakePage | Callable[..., FetchResponse]] | None = None) -> None:
        self.routes: dict[str, FakePage | Callable[..., FetchResponse]] = dict(routes or {})
        self.calls: list[ResolvedTarget] = []
        self.default = FakePage()

    def get(self, target: ResolvedTarget, *, deadline: float, max_bytes: int) -> FetchResponse:
        self.calls.append(target)
        route: FakePage | Callable[..., FetchResponse] | None = self.routes.get(target.path)
        if route is None:
            if target.path == "/robots.txt":
                route = FakePage(body=b"", status=404, headers={"content-type": "text/plain"})
            else:
                route = self.default
        if callable(route):
            return route(target, deadline, max_bytes)
        if route.error is not None:
            raise route.error
        if route.delay:
            time.sleep(route.delay)
        return FetchResponse(route.status, dict(route.headers), route.body)


def ok(body: bytes = b"<html><body>ok</body></html>") -> FakePage:
    return FakePage(body=body)


@dataclass
class LocalServer:
    base_url: str
    port: int
    routes: dict[str, tuple[int, dict[str, str], bytes]]
    requests: list[dict[str, str]] = field(default_factory=list)

    def target(self, path: str) -> ResolvedTarget:
        return ResolvedTarget(
            url=f"{self.base_url}{path}",
            scheme="http",
            host="127.0.0.1",
            port=self.port,
            path=path,
            ip="127.0.0.1",
        )


@pytest.fixture
def local_http_server() -> Iterator[LocalServer]:
    routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
    seen: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler 的接口名
            status, headers, body = routes.get(self.path.split("?")[0], (404, {}, b"missing"))
            seen.append({"path": self.path, **{key.lower(): value for key, value in self.headers.items()}})
            delay = float(headers.get("x-delay", "0"))
            if delay:
                time.sleep(delay)
            self.send_response(status)
            for key, value in headers.items():
                if key != "x-delay":
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        def log_message(self, *args: object) -> None:
            return

    class QuietServer(http.server.ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request: object, client_address: object) -> None:
            # 客户端在超额读取时主动断开（BrokenPipe）是测试预期行为，不打印堆栈。
            return

    server = QuietServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield LocalServer(f"http://127.0.0.1:{server.server_port}", server.server_port, routes, seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture(scope="session")
def redis_client() -> Iterator[Any]:
    import os

    import redis

    url = os.environ.get("REDIS_URL")
    if not url:
        pytest.skip("REDIS_URL is not set (start a Redis 7 instance to run cache integration tests)")
    client = redis.Redis.from_url(url, decode_responses=False, socket_timeout=5)
    client.ping()
    yield client
