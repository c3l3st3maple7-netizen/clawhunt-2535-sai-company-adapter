"""AC1：SSRF 防护——内网 / 环回 / 链路本地 / metadata / 解析到内网的域名一律拒绝。"""

from __future__ import annotations

import sys

import pytest

from app.modules.sai.enrich.sources import (
    FetchResponse,
    FetchTimeout,
    ResolvedTarget,
    StdlibTransport,
    UnsafeTargetError,
    WebsiteFetcher,
    resolve_target,
)
from tests.conftest import PUBLIC_IP, FakePage, FakeTransport, make_resolver, ok

BLOCKED_URLS = [
    "http://127.0.0.1/",
    "http://127.1.2.3/",
    "http://10.0.0.1/",
    "http://10.255.255.254/",
    "http://172.16.0.1/",
    "http://192.168.1.10/",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://[fd00::1]/",
    "http://[::ffff:127.0.0.1]/",
]


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_private_literal_addresses_are_refused_without_any_transport_call(url: str) -> None:
    transport = FakeTransport({"/": ok()})
    fetcher = WebsiteFetcher(transport=transport, resolver=make_resolver())

    outcome = fetcher.fetch_page(url)

    assert outcome.doc is None
    assert outcome.partial is True
    assert outcome.error is not None and outcome.error.startswith("blocked:")
    assert transport.calls == [], "被拦截的目标绝不能到达传输层"


def test_domain_resolving_to_private_ip_is_refused() -> None:
    resolver = make_resolver({"internal.example.test": "10.1.2.3"})
    transport = FakeTransport({"/": ok()})

    outcome = WebsiteFetcher(transport=transport, resolver=resolver).fetch_page(
        "https://internal.example.test/"
    )

    assert outcome.doc is None and outcome.partial is True
    assert "10.1.2.3" in (outcome.error or "")
    assert transport.calls == []


def test_domain_with_any_private_answer_is_refused_fail_closed() -> None:
    """同一域名同时有公网与内网 A 记录时整体拒绝，不只挑公网那条用。"""
    resolver = make_resolver({"mixed.example.test": [PUBLIC_IP, "192.168.0.7"]})
    transport = FakeTransport({"/": ok()})

    with pytest.raises(UnsafeTargetError):
        resolve_target("https://mixed.example.test/", resolver)
    assert transport.calls == []


def test_cloud_metadata_hostname_is_refused() -> None:
    resolver = make_resolver({"metadata.google.internal": "169.254.169.254"})

    outcome = WebsiteFetcher(transport=FakeTransport(), resolver=resolver).fetch_page(
        "http://metadata.google.internal/computeMetadata/v1/"
    )

    assert outcome.doc is None and outcome.partial is True
    assert "169.254.169.254" in (outcome.error or "")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:8080/",
        "http://example.com:22/",
        "https://example.com:80/",  # 端口与协议不匹配
        "http://example.com:443/",
        "http://example.com:0/",
        "http://example.com:abc/",
        "http://example.com:70000/",
    ],
)
def test_ports_other_than_80_443_are_refused(url: str) -> None:
    transport = FakeTransport({"/": ok()})

    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page(url)

    assert outcome.doc is None and outcome.partial is True
    assert transport.calls == []


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "//example.com/",
    ],
)
def test_non_http_schemes_are_refused(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        resolve_target(url, make_resolver())


@pytest.mark.parametrize(
    "url",
    [
        "http://user:pass@example.com/",
        "http://example.com\\@127.0.0.1/",
        "http://exa mple.com/",
        "http://example.com/\r\nHost: 127.0.0.1",
    ],
)
def test_url_tricks_are_refused(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        resolve_target(url, make_resolver())


def test_trailing_dot_and_uppercase_host_are_normalized() -> None:
    resolver = make_resolver()
    target = resolve_target("HTTPS://Example.COM./about", resolver)

    assert target.host == "example.com"
    assert target.port == 443
    assert target.path == "/about"
    assert target.ip == PUBLIC_IP


def test_dns_rebinding_cannot_reach_a_second_answer() -> None:
    """解析只发生一次，连接用的就是校验过的 IP；第二次解析无从发生。"""
    answers = [PUBLIC_IP, "10.0.0.5"]
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return [answers.pop(0)] if answers else ["10.0.0.5"]

    transport = FakeTransport({"/": ok()})
    outcome = WebsiteFetcher(transport=transport, resolver=resolver).fetch_page("https://shop.example.test/")

    assert outcome.doc is not None
    assert calls == ["shop.example.test"], "一次请求只允许解析一次"
    assert [call.ip for call in transport.calls] == [PUBLIC_IP]
    assert all(call.ip != "10.0.0.5" for call in transport.calls)


def test_redirect_to_metadata_service_is_refused() -> None:
    transport = FakeTransport(
        {
            "/": FakePage(
                status=302,
                headers={"location": "http://169.254.169.254/latest/meta-data/"},
            )
        }
    )

    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page(
        "https://example.com/"
    )

    assert outcome.doc is None and outcome.partial is True
    assert "blocked" in (outcome.error or "")
    assert len(transport.calls) == 1, "重定向目标在校验阶段就被拒绝，不应再次连接"


def test_redirect_to_another_domain_is_refused_when_the_registered_domain_is_known() -> None:
    transport = FakeTransport(
        {"/": FakePage(status=301, headers={"location": "https://evil.test/collect"})}
    )
    fetcher = WebsiteFetcher(transport=transport, resolver=make_resolver())

    result = fetcher.fetch_site("https://shop.example.com", allowed_hosts={"shop.example.com"})

    assert result.docs == ()
    assert result.partial is True
    assert any("outside the registered domain" in error for error in result.errors)


def test_redirect_loop_is_capped() -> None:
    transport = FakeTransport({"/": FakePage(status=302, headers={"location": "/"})})

    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page(
        "https://example.com/"
    )

    assert outcome.partial is True
    assert outcome.error == "too_many_redirects"
    assert len(transport.calls) == 4, "首次请求 + 3 次重定向后停止"


def test_redirect_inside_the_same_domain_is_followed_and_revalidated() -> None:
    transport = FakeTransport(
        {
            "/": FakePage(status=302, headers={"location": "/home"}),
            "/home": ok(b"<html><body>home page</body></html>"),
        }
    )

    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page(
        "https://example.com/"
    )

    assert outcome.doc is not None
    assert outcome.doc.ref == "https://example.com/home"
    assert "home page" in outcome.doc.text
    assert [call.ip for call in transport.calls] == [PUBLIC_IP, PUBLIC_IP]


def test_registered_domain_guard_accepts_www_variant() -> None:
    result = WebsiteFetcher(transport=FakeTransport(), resolver=make_resolver()).fetch_site(
        "https://example.com", allowed_hosts={"example.com"}
    )

    assert result.partial is False
    assert result.docs


def test_website_pointing_at_a_different_host_is_refused_before_any_request() -> None:
    transport = FakeTransport()
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://evil.test", allowed_hosts={"example.com"}
    )

    assert result.partial is True
    assert transport.calls == []


@pytest.mark.skipif(sys.platform != "linux", reason="十进制/十六进制主机名依赖 glibc 的 inet_aton 行为")
@pytest.mark.parametrize("url", ["http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/"])
def test_alternative_ip_notations_are_refused_by_the_real_resolver(url: str) -> None:
    outcome = WebsiteFetcher(transport=FakeTransport()).fetch_page(url)
    assert outcome.doc is None and outcome.partial is True


def test_blocked_target_never_opens_a_socket() -> None:
    """即使给了真实传输层，拦截也发生在连接之前：连接 127.0.0.1 会立刻成功，但不应发生。"""

    class ExplodingTransport:
        calls = 0

        def get(self, target: ResolvedTarget, *, deadline: float, max_bytes: int) -> FetchResponse:
            self.calls += 1
            raise AssertionError("transport must not be reached")

    transport = ExplodingTransport()
    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page("http://127.0.0.1:80/")

    assert outcome.partial is True
    assert transport.calls == 0


def test_stdlib_transport_is_still_bound_by_the_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """真实传输层 + 真实解析器：metadata 地址在解析阶段被拒，不会进入 socket 连接。"""
    fetcher = WebsiteFetcher(transport=StdlibTransport(), resolver=make_resolver())
    outcome = fetcher.fetch_page("http://169.254.169.254/latest/meta-data/")
    assert outcome.partial is True
    assert "blocked" in (outcome.error or "")


def test_timeout_is_reported_as_partial_not_raised() -> None:
    transport = FakeTransport({"/": FakePage(error=FetchTimeout("slow"))})
    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page("https://example.com/")
    assert outcome.partial is True
    assert outcome.error == "timeout"


def test_localhost_hostname_is_refused_by_the_real_resolver() -> None:
    outcome = WebsiteFetcher(transport=FakeTransport()).fetch_page("http://localhost/")

    assert outcome.doc is None
    assert outcome.partial is True
    assert outcome.error is not None and outcome.error.startswith("blocked:")


@pytest.mark.parametrize("url", ["http://[::1/", "http://[fe80::1%25eth0]/", "http://exa|mple.com/"])
def test_malformed_hosts_raise_a_policy_error_instead_of_crashing(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        resolve_target(url, make_resolver())


def test_www_website_with_a_bare_registered_domain_is_allowed() -> None:
    result = WebsiteFetcher(transport=FakeTransport(), resolver=make_resolver()).fetch_site(
        "https://www.example.com", allowed_hosts={"example.com"}
    )

    assert result.partial is False
    assert result.docs
