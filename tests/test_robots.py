"""robots.txt：抓取前先取 robots.txt，被禁止的路径不抓，按 RFC 9309 处理 4xx/5xx。"""

from __future__ import annotations

from app.modules.sai.enrich.sources import FetchTimeout, WebsiteFetcher
from tests.conftest import FakePage, FakeTransport, make_resolver, ok


def robots(body: str, status: int = 200) -> FakePage:
    return FakePage(
        body=body.encode(),
        status=status,
        headers={"content-type": "text/plain; charset=utf-8"},
    )


def test_disallowed_paths_are_skipped_and_not_fetched() -> None:
    transport = FakeTransport(
        {
            "/robots.txt": robots("User-agent: *\nDisallow: /about\n"),
            "/": ok(b"<html><body>home</body></html>"),
        }
    )
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/", "/about")
    )

    assert result.partial is False
    assert [doc.ref for doc in result.docs] == ["https://example.com/"]
    assert result.skipped == ("robots_disallow:/about",)
    assert all(call.path != "/about" for call in transport.calls)


def test_robots_404_means_everything_is_allowed() -> None:
    transport = FakeTransport()  # 默认 /robots.txt → 404
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/", "/about")
    )

    assert result.partial is False
    assert len(result.docs) == 2
    assert result.skipped == ()


def test_robots_5xx_blocks_the_site_and_is_partial() -> None:
    transport = FakeTransport({"/robots.txt": robots("", status=503)})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/",)
    )

    assert result.docs == ()
    assert result.partial is True
    assert any("robots" in error and "503" in error for error in result.errors)
    assert len(transport.calls) == 1, "robots.txt 之后不应再抓取页面"


def test_robots_timeout_blocks_the_site_and_is_partial() -> None:
    transport = FakeTransport({"/robots.txt": FakePage(error=FetchTimeout("slow"))})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/",)
    )

    assert result.docs == ()
    assert result.partial is True
    assert any("robots: timeout" in error for error in result.errors)


def test_robots_403_blocks_the_site() -> None:
    transport = FakeTransport({"/robots.txt": robots("", status=403)})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/",)
    )

    assert result.docs == ()
    assert result.partial is True


def test_specific_user_agent_group_wins_over_the_wildcard_group() -> None:
    body = (
        "User-agent: *\n"
        "Disallow: /\n"
        "\n"
        "User-agent: sai-enrich\n"
        "Allow: /\n"
    )
    transport = FakeTransport({"/robots.txt": robots(body)})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/",)
    )

    assert len(result.docs) == 1
    assert result.partial is False


def test_wildcard_rules_apply() -> None:
    transport = FakeTransport({"/robots.txt": robots("User-agent: *\nDisallow: /about*\n")})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/", "/about-us", "/company")
    )

    refs = {doc.ref for doc in result.docs}
    assert "https://example.com/about-us" not in refs
    assert "https://example.com/" in refs
    assert "https://example.com/company" in refs


def test_robots_is_fetched_once_per_host_per_fetcher() -> None:
    transport = FakeTransport(
        {
            "/robots.txt": robots("User-agent: *\nDisallow: /contact\n"),
            "/": ok(),
            "/about": ok(),
            "/about-us": ok(),
        }
    )
    fetcher = WebsiteFetcher(transport=transport, resolver=make_resolver())
    fetcher.fetch_site("https://example.com", paths=("/", "/about", "/about-us"))

    robots_calls = [call for call in transport.calls if call.path == "/robots.txt"]
    assert len(robots_calls) == 1


def test_robots_query_string_specificity_is_respected() -> None:
    transport = FakeTransport({"/robots.txt": robots("User-agent: *\nDisallow: /*?print=\n")})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/?print=1", "/")
    )

    refs = [doc.ref for doc in result.docs]
    assert refs == ["https://example.com/"]


def test_user_agent_with_version_suffix_matches_the_product_token() -> None:
    body = "User-agent: sai-enrich/1.0\nDisallow: /\n"
    transport = FakeTransport({"/robots.txt": robots(body)})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/",)
    )

    assert result.docs == ()
    assert result.skipped == ("robots_disallow:/",)
