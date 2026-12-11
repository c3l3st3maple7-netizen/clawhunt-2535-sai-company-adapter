"""AC2：单页 2 MB / 10 秒上限，超限中止且 partial=true；正文截断 8000 字。"""

from __future__ import annotations

import time

import pytest

from app.modules.sai.enrich.sources import (
    MAX_BYTES,
    MAX_SECONDS,
    TEXT_LIMIT,
    FetchTimeout,
    ResponseTooLarge,
    StdlibTransport,
    WebsiteFetcher,
    html_to_text,
)
from tests.conftest import FakePage, FakeTransport, LocalServer, make_resolver, ok

TWO_MB = 2 * 1024 * 1024


def big_page(size: int, *, wrapper: bool = True) -> bytes:
    payload = b"a" * max(0, size - 26)
    return b"<html><body>" + payload + b"</body></html>" if wrapper else payload


def test_page_exactly_at_the_2mb_limit_is_accepted() -> None:
    body = big_page(TWO_MB)
    assert len(body) == TWO_MB
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    assert outcome.doc is not None
    assert len(outcome.doc.text) == TEXT_LIMIT


def test_page_one_byte_over_the_limit_is_aborted_with_partial() -> None:
    body = big_page(TWO_MB + 1)
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    assert outcome.doc is None
    assert outcome.partial is True
    assert outcome.error == "too_large"


def test_declared_content_length_over_the_limit_aborts_before_reading() -> None:
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(error=ResponseTooLarge("declared"))}),
        resolver=make_resolver(),
    ).fetch_page("https://example.com/")

    assert outcome.partial is True and outcome.error == "too_large"


def test_response_slower_than_the_deadline_is_aborted_with_partial() -> None:
    fetcher = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(delay=0.35)}),
        resolver=make_resolver(),
        max_seconds=0.2,
    )
    started = time.monotonic()
    outcome = fetcher.fetch_page("https://example.com/")

    assert outcome.doc is None
    assert outcome.partial is True
    assert outcome.error == "timeout"
    assert time.monotonic() - started < MAX_SECONDS, "不能等满 10 秒才放弃"


def test_default_deadline_is_ten_seconds() -> None:
    assert MAX_SECONDS == 10.0


def test_real_transport_refuses_a_declared_oversized_page(local_http_server: LocalServer) -> None:
    local_http_server.routes["/huge"] = (200, {"content-type": "text/html"}, b"x" * (3 * 1024 * 1024))
    transport = StdlibTransport()
    deadline = time.monotonic() + 5

    with pytest.raises(ResponseTooLarge):
        transport.get(local_http_server.target("/huge"), deadline=deadline, max_bytes=MAX_BYTES)


def test_real_transport_stops_a_slow_response_at_the_deadline(local_http_server: LocalServer) -> None:
    local_http_server.routes["/slow"] = (200, {"content-type": "text/html", "x-delay": "3"}, b"<html>slow</html>")
    transport = StdlibTransport()
    started = time.monotonic()

    with pytest.raises((FetchTimeout, OSError)):
        transport.get(local_http_server.target("/slow"), deadline=time.monotonic() + 0.5, max_bytes=MAX_BYTES)
    assert time.monotonic() - started < 2.0


def test_real_transport_reads_a_normal_page(local_http_server: LocalServer) -> None:
    local_http_server.routes["/"] = (200, {"content-type": "text/html; charset=utf-8"}, b"<html><body>hi</body></html>")
    response = StdlibTransport().get(
        local_http_server.target("/"), deadline=time.monotonic() + 5, max_bytes=MAX_BYTES
    )

    assert response.status == 200
    assert b"hi" in response.body
    assert response.headers["content-type"].startswith("text/html")


def test_at_most_five_pages_are_fetched() -> None:
    paths = ("/", "/about", "/about-us", "/company", "/contact", "/team", "/jobs", "/news")
    transport = FakeTransport()
    result = WebsiteFetcher(transport=transport, resolver=make_resolver(), max_pages=5).fetch_site(
        "https://example.com", paths=paths
    )

    assert result.pages_fetched == 5
    page_calls = [call for call in transport.calls if call.path != "/robots.txt"]
    assert len(page_calls) == 5


def test_http_error_page_is_partial_and_not_a_source_doc() -> None:
    transport = FakeTransport({"/about": FakePage(status=404, body=b"not found")})
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com", paths=("/about",)
    )

    assert result.docs == ()
    assert result.partial is True
    assert any("http_404" in error for error in result.errors)


def test_empty_body_is_partial() -> None:
    transport = FakeTransport({"/": FakePage(body=b"<html><body>   </body></html>")})
    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page("https://example.com/")

    assert outcome.doc is None and outcome.partial is True
    assert outcome.error == "empty_body"


def test_transport_crash_is_reported_as_partial_not_raised() -> None:
    transport = FakeTransport({"/": FakePage(error=RuntimeError("boom"))})
    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page("https://example.com/")

    assert outcome.partial is True
    assert outcome.error is not None and outcome.error.startswith("transport: unexpected")


def test_text_is_cut_to_8000_characters_after_stripping_markup() -> None:
    body = ("<html><body><p>" + "企业" * 9000 + "</p></body></html>").encode()
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    assert outcome.doc is not None
    assert len(outcome.doc.text) == TEXT_LIMIT
    assert outcome.doc.text.startswith("企业企业")


def test_scripts_styles_and_comments_are_removed() -> None:
    body = (
        b"<html><head><style>.x{color:red}</style><script>alert('x')</script></head>"
        b"<body><!-- tracking --><h1>About us</h1><p>We build &amp; ship software.</p>"
        b"<script>var a=1;</script></body></html>"
    )
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    assert outcome.doc is not None
    text = outcome.doc.text
    assert "alert" not in text and "color:red" not in text and "tracking" not in text
    assert "About us" in text
    assert "We build & ship software." in text


def test_gbk_charset_is_decoded_from_the_content_type() -> None:
    body = "<html><body>企业官网</body></html>".encode("gbk")
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body, headers={"content-type": "text/html; charset=gbk"})}),
        resolver=make_resolver(),
    ).fetch_page("https://example.com/")

    assert outcome.doc is not None
    assert "企业官网" in outcome.doc.text


def test_html_to_text_handles_broken_markup() -> None:
    assert html_to_text(b"<div>a<b>b</div>c") == "a b c"


@pytest.mark.parametrize("status", [200, 204, 206])
def test_2xx_statuses_are_accepted_while_204_without_text_is_partial(status: int) -> None:
    body = b"" if status == 204 else b"<html><body>page</body></html>"
    outcome = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(status=status, body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    if status == 204:
        assert outcome.partial is True and outcome.error == "empty_body"
    else:
        assert outcome.doc is not None and outcome.doc.source_type == "website"


def test_content_hash_is_sha256_of_the_raw_body() -> None:
    import hashlib

    body = b"<html><body>stable</body></html>"
    first = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")
    second = WebsiteFetcher(
        transport=FakeTransport({"/": FakePage(body=body)}), resolver=make_resolver()
    ).fetch_page("https://example.com/")

    assert first.doc is not None and second.doc is not None
    assert first.doc.content_hash == hashlib.sha256(body).hexdigest()
    assert first.doc.content_hash == second.doc.content_hash


def test_all_pages_ok_gives_partial_false() -> None:
    result = WebsiteFetcher(transport=FakeTransport({"*": ok()}), resolver=make_resolver()).fetch_site(
        "https://example.com"
    )
    assert result.partial is False
    assert len(result.docs) == 5


def test_non_textual_content_is_not_treated_as_a_page() -> None:
    transport = FakeTransport(
        {"/": FakePage(body=b"\x89PNG\r\n", headers={"content-type": "image/png"})}
    )
    outcome = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_page("https://example.com/")

    assert outcome.doc is None
    assert outcome.partial is True
    assert outcome.error == "unsupported_content_type:image/png"


def test_page_attempts_are_capped_at_five_even_when_pages_fail() -> None:
    transport = FakeTransport()
    transport.default = FakePage(status=500)
    paths = ("/", "/about", "/about-us", "/company", "/contact", "/team", "/jobs")
    result = WebsiteFetcher(transport=transport, resolver=make_resolver(), max_pages=5).fetch_site(
        "https://example.com", paths=paths
    )

    page_calls = [call for call in transport.calls if call.path != "/robots.txt"]
    assert len(page_calls) == 5
    assert result.partial is True


def test_pages_are_resolved_relative_to_the_registered_site_path() -> None:
    transport = FakeTransport()
    result = WebsiteFetcher(transport=transport, resolver=make_resolver()).fetch_site(
        "https://example.com/en/", paths=("/", "/about")
    )

    assert {doc.ref for doc in result.docs} == {
        "https://example.com/en/",
        "https://example.com/en/about",
    }


def test_gzip_response_is_decompressed_before_text_extraction(local_http_server: LocalServer) -> None:
    import gzip
    import time as clock

    page = "<html><body>压缩过的企业官网</body></html>".encode()
    local_http_server.routes["/gz"] = (
        200,
        {"content-type": "text/html; charset=utf-8", "content-encoding": "gzip"},
        gzip.compress(page),
    )
    response = StdlibTransport().get(
        local_http_server.target("/gz"), deadline=clock.monotonic() + 5, max_bytes=MAX_BYTES
    )

    assert "企业官网" in html_to_text(response.body, response.headers.get("content-type"))


def test_compression_bomb_is_rejected_after_decompression(local_http_server: LocalServer) -> None:
    import gzip
    import time as clock

    bomb = gzip.compress(b"a" * (3 * 1024 * 1024))
    local_http_server.routes["/bomb"] = (
        200,
        {"content-type": "text/html", "content-encoding": "gzip"},
        bomb,
    )

    with pytest.raises(ResponseTooLarge):
        StdlibTransport().get(
            local_http_server.target("/bomb"), deadline=clock.monotonic() + 5, max_bytes=MAX_BYTES
        )
