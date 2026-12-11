"""编排：两类来源合并、任一失败只置 partial、不向调用方抛错。"""

from __future__ import annotations

import json

from app.modules.sai.enrich.sources import (
    BusinessRegistryClient,
    EnrichmentResult,
    EnrichmentService,
    InMemorySourceCache,
    StubRegistryTransport,
    WebsiteFetcher,
)
from tests.conftest import FakePage, FakeTransport, make_resolver, ok

NAME = "南山新材料（示例）股份有限公司"
USCC = "91440300MA5FJ6K72P"


def build(routes: dict[str, FakePage] | None = None, **kwargs: object) -> tuple[EnrichmentService, StubRegistryTransport, FakeTransport]:
    registry_transport = StubRegistryTransport()
    site_transport = FakeTransport(routes or {})
    fetcher = kwargs.pop("fetcher", None) or WebsiteFetcher(
        transport=site_transport, resolver=make_resolver()
    )
    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=registry_transport),
        fetcher=fetcher,  # type: ignore[arg-type]
        cache=InMemorySourceCache(),
        **kwargs,  # type: ignore[arg-type]
    )
    return service, registry_transport, site_transport


def test_registry_only_enrichment_is_complete() -> None:
    service, _, _ = build()
    result = service.enrich("c-1", name=NAME, uscc=USCC)

    assert result.partial is False
    assert len(result.docs) == 1
    assert result.docs[0].source_type == "registry"
    assert result.errors == ()


def test_registry_and_website_are_merged_registry_first() -> None:
    service, _, _ = build({"/": ok(b"<html><body>official site</body></html>")})
    result = service.enrich("c-2", name=NAME, uscc=USCC, website="https://example.com")

    assert result.partial is False
    assert [doc.source_type for doc in result.docs[:2]] == ["registry", "website"]
    assert result.docs[0].ref == USCC
    assert all(doc.ref.startswith("https://example.com") for doc in result.docs[1:])


def test_website_only_enrichment_works() -> None:
    service, registry, _ = build({"/": ok()})
    result = service.enrich("c-3", name="", uscc="", website="https://example.com")

    # 没有名称/信用代码时查询键为空，登记来源记为缺失，但官网仍然抓取。
    assert registry.calls == 0
    assert result.docs
    assert result.partial is True


def test_registry_failure_does_not_block_the_website() -> None:
    service, _, _ = build({"/": ok(b"<html><body>site</body></html>")})
    result = service.enrich("c-4", name="查不到的示例企业", uscc="", website="https://example.com")

    assert result.partial is True
    assert any(doc.source_type == "website" for doc in result.docs)
    assert any("registry" in error for error in result.errors)


def test_website_failure_does_not_block_the_registry() -> None:
    routes = {"/": FakePage(status=500, body=b"oops")}
    service, _, _ = build(routes, page_paths=("/",))
    result = service.enrich("c-5", name=NAME, uscc=USCC, website="https://example.com")

    assert result.partial is True
    assert [doc.source_type for doc in result.docs] == ["registry"]
    assert any("website" in error for error in result.errors)


def test_invalid_website_marks_partial_without_raising() -> None:
    service, _, _ = build()
    result = service.enrich("c-6", name=NAME, uscc=USCC, website="javascript:alert(1)")

    assert result.partial is True
    assert any("invalid url" in error for error in result.errors)


def test_fetcher_crash_is_contained() -> None:
    class ExplodingFetcher:
        def fetch_site(self, *args: object, **kwargs: object) -> object:
            raise RuntimeError("bug")

    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=StubRegistryTransport()),
        fetcher=ExplodingFetcher(),  # type: ignore[arg-type]
        cache=InMemorySourceCache(),
    )
    result = service.enrich("c-7", name=NAME, uscc=USCC, website="https://example.com")

    assert result.partial is True
    assert any("unexpected RuntimeError" in error for error in result.errors)
    assert len(result.docs) == 1


def test_result_serializes_to_json_and_back() -> None:
    service, _, _ = build({"/": ok()})
    result = service.enrich("c-8", name=NAME, uscc=USCC, website="https://example.com")

    encoded = json.dumps(result.to_dict(), ensure_ascii=False)
    restored = EnrichmentResult.from_dict(json.loads(encoded))

    assert restored.docs == result.docs
    assert restored.partial is False
    assert restored.cache_key == result.cache_key


def test_document_text_is_within_the_limit_for_both_sources() -> None:
    long_body = ("<html><body>" + "字" * 12000 + "</body></html>").encode()
    service, _, _ = build({"/": FakePage(body=long_body)})
    result = service.enrich("c-9", name=NAME, uscc=USCC, website="https://example.com")

    assert all(len(doc.text) <= 8000 for doc in result.docs)


def test_website_page_urls_stay_on_the_registered_domain() -> None:
    service, _, _ = build({"/": ok(), "/about": ok()})
    result = service.enrich("c-10", name=NAME, uscc=USCC, website="https://www.example.com")

    website_docs = [doc for doc in result.docs if doc.source_type == "website"]
    assert website_docs
    assert all("example.com" in doc.ref for doc in website_docs)


def test_enrichment_is_stable_across_runs() -> None:
    service, _, _ = build({"/": ok(b"<html><body>same</body></html>")})
    first = service.enrich("c-11", name=NAME, uscc=USCC, website="https://example.com")
    second = service.enrich("c-12", name=NAME, uscc=USCC, website="https://example.com")

    assert [doc.content_hash for doc in first.docs] == [doc.content_hash for doc in second.docs]


def test_uscc_miss_falls_back_to_the_company_name() -> None:
    service, registry, _ = build()
    result = service.enrich("c-13", name=NAME, uscc="91440300MA5FJ6K00X")

    assert result.docs
    assert result.docs[0].ref == USCC
    assert registry.calls == 2
