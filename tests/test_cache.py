"""AC3：同一企业 7 天内第二次查询命中缓存，外部接口调用次数为 1。"""

from __future__ import annotations

import json

import pytest

from app.modules.sai.enrich.sources import (
    CACHE_TTL_S,
    BusinessRegistryClient,
    EnrichmentService,
    FetchTimeout,
    InMemorySourceCache,
    RedisSourceCache,
    StubRegistryTransport,
    WebsiteFetcher,
)
from tests.conftest import FakePage, FakeTransport, make_resolver, ok

NAME = "星桥智造科技（示例）有限公司"
USCC = "91110108MA01X2Y34K"
WEEK = 7 * 24 * 3600


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def build_service(clock: Clock, routes: dict[str, FakePage] | None = None) -> tuple[EnrichmentService, StubRegistryTransport, FakeTransport]:
    registry_transport = StubRegistryTransport()
    site_transport = FakeTransport(routes or {})
    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=registry_transport),
        fetcher=WebsiteFetcher(transport=site_transport, resolver=make_resolver()),
        cache=InMemorySourceCache(clock=clock),
    )
    return service, registry_transport, site_transport


def page_calls(transport: FakeTransport) -> int:
    return len([call for call in transport.calls if call.path != "/robots.txt"])


def test_second_query_within_seven_days_hits_the_cache_and_calls_each_source_once() -> None:
    clock = Clock()
    service, registry, site = build_service(clock, {"/": ok(), "/about": ok()})

    first = service.enrich("company-1", name=NAME, uscc=USCC, website="https://example.com")
    second = service.enrich("company-1", name=NAME, uscc=USCC, website="https://example.com")

    assert first.partial is False
    assert registry.calls == 1
    assert page_calls(site) == 5
    assert second.cached is True
    assert [doc.content_hash for doc in second.docs] == [doc.content_hash for doc in first.docs]
    assert second.docs[0].source_type == "registry"
    assert {doc.source_type for doc in second.docs} == {"registry", "website"}


def test_cache_expires_after_exactly_seven_days() -> None:
    clock = Clock()
    service, registry, _ = build_service(clock)

    service.enrich("company-1", name=NAME, uscc=USCC)
    clock.advance(WEEK - 1)
    service.enrich("company-1", name=NAME, uscc=USCC)
    assert registry.calls == 1

    clock.advance(2)
    third = service.enrich("company-1", name=NAME, uscc=USCC)
    assert registry.calls == 2
    assert third.cached is False


def test_cache_ttl_constant_is_seven_days() -> None:
    assert CACHE_TTL_S == 604800


def test_partial_result_from_an_empty_registry_is_not_cached() -> None:
    clock = Clock()
    service, registry, _ = build_service(clock)

    first = service.enrich("company-x", name="不存在的示例企业有限公司", uscc="")
    second = service.enrich("company-x", name="不存在的示例企业有限公司", uscc="")

    assert first.partial is True
    assert second.partial is True
    assert registry.calls == 2


def test_partial_result_from_a_timed_out_page_is_not_cached() -> None:
    clock = Clock()
    service, registry, site = build_service(
        clock, {"/about": FakePage(error=FetchTimeout("slow"))}
    )

    first = service.enrich("company-1", name=NAME, uscc=USCC, website="https://example.com")
    second = service.enrich("company-1", name=NAME, uscc=USCC, website="https://example.com")

    assert first.partial is True
    assert second.partial is True
    assert second.cached is False
    assert registry.calls == 2


def test_cache_key_covers_the_company_identity_not_only_the_caller_key() -> None:
    clock = Clock()
    service, registry, _ = build_service(clock)

    service.enrich("shared-key", name=NAME, uscc=USCC)
    other = service.enrich("shared-key", name="云栖数据服务（示例）有限公司", uscc="91330106MA2H7Q8R3T")

    assert registry.calls == 2
    assert other.cached is False
    assert other.docs[0].ref == "91330106MA2H7Q8R3T"


def test_corrupted_cache_value_is_treated_as_a_miss() -> None:
    clock = Clock()
    service, registry, _ = build_service(clock)
    key = EnrichmentService.cache_key_for("company-1", name=NAME, uscc=USCC, website=None)
    service._cache.set(key, "{not json", CACHE_TTL_S)  # noqa: SLF001 - 直接制造脏数据

    result = service.enrich("company-1", name=NAME, uscc=USCC)

    assert result.cached is False
    assert registry.calls == 1


def test_cache_outage_degrades_to_live_sources() -> None:
    class BrokenCache:
        def get(self, key: str) -> str | None:
            raise ConnectionError("redis down")

        def set(self, key: str, value: str, ttl_s: int) -> None:
            raise ConnectionError("redis down")

    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=StubRegistryTransport()),
        fetcher=WebsiteFetcher(transport=FakeTransport(), resolver=make_resolver()),
        cache=BrokenCache(),
    )

    result = service.enrich("company-1", name=NAME, uscc=USCC)

    assert len(result.docs) == 1
    assert result.partial is False


def test_cached_payload_contains_no_secret() -> None:
    clock = Clock()
    cache = InMemorySourceCache(clock=clock)
    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=StubRegistryTransport()),
        fetcher=WebsiteFetcher(transport=FakeTransport(), resolver=make_resolver()),
        cache=cache,
    )
    service.enrich("company-1", name=NAME, uscc=USCC)

    key = EnrichmentService.cache_key_for("company-1", name=NAME, uscc=USCC, website=None)
    raw = cache.get(key)
    assert raw is not None
    payload = json.loads(raw)
    assert payload["partial"] is False
    assert "api_key" not in raw.lower()


class RecordingRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.set_calls: list[tuple[str, str, int]] = []

    def get(self, name: str) -> bytes | None:
        value = self.store.get(name)
        return value.encode() if value is not None else None

    def set(self, name: str, value: str, *, ex: int) -> bool:
        self.set_calls.append((name, value, ex))
        self.store[name] = value
        return True


def test_redis_cache_adapter_uses_set_with_expiry() -> None:
    client = RecordingRedis()
    cache = RedisSourceCache(client)

    cache.set("sai:enrich:v1:abc", '{"docs":[]}', CACHE_TTL_S)

    assert client.set_calls == [("sai:enrich:v1:abc", '{"docs":[]}', 604800)]
    assert cache.get("sai:enrich:v1:abc") == '{"docs":[]}'


@pytest.mark.redis
def test_real_redis_round_trip_and_ttl(redis_client) -> None:
    cache = RedisSourceCache(redis_client)
    key = "sai:enrich:test:round-trip"
    redis_client.delete(key)

    cache.set(key, '{"docs":[],"partial":false}', CACHE_TTL_S)

    assert cache.get(key) == '{"docs":[],"partial":false}'
    ttl = redis_client.ttl(key)
    assert 604700 <= ttl <= 604800
    redis_client.delete(key)


@pytest.mark.redis
def test_service_with_real_redis_calls_sources_once(redis_client) -> None:
    registry_transport = StubRegistryTransport()
    site_transport = FakeTransport()
    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=registry_transport),
        fetcher=WebsiteFetcher(transport=site_transport, resolver=make_resolver()),
        cache=RedisSourceCache(redis_client),
    )
    key = EnrichmentService.cache_key_for("redis-company", name=NAME, uscc=USCC, website=None)
    redis_client.delete(key)

    first = service.enrich("redis-company", name=NAME, uscc=USCC)
    second = service.enrich("redis-company", name=NAME, uscc=USCC)

    assert first.cached is False
    assert second.cached is True
    assert registry_transport.calls == 1
    redis_client.delete(key)


def test_complete_cache_entry_without_documents_is_a_miss() -> None:
    clock = Clock()
    service, registry, _ = build_service(clock)
    key = EnrichmentService.cache_key_for("company-1", name=NAME, uscc=USCC, website=None)
    service._cache.set(key, '{"docs": [], "partial": false}', CACHE_TTL_S)  # noqa: SLF001

    result = service.enrich("company-1", name=NAME, uscc=USCC)

    assert result.cached is False
    assert registry.calls == 1


def test_cache_key_is_stable_across_equivalent_website_spellings() -> None:
    bare = EnrichmentService.cache_key_for("c", name=NAME, uscc=USCC, website="example.com")
    absolute = EnrichmentService.cache_key_for("c", name=NAME, uscc=USCC, website="https://example.com/")

    assert bare == absolute
