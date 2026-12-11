"""工商登记适配器：10 家虚构企业桩、字段完整、按名称/信用代码查询、配置与境内端点约束。"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, cast

import pytest

from app.modules.sai.enrich.sources import (
    BusinessRegistryClient,
    HttpRegistryTransport,
    RegistryConfig,
    RegistryConfigError,
    StubRegistryTransport,
    TransportFailure,
    assert_domestic_endpoint,
)
from tests.conftest import LocalServer

USCC = re.compile(r"^[0-9A-HJ-NPQRTUWXY]{18}$")
REQUIRED_FIELDS = (
    "name",
    "uscc",
    "established_on",
    "status",
    "company_type",
    "industry",
    "registry_city",
    "business_scope",
    "insured_persons",
)


def stub_records() -> list[dict[str, str]]:
    with open("app/modules/sai/enrich/stub_registry.json", encoding="utf-8") as handle:
        return cast("list[dict[str, str]]", json.load(handle)["companies"])


def test_stub_has_ten_fictional_companies_with_complete_fields() -> None:
    records = stub_records()
    assert len(records) == 10
    for record in records:
        assert "（示例）" in record["name"], "桩数据必须一眼可辨为虚构"
        assert USCC.match(record["uscc"]), record["uscc"]
        for field in REQUIRED_FIELDS:
            assert record.get(field), f"{record['name']} 缺少 {field}"


def test_lookup_by_exact_name_returns_a_registry_source_doc() -> None:
    client = BusinessRegistryClient(transport=StubRegistryTransport())
    result = client.query(name="星桥智造科技（示例）有限公司")

    assert result.error is None
    doc = result.doc
    assert doc is not None
    assert doc.source_type == "registry"
    assert doc.ref == "91110108MA01X2Y34K"
    assert "登记名称：星桥智造科技（示例）有限公司" in doc.text
    assert "参保人数区间：100-299 人" in doc.text
    assert doc.fetched_at.endswith("Z")
    assert len(doc.content_hash) == 64


def test_lookup_by_uscc_is_case_insensitive() -> None:
    client = BusinessRegistryClient(transport=StubRegistryTransport())
    result = client.query(uscc="91110108ma01x2y34k")

    assert result.doc is not None
    assert "星桥智造科技" in result.doc.text


def test_lookup_normalizes_full_width_spaces_and_brackets() -> None:
    client = BusinessRegistryClient(transport=StubRegistryTransport())
    result = client.query(name=" 星桥智造科技 (示例) 有限公司 ")

    assert result.doc is not None


def test_unknown_company_is_reported_without_raising() -> None:
    client = BusinessRegistryClient(transport=StubRegistryTransport())
    result = client.query(name="不存在的示例企业有限公司")

    assert result.doc is None
    assert result.error == "registry: no matching record"


@pytest.mark.parametrize("kwargs", [{}, {"name": "x", "uscc": "91110108MA01X2Y34K"}])
def test_exactly_one_lookup_key_is_required(kwargs: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        BusinessRegistryClient().query(**kwargs)


def test_registry_transport_failure_is_reported_without_raising() -> None:
    class Broken:
        def fetch(
            self, *, base_url: str, api_key: str, params: Mapping[str, str], timeout_s: float
        ) -> Mapping[str, Any] | None:
            raise TransportFailure("connection reset")

    result = BusinessRegistryClient(transport=Broken()).query(name="星桥智造科技（示例）有限公司")

    assert result.doc is None
    assert result.error == "registry: TransportFailure"


def test_unexpected_registry_error_is_reported_without_raising() -> None:
    class Broken:
        def fetch(
            self, *, base_url: str, api_key: str, params: Mapping[str, str], timeout_s: float
        ) -> Mapping[str, Any] | None:
            raise RuntimeError("driver bug")

    result = BusinessRegistryClient(transport=Broken()).query(name="星桥智造科技（示例）有限公司")

    assert result.doc is None
    assert result.error is not None and "RuntimeError" in result.error


def test_malformed_registry_payload_becomes_an_error_not_a_doc() -> None:
    class Broken:
        def fetch(
            self, *, base_url: str, api_key: str, params: Mapping[str, str], timeout_s: float
        ) -> Mapping[str, Any] | None:
            return {"name": "只有名称"}

    result = BusinessRegistryClient(transport=Broken()).query(name="任意")

    assert result.doc is None
    assert result.error == "registry: ValueError"


def test_config_comes_from_environment_and_lists_missing_names_only() -> None:
    with pytest.raises(RegistryConfigError) as excinfo:
        RegistryConfig.from_env({})
    message = str(excinfo.value)
    assert "SAI_REGISTRY_BASE_URL" in message and "SAI_REGISTRY_API_KEY" in message
    assert "secret" not in message.lower()


def test_from_env_accepts_a_domestic_https_endpoint() -> None:
    config = RegistryConfig.from_env(
        {
            "SAI_REGISTRY_BASE_URL": "https://api.example-registry.cn/v1/company",
            "SAI_REGISTRY_API_KEY": "k-123",
        }
    )
    assert config.base_url.startswith("https://api.example-registry.cn")
    assert "k-123" not in repr(config), "密钥不得出现在 repr/日志里"


def test_foreign_endpoint_is_rejected() -> None:
    with pytest.raises(RegistryConfigError) as excinfo:
        RegistryConfig.from_env(
            {
                "SAI_REGISTRY_BASE_URL": "https://api.crunchbase.com/v3/companies",
                "SAI_REGISTRY_API_KEY": "k-123",
            }
        )
    assert "domestic" in str(excinfo.value)


def test_plain_http_endpoint_is_rejected() -> None:
    with pytest.raises(RegistryConfigError):
        assert_domestic_endpoint("http://api.example-registry.cn/v1")


def test_explicit_allowlist_permits_a_domestic_com_provider() -> None:
    assert (
        assert_domestic_endpoint("https://api.qcc-mirror.example.com/v1", ["api.qcc-mirror.example.com"])
        == "api.qcc-mirror.example.com"
    )


def test_api_key_is_never_embedded_in_the_document() -> None:
    client = BusinessRegistryClient(
        transport=StubRegistryTransport(),
        config=RegistryConfig(base_url="https://api.example-registry.cn", api_key="super-secret-key"),
    )
    doc = client.query(name="云栖数据服务（示例）有限公司").doc

    assert doc is not None
    assert "super-secret-key" not in doc.text
    assert "super-secret-key" not in json.dumps(doc.as_dict(), ensure_ascii=False)


def test_content_hash_changes_when_a_field_changes() -> None:
    first = dict(stub_records()[0])
    changed = dict(first, insured_persons="300-499 人")
    client_a = BusinessRegistryClient(transport=StubRegistryTransport([first]))
    client_b = BusinessRegistryClient(transport=StubRegistryTransport([changed]))

    doc_a = client_a.query(uscc=first["uscc"]).doc
    doc_b = client_b.query(uscc=first["uscc"]).doc

    assert doc_a is not None and doc_b is not None
    assert doc_a.content_hash != doc_b.content_hash


def test_http_transport_sends_the_key_and_parses_the_envelope(local_http_server: LocalServer) -> None:
    payload = json.dumps({"data": stub_records()[0]}, ensure_ascii=False).encode()
    local_http_server.routes["/v1/company"] = (200, {"content-type": "application/json"}, payload)

    result = HttpRegistryTransport().fetch(
        base_url=f"{local_http_server.base_url}/v1/company",
        api_key="test-key",
        params={"name": "星桥智造科技（示例）有限公司", "uscc": ""},
        timeout_s=5,
    )

    assert result is not None and result["uscc"] == "91110108MA01X2Y34K"
    sent = local_http_server.requests[-1]
    assert sent["x-api-key"] == "test-key"
    assert "name=" in sent["path"] and "%E6%98%9F" in sent["path"], "中文参数必须 URL 编码"


def test_http_transport_maps_404_to_no_record(local_http_server: LocalServer) -> None:
    local_http_server.routes["/v1/company"] = (404, {"content-type": "application/json"}, b"{}")

    assert (
        HttpRegistryTransport().fetch(
            base_url=f"{local_http_server.base_url}/v1/company", api_key="k", params={"uscc": "x"}, timeout_s=5
        )
        is None
    )


def test_http_transport_raises_on_server_error(local_http_server: LocalServer) -> None:
    local_http_server.routes["/v1/company"] = (500, {"content-type": "application/json"}, b"{}")

    with pytest.raises(TransportFailure):
        HttpRegistryTransport().fetch(
            base_url=f"{local_http_server.base_url}/v1/company", api_key="k", params={"uscc": "x"}, timeout_s=5
        )