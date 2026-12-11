"""AC4 的机器可检部分：依赖审查清单存在、运行时不引入任何第三方包、更没有境外服务商 SDK。"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BANNED = (
    "openai",
    "anthropic",
    "google-generativeai",
    "google.generativeai",
    "generativeai",
    "boto3",
    "botocore",
    "azure-ai",
    "azure.ai",
    "cohere",
    "mistralai",
    "groq",
    "together",
    "replicate",
    "huggingface",
    "langchain",
    "llamaindex",
    "palm",
    "vertexai",
)


def python_files() -> list[Path]:
    return sorted(path for path in (ROOT / "app").rglob("*.py"))


def test_readme_carries_a_dependency_review_checklist() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "依赖审查清单" in readme
    for word in ("境外", "开源", "私有化", "SAI_REGISTRY_BASE_URL", "不引入"):
        assert word in readme, f"README 依赖审查清单缺少「{word}」"


def test_runtime_requirements_has_no_third_party_package() -> None:
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        pytest.fail(f"运行时依赖必须是空（仅标准库），却出现：{stripped}")


def test_no_banned_sdk_in_any_requirement_file() -> None:
    for name in ("requirements.txt", "requirements-dev.txt", "pyproject.toml"):
        text = (ROOT / name).read_text(encoding="utf-8").lower()
        for banned in BANNED:
            assert banned not in text, f"{name} 引用了境外服务商 SDK：{banned}"


def test_application_code_imports_only_the_standard_library() -> None:
    third_party: list[str] = []
    for path in python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root not in sys.stdlib_module_names and root != "app":
                        third_party.append(f"{path.name}: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                root = node.module.split(".")[0]
                if root not in sys.stdlib_module_names and root != "app":
                    third_party.append(f"{path.name}: {node.module}")
    assert third_party == [], f"运行时不得导入第三方包：{third_party}"


def test_no_foreign_service_endpoint_is_hardcoded() -> None:
    allowed_hosts = {"example.invalid", "example.com", "example-registry.cn"}
    pattern = re.compile(r"https?://([a-z0-9.-]+)", re.IGNORECASE)
    offenders: list[str] = []
    for path in python_files():
        for match in pattern.finditer(path.read_text(encoding="utf-8")):
            host = match.group(1).lower()
            if host not in allowed_hosts and not host.endswith(".test") and not host.endswith(".cn"):
                offenders.append(f"{path.name}: {host}")
    assert offenders == [], f"代码中出现未声明的外部端点：{offenders}"


def test_the_module_exposes_the_required_source_doc_contract() -> None:
    from app.modules.sai.enrich.sources import SourceDoc

    fields = set(SourceDoc.__dataclass_fields__)
    assert fields == {"source_type", "ref", "fetched_at", "content_hash", "text"}


def test_no_secret_is_written_into_the_repository() -> None:
    pattern = re.compile(r"(api[_-]?key|secret|token)\s*=\s*[\"'][A-Za-z0-9_\-]{12,}[\"']", re.IGNORECASE)
    offenders: list[str] = []
    for path in python_files():
        for match in pattern.finditer(path.read_text(encoding="utf-8")):
            offenders.append(f"{path.name}: {match.group(0)[:40]}")
    assert offenders == []
