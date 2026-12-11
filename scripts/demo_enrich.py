#!/usr/bin/env python3
"""真实链路演示：桩工商数据 + 真实公网页抓取（SSRF / robots / 2MB / 10s / 8000 字全开）。

用法：
    python scripts/demo_enrich.py --url https://example.com
    python scripts/demo_enrich.py --blocked http://169.254.169.254/latest/meta-data/

需要出网（80/443）。不读取任何密钥，缓存使用内存实现，因此演示可重复。
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from app.modules.sai.enrich.sources import (
    BusinessRegistryClient,
    EnrichmentService,
    InMemorySourceCache,
    StdlibTransport,
    StubRegistryTransport,
    WebsiteFetcher,
)

DEMO_NAME = "星桥智造科技（示例）有限公司"
DEMO_USCC = "91110108MA01X2Y34K"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SAI-009 enrichment demo")
    parser.add_argument("--url", default="https://example.com", help="线索已登记官网")
    parser.add_argument("--blocked", default=None, help="只演示一个应被 SSRF 防护拒绝的 URL")
    parser.add_argument("--max-chars", type=int, default=160, help="打印正文的截断长度")
    return parser.parse_args(argv)


def short(doc: dict[str, str], max_chars: int) -> dict[str, str]:
    text = doc["text"]
    return {**doc, "text": text[:max_chars] + ("…" if len(text) > max_chars else "")}


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    fetcher = WebsiteFetcher(transport=StdlibTransport(), max_pages=5)

    if args.blocked:
        outcome = fetcher.fetch_page(args.blocked)
        print(
            json.dumps(
                {
                    "blocked_url": args.blocked,
                    "partial": outcome.partial,
                    "error": outcome.error,
                    "document_returned": outcome.doc is not None,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    service = EnrichmentService(
        registry=BusinessRegistryClient(transport=StubRegistryTransport()),
        fetcher=fetcher,
        cache=InMemorySourceCache(),
        page_paths=("/", "/about"),
    )
    started = time.monotonic()
    result = service.enrich("demo-company", name=DEMO_NAME, uscc=DEMO_USCC, website=args.url)
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)

    payload = result.to_dict()
    payload["docs"] = [short(doc, args.max_chars) for doc in payload["docs"]]
    payload["website"] = args.url
    payload["elapsed_ms"] = elapsed_ms
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
