#!/bin/sh
# 一键复现 docs/test-results.txt。
#   sh scripts/qa_gate.sh                     # 离线门（Redis 用例 skip）
#   REDIS_SERVER=/path/to/redis-server sh scripts/qa_gate.sh   # 含真实 Redis 用例
#   DEMO_NETWORK=1 ... sh scripts/qa_gate.sh  # 额外跑一次真实公网页演示
set -eu
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
PORT=${REDIS_PORT:-55433}
DATA=${REDIS_DIR:-$PWD/.redis-data}
mkdir -p "$DATA"
REDIS_PID=""

cleanup() {
  if [ -n "$REDIS_PID" ]; then
    kill "$REDIS_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

echo "== environment"
date -u +"utc: %Y-%m-%dT%H:%M:%SZ"
"$PY" -V
uname -sm
if [ -n "${REDIS_SERVER:-}" ]; then
  "$REDIS_SERVER" --version
  echo "note: local binary may be older than Redis 7; CI runs redis:7-alpine against the same tests"
fi

echo
echo "== ruff"
"$PY" -m ruff check app tests scripts

echo
echo "== mypy (strict)"
"$PY" -m mypy

echo
echo "== pytest (no REDIS_URL: Redis cases skip)"
env -u REDIS_URL "$PY" -m pytest -rs

if [ -n "${REDIS_SERVER:-}" ]; then
  echo
  echo "== pytest against a live Redis"
  "$REDIS_SERVER" --port "$PORT" --bind 127.0.0.1 --dir "$DATA" --save "" --appendonly no \
    >"$DATA/redis.log" 2>&1 &
  REDIS_PID=${!}
  sleep 1.5
  REDIS_URL="redis://127.0.0.1:$PORT/0" "$PY" -m pytest -rs
  echo
  echo "== cache key TTL written by EnrichmentService"
  REDIS_URL="redis://127.0.0.1:$PORT/0" "$PY" - <<'PY'
import os

import redis

from app.modules.sai.enrich import BusinessRegistryClient, EnrichmentService, RedisSourceCache
from app.modules.sai.enrich.sources import StubRegistryTransport, WebsiteFetcher

client = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
service = EnrichmentService(
    registry=BusinessRegistryClient(transport=StubRegistryTransport()),
    fetcher=WebsiteFetcher(),
    cache=RedisSourceCache(client),
)
kv = {"name": "星桥智造科技（示例）有限公司", "uscc": "91110108MA01X2Y34K"}
first = service.enrich("qa-company", **kv)
print("cache_key:", first.cache_key)
print("ttl seconds:", client.ttl(first.cache_key))
print("docs:", len(first.docs), "partial:", first.partial)
second = service.enrich("qa-company", **kv)
print("second cached:", second.cached, "| registry calls:", service._registry._transport.calls)  # noqa: SLF001
client.delete(first.cache_key)
PY
fi

echo
echo "== SSRF demo (blocked target, no network needed)"
"$PY" -m scripts.demo_enrich --blocked http://169.254.169.254/latest/meta-data/

if [ "${DEMO_NETWORK:-0}" = "1" ]; then
  echo
  echo "== live fetch demo (requires outbound 443)"
  "$PY" -m scripts.demo_enrich --url https://example.com
fi

echo
echo "== done"
