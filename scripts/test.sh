#!/bin/sh
# 质量门：ruff(0) + mypy(strict, 0) + pytest。
# 若设置了 REDIS_URL，则同时跑真实 Redis 事务用例（AC3 的缓存断言）。
set -eu
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
"$PY" -m ruff check app tests scripts
"$PY" -m mypy
"$PY" -m pytest "$@"
