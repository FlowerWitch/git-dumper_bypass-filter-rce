#!/usr/bin/env bash
# 一键启动：生成诱饵仓库 -> 起采集服务
# 公网部署前设置 CALLBACK_HOST 为你的公网 IP/域名，否则回连指向 localhost 会失效。
set -euo pipefail
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-8766}"
CALLBACK_HOST="${CALLBACK_HOST:-127.0.0.1}"
BIND_HOST="${BIND_HOST:-127.0.0.1}"

if [ "$CALLBACK_HOST" = "127.0.0.1" ] || [ "$CALLBACK_HOST" = "localhost" ]; then
  echo "[!] CALLBACK_HOST is localhost — only works for local tests."
fi

echo "[*] generating decoy repo (callback: http://${CALLBACK_HOST}:${PORT}) ..."
python3 "$BASE/generate.py" --output "$BASE/out" --callback "http://${CALLBACK_HOST}:${PORT}"

# 可选 HTTPS：设置 CERT/KEY 后流量走 TLS，避免明文传输
TLS_ARGS=()
if [ -n "${CERT:-}" ] && [ -n "${KEY:-}" ]; then
  TLS_ARGS=(--cert "$CERT" --key "$KEY")
  echo "[*] TLS enabled with $CERT"
fi

echo "[*] starting collector ..."
exec python3 "$BASE/beacon_server.py" --host "$BIND_HOST" --port "$PORT" "${TLS_ARGS[@]}"
