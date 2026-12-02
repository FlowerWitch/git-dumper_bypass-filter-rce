#!/usr/bin/env bash
# 一键启动蜜罐：生成诱饵仓库 -> 起 beacon 服务
# 公网部署前务必设置 CALLBACK_HOST 为你的公网 IP/域名，否则回连会指向 localhost 而失效。
set -euo pipefail
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-8766}"
CALLBACK_HOST="${CALLBACK_HOST:-127.0.0.1}"
BIND_HOST="${BIND_HOST:-127.0.0.1}"

if [ "$CALLBACK_HOST" = "127.0.0.1" ] || [ "$CALLBACK_HOST" = "localhost" ]; then
  echo "[!] CALLBACK_HOST is localhost — decoy will only work for local tests."
  echo "[!] Set CALLBACK_HOST=<your public IP/domain> for real deployment."
fi

echo "[*] generating decoy repo (callback: http://${CALLBACK_HOST}:${PORT}) ..."
python3 "$BASE/generate.py" \
  --output "$BASE/out" \
  --callback "http://${CALLBACK_HOST}:${PORT}"

echo "[*] starting beacon server ..."
exec python3 "$BASE/beacon_server.py" --host "$BIND_HOST" --port "$PORT"
