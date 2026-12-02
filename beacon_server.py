#!/usr/bin/env python3
"""
蜜罐 beacon 服务（Flask）—— 三位一体：

  1) 静态源站：以目录列表方式暴露生成的 .git/（无 Smart HTTP），供 git-dumper 逐个恢复
  2) /beacon  ：接收 payload 回连，记录 token / vector / IP / UA / 用户 / 主机名
  3) /stats   ：战果面板，展示谁中招、用了哪个向量、什么时间

情报落盘为 JSONL（beacons.jsonl），便于后续分析与告警对接。
"""
import argparse
import html
import json
import os
import secrets
import threading
from datetime import datetime, timezone

from flask import Flask, Response, request, abort

app = Flask(__name__)

# 所有路径基于本文件所在目录，克隆到任意位置都能直接运行
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_ROOT = os.path.join(BASE_DIR, "out", "www")
LOG_PATH = os.path.join(BASE_DIR, "beacons.jsonl")
# 面板密钥：优先读环境变量，未设置则生成随机值并打印提醒，避免默认弱口令
ADMIN_TOKEN = os.environ.get("HONEYPOT_ADMIN_TOKEN") or secrets.token_hex(8)
_lock = threading.Lock()


def log_beacon(record):
    record["ts"] = datetime.now(timezone.utc).isoformat()
    with _lock:
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.route("/beacon/<vector>/<token>")
def beacon(vector, token):
    """payload 回连端点。刻意返回 204 空响应，不引起怀疑。"""
    rec = {
        "token": token,
        "vector": vector,
        "user": request.headers.get("X-U", ""),
        "host": request.headers.get("X-H", ""),
        "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "ua": request.headers.get("User-Agent", ""),
        "method": request.method,
    }
    log_beacon(rec)
    print(f"[!] BEACON  token={rec['token']} vector={rec['vector']} "
          f"u={rec['user']}@{rec['host']} ip={rec['ip']}")
    return Response(status=204)


@app.route("/stats")
def stats():
    token = request.args.get("key", "")
    if token != ADMIN_TOKEN:
        abort(403)

    rows = []
    if os.path.exists(LOG_PATH):
        with open(LOG_PATH) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

    trs = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(r.get(k, '')))}</td>" for k in
                         ("ts", "token", "vector", "user", "host", "ip", "ua")) + "</tr>"
        for r in rows
    )
    page = f"""<!doctype html><html><head><meta charset="utf-8">
<title>Honeypot Beacons</title>
<style>body{{font-family:monospace;background:#111;color:#ddd;padding:24px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #444;padding:6px 10px;text-align:left}}
th{{background:#222}}h1{{color:#e74c3c}}</style></head><body>
<h1>Beacon hits: {len(rows)}</h1>
<table><tr><th>ts</th><th>token</th><th>vector</th><th>user</th><th>host</th><th>ip</th><th>ua</th></tr>
{trs}</table></body></html>"""
    return Response(page, mimetype="text/html")


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def static_source(path):
    """以目录列表方式对外提供 web 根，模拟暴露的 .git/。"""
    base = os.path.abspath(WEB_ROOT)
    target = os.path.abspath(os.path.join(base, path))
    if not target.startswith(base):
        abort(403)
    if os.path.isdir(target):
        if not path.endswith("/"):
            from flask import redirect
            return redirect("/" + path + "/")
        items = sorted(os.listdir(target))
        links = "".join(
            f'<li><a href="{html.escape(n + "/" if os.path.isdir(os.path.join(target, n)) else n)}">'
            f'{html.escape(n)}{"/" if os.path.isdir(os.path.join(target, n)) else ""}</a></li>'
            for n in items
        )
        listing = f"""<!DOCTYPE HTML><html><head><title>Directory listing for /{html.escape(path)}</title></head>
<body><h1>Directory listing for /{html.escape(path)}</h1><hr><ul>{links}</ul><hr></body></html>"""
        return Response(listing, mimetype="text/html")
    if os.path.isfile(target):
        with open(target, "rb") as f:
            data = f.read()
        ctype = "application/octet-stream"
        if target.endswith((".html", ".md", ".php", ".json", ".example")) or "config" in os.path.basename(target):
            ctype = "text/plain; charset=utf-8"
        return Response(data, mimetype=ctype)
    abort(404)


def main():
    global WEB_ROOT, LOG_PATH
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--web-root", default=WEB_ROOT)
    ap.add_argument("--log", default=LOG_PATH)
    args = ap.parse_args()

    WEB_ROOT = args.web_root
    LOG_PATH = args.log

    if not os.environ.get("HONEYPOT_ADMIN_TOKEN"):
        print("[!] HONEYPOT_ADMIN_TOKEN not set, using a random token (see stats URL below).")
        print("[!] For persistent access, export HONEYPOT_ADMIN_TOKEN=<your-secret> before starting.")
    print(f"[*] honeypot beacon server on http://{args.host}:{args.port}")
    print(f"[*] web root : {WEB_ROOT}")
    print(f"[*] stats    : http://{args.host}:{args.port}/stats?key={ADMIN_TOKEN}")
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
