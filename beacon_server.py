#!/usr/bin/env python3
"""
采集服务（Flask）—— 三位一体：

  1) 静态源站：以目录列表方式暴露生成的 .git/（无 Smart HTTP），供 git-dumper 逐个恢复
  2) /collect/<kind>/<id>  ：接收事件回连，HMAC 校验后记录 token/vector/IP/UA/用户/主机名
  3) /<admin_path> ：管理面板，默认仅 loopback，错误 token 一律 404（伪装为路径不存在）

安全加固（相对审计前）：
  - 路径校验改用 os.path.commonpath，修复 startswith 兄弟目录绕过（任意文件读取）
  - 事件端点加 HMAC-SHA256 签名校验，防止日志投毒
  - 管理面板 token 走 header 而非 URL query，避免进日志/历史/Referer
  - 管理面板默认只监听 127.0.0.1，错误 token 返回 404 而非 403
  - 可选 HTTPS（--cert/--key），生产建议交给 nginx 终结 TLS
"""
import argparse
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
from datetime import datetime, timezone

from flask import Flask, Response, request, abort

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_ROOT = os.path.join(BASE_DIR, "out", "www")
LOG_PATH = os.path.join(BASE_DIR, "events.jsonl")
CONF_PATH = os.path.join(BASE_DIR, "runtime.conf")

_lock = threading.Lock()
_conf = {}


def load_conf():
    global _conf
    if os.path.isfile(CONF_PATH):
        with open(CONF_PATH) as f:
            _conf = json.load(f)
    else:
        _conf = {
            "secret": os.environ.get("SITE_SECRET", ""),
            "admin_path": os.environ.get("ADMIN_PATH", ""),
            "admin_token": os.environ.get("ADMIN_TOKEN", ""),
        }


def safe_join(base: str, path: str):
    """安全拼接：用 commonpath 防止 ../ 及兄弟目录绕过。"""
    base_real = os.path.realpath(base)
    target = os.path.realpath(os.path.join(base_real, path))
    try:
        if os.path.commonpath([base_real, target]) != base_real:
            return None
    except ValueError:
        return None
    return target


def verify_sig(kind: str, token: str, supplied: str) -> bool:
    secret = _conf.get("secret", "")
    if not secret or not supplied:
        return False
    msg = f"{kind}:{token}".encode()
    expect = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, supplied)


def log_event(record):
    record["ts"] = datetime.now(timezone.utc).isoformat()
    with _lock:
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.route("/collect/<kind>/<token>")
def collect(kind, token):
    """事件回连端点，返回 204 空响应。签名无效一律 404。"""
    if not verify_sig(kind, token, request.headers.get("X-Sig", "")):
        abort(404)
    if len(token) > 128 or len(kind) > 32:
        abort(404)
    rec = {
        "token": token,
        "kind": kind,
        "user": request.headers.get("X-U", ""),
        "host": request.headers.get("X-H", ""),
        "ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "ua": request.headers.get("User-Agent", ""),
    }
    log_event(rec)
    print(f"[+] event kind={kind} token={token} u={rec['user']}@{rec['host']} ip={rec['ip']}")
    return Response(status=204)


@app.route("/healthz")
def healthz():
    return Response("ok", mimetype="text/plain")


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def static_source(path):
    """以目录列表方式对外提供 web 根。"""
    target = safe_join(WEB_ROOT, path)
    if target is None:
        abort(404)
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
        if target.endswith((".html", ".md", ".php", ".json", ".example", ".css", ".js")) or "config" in os.path.basename(target):
            ctype = "text/plain; charset=utf-8"
        return Response(data, mimetype=ctype)
    abort(404)


@app.route("/_console/<admin_path>")
def console(admin_path):
    """管理面板：路径错误或 token 错误一律 404，伪装为不存在。默认仅 loopback。"""
    expect_path = _conf.get("admin_path", "")
    expect_token = _conf.get("admin_token", "")
    loopback_only = _conf.get("console_loopback_only", True)
    if not expect_path or not hmac.compare_digest(admin_path, expect_path):
        abort(404)
    if loopback_only and request.remote_addr not in ("127.0.0.1", "::1"):
        abort(404)
    supplied = request.headers.get("X-Admin-Key", "")
    if not expect_token or not hmac.compare_digest(supplied, expect_token):
        abort(404)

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
                         ("ts", "token", "kind", "user", "host", "ip", "ua")) + "</tr>"
        for r in rows
    )
    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>Overview</title>
<style>body{{font-family:monospace;background:#111;color:#ddd;padding:24px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #444;padding:6px 10px;text-align:left}}
th{{background:#222}}</style></head><body>
<h1>Events: {len(rows)}</h1>
<table><tr><th>ts</th><th>token</th><th>kind</th><th>user</th><th>host</th><th>ip</th><th>ua</th></tr>
{trs}</table></body></html>"""
    return Response(page, mimetype="text/html")


def main():
    global WEB_ROOT, LOG_PATH
    load_conf()
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--web-root", default=WEB_ROOT)
    ap.add_argument("--log", default=LOG_PATH)
    ap.add_argument("--cert", default=None, help="TLS certificate (PEM)")
    ap.add_argument("--key", default=None, help="TLS private key (PEM)")
    ap.add_argument("--allow-remote-console", action="store_true",
                    help="allow console from non-loopback (not recommended)")
    args = ap.parse_args()

    WEB_ROOT = args.web_root
    LOG_PATH = args.log
    if args.allow_remote_console:
        _conf["console_loopback_only"] = False

    if not _conf.get("secret") or not _conf.get("admin_path") or not _conf.get("admin_token"):
        print("[!] runtime.conf missing/incomplete. Run generate.py first or set SITE_SECRET/ADMIN_PATH/ADMIN_TOKEN.")

    scheme = "https" if args.cert else "http"
    print(f"[*] site on {scheme}://{args.host}:{args.port}")
    print(f"[*] web root: {WEB_ROOT}")
    print(f"[*] console : {scheme}://{args.host}:{args.port}/_console/<admin_path>  (header X-Admin-Key)")
    ctx = (args.cert, args.key) if args.cert and args.key else None
    app.run(host=args.host, port=args.port, threaded=True, ssl_context=ctx)


if __name__ == "__main__":
    main()
