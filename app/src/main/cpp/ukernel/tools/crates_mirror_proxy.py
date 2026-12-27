#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""crates_mirror_proxy.py — 本地 crates 稀疏索引代理 (带 403 重试 + 磁盘缓存)。

问题: 中科大 crates.io-index 稀疏镜像对部分索引路径**偶发** 403,
  cargo 的 net.retry 不管 HTTP 4xx, 于是 `cargo install cbindgen` 会在
  任意一个依赖的索引查询上失败; 而同一 URL 重试 8 次实测 8 次 200。
做法: 把 cargo 的 registry 指向本代理 (sparse+http://127.0.0.1:PORT/),
  代理把索引请求转发到 ustc 并在 403/网络错误时自动重试, 成功后落盘缓存;
  config.json 里的 dl 端点也指向本代理, 由它转发 crate 下载。

用法: python3 tools/crates_mirror_proxy.py --port 18743 --cache build/crates-proxy-cache
      (前台阻塞; 部署脚本里后台起、trap 收)
"""
import argparse, hashlib, os, sys, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USTC_INDEX = 'https://mirrors.ustc.edu.cn/crates.io-index'
USTC_DL = 'https://mirrors.ustc.edu.cn/crates.io/api/v1/crates'

ap = argparse.ArgumentParser()
ap.add_argument('--port', type=int, default=18743)
ap.add_argument('--cache', default='build/crates-proxy-cache')
ap.add_argument('--retries', type=int, default=12)
A = ap.parse_args()
PORT = A.port
os.makedirs(A.cache, exist_ok=True)


def fetch(url, binary=False):
    last = None
    for i in range(A.retries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'cargo-sparse-proxy/1.0'})
            with urllib.request.urlopen(req, timeout=20) as r:
                if r.status == 200:
                    return r.read()
                last = 'HTTP %d' % r.status
        except Exception as e:
            last = str(e)
        time.sleep(0.12 + 0.08 * i)
    raise RuntimeError('%s -> %s (%d 次重试)' % (url, last, A.retries))


def cached(key, producer):
    p = os.path.join(A.cache, hashlib.sha256(key.encode()).hexdigest())
    if os.path.exists(p) and os.path.getsize(p):
        return open(p, 'rb').read()
    data = producer()
    tmp = p + '.tmp'
    open(tmp, 'wb').write(data)
    os.replace(tmp, p)
    return data


class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        sys.stderr.write('[proxy] ' + (fmt % args) + '\n')

    def reply(self, code, body, ctype='application/octet-stream', extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        try:
            if path == '/config.json':
                body = ('{"dl":"http://127.0.0.1:%d/api/v1/crates","api":"https://crates.io/"}' % PORT).encode()
                self.reply(200, body, 'application/json')
                return
            if path.startswith('/api/v1/crates/'):
                rest = path[len('/api/v1/crates/'):]
                url = USTC_DL + '/' + rest
                data = cached('dl:' + rest, lambda: fetch(url))
                self.reply(200, data, 'application/octet-stream')
                return
            # 稀疏索引路径: 1/name, 2/name, 3/n/name, ab/cd/name ...
            url = USTC_INDEX + path
            data = cached('ix:' + path, lambda: fetch(url))
            self.reply(200, data, 'text/plain',
                       {'etag': '"proxy-%s"' % hashlib.sha256(data).hexdigest()[:16]})
        except Exception as e:
            sys.stderr.write('[proxy] FAIL %s: %s\n' % (path, e))
            self.reply(502, str(e).encode(), 'text/plain')

    def do_HEAD(self):
        self.do_GET()


if __name__ == '__main__':
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), H)
    sys.stderr.write('[proxy] listening 127.0.0.1:%d cache=%s\n' % (PORT, A.cache))
    srv.serve_forever()
