#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""crates_mirror_proxy.py — 本地 crates 稀疏索引代理 (带 403 重试 + 磁盘缓存)。

问题: 中科大 crates.io-index 稀疏镜像对部分索引路径**偶发** 403,
  cargo 的 net.retry 不管 HTTP 4xx, 于是 `cargo install cbindgen` 会在
  任意一个依赖的索引查询上失败; 而同一 URL 重试 8 次实测 8 次 200。
做法: 把 cargo 的 registry 指向本代理 (sparse+http://127.0.0.1:PORT/),
  代理把索引请求转发到 ustc 并在 403/网络错误时自动重试, 成功后落盘缓存;
  config.json 里的 dl 端点也指向本代理, 由它转发 crate 下载。

硬化 (审计 H4):
  - 只绑定回环地址 (127.0.0.1/::1/localhost), 非回环 --host 直接拒绝;
  - 请求路径规范化 + 白名单: 只允许 /config.json、稀疏索引路径
    (1/<name>, 2/<name>, 3/<c>/<name>, <2>/<2>/<name>) 与
    /api/v1/crates/<name>/<version>/download; 含 .. / 反斜杠 / 编码穿越 /
    绝对 URL 的路径一律 404, 不拼上游;
  - 缓存总上限 (--cache-max-mb, 默认 512) + 单对象上限
    (--max-object-mb, 默认 64), 超限按 mtime 淘汰最旧条目;
  - HEAD 只回头部不回 body (旧实现 do_HEAD 调 do_GET 会带 body);
  - 上游响应流式限长读取, 缓存写临时文件原子替换 (唯一 tmp 名防竞态)。

用法: python3 tools/crates_mirror_proxy.py --port 18743 --cache build/crates-proxy-cache
      (前台阻塞; 部署脚本里后台起、trap 收)
"""
import argparse, hashlib, ipaddress, os, re, sys, threading, time
import urllib.parse, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USTC_INDEX = 'https://mirrors.ustc.edu.cn/crates.io-index'
USTC_DL = 'https://mirrors.ustc.edu.cn/crates.io/api/v1/crates'
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]*$')
VER_RE = re.compile(r'^[0-9][0-9A-Za-z.+-]*$')

ap = argparse.ArgumentParser()
ap.add_argument('--host', default='127.0.0.1',
                help='只允许回环地址 (默认 127.0.0.1)')
ap.add_argument('--port', type=int, default=18743)
ap.add_argument('--cache', default='build/crates-proxy-cache')
ap.add_argument('--retries', type=int, default=12)
ap.add_argument('--cache-max-mb', type=int, default=512)
ap.add_argument('--max-object-mb', type=int, default=64)
A = ap.parse_args()

def _is_loopback(host):
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

if not _is_loopback(A.host):
    ap.error('--host 只允许回环地址, 拒绝 %r' % A.host)
if not (1 <= A.port <= 65535):
    ap.error('--port 超范围')
if A.retries < 1 or A.cache_max_mb < 1 or A.max_object_mb < 1:
    ap.error('--retries/--cache-max-mb/--max-object-mb 必须为正')
PORT = A.port
CACHE_MAX = A.cache_max_mb << 20
OBJECT_MAX = A.max_object_mb << 20
os.makedirs(A.cache, exist_ok=True)
_cache_lock = threading.Lock()


def fetch(url):
    last = None
    for i in range(A.retries):
        try:
            req = urllib.request.Request(
                url, headers={'User-Agent': 'cargo-sparse-proxy/1.0'})
            with urllib.request.urlopen(req, timeout=20) as r:
                if r.status == 200:
                    data = r.read(OBJECT_MAX + 1)
                    if len(data) > OBJECT_MAX:
                        raise RuntimeError(
                            '%s 超单对象上限 %d 字节' % (url, OBJECT_MAX))
                    return data
                last = 'HTTP %d' % r.status
        except RuntimeError:
            raise
        except Exception as e:
            last = str(e)
        time.sleep(0.12 + 0.08 * i)
    raise RuntimeError('%s -> %s (%d 次重试)' % (url, last, A.retries))


def _evict_locked(keep):
    """缓存总量超上限时按 mtime 淘汰最旧条目 (keep 为刚写入的文件)。"""
    entries = []
    total = 0
    for name in os.listdir(A.cache):
        p = os.path.join(A.cache, name)
        try:
            if os.path.isfile(p) and not name.endswith('.tmp'):
                st = os.stat(p)
                entries.append((st.st_mtime, st.st_size, p))
                total += st.st_size
        except OSError:
            continue
    entries.sort()
    for _, size, p in entries:
        if total <= CACHE_MAX:
            break
        if p == keep:
            continue
        try:
            os.remove(p)
            total -= size
        except OSError:
            pass


def cached(key, producer):
    p = os.path.join(A.cache, hashlib.sha256(key.encode()).hexdigest())
    if os.path.exists(p) and 0 < os.path.getsize(p) <= OBJECT_MAX:
        with open(p, 'rb') as f:
            return f.read()
    data = producer()
    if len(data) > OBJECT_MAX:
        raise RuntimeError('对象超单对象上限, 不缓存也不返回')
    with _cache_lock:
        tmp = '%s.%d.%d.tmp' % (p, os.getpid(), threading.get_ident())
        with open(tmp, 'wb') as f:
            f.write(data)
        os.replace(tmp, p)
        _evict_locked(p)
    return data


def normalize_path(raw):
    """返回规范化路径或 None (非法/穿越)。只接受 origin-form 绝对路径。"""
    if not raw or not raw.startswith('/') or raw.startswith('//'):
        return None
    path = raw.split('?', 1)[0].split('#', 1)[0]
    # 先解码再查, 防 %2e%2e / %2f / %5c 编码穿越
    path = urllib.parse.unquote(path)
    if '\\' in path or '\0' in path or '//' in path:
        return None
    parts = path.split('/')[1:]
    if any(part in ('', '.', '..') for part in parts):
        return None
    return '/' + '/'.join(parts)


def route(path):
    """白名单路由: 返回 (kind, upstream_url, cache_key) 或 None。"""
    if path == '/config.json':
        return ('config', None, None)
    parts = path.split('/')[1:]
    if len(parts) == 6 and parts[:3] == ['api', 'v1', 'crates'] \
            and parts[5] == 'download' \
            and NAME_RE.match(parts[3]) and VER_RE.match(parts[4]):
        name, ver = parts[3], parts[4]
        url = '%s/%s/%s/download' % (
            USTC_DL, urllib.parse.quote(name), urllib.parse.quote(ver))
        return ('dl', url, 'dl:%s/%s' % (name, ver))
    # 稀疏索引: 1/name, 2/name, 3/n/name, ab/cd/name
    name = parts[-1] if parts else ''
    if NAME_RE.match(name):
        ok = (len(parts) == 2 and parts[0] in ('1', '2')
              and (parts[0] != '1' or len(name) == 1)
              and (parts[0] != '2' or len(name) == 2)) or \
             (len(parts) == 3 and parts[0] == '3' and len(name) == 3
              and parts[1] == name[0]) or \
             (len(parts) == 3 and len(name) >= 4
              and parts[0] == name[:2] and parts[1] == name[2:4])
        if ok:
            url = USTC_INDEX + '/' + '/'.join(
                urllib.parse.quote(p) for p in parts)
            return ('ix', url, 'ix:' + path)
    return None


class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        sys.stderr.write('[proxy] ' + (fmt % args) + '\n')

    def reply(self, code, body, ctype='application/octet-stream',
              extra=None, head=False):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if head:
            return
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def _handle(self, head):
        path = normalize_path(self.path)
        routed = route(path) if path else None
        if routed is None:
            self.reply(404, b'not found\n', 'text/plain', head=head)
            return
        kind, url, key = routed
        try:
            if kind == 'config':
                body = ('{"dl":"http://127.0.0.1:%d/api/v1/crates",'
                        '"api":"https://crates.io/"}' % PORT).encode()
                self.reply(200, body, 'application/json', head=head)
                return
            data = cached(key, lambda: fetch(url))
            if kind == 'dl':
                self.reply(200, data, 'application/octet-stream', head=head)
            else:
                self.reply(200, data, 'text/plain',
                           {'etag': '"proxy-%s"'
                            % hashlib.sha256(data).hexdigest()[:16]},
                           head=head)
        except Exception as e:
            sys.stderr.write('[proxy] FAIL %s: %s\n' % (path, e))
            self.reply(502, str(e).encode(), 'text/plain', head=head)

    def do_GET(self):
        self._handle(head=False)

    def do_HEAD(self):
        self._handle(head=True)


if __name__ == '__main__':
    srv = ThreadingHTTPServer((A.host, PORT), H)
    sys.stderr.write('[proxy] listening %s:%d cache=%s cache_max=%dMB '
                     'object_max=%dMB\n'
                     % (A.host, PORT, A.cache, A.cache_max_mb,
                        A.max_object_mb))
    srv.serve_forever()
