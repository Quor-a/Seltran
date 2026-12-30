#!/usr/bin/env python3
# ADB shell 抽取 phase1: 文件同步与调试面 (SeltranShell 自有层)
# clean-room: 只借公开 ADB 协议事实 (sync 帧 id/服务名/端口规格形),
# 不抄 AOSP 代码。GPL-3.0-or-later, SELinux 只放行登记,
# 写/读/删保留 (真删可重建), root/remount 只已授权不绕过。
# seltran-shell/ 是上游 verbatim 分离合并 (MANIFEST 钉哈希),
# 自有增量落 tools/ 模型层, 不往该目录塞文件。
import hashlib, hmac, io, json, os, socket, struct, threading, time, zipfile
import zlib  # phase3 sync v2 压缩 flags
try:
    import brotli as _brotli  # phase4 bit2, 缺席响亮 FAIL 不冒充
except ImportError:
    _brotli = None

SYNC_DATA_MAX = 64 * 1024
# sync v2 flags 自有口径: bit0 dry-run, bit1 zlib (phase3),
# bit2 brotli / bit3 lz4-block (phase4); 多压缩位同设或
# 其余位响亮 FAIL, 不冒充真 adbd 位分配
SYNC_FLAG_DRY_RUN = 1
SYNC_FLAG_ZLIB = 2
SYNC_FLAG_BROTLI = 4
SYNC_FLAG_LZ4 = 8
SYNC_FLAG_COMPRESSION = (SYNC_FLAG_ZLIB | SYNC_FLAG_BROTLI
                         | SYNC_FLAG_LZ4)
SYNC_DECOMPRESSED_MAX = 64 * 1024 * 1024  # 解压帽防 zip bomb
SYNC_IDS = (b"STAT", b"LIST", b"SEND", b"RECV", b"DATA",
            b"DONE", b"OKAY", b"FAIL", b"QUIT",
            b"STA2", b"LST2", b"SND2", b"RCV2", b"DNT2")


class AdbError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(msg or code)
        self.code = code


def _frame(fid, payload=b""):
    return fid + struct.pack("<I", len(payload)) + payload


def parse_frames(buf):
    """sync 帧串 -> [(id, payload)]; 截断/未知 id 响亮拒。"""
    out, pos = [], 0
    while pos < len(buf):
        if pos + 8 > len(buf):
            raise AdbError("EINVAL", "short sync frame")
        fid = buf[pos:pos + 4]
        (n,) = struct.unpack("<I", buf[pos + 4:pos + 8])
        pos += 8
        if fid not in SYNC_IDS:
            raise AdbError("EINVAL", "unknown sync id %r" % fid)
        if fid == b"DONE" and pos == len(buf) and n:
            # SEND 的 DONE: 长度字段即 mtime, 无负载
            out.append((fid, struct.pack("<I", n)))
            break
        if pos + n > len(buf):
            raise AdbError("EINVAL", "truncated sync frame")
        out.append((fid, buf[pos:pos + n]))
        pos += n
    return out


class GuestFs:
    """guest 文件面: 文件/目录/链接, 真写读删, JSON 原子持久化。"""

    def __init__(self):
        self.files = {}    # path -> bytes
        self.modes = {}    # path -> int (含类型位)
        self.mtimes = {}
        self.owners = {}   # path -> uid
        self.dirs = {"/"}
        self.links = {}    # path -> target
        self.ro_mounts = {}  # 前缀 -> True (remount 面改)

    @staticmethod
    def _ok(path):
        return (isinstance(path, str) and path.startswith("/")
                and path != "/" and ".." not in path.split("/"))

    def _ro(self, path):
        best = None
        for m in self.ro_mounts:
            if path == m or path.startswith(m.rstrip("/") + "/"):
                if best is None or len(m) > len(best):
                    best = m
        return bool(best and self.ro_mounts[best])

    def mkdirs(self, path):
        parts = [p for p in path.split("/") if p]
        cur = ""
        for p in parts:
            cur += "/" + p
            if cur in self.files:
                raise AdbError("ENOTDIR", cur)
            self.dirs.add(cur)
        return path

    def write(self, path, data, mode=0o100644, uid=2000, mtime=None):
        if not self._ok(path):
            raise AdbError("EINVAL", "bad path %r" % path)
        if self._ro(path):
            raise AdbError("EROFS", path)
        if path in self.dirs:
            raise AdbError("EISDIR", path)
        parent = path.rsplit("/", 1)[0] or "/"
        self.mkdirs(parent)
        self.links.pop(path, None)
        self.files[path] = bytes(data)
        self.modes[path] = mode
        self.mtimes[path] = int(time.time()) if mtime is None else mtime
        self.owners[path] = uid
        return len(data)

    def read(self, path):
        if path in self.links:
            path = self.links[path]
        if path not in self.files:
            raise AdbError("ENOENT", path)
        return self.files[path]

    def delete(self, path):
        """真删: 文件/链接/空目录; 非空目录 ENOTEMPTY。"""
        if self._ro(path):
            raise AdbError("EROFS", path)
        if path in self.files:
            del self.files[path]
            self.modes.pop(path, None)
            self.mtimes.pop(path, None)
            self.owners.pop(path, None)
            return True
        if path in self.links:
            del self.links[path]
            return True
        if path in self.dirs and path != "/":
            pre = path + "/"
            if any(p.startswith(pre) for p in
                   list(self.files) + list(self.dirs)
                   + list(self.links)):
                raise AdbError("ENOTEMPTY", path)
            self.dirs.discard(path)
            return True
        raise AdbError("ENOENT", path)

    def stat(self, path):
        if path in self.files:
            return {"mode": self.modes.get(path, 0o100644),
                    "size": len(self.files[path]),
                    "mtime": self.mtimes.get(path, 0),
                    "uid": self.owners.get(path, 0)}
        if path in self.dirs:
            return {"mode": 0o040755, "size": 0, "mtime": 0,
                    "uid": 0}
        if path in self.links:
            return {"mode": 0o120777,
                    "size": len(self.links[path]),
                    "mtime": 0, "uid": 0}
        return {"mode": 0, "size": 0, "mtime": 0, "uid": 0}

    def list_dir(self, path):
        if path not in self.dirs:
            raise AdbError("ENOENT", path)
        pre = path.rstrip("/") + "/"
        names = set()
        for p in list(self.files) + list(self.dirs) + list(self.links):
            if p.startswith(pre):
                names.add(p[len(pre):].split("/")[0])
        return [{"name": n, **self.stat(pre + n)}
                for n in sorted(names)]

    def save(self, host_path):
        blob = {"files": {p: d.hex() for p, d in self.files.items()},
                "modes": self.modes, "mtimes": self.mtimes,
                "owners": self.owners, "dirs": sorted(self.dirs),
                "links": self.links}
        tmp = host_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(blob, f)
        os.replace(tmp, host_path)

    @classmethod
    def load(cls, host_path):
        with open(host_path) as f:
            blob = json.load(f)
        fs = cls()
        fs.files = {p: bytes.fromhex(h)
                    for p, h in blob["files"].items()}
        fs.modes = {p: int(m) for p, m in blob["modes"].items()}
        fs.mtimes = {p: int(m) for p, m in blob["mtimes"].items()}
        fs.owners = {p: int(u) for p, u in blob["owners"].items()}
        fs.dirs = set(blob["dirs"]) | {"/"}
        fs.links = dict(blob["links"])
        return fs


class SeltranAdbShell:
    """SeltranShell 自有 ADB 面: 身份/请求账本 + sync/forward/
    jdwp/bugreport/install/remount/root。身份缺省 shell(2000),
    root 只 debuggable+已授权, 生产构建响亮拒不绕过。"""

    def __init__(self, debuggable=False, authorized=False):
        self.fs = GuestFs()
        self.debuggable = debuggable
        self.authorized = authorized
        self.uid = 2000
        self.gid = 2000
        self.groups = [2000, 1004, 1007, 1011, 3003, 1015, 1028]
        self.seclabel = "u:r:shell:s0"
        self.requests = []       # 请求账本 (身份/请求/证明)
        self.selinux_log = []    # 只放行登记 would_deny
        self.forwards = {}       # (dir, local) -> remote
        self._relay = {}         # (dir, local) -> [bytes 队列]
        self.processes = {}      # pid -> {name, debuggable}
        self.jdwp_trackers = []
        self.jdwp_sessions = {}  # pid -> session dict
        self.packages = {}       # name -> {version, data_dir}
        self.recovery_mode = False
        self.verity_disabled = False
        self.props = {"ro.debuggable": "1" if debuggable else "0",
                      "ro.build.type":
                          "userdebug" if debuggable else "user"}
        self.log_ring = []
        # phase2: bugreport provider 注册表 / 真 socket forward
        self.bugreport_providers = {}   # name -> fn(shell)->str
        self._sock_forwards = {}        # port -> {srv, thread, stop}
        # phase3: provider 超时/大小帽登记 name -> (timeout_s, max_bytes)
        self.bugreport_provider_limits = {}
        # phase3: JDWP 类注册表 pid -> {sig: class dict}, id 计数
        self.jdwp_classes = {}
        self._jdwp_next_id = 1
        # phase4: JDWP 线程登记 pid->{tid:thread}, 异常对象登记
        self.jdwp_threads = {}
        self.jdwp_objects = {}
        # phase3: remount 分区模型 (已知分区/verity 面/overlay 账)
        self.partitions = {
            p: {"verity": True, "overlay_base": None,
                "overlay_writes": set()}
            for p in ("/system", "/vendor", "/product",
                      "/system_ext", "/odm")}

    # ---- 身份/请求/SELinux 只放行 ----
    def identity(self):
        return {"uid": self.uid, "gid": self.gid,
                "groups": list(self.groups),
                "seclabel": self.seclabel,
                "root": self.uid == 0}

    def _request(self, op, detail, ok=True):
        self.requests.append({"op": op, "detail": detail,
                              "uid": self.uid, "ok": ok,
                              "seq": len(self.requests) + 1})
        return ok

    def _selinux(self, action, target, would_deny=False):
        self.selinux_log.append(
            {"action": action, "target": target,
             "granted": 1, "would_deny": 1 if would_deny else 0,
             "context": self.seclabel})

    # ---- sync 协议面 (push/pull/stat/list/send/recv) ----
    def sync_stat(self, path):
        st = self.fs.stat(path)
        self._request("sync:STAT", path)
        return b"STAT" + struct.pack("<III", st["mode"],
                                     st["size"], st["mtime"])

    def sync_list(self, path):
        try:
            entries = self.fs.list_dir(path)
        except AdbError as e:
            return _frame(b"FAIL", str(e).encode())
        out = b""
        for e in entries:
            raw = e["name"].encode()
            out += b"DENT" + struct.pack(
                "<IIII", e["mode"], e["size"], e["mtime"],
                len(raw)) + raw
        self._request("sync:LIST", path)
        return out + _frame(b"DONE")

    def sync_send_frames(self, path, data, mode=0o100644,
                         mtime=None):
        """组 SEND 帧串 (host 侧形): SEND path,mode + DATA..+DONE。"""
        arg = ("%s,%d" % (path, mode)).encode()
        out = _frame(b"SEND", arg)
        for i in range(0, len(data), SYNC_DATA_MAX):
            out += _frame(b"DATA", data[i:i + SYNC_DATA_MAX])
        out += b"DONE" + struct.pack(
            "<I", int(time.time()) if mtime is None else mtime)
        return out

    def sync_recv_frames(self, path):
        try:
            data = self.fs.read(path)
        except AdbError as e:
            return _frame(b"FAIL", str(e).encode())
        out = b""
        for i in range(0, len(data), SYNC_DATA_MAX):
            out += _frame(b"DATA", data[i:i + SYNC_DATA_MAX])
        self._request("sync:RECV", path)
        return out + _frame(b"DONE")

    def sync_handle(self, payload):
        """设备侧 sync 请求分发: 整表校验后落盘, 坏帧 FAIL
        且不破坏旧文件。"""
        try:
            frames = parse_frames(payload)
        except AdbError as e:
            return _frame(b"FAIL", str(e).encode())
        if not frames:
            return _frame(b"FAIL", b"empty sync request")
        fid, body = frames[0]
        if fid == b"QUIT":
            return b""
        if fid == b"STAT":
            return self.sync_stat(body.decode())
        if fid == b"LIST":
            return self.sync_list(body.decode())
        if fid == b"RECV":
            return self.sync_recv_frames(body.decode())
        # phase2 sync v2 与本层对接 (STA2/LST2/SND2/RCV2)
        if fid == b"STA2":
            return self.sync_stat2(body.decode())
        if fid == b"LST2":
            return self.sync_list2(body.decode())
        if fid == b"RCV2":
            return self.sync_recv2(body.decode())
        if fid == b"SND2":
            return self._sync_send2(frames)
        if fid != b"SEND":
            return _frame(b"FAIL", b"unknown sync id")
        try:
            arg = body.decode()
            path, sep, raw_mode = arg.rpartition(",")
            mode = int(raw_mode)
            if not sep or not GuestFs._ok(path):
                raise AdbError("EINVAL", "bad SEND path")
            chunks, mtime = [], None
            for cid, cbody in frames[1:]:
                if cid == b"DONE":
                    mtime = (struct.unpack("<I", cbody)[0]
                             if len(cbody) == 4 else None)
                    break
                if cid != b"DATA":
                    raise AdbError("EINVAL", "expected DATA/DONE")
                if len(cbody) > SYNC_DATA_MAX:
                    raise AdbError("EINVAL", "DATA chunk too large")
                chunks.append(cbody)
            else:
                raise AdbError("EINVAL", "SEND missing DONE")
            self.fs.write(path, b"".join(chunks), mode=mode,
                          uid=self.uid, mtime=mtime)
            self._overlay_track(path)
        except (AdbError, ValueError, UnicodeDecodeError) as e:
            self._request("sync:SEND", arg if 'arg' in dir() else "",
                          ok=False)
            return _frame(b"FAIL", str(e).encode())
        self._selinux("file:write", path)
        self._request("sync:SEND", path)
        return _frame(b"OKAY")

    # ---- phase2 sync v2 (STA2/LST2/SND2/RCV2) ----
    # v2 stat 形: error u32, dev u64, ino u64, mode u32,
    # nlink u32, uid u32, gid u32, size u64, atime/mtime/ctime u64
    @staticmethod
    def _stat2_blob(st, error=0):
        return struct.pack(
            "<IQQIIIIQQQQ", error, 1, 1, st["mode"], 1,
            st.get("uid", 0), st.get("uid", 0), st["size"],
            st["mtime"], st["mtime"], st["mtime"])

    def sync_stat2(self, path):
        st = self.fs.stat(path)
        err = 0 if st["mode"] else 2  # ENOENT
        self._request("sync:STA2", path, ok=not err)
        return b"STA2" + self._stat2_blob(st, err)

    def sync_list2(self, path):
        try:
            entries = self.fs.list_dir(path)
        except AdbError as e:
            return _frame(b"FAIL", str(e).encode())
        out = b""
        for e in entries:
            raw = e["name"].encode()
            out += (b"DNT2" + self._stat2_blob(e)
                    + struct.pack("<I", len(raw)) + raw)
        self._request("sync:LST2", path)
        return out + _frame(b"DONE")

    # SND2/RCV2 arg: path,mode,flags / path,flags
    # flags bit0 = dry-run (只校验不落盘), bit1 = zlib 压缩
    # (phase3: DATA 拼合为 zlib 流, 解压校验后落盘);
    # 未知位响亮 FAIL
    # phase4 lz4 block 纯 python; phase5 压缩做 hash 表
    # match 搜索 (贪心, 末 5 字节留 literal), 解压完整校验
    @staticmethod
    def _lz4_emit_len(out, n):
        while n >= 255:
            out.append(255)
            n -= 255
        out.append(n)

    @classmethod
    def _lz4_compress(cls, data):
        n = len(data)
        out = bytearray()
        anchor = 0          # 未发 literal 起点
        pos = 0
        table = {}          # 4 字节序列 -> 最近位置
        # match 起点须 <= n-12, 末 sequence 至少 5 literal
        while pos + 12 <= n:
            seq = data[pos:pos + 4]
            cand = table.get(seq)
            table[seq] = pos
            if cand is None or pos - cand > 0xFFFF \
                    or data[cand:cand + 4] != seq:
                pos += 1
                continue
            mlen = 4
            limit = n - 5 - pos
            while mlen < limit \
                    and data[cand + mlen] == data[pos + mlen]:
                mlen += 1
            lit = pos - anchor
            token_at = len(out)
            out.append(0)
            if lit < 15:
                out[token_at] = lit << 4
            else:
                out[token_at] = 0xF0
                cls._lz4_emit_len(out, lit - 15)
            out += data[anchor:pos]
            out += struct.pack("<H", pos - cand)
            mcode = mlen - 4
            if mcode < 15:
                out[token_at] |= mcode
            else:
                out[token_at] |= 0xF
                cls._lz4_emit_len(out, mcode - 15)
            pos += mlen
            anchor = pos
            if pos - 2 >= 0 and pos + 2 <= n:
                table[data[pos - 2:pos + 2]] = pos - 2
        lit = n - anchor  # 末 sequence 只有 literals, 无 end mark
        if lit < 15:
            out.append(lit << 4)
        else:
            out.append(0xF0)
            cls._lz4_emit_len(out, lit - 15)
        out += data[anchor:]
        return bytes(out)

    @staticmethod
    def _lz4_decompress_capped(blob):
        out = bytearray()
        pos = 0
        while True:
            if pos >= len(blob):
                raise AdbError("EINVAL", "truncated lz4 block")
            token = blob[pos]
            pos += 1
            lit = token >> 4
            if lit == 15:
                while True:
                    if pos >= len(blob):
                        raise AdbError("EINVAL", "truncated lz4 len")
                    b = blob[pos]
                    pos += 1
                    lit += b
                    if b != 255:
                        break
            if pos + lit > len(blob):
                raise AdbError("EINVAL", "truncated lz4 literals")
            out += blob[pos:pos + lit]
            pos += lit
            if len(out) > SYNC_DECOMPRESSED_MAX:
                raise AdbError("EFBIG", "decompressed over cap")
            if pos == len(blob):
                break
            if pos + 2 > len(blob):
                raise AdbError("EINVAL", "truncated lz4 offset")
            offset = blob[pos] | (blob[pos + 1] << 8)
            pos += 2
            if offset == 0 or offset > len(out):
                raise AdbError("EINVAL", "bad lz4 offset")
            mlen = token & 0xF
            if mlen == 15:
                while True:
                    if pos >= len(blob):
                        raise AdbError("EINVAL", "truncated lz4 mlen")
                    b = blob[pos]
                    pos += 1
                    mlen += b
                    if b != 255:
                        break
            mlen += 4
            start = len(out) - offset
            for i in range(mlen):
                out.append(out[start + i])
                if len(out) > SYNC_DECOMPRESSED_MAX:
                    raise AdbError("EFBIG", "decompressed over cap")
        return bytes(out)

    @staticmethod
    def _sync_compress(flags, data):
        comp = flags & SYNC_FLAG_COMPRESSION
        if comp == SYNC_FLAG_ZLIB:
            return zlib.compress(data)
        if comp == SYNC_FLAG_BROTLI:
            if _brotli is None:
                raise AdbError("ENOSYS", "brotli module absent")
            return _brotli.compress(data)
        if comp == SYNC_FLAG_LZ4:
            return SeltranAdbShell._lz4_compress(data)
        if comp:
            raise AdbError("EINVAL", "multiple compression flags")
        return data

    @staticmethod
    def _sync_decompress(flags, blob):
        comp = flags & SYNC_FLAG_COMPRESSION
        if comp == SYNC_FLAG_ZLIB:
            return SeltranAdbShell._zlib_decompress_capped(blob)
        if comp == SYNC_FLAG_BROTLI:
            if _brotli is None:
                raise AdbError("ENOSYS", "brotli module absent")
            try:
                d = _brotli.Decompressor()
                parts, total = [], 0
                for i in range(0, len(blob), 65536):
                    chunk = d.process(blob[i:i + 65536])
                    total += len(chunk)
                    if total > SYNC_DECOMPRESSED_MAX:
                        raise AdbError("EFBIG",
                                       "decompressed over cap")
                    parts.append(chunk)
                out = b"".join(parts)
            except AdbError:
                raise
            except Exception as e:
                raise AdbError("EINVAL", "bad brotli stream: %s" % e)
            if not d.is_finished():
                raise AdbError("EINVAL", "truncated brotli stream")
            return out
        if comp == SYNC_FLAG_LZ4:
            return SeltranAdbShell._lz4_decompress_capped(blob)
        if comp:
            raise AdbError("EINVAL", "multiple compression flags")
        return blob

    @staticmethod
    def _check_sync_flags(flags):
        if flags & ~(SYNC_FLAG_DRY_RUN | SYNC_FLAG_COMPRESSION):
            raise AdbError("EINVAL", "unknown sync flags")
        comp = flags & SYNC_FLAG_COMPRESSION
        if comp & (comp - 1):
            raise AdbError("EINVAL", "multiple compression flags")

    @staticmethod
    def _zlib_decompress_capped(blob):
        d = zlib.decompressobj()
        try:
            out = d.decompress(blob, SYNC_DECOMPRESSED_MAX + 1)
        except zlib.error as e:
            raise AdbError("EINVAL", "bad zlib stream: %s" % e)
        if len(out) > SYNC_DECOMPRESSED_MAX or d.unconsumed_tail:
            raise AdbError("EFBIG", "decompressed over cap")
        if not d.eof:
            raise AdbError("EINVAL", "truncated zlib stream")
        if d.unused_data:
            raise AdbError("EINVAL", "trailing bytes after zlib")
        return out

    def _sync_send2(self, frames):
        arg = frames[0][1].decode(errors="replace")
        try:
            path, raw_mode, raw_flags = arg.rsplit(",", 2)
            mode, flags = int(raw_mode), int(raw_flags)
            self._check_sync_flags(flags)
            if not GuestFs._ok(path):
                raise AdbError("EINVAL", "bad SND2 path")
            chunks, mtime = [], None
            for cid, cbody in frames[1:]:
                if cid == b"DONE":
                    mtime = (struct.unpack("<I", cbody)[0]
                             if len(cbody) == 4 else None)
                    break
                if cid != b"DATA" or len(cbody) > SYNC_DATA_MAX:
                    raise AdbError("EINVAL", "bad SND2 DATA")
                chunks.append(cbody)
            else:
                raise AdbError("EINVAL", "SND2 missing DONE")
            blob = b"".join(chunks)
            if flags & SYNC_FLAG_COMPRESSION:  # 先解压校验再落盘
                blob = self._sync_decompress(flags, blob)
            if not flags & SYNC_FLAG_DRY_RUN:  # dry-run 不破坏旧文件
                self.fs.write(path, blob, mode=mode,
                              uid=self.uid, mtime=mtime)
                self._overlay_track(path)
        except (AdbError, ValueError) as e:
            self._request("sync:SND2", arg, ok=False)
            return _frame(b"FAIL", str(e).encode())
        self._selinux("file:write", path)
        self._request("sync:SND2", path)
        return _frame(b"OKAY")

    def sync_send2_frames(self, path, data, mode=0o100644,
                          flags=0, mtime=None):
        arg = ("%s,%d,%d" % (path, mode, flags)).encode()
        out = _frame(b"SND2", arg)
        if flags & SYNC_FLAG_COMPRESSION:  # host 侧压缩
            data = self._sync_compress(flags, data)
        for i in range(0, len(data), SYNC_DATA_MAX):
            out += _frame(b"DATA", data[i:i + SYNC_DATA_MAX])
        out += b"DONE" + struct.pack(
            "<I", int(time.time()) if mtime is None else mtime)
        return out

    def sync_recv2(self, arg):
        path, sep, raw_flags = arg.rpartition(",")
        if not sep:
            path, flags = arg, 0
        else:
            try:
                flags = int(raw_flags)
            except ValueError:
                return _frame(b"FAIL", b"bad RCV2 flags")
        try:
            self._check_sync_flags(flags)
        except AdbError as e:
            return _frame(b"FAIL", str(e).encode())
        if flags & SYNC_FLAG_DRY_RUN:  # 只报存在性, 不传数据
            st = self.fs.stat(path)
            if not st["mode"]:
                return _frame(b"FAIL", b"ENOENT")
            self._request("sync:RCV2", path + " (dry-run)")
            return _frame(b"DONE")
        if flags & SYNC_FLAG_COMPRESSION:  # 压缩回传
            try:
                blob = self._sync_compress(flags, self.fs.read(path))
            except AdbError as e:
                return _frame(b"FAIL", str(e).encode())
            out = b""
            for i in range(0, len(blob), SYNC_DATA_MAX):
                out += _frame(b"DATA", blob[i:i + SYNC_DATA_MAX])
            self._request("sync:RCV2", path + " (compressed)")
            return out + _frame(b"DONE")
        return self.sync_recv_frames(path)

    def pull2(self, path, flags=0):
        """phase3 RCV2 高层: flags bit1 时解压校验后回原文。"""
        frames = parse_frames(self.sync_handle(
            _frame(b"RCV2", ("%s,%d" % (path, flags)).encode())))
        if frames and frames[0][0] == b"FAIL":
            raise AdbError("ENOENT", frames[0][1].decode())
        blob = b"".join(b for fid, b in frames if fid == b"DATA")
        if flags & SYNC_FLAG_COMPRESSION:
            return self._sync_decompress(flags, blob)
        return blob

    def push2(self, data, path, mode=0o100644, flags=0):
        resp = self.sync_handle(
            self.sync_send2_frames(path, data, mode, flags))
        if resp[:4] != b"OKAY":
            raise AdbError("EIO", resp[8:].decode(errors="replace"))
        return len(data)

    # push/pull 高层 (SeltranShell 命令面)
    def push(self, data, path, mode=0o100644):
        resp = self.sync_handle(self.sync_send_frames(path, data,
                                                      mode))
        if resp[:4] != b"OKAY":
            raise AdbError("EIO", resp[8:].decode(errors="replace"))
        return len(data)

    def pull(self, path):
        frames = parse_frames(self.sync_recv_frames(path))
        if frames and frames[0][0] == b"FAIL":
            raise AdbError("ENOENT", frames[0][1].decode())
        return b"".join(b for fid, b in frames if fid == b"DATA")

    def delete(self, path):
        """sync 无删帧, SeltranShell 自有删面 (真删)。"""
        ok = self.fs.delete(path)
        self._overlay_track(path)  # phase3 overlay 删面入账
        self._selinux("file:unlink", path)
        self._request("shell:rm", path)
        return ok

    # ---- forward/reverse 端口面 ----
    @staticmethod
    def _parse_endpoint(spec):
        if not isinstance(spec, str) or ":" not in spec:
            raise AdbError("EINVAL", "bad endpoint %r" % spec)
        kind, _, rest = spec.partition(":")
        if kind == "tcp":
            try:
                port = int(rest)
            except ValueError:
                raise AdbError("EINVAL", "bad tcp port")
            if not 0 <= port <= 65535:
                raise AdbError("EINVAL", "tcp port range")
            return ("tcp", port)
        if kind in ("localabstract", "localfilesystem",
                    "localreserved"):
            if not rest:
                raise AdbError("EINVAL", "empty local name")
            return (kind, rest)
        if kind == "jdwp":
            try:
                return ("jdwp", int(rest))
            except ValueError:
                raise AdbError("EINVAL", "bad jdwp pid")
        raise AdbError("EINVAL", "unknown endpoint kind %s" % kind)

    def forward(self, local, remote, reverse=False, rebind=False):
        lo = self._parse_endpoint(local)
        rm = self._parse_endpoint(remote)
        if rm[0] == "jdwp" and rm[1] not in self.processes:
            raise AdbError("ENOENT", "jdwp pid %d" % rm[1])
        key = ("reverse" if reverse else "forward", lo)
        if key in self.forwards and not rebind:
            raise AdbError("EBUSY", "already forwarded %s" % local)
        self.forwards[key] = rm
        self._relay.setdefault(key, [])
        self._request("reverse" if reverse else "forward",
                      "%s->%s" % (local, remote))
        return {"local": lo, "remote": rm, "reverse": reverse}

    def forward_remove(self, local, reverse=False):
        key = ("reverse" if reverse else "forward",
               self._parse_endpoint(local))
        if key not in self.forwards:
            raise AdbError("ENOENT", local)
        del self.forwards[key]
        self._relay.pop(key, None)
        return True

    def forward_list(self):
        return [{"direction": d, "local": lo, "remote": rm}
                for (d, lo), rm in sorted(
                    self.forwards.items(), key=lambda kv: str(kv[0]))]

    def relay_send(self, local, data, reverse=False):
        key = ("reverse" if reverse else "forward",
               self._parse_endpoint(local))
        if key not in self.forwards:
            raise AdbError("ECONNREFUSED", local)
        self._relay[key].append(bytes(data))
        return len(data)

    def relay_recv(self, local, reverse=False):
        key = ("reverse" if reverse else "forward",
               self._parse_endpoint(local))
        if key not in self.forwards:
            raise AdbError("ECONNREFUSED", local)
        out = b"".join(self._relay[key])
        self._relay[key] = []
        return out

    # ---- jdwp 调试面 ----
    def register_process(self, pid, name, debuggable=False):
        self.processes[int(pid)] = {"name": name,
                                    "debuggable": bool(debuggable)}
        for cb in self.jdwp_trackers:
            cb(self.jdwp_list())
        return pid

    def unregister_process(self, pid):
        self.processes.pop(int(pid), None)
        self.jdwp_sessions.pop(int(pid), None)
        for cb in self.jdwp_trackers:
            cb(self.jdwp_list())

    def jdwp_list(self):
        """adb jdwp: 只列 debuggable (root 身份全列)。"""
        return sorted(pid for pid, p in self.processes.items()
                      if p["debuggable"] or self.uid == 0)

    def track_jdwp(self, callback):
        self.jdwp_trackers.append(callback)
        callback(self.jdwp_list())
        return len(self.jdwp_trackers)

    def jdwp_attach(self, pid):
        pid = int(pid)
        proc = self.processes.get(pid)
        if proc is None:
            raise AdbError("ENOENT", "pid %d" % pid)
        if not proc["debuggable"] and self.uid != 0:
            self._request("jdwp:attach", str(pid), ok=False)
            raise AdbError("EPERM", "not debuggable")
        if pid in self.jdwp_sessions:
            raise AdbError("EBUSY", "already attached")
        sess = {"pid": pid, "name": proc["name"],
                "breakpoints": {}, "events": [], "suspended": False,
                "next_bp": 1}
        self.jdwp_sessions[pid] = sess
        self._selinux("process:ptrace", proc["name"])
        self._request("jdwp:attach", str(pid))
        return sess

    def jdwp_breakpoint(self, pid, location):
        sess = self._jdwp_sess(pid)
        bp = sess["next_bp"]
        sess["next_bp"] += 1
        sess["breakpoints"][bp] = location
        return bp

    def jdwp_hit(self, pid, bp):
        sess = self._jdwp_sess(pid)
        if bp not in sess["breakpoints"]:
            raise AdbError("ENOENT", "breakpoint %s" % bp)
        sess["suspended"] = True
        ev = {"kind": "breakpoint", "bp": bp,
              "location": sess["breakpoints"][bp]}
        sess["events"].append(ev)
        return ev

    def jdwp_resume(self, pid):
        sess = self._jdwp_sess(pid)
        sess["suspended"] = False
        sess["events"].append({"kind": "resume"})
        return True

    def jdwp_detach(self, pid):
        self._jdwp_sess(pid)
        del self.jdwp_sessions[int(pid)]
        self._request("jdwp:detach", str(pid))
        return True

    def _jdwp_sess(self, pid):
        sess = self.jdwp_sessions.get(int(pid))
        if sess is None:
            raise AdbError("ENOTCONN", "jdwp pid %s" % pid)
        return sess

    # ---- bugreport 面 ----
    def log(self, line):
        self.log_ring.append(str(line))
        del self.log_ring[:-512]

    # phase2 bugreport 分节 provider 注册
    # phase3: timeout_s/max_bytes 帽 (缺省 5s/1MiB, 坏帽响亮拒)
    def register_bugreport_provider(self, name, fn,
                                    timeout_s=5.0,
                                    max_bytes=1024 * 1024):
        if not name or "/" in name or not callable(fn):
            raise AdbError("EINVAL", "bad provider %r" % name)
        if not (0 < timeout_s <= 60) or not (0 < max_bytes):
            raise AdbError("EINVAL", "bad provider limits")
        if name in self.bugreport_providers:
            raise AdbError("EBUSY", "provider %s" % name)
        self.bugreport_providers[name] = fn
        self.bugreport_provider_limits[name] = (timeout_s, max_bytes)
        self._request("bugreport:provider+", name)
        return name

    def unregister_bugreport_provider(self, name):
        if name not in self.bugreport_providers:
            raise AdbError("ENOENT", name)
        del self.bugreport_providers[name]
        self.bugreport_provider_limits.pop(name, None)
        return True

    def _provider_section(self, name, box, timed_out=False):
        """phase3/5: provider 结果成节单源 (超时/错误/超帽)。"""
        timeout_s, max_bytes = self.bugreport_provider_limits.get(
            name, (5.0, 1024 * 1024))
        if timed_out:
            return "provider-timeout: %s after %ss" % (name,
                                                       timeout_s)
        if "error" in box:
            return "provider-error: %s" % box["error"]
        raw = box["text"].encode()
        if len(raw) > max_bytes:
            return (raw[:max_bytes].decode(errors="ignore")
                    + "\nprovider-truncated: %d bytes over cap %d"
                    % (len(raw), max_bytes))
        return box["text"]

    def _run_provider(self, name, fn):
        """phase3: 线程内跑 provider, 超时记 timeout 节不拖整包
        (线程 daemon, 迟到结果丢弃); 超帽截断带原大小登记。"""
        timeout_s, _ = self.bugreport_provider_limits.get(
            name, (5.0, 1024 * 1024))
        box = {}
        def run():
            try:
                box["text"] = str(fn(self))
            except Exception as e:  # noqa: provider 隔离
                box["error"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(timeout_s)
        return self._provider_section(name, box,
                                      timed_out=t.is_alive())

    def _run_providers_parallel(self):
        """phase5: 全部 provider 线程同起, 各按自有 timeout
        自共同起点计截止; 慢者超时成节不拖其余。"""
        jobs = []
        start = time.monotonic()
        for name, fn in sorted(self.bugreport_providers.items()):
            timeout_s, _ = self.bugreport_provider_limits.get(
                name, (5.0, 1024 * 1024))
            box = {}
            def run(fn=fn, box=box):
                try:
                    box["text"] = str(fn(self))
                except Exception as e:  # noqa: provider 隔离
                    box["error"] = e
            t = threading.Thread(target=run, daemon=True)
            t.start()
            jobs.append((name, t, box, start + timeout_s))
        sections = {}
        for name, t, box, deadline in jobs:
            t.join(max(0.0, deadline - time.monotonic()))
            sections["provider-%s.txt" % name] = \
                self._provider_section(name, box,
                                       timed_out=t.is_alive())
        return sections

    def bugreport(self, path="/data/local/tmp/bugreport.zip",
                  max_total_bytes=None, sink=None, parallel=False):
        # phase4 整包大小帽: 超帽先截 provider/logcat 大节
        # 并登记 truncated 节; sink 分块流式回调 (64KiB)
        sections = {
            "props.txt": "\n".join(
                "%s=%s" % kv for kv in sorted(self.props.items())),
            "identity.txt": json.dumps(self.identity()),
            "logcat.txt": "\n".join(self.log_ring),
            "packages.txt": "\n".join(sorted(self.packages)),
            "jdwp.txt": "\n".join(str(p) for p in self.jdwp_list()),
            "forwards.txt": json.dumps(
                self.forward_list(), default=str),
        }
        # provider 分节: 失败/超时/超帽只记该节, 不拖垮整包
        # phase5 parallel=True 同起收集, 缺省串行口径不变
        if parallel:
            sections.update(self._run_providers_parallel())
        else:
            for pname, fn in sorted(
                    self.bugreport_providers.items()):
                sections["provider-%s.txt" % pname] = \
                    self._run_provider(pname, fn)
        def build(secs):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w",
                                 zipfile.ZIP_DEFLATED) as z:
                for name, text in secs.items():
                    z.writestr(name, text)
            return buf.getvalue()
        truncated = []
        data = build(sections)
        if max_total_bytes is not None:
            if max_total_bytes <= 0:
                raise AdbError("EINVAL", "bad bugreport cap")
            # 逐轮截最大可截节 (provider/logcat) 直至入帽
            while len(data) > max_total_bytes:
                cands = [n for n in sections
                         if (n.startswith("provider-")
                             or n == "logcat.txt")
                         and len(sections[n]) > 64]
                if not cands:
                    raise AdbError(
                        "EFBIG",
                        "bugreport cap %d below minimum %d"
                        % (max_total_bytes, len(data)))
                name = max(cands, key=lambda n: len(sections[n]))
                orig = len(sections[name].encode())
                sections[name] = sections[name][:len(
                    sections[name]) // 2]
                if name not in truncated:
                    truncated.append(name)
                sections["truncated.txt"] = "\n".join(
                    "%s truncated from %d bytes (cap %d)"
                    % (n, orig, max_total_bytes)
                    for n in truncated)
                data = build(sections)
        self.fs.write(path, data, uid=self.uid)
        if sink is not None:  # 分节流式写: 64KiB 分块回调
            for i in range(0, len(data), 65536):
                sink(data[i:i + 65536])
        self._request("bugreport", path)
        return {"path": path, "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "sections": sorted(sections),
                "truncated": truncated,
                "parallel": bool(parallel)}

    # ---- install/uninstall/sideload 面 ----
    @staticmethod
    def _apk_info(data):
        if not data.startswith(b"PK\x03\x04"):
            raise AdbError("EINVAL", "not an apk (no zip magic)")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = z.namelist()
                if "AndroidManifest.xml" not in names:
                    raise AdbError("EINVAL", "no AndroidManifest")
                meta = {}
                if "META-INF/seltran.json" in names:
                    meta = json.loads(z.read("META-INF/seltran.json"))
        except zipfile.BadZipFile:
            raise AdbError("EINVAL", "corrupt apk zip")
        name = meta.get("package")
        if not name:
            raise AdbError("EINVAL", "package name unknown")
        return {"package": name,
                "version": int(meta.get("version", 1)),
                "split": meta.get("split")}

    def install(self, data, replace=False, downgrade=False,
                grant_all=False):
        info = self._apk_info(data)
        name = info["package"]
        old = self.packages.get(name)
        if old and not replace:
            raise AdbError("EEXIST", name)
        if old and info["version"] < old["version"] \
                and not downgrade:
            raise AdbError("EINVAL", "downgrade needs -d")
        path = "/data/app/%s/base.apk" % name
        self.fs.write(path, data, uid=1000)
        self.fs.mkdirs("/data/data/%s" % name)
        self.packages[name] = {
            "version": info["version"], "apk": path,
            "data_dir": "/data/data/%s" % name,
            "grant_all": bool(grant_all)}
        self._request("install", name)
        return {"package": name, "version": info["version"],
                "replaced": bool(old)}

    def install_multiple(self, datas, replace=False,
                         downgrade=False, grant_all=False):
        """phase2 install-multiple/split: 全表校验后原子落盘,
        任一坏包整批拒不半装; 须恰一 base + 同包同版本 split。"""
        if not datas:
            raise AdbError("EINVAL", "install-multiple empty")
        infos = [self._apk_info(d) for d in datas]  # 先全校验
        names = {i["package"] for i in infos}
        versions = {i["version"] for i in infos}
        if len(names) != 1 or len(versions) != 1:
            raise AdbError("EINVAL", "split package/version mismatch")
        bases = [i for i in infos if not i["split"]]
        splits = [i["split"] for i in infos if i["split"]]
        if len(bases) != 1 or len(set(splits)) != len(splits):
            raise AdbError("EINVAL", "need one base, unique splits")
        name, version = names.pop(), versions.pop()
        old = self.packages.get(name)
        if old and not replace:
            raise AdbError("EEXIST", name)
        if old and version < old["version"] and not downgrade:
            raise AdbError("EINVAL", "downgrade needs -d")
        # 校验全过才落盘 (旧 split 先清, 防残留)
        if old:
            for sp in old.get("splits", {}).values():
                self.fs.delete(sp)
        split_paths = {}
        for info, data in zip(infos, datas):
            if info["split"]:
                p = "/data/app/%s/split_%s.apk" % (name,
                                                   info["split"])
                self.fs.write(p, data, uid=1000)
                split_paths[info["split"]] = p
        base_data = datas[infos.index(bases[0])]
        path = "/data/app/%s/base.apk" % name
        self.fs.write(path, base_data, uid=1000)
        self.fs.mkdirs("/data/data/%s" % name)
        self.packages[name] = {
            "version": version, "apk": path, "splits": split_paths,
            "data_dir": "/data/data/%s" % name,
            "grant_all": bool(grant_all)}
        self._request("install-multiple", name)
        return {"package": name, "version": version,
                "splits": sorted(split_paths),
                "replaced": bool(old)}

    def uninstall(self, name, keep_data=False):
        pkg = self.packages.pop(name, None)
        if pkg is None:
            raise AdbError("ENOENT", name)
        self.fs.delete(pkg["apk"])
        for sp in pkg.get("splits", {}).values():  # phase2 split 真删
            self.fs.delete(sp)
        if not keep_data:
            for p in [p for p in self.fs.files
                      if p.startswith(pkg["data_dir"] + "/")]:
                self.fs.delete(p)
            try:
                self.fs.delete(pkg["data_dir"])
            except AdbError:
                pass
        self._request("uninstall", name)
        return True

    def sideload(self, data, expected_sha256=None):
        """recovery sideload: 非 recovery 响亮拒; 校验和不符拒,
        不绕签名面 (只登记校验结果)。"""
        if not self.recovery_mode:
            raise AdbError("EPERM", "sideload needs recovery mode")
        digest = hashlib.sha256(data).hexdigest()
        if expected_sha256 and digest != expected_sha256:
            self._request("sideload", digest, ok=False)
            raise AdbError("EINVAL", "sideload checksum mismatch")
        path = "/cache/sideload.zip"
        self.fs.write(path, data, uid=0)
        self._request("sideload", digest)
        return {"path": path, "sha256": digest, "size": len(data)}

    # ---- remount/root 服务面 (只已授权不绕过) ----
    def root(self):
        if not self.debuggable:
            self._request("root:", "", ok=False)
            raise AdbError(
                "EPERM",
                "adbd cannot run as root in production builds")
        if not self.authorized:
            self._request("root:", "", ok=False)
            raise AdbError("EPERM", "root not authorized")
        self.uid = self.gid = 0
        self.seclabel = "u:r:su:s0"
        self._request("root:", "restarting adbd as root")
        return self.identity()

    def unroot(self):
        self.uid = self.gid = 2000
        self.seclabel = "u:r:shell:s0"
        self._request("unroot:", "restarting adbd as shell")
        return self.identity()

    # phase3 remount 与分区模型联动: 已知分区表/overlay 账/
    # 回滚只读恢复基线; 未知分区响亮拒不虚构
    def _overlay_track(self, path):
        for part, info in self.partitions.items():
            if info["overlay_base"] is not None and (
                    path == part
                    or path.startswith(part + "/")):
                info["overlay_writes"].add(path)

    def partition_status(self):
        return {p: {"readonly": bool(self.fs.ro_mounts.get(p)),
                    "verity": info["verity"]
                    and not self.verity_disabled,
                    "overlay": info["overlay_base"] is not None,
                    "overlay_writes":
                        sorted(info["overlay_writes"])}
                for p, info in sorted(self.partitions.items())}

    def remount(self, partition="/system"):
        if not self.debuggable or not self.authorized:
            self._request("remount", partition, ok=False)
            raise AdbError("EPERM", "remount not authorized")
        if partition not in self.partitions:
            self._request("remount", partition, ok=False)
            raise AdbError("EINVAL",
                           "unknown partition %s" % partition)
        if not self.verity_disabled:
            self._request("remount", partition, ok=False)
            raise AdbError(
                "EPERM",
                "verity enabled; disable-verity first (authorized)")
        info = self.partitions[partition]
        if info["overlay_base"] is None:  # 首 remount 记基线
            pre = partition + "/"
            info["overlay_base"] = {
                p: d for p, d in self.fs.files.items()
                if p.startswith(pre)}
            info["overlay_writes"] = set()
        self.fs.ro_mounts[partition] = False
        self._selinux("filesystem:remount", partition)
        self._request("remount", partition)
        return {"partition": partition, "readonly": False,
                "overlay": True}

    def remount_all(self):
        """adb remount 无参形: 已知分区逐个, 结果逐项登记。"""
        return [self.remount(p) for p in sorted(self.partitions)]

    def mount_readonly(self, partition="/system"):
        """回滚只读: overlay 写面恢复基线 (新增真删/改动还原),
        分区回 ro; 未 remount 过响亮拒。"""
        if partition not in self.partitions:
            raise AdbError("EINVAL",
                           "unknown partition %s" % partition)
        info = self.partitions[partition]
        if info["overlay_base"] is None:
            raise AdbError("EINVAL", "not remounted: %s"
                           % partition)
        base = info["overlay_base"]
        for path in sorted(info["overlay_writes"]):
            if path in base:
                self.fs.files[path] = base[path]
            elif path in self.fs.files:
                self.fs.delete(path)
        info["overlay_base"] = None
        info["overlay_writes"] = set()
        self.fs.ro_mounts[partition] = True
        self._request("mount-readonly", partition)
        return {"partition": partition, "readonly": True}

    # phase4 overlay 与分区镜像联动: diff/导出镜像/应用镜像
    def partition_overlay_diff(self, partition="/system"):
        if partition not in self.partitions:
            raise AdbError("EINVAL",
                           "unknown partition %s" % partition)
        info = self.partitions[partition]
        base = info["overlay_base"]
        if base is None:
            raise AdbError("EINVAL", "not remounted: %s"
                           % partition)
        added, modified, deleted = [], [], []
        for path in sorted(info["overlay_writes"]):
            if path in base and path not in self.fs.files:
                deleted.append(path)
            elif path not in base and path in self.fs.files:
                added.append(path)
            elif path in base and \
                    self.fs.files.get(path) != base[path]:
                modified.append(path)
        return {"added": added, "modified": modified,
                "deleted": deleted}

    @staticmethod
    def _image_signature(manifest, signing_key):
        """phase5: HMAC-SHA256 签 manifest (不含 signature
        本体, sort_keys 规范形); 钥匙调用方给, 不内置。"""
        body = {k: v for k, v in manifest.items()
                if k != "signature"}
        return hmac.new(
            bytes(signing_key),
            json.dumps(body, sort_keys=True).encode(),
            hashlib.sha256).hexdigest()

    def export_partition_image(self, partition="/system",
                               base_manifest=None,
                               signing_key=None):
        """合并后分区镜像 zip: manifest 带逐文件 sha256,
        含 overlay diff 登记; 未 remount 导当前面 diff 空。
        phase5: base_manifest 给定时只带相对基线变更/新增
        文件 + deleted 清单 (增量); signing_key 给定时
        manifest 带 HMAC 签名。"""
        if partition not in self.partitions:
            raise AdbError("EINVAL",
                           "unknown partition %s" % partition)
        pre = partition + "/"
        files = {p: d for p, d in sorted(self.fs.files.items())
                 if p.startswith(pre)}
        try:
            diff = self.partition_overlay_diff(partition)
        except AdbError:
            diff = {"added": [], "modified": [], "deleted": []}
        hashes = {p: hashlib.sha256(d).hexdigest()
                  for p, d in files.items()}
        manifest = {"partition": partition, "diff": diff,
                    "kind": "full", "files": hashes}
        if base_manifest is not None:
            base_files = base_manifest.get("files") \
                if isinstance(base_manifest, dict) else None
            if not isinstance(base_files, dict) \
                    or base_manifest.get("partition") != partition:
                raise AdbError("EINVAL", "bad base manifest")
            changed = {p: h for p, h in hashes.items()
                       if base_files.get(p) != h}
            manifest = {
                "partition": partition, "diff": diff,
                "kind": "incremental", "files": changed,
                "base_files": dict(base_files),
                "deleted": sorted(p for p in base_files
                                  if p not in hashes)}
            files = {p: files[p] for p in changed}
        if signing_key is not None:
            manifest["signature"] = {
                "alg": "hmac-sha256",
                "value": self._image_signature(manifest,
                                               signing_key)}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w",
                             zipfile.ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps(manifest))
            for p, d in files.items():
                z.writestr("files" + p, d)
        self._request("partition-image:export", partition)
        return buf.getvalue()

    def apply_partition_image(self, partition, data,
                              signing_key=None,
                              require_signature=False):
        """应用镜像: manifest/哈希/路径全校验后原子替换分区
        文件面 (镜像外旧文件真删), 基线重置为镜像面。
        phase5: 签名镜像须给对钥匙 (无钥 EPERM/错钥与
        篡改 EINVAL), require_signature 时未签名拒; 增量
        镜像先核当前面与 base_files 全等 (漂移拒不半应用),
        再删 deleted/写变更, 其余文件保留。"""
        if partition not in self.partitions:
            raise AdbError("EINVAL",
                           "unknown partition %s" % partition)
        if not self.debuggable or not self.authorized:
            raise AdbError("EPERM", "apply image not authorized")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                manifest = json.loads(z.read("manifest.json"))
                if manifest.get("partition") != partition:
                    raise AdbError("EINVAL", "partition mismatch")
                sig = manifest.get("signature")
                if sig is None and require_signature:
                    raise AdbError("EINVAL", "image unsigned")
                if sig is not None:
                    if signing_key is None:
                        raise AdbError(
                            "EPERM", "signed image needs key")
                    if sig.get("alg") != "hmac-sha256" \
                            or not hmac.compare_digest(
                                str(sig.get("value", "")),
                                self._image_signature(
                                    manifest, signing_key)):
                        raise AdbError("EINVAL",
                                       "image signature mismatch")
                pre = partition + "/"
                new_files = {}
                for p, digest in manifest["files"].items():
                    if not p.startswith(pre) \
                            or ".." in p.split("/"):
                        raise AdbError("EINVAL", "bad image path")
                    blob = z.read("files" + p)
                    if hashlib.sha256(blob).hexdigest() != digest:
                        raise AdbError("EINVAL",
                                       "image hash mismatch %s" % p)
                    new_files[p] = blob
                deleted = manifest.get("deleted", [])
                for p in deleted:
                    if not p.startswith(pre) \
                            or ".." in p.split("/"):
                        raise AdbError("EINVAL", "bad image path")
        except (zipfile.BadZipFile, KeyError, ValueError) as e:
            raise AdbError("EINVAL", "bad partition image: %s" % e)
        pre = partition + "/"
        kind = manifest.get("kind", "full")
        if kind == "incremental":
            base_files = manifest.get("base_files")
            current = {p: hashlib.sha256(d).hexdigest()
                       for p, d in self.fs.files.items()
                       if p.startswith(pre)}
            if not isinstance(base_files, dict) \
                    or current != base_files:
                raise AdbError(
                    "EINVAL",
                    "incremental base mismatch for %s" % partition)
            merged = {p: d for p, d in self.fs.files.items()
                      if p.startswith(pre)}
            for p in deleted:
                merged.pop(p, None)
            merged.update(new_files)
        elif kind == "full":
            merged = dict(new_files)
        else:
            raise AdbError("EINVAL", "bad image kind %r" % kind)
        for p in [p for p in self.fs.files if p.startswith(pre)]:
            del self.fs.files[p]
        was_ro = self.fs.ro_mounts.get(partition)
        self.fs.ro_mounts[partition] = False
        for p, blob in merged.items():
            self.fs.write(p, blob, uid=0)
        if was_ro:
            self.fs.ro_mounts[partition] = True
        info = self.partitions[partition]
        info["overlay_base"] = dict(merged)
        info["overlay_writes"] = set()
        self._request("partition-image:apply", partition)
        return {"partition": partition, "kind": kind,
                "files": sorted(merged)}

    def disable_verity(self):
        if not self.debuggable or not self.authorized:
            raise AdbError("EPERM", "disable-verity not authorized")
        self.verity_disabled = True
        self._request("disable-verity", "")
        return True

    # ---- phase2 JDWP 线协议 (握手/命令包/事件包) ----
    JDWP_HANDSHAKE = b"JDWP-Handshake"

    def jdwp_handshake(self, data):
        """握手: 恰 14 字节魔数回显同串, 否则响亮拒。"""
        if data != self.JDWP_HANDSHAKE:
            self._request("jdwp:handshake", "", ok=False)
            raise AdbError("EINVAL", "bad JDWP handshake")
        self._request("jdwp:handshake", "")
        return self.JDWP_HANDSHAKE

    @staticmethod
    def jdwp_packet(pid_packet_id, cmdset, cmd, data=b"",
                    flags=0, error=0):
        # 头: length u32 BE(含头) id u32 flags u8 cmdset u8 cmd u8
        # 回复包 flags=0x80, cmdset/cmd 位为 error u16 BE
        if flags & 0x80:
            head = struct.pack(">IIBH", 11 + len(data),
                               pid_packet_id, flags, error)
        else:
            head = struct.pack(">IIBBB", 11 + len(data),
                               pid_packet_id, flags, cmdset, cmd)
        return head + data

    @staticmethod
    def jdwp_parse_packet(buf):
        if len(buf) < 11:
            raise AdbError("EINVAL", "short JDWP packet")
        length, pid_id, flags = struct.unpack(">IIB", buf[:9])
        if length < 11 or length > len(buf):
            raise AdbError("EINVAL", "bad JDWP length")
        body = buf[11:length]
        if flags & 0x80:
            (error,) = struct.unpack(">H", buf[9:11])
            return {"id": pid_id, "flags": flags, "error": error,
                    "data": body, "rest": buf[length:]}
        return {"id": pid_id, "flags": flags,
                "cmdset": buf[9], "cmd": buf[10],
                "data": body, "rest": buf[length:]}

    # phase3 JDWP 类/方法注册表与命令集 (公开 JDWP 规格形:
    # cmdset 1=VirtualMachine 2=ReferenceType 3=ClassType
    # 6=Method; 字符串 int 长度前缀, ID 8 字节)
    @staticmethod
    def _jdwp_str(text):
        raw = text.encode()
        return struct.pack(">I", len(raw)) + raw

    @staticmethod
    def _jdwp_read_str(data, pos=0):
        if pos + 4 > len(data):
            raise AdbError("EINVAL", "short JDWP string")
        (n,) = struct.unpack(">I", data[pos:pos + 4])
        if pos + 4 + n > len(data):
            raise AdbError("EINVAL", "truncated JDWP string")
        return data[pos + 4:pos + 4 + n].decode(), pos + 4 + n

    def register_jdwp_class(self, pid, signature, methods=(),
                            fields=(), superclass=None,
                            source_file=None, modifiers=0x21):
        """登记进程类面: methods/fields 为 (name, sig) 序,
        分配 refType/method/field ID (单调不复用)。"""
        if not signature.startswith("L") \
                or not signature.endswith(";"):
            raise AdbError("EINVAL", "bad class sig %r" % signature)
        table = self.jdwp_classes.setdefault(int(pid), {})
        if signature in table:
            raise AdbError("EBUSY", signature)
        def alloc():
            i = self._jdwp_next_id
            self._jdwp_next_id += 1
            return i
        # phase4: methods/fields 可带第三元 (callable/初值);
        # phase5 第四元 modifiers (缺省 0x9 static public,
        # 实例成员给 0x1)
        cls = {"id": alloc(), "signature": signature,
               "superclass": superclass,
               "source_file": source_file or (
                   signature[1:-1].rsplit("/", 1)[-1] + ".java"),
               "modifiers": modifiers, "status": 7,  # verified+
               "methods": [{"id": alloc(), "name": m[0],
                            "sig": m[1],
                            "modifiers": m[3] if len(m) > 3 else 0x9,
                            "fn": m[2] if len(m) > 2 else None}
                           for m in methods],
               "fields": [{"id": alloc(), "name": f[0],
                           "sig": f[1],
                           "modifiers": f[3] if len(f) > 3 else 0x9,
                           "value": f[2] if len(f) > 2 else None}
                          for f in fields]}
        table[signature] = cls
        self._request("jdwp:class+", "%s:%s" % (pid, signature))
        return cls["id"]

    # phase4 JDWP tagged value 编解码 (公开规格形)
    _JDWP_VALUE_FMT = {"Z": ">B", "B": ">b", "C": ">H",
                       "S": ">h", "I": ">i", "J": ">q",
                       "F": ">f", "D": ">d"}

    @classmethod
    def _jdwp_encode_value(cls, sig, value):
        tag = sig[0] if sig else "V"
        if tag == "V":
            return b"V"
        if tag in "L[":
            return tag.encode() + struct.pack(
                ">Q", int(value or 0))
        fmt = cls._JDWP_VALUE_FMT.get(tag)
        if fmt is None:
            raise AdbError("EINVAL", "bad value sig %r" % sig)
        if value is None:
            value = 0
        if tag == "Z":
            value = 1 if value else 0
        return tag.encode() + struct.pack(fmt, value)

    @classmethod
    def _jdwp_decode_value(cls, data, pos=0):
        if pos >= len(data):
            raise AdbError("EINVAL", "short JDWP value")
        tag = chr(data[pos])
        pos += 1
        if tag == "V":
            return None, pos
        if tag in "L[":
            if pos + 8 > len(data):
                raise AdbError("EINVAL", "short JDWP object id")
            (v,) = struct.unpack(">Q", data[pos:pos + 8])
            return v, pos + 8
        fmt = cls._JDWP_VALUE_FMT.get(tag)
        if fmt is None:
            raise AdbError("EINVAL", "bad JDWP value tag %r" % tag)
        size = struct.calcsize(fmt)
        if pos + size > len(data):
            raise AdbError("EINVAL", "short JDWP value body")
        (v,) = struct.unpack(fmt, data[pos:pos + size])
        if tag == "Z":
            v = bool(v)
        return v, pos + size

    def register_jdwp_thread(self, pid, name, frames=()):
        """登记进程线程面: frames 为 (class_sig, method) 序。"""
        table = self.jdwp_threads.setdefault(int(pid), {})
        if any(t["name"] == name for t in table.values()):
            raise AdbError("EBUSY", name)
        tid = self._jdwp_next_id
        self._jdwp_next_id += 1
        table[tid] = {"id": tid, "name": name,
                      "status": 1,  # RUNNING
                      "suspend_count": 0,
                      "frames": list(frames)}
        self._request("jdwp:thread+", "%s:%s" % (pid, name))
        return tid

    def _jdwp_class_by_id(self, pid, ref_id):
        for cls in self.jdwp_classes.get(int(pid), {}).values():
            if cls["id"] == ref_id:
                return cls
        return None

    # phase5 JDWP 对象登记: 实例字段值逐对象隔离, 静态字段
    # 不入实例面; String 对象带 string_value
    def register_jdwp_object(self, pid, signature,
                             field_values=None,
                             string_value=None):
        cls = self.jdwp_classes.get(int(pid), {}).get(signature)
        if cls is None:
            raise AdbError("EINVAL", "unknown class %s" % signature)
        values = {}
        for f in cls["fields"]:
            if f["modifiers"] & 0x8:  # static 不入实例面
                continue
            values[f["name"]] = f["value"]
        for name, value in (field_values or {}).items():
            field = next((f for f in cls["fields"]
                          if f["name"] == name), None)
            if field is None or field["modifiers"] & 0x8:
                raise AdbError("EINVAL",
                               "bad instance field %s" % name)
            values[name] = value
        oid = self._jdwp_next_id
        self._jdwp_next_id += 1
        self.jdwp_objects[oid] = {
            "kind": "string" if string_value is not None
                    else "object",
            "pid": int(pid), "class_signature": signature,
            "class_id": cls["id"], "fields": values,
            "string_value": string_value,
            "disable_collection": 0, "collected": False}
        self._request("jdwp:object+", "%s:%s" % (pid, signature))
        return oid

    def jdwp_collect_object(self, pid, oid):
        """模型 GC 回收: DisableCollection 计数 >0 时 EBUSY
        不回收; 回收后对象面响亮失效不冒充存活。"""
        obj = self.jdwp_objects.get(int(oid))
        if obj is None or obj.get("pid") != int(pid):
            raise AdbError("ENOENT", "object %s" % oid)
        if obj.get("disable_collection", 0) > 0:
            raise AdbError("EBUSY", "collection disabled")
        obj["collected"] = True
        obj["fields"] = {}
        self._request("jdwp:object-collect", "%s:%s" % (pid, oid))
        return True

    def _jdwp_object(self, pid, oid):
        obj = self.jdwp_objects.get(int(oid))
        if obj is None or obj.get("pid") != int(pid) \
                or obj.get("collected"):
            return None
        return obj

    # phase5 事件过滤: modifiers 解析与命中判定 (公开 JDWP
    # EventRequest modifier kind 形, clean-room)
    _JDWP_MODIFIER_FIXED = {1: 4, 2: 4, 3: 8, 4: 8, 7: 25,
                            8: 10, 9: 16, 10: 16, 11: 8}

    def _jdwp_parse_modifiers(self, data, pos):
        """回 (modifiers, pos); 坏形/未知 kind 回 None。"""
        if pos + 4 > len(data):
            return [], pos  # 旧形无 modifiers 计数兼容
        (count,) = struct.unpack(">I", data[pos:pos + 4])
        pos += 4
        mods = []
        for _ in range(count):
            if pos >= len(data):
                return None, pos
            kind = data[pos]
            pos += 1
            if kind in (5, 6):  # ClassMatch/ClassExclude pattern
                try:
                    pattern, pos = self._jdwp_read_str(data, pos)
                except (AdbError, UnicodeDecodeError):
                    return None, pos
                mods.append({"kind": kind, "pattern": pattern})
            elif kind in self._JDWP_MODIFIER_FIXED:
                size = self._JDWP_MODIFIER_FIXED[kind]
                if pos + size > len(data):
                    return None, pos
                raw = data[pos:pos + size]
                pos += size
                mod = {"kind": kind, "raw": raw}
                if kind == 1:
                    mod["count"] = struct.unpack(">I", raw)[0]
                elif kind == 3:
                    mod["thread_id"] = struct.unpack(">Q", raw)[0]
                elif kind == 4:
                    mod["class_id"] = struct.unpack(">Q", raw)[0]
                elif kind == 8:
                    mod["class_id"] = struct.unpack(
                        ">Q", raw[:8])[0]
                    mod["caught"] = bool(raw[8])
                    mod["uncaught"] = bool(raw[9])
                elif kind == 11:
                    mod["object_id"] = struct.unpack(">Q", raw)[0]
                mods.append(mod)
            else:
                return None, pos
        return mods, pos

    @staticmethod
    def _jdwp_class_pattern_match(pattern, signature):
        """pattern 对类名 (Lcom/example/Point; -> com.example
        .Point) 的 * 前/后缀通配 (JDWP 形)。"""
        name = signature[1:-1].replace("/", ".") \
            if signature.startswith("L") \
            and signature.endswith(";") else signature
        if pattern.startswith("*") and pattern.endswith("*") \
                and len(pattern) > 1:
            return pattern[1:-1] in name
        if pattern.startswith("*"):
            return name.endswith(pattern[1:])
        if pattern.endswith("*"):
            return name.startswith(pattern[:-1])
        return name == pattern

    def jdwp_emit_event(self, pid, event_kind,
                        class_signature=None, thread_id=None,
                        object_id=None, caught=None):
        """事件发生面: 逐登记请求过过滤 (类匹配/排除/线程/
        实例/异常 caught/计数), 命中登记事件并按 suspend
        policy 挂起; 回命中 requestID 序。Count modifier
        只在第 N 次到达时命中一次。"""
        sess = self._jdwp_sess(pid)
        hits = []
        for req_id, req in sorted(
                sess.get("event_requests", {}).items()):
            if req["kind"] != event_kind:
                continue
            ok = True
            for mod in req["modifiers"]:
                kind = mod["kind"]
                if kind == 5 and not (
                        class_signature and
                        self._jdwp_class_pattern_match(
                            mod["pattern"], class_signature)):
                    ok = False
                elif kind == 6 and class_signature and \
                        self._jdwp_class_pattern_match(
                            mod["pattern"], class_signature):
                    ok = False
                elif kind == 3 and thread_id != mod["thread_id"]:
                    ok = False
                elif kind == 11 and object_id != mod["object_id"]:
                    ok = False
                elif kind == 4:
                    cls = self.jdwp_classes.get(
                        int(pid), {}).get(class_signature or "")
                    if cls is None or cls["id"] != mod["class_id"]:
                        ok = False
                elif kind == 8:
                    if caught is not None and not (
                            (caught and mod["caught"])
                            or (not caught and mod["uncaught"])):
                        ok = False
                elif kind == 1:
                    req["seen"] = req.get("seen", 0) + 1
                    if req["seen"] != mod["count"]:
                        ok = False
                if not ok:
                    break
            if ok:
                hits.append(req_id)
                sess["events"].append(
                    {"kind": "event", "event_kind": event_kind,
                     "request_id": req_id,
                     "class_signature": class_signature})
                if req["suspend_policy"] == 2:
                    sess["suspended"] = True
        return hits

    def jdwp_command(self, pid, packet):
        """已 attach 会话的命令分发: VirtualMachine Version/
        IDSizes/Resume/Dispose, EventRequest Set(断点登记)。
        未知命令回 error 包不冒充成功。"""
        sess = self._jdwp_sess(pid)
        req = self.jdwp_parse_packet(packet)
        if req["flags"] & 0x80:
            raise AdbError("EINVAL", "reply packet as command")
        cs, cmd = req["cmdset"], req["cmd"]
        def reply(data=b"", error=0):
            return self.jdwp_packet(req["id"], 0, 0, data,
                                    flags=0x80, error=error)
        if (cs, cmd) == (1, 1):  # Version
            desc = b"SeltranShell JDWP"
            return reply(struct.pack(">I", len(desc)) + desc
                         + struct.pack(">IIII", 1, 8, 1, 8))
        if (cs, cmd) == (1, 7):  # IDSizes: 5 项各 8
            return reply(struct.pack(">IIIII", 8, 8, 8, 8, 8))
        if (cs, cmd) == (1, 9):  # Resume
            self.jdwp_resume(pid)
            return reply()
        if (cs, cmd) == (1, 6):  # Dispose
            self.jdwp_detach(pid)
            return reply()
        if (cs, cmd) == (15, 1):  # EventRequest.Set
            if not req["data"]:
                return reply(error=113)  # INVALID_EVENT_TYPE 形
            # phase5: kind + suspendPolicy + modifiers 过滤登记
            kind = req["data"][0]
            suspend = req["data"][1] if len(req["data"]) > 1 else 0
            mods, _ = self._jdwp_parse_modifiers(req["data"], 2)
            if mods is None:
                return reply(error=113)
            bp = self.jdwp_breakpoint(pid, "event-kind-%d" % kind)
            sess.setdefault("event_requests", {})[bp] = {
                "kind": kind, "suspend_policy": suspend,
                "modifiers": mods, "seen": 0}
            return reply(struct.pack(">I", bp))
        if (cs, cmd) == (15, 2):  # EventRequest.Clear
            if len(req["data"]) < 5:
                return reply(error=113)
            (req_id,) = struct.unpack(">I", req["data"][1:5])
            requests = sess.setdefault("event_requests", {})
            if req_id not in requests \
                    or requests[req_id]["kind"] != req["data"][0]:
                return reply(error=113)
            del requests[req_id]
            sess["breakpoints"].pop(req_id, None)
            return reply()
        if (cs, cmd) == (15, 3):  # ClearAllBreakpoints
            sess["event_requests"] = {
                k: v for k, v in
                sess.setdefault("event_requests", {}).items()
                if v["kind"] != 2}
            return reply()
        # phase3 类/方法命令集
        table = self.jdwp_classes.get(int(pid), {})
        if (cs, cmd) == (1, 2):  # ClassesBySignature
            try:
                sig, _ = self._jdwp_read_str(req["data"])
            except (AdbError, UnicodeDecodeError):
                return reply(error=20)  # INVALID_CLASS 形
            cls = table.get(sig)
            if cls is None:
                return reply(struct.pack(">I", 0))
            return reply(struct.pack(">IBQ", 1, 1, cls["id"])
                         + struct.pack(">I", cls["status"]))
        if (cs, cmd) == (1, 3):  # AllClasses
            out = struct.pack(">I", len(table))
            for cls in table.values():
                out += (struct.pack(">BQ", 1, cls["id"])
                        + self._jdwp_str(cls["signature"])
                        + struct.pack(">I", cls["status"]))
            return reply(out)
        if (cs, cmd) == (1, 4):  # VirtualMachine.AllThreads
            threads = self.jdwp_threads.get(int(pid), {})
            out = struct.pack(">I", len(threads))
            for tid in threads:
                out += struct.pack(">Q", tid)
            return reply(out)
        if cs == 11:  # ThreadReference: 首参 threadID
            if len(req["data"]) < 8:
                return reply(error=10)  # INVALID_THREAD 形
            (tid,) = struct.unpack(">Q", req["data"][:8])
            thread = self.jdwp_threads.get(int(pid), {}).get(tid)
            if thread is None:
                return reply(error=10)
            if cmd == 1:  # Name
                return reply(self._jdwp_str(thread["name"]))
            if cmd == 2:  # Suspend
                thread["suspend_count"] += 1
                thread["status"] = 2  # SUSPENDED 形
                return reply()
            if cmd == 3:  # Resume
                if thread["suspend_count"] > 0:
                    thread["suspend_count"] -= 1
                if not thread["suspend_count"]:
                    thread["status"] = 1
                return reply()
            if cmd == 4:  # Status: threadStatus + suspendStatus
                return reply(struct.pack(
                    ">II", thread["status"],
                    1 if thread["suspend_count"] else 0))
            if cmd == 7:  # FrameCount
                return reply(struct.pack(
                    ">I", len(thread["frames"])))
            if cmd == 6:  # Frames: startFrame + length
                if len(req["data"]) < 16:
                    return reply(error=31)  # INVALID_FRAMEID 形
                start, length = struct.unpack(
                    ">ii", req["data"][8:16])
                frames = thread["frames"]
                if start < 0 or start > len(frames):
                    return reply(error=31)
                take = frames[start:] if length < 0 else \
                    frames[start:start + length]
                out = struct.pack(">I", len(take))
                for i, (csig, mname) in enumerate(take):
                    cls = table.get(csig)
                    meth = next(
                        (m for m in (cls or {}).get("methods", [])
                         if m["name"] == mname), None)
                    out += struct.pack(
                        ">QBQQQ", start + i, 1,
                        cls["id"] if cls else 0,
                        meth["id"] if meth else 0, 0)
                return reply(out)
            if cmd == 12:  # SuspendCount
                return reply(struct.pack(
                    ">I", thread["suspend_count"]))
        if cs in (9, 10):  # phase5 Object/StringReference
            if len(req["data"]) < 8:
                return reply(error=20)  # INVALID_OBJECT 形
            (oid,) = struct.unpack(">Q", req["data"][:8])
            raw_obj = self.jdwp_objects.get(oid)
            if (cs, cmd) == (9, 8):  # IsCollected
                if raw_obj is None or raw_obj.get("pid") != int(pid):
                    return reply(error=20)
                return reply(b"\x01" if raw_obj.get("collected")
                             else b"\x00")
            obj = self._jdwp_object(pid, oid)
            if obj is None:
                return reply(error=20)
            cls = self.jdwp_classes.get(int(pid), {}).get(
                obj.get("class_signature") or "")
            if (cs, cmd) == (10, 1):  # StringReference.Value
                if obj.get("kind") != "string":
                    return reply(error=20)
                return reply(self._jdwp_str(obj["string_value"]))
            if (cs, cmd) == (9, 1):  # ReferenceType
                return reply(struct.pack(
                    ">BQ", 1, obj.get("class_id", 0)))
            if (cs, cmd) in ((9, 6), (9, 7)):  # Disable/EnableColl.
                delta = 1 if cmd == 6 else -1
                obj["disable_collection"] = max(
                    0, obj.get("disable_collection", 0) + delta)
                return reply()
            if cls is None:
                return reply(error=20)
            if (cs, cmd) == (9, 2):  # GetValues (实例字段)
                if len(req["data"]) < 12:
                    return reply(error=25)
                (count,) = struct.unpack(">I", req["data"][8:12])
                if len(req["data"]) < 12 + 8 * count:
                    return reply(error=25)
                out = struct.pack(">I", count)
                for i in range(count):
                    (fid,) = struct.unpack(
                        ">Q", req["data"][12 + 8 * i:20 + 8 * i])
                    field = next(
                        (f for f in cls["fields"]
                         if f["id"] == fid), None)
                    if field is None or field["modifiers"] & 0x8:
                        return reply(error=25)
                    out += self._jdwp_encode_value(
                        field["sig"],
                        obj["fields"].get(field["name"]))
                return reply(out)
            if (cs, cmd) == (9, 3):  # SetValues (原子)
                if len(req["data"]) < 12:
                    return reply(error=25)
                (count,) = struct.unpack(">I", req["data"][8:12])
                pos, pending = 12, []
                try:
                    for _ in range(count):
                        if pos + 8 > len(req["data"]):
                            return reply(error=25)
                        (fid,) = struct.unpack(
                            ">Q", req["data"][pos:pos + 8])
                        pos += 8
                        field = next(
                            (f for f in cls["fields"]
                             if f["id"] == fid), None)
                        if field is None \
                                or field["modifiers"] & 0x8:
                            return reply(error=25)
                        value, pos = self._jdwp_decode_value(
                            req["data"], pos)
                        pending.append((field["name"], value))
                except AdbError:
                    return reply(error=25)
                for name, value in pending:
                    obj["fields"][name] = value
                return reply()
            if (cs, cmd) == (9, 5):  # InvokeMethod (实例)
                # objectID threadID classID methodID argc tagged*
                if len(req["data"]) < 36:
                    return reply(error=23)
                tid, _cid, mid, argc = struct.unpack(
                    ">QQQI", req["data"][8:36])
                if tid not in self.jdwp_threads.get(int(pid), {}):
                    return reply(error=10)
                meth = next(
                    (m for m in cls["methods"] if m["id"] == mid),
                    None)
                if meth is None:
                    return reply(error=23)
                if meth["fn"] is None:
                    return reply(error=99)
                pos, args = 36, []
                try:
                    for _ in range(argc):
                        value, pos = self._jdwp_decode_value(
                            req["data"], pos)
                        args.append(value)
                except AdbError:
                    return reply(error=23)
                ret_sig = meth["sig"].rsplit(")", 1)[-1]
                try:
                    if meth["modifiers"] & 0x8:
                        result = meth["fn"](*args)
                    else:  # 实例方法首参为字段面 dict
                        result = meth["fn"](obj["fields"], *args)
                except Exception as e:
                    exc_id = self._jdwp_next_id
                    self._jdwp_next_id += 1
                    self.jdwp_objects[exc_id] = {
                        "kind": "exception", "detail": str(e)}
                    return reply(
                        self._jdwp_encode_value(ret_sig, None)
                        + struct.pack(">Q", exc_id))
                return reply(
                    self._jdwp_encode_value(ret_sig, result)
                    + struct.pack(">Q", 0))
            return reply(error=99)
        if cs in (2, 3):  # ReferenceType/ClassType: 首参 refID
            if len(req["data"]) < 8:
                return reply(error=20)
            (ref_id,) = struct.unpack(">Q", req["data"][:8])
            cls = self._jdwp_class_by_id(pid, ref_id)
            if cls is None:
                return reply(error=20)  # INVALID_CLASS
            if (cs, cmd) == (2, 1):  # Signature
                return reply(self._jdwp_str(cls["signature"]))
            if (cs, cmd) == (2, 3):  # Modifiers
                return reply(struct.pack(">I", cls["modifiers"]))
            if (cs, cmd) == (2, 4):  # Fields
                out = struct.pack(">I", len(cls["fields"]))
                for f in cls["fields"]:
                    out += (struct.pack(">Q", f["id"])
                            + self._jdwp_str(f["name"])
                            + self._jdwp_str(f["sig"])
                            + struct.pack(">I", f["modifiers"]))
                return reply(out)
            if (cs, cmd) == (2, 5):  # Methods
                out = struct.pack(">I", len(cls["methods"]))
                for m in cls["methods"]:
                    out += (struct.pack(">Q", m["id"])
                            + self._jdwp_str(m["name"])
                            + self._jdwp_str(m["sig"])
                            + struct.pack(">I", m["modifiers"]))
                return reply(out)
            if (cs, cmd) == (2, 7):  # SourceFile
                return reply(self._jdwp_str(cls["source_file"]))
            if (cs, cmd) == (2, 9):  # Status
                return reply(struct.pack(">I", cls["status"]))
            if (cs, cmd) == (3, 1):  # ClassType.Superclass
                sup = table.get(cls["superclass"] or "")
                return reply(struct.pack(
                    ">Q", sup["id"] if sup else 0))
            if (cs, cmd) == (2, 6):  # GetValues (静态字段值)
                if len(req["data"]) < 12:
                    return reply(error=25)  # INVALID_FIELDID 形
                (count,) = struct.unpack(">I", req["data"][8:12])
                if len(req["data"]) < 12 + 8 * count:
                    return reply(error=25)
                out = struct.pack(">I", count)
                for i in range(count):
                    (fid,) = struct.unpack(
                        ">Q", req["data"][12 + 8 * i:20 + 8 * i])
                    field = next(
                        (f for f in cls["fields"]
                         if f["id"] == fid), None)
                    if field is None:
                        return reply(error=25)
                    out += self._jdwp_encode_value(
                        field["sig"], field["value"])
                return reply(out)
            if (cs, cmd) == (3, 2):  # SetValues
                if len(req["data"]) < 12:
                    return reply(error=25)
                (count,) = struct.unpack(">I", req["data"][8:12])
                pos, pending = 12, []
                try:
                    for _ in range(count):
                        if pos + 8 > len(req["data"]):
                            return reply(error=25)
                        (fid,) = struct.unpack(
                            ">Q", req["data"][pos:pos + 8])
                        pos += 8
                        field = next(
                            (f for f in cls["fields"]
                             if f["id"] == fid), None)
                        if field is None:
                            return reply(error=25)
                        value, pos = self._jdwp_decode_value(
                            req["data"], pos)
                        pending.append((field, value))
                except AdbError:
                    return reply(error=25)
                for field, value in pending:  # 全校验后才落
                    field["value"] = value
                return reply()
            if (cs, cmd) == (3, 3):  # InvokeMethod (静态)
                # classID threadID methodID argc tagged* options
                if len(req["data"]) < 28:
                    return reply(error=23)
                tid, mid, argc = struct.unpack(
                    ">QQI", req["data"][8:28])
                if tid not in self.jdwp_threads.get(int(pid), {}):
                    return reply(error=10)  # INVALID_THREAD
                meth = next(
                    (m for m in cls["methods"] if m["id"] == mid),
                    None)
                if meth is None:
                    return reply(error=23)
                if meth["fn"] is None:
                    return reply(error=99)  # 未登记实现不冒充
                pos, args = 28, []
                try:
                    for _ in range(argc):
                        value, pos = self._jdwp_decode_value(
                            req["data"], pos)
                        args.append(value)
                except AdbError:
                    return reply(error=23)
                ret_sig = meth["sig"].rsplit(")", 1)[-1]
                try:
                    result = meth["fn"](*args)
                except Exception as e:  # 异常对象登记回 id
                    exc_id = self._jdwp_next_id
                    self._jdwp_next_id += 1
                    self.jdwp_objects[exc_id] = {
                        "kind": "exception", "detail": str(e)}
                    return reply(
                        self._jdwp_encode_value(ret_sig, None)
                        + struct.pack(">Q", exc_id))
                return reply(
                    self._jdwp_encode_value(ret_sig, result)
                    + struct.pack(">Q", 0))
        if cs == 6:  # Method: refID + methodID
            if len(req["data"]) < 16:
                return reply(error=23)  # INVALID_METHODID 形
            ref_id, method_id = struct.unpack(">QQ",
                                              req["data"][:16])
            cls = self._jdwp_class_by_id(pid, ref_id)
            meth = next((m for m in (cls or {}).get("methods", [])
                         if m["id"] == method_id), None)
            if meth is None:
                return reply(error=23)
            if cmd == 1:  # LineTable: start/end/lines 模型形
                return reply(struct.pack(">QQI", 0, 0, 0))
            if cmd == 2:  # VariableTable: 空表模型形
                return reply(struct.pack(">II", 0, 0))
        sess["events"].append({"kind": "unknown-cmd",
                               "cmdset": cs, "cmd": cmd})
        return reply(error=99)  # NOT_IMPLEMENTED 形

    def jdwp_event_packet(self, pid, bp):
        """断点命中事件包: Event cmdset 64 cmd 100, suspend
        policy + 计数 + kind/requestID/threadID。"""
        ev = self.jdwp_hit(pid, bp)
        data = struct.pack(">BI", 2, 1) + struct.pack(
            ">BIQ", 2, bp, int(pid))  # kind=BREAKPOINT(2)
        self._request("jdwp:event", "%s:%s" % (pid, bp))
        return self.jdwp_packet(0, 64, 100, data), ev

    # ---- phase2 forward 真 socket relay ----
    def start_socket_forward(self, handler=None, port=0):
        """真 TCP 监听 127.0.0.1:port(0=临时口), 每连接
        recv->handler(缺省 echo)->send; stop 真关。"""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(4)
        srv.settimeout(0.2)
        actual = srv.getsockname()[1]
        state = {"srv": srv, "stop": False, "conns": 0}
        fn = handler or (lambda data: data)
        def serve():
            while not state["stop"]:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                state["conns"] += 1
                with conn:
                    conn.settimeout(2)
                    while not state["stop"]:
                        try:
                            data = conn.recv(65536)
                        except OSError:
                            break
                        if not data:
                            break
                        out = fn(data)
                        if out:
                            conn.sendall(out)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        state["thread"] = t
        self._sock_forwards[actual] = state
        self._request("forward:socket", "tcp:%d" % actual)
        return actual

    def stop_socket_forward(self, port):
        state = self._sock_forwards.pop(int(port), None)
        if state is None:
            raise AdbError("ENOENT", "socket forward %s" % port)
        state["stop"] = True
        state["srv"].close()
        state["thread"].join(timeout=2)
        self._request("forward:socket-remove", "tcp:%d" % port)
        return True
