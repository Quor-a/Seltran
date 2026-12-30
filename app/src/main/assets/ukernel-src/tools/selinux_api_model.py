#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SELinux API 模型面, 与 C 面 uk_selinux_api.inc 同源口径: 只放行。"""
ALLOW = {("su", "*", "file", "*"), ("su", "*", "dir", "*"),
         ("su", "*", "process", "*"), ("init", "*", "file", "*"),
         ("init", "*", "dir", "*"),
         ("system_server", "app_data_file", "file", "read"),
         ("system_server", "app_data_file", "file", "write"),
         ("untrusted_app", "app_data_file", "file", "read"),
         ("untrusted_app", "app_data_file", "file", "write"),
         ("untrusted_app", "app_data_file", "file", "unlink"),
         ("untrusted_app", "app_data_file", "dir", "search"),
         ("shell", "shell_data_file", "file", "read"),
         ("shell", "shell_data_file", "file", "write"),
         ("shell", "shell_data_file", "file", "execute")}

# phase15: 组件长度界与 C 面同口径 (user/role <=127 字节,
# type <=255 字节, level <=1023 字节; 超限非法不截断)
_CTX_CAPS = {"user": 128, "role": 128, "type": 256}

def parse_ctx(s):
    # phase10: level 可含类别冒号 (s0:c512,c768), 只切前三段
    p = s.split(":", 3)
    if len(p) not in (3, 4) or not all(p):
        raise ValueError("bad context")
    if len(p[0]) >= 128 or len(p[1]) >= 128 or len(p[2]) >= 256 \
            or (len(p) == 4 and len(p[3]) >= 1024):
        raise ValueError("bad context")
    return {"user": p[0], "role": p[1], "type": p[2],
            "level": p[3] if len(p) == 4 else "s0"}

def check_access(scon, tcon, tclass, perm):
    sc, tc = parse_ctx(scon), parse_ctx(tcon)
    hit = any(a[0] == sc["type"] and a[1] in ("*", tc["type"])
              and a[2] == tclass and a[3] in ("*", perm) for a in ALLOW)
    return {"scon": scon, "tcon": tcon, "tclass": tclass, "perm": perm,
            "granted": 1, "would_deny": 0 if hit else 1,
            "finding": 0 if hit else 1, "audit": 1}

def identity(uid):
    if uid == 0: return ("root", "u:r:su:s0")
    if uid == 1000: return ("system", "u:r:system_server:s0")
    if uid == 2000: return ("shell", "u:r:shell:s0")
    if uid == 1: return ("init", "u:r:init:s0")
    if 10000 <= uid < 20000: return ("app", "u:r:untrusted_app:s0:c512,c768")
    if uid >= 99000: return ("isolated", "u:r:isolated_app:s0")
    return ("other", "u:r:untrusted_app:s0")

def _policy(policy_path):
    """phase22: 策略文件深路径 (>=4096) _deep_open 分量读入
    同 C uk_policy_load/uk_se_fopen, 短路径 Policy 直读。"""
    import os, sys, tempfile
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from ukp_format import Policy
    if len(policy_path) < 4096:
        return Policy(policy_path)
    with _deep_open(policy_path, "rb") as f:
        data = f.read()
    fd, tmp = tempfile.mkstemp(suffix=".ukp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return Policy(tmp)
    finally:
        os.unlink(tmp)

def check_access_policy(policy_path, scon, tcon, tclass, perm):
    """phase2: 真 UKP 策略同源 (与 C uk_avc_raw 同口径), 只放行。
    未知类型/类/权限或权限不属该类抛 ValueError (C 面 rc2)。"""
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    p = _policy(policy_path)
    sc, tc = parse_ctx(scon), parse_ctx(tcon)
    if sc["type"] not in p.types or tc["type"] not in p.types \
            or tclass not in p.classnames or perm not in p.perms:
        raise ValueError("unknown type/class/perm in policy")
    st, tt = p.types.index(sc["type"]), p.types.index(tc["type"])
    ci, pi = p.classnames.index(tclass), p.perms.index(perm)
    if pi not in p.classes[ci][1]:
        raise ValueError("perm not in class")
    req = 1 << pi; ok_mask = dont = 0; aa = 0
    def match(spec, t):
        if spec & 0x80000000:
            return (spec & ~0x80000000) in p.attrmap[t]
        return spec == t
    def cond_ok(c):
        if c == 0xFFFFFFFF:
            return True
        for boolid, expect, neg in p.conds[c]:
            m = bool(p.bools[boolid][1]) == bool(expect)
            if neg:
                m = not m
            if not m:
                return False
        return True
    for r in p.rules:
        if r["cls"] != ci or r["kind"] > 3 or not cond_ok(r["cond"]):
            continue
        if not match(r["src"], st) or not match(r["tgt"], tt):
            continue
        if r["kind"] in (1, 2):
            ok_mask |= r["mask"] & req
        else:
            dont |= r["mask"] & req
        if r["kind"] == 2 and r["mask"] & req:
            aa = 1
    hit = (req & ~ok_mask) == 0
    return {"scon": scon, "tcon": tcon, "tclass": tclass, "perm": perm,
            "granted": 1, "would_deny": 0 if hit else 1,
            "finding": 0 if hit else 1, "audit": 1,
            "auditallow": aa, "dontaudit": dont, "source": "ukp-avc",
            "ntype": p.ntype, "nrule": p.nrule}

def check_access_multi_policy(policy_path, scon, tcon, tclass, perms):
    """phase3: 多 perm 请求同口径, 逐 perm 真策略, 全 granted=1。"""
    rs = [check_access_policy(policy_path, scon, tcon, tclass, pm)
          for pm in perms]
    return {"perms": len(rs), "granted": 1,
            "would_deny": [r["would_deny"] for r in rs],
            "source": "ukp-avc"}

def check_context_policy(policy_path, ctx):
    """phase3: security_check_context 真策略面, 未知 type 抛错。"""
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    p = _policy(policy_path)
    c = parse_ctx(ctx)
    if c["type"] not in p.types:
        raise ValueError("type not in policy")
    return {"context": ctx, "valid": 1, "source": "ukp",
            "type": c["type"]}

def compute_context_policy(policy_path, scon, tcon, tclass, kind="create"):
    """phase3: compute_create/member/relabel 同 C 口径。"""
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    p = _policy(policy_path)
    sc, tc = parse_ctx(scon), parse_ctx(tcon)
    if sc["type"] not in p.types or tc["type"] not in p.types \
            or tclass not in p.classnames:
        raise ValueError("unknown type/class in policy")
    st, tt = p.types.index(sc["type"]), p.types.index(tc["type"])
    ci = p.classnames.index(tclass)
    is_create = kind == "create"
    ntype = st if is_create else tt
    src = sc if is_create else tc
    def match(spec, t):
        if spec & 0x80000000:
            return (spec & ~0x80000000) in p.attrmap[t]
        return spec == t
    for r in p.rules:
        if r["kind"] != 5 or r["cls"] != ci:  # UKR_TRANSITION
            continue
        if not match(r["src"], st) or not match(r["tgt"], tt):
            continue
        if r["mask"] < p.ntype:
            ntype = r["mask"]
        break
    ctx = None
    for c in getattr(p, "ctxs", []) or []:
        name = c[0] if isinstance(c, (tuple, list)) else str(c)
        if parse_ctx(name)["type"] == p.types[ntype]:
            if name.startswith(src["user"] + ":"):
                ctx = name
            break
    if ctx is None:
        ctx = f"{src['user']}:{src['role']}:{p.types[ntype]}:{src['level']}"
    return {"context": ctx, "granted": 1, "source": "ukp"}

# phase16: file_contexts pattern 上限 4095 字节, C 面
# UK_SE_PAT_CAP 同界; 超限计 bad 跳过不截断。
# phase24: 深 pattern 上限 65535 字节 (深根 >8191 子树
# 字面 pattern 专属打标), 文本行界 _FC_LINE_CAP 容
# pattern+mode+ctx 全界, C 面同界。
_PAT_CAP = 65536
_FC_LINE_CAP = _PAT_CAP + 1536 * 2 + 64
# phase25: bin PCRE 降级展开界, C 面 UK_SE_ERE_CAP 同界
# (最坏 \W/\S 13 字节/2 字节, 界内 pattern 展开恒容纳;
# 旧 C 面 3x 界使高展开深 pattern 计 bad, 模型无界分歧)。
# phase28: \pP/\PP 属性类展开 29/30 字节/3 字节成新最坏,
# 界抬至 32 字节/3 字节, C 面同界。
_ERE_CAP = (_PAT_CAP // 3) * 32 + 16
# phase17: property/seapp/seusers/default_contexts 长行
# 全面同界, C 面 UK_SE_LINE_CAP 同界: 含换行内容上限
# 8190 字节 (末行无换行上限 8191), 超界整行计 bad 一次
# 不分片。file_contexts 文本面同行界 (C 面 phase16 起)。
_LINE_CAP = 8192


# phase21: contexts/exclude 文件参数深路径分量解析, C 面
# uk_se_fopen 同口径: >=4096 逐分量 os.open 父 dir_fd +
# 基名, 短路径 open 旧口径。缺文件抛 OSError 同旧面。
def _deep_open(path, mode="r"):
    import os
    if len(path) < 4096:
        return open(path, mode)
    comps = [c for c in path.split("/") if c]
    fd = os.open("/" if path.startswith("/") else ".",
                 os.O_RDONLY | os.O_DIRECTORY)
    try:
        for comp in comps[:-1]:
            nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY,
                          dir_fd=fd)
            os.close(fd); fd = nfd
        ffd = os.open(comps[-1] if comps else ".", os.O_RDONLY,
                      dir_fd=fd)
    finally:
        os.close(fd)
    return os.fdopen(ffd, mode)

def _iter_lines(path, cap=None):
    cap = _LINE_CAP if cap is None else cap
    with _deep_open(path) as f:
        for raw in f:
            content = raw.rstrip("\r\n")
            over = len(content) > (cap - 2
                                    if raw.endswith("\n")
                                    else cap - 1)
            yield content, over

def _stem_len(pat):
    stem = i = 0
    while i < len(pat):
        if pat[i] == "\\" and i + 1 < len(pat):
            stem += 1; i += 2; continue
        if pat[i] in ".^$?*+|[({":
            break
        stem += 1; i += 1
    return stem

_BIN_MODE = {0x1000: "p", 0x2000: "c", 0x4000: "d", 0x6000: "b",
             0x8000: "-", 0xa000: "l", 0xc000: "s"}

def _matchpathcon_bin(data, path, mode):
    """phase8: file_contexts.bin 同 C 面口径 (格式/PCRE 降级
    翻译复用 file_contexts_bin 工具, 无等价构造计 bad 跳过,
    prefix_len (v>=4) 优先度, 同值后条目胜); 畸形抛
    ValueError (C 面 rc2)。"""
    import os, re, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import file_contexts_bin as fcb
    try:
        f = fcb.FCtxBin(data)
    except fcb.FCtxError as e:
        raise ValueError(str(e))
    best = None; best_stem = -1; bad = 0
    for s in f.specs:
        if len(s.regex) >= _PAT_CAP or len(s.ctx) >= 1536:
            bad += 1; continue
        if s.ctx != "<<none>>":
            try: parse_ctx(s.ctx)
            except ValueError: bad += 1; continue
        emode = _BIN_MODE.get(s.mode & 0xf000)
        if mode and emode and emode != mode:
            continue
        ere = fcb.pcre_to_ere(s.regex)
        if ere is None or len(ere) >= _ERE_CAP:
            bad += 1; continue
        py = ere.replace("[[:space:]]", r"[\s]").replace(
            "[^[:space:]]", r"[^\s]")
        try:
            hit = re.fullmatch(py, path, re.DOTALL) is not None
        except re.error:
            bad += 1; continue
        if hit:
            stem = s.prefix_len if f.version >= 4 \
                else _stem_len(s.regex)
            if stem >= best_stem:
                best_stem = stem; best = s.ctx
    return {"context": best, "stem": best_stem if best else -1,
            "entries": len(f.specs), "bad": bad}

def matchpathcon(contexts_path, path, mode=None):
    """phase4/8: file_contexts 文本真解析 (ERE 锚定, 最长 stem
    优先, 同 stem 后条目胜, <<none>> 明示) + phase8
    file_contexts.bin 二进制自动识别; 无命中 context=None。"""
    import re
    with _deep_open(contexts_path, "rb") as fh:
        head = fh.read(4)
    if head == b"\x8a\xff\x7c\xf9":
        with _deep_open(contexts_path, "rb") as fh:
            return _matchpathcon_bin(fh.read(), path, mode)
    best = None; best_stem = -1; entries = bad = 0
    for raw, over in _iter_lines(contexts_path, _FC_LINE_CAP):
        if over:
            bad += 1; continue
        if True:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 2:
                pat, ctx = parts; emode = None
            elif len(parts) == 3 and len(parts[1]) == 2 \
                    and parts[1][0] == "-":
                pat, emode, ctx = parts[0], parts[1][1], parts[2]
            else:
                bad += 1; continue
            if len(pat) >= _PAT_CAP or len(ctx) >= 1536:
                bad += 1; continue
            if ctx != "<<none>>":
                try: parse_ctx(ctx)
                except ValueError: bad += 1; continue
            entries += 1
            if mode and emode and emode != mode:
                continue
            try:
                hit = re.fullmatch(pat, path) is not None
            except re.error:
                bad += 1; continue
            if hit and _stem_len(pat) >= best_stem:
                best_stem = _stem_len(pat); best = ctx
    return {"context": best, "stem": best_stem if best else -1,
            "entries": entries, "bad": bad}

def restorecon_plan(contexts_path, root, recursive=True, exclude=()):
    """phase4: restorecon 计划面 (不打标): 逐路径期望 context。
    phase19: dir_fd 相对遍历同 C 面 uk_se_restorecon_walk_at:
    逻辑路径无 PATH_MAX 界, depth 界 256, stat/打开失败入
    {"path", "context": "", "error": errno} 条目不抛。
    phase20: 深根 (>=4096) 分量解析到父 dir_fd + 基名,
    同 C 面 uk_se_open_parent, 打开失败 error 条目不抛。"""
    import os, stat as statmod, fnmatch
    out = []
    exclude = tuple(_expand_exclude(e) for e in exclude)
    def mode_of(st_mode):
        return ("d" if statmod.S_ISDIR(st_mode) else
                "l" if statmod.S_ISLNK(st_mode) else
                "p" if statmod.S_ISFIFO(st_mode) else
                "s" if statmod.S_ISSOCK(st_mode) else
                "c" if statmod.S_ISCHR(st_mode) else
                "b" if statmod.S_ISBLK(st_mode) else "-")
    def walk(p, dir_fd, name, depth):
        if any(p == e or p.startswith(e.rstrip("/") + "/")
               or (any(c in e for c in "*?[")
                   and fnmatch.fnmatch(p, e))
               for e in exclude):
            return
        if depth > 256:
            out.append({"path": p, "context": "", "error": "depth"})
            return
        try:
            st = (os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                  if dir_fd is not None else os.lstat(p))
        except OSError as exc:
            out.append({"path": p, "context": "",
                        "error": exc.errno})
            return
        r = matchpathcon(contexts_path, p, mode_of(st.st_mode))
        out.append({"path": p, "context": r["context"]})
        if recursive and statmod.S_ISDIR(st.st_mode):
            try:
                fd = os.open(name if dir_fd is not None else p,
                             os.O_RDONLY | os.O_DIRECTORY
                             | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as exc:
                out.append({"path": p, "context": "",
                            "error": exc.errno})
                return
            try:
                for child in sorted(os.listdir(fd)):
                    walk(p + "/" + child, fd, child, depth + 1)
            finally:
                os.close(fd)
    if len(root) >= 4096:  # phase20 深根分量解析
        parts = [c for c in root.rstrip("/").split("/") if c]
        try:
            pfd = os.open("/" if root.startswith("/") else ".",
                          os.O_RDONLY | os.O_DIRECTORY)
            try:
                for comp in parts[:-1]:
                    nfd = os.open(comp, os.O_RDONLY
                                  | os.O_DIRECTORY, dir_fd=pfd)
                    os.close(pfd)
                    pfd = nfd
                walk(root, pfd, parts[-1] if parts else ".", 0)
            finally:
                os.close(pfd)
        except OSError as exc:
            out.append({"path": root, "context": "",
                        "error": exc.errno})
        return out
    walk(root, None, None, 0)
    return out

def selinux_status():
    """phase4: 真 selinuxfs 读面, 缺失如实 absent 不伪造。"""
    import os, struct
    enf = pv = None; seq = policyload = deny = 0
    try:
        enf = open("/sys/fs/selinux/enforce").read().strip()
    except OSError:
        pass
    try:
        pv = open("/sys/fs/selinux/policyvers").read().strip()
    except OSError:
        pass
    try:
        raw = open("/sys/fs/selinux/status", "rb").read(24)
        if len(raw) == 24:
            _v, seq, _e, policyload, deny, _s = struct.unpack(
                "6I", raw)
    except OSError:
        pass
    return {"enabled": 1 if enf is not None else 0,
            "enforcing": enf, "policyvers": pv, "sequence": seq,
            "policyload": policyload, "deny_unknown": deny,
            "guest_model": "allow-only"}

_PROP_TYPES = ("string", "bool", "int", "uint", "double", "enum")

# phase18: exclude 展开结果上限, 变量名上限 127 字节
# 同 C 面 name[128]。phase23: 上限 8191 -> 65535 字节
# (深根 >8191 子树全前缀排除), C 面 UK_SE_EXCL_CAP 同界。
_EXCL_CAP = 65536

def _expand_exclude(e):
    """phase7: exclude $VAR/${VAR}/~/ 展开, 未定义变量抛
    ValueError (C 面 rc2), 字面 $ 后非名字符保持。
    phase23: 展开结果 >=65536 或变量名 >127 抛 ValueError。"""
    import os, re
    if e == "~" or e.startswith("~/"):
        home = os.environ.get("HOME")
        if not home:
            raise ValueError("HOME undefined")
        e = home + e[1:]
    def sub(m):
        name = m.group(1) or m.group(2)
        if len(name) > 127:
            raise ValueError("env name too long")
        if name not in os.environ:
            raise ValueError("undefined env " + name)
        return os.environ[name]
    out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
                 r"|\$([A-Za-z_][A-Za-z0-9_]*)", sub, e)
    if len(out) >= _EXCL_CAP:
        raise ValueError("exclude too long")
    return out

def load_exclude_file(path):
    """phase18/23: --exclude-file 模型面, 与 C 面
    uk_se_rc_load_exclude_file 同口径: 逐行前缀/通配,
    # 注释空行跳过, 行界 _EXCL_CAP (含换行内容
    <=65534/末行 <=65535) 超界抛 ValueError (C 面 rc2)
    不分片, 上限 32 条, 展开同 _expand_exclude。
    缺文件抛 OSError (C 面 rc4)。"""
    out = []
    with _deep_open(path) as fh:
        raws = list(fh)
    for raw0 in raws:
        raw = raw0.rstrip("\r\n")
        over = len(raw) > (_EXCL_CAP - 2
                           if raw0.endswith("\n")
                           else _EXCL_CAP - 1)
        if over:
            raise ValueError("exclude line overlong")
        h = raw.lstrip(" \t").rstrip(" \t\r")
        if not h or h.startswith("#"):
            continue
        if len(out) >= 32:
            raise ValueError("too many excludes")
        out.append(_expand_exclude(h))
    return out

def validate_property_value(ptype, value, enum_values=()):
    """phase7: 与 C uk_se_validate_property_value 同口径。"""
    import math, re
    if value is None:
        return False
    if ptype == "string":
        return len(value) <= 92
    if ptype == "bool":
        return value.lower() in ("1", "y", "yes", "on", "true",
                                 "0", "n", "no", "off", "false")
    if ptype in ("int", "uint"):
        if not value or value[0] in " \t":
            return False
        if ptype == "uint" and value.startswith("-"):
            return False
        m = re.fullmatch(r"([+-]?)(0[xX][0-9a-fA-F]+|0[0-7]*|[0-9]+)",
                         value)
        if not m:
            return False
        sign, digits = m.group(1), m.group(2)
        if len(digits) > 1 and digits.startswith("0") \
                and not digits.lower().startswith("0x") \
                and any(c in digits for c in "89"):
            return False
        if digits.lower().startswith("0x"):
            v = int(digits, 16)
        elif len(digits) > 1 and digits.startswith("0"):
            v = int(digits, 8)
        else:
            v = int(digits, 10)
        if sign == "-":
            v = -v
        if ptype == "int":
            return -(2 ** 63) <= v <= 2 ** 63 - 1
        return 0 <= v <= 2 ** 64 - 1
    if ptype == "double":
        if not value or value[0] in " \t":
            return False
        try:
            v = float(value)
        except ValueError:
            try:
                v = float.fromhex(value)
            except ValueError:
                return False
        return math.isfinite(v)
    if ptype == "enum":
        return bool(enum_values) and value in enum_values
    return False

def matchpropertycon(contexts_path, prop, value=None):
    """phase5/6/7: property_contexts 真解析 (prefix context
    [exact TYPE [enum 值表]|prefix|TYPE [enum 值表]],
    TYPE=string/bool/int/uint/double/enum, 缺省 string),
    最长前缀胜, exact 只等值且胜同长前缀; 带 value 时按
    类型校验 value_valid; 无命中 context=None, 坏行计数。"""
    best = None; best_len = -1; best_exact = 0; best_type = "string"
    best_enum = []
    entries = bad = 0
    for raw, over in _iter_lines(contexts_path):
        if over:
            bad += 1; continue
        if True:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            exact = 0; ptype = "string"; enum_values = []
            if len(parts) < 2:
                bad += 1; continue
            prefix, ctx = parts[0], parts[1]
            rest = parts[2:]
            if not rest or rest == ["prefix"]:
                pass
            elif len(rest) == 1 and rest[0] in _PROP_TYPES:
                ptype = rest[0]
            elif len(rest) >= 2 and rest[0] == "exact" \
                    and rest[1] in _PROP_TYPES:
                exact = 1; ptype = rest[1]
                if ptype == "enum":
                    enum_values = rest[2:]
                elif len(rest) != 2:
                    bad += 1; continue
            elif len(rest) >= 2 and rest[0] == "enum":
                ptype = "enum"; enum_values = rest[1:]
            else:
                bad += 1; continue
            try: parse_ctx(ctx)
            except ValueError: bad += 1; continue
            entries += 1
            hit = (prop == prefix) if exact else prop.startswith(prefix)
            score = len(prefix) + (10000 if exact else 0)
            if hit and score >= best_len:
                best_len = score; best = ctx; best_exact = exact
                best_type = ptype; best_enum = enum_values
    return {"context": best, "exact": best_exact if best else 0,
            "type": best_type if best else None,
            "enum_values": best_enum if best else [],
            "value_valid": (validate_property_value(
                best_type, value, best_enum)
                if best and value is not None else None),
            "entries": entries, "bad": bad}

_SEAPP_OUT = ("domain", "type", "levelFrom", "level")

def _seapp_str_match(pat, val):
    if pat.endswith("*"):
        return val.lower().startswith(pat[:-1].lower())
    return pat.lower() == val.lower()

def _seapp_precedence(e):
    """phase6: 与自有 root 模型 _seapp_precedence 同序 (小者先):
    systemServer, ephemeral 指定, user 指定/具体, seinfo,
    name 指定/具体, privApp 指定, minTargetSdk 高, fromRunAs,
    isolatedCompute, sdkSandboxNext/Audit。"""
    def spec(k):
        v = e.get(k)
        if v is None:
            return (1, 0)
        return (0, -(len(v) - v.endswith("*")))
    try:
        sdk = int(e.get("minTargetSdkVersion", "0"))
    except ValueError:
        sdk = 0
    return (e.get("isSystemServer") != "true",
            "isEphemeralApp" not in e,
            spec("user"), "seinfo" not in e, spec("name"),
            "isPrivApp" not in e, -sdk,
            e.get("fromRunAs") != "true",
            e.get("isIsolatedComputeApp") != "true",
            e.get("isSdkSandboxNext") != "true",
            e.get("isSdkSandboxAudit") != "true")

def _mcs_level(uid, level_from):
    """phase6: 与 root 模型 mcs_level 同口径: app 偏移低/高字节
    c0-255/c256-511, user c512-767/c768-1023。"""
    if level_from in (None, "none"):
        return "s0"
    user, appid = divmod(uid, 100000)
    cats = []
    if level_from in ("app", "all"):
        off = appid - 10000
        if off < 0:
            off = appid
        cats += [off % 256, 256 + (off // 256) % 256]
    if level_from in ("user", "all"):
        cats += [512 + user % 256, 768 + (user // 256) % 256]
    return "s0:" + ",".join("c%d" % c for c in cats)

_SEAPP_DEFAULT_FALSE = ("isSystemServer", "fromRunAs",
                        "isIsolatedComputeApp", "isSdkSandboxNext",
                        "isSdkSandboxAudit")

def matchseappcon(contexts_path, query):
    """phase5/6: seapp_contexts 真解析。selector 全中才命中
    (布尔缺省 false, minTargetSdkVersion 对 targetSdkVersion,
    user/seinfo/name 尾 * 通配大小写不敏感, neverallow 行跳过
    不计 bad), 官方优先级序胜 (非 selector 数), 同序先条目胜;
    level= 显式胜, 否则 query 带 uid 时按 levelFrom 计算类别,
    无 uid 不编造 (level=None)。无命中 domain=None。"""
    best = None; best_key = None; best_sels = -1
    entries = bad = 0
    for raw, over in _iter_lines(contexts_path):
        if over:
            bad += 1; continue
        if True:
            line = raw.strip()
            if not line or line.startswith("#") \
                    or line.lower().startswith("neverallow"):
                continue
            kv = {}
            ok = True
            for tok in line.split():
                if "=" not in tok:
                    ok = False; break
                k, v = tok.split("=", 1)
                if not k or not v or k in kv:
                    ok = False; break
                kv[k] = v
            if not ok or "domain" not in kv or \
                    len(kv.get("domain", "")) >= 256 or \
                    len(kv.get("type", "")) >= 256 or \
                    len(kv.get("levelFrom", "")) >= 64 or \
                    len(kv.get("level", "")) >= 1024:
                bad += 1; continue
            entries += 1
            sels = {k: v for k, v in kv.items()
                    if k not in _SEAPP_OUT}
            hit = True
            for k in _SEAPP_DEFAULT_FALSE:
                if k not in sels and query.get(k, "false") == "true":
                    hit = False
            for k, v in sels.items():
                if k == "minTargetSdkVersion":
                    try:
                        if int(query.get("targetSdkVersion", 0)) < int(v):
                            hit = False
                    except ValueError:
                        hit = False
                elif v in ("true", "false"):
                    if query.get(k, "false") != v:
                        hit = False
                elif k in ("user", "seinfo", "name"):
                    if not _seapp_str_match(v, query.get(k, "")):
                        hit = False
                elif query.get(k) != v:
                    hit = False
            if hit:
                key = _seapp_precedence(kv)
                if best_key is None or key < best_key:
                    best_key = key; best_sels = len(sels)
                    best = {k: kv.get(k) for k in _SEAPP_OUT}
    out = {"domain": None, "type": None, "levelFrom": None,
           "level": None, "selectors": best_sels if best else -1,
           "entries": entries, "bad": bad}
    if best:
        out.update(best)
        if not out["level"] and "uid" in query:
            try:
                out["level"] = _mcs_level(int(query["uid"]),
                                          out["levelFrom"])
            except (TypeError, ValueError):
                out["level"] = None
    return out

def _ctx_component_ok(v, cap=128):
    # phase15: cap 为缓冲界 (含 NUL), 与 C 面同口径;
    # 无显式 cap 面 (seuser/组名/default 首列) 按 user 界
    import re
    return bool(v) and len(v) < cap and re.fullmatch(
        r"[A-Za-z0-9_][A-Za-z0-9_.-]*", v) is not None

def _ctx_level_ok(v):
    """phase12/14 与 C 面同口径严格形态: level 上限 1023
    字节 (phase14 长 MLS level 同界, 超限非法不截断);
    类别反转区间
    c10.c0、反转 range (高端不支配低端)、数值 >1000000、
    每侧类别段 >512 一律非法。"""
    import re
    cats = r"(?::c\d+(?:\.c\d+)?(?:,c\d+(?:\.c\d+)?)*)?"
    if not v or len(v) >= 1024 or re.fullmatch(
            r"s\d+" + cats + r"(?:-s\d+" + cats + r")?",
            v) is None:
        return False
    sides = []
    for part in v.split("-", 1):
        sens = int(re.match(r"s(\d+)", part).group(1))
        segs = []
        if ":" in part:
            for seg in part.split(":", 1)[1].split(","):
                if "." in seg:
                    a, b = seg.split(".", 1)
                    segs.append((int(a[1:]), int(b[1:])))
                else:
                    segs.append((int(seg[1:]), int(seg[1:])))
        if sens > 1000000 or len(segs) > 512 or any(
                a > b or b > 1000000 for a, b in segs):
            return False
        sides.append((sens, segs))
    if len(sides) == 2:
        (ls, lc), (hs, hc) = sides
        if hs < ls or not _cats_subset(lc, hc):
            return False
    return True

def context_set(ctx, field, value):
    """phase9: libselinux context_* 组件 set 形。field 为
    user/role/type/level/range(range=level 别名); 组件与
    MLS level/range 形态校验, 坏值抛 ValueError (C 面 rc2)。
    只做形态, 不冒充策略校验。"""
    c = parse_ctx(ctx)
    if field == "range":
        field = "level"
    if field not in ("user", "role", "type", "level"):
        raise ValueError("bad context field")
    if field == "level":
        if not _ctx_level_ok(value):
            raise ValueError("bad level")
    elif not _ctx_component_ok(value, _CTX_CAPS[field]):
        raise ValueError("bad context component")
    c[field] = value
    return "%s:%s:%s:%s" % (c["user"], c["role"], c["type"],
                            c["level"])

_SETATTR_LEAVES = ("current", "exec", "fscreate", "sockcreate",
                   "keycreate")

def setattrcon_plan(leaf, ctx):
    """phase9: set*con 写面计划 (与 C 面同校验口径): leaf 须
    current/exec/fscreate/sockcreate/keycreate (prev 只读),
    ctx 为完整 context 或 '-'/None 清除 (current 不可清除);
    返回真写路径, 实际写由 C 面 /proc/self/attr 真跑并读回,
    宿主 LSM 拒绝如实 rc3 不冒充。"""
    if leaf not in _SETATTR_LEAVES:
        raise ValueError("bad attr leaf")
    if ctx in (None, "-"):
        if leaf == "current":
            raise ValueError("current cannot clear")
        return {"leaf": leaf, "path": "/proc/self/attr/" + leaf,
                "clear": 1, "context": None}
    c = parse_ctx(ctx)
    if not (_ctx_component_ok(c["user"], _CTX_CAPS["user"])
            and _ctx_component_ok(c["role"], _CTX_CAPS["role"])
            and _ctx_component_ok(c["type"], _CTX_CAPS["type"])
            and _ctx_level_ok(c["level"])):
        raise ValueError("bad context")
    return {"leaf": leaf, "path": "/proc/self/attr/" + leaf,
            "clear": 0, "context": ctx}

def _ctx_strict_ok(ctx):
    try:
        c = parse_ctx(ctx)
    except Exception:
        return False
    return (_ctx_component_ok(c["user"], _CTX_CAPS["user"])
            and _ctx_component_ok(c["role"], _CTX_CAPS["role"])
            and _ctx_component_ok(c["type"], _CTX_CAPS["type"])
            and _ctx_level_ok(c["level"]))

def check_context(ctx):
    """phase10: security_check_context 严格形态 (组件+MLS
    level, 与 C 面同口径); 1 合法 0 非法。只形态非策略。"""
    return 1 if _ctx_strict_ok(ctx) else 0

def context_get(ctx, field):
    """phase10: context_user/role/type/level/range get 形;
    严格形态校验, 坏 context/坏 field 抛 ValueError。"""
    if not _ctx_strict_ok(ctx):
        raise ValueError("bad context")
    if field == "range":
        field = "level"
    if field not in ("user", "role", "type", "level"):
        raise ValueError("bad context field")
    return parse_ctx(ctx)[field]

def _level_side(v, high=False):
    """phase11: 单侧 level -> (sens, 类别区间表)。"""
    import re
    if high and "-" in v:
        v = v.split("-", 1)[1]
    elif "-" in v:
        v = v.split("-", 1)[0]
    sens = int(re.match(r"s(\d+)", v).group(1))
    cats = []
    if ":" in v:
        for part in v.split(":", 1)[1].split(","):
            if "." in part:
                a, b = part.split(".", 1)
                cats.append((int(a[1:]), int(b[1:])))
            else:
                cats.append((int(part[1:]), int(part[1:])))
    return sens, cats

def _cats_subset(a, b):
    """phase13: 类别并集覆盖 (与 C 面 uk_se_cat_union_covers
    同口径): a 每区间须被 b 区间并集无缝覆盖, 相邻/重叠/
    乱序/重复同面, 有缝即不覆盖 (旧单区间全含误判
    c0,c1 不覆盖 c0.c1)。"""
    def covered(x, y):
        cur = x
        while cur <= y:
            nxt = max([hi + 1 for lo, hi in b
                       if lo <= cur <= hi] + [cur])
            if nxt == cur:
                return False
            cur = nxt
        return True
    return all(covered(x, y) for x, y in a)

def _side_dominates(a, b):
    return a[0] >= b[0] and _cats_subset(b[1], a[1])

def mls_dominates(a, b):
    """phase11: MLS 支配 (单 level 形, range 抛 ValueError):
    a 敏感度 >= b 且 a 类别集包含 b 类别集 (区间展开)。"""
    if not _ctx_level_ok(a) or not _ctx_level_ok(b) \
            or "-" in a or "-" in b:
        raise ValueError("bad level")
    return 1 if _side_dominates(_level_side(a),
                                _level_side(b)) else 0

def _level_in_range(level, rng):
    """level (可 range 形) 在 rng 内: rng 低端被 level
    低端支配且 level 高端被 rng 高端支配 (类别支配)。"""
    return (_side_dominates(_level_side(level),
                            _level_side(rng))
            and _side_dominates(_level_side(rng, True),
                                _level_side(level, True)))

def get_seuser(path, user, level=None, groups=None):
    """phase11/12: seusers 登录映射 (libselinux
    getseuserbyname 形, 模型口径): 行形
    linux_user:seuser:range, 优先级 精确用户 > 组
    (groups 显式组表序, 同组首行) > __default__;
    无 groups 时 %group 只计 entries 不冒充成员命中。
    level 入参须在命中 range 内 (MLS 类别支配), 否则
    抛 ValueError; 缺文件抛 FileNotFoundError, 无命中
    seuser=None。坏行计 bad, 坏组名抛 ValueError。"""
    if level is not None and not _ctx_level_ok(level):
        raise ValueError("bad level")
    groups = list(groups) if groups else []
    if len(groups) > 64 or any(
            not _ctx_component_ok(g) for g in groups):
        raise ValueError("bad groups")
    entries = bad = 0
    exact = default = None
    grp = {}
    for raw, over in _iter_lines(path):
        if over:
            bad += 1; continue
        if True:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(":")
            if len(parts) != 3:
                # range 含类别冒号 s0:c0 形: 前两段定界
                if len(parts) > 3:
                    parts = [parts[0], parts[1],
                             ":".join(parts[2:])]
                else:
                    bad += 1
                    continue
            name, seuser, rng = parts
            if not (_ctx_component_ok(seuser)
                    and _ctx_level_ok(rng)
                    and (name == "__default__"
                         or name.startswith("%")
                         and _ctx_component_ok(name[1:])
                         or _ctx_component_ok(name))):
                bad += 1
                continue
            entries += 1
            if name == user and exact is None:
                exact = (seuser, rng, "user", None)
            elif name.startswith("%"):
                if name[1:] in groups and name[1:] not in grp:
                    grp[name[1:]] = (seuser, rng, "group",
                                     name[1:])
            elif name == "__default__" and default is None:
                default = (seuser, rng, "default", None)
    hit = exact or next((grp[g] for g in groups if g in grp),
                        None) or default
    if hit is None:
        return {"user": user, "seuser": None, "range": None,
                "level": None, "matched": None, "group": None,
                "entries": entries, "bad": bad}
    if level is not None and not _level_in_range(level, hit[1]):
        raise ValueError("level out of range")
    return {"user": user, "seuser": hit[0], "range": hit[1],
            "level": level if level is not None else hit[1],
            "matched": hit[2], "group": hit[3],
            "entries": entries, "bad": bad}

def get_ordered_contexts(path, seuser, level=None):
    """phase10: default_contexts 有序列表 (libselinux
    get_ordered_context_list 形, 模型口径): 行形
    SEUSER RANGE ROLE:TYPE[:LEVEL]..., 首个命中行;
    level 入参严格形态且须在行 RANGE 内 (phase11 起
    MLS 类别支配全核), 替换返回 level。缺文件抛
    FileNotFoundError, 无命中 contexts=[], level 越界
    抛 ValueError。坏行计 bad 跳过。"""
    if level is not None and not _ctx_level_ok(level):
        raise ValueError("bad level")
    entries = bad = 0
    contexts = []
    level_bad = False
    for raw, over in _iter_lines(path):
        if over:
            bad += 1; continue
        if True:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            tok = s.split()
            if (len(tok) < 3 or not _ctx_component_ok(tok[0])
                    or not _ctx_level_ok(tok[1])
                    or not all(_ctx_strict_ok(tok[0] + ":" + t)
                               for t in tok[2:])):
                bad += 1
                continue
            entries += 1
            if contexts or tok[0] != seuser:
                continue
            if level is not None and not _level_in_range(
                    level, tok[1]):
                level_bad = True
                continue
            for t in tok[2:]:
                c = parse_ctx(tok[0] + ":" + t)
                contexts.append("%s:%s:%s:%s" % (
                    c["user"], c["role"], c["type"],
                    level if level is not None else c["level"]))
    if level_bad and not contexts:
        raise ValueError("level out of range")
    return {"seuser": seuser, "contexts": contexts,
            "entries": entries, "bad": bad}

def get_default_context(path, seuser, level=None):
    """phase10: 有序列表首个即缺省 context; 无命中
    context=None。"""
    r = get_ordered_contexts(path, seuser, level)
    r["context"] = r["contexts"][0] if r["contexts"] else None
    return r
