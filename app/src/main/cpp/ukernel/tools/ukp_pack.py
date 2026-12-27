#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukp_pack.py — 把 AOSP 风格 CIL/te 子集编译成 ukernel 的 UKP v1 二进制 SELinux 策略。

用法:
  python3 tools/ukp_pack.py --api 34 -o policies/android34.ukp policies/android_base.cil
  python3 tools/ukp_pack.py --all -o build/policies/ policies/android_base.cil
  python3 tools/ukp_pack.py --api 37 --no-av-check -o x.ukp x.cil   # 跳过上游定义校验

支持的 CIL 子集:
  (type X) (attribute A) (typeattributeset A (X Y ...))
  (class C (p1 p2 ...))
  (boolean B true|false)
  (allow|auditallow|dontaudit|neverallow SRC TGT (CLASS (perm...)))
  (allowxperm|auditallowxperm|dontauditxperm SRC TGT (CLASS (ioctl|nlmsg (0x.. 0x..-0x..))))
  (propertycon "key" "ctx" exact|prefix|catchall [type vals...]) ; AOSP property_contexts
  (keystore2keycon <ns> "ctx")                ; AOSP keystore2_key_contexts
  (typetransition s t class "name" otype)   ; libsepol kernel_to_cil filename_trans
  (if B (allow ...))            ; 条件规则
  (ifnot B (allow ...))
  (context u:r:foo:s0 TYPE)     ; 完整上下文串 -> 类型
  (filecon "/data/data/.*" u:object_r:app_data_file:s0)
  (policyvers 33) (flags 1)

编译期会依据 upstream/access_vectors.json（AOSP 官方定义的片段快照）校验
class 名与权限名；inferred 类只给警告。
"""
import argparse, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_av

KIND = {"allow": 1, "auditallow": 2, "dontaudit": 3, "neverallow": 4}
XKIND = {"allowxperm": 6, "auditallowxperm": 7, "dontauditxperm": 8}
UKP_FLAG_XPERM = 0x2
UKP_FLAG_PROPCTX = 0x4
UKP_FLAG_KS2CTX = 0x8
UKP_FLAG_NAMETRANS = 0x10
PCKIND = {"exact": 0, "prefix": 1, "catchall": 2}
PTYPE_CODE = {"bool": 1, "int": 2, "uint": 3, "double": 4, "string": 5, "enum": 6}
BOOL_TRUE = ("1", "true", "y", "yes", "on"); BOOL_FALSE = ("0", "false", "n", "no", "off")
XSPEC = {"ioctl": 1, "nlmsg": 3}   # libsepol AVTAB_XPERMS_IOCTLFUNCTION / NLMSG
UK_ATTR_BIT = 0x80000000
UK_NOCOND = 0xFFFFFFFF
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class SExpr:
    def __init__(self, text):
        self.toks = self.tokenize(text); self.i = 0
    @staticmethod
    def tokenize(text):
        out, i, n = [], 0, len(text)
        while i < n:
            c = text[i]
            if c.isspace(): i += 1; continue
            if c == ';':
                j = text.find('\n', i); i = n if j < 0 else j + 1; continue
            if c in '()': out.append(c); i += 1; continue
            if c == '"':
                i += 1; buf = []
                while i < n and text[i] != '"':
                    if text[i] == '\\' and i + 1 < n:
                        i += 1; buf.append({'n':'\n','t':'\t','r':'\r'}.get(text[i], text[i]))
                    else: buf.append(text[i])
                    i += 1
                i += 1; out.append(('s', ''.join(buf))); continue
            j = i
            while j < n and not text[j].isspace() and text[j] not in '();"': j += 1
            out.append(('a', text[i:j])); i = j
        return out
    def parse(self):
        if self.i >= len(self.toks): return None
        t = self.toks[self.i]; self.i += 1
        if t == '(':
            l = []
            while self.i < len(self.toks) and self.toks[self.i] != ')': l.append(self.parse())
            self.i += 1; return l
        if t == ')': raise ValueError("unexpected )")
        return t[1]
    def all(self):
        r = []
        while self.i < len(self.toks): r.append(self.parse())
        return r

def sym(x):
    if isinstance(x, tuple): return x[1]
    if isinstance(x, str): return x
    raise ValueError("expected symbol/string, got %r" % (x,))

class Builder:
    def __init__(self, cfg):
        self.types, self.attrs, self.classes, self.bools, self.conds = [], [], [], [], []
        self.rules, self.ctxs, self.paths, self.xperms, self.propcons, self.keystore2cons, self.nametrans = [], [], [], [], [], [], []
        self.attrmap = {}          # type -> set(attr index)
        self.perms = []            # 全局权限名池 (<=64)
        self.policyvers = 30
        self.flags = 1
        self.cfg = cfg
    def idx(self, arr, v):
        if v not in arr: arr.append(v)
        return arr.index(v)
    def type(self, n): return self.idx(self.types, n)
    def attr(self, n): return self.idx(self.attrs, n)
    def cls(self, n):
        for i, (c, p) in enumerate(self.classes):
            if c == n: return i
        self.classes.append((n, [])); return len(self.classes) - 1
    def addperms(self, cname, ps):
        ci = self.cls(cname)
        for p in ps:
            pi = self.idx(self.perms, p)
            if pi not in self.classes[ci][1]: self.classes[ci][1].append(pi)
            if len(self.perms) > 64: raise ValueError("perm pool > 64, UKP v1 使用 uint64 位图")
    def bool(self, n, val):
        if n not in self.bools: self.bools.append((n, 1 if val else 0))
        return self.bools.index((n, 1 if val else 0))
    def cond(self, name, expect):
        bid = next((i for i, (n, _) in enumerate(self.bools) if n == name), None)
        if bid is None: raise ValueError("unknown boolean %s" % name)
        c = (bid, 1 if expect else 0, 0)
        if c not in self.conds: self.conds.append(c)
        return self.conds.index(c)
    def spec(self, s):
        if s in self.attrs: return UK_ATTR_BIT | self.attrs.index(s)
        if s in self.types: return self.types.index(s)
        raise ValueError("unknown type or attribute: %s" % s)
    def rule(self, kind, src, tgt, cls, perms, cond=UK_NOCOND):
        ci = next((i for i, (c, _) in enumerate(self.classes) if c == cls), None)
        if ci is None: raise ValueError("unknown class %s" % cls)
        mask = 0
        for p in perms:
            if p not in self.perms: raise ValueError("unknown perm %s" % p)
            mask |= 1 << self.perms.index(p)
        self.rules.append((self.spec(src), self.spec(tgt), ci, mask, cond, KIND[kind]))
    def xrule(self, kind, src, tgt, cls, xtype, toks, cond=UK_NOCOND):
        """CIL 扩展权限: 按 libsepol avtab_extended_perms 语义把 ioctl 值拆成
        driver(高 8 位) + 256 位位图(低 8 位), 每个 driver 一条 UKP 尾段记录。"""
        ci = next((i for i, (c, _) in enumerate(self.classes) if c == cls), None)
        if ci is None: raise ValueError("unknown class %s" % cls)
        if xtype not in XSPEC: raise ValueError("unknown extended perm type %s" % xtype)
        specified = XSPEC[xtype]
        bits = {}                     # driver -> 256 位集合
        for t in toks:
            t = sym(t)
            if '-' in t:
                lo, hi = t.split('-', 1); lo, hi = int(lo, 16), int(hi, 16)
                vals = range(lo, hi + 1)
            else:
                vals = [int(t, 16)]
            for v in vals:
                if not 0 <= v <= 0xffff: raise ValueError("xperm 值越界 0x%x" % v)
                d = 0 if specified == 3 else (v >> 8)
                bits.setdefault(d, set()).add(v & 0xff)
        for d in sorted(bits):
            b = bytearray(32)
            for bit in bits[d]: b[bit >> 3] |= 1 << (bit & 7)
            # checkpolicy avrule_xperm_partialdriver: 完整 driver 折叠成
            # AVTAB_XPERMS_IOCTLDRIVER (位图位 d 表示整个 driver d), 而非 256 个函数位
            if specified == 1 and len(bits[d]) == 256:
                fb = bytearray(32); fb[d >> 3] |= 1 << (d & 7)
                self.xperms.append(dict(src=self.spec(src), tgt=self.spec(tgt), cls=ci,
                                        specified=2, driver=0, kind=XKIND[kind],
                                        cond=cond, bits=bytes(fb)))
            else:
                self.xperms.append(dict(src=self.spec(src), tgt=self.spec(tgt), cls=ci,
                                        specified=specified, driver=d, kind=XKIND[kind],
                                        cond=cond, bits=bytes(b)))
    def propertycon(self, key, ctxname, kind, ptype=None, vals=None):
        """AOSP property_contexts 条目: 自动补齐 u:object_r:<type>:s0 对应的 type/context。
        ptype 为可选类型 (《添加系统属性》在 set 时强制校验); enum 带 vals 取值列表。"""
        if kind not in PCKIND: raise ValueError("unknown property_contexts kind %s" % kind)
        if kind == 'catchall' and key != '*': raise ValueError("catchall 的 key 必须为 *")
        if kind != 'catchall' and key == '*': kind = 'catchall'
        vals = vals or []
        code = PTYPE_CODE.get(ptype, 0) if ptype else 0
        if ptype and not code: raise ValueError("unknown property type %s" % ptype)
        if code == 6 and not vals: raise ValueError("enum 类型必须有取值列表")
        if code != 6 and vals: raise ValueError("非 enum 类型不接受取值列表")
        ci = next((i for i, (n, _) in enumerate(self.ctxs) if n == ctxname), None)
        if ci is None:
            if not ctxname.startswith('u:object_r:'):
                raise ValueError('propertycon: 上下文 %s 不是 u:object_r:<type>:s0' % ctxname)
            ty = ctxname[len('u:object_r:'):].split(':')[0]
            self.type(ty)
            self.context(ctxname, ty)
            ci = len(self.ctxs) - 1
        self.propcons.append((key, ci, PCKIND[kind], code, list(vals)))
    def typetransition(self, src, tgt, cls, name, otype, match="exact"):
        """libsepol kernel_to_cil: (typetransition src tgt class "name" otype)。
        match 仅支持 exact (内核 policyvers<=33 与 COND_XPERMS=34 的 filename_trans 表)。"""
        if match != "exact": raise ValueError("只实现 exact filename transition (prefix/suffix 未纳入)")
        ci = next((i for i, (c, _) in enumerate(self.classes) if c == cls), None)
        if ci is None: raise ValueError("typetransition: 未声明 class %s" % cls)
        self.nametrans.append((self.spec(src), self.spec(tgt), ci, name, self.spec(otype)))
    def keystore2keycon(self, ns, ctxname):
        """AOSP keystore2_key_contexts: <namespace> u:object_r:<type>:s0。"""
        if not 0 <= ns < (1 << 31): raise ValueError('keystore2 namespace 应在 [0,2^31)')
        if any(x[0] == ns for x in self.keystore2cons):
            raise ValueError('keystore2 namespace %d 重复定义' % ns)
        ci = next((i for i, (n, _) in enumerate(self.ctxs) if n == ctxname), None)
        if ci is None:
            if not ctxname.startswith('u:object_r:'):
                raise ValueError('keystore2keycon: 上下文 %s 不是 u:object_r:<type>:s0' % ctxname)
            ty = ctxname[len('u:object_r:'):].split(':')[0]
            self.type(ty)
            self.context(ctxname, ty)
            ci = len(self.ctxs) - 1
        self.keystore2cons.append((ns, ci))
    def context(self, name, ty):
        self.ctxs.append((name, self.type(ty)))
    def filecon(self, pat, ctxname):
        """AOSP file_contexts 条目: 未声明的 u:object_r:<type>:s0 自动补齐 type/context
        (与 propertycon/keystore2keycon 一致, 便于导入真机 file_contexts.bin 的标签)。"""
        ci = next((i for i, (n, _) in enumerate(self.ctxs) if n == ctxname), None)
        if ci is None:
            if not ctxname.startswith('u:object_r:'):
                raise ValueError("filecon: unknown context %s" % ctxname)
            ty = ctxname[len('u:object_r:'):].split(':')[0]
            self.type(ty)
            self.context(ctxname, ty)
            ci = len(self.ctxs) - 1
        # 与 file_contexts_bin.path_mode 一致: exact / 前缀 / 后缀 / 真实正则(mode=3)
        import file_contexts_bin as fcb
        mode, p = fcb.path_mode(pat)
        if mode is None:
            raise ValueError("filecon: 无 POSIX ERE 等价构造 (语法错误/PCRE 专有): %s" % pat)
        self.paths.append((p, ci, mode))

def apply_form(B, f, cond=UK_NOCOND):
    if not isinstance(f, list) or not f: return
    head = sym(f[0])
    if head in ("type", "attribute", "class", "boolean", "policyvers", "flags", "context", "filecon", "propertycon", "keystore2keycon", "typetransition"):
        return  # 声明仅在顶层处理
    if head == "typeattributeset":
        ai = B.attr(sym(f[1]))
        for t in f[2]:
            ti = B.type(sym(t)); B.attrmap.setdefault(ti, set()).add(ai)
        return
    if head in KIND:
        cname = sym(f[3][0]) if isinstance(f[3][0], str) or isinstance(f[3][0], tuple) else sym(f[3][0])
        perms = [sym(p) for p in f[3][1]]
        B.rule(head, sym(f[1]), sym(f[2]), cname, perms, cond)
        return
    if head in XKIND:
        # (allowxperm s t (class (ioctl (0x8910 0x8920-0x892f))))
        cname, blk = sym(f[3][0]), f[3][1]
        xtype, toks = sym(blk[0]), blk[1]
        B.xrule(head, sym(f[1]), sym(f[2]), cname, xtype, toks, cond)
        return
    if head in ("if", "ifnot"):
        c = B.cond(sym(f[1]), head == "if")
        for sub in f[2:]: apply_form(B, sub, c)
        return
    if head == "booleanif":
        bname = sym(f[1])
        for branch in f[2:]:
            if not isinstance(branch, list) or not branch: continue
            tag = sym(branch[0])
            c = B.cond(bname, tag == "true")
            for sub in branch[1:]: apply_form(B, sub, c)
        return
    print("warn: ignored form (%s ...)" % head, file=sys.stderr)

def build_from_text(text, cfg):
    B = Builder(cfg)
    forms = SExpr(text).all()
    for f in forms:
        if not isinstance(f, list) or not f: continue
        h = sym(f[0])
        if h == "type": B.type(sym(f[1]))
        elif h == "attribute": B.attr(sym(f[1]))
        elif h == "class": B.addperms(sym(f[1]), [sym(p) for p in f[2]])
        elif h == "boolean": B.bool(sym(f[1]), sym(f[2]).lower() == "true")
        elif h == "policyvers": B.policyvers = int(sym(f[1]))
        elif h == "flags": B.flags = int(sym(f[1]))
        elif h == "context": B.context(sym(f[1]), sym(f[2]))
        elif h == "filecon": B.filecon(sym(f[1]), sym(f[2]))
        elif h == "propertycon":
            B.propertycon(sym(f[1]), sym(f[2]), sym(f[3]) if len(f) > 3 else 'prefix',
                          sym(f[4]) if len(f) > 4 else None,
                          [sym(x) for x in f[5:]] if len(f) > 5 else [])
        elif h == "keystore2keycon": B.keystore2keycon(int(sym(f[1])), sym(f[2]))
        elif h == "typetransition":
            # (typetransition s t class "name" otype) 或带 prefix/suffix 的 7 元形式
            if len(f) == 6: B.typetransition(sym(f[1]), sym(f[2]), sym(f[3]), sym(f[4]), sym(f[5]))
            elif len(f) == 7: B.typetransition(sym(f[1]), sym(f[2]), sym(f[3]), sym(f[4]), sym(f[6]), sym(f[5]))
            else: raise ValueError("typetransition 参数个数错误: %d" % len(f))
        elif h == "typeattributeset": apply_form(B, f)
    for f in forms:
        if isinstance(f, list) and f and sym(f[0]) not in ("type","attribute","class","boolean","policyvers","flags","context","filecon","typeattributeset"):
            apply_form(B, f)
    return B

# ---- 按版本注入: 规则里的权限必须属于该 class 的 AOSP 官方权限表 ----
VER_RULES = [
    ("hwservice_manager", "untrusted_app", "hal_graphics_allocator_hwservice", ["find"]),
    ("keystore_key",      "coredomain",    "su_key",                           ["get_state", "insert"]),
    ("keystore2_key",     "coredomain",    "shell_key",                        ["get_info", "use"]),
    ("memfd_file",        "coredomain",    "domain",                           ["read", "write", "getattr", "execute_no_trans"]),
]
FEATURE_RULES = [
    ("keystore2",   "uk_keystore2",     "keystore2_key", "untrusted_app", "shell_key", ["use"]),
    ("memfd_class", "uk_memfd_enabled", "memfd_file",    "untrusted_app", "domain",    ["create", "map"]),
]

def official_perms(av, cls):
    d = av['classes'].get(cls)
    return d['perms'] if d else None

def av_validate(av, text, strict=True):
    """编译期依据 AOSP 官方定义校验 CIL 的 class/权限名。"""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from extract_av import check_text
    e, w = check_text(text, av)
    for x in w: print('WARN (upstream):', x, file=sys.stderr)
    for x in e: print('ERROR (upstream):', x, file=sys.stderr)
    if e and strict: raise ValueError('%d 个 class/权限名不符合 AOSP 上游定义' % len(e))
    return e, w

def inject_version(B, prof, av=None):
    """按 Android 版本画像注入 class 集/type 集/policyvers/特性规则。
    权限定义取自 upstream/access_vectors.json（AOSP 官方片段快照），
    权限池为「本工程 CIL 声明 + 版本规则实际用到的权限」的保序去重集合。
    """
    B.policyvers = prof["policyvers"]
    av = av or extract_av.load_json()
    off = lambda c: official_perms(av, c) or ["read"]

    # 1. 收集版本规则要用的权限, 先验证它们真实存在于该类官方定义中
    extra = []
    for cls, _s, _t, ps in VER_RULES:
        if cls not in prof["classes"]: continue
        for p in ps:
            if p not in off(cls): raise ValueError('版本规则: %s 无权限 %s（AOSP 官方定义）' % (cls, p))
            if p not in extra: extra.append(p)
    for feat, _b, cls, _s, _t, ps in FEATURE_RULES:
        if feat not in prof["features"]: continue
        for p in ps:
            if p not in off(cls): raise ValueError('特性规则: %s 无权限 %s（AOSP 官方定义）' % (cls, p))
            if p not in extra: extra.append(p)

    # 2. CIL 声明的权限必须在对应 class 的官方定义内
    declared = set()
    for cname, pids in B.classes:
        o = av['classes'].get(cname)
        if not o: continue
        for pi in pids:
            pn = B.perms[pi]
            declared.add(pn)
            if pn not in o['perms'] and not o['inferred']:
                raise ValueError('CIL (class %s) 含 AOSP 未定义权限 %s' % (cname, pn))
    # 3. 权限池 = 声明 + 版本规则所需, 上限 64
    pool = list(B.perms)
    for p in extra:
        if p not in pool: pool.append(p)
    if len(pool) > 64: raise ValueError('perm 池 %d > 64 (UKP v1 uint64 位图上限)' % len(pool))

    # 4. 补画像中的 class: 权限集 = 官方定义 ∩ 权限池
    classnames = [x[0] for x in B.classes]
    for c in prof["classes"]:
        if c in classnames: continue
        ps = [p for p in off(c) if p in pool]
        if not ps: ps = off(c)[:4]
        for p in ps:
            if p not in pool: pool.append(p)
        B.addperms(c, ps)
    if len(B.perms) > 64: raise ValueError('perm 池 %d > 64' % len(B.perms))
    for t in prof.get("types", []): B.type(t)
    classnames = [x[0] for x in B.classes]
    specs = set(B.types) | set(B.attrs)

    # 5. 版本专属 class -> 真实 src/tgt 类型上的 TE 规则
    for cls, src, tgt, ps in VER_RULES:
        if cls in classnames and cls in prof["classes"] and src in specs and tgt in specs:
            B.rule("allow", src, tgt, cls, ps)
    # 6. 特性 -> 布尔条件规则 (运行时可由 UK_SETBOOL 打开)
    for feat, bname, cls, src, tgt, ps in FEATURE_RULES:
        if feat not in prof["features"]: continue
        B.bool(bname, True)
        if cls in classnames and src in specs and tgt in specs:
            B.rule("allow", src, tgt, cls, ps, B.cond(bname, True))

def pack(B, path):
    pool = list(B.types) + list(B.attrs) + [c for c, _ in B.classes] + list(B.perms) + [n for n, _ in B.bools]
    nterm = len(B.conds)
    counts = [len(B.types), len(B.attrs), len(B.classes), len(B.perms), len(B.bools),
              len(B.rules), len(B.conds), len(B.ctxs), len(B.paths), len(pool), nterm]
    out = bytearray()
    out += struct.pack('<IIII', 0x31504B55, 1, B.policyvers, B.flags)
    for c in counts: out += struct.pack('<I', c)
    for s in pool:
        b = s.encode(); out += struct.pack('<H', len(b)) + b
    for ti in range(len(B.types)):
        attrs = sorted(B.attrmap.get(ti, set()))
        out += struct.pack('<H', len(attrs))
        for a in attrs: out += struct.pack('<I', a)
    for ci, (cname, pids) in enumerate(B.classes):
        out += struct.pack('<I', len(B.types) + len(B.attrs) + ci)
        out += struct.pack('<H', len(pids))
        for p in pids: out += struct.pack('<I', p)
    boolbase = len(B.types) + len(B.attrs) + len(B.classes) + len(B.perms)
    for bi, (bname, val) in enumerate(B.bools):
        out += struct.pack('<I', boolbase + bi) + struct.pack('<B', val)
    for bid, expect, negate in B.conds:
        out += struct.pack('<HH', 1, 0) + struct.pack('<IBBH', bid, expect, negate, 0)
    for src, tgt, ci, mask, cond, kind in B.rules:
        out += struct.pack('<IIIQIB', src, tgt, ci, mask, cond, kind)
        out += b'\x00\x00\x00'
    for name, ty in B.ctxs:
        b = name.encode(); out += struct.pack('<H', len(b)) + b + struct.pack('<I', ty)
    for pat, ci, mode in B.paths:
        b = pat.encode(); out += struct.pack('<H', len(b)) + b + struct.pack('<I', ci) + struct.pack('<B', mode) + b'\x00\x00\x00'
    # ---- 可选尾段 1: 扩展权限 (flags |= UKP_FLAG_XPERM) ----
    if B.xperms:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_XPERM
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.xperms))
        for x in B.xperms:
            out += struct.pack('<IIIBBBBI', x['src'], x['tgt'], x['cls'], x['specified'],
                               x['driver'], x['kind'], 0, x['cond'])
            out += x['bits']
    # ---- 可选尾段 2: property_contexts (flags |= UKP_FLAG_PROPCTX) ----
    if B.propcons:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_PROPCTX
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.propcons))
        for key, ci, kind, code, vals in B.propcons:
            b = key.encode()
            # 原 pad[3] 复用为 ptype / nvals / 保留: 老文件全 0 时字节完全不变
            out += struct.pack('<H', len(b)) + b + struct.pack('<IBBBB', ci, kind, code, len(vals), 0)
        ntot = sum(len(v) for _, _, _, _, v in B.propcons)
        if ntot:
            out += struct.pack('<I', ntot)
            for _, _, _, _, vals in B.propcons:
                for v in vals:
                    b = v.encode(); out += struct.pack('<H', len(b)) + b
    # ---- 可选尾段 3: keystore2_key_contexts (flags |= UKP_FLAG_KS2CTX) ----
    if B.keystore2cons:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_KS2CTX
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.keystore2cons))
        for ns, ci in B.keystore2cons:
            out += struct.pack('<II', ns, ci)
    # ---- 可选尾段 4: filename_trans (flags |= UKP_FLAG_NAMETRANS) ----
    if B.nametrans:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_NAMETRANS
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.nametrans))
        for src, tgt, ci, name, otype in B.nametrans:
            b = name.encode()
            out += struct.pack('<III', src, tgt, ci) + struct.pack('<H', len(b)) + b
            out += struct.pack('<IBBBB', otype, 0, 0, 0, 0)   # match=exact + pad[3]
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'wb') as f: f.write(out)
    return len(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('inputs', nargs='*', default=[os.path.join(ROOT, 'policies', 'android_base.cil')])
    ap.add_argument('--api', type=int, default=37)
    ap.add_argument('--all', action='store_true', help='按 profiles.json 生成 26..37 全部版本')
    ap.add_argument('-o', '--out', default='build/policies')
    ap.add_argument('--profiles', default=os.path.join(ROOT, 'profiles.json'))
    ap.add_argument('--no-av-check', action='store_true', help='跳过 AOSP 上游定义校验')
    ap.add_argument('--property-contexts', default=None,
                    help='注入 AOSP property_contexts 文本 (转成 propertycon CIL)')
    ap.add_argument('--keystore2-contexts', default=None,
                    help='注入 AOSP keystore2_key_contexts 文本 (转成 keystore2keycon CIL)')
    ap.add_argument('--no-inject', action='store_true',
                    help='跳过 inject_version, 用于 ukp_dump 反汇编→再编译字节级闭环')
    a = ap.parse_args()
    cfg = json.load(open(a.profiles, encoding='utf-8'))
    av = extract_av.load_json()
    text = '\n'.join(open(f, encoding='utf-8').read() for f in a.inputs)
    if a.property_contexts:
        import property_contexts as pc
        es, errs = pc.parse_text(open(a.property_contexts, encoding='utf-8').read())
        for x in errs: print('ERROR (property_contexts):', x, file=sys.stderr)
        if errs: raise ValueError('%d 个 property_contexts 条目不合法' % len(errs))
        text += '\n' + pc.to_cil(es)
    if a.keystore2_contexts:
        import keystore2_contexts as kc
        es, errs = kc.parse_text(open(a.keystore2_contexts, encoding='utf-8').read())
        for x in errs: print('ERROR (keystore2_key_contexts):', x, file=sys.stderr)
        if errs: raise ValueError('%d 个 keystore2_key_contexts 条目不合法' % len(errs))
        text += '\n' + kc.to_cil(es)
    if not a.no_av_check: av_validate(av, text, strict=True)
    apis = [p['api'] for p in cfg['profiles']] if a.all else [a.api]
    for api in apis:
        prof = next(p for p in cfg['profiles'] if p['api'] == api)
        B = build_from_text(text, cfg)
        if not a.no_inject: inject_version(B, prof, av)
        out = a.out if not a.all else os.path.join(a.out, 'android%d.ukp' % api)
        n = pack(B, out)
        print('%-40s api=%-3d policyvers=%-3d types=%-3d classes=%-3d perms=%-3d rules=%-3d conds=%-2d %d bytes'
              % (out, api, B.policyvers, len(B.types), len(B.classes), len(B.perms), len(B.rules), len(B.conds), n))

if __name__ == '__main__':
    main()
