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
  (allowxperm|auditallowxperm|dontauditxperm|neverallowxperm SRC TGT (CLASS (ioctl|nlmsg (0x.. 0x..-0x..))))
  集合表达式 (not/and/or/xor ...) 可作 typeattributeset 成员或规则 src/tgt:
  补集论域 = 全部已声明类型, 物化展开; 未知构造一律明确拒绝 (不静默丢弃)。
  (propertycon "key" "ctx" exact|prefix|catchall [type vals...]) ; AOSP property_contexts
  (keystore2keycon <ns> "ctx")                ; AOSP keystore2_key_contexts
  (typetransition s t class "name" otype)   ; libsepol kernel_to_cil filename_trans
  (typetransition s t class newtype)        ; phase48 type_transition (kind5 规则,
                                             ; mask 低 32 位=newtype id, 可条件)
  (role R) (user U) (roletype R T) (userrole U R) (typebounds CHILD PARENT)
                                             ; RBAC 尾段登记校验, 不产生拒绝
  (common C (p...)) (classcommon CLS C) (sensitivity s0 [别名])
  (category c0 [别名]) (sensitivityalias s0 别名) (categoryalias c0 别名)
  (level s0或别名 (c0 c1或别名)) (range s0 s0:c0.c1023)
  (roletransition R T CLS R2) (roleallow R1 R2)
  (constraint CLS "perms=0x.. expr=.." ["expr_tree=.."])
  (validatetrans CLS "perms=.. expr=.." ["expr_tree=.."])
                                             ; 尾段 6 登记表 (kind 9/10, phase23;
                                             ; phase33 树形进 c 槽), MLS 约束
                                             ; 只登记不拒绝, expr 为 policydb
                                             ; 登记串不冒充 CIL 语义
  (if B (allow ...))            ; 条件规则
  (ifnot B (allow ...))
  (context u:r:foo:s0 TYPE)     ; 完整上下文串 -> 类型
  (filecon "/data/data/.*" u:object_r:app_data_file:s0)
  (policyvers 33) (flags 1)

编译期会依据 upstream/access_vectors.json（AOSP 官方定义的片段快照）校验
class 名与权限名；inferred 类只给警告。
"""
import sys, argparse, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_av

KIND = {"allow": 1, "auditallow": 2, "dontaudit": 3, "neverallow": 4}
XKIND = {"allowxperm": 6, "auditallowxperm": 7, "dontauditxperm": 8, "neverallowxperm": 9}
UKP_FLAG_XPERM = 0x2
UKP_FLAG_PROPCTX = 0x4
UKP_FLAG_KS2CTX = 0x8
UKP_FLAG_NAMETRANS = 0x10
UKP_FLAG_RBAC = 0x20
UKP_FLAG_REGISTRY = 0x40  # 尾段 6: common/MLS/roletransition 登记表 (phase20)
UKP_FLAG_NETCON = 0x80    # 尾段 7: portcon/nodecon (本体 phase18)
REG_KIND = {'common':1,'classcommon':2,'sensitivity':3,'category':4,'sensitivityalias':3,'categoryalias':4,'level':5,'range':6,'roletransition':7,'roleallow':8,'constraint':9,'validatetrans':10}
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
        self.roles, self.users, self.roletype, self.userrole, self.typebounds = [], [], [], [], []
        self.registry = []  # (kind, a, b, c, d) 尾段 6 登记
        self.portcons, self.nodecons = [], []  # 尾段 7 (本体 phase18)
        self.attrmap = {}          # type -> set(attr index)
        self.perms = []            # 全局权限名池 (<=64)
        self.policyvers = 30
        self.flags = 1
        self.cfg = cfg
        # phase41: sensitivity/category 别名表 (build_from_text
        # 从 forms 预计算, 与声明顺序无关); 上下文串命名 level
        # 别名在打包期解析回正典形存储
        self.sens_alias, self.cat_alias = {}, {}
    def _resolve_ctx(self, ctxname):
        resolved, err = context_level_resolve(
            ctxname, self.sens_alias, self.cat_alias)
        if err:
            raise ValueError(err)
        return resolved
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
    def attr_members(self, aname):
        ai = self.attrs.index(aname)
        return {self.types[ti] for ti, aset in self.attrmap.items() if ai in aset}
    def spec_expr(self, expr):
        """集合表达式物化为类型名集合。补集论域写死 = 全部已声明类型
        (batch-34); 符号为类型->单集, 属性->当前成员集。"""
        if isinstance(expr, list):
            if not expr: raise ValueError("empty set expression")
            op = sym(expr[0])
            if op == "not":
                if len(expr) != 2: raise ValueError("(not X) 参数个数错误")
                return set(self.types) - self.spec_expr(expr[1])
            if op == "and":
                if len(expr) < 2: raise ValueError("(and ...) 参数不足")
                out = set(self.types)
                for e in expr[1:]: out &= self.spec_expr(e)
                return out
            if op == "or":
                out = set()
                for e in expr[1:]: out |= self.spec_expr(e)
                return out
            if op == "xor":
                if len(expr) != 3: raise ValueError("(xor X Y) 参数个数错误")
                return self.spec_expr(expr[1]) ^ self.spec_expr(expr[2])
            raise ValueError("unsupported set expression: (%s ...)" % op)
        name = sym(expr)
        if name in self.types: return {name}
        if name in self.attrs: return self.attr_members(name)
        raise ValueError("unknown type or attribute in set expression: %s" % name)
    def spec_list(self, s):
        """规则 src/tgt: 符号保持原 spec (属性一等), 表达式物化为逐类型。"""
        if isinstance(s, list):
            return [self.types.index(t) for t in sorted(self.spec_expr(s),
                    key=self.types.index)]
        return [self.spec(sym(s))]
    def rule(self, kind, src, tgt, cls, perms, cond=UK_NOCOND):
        ci = next((i for i, (c, _) in enumerate(self.classes) if c == cls), None)
        if ci is None: raise ValueError("unknown class %s" % cls)
        mask = 0
        for p in perms:
            if p not in self.perms: raise ValueError("unknown perm %s" % p)
            mask |= 1 << self.perms.index(p)
        for ss in self.spec_list(src):
            for tt in self.spec_list(tgt):
                self.rules.append((ss, tt, ci, mask, cond, KIND[kind]))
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
        for ss in self.spec_list(src):
            for tt in self.spec_list(tgt):
                for d in sorted(bits):
                    b = bytearray(32)
                    for bit in bits[d]: b[bit >> 3] |= 1 << (bit & 7)
                    # checkpolicy avrule_xperm_partialdriver: 完整 driver 折叠成
                    # AVTAB_XPERMS_IOCTLDRIVER (位图位 d 表示整个 driver d), 而非 256 个函数位
                    if specified == 1 and len(bits[d]) == 256:
                        fb = bytearray(32); fb[d >> 3] |= 1 << (d & 7)
                        self.xperms.append(dict(src=ss, tgt=tt, cls=ci,
                                                specified=2, driver=0, kind=XKIND[kind],
                                                cond=cond, bits=bytes(fb)))
                    else:
                        self.xperms.append(dict(src=ss, tgt=tt, cls=ci,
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
        ctxname = self._resolve_ctx(ctxname)  # phase41 别名解析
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
    def transition_rule(self, src, tgt, cls, newtype,
                        cond=UK_NOCOND):
        """phase48 (清单 6): CIL type_transition
        (typetransition s t class newtype) -> kind5
        规则, mask 低 32 位为新类型 id (须具体类型,
        attribute 拒绝), 高 32 位零。src/tgt 符号保持
        spec/表达式物化同 allow; 同键 (展开
        src,tgt,class,cond) 异新类型冲突打包期大声
        失败 (与加载期三方同口径), 精确重复去重。
        只登记不产生拒绝 (只放行铁律)。"""
        ci = next((i for i, (c, _) in enumerate(self.classes)
                   if c == cls), None)
        if ci is None:
            raise ValueError(
                "typetransition: 未声明 class %s" % cls)
        if newtype not in self.types:
            raise ValueError(
                "typetransition: newtype 须为已声明具体"
                "类型: %s" % newtype)
        nt = self.types.index(newtype)
        def expand(spec):
            if spec & UK_ATTR_BIT:
                return {ti for ti, aset in
                        self.attrmap.items()
                        if (spec & ~UK_ATTR_BIT) in aset}
            return {spec}
        for ss in self.spec_list(src):
            for tt in self.spec_list(tgt):
                for old in self.rules:
                    if old[5] != 5 or old[2] != ci or \
                            old[4] != cond:
                        continue
                    if expand(old[0]) & expand(ss) and \
                            expand(old[1]) & expand(tt) and \
                            old[3] != nt:
                        raise ValueError(
                            "transition 同键冲突: %s %s %s"
                            % (src, tgt, cls))
                rec = (ss, tt, ci, nt, cond, 5)
                if rec not in self.rules:
                    self.rules.append(rec)
    def keystore2keycon(self, ns, ctxname):
        """AOSP keystore2_key_contexts: <namespace> u:object_r:<type>:s0。"""
        if not 0 <= ns < (1 << 31): raise ValueError('keystore2 namespace 应在 [0,2^31)')
        if any(x[0] == ns for x in self.keystore2cons):
            raise ValueError('keystore2 namespace %d 重复定义' % ns)
        ctxname = self._resolve_ctx(ctxname)  # phase41 别名解析
        ci = next((i for i, (n, _) in enumerate(self.ctxs) if n == ctxname), None)
        if ci is None:
            if not ctxname.startswith('u:object_r:'):
                raise ValueError('keystore2keycon: 上下文 %s 不是 u:object_r:<type>:s0' % ctxname)
            ty = ctxname[len('u:object_r:'):].split(':')[0]
            self.type(ty)
            self.context(ctxname, ty)
            ci = len(self.ctxs) - 1
        self.keystore2cons.append((ns, ci))
    def role(self, n):
        if n in self.roles: raise ValueError("role 重复定义: %s" % n)
        self.roles.append(n); return len(self.roles) - 1
    def user(self, n):
        if n in self.users: raise ValueError("user 重复定义: %s" % n)
        self.users.append(n); return len(self.users) - 1
    def _role_id(self, n):
        if n not in self.roles: raise ValueError("未声明 role: %s" % n)
        return self.roles.index(n)
    def _user_id(self, n):
        if n not in self.users: raise ValueError("未声明 user: %s" % n)
        return self.users.index(n)
    def _type_id(self, n):
        if n not in self.types: raise ValueError("未声明 type: %s" % n)
        return self.types.index(n)
    def add_roletype(self, r, t):
        pair = (self._role_id(r), self._type_id(t))
        if pair not in self.roletype: self.roletype.append(pair)
    def add_userrole(self, u, r):
        pair = (self._user_id(u), self._role_id(r))
        if pair not in self.userrole: self.userrole.append(pair)
    def add_typebounds(self, child, parent):
        pair = (self._type_id(child), self._type_id(parent))
        if pair[0] == pair[1]: raise ValueError("typebounds 自引用: %s" % child)
        # phase42 (清单 6): policydb bounds 单值, 每 child
        # 至多一个 parent 且链无环; 打包期大声失败 (与加载期
        # 三方 uk_typebounds_check 同口径)
        for a, b in self.typebounds:
            if a == pair[0] and b != pair[1]:
                raise ValueError("typebounds 多亲: %s" % child)
        par = dict(self.typebounds)
        cur, steps = pair[1], 0
        while cur in par and steps <= len(par):
            cur = par[cur]
            steps += 1
            if cur == pair[0]:
                raise ValueError("typebounds 环: %s" % child)
        if pair not in self.typebounds: self.typebounds.append(pair)
    def add_registry(self, kindname, a='', b='', c='', d=''):
        rec = (REG_KIND[kindname], a, b, c, d)
        if rec in self.registry:
            raise ValueError('%s 重复登记: %s' % (kindname, rec[1:]))
        # phase44: roletransition 同键 (role,type,class) 单值,
        # 异目标冲突打包期大声失败 (与加载期三方同口径)
        if rec[0] == 7:
            for old in self.registry:
                if old[0] == 7 and old[1:4] == rec[1:4] \
                        and old[4] != rec[4]:
                    raise ValueError(
                        'registry roletransition 同键冲突: %s %s %s'
                        % rec[1:4])
        # phase53: common/classcommon 单值键同 a 异 b 冲突
        # 打包期大声失败 (与加载期三方同口径); sensitivity/
        # category b 槽为别名标注, 同 a 异 b (声明+别名/
        # 多别名) 合法不查
        if rec[0] in (1, 2):
            for old in self.registry:
                if old[0] == rec[0] and old[1] == rec[1] \
                        and old[2] != rec[2]:
                    raise ValueError(
                        'registry %s 同键冲突: %s'
                        % (kindname, rec[1]))
        # phase54/55: level/range/constraint 同值异形语义
        # 重复打包期大声失败 (与加载期三方同口径); 合法
        # 多记录 (同 sens 异集、同 class 同 perms 异
        # expr) 键互异不查
        _sk = registry_semantic_key(*rec)
        if _sk is not None:
            for old in self.registry:
                if old != rec and \
                        registry_semantic_key(*old) == _sk:
                    raise ValueError(
                        'registry %s 语义重复登记: %s'
                        % (kindname, rec[1]))
        self.registry.append(rec)
    def context(self, name, ty):
        self.ctxs.append((self._resolve_ctx(name), self.type(ty)))
    def filecon(self, pat, ctxname):
        """AOSP file_contexts 条目: 未声明的 u:object_r:<type>:s0 自动补齐 type/context
        (与 propertycon/keystore2keycon 一致, 便于导入真机 file_contexts.bin 的标签)。"""
        ctxname = self._resolve_ctx(ctxname)  # phase41 别名解析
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
    def _netcon_ctx(self, ctxname, what):
        ctxname = self._resolve_ctx(ctxname)
        ci = next((i for i, (n, _) in enumerate(self.ctxs)
                   if n == ctxname), None)
        if ci is None:
            if not ctxname.startswith('u:object_r:'):
                raise ValueError("%s: unknown context %s"
                                 % (what, ctxname))
            ty = ctxname[len('u:object_r:'):].split(':')[0]
            self.type(ty); self.context(ctxname, ty)
            ci = len(self.ctxs) - 1
        return ci
    def portcon(self, proto, lo, hi, ctxname):
        # 本体 phase18: (portcon tcp|udp PORT|(LO HI) CTX)
        pn = {'tcp': 6, 'udp': 17}.get(proto)
        if pn is None or not 0 <= lo <= hi <= 65535:
            raise ValueError("portcon: bad proto/range %s %d-%d"
                             % (proto, lo, hi))
        ci = self._netcon_ctx(ctxname, 'portcon')
        for op, olo, ohi, oci in self.portcons:
            if op == pn and oci != ci and olo <= hi and lo <= ohi:
                raise ValueError("portcon: 重叠区间异 ctx 冲突")
        rec = (pn, lo, hi, ci)
        if rec not in self.portcons:
            self.portcons.append(rec)
    def nodecon(self, addr, mask, ctxname):
        # 本体 phase18: (nodecon ADDR MASK CTX), v4/v6 字面
        import ipaddress
        try:
            a = ipaddress.ip_address(addr)
            m = ipaddress.ip_address(mask)
        except ValueError:
            raise ValueError("nodecon: bad addr/mask %s %s"
                             % (addr, mask))
        if a.version != m.version:
            raise ValueError("nodecon: addr/mask 版本不一致")
        fam = 2 if a.version == 4 else 10
        ab = a.packed.ljust(16, b'\x00')
        mb = m.packed.ljust(16, b'\x00')
        ci = self._netcon_ctx(ctxname, 'nodecon')
        # 本体 phase34: 同掩码位数匹配集相交异 ctx 冲突
        # (含主机位相异同掩码网络/非连续掩码同长相交),
        # 与加载器/Python check 同口径打包期响亮报错;
        # 同匹配集同 ctx 按既有精确去重面跳过不双份
        n = 4 if fam == 2 else 16
        for of, oa, om, oci in self.nodecons:
            if of != fam:
                continue
            if oa == ab and om == mb and oci != ci:
                raise ValueError("nodecon: 同键异 ctx 冲突")
            same = all(om[j] == mb[j] and
                       (oa[j] & om[j]) == (ab[j] & mb[j])
                       for j in range(n))
            if same and oci == ci:
                return
            inter = all(not ((oa[j] ^ ab[j]) & om[j] & mb[j])
                        for j in range(n))
            obits = sum(bin(om[j]).count("1") for j in range(n))
            qbits = sum(bin(mb[j]).count("1") for j in range(n))
            if inter and obits == qbits and oci != ci:
                raise ValueError("nodecon: 同长相交异 ctx 冲突")
        rec = (fam, ab, mb, ci)
        if rec not in self.nodecons:
            self.nodecons.append(rec)

def apply_form(B, f, cond=UK_NOCOND):
    if not isinstance(f, list) or not f: return
    head = sym(f[0])
    if head in ("type", "attribute", "class", "boolean", "policyvers", "flags", "context", "filecon", "propertycon", "keystore2keycon", "portcon", "nodecon", "role", "user", "roletype", "userrole", "typebounds", "common", "classcommon", "sensitivity", "category", "sensitivityalias", "categoryalias", "level", "range", "roletransition", "roleallow", "constraint", "validatetrans"):
        return  # 声明仅在顶层处理
    if head == "typeattributeset":
        aname = sym(f[1])
        if aname not in B.attrs:
            raise ValueError("typeattributeset 未声明 attribute: %s" % aname)
        ai = B.attrs.index(aname)
        members = f[2]
        if isinstance(members, list) and members and not isinstance(members[0], list) \
                and sym(members[0]) in ("not", "and", "or", "xor"):
            names = B.spec_expr(members)          # 整表是集合表达式 (补集物化)
        else:
            names = set()
            for t in members:
                if isinstance(t, list):
                    names |= B.spec_expr(t)
                else:
                    tn = sym(t)
                    if tn not in B.types:
                        raise ValueError(
                            "typeattributeset 成员未声明类型: %s (不自动建类型)" % tn)
                    names.add(tn)
        for tn in names:
            B.attrmap.setdefault(B.types.index(tn), set()).add(ai)
        return
    if head in KIND:
        cname = sym(f[3][0]) if isinstance(f[3][0], str) or isinstance(f[3][0], tuple) else sym(f[3][0])
        perms = [sym(p) for p in f[3][1]]
        B.rule(head, f[1], f[2], cname, perms, cond)
        return
    if head in XKIND:
        # (allowxperm s t (class (ioctl (0x8910 0x8920-0x892f))))
        cname, blk = sym(f[3][0]), f[3][1]
        xtype, toks = sym(blk[0]), blk[1]
        B.xrule(head, f[1], f[2], cname, xtype, toks, cond)
        return
    if head == "typetransition":
        # phase48: 5 元为 type_transition (kind5, 可
        # 条件); 6/7 元 filename_trans 已在声明遍
        # 处理 (无 cond 槽, 条件面明确拒绝不静默丢)
        if len(f) == 5:
            B.transition_rule(f[1], f[2], sym(f[3]),
                              sym(f[4]), cond)
        elif len(f) in (6, 7):
            if cond != UK_NOCOND:
                raise ValueError(
                    "条件 filename_trans 未纳入 (无 cond 槽)")
        else:
            raise ValueError(
                "typetransition 参数个数错误: %d" % len(f))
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
    raise ValueError("unsupported CIL form (%s ...): 明确拒绝, 不静默丢弃" % head)


# phase34: 树解析正典在 ukp_format (打包期与加载期共用同一实现,
# 防两面漂移); 本名保留供既有门禁/调用方。
from ukp_format import (constraint_tree_rpn, context_level_resolve,
                        registry_ref_error,  # noqa: E402,F401
                        registry_semantic_error,
                        registry_semantic_key)

def build_from_text(text, cfg):
    B = Builder(cfg)
    forms = SExpr(text).all()
    # phase41: 别名表预计算 (上下文可在别名声明之前出现);
    # 同别名指向不同正典即冲突大声失败 (整表口径同 phase40)
    for f in forms:
        if not (isinstance(f, list) and f and len(f) > 2):
            continue
        h = sym(f[0])
        if h in ('sensitivity', 'sensitivityalias'):
            tab = B.sens_alias
        elif h in ('category', 'categoryalias'):
            tab = B.cat_alias
        else:
            continue
        alias, canon = sym(f[2]), sym(f[1])
        if alias in tab and tab[alias] != canon:
            raise ValueError('%s 别名冲突: %s' % (h, alias))
        tab[alias] = canon
    for f in forms:
        if not isinstance(f, list) or not f: continue
        h = sym(f[0])
        if h == "type": B.type(sym(f[1]))
        elif h == "attribute": B.attr(sym(f[1]))
        elif h == "class":
            # (class C (p...)) 或 (class C (common X) (p...)): common 权限在登记遍并入
            if len(f) >= 4 and isinstance(f[2], list) and f[2] and sym(f[2][0]) == 'common':
                B.addperms(sym(f[1]), [sym(p) for p in f[3]])
                B._pending_classcommon = getattr(B, '_pending_classcommon', [])
                B._pending_classcommon.append((sym(f[1]), sym(f[2][1])))
            else:
                B.addperms(sym(f[1]), [sym(p) for p in f[2]])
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
        elif h == "portcon":
            if isinstance(f[2], list):
                B.portcon(sym(f[1]), int(sym(f[2][0])),
                          int(sym(f[2][1])), sym(f[3]))
            else:
                B.portcon(sym(f[1]), int(sym(f[2])),
                          int(sym(f[2])), sym(f[3]))
        elif h == "nodecon": B.nodecon(sym(f[1]), sym(f[2]), sym(f[3]))
        elif h == "role": B.role(sym(f[1]))
        elif h == "user": B.user(sym(f[1]))
        elif h == "typetransition":
            # (typetransition s t class "name" otype) 或带 prefix/suffix 的 7 元形式;
            # phase48: 5 元 type_transition 在规则遍处理 (typeattributeset 之后)
            if len(f) == 6: B.typetransition(sym(f[1]), sym(f[2]), sym(f[3]), sym(f[4]), sym(f[5]))
            elif len(f) == 7: B.typetransition(sym(f[1]), sym(f[2]), sym(f[3]), sym(f[4]), sym(f[6]), sym(f[5]))
            elif len(f) != 5: raise ValueError("typetransition 参数个数错误: %d" % len(f))
    for f in forms:                      # typeattributeset 在全部声明之后
        if isinstance(f, list) and f and sym(f[0]) == "typeattributeset":
            apply_form(B, f)
    for f in forms:                      # RBAC 关联在全部声明之后
        if isinstance(f, list) and f and sym(f[0]) in ("roletype", "userrole", "typebounds"):
            h = sym(f[0])
            if h == "roletype": B.add_roletype(sym(f[1]), sym(f[2]))
            elif h == "userrole": B.add_userrole(sym(f[1]), sym(f[2]))
            else: B.add_typebounds(sym(f[1]), sym(f[2]))
    for clsname, comname in getattr(B, '_pending_classcommon', []):
        commons = {sym(g[1]): [sym(p) for p in g[2]] for g in forms
                   if isinstance(g, list) and g and sym(g[0]) == 'common'}
        if comname not in commons:
            raise ValueError('classcommon 未声明 common: %s' % comname)
        # phase39: (class C (common X) (p...)) 合并重复同口径
        _own = []
        for g in forms:
            if isinstance(g, list) and g and sym(g[0]) == 'class' \
                    and sym(g[1]) == clsname and len(g) >= 4 \
                    and isinstance(g[2], list) and g[2] \
                    and sym(g[2][0]) == 'common':
                _own = [sym(p) for p in g[3]]
        err = registry_semantic_error(
            2, clsname, comname, '', '',
            {clsname: _own + commons[comname]}, {'commons': commons})
        if err:
            raise ValueError(err)
        B.addperms(clsname, commons[comname])   # common 权限并入 class
        B.add_registry('classcommon', clsname, comname)
    for f in forms:                      # 尾段 6 登记在全部声明之后校验引用
        if not (isinstance(f, list) and f and sym(f[0]) in REG_KIND):
            continue
        h = sym(f[0])
        if h == 'common':
            # phase39: common 权限表重复打包期同口径拒绝
            err = registry_semantic_error(
                1, sym(f[1]), ' '.join(sym(p) for p in f[2]), '', '')
            if err:
                raise ValueError(err)
            B.add_registry(h, sym(f[1]), ' '.join(sym(p) for p in f[2]))
        elif h == 'classcommon':
            if sym(f[1]) not in [c for c, _ in B.classes]:
                raise ValueError('classcommon 未声明 class: %s' % sym(f[1]))
            commons = {sym(g[1]): [sym(p) for p in g[2]] for g in forms
                       if isinstance(g, list) and g and sym(g[0]) == 'common'}
            if sym(f[2]) not in commons:
                raise ValueError('classcommon 未声明 common: %s' % sym(f[2]))
            # phase39: 合并表 (自有+common, 重复保留) 语义对账:
            # 自有与 common 重名即合并重复, 打包期拒绝
            _own = []
            for g in forms:
                if isinstance(g, list) and g and sym(g[0]) == 'class' \
                        and sym(g[1]) == sym(f[1]):
                    _own = [sym(p) for p in
                            (g[3] if len(g) >= 4 and isinstance(g[2], list)
                             and g[2] and sym(g[2][0]) == 'common'
                             else g[2])]
            err = registry_semantic_error(
                2, sym(f[1]), sym(f[2]), '', '',
                {sym(f[1]): _own + commons[sym(f[2])]},
                {'commons': commons})
            if err:
                raise ValueError(err)
            B.addperms(sym(f[1]), commons[sym(f[2])])
            B.add_registry(h, sym(f[1]), sym(f[2]))
        elif h in ('sensitivity', 'sensitivityalias',
                   'category', 'categoryalias'):
            # phase40 (清单 6): 命名 sensitivity/category 别名
            # 登记进 kind 3/4 b 槽; 别名不得为正典形、不得重复
            # 或与正典名冲突 (整表口径与加载期 check 一致)。
            # level/range 中的别名在打包期解析回正典形登记。
            base = 'sensitivity' if 'sensitivity' in h else 'category'
            pre, hi = ('s', 15) if base == 'sensitivity' else ('c', 1023)
            n = sym(f[1])
            if not (n.startswith(pre) and n[1:].isdigit()
                    and int(n[1:]) <= hi):
                raise ValueError('%s 形态非法 (%s0..%s%d): %s'
                                 % (base, pre, pre, hi, n))
            alias = sym(f[2]) if len(f) > 2 else ''
            if alias and alias.startswith(pre) \
                    and alias[1:].isdigit() and int(alias[1:]) <= hi:
                raise ValueError('%s 别名不得为正典形: %s'
                                 % (base, alias))
            if alias:
                canon = {sym(g[1]) for g in forms
                         if isinstance(g, list) and g
                         and sym(g[0]) in (base, base + 'alias')}
                aliases = [sym(g[2]) for g in forms
                           if isinstance(g, list) and g
                           and sym(g[0]) in (base, base + 'alias')
                           and len(g) > 2]
                if alias in canon or aliases.count(alias) > 1:
                    raise ValueError('%s 别名冲突: %s' % (base, alias))
            B.add_registry(base, n, alias)
        elif h in ('level', 'range'):
            # phase37: 与加载期 registry_ref_error 同口径 (正典共用):
            # sensitivity/category 引用须已声明 (声明全集与记录
            # 顺序无关), cN.cM 区间逐个须声明; 打包不再产出
            # 加载期会被拒绝的登记。
            sens_decl = {sym(g[1]) for g in forms
                         if isinstance(g, list) and g
                         and sym(g[0]) in ('sensitivity',
                                           'sensitivityalias')}
            cats_decl = {sym(g[1]) for g in forms
                         if isinstance(g, list) and g
                         and sym(g[0]) in ('category',
                                           'categoryalias')}
            # phase40: 别名 -> 正典形 (打包期解析, 登记只存正典)
            _salias = {sym(g[2]): sym(g[1]) for g in forms
                       if isinstance(g, list) and g and len(g) > 2
                       and sym(g[0]) in ('sensitivity',
                                         'sensitivityalias')}
            _calias = {sym(g[2]): sym(g[1]) for g in forms
                       if isinstance(g, list) and g and len(g) > 2
                       and sym(g[0]) in ('category',
                                         'categoryalias')}
            def _rsens(x):
                return _salias.get(x, x)
            def _rcat(x):
                return _calias.get(x, x)
            def _rlevel(x):
                sens, colon, cats = x.partition(':')
                if not colon:
                    return _rsens(sens)
                return _rsens(sens) + ':' + ','.join(
                    _rcat(c) for c in cats.split(','))
            if h == 'level':
                sens = _rsens(sym(f[1]))
                cats = [_rcat(sym(x)) for x in f[2]] if len(f) > 2 and isinstance(f[2], list) else []
                err = registry_ref_error(5, sens, ' '.join(cats), '', '',
                                         (), (), (), (),
                                         sens_decl, cats_decl)
                # phase38: 语义面同口径 (category 集重复/重叠)
                err = err or registry_semantic_error(
                    5, sens, ' '.join(cats), '', '')
                if err:
                    raise ValueError(err)
                B.add_registry(h, sens, ' '.join(cats))
            else:
                lo = _rlevel(sym(f[1]))
                hi = _rlevel(sym(f[2])) if len(f) > 2 else ''
                err = registry_ref_error(6, lo, hi, '', '',
                                         (), (), (), (),
                                         sens_decl, cats_decl)
                # phase38: 语义面同口径 (range 低端须被高端支配)
                err = err or registry_semantic_error(6, lo, hi, '', '')
                if err:
                    raise ValueError(err)
                B.add_registry(h, lo, hi)
        elif h == 'roletransition':
            B._role_id(sym(f[1]))
            # phase47: type 槽可为已声明 attribute
            # (加载期展开核对, 只登记不拒绝放行);
            # 未声明 type/attribute 仍大声失败
            if sym(f[2]) not in B.types and \
                    sym(f[2]) not in B.attrs:
                raise ValueError(
                    'roletransition 未声明 type/attribute: %s'
                    % sym(f[2]))
            B._role_id(sym(f[4]))
            if sym(f[3]) != '-' and sym(f[3]) not in [c for c, _ in B.classes]:
                raise ValueError('roletransition 未声明 class: %s' % sym(f[3]))
            B.add_registry(h, sym(f[1]), sym(f[2]), sym(f[3]), sym(f[4]))
        elif h == 'roleallow':
            B._role_id(sym(f[1])); B._role_id(sym(f[2]))
            B.add_registry(h, sym(f[1]), sym(f[2]))
        elif h in ('constraint', 'validatetrans'):
            # (constraint CLS "perms=0x.. expr=.." ["expr_tree=.."]):
            # MLS 约束登记串 (policydb constraint_expr_str), 只登记
            # 永不产生拒绝; class 必须已声明, 登记串非空且不超
            # UKP u16 串长上限。phase33: 可选第三参树形登记进
            # registry c 槽 (不增 kind, 老加载器兼容); 给树时
            # 校验树展平 RPN 与 b 槽 expr= 逐 token 一致, 两面
            # 漂移构建期大声失败。无第三参为 phase23-32 旧形兼容。
            if sym(f[1]) not in [c for c, _ in B.classes]:
                raise ValueError('%s 未声明 class: %s' % (h, sym(f[1])))
            reg = sym(f[2]) if len(f) > 2 else ''
            if not reg or len(reg.encode()) > 60000:
                raise ValueError('%s 登记串为空或过长: %s' % (h, sym(f[1])))
            tree = sym(f[3]) if len(f) > 3 else ''
            if len(f) > 4:
                raise ValueError('%s 参数过多: %s' % (h, sym(f[1])))
            if tree:
                if len(tree.encode()) > 60000:
                    raise ValueError('%s 树登记串过长: %s' % (h, sym(f[1])))
                rpn = constraint_tree_rpn(tree)
                i = reg.find(' expr=')
                expr = reg[i + 6:] if i >= 0 else None
                if expr is not None and ' values=' in expr:
                    expr = expr[:expr.find(' values=')]
                if expr is None or expr.split() != rpn:
                    raise ValueError(
                        '%s 树与 RPN 登记串不一致: %s' % (h, sym(f[1])))
            # phase38: perms 语义打包期同口径 (掩码/名对 class
            # 权限表; 表含 classcommon 合并, 与 form 顺序无关
            # 地从 forms 预计算, 不产出加载期会被拒绝的登记)
            _commons = {sym(g[1]): [sym(p) for p in g[2]]
                        for g in forms if isinstance(g, list) and g
                        and sym(g[0]) == 'common'}
            _cperms = {}
            for g in forms:
                if isinstance(g, list) and g and sym(g[0]) == 'class':
                    # (class C (common X) (p...)) 自有表在 g[3]
                    _own = g[3] if len(g) >= 4 \
                        and isinstance(g[2], list) and g[2] \
                        and sym(g[2][0]) == 'common' else g[2]
                    _cperms[sym(g[1])] = [sym(p) for p in _own]
                    if _own is not g[2]:
                        for p in _commons.get(sym(g[2][1]), []):
                            _cperms[sym(g[1])].append(p)
            for g in forms:
                if (isinstance(g, list) and g
                        and sym(g[0]) == 'classcommon'
                        and sym(g[1]) in _cperms):
                    for p in _commons.get(sym(g[2]), []):
                        if p not in _cperms[sym(g[1])]:
                            _cperms[sym(g[1])].append(p)
            # phase39: expr ebitmap 名对命名空间打包期同口径
            _tables = {
                'types': {sym(g[1]) for g in forms
                          if isinstance(g, list) and g
                          and sym(g[0]) in ('type', 'attribute')},
                # phase41: 有序表 (声明顺序 = RBAC 尾段顺序)
                # 供 values r/u 表序对账
                'roles': list(B.roles), 'users': list(B.users),
                'commons': _commons}
            err = registry_semantic_error(REG_KIND[h], sym(f[1]), reg,
                                          tree, '', _cperms, _tables)
            if err:
                raise ValueError(err)
            B.add_registry(h, sym(f[1]), reg, tree)
    for f in forms:
        if isinstance(f, list) and f and sym(f[0]) not in ("type","attribute","class","boolean","policyvers","flags","context","filecon","portcon","nodecon","typeattributeset","role","user","roletype","userrole","typebounds","common","classcommon","sensitivity","category","sensitivityalias","categoryalias","level","range","roletransition","roleallow","constraint","validatetrans"):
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
    # ---- 可选尾段 5: RBAC (flags |= UKP_FLAG_RBAC) 只登记校验 ----
    if B.roles or B.users or B.roletype or B.userrole or B.typebounds:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_RBAC
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.roles))
        for n in B.roles:
            b = n.encode(); out += struct.pack('<H', len(b)) + b
        out += struct.pack('<I', len(B.users))
        for n in B.users:
            b = n.encode(); out += struct.pack('<H', len(b)) + b
        # phase50 (清单 6): roletype/userrole 发射正典表序
        # (a,b) 递增, 与加载期三方表序对账同口径;
        # phase51 (清单 6): typebounds 同口径正典化
        # (child 单亲唯一, (child,parent) 递增即 child
        # 递增, 与 policydb types 表迭代序对账; findings
        # 迭代序随之确定)
        for pairs in (sorted(B.roletype), sorted(B.userrole),
                      sorted(B.typebounds)):
            out += struct.pack('<I', len(pairs))
            for a, b in pairs: out += struct.pack('<II', a, b)
    # ---- 可选尾段 6: 登记表 (flags |= UKP_FLAG_REGISTRY) 只登记校验 ----
    if B.registry:
        # phase50: kind7/8 子序列按 RBAC roles 表序正典
        # 排序后回填原槽位 (其余 kind 记录序不变)
        _ridx = {nm: i for i, nm in enumerate(B.roles)}
        def _rk(nm):
            return (_ridx.get(nm, len(B.roles)), nm)
        for _kind, _key in (
                (7, lambda r: (_rk(r[1]), r[2], r[3],
                               _rk(r[4]))),
                (8, lambda r: (_rk(r[1]), _rk(r[2])))):
            _slots = [i for i, r in enumerate(B.registry)
                      if r[0] == _kind]
            _sorted = sorted((B.registry[i] for i in _slots),
                             key=_key)
            for i, r in zip(_slots, _sorted):
                B.registry[i] = r
        # phase52 (清单 6): 其余 kind 子序列同口径正典化
        # 回填原槽位: kind1/2/5/6/9/10 (a,b,c,d) 字典序,
        # kind3/4 (数值,b,c,d) 数值序 (s2<s10); CIL 任意
        # 声明序仍可打包, 加载期三方表序对账同口径
        for _kind in (1, 2, 3, 4, 5, 6, 9, 10):
            _slots = [i for i, r in enumerate(B.registry)
                      if r[0] == _kind]
            if _kind in (3, 4):
                _key = lambda r: (int(r[1][1:]), r[2], r[3], r[4])
            else:
                _key = lambda r: r[1:]
            _sorted = sorted((B.registry[i] for i in _slots),
                             key=_key)
            for i, r in zip(_slots, _sorted):
                B.registry[i] = r
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_REGISTRY
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.registry))
        for kind, a, b, c, d in B.registry:
            out += struct.pack('<B', kind)
            for t in (a, b, c, d):
                tb = t.encode(); out += struct.pack('<H', len(tb)) + tb
    # ---- 可选尾段 7: portcon/nodecon (本体 phase18) ----
    if B.portcons or B.nodecons:
        flags = struct.unpack_from('<I', out, 12)[0] | UKP_FLAG_NETCON
        struct.pack_into('<I', out, 12, flags)
        out += struct.pack('<I', len(B.portcons))
        for proto, lo, hi, ci in B.portcons:
            out += struct.pack('<BBHHHI', proto, 0, lo, hi, 0, ci)
        out += struct.pack('<I', len(B.nodecons))
        for fam, ab, mb, ci in B.nodecons:
            out += struct.pack('<B3x', fam) + ab + mb
            out += struct.pack('<I', ci)
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    with open(path, 'wb') as f: f.write(out)
    return len(out)

def strip_neverallow(B, api):
    """batch-34 §2 审计/运行时分离: neverallow(kind=4)/neverallowxperm
    (kind=9) 不进运行时 UKP, 原文规则移入审计 sidecar (JSON)。
    返回 sidecar dict; B 被原地过滤。默认打包不调用 (出厂策略维持
    fail-closed 加载期拒绝, 迁移登记为已裁决偏差 DEV-UKP-1)。"""
    def spec_name(s):
        return B.attrs[s & ~UK_ATTR_BIT] if s & UK_ATTR_BIT else B.types[s]
    def cond_name(c):
        if c == UK_NOCOND:
            return None
        bid, expect, negate = B.conds[c]
        return {"bool": B.bools[bid][0], "expect": bool(expect),
                "negate": bool(negate)}
    audit_rules = []
    kept = []
    for src, tgt, ci, mask, cond, kind in B.rules:
        if kind == KIND["neverallow"]:
            audit_rules.append({
                "kind": "neverallow", "src": spec_name(src),
                "tgt": spec_name(tgt), "class": B.classes[ci][0],
                "perms": [B.perms[i] for i in range(len(B.perms))
                          if mask & (1 << i)],
                "cond": cond_name(cond)})
        else:
            kept.append((src, tgt, ci, mask, cond, kind))
    B.rules = kept
    audit_x = []
    kept_x = []
    for x in B.xperms:
        if x["kind"] == XKIND["neverallowxperm"]:
            audit_x.append({
                "kind": "neverallowxperm", "src": spec_name(x["src"]),
                "tgt": spec_name(x["tgt"]),
                "class": B.classes[x["cls"]][0],
                "specified": x["specified"], "driver": x["driver"],
                "bits_hex": x["bits"].hex(), "cond": cond_name(x["cond"])})
        else:
            kept_x.append(x)
    B.xperms = kept_x
    return {"schema": "ukp-neverallow-audit/1", "api": api,
            "policyvers": B.policyvers,
            "note": "neverallow 只在审计层 (batch-34 §2); 运行时 UKP "
                    "不含本文件规则, 判定与真机一致 (内核忽略 neverallow)",
            "neverallow": audit_rules, "neverallowxperm": audit_x}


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
    ap.add_argument('--runtime-only', action='store_true',
                    help='batch-34 审计分离: neverallow/neverallowxperm '
                         '不进运行时 UKP (默认保留, 加载期 fail-closed)')
    ap.add_argument('--audit-out', default=None,
                    help='--runtime-only 时审计 sidecar JSON 路径 '
                         '(--all 时为目录, 逐 api 写 android<api>.audit.json)')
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
        prof = next((p for p in cfg['profiles'] if p['api'] == api), None)
        if prof is None:
            raise ValueError('unknown --api %r (profiles.json 无此版本)' % (api,))
        B = build_from_text(text, cfg)
        if not a.no_inject: inject_version(B, prof, av)
        if a.runtime_only:
            sidecar = strip_neverallow(B, api)
            if a.audit_out:
                apath = (os.path.join(a.audit_out, 'android%d.audit.json' % api)
                         if a.all else a.audit_out)
                os.makedirs(os.path.dirname(apath) or '.', exist_ok=True)
                with open(apath, 'w', encoding='utf-8') as f:
                    json.dump(sidecar, f, ensure_ascii=False, indent=1)
                    f.write('\n')
                print('audit sidecar %-32s neverallow=%d neverallowxperm=%d'
                      % (apath, len(sidecar['neverallow']),
                         len(sidecar['neverallowxperm'])))
        out = a.out if not a.all else os.path.join(a.out, 'android%d.ukp' % api)
        n = pack(B, out)
        print('%-40s api=%-3d policyvers=%-3d types=%-3d classes=%-3d perms=%-3d rules=%-3d conds=%-2d %d bytes'
              % (out, api, B.policyvers, len(B.types), len(B.classes), len(B.perms), len(B.rules), len(B.conds), n))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, IndexError, KeyError, OSError, RecursionError, StopIteration) as e:
        # 坏输入干净报错, 不抛 traceback (模糊测试发现)
        print('error: %s' % e, file=sys.stderr)
        sys.exit(2)
