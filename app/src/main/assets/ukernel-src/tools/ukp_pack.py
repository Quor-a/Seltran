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

def _dec104(x, what, hi):
    # 本体 phase104: 打包面其余数值槽前导零普查。
    # policyvers/flags/keystore2keycon/portcon 十进制
    # 槽此前 int() 接受 033/+33/3_3/unicode 数字等
    # 非正典拼写 (flags 1_0 产出加载期截断文件,
    # policyvers 超界 struct.error 崩), 与 phase99
    # 恰 ASCII/phase103 正典名前导零同口径: 恰 ASCII
    # 数字、无前导零 (单 0 除外)、不超界, 具名拒。
    # 别名与 common/level/range 名同名合法 (槽位
    # 解析), 本面不查。
    if not x or not all('0' <= ch <= '9' for ch in x) \
            or (len(x) > 1 and x[0] == '0') or len(x) > 10 \
            or int(x) > hi:
        raise ValueError('%s 数值形态非法: %s' % (what, x))
    return int(x)

def _hex104(x, what):
    # 本体 phase104: xperm 十六进制槽同普查。此前
    # int(t,16) 接受 +0x1/0x1_0/unicode 数字/裸 01;
    # 现须 0x 前缀 + 恰 ASCII 十六进制数字 (0x 后
    # 前导零为 CIL 正典形保留), 具名拒。
    if not x.startswith('0x') or len(x) <= 2 or not all(
            ch in '0123456789abcdefABCDEF' for ch in x[2:]):
        raise ValueError('%s 数值形态非法: %s' % (what, x))
    return int(x, 16)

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
        # 本体 phase125: 重复 boolean 声明。此前
        # `n not in self.bools` 以名查元组表恒真,
        # 同名重声明照常追加第二条, 打包出格式面
        # check 拒的 bool 段重名坏包 (探针坐实同值/
        # 异值两面)。现同名同值去重回既有下标
        # (与 type/attribute/class 重声明同口径),
        # 同名异默认值具名拒 (默认值歧义不静默取一)。
        # 别名与 attribute/category/sensitivity/
        # level/range/common 声明头同名合法 (槽位解析)
        v = 1 if val else 0
        for i, (bn, bv) in enumerate(self.bools):
            if bn == n:
                if bv != v:
                    raise ValueError(
                        'boolean 重复声明默认值冲突: %s' % n)
                return i
        self.bools.append((n, v))
        return len(self.bools) - 1
    def cond(self, name, expect):
        bid = next((i for i, (n, _) in enumerate(self.bools) if n == name), None)
        if bid is None: raise ValueError("unknown boolean %s" % name)
        # 本体 phase122: conds 元素为 term 元组
        # ((bid,expect,negate),...), 单层一 term,
        # 嵌套合取多 term 物化 (见 _merge_cond119)
        c = ((bid, 1 if expect else 0, 0),)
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
                lo, hi = t.split('-', 1)
                lo = _hex104(lo, 'xperm'); hi = _hex104(hi, 'xperm')
                vals = range(lo, hi + 1)
            else:
                vals = [_hex104(t, 'xperm')]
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
        # 本体 phase105: boolean/propertycon 值面普查。
        # propertycon (kind,key) 重复/空 key/空 enum 值
        # 此前打包放行产出加载期被拒文件, enum 值重复
        # 未查; 现打包期具名拒。别名与 constraint/
        # validatetrans 关键字同名合法 (槽位解析)。
        if not key:
            raise ValueError("propertycon key 不得为空")
        if any(k == key and kd == PCKIND[kind]
               for k, _ci, kd, _pt, _v in self.propcons):
            raise ValueError("propertycon (kind,key) 重复定义: %s" % key)
        vals = vals or []
        if any(not v for v in vals):
            raise ValueError("propertycon enum 取值不得为空")
        if len(set(vals)) != len(vals):
            raise ValueError("propertycon enum 取值重复")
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
        # 本体 phase131: otype 须具体类型。属性
        # otype 此前经 spec() 打包出格式面 check
        # 拒的坏包 (探针坐实); src/tgt 属性 spec
        # 合法不变。
        if otype in self.attrs or otype not in self.types:
            raise ValueError(
                "typetransition: otype 须为已声明具体"
                "类型: %s" % otype)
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
        # 本体 phase106: filecon/context 值面普查。
        # context 重名/类型段与类型参不一致/段首数字
        # 此前打包放行产出加载期被拒文件 (context 名
        # 重复定义/名字面段首数字非正典, 类型段不一致
        # 使串面与类型 id 分叉); 现打包期具名拒。别名
        # 与 roletransition/roleallow 关键字同名合法
        # (槽位解析, 本面不查)。
        resolved = self._resolve_ctx(name)
        parts = resolved.split(':')
        if any(seg[:1].isascii() and seg[:1].isdigit()
               for seg in parts[:3]):
            raise ValueError(
                "context 段首数字非正典: %s" % resolved)
        if parts[2] != ty:
            raise ValueError(
                "context 类型段与类型参不一致: %s != %s"
                % (resolved, ty))
        if any(n == resolved for n, _t in self.ctxs):
            raise ValueError(
                "context 名重复定义: %s" % resolved)
        self.ctxs.append((resolved, self.type(ty)))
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
        # 本体 phase106: filecon 空 pat/归一后空 pat/
        # (pat,mode) 重复此前打包放行产出加载期被拒
        # 文件 (键字符串空串/filecon 重复定义); 现
        # 打包期具名拒 (归一后键判重复)。
        if not p:
            raise ValueError("filecon pat 不得为空: %s" % pat)
        if any(op == p and om == mode
               for op, _oc, om in self.paths):
            raise ValueError(
                "filecon (pat,mode) 重复定义: %s" % pat)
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
        # 本体 phase107: zone id (%eth0) 此前 ipaddress
        # 接受后 packed 静默丢弃, 产出与所写地址分叉
        # 的记录; 现具名拒
        if '%' in addr or '%' in mask:
            raise ValueError("nodecon: zone id 不支持 %s %s"
                             % (addr, mask))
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

def _canon_term124(t):
    # 本体 phase124: cond term negate 正典化。
    # term 要求值 want=expect^negate (C/Python/Rust
    # 同口径), (b,1,1) 与 (b,0,0)、(b,0,1) 与
    # (b,1,0) 此前打包为不同 cond 重复入账、字节
    # 不同 (探针坐实); 现正典为 (bid,want,0)。
    # expect/negate 非 0/1 此前照常打包出格式面
    # 拒的坏包, 现具名拒。别名与 type/role/user/
    # class/boolean/constraint 声明头同名合法
    # (槽位解析)
    # 本体 phase133: cond term 条目形态。元数
    # 错此前 unpack 裸崩, 字符串 term 误拆字符,
    # expect/negate bool 静默当 1 别名; 现具名拒。
    if not isinstance(t, (tuple, list)) or len(t) != 3:
        raise ValueError('cond term 条目形态非法: %r' % (t,))
    bid, expect, negate = t
    # 本体 phase125: cond term bid 形态。负数/
    # 非整数此前 struct 打包崩 (error 非具名) 或
    # 照常序列化出格式面 check 拒的引用越界
    # 布尔坏包 (bid>=nbool, 探针坐实); 上界在
    # pack/strip 按 bools 表校验, 此处先拒形态。
    if not isinstance(bid, int) or isinstance(bid, bool) \
            or bid < 0:
        raise ValueError('cond term bid 形态非法: %r' % (t,))
    if not isinstance(expect, int) \
            or isinstance(expect, bool) \
            or not isinstance(negate, int) \
            or isinstance(negate, bool) \
            or expect not in (0, 1) or negate not in (0, 1):
        raise ValueError(
            'cond term expect/negate 非 0/1: %r' % (t,))
    return (bid, expect ^ negate, 0)

def _merge_cond119(B, outer, inner, head):
    # 本体 phase119: 嵌套条件 cond 覆盖普查。
    # 此前 if/ifnot/booleanif 内嵌时外层 cond
    # 被静默丢弃, 规则只带内层 cond (探针坐实
    # if b/if c 与 if b/ifnot b 两面规则 cond
    # 均为内层, 外层 false 时仍误放行);
    # cond 单槽只能表一个 boolean 期望, 同
    # boolean 同期望冗余嵌套合并照常, 异
    # boolean/反期望合取不可表具名拒。别名与
    # true/false 关键字同名合法 (槽位解析)
    # 本体 phase120: 别名与 and/or/not/xor
    # 关键字同名合法 (槽位解析); 单层条件
    # neverallow/xperm cond 打包/audit 保留,
    # 加载期静态检查互斥 cond 豁免、余面保守
    # 本体 phase121: 别名与 eq/neq/dom/domby/
    # incomp 关键字同名合法 (槽位解析); 多
    # term cond 格式面合法 (手工构造), 打包面
    # 嵌套合取仍具名拒; unsat cond 对无条件
    # 对面加载期豁免、余面保守
    # 本体 phase122: 打包面多 term cond 产生面。
    # 嵌套 if/ifnot/booleanif 合取不再具名拒,
    # 外层+内层 term 物化为多 term cond (精确
    # 重复 term 去重保序, 同 boolean 反期望
    # 两 term 均保留即 unsat 面, 加载期
    # phase121 豁免同口径); 同 boolean 同期望
    # 冗余嵌套仍合并单 term。别名与
    # u1/u2/r1/r2/t1/t2 约束变量关键字同名
    # 合法 (槽位解析)
    # 本体 phase123: 物化 cond 正典序。合取与
    # 嵌套序无关, term 按 (bid,expect,negate)
    # 排序去重, 同 term 集异嵌套序 (if b/if c
    # 与 if c/if b) 物化为同一 cond 不重复
    # 入账; 孤儿 cond (中间单 term/外层 cond
    # 无规则引用) 打包期清理见 pack。别名与
    # l1/l2/h1/h2 约束变量余关键字同名合法
    # (槽位解析)
    if outer == UK_NOCOND:
        return inner
    merged = [_canon_term124(t) for t in B.conds[outer]]
    for t in B.conds[inner]:
        t = _canon_term124(t)
        if t not in merged:
            merged.append(t)
    c = tuple(sorted(set(merged)))
    if c not in B.conds:
        B.conds.append(c)
    return B.conds.index(c)

def apply_form(B, f, cond=UK_NOCOND):
    if not isinstance(f, list) or not f: return
    head = sym(f[0])
    if head in ("context", "filecon"):
        # 本体 phase116: typetransition/context/
        # filecon 参数个数复核普查 (含内嵌形)。
        # 顶层 context/filecon 参数个数 phase106
        # 已具名拒, typetransition 5/6/7 元与
        # 条件 filename_trans 亦已拒; 但 if/
        # booleanif 内嵌 context/filecon 此前走
        # 声明早退静默丢弃 (正典形亦不入账,
        # 缺参/多参同静默)。现内嵌声明具名拒
        # (无 cond 槽, 与条件 filename_trans
        # 同口径)。别名与 filecon/portcon/
        # nodecon 关键字同名合法 (槽位解析)
        raise ValueError(
            "%s 内嵌声明未纳入 (无 cond 槽, "
            "参数个数 %d)" % (head, len(f)))
    if head in ("type", "attribute", "class", "boolean", "policyvers", "flags", "propertycon", "keystore2keycon", "portcon", "nodecon", "role", "user", "roletype", "userrole", "typebounds", "common", "classcommon", "sensitivity", "category", "sensitivityalias", "categoryalias", "level", "range", "roletransition", "roleallow", "constraint", "validatetrans"):
        # 本体 phase117: 其余声明形内嵌静默丢弃
        # 普查。二十七声明形此前在 if/booleanif
        # 内嵌走此早退静默丢弃 (正典形亦不入账,
        # 缺参/坏值同静默); 现内嵌声明具名拒
        # (无 cond 槽, 与 phase116 内嵌 context/
        # filecon 同口径)。顶层声明 (cond 无)
        # 照常早退, 声明遍已处理。别名与
        # propertycon/keystore2keycon 关键字同名
        # 合法 (槽位解析)
        if cond != UK_NOCOND:
            raise ValueError(
                "%s 内嵌声明未纳入 (无 cond 槽, "
                "参数个数 %d)" % (head, len(f)))
        return  # 声明仅在顶层处理
    if head == "typeattributeset":
        # 本体 phase115: typeattributeset 缺参此前
        # IndexError 崩、多参静默忽略, 成员非表
        # 逐字错读 (st 拆 s/t 两类型入账), 空成员
        # 静默入账; 现参数个数与成员表形态具名拒
        # (含 if/booleanif 内嵌形)。别名与
        # typetransition/typeattributeset/if/
        # booleanif 关键字同名合法 (槽位解析)
        # 本体 phase118: typeattributeset 内嵌
        # 条件语义普查。此前 if/ifnot/booleanif
        # 内嵌 cond 未执法, boolean false 时仍
        # 无条件入 attrmap (探针坐实); attrmap
        # 无 cond 槽, 现内嵌具名拒 (与 phase116/
        # 117 内嵌声明同口径)。顶层照常, 条件
        # allow 照常。别名与 ifnot 关键字同名
        # 合法 (槽位解析)
        if cond != UK_NOCOND:
            raise ValueError(
                "typeattributeset 内嵌声明未纳入 "
                "(无 cond 槽, 参数个数 %d)" % len(f))
        if len(f) != 3:
            raise ValueError(
                "typeattributeset 参数个数错误: %d" % len(f))
        if not (isinstance(f[2], list) and f[2]):
            raise ValueError(
                "typeattributeset 成员表形态错误: %r" % (f[2],))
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
        # 本体 phase113: allow/auditallow/dontaudit/
        # neverallow 缺参此前 IndexError 崩、多参
        # 静默忽略, class 表非表/缺权限/多参、
        # 权限非表逐字拆、空权限静默入账; 现
        # 参数个数与 class/权限表形态具名拒
        # (含 if/booleanif 内嵌形)。别名与四
        # 关键字同名合法 (槽位解析)
        if len(f) != 4:
            raise ValueError(
                "%s 参数个数错误: %d" % (head, len(f)))
        if not (isinstance(f[3], list) and len(f[3]) == 2
                and isinstance(f[3][1], list) and f[3][1]):
            raise ValueError(
                "%s class/权限表形态错误: %r" % (head, f[3]))
        cname = sym(f[3][0])
        perms = [sym(p) for p in f[3][1]]
        B.rule(head, f[1], f[2], cname, perms, cond)
        return
    if head in XKIND:
        # 本体 phase114: allowxperm/auditallowxperm/
        # dontauditxperm/neverallowxperm 缺参此前
        # IndexError 崩、多参静默忽略, class 表非表/
        # 缺块/多参、块非表/缺 token 表/多参、token
        # 非表逐字错读、空 token 静默入账; 现参数
        # 个数与 class/块/token 表形态具名拒 (含
        # if/booleanif 内嵌形)。别名与四关键字同名
        # 合法 (槽位解析)
        # (allowxperm s t (class (ioctl (0x8910 0x8920-0x892f))))
        if len(f) != 4:
            raise ValueError(
                "%s 参数个数错误: %d" % (head, len(f)))
        if not (isinstance(f[3], list) and len(f[3]) == 2
                and isinstance(f[3][1], list)
                and len(f[3][1]) == 2
                and isinstance(f[3][1][1], list)
                and f[3][1][1]):
            raise ValueError(
                "%s class/块/token 表形态错误: %r"
                % (head, f[3]))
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
        # 本体 phase115: if/ifnot 缺参此前 IndexError
        # 崩、缺体/体非表静默忽略; 现参数个数与
        # 体形态具名拒
        if len(f) < 3:
            raise ValueError(
                "%s 参数个数错误: %d" % (head, len(f)))
        c = _merge_cond119(B, cond,
                           B.cond(sym(f[1]), head == "if"),
                           head)
        for sub in f[2:]:
            if not (isinstance(sub, list) and sub):
                raise ValueError(
                    "%s 体形态错误: %r" % (head, sub))
            apply_form(B, sub, c)
        return
    if head == "booleanif":
        # 本体 phase115: booleanif 缺参此前 IndexError
        # 崩、缺分支/分支非表/空分支/分支缺体/
        # 双同标静默忽略 (双 true 两分支同入账);
        # 现参数个数与分支形态具名拒
        if len(f) < 3:
            raise ValueError(
                "booleanif 参数个数错误: %d" % len(f))
        bname = sym(f[1])
        _seen115 = set()
        for branch in f[2:]:
            if not (isinstance(branch, list) and len(branch) >= 2):
                raise ValueError(
                    "booleanif 分支形态错误: %r" % (branch,))
            tag = sym(branch[0])
            if tag in _seen115:
                raise ValueError(
                    "booleanif 分支标重复: %s" % tag)
            _seen115.add(tag)
            # 本体 phase105: booleanif 分支标此前非
            # true 静默落 false 分支 (TRUE/else 同),
            # 现恰 true|false 具名拒
            if tag not in ("true", "false"):
                raise ValueError("booleanif 分支标形态非法 "
                                 "(恰 true|false): %s" % tag)
            c = _merge_cond119(B, cond,
                               B.cond(bname, tag == "true"),
                               head)
            for sub in branch[1:]:
                if not (isinstance(sub, list) and sub):
                    raise ValueError(
                        "booleanif 分支体形态错误: %r" % (sub,))
                apply_form(B, sub, c)
        return
    raise ValueError("unsupported CIL form (%s ...): 明确拒绝, 不静默丢弃" % head)


# phase34: 树解析正典在 ukp_format (打包期与加载期共用同一实现,
# 防两面漂移); 本名保留供既有门禁/调用方。
from ukp_format import (constraint_tree_error, constraint_tree_rpn,
                        context_level_resolve,
                        registry_ref_error,  # noqa: E402,F401
                        registry_semantic_error,
                        registry_semantic_key,
                        registry_shape_error)

def build_from_text(text, cfg):
    B = Builder(cfg)
    forms = SExpr(text).all()
    # 本体 phase109: role/user/roletype/userrole/
    # typebounds/common/classcommon 缺参此前
    # IndexError 崩、多参静默忽略; 现参数个数
    # 具名拒 (预遍校验, 防 common/classcommon
    # 扫描遍先崩)。别名与 sensitivityalias/
    # categoryalias 关键字同名合法 (槽位解析)
    # 本体 phase110: sensitivity/category 缺参
    # 此前 IndexError 崩、多参静默忽略,
    # sensitivityalias/categoryalias 缺别名/多参、
    # level 缺 category 表/多参/category 非表、
    # range 缺高端/多参此前静默忽略; 现参数个数
    # 具名拒 (预遍校验, 防别名表预计算先崩)。
    # 别名与 sensitivity/category 关键字同名
    # 合法 (槽位解析)
    # 本体 phase111: roletransition/roleallow 缺参
    # 此前 IndexError 崩、多参静默忽略,
    # constraint/validatetrans 缺 class 此前
    # IndexError 崩 (缺串/多参已具名拒); 现参数
    # 个数具名拒 (预遍校验)。别名与 boolean/
    # policyvers/flags 关键字同名合法 (槽位解析)
    # 本体 phase112: type/attribute/class/
    # policyvers/flags 缺参此前 IndexError 崩、
    # 多参静默忽略, class 权限非表逐字拆、
    # common 形多参/权限非表/四参非 common 头
    # 静默错读 (boolean 参数个数 phase105 已拒);
    # 现参数个数与 class 权限表形态具名拒
    # (预遍校验)。别名与 type/attribute/class
    # 关键字同名合法 (槽位解析)
    for f in forms:
        if not (isinstance(f, list) and f):
            continue
        _h = sym(f[0])
        _want = {'role': 2, 'user': 2, 'roletype': 3,
                 'userrole': 3, 'typebounds': 3,
                 'common': 3, 'classcommon': 3,
                 'sensitivityalias': 3,
                 'categoryalias': 3, 'level': 3,
                 'range': 3, 'roletransition': 5,
                 'roleallow': 3, 'type': 2,
                 'attribute': 2, 'policyvers': 2,
                 'flags': 2}.get(_h)
        if _want is not None and len(f) != _want:
            raise ValueError(
                "%s 参数个数错误: %d" % (_h, len(f)))
        if _h in ('constraint', 'validatetrans') \
                and len(f) not in (3, 4):
            raise ValueError(
                "%s 参数个数错误: %d" % (_h, len(f)))
        if _h in ('sensitivity', 'category') \
                and len(f) not in (2, 3):
            raise ValueError(
                "%s 参数个数错误: %d" % (_h, len(f)))
        if _h == 'level' and not isinstance(f[2], list):
            raise ValueError(
                "level category 表形态错误: %r" % (f[2],))
        if _h == 'class':
            # 本体 phase112: (class C (p...)) 或
            # (class C (common X) (p...)) 两正典形
            if len(f) not in (3, 4):
                raise ValueError(
                    "class 参数个数错误: %d" % len(f))
            if len(f) == 3 and not isinstance(f[2], list):
                raise ValueError(
                    "class 权限表形态错误: %r" % (f[2],))
            if len(f) == 4 and not (
                    isinstance(f[2], list) and len(f[2]) == 2
                    and sym(f[2][0]) == 'common'
                    and isinstance(f[3], list)):
                raise ValueError(
                    "class common 形形态错误: %r" % (f[2:],))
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
        elif h == "boolean":
            # 本体 phase105: boolean 值此前非 true 一律
            # 静默 false (yes/1/拼写错全落 false, TRUE
            # 亦接受), 缺值 IndexError 崩; 现恰
            # true|false 具名拒
            if len(f) != 3 or sym(f[2]) not in ("true", "false"):
                raise ValueError("boolean 值形态非法 (恰 true|false): %s"
                                 % (f[2:] and sym(f[2]),))
            B.bool(sym(f[1]), sym(f[2]) == "true")
        elif h == "policyvers":
            B.policyvers = _dec104(sym(f[1]), 'policyvers',
                                   4294967295)
        elif h == "flags":
            B.flags = _dec104(sym(f[1]), 'flags', 4294967295)
        elif h == "context":
            # 本体 phase106: 缺参此前 IndexError 崩、
            # 多参静默忽略; 现参数个数具名拒
            if len(f) != 3:
                raise ValueError(
                    "context 参数个数错误: %d" % len(f))
            B.context(sym(f[1]), sym(f[2]))
        elif h == "filecon":
            if len(f) != 3:
                raise ValueError(
                    "filecon 参数个数错误: %d" % len(f))
            B.filecon(sym(f[1]), sym(f[2]))
        elif h == "propertycon":
            # 本体 phase108: 缺参此前 IndexError 崩、
            # 缺 kind 静默默认 prefix (文法 kind 必填);
            # 现参数个数具名拒。别名与 userrole/
            # classcommon 关键字同名合法 (槽位解析)
            if len(f) < 4:
                raise ValueError(
                    "propertycon 参数个数错误: %d" % len(f))
            B.propertycon(sym(f[1]), sym(f[2]), sym(f[3]),
                          sym(f[4]) if len(f) > 4 else None,
                          [sym(x) for x in f[5:]] if len(f) > 5 else [])
        elif h == "keystore2keycon":
            if len(f) != 3:
                raise ValueError(
                    "keystore2keycon 参数个数错误: %d" % len(f))
            B.keystore2keycon(
                _dec104(sym(f[1]), 'keystore2keycon', 2147483647),
                sym(f[2]))
        elif h == "portcon":
            # 本体 phase107: 缺参此前 IndexError 崩、
            # 多参静默忽略、区间非二元崩/静默忽略
            # 第三元; 现参数个数/区间元数具名拒
            if len(f) != 4:
                raise ValueError(
                    "portcon 参数个数错误: %d" % len(f))
            if isinstance(f[2], list):
                if len(f[2]) != 2:
                    raise ValueError(
                        "portcon 区间元数错误: %d" % len(f[2]))
                B.portcon(sym(f[1]),
                          _dec104(sym(f[2][0]), 'portcon', 65535),
                          _dec104(sym(f[2][1]), 'portcon', 65535),
                          sym(f[3]))
            else:
                _port = _dec104(sym(f[2]), 'portcon', 65535)
                B.portcon(sym(f[1]), _port, _port, sym(f[3]))
        elif h == "nodecon":
            if len(f) != 4:
                raise ValueError(
                    "nodecon 参数个数错误: %d" % len(f))
            B.nodecon(sym(f[1]), sym(f[2]), sym(f[3]))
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
            # 本体 phase99: 数字恰 ASCII (isdigit 放行
            # unicode 数字打包出加载期被拒登记, 上标/
            # 超长串 int() 崩溃; 与 ukp_format 同口径)
            # 本体 phase103: 正典名前导零 s01/c01/s00
            # 同拒 (此前打包放行产出加载期形态被拒
            # 登记, phase97 前导零口径未覆盖打包面)
            if not (n.startswith(pre) and n[1:]
                    and all('0' <= ch <= '9' for ch in n[1:])
                    and not (len(n) > 2 and n[1] == '0')
                    and len(n) <= 11 and int(n[1:]) <= hi):
                raise ValueError('%s 形态非法 (%s0..%s%d): %s'
                                 % (base, pre, pre, hi, n))
            alias = sym(f[2]) if len(f) > 2 else ''
            # 本体 phase102: 别名 sN/cN 形双 pre 同拒
            # (跨 kind 正典形 c1/s1 与超界 c1024/s16
            # 此前打包面放行、加载面亦放行; 现与
            # ukp_format 宽口径 numish 同拒, 不查数值)
            if alias and alias[:1] in ('s', 'c') and alias[1:] \
                    and all('0' <= ch <= '9' for ch in alias[1:]):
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
    # 本体 phase104: flags 段位无段/未知位此前打包
    # 放行产出加载期截断/未知 flags 文件 (如 flags 8
    # 无 keystore2 段); 现打包期同拒。段齐的
    # roundtrip 形 (flags 含已 present 段位) 照常,
    # 段位由下方各尾段 OR 补齐。
    _present = 1
    if B.xperms: _present |= UKP_FLAG_XPERM
    if B.propcons: _present |= UKP_FLAG_PROPCTX
    if B.keystore2cons: _present |= UKP_FLAG_KS2CTX
    if B.nametrans: _present |= UKP_FLAG_NAMETRANS
    if B.roles or B.users or B.roletype or B.userrole \
            or B.typebounds: _present |= UKP_FLAG_RBAC
    if B.registry: _present |= UKP_FLAG_REGISTRY
    if B.portcons or B.nodecons: _present |= UKP_FLAG_NETCON
    if not isinstance(B.flags, int) or B.flags & ~_present:
        raise ValueError('flags 段位无段或未知位: %r' % (B.flags,))
    if not isinstance(B.policyvers, int) \
            or not 0 <= B.policyvers <= 4294967295:
        raise ValueError('policyvers 数值形态非法: %r'
                         % (B.policyvers,))
    # 本体 phase125: 手工构造 Builder 的重复
    # boolean 名此前照常打包出格式面拒的坏包;
    # 现打包期具名拒 (文本面同值去重/异值拒
    # 见 Builder.bool)。
    # 本体 phase126: 同口径扩至其余声明段。
    # 手工重复 type/attribute/class/perm 名
    # (池五段段内重名) 与 role/user/context
    # 名此前照常打包出格式面 check 拒的坏包
    # (探针坐实); 文本面重声明去重/合并
    # (type/attribute/class) 或具名拒
    # (role/user) 不变, 跨段同名合法不变
    # (type 同 attribute/class/boolean 名等),
    # 别名同规则头 allow/neverallow/if/ifnot
    # 合法 (槽位解析)。现打包期逐段具名拒。
    # 本体 phase127: 声明段空名/非字符串名与
    # class perm 条目重复/越界 pid 此前照常
    # 打包出格式面 check 拒的坏包 (探针坐实
    # 八段空名、pid 重复/=nperm/大越界;
    # 负数/非整数 pid 则 struct 裸崩)。
    # 现打包期逐段具名拒 (形态先于重复,
    # 不可哈希名不裸崩); 合法名/合法 pid
    # 集 (含空 perm 集 class) 不变。
    for _seg, _names in (
            ('type', list(B.types)),
            ('attribute', list(B.attrs)),
            ('class', [c for c, _ in B.classes]),
            ('perm', list(B.perms)),
            ('boolean', [n for n, _ in B.bools]),
            ('role', list(B.roles)),
            ('user', list(B.users)),
            ('context', [n for n, _ in B.ctxs])):
        for _n in _names:
            if not isinstance(_n, str) or not _n:
                raise ValueError(
                    '%s 声明空名/形态非法: %r' % (_seg, _n))
        if len(set(_names)) != len(_names):
            raise ValueError(
                '%s 重复声明: %r' % (_seg, _names))
    for _cname, _pids in B.classes:
        _seen = set()
        for _pid in _pids:
            if not isinstance(_pid, int) \
                    or isinstance(_pid, bool) \
                    or not 0 <= _pid < len(B.perms):
                raise ValueError(
                    'class %s perm 条目越界/形态非法: %r'
                    % (_cname, _pid))
            if _pid in _seen:
                raise ValueError(
                    'class %s perm 条目重复: %r'
                    % (_cname, _pid))
            _seen.add(_pid)
    # 本体 phase128: 手工 attrmap 引用与 ctx
    # type 下标。此前 aid 越界/重复 (list 形)
    # 照常打包出格式面 check 拒的坏包, 负数/
    # 非整数 aid 与 ctx type struct 裸崩,
    # bool 静默当 1, attrmap 键 ti 越界/非
    # 整数则静默丢弃不序列化 (探针坐实);
    # ctx type 越界同样打包出坏包。现打包期
    # 逐条具名拒; 合法 attrmap (含空集) 与
    # 合法 ctx type 不变。
    if not isinstance(B.attrmap, dict):
        raise ValueError(
            'attrmap 形态非法: %r' % (B.attrmap,))
    for _ti, _aids in B.attrmap.items():
        if not isinstance(_ti, int) \
                or isinstance(_ti, bool) \
                or not 0 <= _ti < len(B.types):
            raise ValueError(
                'attrmap type 下标越界/形态非法: %r'
                % (_ti,))
        if not isinstance(_aids, (set, frozenset,
                                  list, tuple)):
            raise ValueError(
                'attrmap type %r 属性集形态非法: %r'
                % (_ti, _aids))
        _seen128 = set()
        for _aid in _aids:
            if not isinstance(_aid, int) \
                    or isinstance(_aid, bool) \
                    or not 0 <= _aid < len(B.attrs):
                raise ValueError(
                    'attrmap type %r 属性引用越界/'
                    '形态非法: %r' % (_ti, _aid))
            if _aid in _seen128:
                raise ValueError(
                    'attrmap type %r 属性引用重复: %r'
                    % (_ti, _aid))
            _seen128.add(_aid)
    for _cname128, _ty128 in B.ctxs:
        if not isinstance(_ty128, int) \
                or isinstance(_ty128, bool) \
                or not 0 <= _ty128 < len(B.types):
            raise ValueError(
                'context %s type 下标越界/形态非法: %r'
                % (_cname128, _ty128))
    # 本体 phase129: 手工 rules src/tgt/cls
    # 与 paths ctx 下标。此前 src/tgt=ntype/
    # 大越界与 cls=nclass/大越界照常打包出
    # 格式面 check 拒的坏包 (rule 越界类型/
    # 越界 class), paths ci=nctx/大越界打包
    # 出 filecon 越界上下文坏包; 负数/非整数
    # struct 裸崩, bool 静默当 1 别名次下标
    # (探针坐实)。现打包期逐条具名拒; 合法
    # rules/paths (含末下标) 不变。
    # 本体 phase130: src/tgt 为 spec 面 (具体
    # 类型下标或 UK_ATTR_BIT|属性下标)。
    # phase129 校验误拒合法属性规则 (探针
    # 坐实 allow a t 打包被拒), 现 spec 面
    # 同格式面 check 口径; 手工 xperms src/
    # tgt/cls 与 propcons/keystore2cons ctx
    # 下标此前打包出越界坏包/裸崩/bool 静默
    # 别名, 现逐条具名拒。合法面不变。
    def _spec130(_v):
        if not isinstance(_v, int) \
                or isinstance(_v, bool):
            return False
        if _v & UK_ATTR_BIT:
            return 0 <= (_v & ~UK_ATTR_BIT) \
                < len(B.attrs) \
                and _v == (UK_ATTR_BIT
                           | (_v & ~UK_ATTR_BIT))
        return 0 <= _v < len(B.types)
    for _ri129, _r129 in enumerate(B.rules):
        # 本体 phase133: 手工 rules 条目/mask/kind
        # 形态。条目元数错此前 IndexError/unpack
        # 裸崩; kind 非 1..5 与 kind5 mask 新类型
        # 非法 (高32位/越界) 打包出格式面 check
        # 拒的坏包; mask/kind 负数/超宽/非整数
        # struct 裸崩, bool 静默当 1 别名 (探针
        # 坐实)。现打包期逐条具名拒; mask0/池外
        # 位/精确重复 format check 合法不误拒。
        if not isinstance(_r129, (tuple, list)) \
                or len(_r129) != 6:
            raise ValueError(
                'rule %d 条目形态非法: %r'
                % (_ri129, _r129))
        if not isinstance(_r129[3], int) \
                or isinstance(_r129[3], bool) \
                or not 0 <= _r129[3] <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError(
                'rule %d mask 形态非法: %r'
                % (_ri129, _r129[3]))
        if not isinstance(_r129[5], int) \
                or isinstance(_r129[5], bool) \
                or _r129[5] not in (1, 2, 3, 4, 5):
            raise ValueError(
                'rule %d 未知 kind: %r'
                % (_ri129, _r129[5]))
        if _r129[5] == 5 and (_r129[3] >> 32
                or (_r129[3] & 0xFFFFFFFF)
                >= len(B.types)):
            raise ValueError(
                'rule %d transition 新类型非法: %r'
                % (_ri129, _r129[3]))
        for _seg129, _v129 in (
                ('src', _r129[0]), ('tgt', _r129[1])):
            if not _spec130(_v129):
                raise ValueError(
                    'rule %d %s 下标越界/形态非法: %r'
                    % (_ri129, _seg129, _v129))
        if not isinstance(_r129[2], int) \
                or isinstance(_r129[2], bool) \
                or not 0 <= _r129[2] < len(B.classes):
            raise ValueError(
                'rule %d cls 下标越界/形态非法: %r'
                % (_ri129, _r129[2]))
    # 本体 phase133: 手工 kind5 同键冲突此前
    # 绕过 transition_rule 打包出格式面 check
    # 拒的坏包; 现同展开口径具名拒 (精确重复
    # 合法)。cond 形态在下方引用校验具名拒,
    # 此处以原值作键 (不可哈希先拒)。
    _trans133 = {}
    for _r133 in B.rules:
        if _r133[5] != 5:
            continue
        if not isinstance(_r133[4], int) \
                or isinstance(_r133[4], bool):
            raise ValueError(
                'rule cond 引用形态非法: %r' % (_r133[4],))
        def _exp133(_spec133):
            if _spec133 & UK_ATTR_BIT:
                _a133 = _spec133 & ~UK_ATTR_BIT
                return [t for t in range(len(B.types))
                        if _a133 in B.attrmap.get(t, set())]
            return [_spec133]
        for _s133 in _exp133(_r133[0]):
            for _t133 in _exp133(_r133[1]):
                _k133 = (_s133, _t133, _r133[2], _r133[4])
                if _k133 in _trans133 and \
                        _trans133[_k133] != _r133[3]:
                    raise ValueError(
                        'transition 同键冲突: %r' % (_k133,))
                _trans133[_k133] = _r133[3]
    for _pat129, _ci129, _mode129 in B.paths:
        if not isinstance(_ci129, int) \
                or isinstance(_ci129, bool) \
                or not 0 <= _ci129 < len(B.ctxs):
            raise ValueError(
                'filecon %s context 下标越界/'
                '形态非法: %r' % (_pat129, _ci129))
    for _xi130, _x130 in enumerate(B.xperms):
        for _seg130 in ('src', 'tgt'):
            if not _spec130(_x130[_seg130]):
                raise ValueError(
                    'xperm %d %s 下标越界/形态非法: %r'
                    % (_xi130, _seg130, _x130[_seg130]))
        if not isinstance(_x130['cls'], int) \
                or isinstance(_x130['cls'], bool) \
                or not 0 <= _x130['cls'] \
                < len(B.classes):
            raise ValueError(
                'xperm %d cls 下标越界/形态非法: %r'
                % (_xi130, _x130['cls']))
    for _pi130, _pc130 in enumerate(B.propcons):
        if not isinstance(_pc130[1], int) \
                or isinstance(_pc130[1], bool) \
                or not 0 <= _pc130[1] < len(B.ctxs):
            raise ValueError(
                'propertycon %d context 下标越界/'
                '形态非法: %r' % (_pi130, _pc130[1]))
    for _ki130, _kc130 in enumerate(B.keystore2cons):
        if not isinstance(_kc130[1], int) \
                or isinstance(_kc130[1], bool) \
                or not 0 <= _kc130[1] < len(B.ctxs):
            raise ValueError(
                'keystore2keycon %d context 下标'
                '越界/形态非法: %r'
                % (_ki130, _kc130[1]))
    # 本体 phase131: 手工 nametrans src/tgt/cls/
    # otype 与 roletype/userrole/typebounds
    # 下标。此前越界照常打包出格式面 check
    # 拒的坏包 (typetransition 越界类型/class,
    # roletype/userrole/typebounds 越界),
    # 负数/非整数 struct 裸崩, bool 静默当 1
    # 别名次下标 (探针坐实); otype 属性 spec
    # 亦打包出坏包 (须具体类型, 文本面同拒
    # 见 typetransition), src/tgt 属性 spec
    # 合法不变。RBAC pair 重复与 typebounds
    # 自引用/多亲/环手工面同打包出坏包, 现
    # 一并具名拒。合法面 (含末下标) 不变。
    for _ni131, _nt131 in enumerate(B.nametrans):
        for _seg131, _v131 in (
                ('src', _nt131[0]), ('tgt', _nt131[1])):
            if not _spec130(_v131):
                raise ValueError(
                    'typetransition %d %s 下标越界/'
                    '形态非法: %r'
                    % (_ni131, _seg131, _v131))
        if not isinstance(_nt131[2], int) \
                or isinstance(_nt131[2], bool) \
                or not 0 <= _nt131[2] < len(B.classes):
            raise ValueError(
                'typetransition %d cls 下标越界/'
                '形态非法: %r' % (_ni131, _nt131[2]))
        if not isinstance(_nt131[4], int) \
                or isinstance(_nt131[4], bool) \
                or not 0 <= _nt131[4] < len(B.types):
            raise ValueError(
                'typetransition %d otype 须具体类型'
                '下标越界/形态非法: %r'
                % (_ni131, _nt131[4]))
    def _idx131(_v, _n):
        return isinstance(_v, int) \
            and not isinstance(_v, bool) \
            and 0 <= _v < _n
    for _seg131, _pairs131, _lim131 in (
            ('roletype', B.roletype,
             (len(B.roles), len(B.types))),
            ('userrole', B.userrole,
             (len(B.users), len(B.roles))),
            ('typebounds', B.typebounds,
             (len(B.types), len(B.types)))):
        _seen131 = set()
        for _pi131, _pair131 in enumerate(_pairs131):
            for _fi131 in (0, 1):
                if not _idx131(_pair131[_fi131],
                               _lim131[_fi131]):
                    raise ValueError(
                        '%s %d 下标[%d]越界/形态非法: %r'
                        % (_seg131, _pi131, _fi131,
                           _pair131[_fi131]))
            if tuple(_pair131) in _seen131:
                raise ValueError(
                    '%s 重复登记: %r'
                    % (_seg131, tuple(_pair131)))
            _seen131.add(tuple(_pair131))
    _tbpar131 = {}
    for _child131, _par131 in B.typebounds:
        if _child131 == _par131:
            raise ValueError(
                'typebounds 自引用: %r' % (_child131,))
        if _child131 in _tbpar131:
            raise ValueError(
                'typebounds 多亲: %r' % (_child131,))
        _tbpar131[_child131] = _par131
    for _child131 in _tbpar131:
        _cur131, _steps131 = _child131, 0
        while _cur131 in _tbpar131 \
                and _steps131 <= len(_tbpar131):
            _cur131 = _tbpar131[_cur131]
            _steps131 += 1
            if _cur131 == _child131:
                raise ValueError(
                    'typebounds 环: %r' % (_child131,))
    # 本体 phase132: 手工 portcon/nodecon ctx
    # 下标与 registry 条目形态。此前 portcon
    # proto 非 6/17、lo>hi、ci=nctx/大越界与
    # nodecon fam 非 2/10、ci 越界照常打包出
    # 格式面 parse 拒的坏包, 精确重复/区间
    # 重叠异 ctx/同键异 ctx/同匹配集双份/
    # 同长相交异 ctx/v4 尾字节非零打包出
    # check 拒的坏包; 负数/超宽/非整数 struct
    # 裸崩, bool 静默当 1 别名, addr/mask 非
    # 16 字节产出截断/尾随坏包或裸崩 (探针
    # 坐实)。registry kind 非 1..10/精确重复
    # 打包出 parse 拒的坏包, 形态/引用/语义/
    # 同键/别名/语义重复打包出 check 拒的坏
    # 包, 非字符串槽/条目元数错裸崩, bool
    # kind 静默当 1。现打包期逐条具名拒 (同
    # 格式面 check 口径, 表序由打包正典化
    # 不查); 合法面 (含末下标/同 ctx 重叠/
    # 异位数重叠) 不变。
    for _pi132, _pc132 in enumerate(B.portcons):
        if not isinstance(_pc132, (tuple, list)) \
                or len(_pc132) != 4:
            raise ValueError(
                'portcon %d 条目形态非法: %r'
                % (_pi132, _pc132))
        _proto132, _lo132, _hi132, _ci132 = _pc132
        if not isinstance(_proto132, int) \
                or isinstance(_proto132, bool) \
                or _proto132 not in (6, 17):
            raise ValueError(
                'portcon %d proto 形态非法: %r'
                % (_pi132, _proto132))
        if not isinstance(_lo132, int) \
                or isinstance(_lo132, bool) \
                or not isinstance(_hi132, int) \
                or isinstance(_hi132, bool) \
                or not 0 <= _lo132 <= _hi132 <= 65535:
            raise ValueError(
                'portcon %d 区间形态非法: %r-%r'
                % (_pi132, _lo132, _hi132))
        if not _idx131(_ci132, len(B.ctxs)):
            raise ValueError(
                'portcon %d context 下标越界/'
                '形态非法: %r' % (_pi132, _ci132))
    _pc132s = [tuple(_r) for _r in B.portcons]
    if len(set(_pc132s)) != len(_pc132s):
        raise ValueError('portcon 精确重复登记')
    for _i132, _a132 in enumerate(_pc132s):
        for _b132 in _pc132s[:_i132]:
            if _a132[0] == _b132[0] \
                    and _a132[3] != _b132[3] \
                    and _a132[1] <= _b132[2] \
                    and _b132[1] <= _a132[2]:
                raise ValueError(
                    'portcon 区间重叠异 ctx 冲突')
    for _ni132, _nc132 in enumerate(B.nodecons):
        if not isinstance(_nc132, (tuple, list)) \
                or len(_nc132) != 4:
            raise ValueError(
                'nodecon %d 条目形态非法: %r'
                % (_ni132, _nc132))
        _fam132, _ab132, _mb132, _ci132 = _nc132
        if not isinstance(_fam132, int) \
                or isinstance(_fam132, bool) \
                or _fam132 not in (2, 10):
            raise ValueError(
                'nodecon %d family 形态非法: %r'
                % (_ni132, _fam132))
        for _seg132, _v132 in (('addr', _ab132),
                               ('mask', _mb132)):
            if not isinstance(_v132, (bytes, bytearray)) \
                    or len(_v132) != 16:
                raise ValueError(
                    'nodecon %d %s 须 16 字节: %r'
                    % (_ni132, _seg132, _v132))
        if _fam132 == 2 and (any(_ab132[4:])
                             or any(_mb132[4:])):
            raise ValueError(
                'nodecon %d v4 尾字节非零' % _ni132)
        if not _idx131(_ci132, len(B.ctxs)):
            raise ValueError(
                'nodecon %d context 下标越界/'
                '形态非法: %r' % (_ni132, _ci132))
    _nc132s = [(int(_r[0]), bytes(_r[1]), bytes(_r[2]),
                int(_r[3])) for _r in B.nodecons]
    if len(set(_nc132s)) != len(_nc132s):
        raise ValueError('nodecon 精确重复登记')
    for _i132, _a132 in enumerate(_nc132s):
        for _b132 in _nc132s[:_i132]:
            if _a132[0] != _b132[0]:
                continue
            if _a132[3] != _b132[3] \
                    and _a132[1] == _b132[1] \
                    and _a132[2] == _b132[2]:
                raise ValueError(
                    'nodecon 同 addr/mask 异 ctx 冲突')
            _n132 = 4 if _a132[0] == 2 else 16
            _same132 = all(
                _a132[2][_j] == _b132[2][_j] and
                (_a132[1][_j] & _a132[2][_j]) ==
                (_b132[1][_j] & _b132[2][_j])
                for _j in range(_n132))
            if _same132 and _a132[3] == _b132[3]:
                raise ValueError(
                    'nodecon 同匹配集语义双份登记')
            _inter132 = all(
                not ((_a132[1][_j] ^ _b132[1][_j]) &
                     _a132[2][_j] & _b132[2][_j])
                for _j in range(_n132))
            _abits132 = sum(bin(_a132[2][_j]).count('1')
                            for _j in range(_n132))
            _bbits132 = sum(bin(_b132[2][_j]).count('1')
                            for _j in range(_n132))
            if _inter132 and _abits132 == _bbits132 \
                    and _a132[3] != _b132[3]:
                raise ValueError(
                    'nodecon 同长相交异 ctx 冲突')
    _reg132 = []
    for _ri132, _rec132 in enumerate(B.registry):
        if not isinstance(_rec132, (tuple, list)) \
                or len(_rec132) != 5:
            raise ValueError(
                'registry %d 条目形态非法: %r'
                % (_ri132, _rec132))
        _kind132 = _rec132[0]
        if not isinstance(_kind132, int) \
                or isinstance(_kind132, bool) \
                or not 1 <= _kind132 <= 10:
            raise ValueError(
                'registry %d 未知 kind: %r'
                % (_ri132, _kind132))
        if not all(isinstance(_s132, str)
                   for _s132 in _rec132[1:]):
            raise ValueError(
                'registry %d 槽形态非法: %r'
                % (_ri132, _rec132))
        _reg132.append(tuple(_rec132))
    if len(set(_reg132)) != len(_reg132):
        raise ValueError('registry 重复登记')
    _commons132 = {_r[1] for _r in _reg132 if _r[0] == 1}
    _sens132 = {_r[1] for _r in _reg132 if _r[0] == 3}
    _cats132 = {_r[1] for _r in _reg132 if _r[0] == 4}
    for _kind132, _canon132 in ((3, _sens132),
                                (4, _cats132)):
        _aliases132 = [_r[2] for _r in _reg132
                       if _r[0] == _kind132 and _r[2]]
        if len(set(_aliases132)) != len(_aliases132) \
                or set(_aliases132) & _canon132:
            raise ValueError(
                'registry kind%d 别名冲突' % _kind132)
    _key132 = {}
    for _rec132 in _reg132:
        if _rec132[0] == 7:
            _k132 = (7,) + _rec132[1:4]
            _v132 = _rec132[4]
        elif _rec132[0] in (1, 2):
            _k132 = (_rec132[0], _rec132[1])
            _v132 = _rec132[2]
        else:
            continue
        if _k132 in _key132 and _key132[_k132] != _v132:
            raise ValueError(
                'registry kind%d 同键冲突: %s'
                % (_rec132[0], _rec132[1]))
        _key132[_k132] = _v132
    _sem132 = {}
    for _rec132 in _reg132:
        _sk132 = registry_semantic_key(*_rec132)
        if _sk132 is None:
            continue
        if _sk132 in _sem132 \
                and _sem132[_sk132] != _rec132:
            raise ValueError(
                'registry kind%d 语义重复登记: %s'
                % (_rec132[0], _rec132[1]))
        _sem132[_sk132] = _rec132
    _cperms132 = {_nm132: [B.perms[_p132]
                           for _p132 in _ps132
                           if _p132 < len(B.perms)]
                  for _nm132, _ps132 in B.classes}
    _tables132 = {
        'types': set(B.types) | set(B.attrs),
        'roles': list(B.roles), 'users': list(B.users),
        'commons': {_r[1]: _r[2].split(' ') if _r[2]
                    else []
                    for _r in _reg132 if _r[0] == 1}}
    for _rec132 in _reg132:
        _err132 = registry_shape_error(*_rec132)
        if _err132:
            raise ValueError(_err132)
        _err132 = registry_ref_error(
            _rec132[0], _rec132[1], _rec132[2],
            _rec132[3], _rec132[4],
            {c for c, _ in B.classes},
            set(B.types) | set(B.attrs), set(B.roles),
            _commons132, _sens132, _cats132)
        if _err132:
            raise ValueError(_err132)
        _err132 = registry_semantic_error(
            _rec132[0], _rec132[1], _rec132[2],
            _rec132[3], _rec132[4],
            _cperms132, _tables132)
        if _err132:
            raise ValueError(_err132)
        if _rec132[0] in (9, 10):
            _err132 = constraint_tree_error(
                _rec132[2], _rec132[3], _rec132[4])
            if _err132:
                raise ValueError(_err132)
    pool = list(B.types) + list(B.attrs) + [c for c, _ in B.classes] + list(B.perms) + [n for n, _ in B.bools]
    # 本体 phase123: 打包期 cond 正典化+孤儿清理。
    # 嵌套合取物化留下的中间单 term/外层 cond
    # 及 strip_neverallow 移走规则后无人引用的
    # cond 此前照常序列化 (孤儿单 term 膨胀
    # ncond/nterm, cond 下标被孤儿占位); 现只
    # 序列化 rules/xperms 实际引用的 cond,
    # term 正典序 (排序+精确去重, 手工构造的
    # 同 term 集异序 cond 同样合并), 引用下标
    # 重映射, B 本体不改 (sidecar/复打包同源)。
    # 引用越界具名拒不产坏包。
    _refs = [r[4] for r in B.rules] + [x['cond'] for x in B.xperms]
    for _c in _refs:
        # 本体 phase133: cond 引用 bool 此前静默
        # 当 1 别名次 cond (rules/xperms 同面);
        # 现具名拒。引用 cond 条目非 tuple/list
        # 此前迭代裸崩, 见 _remap123; 孤儿 cond
        # 清理不序列化不拒 (phase123 口径)。
        if _c != UK_NOCOND and not (isinstance(_c, int)
                                    and not isinstance(_c, bool)
                                    and 0 <= _c < len(B.conds)):
            raise ValueError('cond 引用越界: %r' % (_c,))
    _canon = {}
    _conds123 = []
    def _remap123(_c):
        if _c == UK_NOCOND:
            return _c
        # 本体 phase124: negate 形与等价 want 形
        # 同正典合并 (见 _canon_term124)
        if not isinstance(B.conds[_c], (tuple, list)):
            raise ValueError(
                'cond %d 条目形态非法: %r'
                % (_c, B.conds[_c]))
        _t = tuple(sorted({_canon_term124(_x)
                           for _x in B.conds[_c]}))
        # 本体 phase125: 引用 cond 的 bid 上界。
        # bid>=nbool 此前照常序列化出格式面
        # check 拒的坏包; 孤儿 cond 已清理不
        # 序列化, 不在此拒 (phase123 口径)。
        for _bid, _e, _n in _t:
            if _bid >= len(B.bools):
                raise ValueError(
                    'cond 引用越界布尔: %r' % (_bid,))
        if _t not in _canon:
            _canon[_t] = len(_conds123)
            _conds123.append(_t)
        return _canon[_t]
    _rule_conds123 = [_remap123(r[4]) for r in B.rules]
    _x_conds123 = [_remap123(x['cond']) for x in B.xperms]
    # 本体 phase122: nterm 为 cond term 总数
    # (多 term cond 物化后与格式面同口径;
    # phase123 起按清理后 cond 集计)
    nterm = sum(len(c) for c in _conds123)
    counts = [len(B.types), len(B.attrs), len(B.classes), len(B.perms), len(B.bools),
              len(B.rules), len(_conds123), len(B.ctxs), len(B.paths), len(pool), nterm]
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
    for terms in _conds123:
        out += struct.pack('<HH', len(terms), 0)
        for bid, expect, negate in terms:
            out += struct.pack('<IBBH', bid, expect, negate, 0)
    for (src, tgt, ci, mask, cond, kind), cond in zip(
            B.rules, _rule_conds123):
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
        for x, _xc in zip(B.xperms, _x_conds123):
            out += struct.pack('<IIIBBBBI', x['src'], x['tgt'], x['cls'], x['specified'],
                               x['driver'], x['kind'], 0, _xc)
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
        # 本体 phase122: audit sidecar 多 term cond
        # 全 term 保留 (单 term 形不变兼容既有面)
        # 本体 phase124: sidecar 同正典 want 形
        # 本体 phase125: sidecar cond bid 越界此前
        # IndexError 崩; 现具名拒同打包面。
        for _x in B.conds[c]:
            if _canon_term124(_x)[0] >= len(B.bools):
                raise ValueError(
                    'cond 引用越界布尔: %r' % (_x[0],))
        terms = [{"bool": B.bools[bid][0],
                  "expect": bool(expect),
                  "negate": bool(negate)}
                 for bid, expect, negate in
                 sorted({_canon_term124(_x)
                         for _x in B.conds[c]})]
        return terms[0] if len(terms) == 1 else {"terms": terms}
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
