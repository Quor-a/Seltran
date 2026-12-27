#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukp_format.py — UKP v1 二进制 SELinux 策略的读取/校验（供 ukp_dump / ukp_diff 复用）。

格式与 src/ukernel.c 的策略加载器、tools/ukp_pack.py 的打包器严格对应。
"""
import struct

UKP_MAGIC = 0x31504B55
UK_ATTR_BIT = 0x80000000
UK_NOCOND = 0xFFFFFFFF
UKP_FLAG_XPERM = 0x2          # flags 位 1: 含扩展权限尾段 (老 UKP v1 文件仍为 1)
UKP_FLAG_PROPCTX = 0x4        # flags 位 2: 含 property_contexts 尾段
UKP_FLAG_KS2CTX = 0x8        # flags 位 3: 含 keystore2_key_contexts 尾段
UKP_FLAG_NAMETRANS = 0x10     # flags 位 4: 含 filename_trans 尾段
PCKINDNAME = {0: "exact", 1: "prefix", 2: "catchall"}
# AOSP《添加系统属性》: 设置 property 时强制执行 type
PTYPENAME = {0: None, 1: "bool", 2: "int", 3: "uint", 4: "double", 5: "string", 6: "enum"}
KINDNAME = {1: "allow", 2: "auditallow", 3: "dontaudit", 4: "neverallow", 5: "transition"}
XKINDNAME = {6: "allowxperm", 7: "auditallowxperm", 8: "dontauditxperm"}
XSPECNAME = {1: "ioctl", 2: "ioctl", 3: "nlmsg"}   # libsepol AVTAB_XPERMS_*specified

class Reader:
    def __init__(self, data): self.d = data; self.o = 0
    def take(self, n):
        if self.o + n > len(self.d): raise ValueError("truncated at byte %d" % self.o)
        b = self.d[self.o:self.o+n]; self.o += n; return b
    def u8(self):  return struct.unpack('<B', self.take(1))[0]
    def u16(self): return struct.unpack('<H', self.take(2))[0]
    def u32(self): return struct.unpack('<I', self.take(4))[0]
    def u64(self): return struct.unpack('<Q', self.take(8))[0]
    def s(self):
        n = self.u16(); return self.take(n).decode('utf-8', 'replace')

class Policy:
    def __init__(self, path):
        self.path = path
        self.d = open(path, 'rb').read()
        r = Reader(self.d)
        self.magic, self.fmt, self.policyvers, self.flags = r.u32(), r.u32(), r.u32(), r.u32()
        if self.magic != UKP_MAGIC or self.fmt != 1: raise ValueError("not a UKP v1 file")
        (self.ntype, self.nattr, self.nclass, self.nperm, self.nbool,
         self.nrule, self.ncond, self.nctx, self.npath, self.npool, self.nterm) = [r.u32() for _ in range(11)]
        self.pool = [r.s() for _ in range(self.npool)]
        self.base_attr = self.ntype
        self.base_class = self.ntype + self.nattr
        self.base_perm = self.base_class + self.nclass
        self.base_bool = self.base_perm + self.nperm
        if self.base_bool + self.nbool > self.npool: raise ValueError("string pool too small")
        self.types = self.pool[:self.ntype]
        self.attrs = self.pool[self.base_attr:self.base_class]
        self.classnames = self.pool[self.base_class:self.base_perm]
        self.perms = self.pool[self.base_perm:self.base_bool]
        self.boolnames = self.pool[self.base_bool:self.base_bool + self.nbool]
        self.attrmap = []
        for _ in range(self.ntype):
            n = r.u16(); self.attrmap.append([r.u32() for _ in range(n)])
        self.classes = []                 # (name, [perm_index])
        for i in range(self.nclass):
            nid, n = r.u32(), r.u16()
            ps = [r.u32() for _ in range(n)]
            self.classes.append((self.pool[nid] if nid < self.npool else self.classnames[i], ps))
        self.bools = []
        for i in range(self.nbool):
            nid, val = r.u32(), r.u8()
            self.bools.append((self.pool[nid] if nid < self.npool else self.boolnames[i], val))
        self.conds = []                   # [(boolid, expect, negate)]
        for _ in range(self.ncond):
            n, _pad = r.u16(), r.u16()
            ts = []
            for _ in range(n):
                bid, expect, negate, _p = r.u32(), r.u8(), r.u8(), r.u16()
                ts.append((bid, expect, negate))
            self.conds.append(ts)
        self.rules = []
        for _ in range(self.nrule):
            src, tgt, cls, mask, cond, kind = r.u32(), r.u32(), r.u32(), r.u64(), r.u32(), r.u8()
            r.take(3)
            self.rules.append(dict(src=src, tgt=tgt, cls=cls, mask=mask, cond=cond, kind=kind))
        self.ctxs = []
        for _ in range(self.nctx):
            name = r.s(); ty = r.u32(); self.ctxs.append((name, ty))
        self.paths = []
        for _ in range(self.npath):
            pat = r.s(); cx = r.u32(); mode = r.u8(); r.take(3)
            self.paths.append((pat, cx, mode))
        # ---- 可选尾段: 扩展权限 (flags & UKP_FLAG_XPERM) ----
        # 老 UKP v1 文件 flags=1, 无此段, 字节级不变; 新段追加在路径标签之后。
        self.xperms = []
        if self.flags & UKP_FLAG_XPERM:
            nx = r.u32()
            for _ in range(nx):
                src, tgt, cls, specified, driver, kind, _pad, cond = r.u32(), r.u32(), r.u32(), r.u8(), r.u8(), r.u8(), r.u8(), r.u32()
                bits = r.take(32)
                self.xperms.append(dict(src=src, tgt=tgt, cls=cls, specified=specified,
                                        driver=driver, kind=kind, cond=cond, bits=bits))
        # ---- 可选尾段 2: property_contexts (flags & UKP_FLAG_PROPCTX) ----
        # 紧跟扩展权限尾段之后; 老 UKP v1 文件无此段, 字节级不变。
        # libselinux label_backends_android.c 的 property_lookup 语义:
        #   exact 优先 -> 最长 prefix -> catchall `*` 兜底
        self.propcons = []
        if self.flags & UKP_FLAG_PROPCTX:
            n = r.u32()
            for _ in range(n):
                key = r.s(); cx = r.u32(); kind = r.u8()
                ptype = r.u8(); nvals = r.u8(); r.take(1)
                self.propcons.append(dict(key=key, ctx=cx, kind=kind,
                                          ptype=ptype, nvals=nvals, vals=[]))
            # 向后兼容扩展: 仅当条目声明了 enum 取值时, 数组之后追加取值串表
            if sum(c['nvals'] for c in self.propcons):
                ntot = r.u32()
                flat = [r.s() for _ in range(ntot)]
                o = 0
                for c in self.propcons:
                    c['vals'] = flat[o:o + c['nvals']]; o += c['nvals']
                if o != ntot: raise ValueError("property_contexts enum 取值表数量不符")
        # ---- 可选尾段 3: keystore2_key_contexts (flags & UKP_FLAG_KS2CTX) ----
        # 紧跟尾段 2; AOSP private/keystore2_key_contexts 的 <namespace> <context> 映射,
        # namespace 为 [0,2^31) 整数, 由 keystore2 守护进程按整数精确查找。
        self.keystore2cons = []
        if self.flags & UKP_FLAG_KS2CTX:
            n = r.u32()
            for _ in range(n):
                ns = r.u32(); cx = r.u32()
                self.keystore2cons.append(dict(ns=ns, ctx=cx))
        # ---- 可选尾段 4: filename_trans (flags & UKP_FLAG_NAMETRANS) ----
        # 紧跟尾段 3; 语义对应内核 services.c filename_compute_type:
        #   key = (ttype, tclass, name), datum->stypes 位 i 对应源类型 i+1, 命中 -> otype
        # 这里按 libsepol kernel_to_cil 的 (typetransition s t c "name" o) 展开成独立记录。
        self.nametrans = []
        if self.flags & UKP_FLAG_NAMETRANS:
            n = r.u32()
            for _ in range(n):
                src, tgt, cls = r.u32(), r.u32(), r.u32()
                name = r.s(); otype = r.u32(); match = r.u8(); r.take(3)
                self.nametrans.append(dict(src=src, tgt=tgt, cls=cls, name=name,
                                           otype=otype, match=match))
        self.end = r.o
        if self.end != len(self.d): raise ValueError("trailing bytes: %d of %d consumed" % (self.end, len(self.d)))

    # ---- 语义化访问 ----
    def specname(self, spec):
        if spec & UK_ATTR_BIT:
            a = spec & ~UK_ATTR_BIT
            return self.attrs[a] if a < self.nattr else "ATTR#%d" % a
        return self.types[spec] if spec < self.ntype else "TYPE#%d" % spec
    def perm_names(self, mask):
        return [self.perms[i] for i in range(min(self.nperm, 64)) if mask & (1 << i)]
    def classname(self, i): return self.classes[i][0] if i < self.nclass else "CLASS#%d" % i
    def ctxname(self, i): return self.ctxs[i][0] if i < self.nctx else "CTX#%d" % i
    def rule_str(self, q):
        return "(%s %s %s (%s (%s)))" % (
            KINDNAME.get(q['kind'], 'unknown'), self.specname(q['src']), self.specname(q['tgt']),
            self.classname(q['cls']), ' '.join(self.perm_names(q['mask'])))
    def xperm_values(self, x):
        """256 位位图 -> CIL 数值列表。
        IOCTLFUNCTION/NLMSG: 位 b 对应 (driver<<8)|b；
        IOCTLDRIVER (官方 services_compute_xperms_decision): 位 d 对应整个 driver d,
        展开为 d<<8 .. d<<8+255 的连续范围, 让打包器折叠回 IOCTLDRIVER。"""
        out = []
        if x['specified'] == 2:
            for d in range(256):
                if x['bits'][d >> 3] & (1 << (d & 7)):
                    out.extend(range(d << 8, (d << 8) + 256))
            return out
        for b in range(256):
            if x['bits'][b >> 3] & (1 << (b & 7)):
                out.append((x['driver'] << 8) | b)
        return sorted(out)
    def xperm_str(self, x):
        """还原成 (allowxperm s t (class (ioctl (0x.. 0x..-0x..))))。"""
        vals = self.xperm_values(x)
        toks = []
        i = 0
        while i < len(vals):
            j = i
            while j + 1 < len(vals) and vals[j+1] == vals[j] + 1: j += 1
            if j > i: toks.append('0x%04x-0x%04x' % (vals[i], vals[j]))
            else: toks.append('0x%04x' % vals[i])
            i = j + 1
        return '(%s %s %s (%s (%s (%s))))' % (
            XKINDNAME.get(x['kind'], 'unknown'), self.specname(x['src']), self.specname(x['tgt']),
            self.classname(x['cls']), XSPECNAME.get(x['specified'], 'ioctl'), ' '.join(toks))
    def prop_lookup(self, name):
        """AOSP 官方查找语义: exact 优先 -> 最长 prefix -> catchall。返回 (key, ctxname, kind)。"""
        for c in self.propcons:
            if c['kind'] == 0 and c['key'] == name:
                return c['key'], self.ctxname(c['ctx']), c['kind']
        best, bestlen = None, -1
        for c in self.propcons:
            if c['kind'] == 0: continue
            if c['kind'] == 2:
                if bestlen < 0: best, bestlen = c, 0
                continue
            if name.startswith(c['key']) and len(c['key']) > bestlen:
                best, bestlen = c, len(c['key'])
        if best is None: return None
        return best['key'], self.ctxname(best['ctx']), best['kind']
    def ks2_lookup(self, ns):
        """AOSP 官方语义: 按整数 namespace 精确查标签；返回 ctxname 或 None。"""
        for c in self.keystore2cons:
            if c['ns'] == ns: return self.ctxname(c['ctx'])
        return None
    def nametrans_str(self, t):
        return '(typetransition %s %s %s "%s" %s)' % (
            self.specname(t['src']), self.specname(t['tgt']), self.classname(t['cls']),
            t['name'], self.specname(t['otype']))
    def ks2con_str(self, c):
        return '(keystore2keycon %d "%s")' % (c['ns'], self.ctxname(c['ctx']))
    def propcon_str(self, c):
        tail = ''
        if c['ptype']:
            tail = ' ' + PTYPENAME[c['ptype']]
            if c['vals']: tail += ' ' + ' '.join(c['vals'])
        return '(propertycon "%s" "%s" %s%s)' % (c['key'], self.ctxname(c['ctx']),
                                                  PCKINDNAME.get(c['kind'], 'unknown'), tail)
    def cond_name(self, cid):
        if cid >= self.ncond or not self.conds[cid]: return None
        bid, expect, negate = self.conds[cid][0]
        name = self.bools[bid][0] if bid < self.nbool else "BOOL#%d" % bid
        return name, expect, negate

    def check(self):
        """结构与引用完整性校验，返回错误列表。"""
        e = []
        if self.nattr > 64: e.append("nattr > 64")
        if self.nperm > 64: e.append("nperm > 64 (uint64 位图上限)")
        for ti, al in enumerate(self.attrmap):
            for a in al:
                if a >= self.nattr: e.append("type %d 引用越界属性 %d" % (ti, a))
        for i, (nm, ps) in enumerate(self.classes):
            for p in ps:
                if p >= self.nperm: e.append("class %s 引用越界权限 %d" % (nm, p))
        for bid, ex, ng in [t for c in self.conds for t in c]:
            if bid >= self.nbool: e.append("cond 引用越界布尔 %d" % bid)
        for i, q in enumerate(self.rules):
            if q['cls'] >= self.nclass: e.append("rule %d 越界 class" % i)
            if q['cond'] != UK_NOCOND and q['cond'] >= self.ncond: e.append("rule %d 越界 cond" % i)
            for sp in ('src', 'tgt'):
                v = q[sp]
                if (v & UK_ATTR_BIT) and (v & ~UK_ATTR_BIT) >= self.nattr: e.append("rule %d 越界属性" % i)
                if not (v & UK_ATTR_BIT) and v >= self.ntype: e.append("rule %d 越界类型" % i)
            if q['kind'] not in KINDNAME: e.append("rule %d 未知 kind=%d" % (i, q['kind']))
        for nm, ty in self.ctxs:
            if ty >= self.ntype: e.append("context %s 越界类型" % nm)
        for pat, cx, mode in self.paths:
            if cx >= self.nctx: e.append("filecon %s 越界上下文" % pat)
            if mode > 3: e.append("filecon %s 未知 mode=%d" % (pat, mode))
        for i, c in enumerate(self.propcons):
            if c['ctx'] >= self.nctx: e.append("propertycon %d 越界上下文" % i)
            if c['kind'] not in PCKINDNAME: e.append("propertycon %d 未知 kind=%d" % (i, c['kind']))
            if c['kind'] == 2 and c['key'] != '*': e.append("propertycon %d catchall 的 key 必须为 *" % i)
            if c['ptype'] not in PTYPENAME: e.append("propertycon %d 未知 ptype=%d" % (i, c['ptype']))
            if (c['ptype'] == 6) != bool(c['nvals']): e.append("propertycon %d enum 取值表不一致" % i)
        for i, c in enumerate(self.keystore2cons):
            if c['ns'] >= (1 << 31): e.append("keystore2keycon %d namespace 越界" % i)
            if c['ctx'] >= self.nctx: e.append("keystore2keycon %d 越界上下文" % i)
        if len({c['ns'] for c in self.keystore2cons}) != len(self.keystore2cons):
            e.append("keystore2keycon namespace 重复定义")
        for i, t in enumerate(self.nametrans):
            if t['cls'] >= self.nclass: e.append("typetransition %d 越界 class" % i)
            if t['match'] != 0: e.append("typetransition %d 未知 match=%d" % (i, t['match']))
            for sp in ('src', 'tgt', 'otype'):
                v = t[sp]
                if (v & UK_ATTR_BIT) and (v & ~UK_ATTR_BIT) >= self.nattr:
                    e.append("typetransition %d 越界属性" % i)
                if not (v & UK_ATTR_BIT) and v >= self.ntype:
                    e.append("typetransition %d 越界类型" % i)
            if t['otype'] & UK_ATTR_BIT: e.append("typetransition %d otype 必须为具体类型" % i)
        for i, x in enumerate(self.xperms):
            if x['cls'] >= self.nclass: e.append("xperm %d 越界 class" % i)
            if x['cond'] != UK_NOCOND and x['cond'] >= self.ncond: e.append("xperm %d 越界 cond" % i)
            if x['kind'] not in XKINDNAME: e.append("xperm %d 未知 kind=%d" % (i, x['kind']))
            if x['specified'] not in XSPECNAME: e.append("xperm %d 未知 specified=%d" % (i, x['specified']))
            for sp in ('src', 'tgt'):
                v = x[sp]
                if (v & UK_ATTR_BIT) and (v & ~UK_ATTR_BIT) >= self.nattr: e.append("xperm %d 越界属性" % i)
                if not (v & UK_ATTR_BIT) and v >= self.ntype: e.append("xperm %d 越界类型" % i)
        return e
