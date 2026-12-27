#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""policydb.py — SELinux kernel binary policy (libsepol POLICY_KERN) 二进制格式
的「头部严格解析 + 主体逐段解析」模块，以及与之对称的夹具编码器。

用途
----
* sepolicy_probe.py   : 只读头部/符号表规模/策略能力，输出可信摘要并与 12 代画像对照；
                        --body 时逐段解析主体
* import_sepolicy.py  : 把解析出的 TE 规则、属性映射、路径标签转成 CIL，接现有
                        ukp_pack.py 工具链
* make_sepolicy_fixture.py : 按同一格式编码带真实内容的 policydb 作为回归夹具

格式依据（检索 2026-12-18；官方源码/二进制交叉复核 2026-12-19）
------------------------------
* security/selinux/ss/policydb.c 的 policydb_read()：magic / POLICYDB_STRING /
  (policyvers, config, sym_num, ocon_num) / policycaps / permissive_map /
  symtab / avtab / cond / role_trans / role_allow / filename_trans / ocontext /
  genfs / range_trans / type_attr_map
* libsepol/src/policydb.c 的 common_read/class_read/role_read/type_read/user_read/
  sens_read/cat_read/symtab_read（2023-11 补丁 diff 给出各 buf 字段顺序）与
  filename_trans_read_one_compat（2021-12 补丁 diff 给出 u32[4]）
* libsepol/src/ebitmap.c 的 ebitmap_read（mapsize/highbit/count + startbit/map 节点）
* libsepol/src/avtab.c 的 avtab_read_item 与 ss/avtab.h 的 avtab_key / AVTAB_* 常量
* security/selinux/ss/conditional.h 的 cond_expr_node（逆波兰表达式）
* 内核 ocontext_read()（2010-07 commit 692a8a2 把读取拆成独立函数）：各 OCON case
  的 buf 数量与 context_read_and_validate 调用次数
* 内核 genfs_read()：u32 nel + 每项 (len+fstype, u32 nel2, nel2×(len+name, sclass, context))
* libsepol 3.4 与 3.12.1 官方源码逐字段对照（policydb.c / write.c / avtab.c /
  policydb_validate.c / policydb.h）：POLICYDB_STRING="SE Linux"(8B)、
  POLICY_KERN 分支下 type/role/user/cond_bool datum 的 u32 个数、
  class 的 validatetrans 计数与 4 个 default_*、user/context 无条件书写的
  mls range/level、compat 表 ocon_num (<=30 为 7, >=31 为 9)、
  POLICYDB_VERSION_NEVERAUDIT(35) 的 neveraudit_map 位图、
  avtab key 不得引用 attribute (validate_avtab_key 的 gap 检查)

诚实边界
--------
1. **头部解析是可信的**：magic/字符串/policyvers/config/sym_num/ocon_num/
   policycaps/permissive_map 完全照官方 policydb_read 开头，可直接用于真机
   `/sys/fs/selinux/policy`、`precompiled_sepolicy` 的探测。
2. **主体逐段解析已与官方 libsepol 3.4 做双向交叉验证**：官方 secilc 生成的
   v33 kernel policy 被本模块完整消费；本模块生成的 v30~v33 夹具被官方
   sepol_policydb_from_image 接受，官方重新写出的二进制也被本模块完整消费
   （可复现流程见 tools/cross_validate_libsepol.sh）。系统 libsepol 3.4 的
   版本上限是 33，故 v34/v35 只按 3.12.1 官方源码逐字段对照，未做二进制级
   交叉验证；真机 MLS 策略与 constraints 仍不在支持范围内。
3. 只处理 POLICY_KERN、非 MLS（Android 的 sepolicy 即如此）。MLS、class constraints、
   xperms、role/range transitions 的内容、ocontext 的 port/node/ibpkey/ibendport
   具体字段、genfs 之外的默认类型等，解析出来只作统计/标注，不进入 UKP 语义。
4. 遇到无法确证的字段（例如高版本 class_datum 的 default_* 字段）会读入但标注，
   不对真机策略的这些语义做承诺。
"""
import struct

POLICYDB_MAGIC     = 0xF97CFF8C
POLICYDB_MOD_MAGIC = 0xF97CFF8D
POLICYDB_STRING    = b'SE Linux'   # 官方 policydb.h: "SE Linux" (8 字节, 不含 NUL)
POLICYDB_CONFIG_MLS = 1
REJECT_UNKNOWN      = 2
ALLOW_UNKNOWN       = 4

SYM_COMMONS, SYM_CLASSES, SYM_ROLES, SYM_TYPES, \
    SYM_USERS, SYM_BOOLS, SYM_LEVELS, SYM_CATS = range(8)
SYM_NAMES = ['commons', 'classes', 'roles', 'types', 'users', 'bools', 'levels', 'cats']
SYM_NUM = 8

OCON_NAMES = ['isid', 'fs', 'port', 'netif', 'node', 'fsuse', 'node6',
              'ibpkey', 'ibendport']
OCON_NUM = len(OCON_NAMES)

# 内核 security/selinux/include/security.h 的权威版本宏表 (检索 2026-12-18)
VERSION_NAMES = {
    15: 'BASE', 16: 'BOOL', 17: 'IPV6', 18: 'NLCLASS',
    19: 'VALIDATETRANS/MLS', 20: 'AVTAB', 21: 'RANGETRANS',
    22: 'POLCAP', 23: 'PERMISSIVE', 24: 'BOUNDARY',
    25: 'FILENAME_TRANS', 26: 'ROLETRANS', 27: 'NEW_OBJECT_DEFAULTS',
    28: 'DEFAULT_TYPE', 29: 'CONSTRAINT_NAMES', 30: 'XPERMS_IOCTL',
    31: 'INFINIBAND', 32: 'GLBLUB', 33: 'COMP_FTRANS', 34: 'COND_XPERMS',
    35: 'NEVERAUDIT',
}
POLICYDB_VERSION_BASE            = 15
POLICYDB_VERSION_MLS             = 19
POLICYDB_VERSION_AVTAB           = 20
POLICYDB_VERSION_RANGETRANS      = 21
POLICYDB_VERSION_POLCAP          = 22
POLICYDB_VERSION_PERMISSIVE      = 23
POLICYDB_VERSION_BOUNDARY        = 24
POLICYDB_VERSION_FILENAME_TRANS  = 25
POLICYDB_VERSION_NEW_OBJECT_DEFAULTS = 27
POLICYDB_VERSION_DEFAULT_TYPE    = 28
POLICYDB_VERSION_XPERMS_IOCTL    = 30
POLICYDB_VERSION_INFINIBAND      = 31
POLICYDB_VERSION_COMP_FTRANS     = 33
POLICYDB_VERSION_COND_XPERMS     = 34
POLICYDB_VERSION_NEVERAUDIT     = 35
POLICYDB_VERSION_MAX            = POLICYDB_VERSION_NEVERAUDIT  # libsepol 3.12.1 官方上限 (neveraudit domains)
TYPEDATUM_PROPERTY_PRIMARY       = 0x0001
TYPEDATUM_PROPERTY_ATTRIBUTE     = 0x0002

def ocon_num_for_vers(vers):
    """libsepol/kernel policydb_compat[] 的 ocon_num 列 (经 3.4/3.12.1 源码核对):
    <=30 (XPERMS_IOCTL): OCON_NODE6+1 = 7 (无 ibpkey/ibendport)
    >=31 (INFINIBAND):   OCON_IBENDPORT+1 = 9
    真机一律以头部读到的 ocon_num 为准, 不符时在 unsupported 里标注。"""
    return 9 if vers >= POLICYDB_VERSION_INFINIBAND else 7

AVTAB_ALLOWED       = 0x0001
AVTAB_AUDITALLOW    = 0x0002
AVTAB_AUDITDENY     = 0x0004
AVTAB_AV            = AVTAB_ALLOWED | AVTAB_AUDITALLOW | AVTAB_AUDITDENY
AVTAB_TRANSITION    = 0x0010
AVTAB_MEMBER        = 0x0020
AVTAB_CHANGE        = 0x0040
AVTAB_TYPE          = AVTAB_TRANSITION | AVTAB_MEMBER | AVTAB_CHANGE
AVTAB_XPERMS_ALLOWED    = 0x0100
AVTAB_XPERMS_AUDITALLOW = 0x0200
AVTAB_XPERMS_DONTAUDIT  = 0x0400
AVTAB_XPERMS        = AVTAB_XPERMS_ALLOWED | AVTAB_XPERMS_AUDITALLOW | AVTAB_XPERMS_DONTAUDIT
AVTAB_ENABLED       = 0x8000
AVTAB_SPEC_MASK     = AVTAB_AV | AVTAB_TYPE | AVTAB_XPERMS | AVTAB_ENABLED

# libsepol/include/sepol/policydb/avtab.h: struct avtab_extended_perms
AVTAB_XPERMS_IOCTLFUNCTION = 0x01
AVTAB_XPERMS_IOCTLDRIVER   = 0x02
AVTAB_XPERMS_NLMSG         = 0x03
EXTENDED_PERMS_LEN         = 8        # uint32_t p[8] = 256 位
XPERM_KIND = {AVTAB_XPERMS_ALLOWED: 'allowxperm',
              AVTAB_XPERMS_AUDITALLOW: 'auditallowxperm',
              AVTAB_XPERMS_DONTAUDIT: 'dontauditxperm'}

SPEC_NAMES = {AVTAB_ALLOWED:'allow', AVTAB_AUDITALLOW:'auditallow',
              AVTAB_AUDITDENY:'dontaudit', AVTAB_TRANSITION:'type_transition',
              AVTAB_MEMBER:'type_member', AVTAB_CHANGE:'type_change'}

class PolDBError(Exception):
    pass

# ---------------------------------------------------------------- 读取
class Reader:
    def __init__(self, data):
        self.d = data; self.o = 0
    def take(self, n):
        if self.o + n > len(self.d):
            raise PolDBError('truncated at byte %d (need %d, have %d)' %
                             (self.o, n, len(self.d)))
        b = self.d[self.o:self.o+n]; self.o += n; return b
    def u8(self):  return self.take(1)[0]
    def u16(self): return struct.unpack('<H', self.take(2))[0]
    def u32(self): return struct.unpack('<I', self.take(4))[0]
    def u64(self): return struct.unpack('<Q', self.take(8))[0]
    def u32s(self, n): return list(struct.unpack('<%dI' % n, self.take(4*n)))
    def u16s(self, n): return list(struct.unpack('<%dH' % n, self.take(2*n)))

def ebitmap_read(r):
    """libsepol ebitmap_read: u32[3] {mapsize, highbit, count}, count*(startbit, map)."""
    mapsize, highbit, count = r.u32s(3)
    if mapsize != 64: raise PolDBError('ebitmap mapsize %d != 64' % mapsize)
    bits = set()
    for _ in range(count):
        startbit = r.u32(); m = r.u64()
        for i in range(64):
            if m & (1 << i): bits.add(startbit + i)
    return dict(highbit=highbit, count=count, bits=bits)

def context_read(r, vers=0):
    """context_read_and_validate 的 kernel policy 形式: u32[3] + MLS range。
    官方 (3.4/3.12.1) 对 POLICY_KERN 且 policyvers>=MLS(19) 无条件读写
    mls_range_helper, 即使 config 非 MLS —— 这是与真机二进制对齐的关键。"""
    user, role, typ = r.u32s(3)
    rng = mls_read_range(r) if vers >= POLICYDB_VERSION_MLS else None
    return dict(user=user, role=role, type=typ, mls_range=rng)

def _str(r, ln):
    if ln > 1 << 20: raise PolDBError('key too long')
    return r.take(ln).decode('utf-8', 'replace')

def perm_read(r):
    ln, value = r.u32s(2)
    return dict(name=_str(r, ln), value=value)

def mls_read_level(r):
    """libsepol mls_read_level: u32 sens + ebitmap cat (kernel policy 无条件读)。"""
    sens = r.u32(); cat = ebitmap_read(r)
    return dict(sens=sens, cat=cat)

def mls_read_range(r):
    """libsepol mls_read_range_helper: u32 items(1|2) + items 个 u32 sens + 1~2 个 ebitmap。"""
    items = r.u32()
    if items > 2: raise PolDBError('mls range items %d > 2' % items)
    sens = r.u32s(items)
    lo = ebitmap_read(r)
    hi = ebitmap_read(r) if items > 1 else lo
    return dict(items=items, sens=sens, lo=lo, hi=hi)

def symtab_read(r, sym, vers, mls):
    """返回 (nprim, entries)。字段顺序严格照 libsepol 3.12.1 的 kernel policy
    (POLICY_KERN) 分支：common_read/class_read/role_read/type_read/user_read/
    cond_read_bool/sens_read/cat_read。注意与 module policy 分支不同。"""
    if mls: raise PolDBError('MLS policy 不支持（Android 的 sepolicy 为非 MLS）')
    nprim, nel = r.u32s(2)
    entries = []
    for _ in range(nel):
        if sym == SYM_COMMONS:
            b = r.u32s(4); name = _str(r, b[0])
            entries.append(dict(name=name, value=b[1], nprim=b[2],
                                perms=[perm_read(r) for _ in range(b[3])]))
        elif sym == SYM_CLASSES:
            b = r.u32s(6); name = _str(r, b[0]); comkey = _str(r, b[1])
            perms = [perm_read(r) for _ in range(b[4])]
            if b[5]:
                raise PolDBError('class %s: %d constraints 不支持' % (name, b[5]))
            nv = r.u32()                    # validatetrans 规则数 (POLICY_KERN 无条件读)
            if nv: raise PolDBError('class %s: %d validatetrans 不支持' % (name, nv))
            # 官方 3.12.1 对 POLICY_KERN 无条件读 4 个 default_*; 本工程保留版本门槛
            # (>=27/28), 对 v30+ 官方策略等价
            defaults = None
            if vers >= POLICYDB_VERSION_NEW_OBJECT_DEFAULTS:
                du, dr, dga = r.u32s(3)
                dt = r.u32() if vers >= POLICYDB_VERSION_DEFAULT_TYPE else 0
                defaults = dict(user=du, role=dr, range=dga, type=dt)
            entries.append(dict(name=name, comkey=comkey, value=b[2],
                                nprim=b[3], perms=perms, ncons=b[5], defaults=defaults))
        elif sym == SYM_ROLES:
            b = r.u32s(3); name = _str(r, b[0])
            dominates = ebitmap_read(r)
            types = ebitmap_read(r)         # POLICY_KERN: role->types.types (第二个 ebitmap)
            entries.append(dict(name=name, value=b[1], bounds=b[2],
                                dominates=dominates, types=types))
        elif sym == SYM_TYPES:
            # POLICY_KERN 的 type_read 读 4 个 u32, 无 flags / 无 ebitmap
            b = r.u32s(4); name = _str(r, b[0])
            entries.append(dict(name=name, value=b[1], properties=b[2], bounds=b[3]))
        elif sym == SYM_USERS:
            b = r.u32s(3); name = _str(r, b[0])
            roles = ebitmap_read(r)
            rng = mls_read_range(r)         # POLICY_KERN 无条件读 (即使 config 非 MLS)
            dflt = mls_read_level(r)
            entries.append(dict(name=name, value=b[1], bounds=b[2], roles=roles,
                                mls_range=rng, mls_dfltlevel=dflt))
        elif sym == SYM_BOOLS:
            # cond_read_bool: 3 个 u32 = value / state / len, 然后字符串
            b = r.u32s(3); name = _str(r, b[2])
            entries.append(dict(name=name, value=b[0], state=b[1]))
        elif sym == SYM_LEVELS:
            b = r.u32s(2); name = _str(r, b[0])
            lev = mls_read_level(r)
            entries.append(dict(name=name, isalias=b[1], level=lev))
        elif sym == SYM_CATS:
            b = r.u32s(3); name = _str(r, b[0])
            entries.append(dict(name=name, value=b[1], isalias=b[2]))
    return nprim, entries

def avtab_read(r, vers, conditional=False):
    """avtab_read: u32 nel, 然后 nel 个 item。
    item = u16[4] {source_type,target_type,target_class,specified} + datum。
    conditional=True 对应内核 avtab_read_item(..., true)（cond_read_av_list 调用）：
    vers < POLICYDB_VERSION_COND_XPERMS(34) 时条件策略不允许 AVTAB_XPERMS。"""
    nel = r.u32()
    items = []
    for i in range(nel):
        src, tgt, cls, spec = r.u16s(4)
        if spec & ~AVTAB_SPEC_MASK:
            raise PolDBError('avtab item %d 未知 specifier 0x%x' % (i, spec))
        it = dict(src=src, tgt=tgt, cls=cls, specified=spec,
                  kind=spec & ~AVTAB_ENABLED)
        if (spec & ~AVTAB_ENABLED) & AVTAB_XPERMS:
            if vers < POLICYDB_VERSION_XPERMS_IOCTL:
                raise PolDBError('policyvers %d 不支持 AVTAB_XPERMS' % vers)
            if conditional and vers < POLICYDB_VERSION_COND_XPERMS:
                raise PolDBError('policyvers %d 不支持条件策略里的 AVTAB_XPERMS (需 >=34 COND_XPERMS)' % vers)
            # libsepol avtab_read_item: u8 specified + u8 driver + u32[8] perms
            it['xperms'] = dict(specified=r.u8(), driver=r.u8(),
                                perms=r.u32s(EXTENDED_PERMS_LEN))
        else:
            it['datum'] = r.u32()
        items.append(it)
    return nel, items

def cond_read_list(r, vers):
    """cond_read_list: u32 len, len 个 cond_node。
    node = u32 cur_state + u32 expr_len + expr_len*(u32 type,u32 bool)
           + true_list / false_list 各自的 avtab 子集 (u32 nel + items)。"""
    n = r.u32(); nodes = []
    for _ in range(n):
        state = r.u32(); expr_len = r.u32()
        expr = [tuple(r.u32s(2)) for _ in range(expr_len)]
        _, tlist = avtab_read(r, vers, conditional=True)
        _, flist = avtab_read(r, vers, conditional=True)
        nodes.append(dict(state=state, expr=expr, true_list=tlist, false_list=flist))
    return n, nodes

def role_trans_read(r):
    n = r.u32(); return n, [tuple(r.u32s(3)) for _ in range(n)]

def role_allow_read(r):
    n = r.u32(); return n, [tuple(r.u32s(2)) for _ in range(n)]

def filename_trans_read(r, vers):
    """filename_trans: u32 nel。
    vers < 33 (compat): 每条 u32 len + name + u32[4]{stype,ttype,tclass,otype}
    vers >= 33 (compact): 每条 u32 len + name + u32[3]{ttype,tclass,ndatum}
                          + ndatum*(ebitmap stypes, u32 otype)
    依据 libsepol policydb.c 补丁 diff 与内核 POLICYDB_VERSION_COMP_FTRANS 实现。"""
    n = r.u32(); items = []
    for _ in range(n):
        ln = r.u32(); name = _str(r, ln)
        if vers >= POLICYDB_VERSION_COMP_FTRANS:
            ttype, tclass, ndatum = r.u32s(3)
            datums = []
            for _ in range(ndatum):
                stypes = ebitmap_read(r); otype = r.u32()
                datums.append((stypes, otype))
            items.append(dict(name=name, ttype=ttype, tclass=tclass, datums=datums))
        else:
            b = r.u32s(4)
            items.append(dict(name=name, stype=b[0], ttype=b[1], tclass=b[2], otype=b[3]))
    return n, items

def ocontext_read(r, ocon_num, vers=0):
    """内核 ocontext_read: ocon_num 组 (u32 nel + nel 项)。
    各 case 的 buf 数量与 context 个数依据 2010 commit 692a8a2 的 diff。"""
    groups = []
    for i in range(ocon_num):
        n = r.u32(); items = []
        for _ in range(n):
            c = dict(ocon=OCON_NAMES[i] if i < OCON_NUM else 'ocon%d' % i)
            if i == 0:                                     # OCON_ISID
                c['sid'] = r.u32(); c['contexts'] = [context_read(r, vers)]
            elif i in (1, 3):                              # OCON_FS / OCON_NETIF
                c['name'] = _str(r, r.u32())
                c['contexts'] = [context_read(r, vers), context_read(r, vers)]
            elif i == 2:                                   # OCON_PORT
                c['protocol'], c['low_port'], c['high_port'] = r.u32s(3)
                c['contexts'] = [context_read(r, vers)]
            elif i == 4:                                   # OCON_NODE
                c['addr'], c['mask'] = r.u32s(2); c['contexts'] = [context_read(r, vers)]
            elif i == 5:                                   # OCON_FSUSE
                c['behavior'] = r.u32(); c['name'] = _str(r, r.u32())
                c['contexts'] = [context_read(r, vers)]
            elif i == 6:                                   # OCON_NODE6
                b = r.u32s(8); c['addr6'] = b[:4]; c['mask6'] = b[4:]
                c['contexts'] = [context_read(r, vers)]
            elif i == 7:                                   # OCON_IBPKEY
                # 内核: subnet_prefix(u64) + low_pkey + high_pkey = 4 个 u32
                b = r.u32s(4); c['subnet_prefix'] = b[:2]
                c['low_pkey'], c['high_pkey'] = b[2], b[3]
                c['contexts'] = [context_read(r, vers)]
            elif i == 8:                                   # OCON_IBENDPORT
                b = r.u32s(2); c['dev_name'] = _str(r, b[0]); c['port'] = b[1]
                c['contexts'] = [context_read(r, vers)]
            else:
                raise PolDBError('未知 ocontext 类型 %d（ocon_num=%d）' % (i, ocon_num))
            items.append(c)
        groups.append(items)
    return groups

def genfs_read(r, vers=0):
    """内核 genfs_read: u32 nel + 每项 (len+fstype, u32 nel2 + nel2 项)。
    每项: len+name, u32 sclass, context。"""
    n = r.u32(); out = []
    for _ in range(n):
        fstype = _str(r, r.u32())
        n2 = r.u32(); paths = []
        for _ in range(n2):
            name = _str(r, r.u32()); sclass = r.u32()
            paths.append(dict(name=name, sclass=sclass, context=context_read(r, vers)))
        out.append(dict(fstype=fstype, paths=paths))
    return n, out

def range_trans_read(r, mls=False):
    """range_trans 的 u32 nel（内核在 policyvers>=MLS 时无条件读）。
    非零且非 MLS 时无法确证条目格式，明确报错。"""
    n = r.u32()
    if n and not mls:
        raise PolDBError('非 MLS 策略出现 %d 条 range_trans，格式未确证' % n)
    return n

def type_attr_map_read(r, nprim, vers):
    """内核 policydb_read 尾部: p->p_types.nprim 个 ebitmap（policyvers>=AVTAB）。"""
    maps = []
    for _ in range(nprim):
        maps.append(ebitmap_read(r) if vers >= POLICYDB_VERSION_AVTAB else dict(bits=set()))
    return maps

class PolicyDB:
    """解析结果容器。head 严格可信；body 为逐段尽力解析。"""
    def __init__(self, data, body=True):
        self.data = data
        self.unsupported = []
        self.body = False
        self.nprim = {}; self.syms = {}
        self.te_nel = 0; self.te_rules = []; self.xperm_rules = []; self.cond_xperm_rules = []
        self.cond_len = 0; self.conds = []
        self.role_trans_n = 0; self.role_allow_n = 0
        self.filename_trans_n = 0; self.filename_trans = []
        self.ocontexts = []; self.genfs_n = 0; self.genfs = []
        self.range_trans_n = 0; self.type_attr_map = []
        self.consumed = 0
        r = Reader(data)
        magic = r.u32(); slen = r.u32(); s = r.take(slen) if slen < (1<<20) else b''
        if magic != POLICYDB_MAGIC:
            hint = ' (这是 module policy, 本工具只处理 kernel policy)' if magic == POLICYDB_MOD_MAGIC else ''
            raise PolDBError('bad magic 0x%08x%s' % (magic, hint))
        if s != POLICYDB_STRING:
            raise PolDBError('bad POLICYDB_STRING %r' % s)
        vers, config, sym_num, ocon_num = r.u32s(4)
        self.magic, self.string, self.policyvers = magic, s, vers
        self.above_max = vers > POLICYDB_VERSION_MAX
        if self.above_max:
            self.unsupported.append('policyvers=%d > 官方 POLICYDB_VERSION_MAX=%d (下游扩展/未来版本, '
                                    '按 v%d 字段表尽力解析, 不虚构新格式)' %
                                    (vers, POLICYDB_VERSION_MAX, POLICYDB_VERSION_MAX))
        self.config, self.sym_num, self.ocon_num = config, sym_num, ocon_num
        self.mls = bool(config & POLICYDB_CONFIG_MLS)
        self.reject_unknown = bool(config & REJECT_UNKNOWN)
        self.allow_unknown = bool(config & ALLOW_UNKNOWN)
        self.policycaps = ebitmap_read(r) if vers >= POLICYDB_VERSION_POLCAP else dict(bits=set())
        self.permissive_map = ebitmap_read(r) if vers >= POLICYDB_VERSION_PERMISSIVE else dict(bits=set())
        # libsepol 3.12.1 / POLICYDB_VERSION_NEVERAUDIT: permissive_map 之后追加 ebitmap
        # (仅 kernel policy + SEPOL_TARGET_SELINUX; 见 policydb_read / write.c 1940)
        self.neveraudit_map = (ebitmap_read(r) if vers >= POLICYDB_VERSION_NEVERAUDIT
                               else dict(bits=set()))
        self.head_end = r.o
        if not body: return
        if self.mls:
            raise PolDBError('MLS policy 不支持（Android 的 sepolicy 为非 MLS）')
        if sym_num != SYM_NUM:
            raise PolDBError('sym_num %d != %d' % (sym_num, SYM_NUM))
        self.ocon_num_expected = ocon_num_for_vers(vers)
        if ocon_num != self.ocon_num_expected:
            self.unsupported.append('ocon_num=%d 与官方 compat 表 v%d 期望 %d 不符' %
                                    (ocon_num, vers, self.ocon_num_expected))
        for sym in range(SYM_NUM):
            self.nprim[SYM_NAMES[sym]], self.syms[SYM_NAMES[sym]] = symtab_read(r, sym, vers, self.mls)
        self.te_nel, self.te_rules = avtab_read(r, vers)
        self.xperm_rules = [it for it in self.te_rules if 'xperms' in it]
        if self.xperm_rules:
            self.unsupported.append('avtab_xperms=%d (已按官方 datum 解析并还原为 allowxperm)' % len(self.xperm_rules))
        self.cond_len, self.conds = cond_read_list(r, vers)
        self.cond_xperm_rules = [it for c in self.conds
                                 for it in c['true_list'] + c['false_list'] if 'xperms' in it]
        if self.cond_xperm_rules:
            self.unsupported.append('cond_avtab_xperms=%d (COND_XPERMS, 已还原为条件 allowxperm)' % len(self.cond_xperm_rules))
        self.role_trans_n, _ = role_trans_read(r)
        self.role_allow_n, _ = role_allow_read(r)
        if vers >= POLICYDB_VERSION_FILENAME_TRANS:
            self.filename_trans_n, self.filename_trans = filename_trans_read(r, vers)
            if self.filename_trans_n:
                self.unsupported.append('filename_trans=%d (已按偏移解析, 由导入器还原为 typetransition)' % self.filename_trans_n)
        self.ocontexts = ocontext_read(r, ocon_num, vers)
        self.genfs_n, self.genfs = genfs_read(r, vers)
        if vers >= POLICYDB_VERSION_MLS:
            self.range_trans_n = range_trans_read(r, self.mls)
        nprim_types = self.nprim.get('types', 0)
        self.type_attr_map = type_attr_map_read(r, nprim_types, vers)
        self.body = True
        self.consumed = r.o
        if self.role_trans_n: self.unsupported.append('role_trans=%d' % self.role_trans_n)
        if self.role_allow_n: self.unsupported.append('role_allow=%d' % self.role_allow_n)
        for nm, g in zip(OCON_NAMES, self.ocontexts):
            if g and nm in ('port', 'node', 'node6', 'ibpkey', 'ibendport'):
                self.unsupported.append('ocontext[%s]=%d (解析但不导入)' % (nm, len(g)))

    def filename_trans_rules(self):
        """展开内核 filename_trans 表成 (stype, ttype, tclass, name, otype) 列表。
        内核 services.c filename_compute_type 的 key = (ttype, tclass, name),
        datum->stypes ebitmap 位 i 对应源类型 stype=i+1 (ebitmap_get_bit(stype-1))。
        compat 格式 (<33) 每条直接给出 stype；紧凑格式 (>=33) 每条可含多个 datum。"""
        out = []
        for it in self.filename_trans:
            if 'datums' in it:
                for stypes, otype in it['datums']:
                    for bit in sorted(stypes['bits']):
                        out.append((bit + 1, it['ttype'], it['tclass'], it['name'], otype))
            else:
                out.append((it['stype'], it['ttype'], it['tclass'], it['name'], it['otype']))
        return out
    def path_labels(self):
        """从 ocontext/genfs 提取 (路径模式, 类型值, 来源)。"""
        out = []
        for g in self.ocontexts:
            for c in g:
                if c['ocon'] in ('fs', 'netif', 'fsuse') and c['contexts']:
                    out.append((c['name'], c['contexts'][0]['type'], 'ocon:'+c['ocon']))
                elif c['ocon'] == 'isid' and c['contexts']:
                    out.append(('sid:%d' % c['sid'], c['contexts'][0]['type'], 'ocon:isid'))
        for g in self.genfs:
            for p in g['paths']:
                out.append((('/'+g['fstype']+p['name']).replace('//', '/'),
                            p['context']['type'], 'genfs:'+g['fstype']))
        return out

    def attr_members(self):
        """type_attr_map -> {attr_value: [type_value,...]}。
        ebitmap 位 i 表示 type (i+1) 属于该属性（内核 type_attr_map 以 type value-1
        为下标，位为 attribute value-1；这里做转置）。"""
        attrs = {t['value'] for t in self.syms['types']
                 if t.get('properties', 0) & TYPEDATUM_PROPERTY_ATTRIBUTE}
        out = {a: [] for a in attrs}
        for idx, e in enumerate(self.type_attr_map):
            tv = idx + 1
            for bit in e['bits']:
                av = bit + 1
                if av in out: out[av].append(tv)
        return out

    def summary(self):
        d = [('magic', '0x%08x' % self.magic), ('string', self.string.decode()),
             ('policyvers', '%d (%s)' % (self.policyvers, VERSION_NAMES.get(self.policyvers, '?'))),
             ('POLICYDB_VERSION_MAX', str(POLICYDB_VERSION_MAX)),
             ('config', '0x%x%s' % (self.config, ' MLS' if self.mls else ' non-MLS')),
             ('sym_num/ocon_num', '%d/%d' % (self.sym_num, self.ocon_num)),
             ('policycaps', ','.join(str(x) for x in sorted(self.policycaps['bits'])) or '(none)'),
             ('permissive_map', ','.join(str(x) for x in sorted(self.permissive_map['bits'])) or '(none)'),
             ('neveraudit_map', ','.join(str(x) for x in sorted(self.neveraudit_map['bits'])) or '(none)')]
        if self.body or self.nprim:
            for k in SYM_NAMES:
                if k in self.nprim: d.append(('nprim.'+k, self.nprim[k]))
            d.append(('te_avtab rules', self.te_nel))
            if self.xperm_rules: d.append(('avtab xperm rules', len(self.xperm_rules)))
            if self.cond_xperm_rules: d.append(('conditional xperm rules', len(self.cond_xperm_rules)))
            d.append(('conditional nodes', self.cond_len))
        return d

# ---------------------------------------------------------------- 编码（夹具用）
class Writer:
    def __init__(self): self.b = bytearray()
    def u32(self, v): self.b += struct.pack('<I', v & 0xFFFFFFFF)
    def u32s(self, vs): [self.u32(v) for v in vs]
    def u8(self, v): self.b += struct.pack('<B', v & 0xFF)
    def u16(self, v): self.b += struct.pack('<H', v & 0xFFFF)
    def u16s(self, vs): [self.u16(v) for v in vs]
    def u64(self, v): self.b += struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)
    def s(self, t):
        b = t.encode() if isinstance(t, str) else t
        self.u32(len(b)); self.b += b
    def raw(self, b): self.b += b

def ebitmap_write(w, bits=frozenset()):
    bits = set(bits)
    if not bits: w.u32s([64, 0, 0]); return
    hi = (max(bits) // 64 + 1) * 64
    nodes = []
    for start in range(0, hi, 64):
        m = 0
        for b in bits:
            if start <= b < start + 64: m |= 1 << (b - start)
        if m: nodes.append((start, m))
    w.u32s([64, hi, len(nodes)])
    for start, m in nodes: w.u32(start); w.u64(m)

def str_write(w, s):
    b = s.encode() if isinstance(s, str) else s
    w.u32(len(b)); w.b += b

def perm_write(w, name, value):
    w.u32s([len(name.encode()), value]); w.raw(name.encode())

def context_write(w, user=1, role=1, typ=1, vers=30):
    w.u32s([user, role, typ])
    # 官方 context_write/policydb_read: POLICY_KERN 且 vers>=MLS(19) 无条件写
    # mls_write_range_helper (items=1, sens=0, 空 cat ebitmap), 即使 config 非 MLS
    if vers >= POLICYDB_VERSION_MLS:
        w.u32(1); w.u32(0); ebitmap_write(w)

def avtab_item_write(w, it):
    w.u16s([it['src'], it['tgt'], it['cls'], it['specified']])
    if 'xperms' in it:
        x = it['xperms']; w.u8(x['specified']); w.u8(x['driver'])
        w.u32s(x['perms'])
    else: w.u32(it['datum'])
def avtab_write(w, items):
    w.u32(len(items)); [avtab_item_write(w, it) for it in items]

def build_fixture(vers=30):
    """按 policydb 官方字段顺序编码一个**带真实内容**的 kernel policy 夹具。
    vers 支持 30/31/32/33/34/35（30~33 对应本工程 12 代画像, 34/35 为官方新增）：
      * >= NEW_OBJECT_DEFAULTS(27): class datum 追加 u32[3] object defaults
      * >= DEFAULT_TYPE(28):        再追加 u32[1] default_type
      * >= COMP_FTRANS(33):        filename_trans 用紧凑格式
      * >= COND_XPERMS(34):        条件策略里的 AVTAB_XPERMS
      * >= NEVERAUDIT(35):         permissive_map 后追加 neveraudit_map ebitmap
      * ocon_num 按内核 policydb_compat[] 的版本列 (30→8, >=31→9)
    覆盖 ocontext 各 case、genfs、filename_trans、type_attr_map，用于验证解析器
    能走到 policydb_read 的最后一段。"""
    w = Writer()
    onum = ocon_num_for_vers(vers)
    w.u32(POLICYDB_MAGIC); w.u32(len(POLICYDB_STRING)); w.raw(POLICYDB_STRING)
    w.u32s([vers, 0, SYM_NUM, onum])
    ebitmap_write(w, frozenset({0, 1}))       # policycaps
    ebitmap_write(w, frozenset())             # permissive_map
    # v35 NEVERAUDIT: kernel policy 在 permissive_map 后多一个 neveraudit_map ebitmap
    if vers >= POLICYDB_VERSION_NEVERAUDIT:
        ebitmap_write(w, frozenset({3}))      # neveraudit domains (type id 3 = domain)

    # --- 符号表 ---
    w.u32s([0, 0])                            # commons
    w.u32s([2, 2])                            # classes
    def class_write(name, value, nprim, perms, du=1, dr=2, dra=0, dt=1):
        w.u32s([len(name.encode()), 0, value, nprim, len(perms), 0]); w.raw(name.encode())
        for pn, pv in perms: perm_write(w, pn, pv)
        w.u32(0)                              # validatetrans 规则数 (POLICY_KERN 无条件写)
        if vers >= POLICYDB_VERSION_NEW_OBJECT_DEFAULTS:
            w.u32s([du, dr, dra])
            if vers >= POLICYDB_VERSION_DEFAULT_TYPE: w.u32(dt)
    class_write('file', 1, 3, [('open',1),('read',2),('write',3)], du=1, dr=2, dra=0, dt=1)
    class_write('dir', 2, 1, [('search',1)], du=1, dr=2, dra=0, dt=2)
    # role_write: u32[3] + name + dominates ebitmap + (kernel) types.types ebitmap
    w.u32s([1, 1]); w.u32s([8, 1, 0]); w.raw(b'object_r'); ebitmap_write(w); ebitmap_write(w)
    w.u32s([4, 4])                            # types (properties: PRIMARY=1, ATTRIBUTE=2)
    for name, val, prop in [('untrusted_app',1,TYPEDATUM_PROPERTY_PRIMARY),
                            ('app_data_file',2,TYPEDATUM_PROPERTY_PRIMARY),
                            ('domain',3,TYPEDATUM_PROPERTY_ATTRIBUTE),
                            ('system_data_file',4,TYPEDATUM_PROPERTY_PRIMARY)]:
        # type_write (POLICY_KERN): u32[4] {len, value, properties, bounds} + name
        w.u32s([len(name.encode()), val, prop, 0]); w.raw(name.encode())
    # user_write (POLICY_KERN): u32[3] + name + roles ebitmap + mls range + mls level
    # roles ebitmap 位 i 对应 role value=i+1; 本夹具只有 object_r(value=1) -> 位 0
    w.u32s([1, 1]); w.u32s([1, 1, 0]); w.raw(b'u'); ebitmap_write(w, frozenset({0}))
    w.u32(1); w.u32(0); ebitmap_write(w)     # mls_write_range_helper (items=1)
    w.u32(0); ebitmap_write(w)               # mls_write_level (sens + cat)
    # cond_write_bool: u32[3] {value, state, len} + name
    w.u32s([1, 1]); w.u32s([1, 0, 8]); w.raw(b'uk_debug')
    w.u32s([0, 0]); w.u32s([0, 0])            # levels / cats

    # --- te_avtab: 4 条 allow ---
    def allow(src, tgt, cls, mask):
        return dict(src=src, tgt=tgt, cls=cls, specified=AVTAB_ALLOWED, datum=mask)
    # 注意: 官方 policydb_read 后 validate_avtab_key() 会拒绝引用 attribute
    # (type_val_to_name 的 gap) 的 avtab key; 二进制 avtab 的 key 必须是 primary
    # 类型, 属性只存在于 type_attr_map 中由内核展开。故这里不用 domain(3)。
    rules = [allow(1, 2, 1, 0b111), allow(1, 4, 1, 0b001),
             allow(1, 4, 2, 0b1),  allow(2, 4, 1, 0b010)]
    # 一条 allowxperm: untrusted_app -> app_data_file:file ioctl 0x8910/0x8911
    xrule = dict(src=1, tgt=2, cls=1, specified=AVTAB_XPERMS_ALLOWED,
                 xperms=dict(specified=AVTAB_XPERMS_IOCTLFUNCTION, driver=0x89,
                             perms=[0x00030000, 0, 0, 0, 0, 0, 0, 0]))  # p[0] 位 16,17 -> 0x10,0x11
    rules.append(xrule)
    if vers >= POLICYDB_VERSION_COND_XPERMS:
        # AVTAB_XPERMS_IOCTLDRIVER: 位图位 i 表示整个 driver i (官方 services_compute_xperms_decision)
        rules.append(dict(src=1, tgt=2, cls=1, specified=AVTAB_XPERMS_ALLOWED,
                          xperms=dict(specified=AVTAB_XPERMS_IOCTLDRIVER, driver=0,
                                      perms=[0, 0, 0, 0, 0x800, 0, 0, 0])))  # 位 139 = driver 0x8b
    avtab_write(w, rules)
    # --- 条件: if uk_debug: allow untrusted_app system_data_file:file write ---
    w.u32(1); w.u32(0); w.u32(1); w.u32s([1, 1])
    cond_true = [allow(1, 4, 1, 0b100)]
    if vers >= POLICYDB_VERSION_COND_XPERMS:
        cond_true.append(dict(src=1, tgt=2, cls=1, specified=AVTAB_XPERMS_ALLOWED,
                              xperms=dict(specified=AVTAB_XPERMS_IOCTLFUNCTION, driver=0x8a,
                                          perms=[0x000c0000, 0, 0, 0, 0, 0, 0, 0])))  # 0x8a12/0x8a13
    avtab_write(w, cond_true); avtab_write(w, [])
    # --- role_trans / role_allow ---
    w.u32(0); w.u32(0)
    # --- filename_trans ---
    if vers >= POLICYDB_VERSION_FILENAME_TRANS:
        w.u32(1); str_write(w, 'data')
        if vers >= POLICYDB_VERSION_COMP_FTRANS:
            # 紧凑格式: u32[3]{ttype,tclass,ndatum} + ndatum*(ebitmap stypes, u32 otype)
            w.u32s([2, 1, 1]); ebitmap_write(w, frozenset({0})); w.u32(4)  # otype=system_data_file
        else:
            w.u32s([1, 2, 1, 4])              # compat: stype, ttype, tclass, otype
    # --- ocontexts ---
    ocons = [
        [dict(t='isid', sid=1, ctx=(1,1,1))],
        [dict(t='fs', name='/data', ctxs=[(1,1,2),(1,1,4)])],
        [dict(t='port', proto=6, lo=80, hi=80, ctx=(1,1,4))],
        [dict(t='netif', name='lo', ctxs=[(1,1,4),(1,1,4)])],
        [dict(t='node', addr=0x0100007f, mask=0xffffffff, ctx=(1,1,4))],
        [dict(t='fsuse', behavior=1, name='tmpfs', ctx=(1,1,2))],
        [dict(t='node6', addr6=[0,0,0,1], mask6=[0,0,0,0xffffffff], ctx=(1,1,4))],
    ]
    if onum >= 8:
        ocons.append([dict(t='ibpkey', prefix=[0,0], lo=1, hi=2, ctx=(1,1,4))])
    if onum >= 9:
        ocons.append([dict(t='ibendport', dev='mlx4_0', port=1, ctx=(1,1,4))])
    assert len(ocons) == onum
    for items in ocons:
        w.u32(len(items))
        for c in items:
            t = c['t']
            if t == 'isid': w.u32(c['sid']); context_write(w, *c['ctx'], vers=vers)
            elif t in ('fs', 'netif'):
                str_write(w, c['name'])
                context_write(w, *c['ctxs'][0], vers=vers); context_write(w, *c['ctxs'][1], vers=vers)
            elif t == 'port': w.u32s([c['proto'], c['lo'], c['hi']]); context_write(w, *c['ctx'], vers=vers)
            elif t == 'node': w.u32s([c['addr'], c['mask']]); context_write(w, *c['ctx'], vers=vers)
            elif t == 'fsuse': w.u32(c['behavior']); str_write(w, c['name']); context_write(w, *c['ctx'], vers=vers)
            elif t == 'node6': w.u32s(c['addr6']+c['mask6']); context_write(w, *c['ctx'], vers=vers)
            elif t == 'ibpkey': w.u32s(c['prefix']+[c['lo'], c['hi']]); context_write(w, *c['ctx'], vers=vers)
            elif t == 'ibendport': w.u32s([len(c['dev'].encode()), c['port']]); w.raw(c['dev'].encode()); context_write(w, *c['ctx'], vers=vers)
    # --- genfs ---
    w.u32(1); str_write(w, 'proc'); w.u32(1)
    str_write(w, '/version'); w.u32(1); context_write(w, 1, 1, 4, vers=vers)
    # --- range_trans (policyvers >= MLS 时无条件读一个 u32) ---
    if vers >= POLICYDB_VERSION_MLS: w.u32(0)
    # --- type_attr_map: nprim(types)=4 个 ebitmap ---
    # untrusted_app(1) 与 app_data_file(2) 属于 domain(value=3, 位 2)
    for tv in range(1, 5):
        ebitmap_write(w, frozenset({2}) if tv in (1, 2) else frozenset())
    return bytes(w.b), rules
