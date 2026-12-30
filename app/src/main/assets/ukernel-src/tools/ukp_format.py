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
UKP_FLAG_RBAC = 0x20          # flags 位 5: 含 RBAC 尾段 (role/user/关联)
UKP_FLAG_REGISTRY = 0x40      # flags 位 6: 含尾段 6 登记表 (common/MLS/roletransition)
UKP_FLAG_NETCON = 0x80        # flags 位 7: 含尾段 7 portcon/nodecon (本体 phase18)
REGNAME = {1:'common',2:'classcommon',3:'sensitivity',4:'category',5:'level',6:'range',7:'roletransition',8:'roleallow',9:'constraint',10:'validatetrans'}
PCKINDNAME = {0: "exact", 1: "prefix", 2: "catchall"}
# AOSP《添加系统属性》: 设置 property 时强制执行 type
PTYPENAME = {0: None, 1: "bool", 2: "int", 3: "uint", 4: "double", 5: "string", 6: "enum"}
KINDNAME = {1: "allow", 2: "auditallow", 3: "dontaudit", 4: "neverallow", 5: "transition"}
XKINDNAME = {6: "allowxperm", 7: "auditallowxperm", 8: "dontauditxperm", 9: "neverallowxperm"}
XSPECNAME = {1: "ioctl", 2: "ioctl", 3: "nlmsg"}   # libsepol AVTAB_XPERMS_*specified

def constraint_tree_rpn(tree):
    """phase33/34: 解析 expr_tree= 括号树并展平回 RPN token 序列。

    文法: 叶子 token (无空格/括号) | (not 子) | (and|or 左 右) |
    () 空树; 深度 <=512。结构非法抛 ValueError。本函数为 Python
    正典: ukp_pack 打包期与本模块加载期 check() 共用, C
    (uk_constraint_tree_check) / Rust (constraint_tree_rpn) 同口径。
    只登记校验, 永不产生放行拒绝 (只放行铁律)。"""
    if not tree.startswith('expr_tree='):
        raise ValueError('constraint 树登记串须以 expr_tree= 开头: %r' % tree[:40])
    body = tree[len('expr_tree='):]
    if body == '()':
        return []
    toks = body.replace('(', ' ( ').replace(')', ' ) ').split()
    pos = [0]
    def parse(depth):
        if depth > 512:
            raise ValueError('constraint 树深度过大')
        if pos[0] >= len(toks):
            raise ValueError('constraint 树截断')
        t = toks[pos[0]]; pos[0] += 1
        if t == '(':
            if pos[0] >= len(toks):
                raise ValueError('constraint 树截断')
            op = toks[pos[0]]; pos[0] += 1
            if op == 'not':
                out = parse(depth + 1) + ['not']
            elif op in ('and', 'or'):
                out = parse(depth + 1) + parse(depth + 1) + [op]
            else:
                raise ValueError('constraint 树未知运算符: %s' % op)
            if pos[0] >= len(toks) or toks[pos[0]] != ')':
                raise ValueError('constraint 树括号不闭合')
            pos[0] += 1
            return out
        if t == ')' or t in ('not', 'and', 'or'):
            raise ValueError('constraint 树叶子非法: %s' % t)
        return [t]
    rpn = parse(0)
    if pos[0] != len(toks):
        raise ValueError('constraint 树尾部多余 token')
    return rpn

def constraint_tree_error(reg, tree, dslot=""):
    """phase34 (清单 6): kind 9/10 加载期树校验, 返回错误串或 None。

    c 槽空为 phase23-32 旧形兼容; 非空时树展平须与 b 槽登记串
    ' expr=' 后 token 逐个一致, d 槽须空。只拒绝畸形/漂移登记,
    不参与放行决策。C/Rust 加载器同口径。"""
    if dslot:
        return "registry constraint d 槽非空"
    if not tree:
        return None
    try:
        rpn = constraint_tree_rpn(tree)
    except ValueError as ex:
        return "registry constraint 树畸形: %s" % ex
    i = reg.find(' expr=')
    expr = reg[i + 6:] if i >= 0 else ''
    j = expr.find(' values=')
    if j >= 0:
        expr = expr[:j]
    if i < 0 or expr.split() != rpn:
        return "registry constraint 树与 RPN 不一致"
    return None

def _reg_token(x):
    return bool(x) and all(33 <= ord(ch) <= 126 and ch not in '()"' for ch in x)

def _reg_num(x, pre, hi):
    return (x.startswith(pre) and x[1:].isdigit()
            and int(x[1:]) <= hi)

def _reg_cat(x):
    if '.' in x:
        lo, _, hi = x.partition('.')
        return (_reg_num(lo, 'c', 1023) and _reg_num(hi, 'c', 1023)
                and int(lo[1:]) <= int(hi[1:]))
    return _reg_num(x, 'c', 1023)

def registry_shape_error(kind, a, b, c, d):
    """phase35 (清单 6): registry 其余 kind 加载期槽位形态校验。

    与 ukp_pack 产出形态对齐: 1 common a 名/b 权限 token 表;
    2 classcommon a/b 名; 3 sensitivity s0..s15; 4 category
    c0..c1023; 5 level a 名/b category 表 (cN 或 cN.cM);
    6 range a 名/b 可空名; 7 roletransition 四槽名;
    8 roleallow a/b 名; 9/10 a 名/b 非空登记串 (树对账另查)。
    未用槽须空。只拒绝畸形登记, 不参与放行决策 (只放行)。
    C uk_registry_shape_check / Rust registry_shape_error 同口径。"""
    name = REGNAME.get(kind)
    if name is None:
        return "registry 未知 kind=%d" % kind
    def bad(why):
        return "registry %s 形态非法: %s" % (name, why)
    if kind == 1:
        if not _reg_token(a): return bad("a 槽须为名")
        if b and not all(_reg_token(t) for t in b.split(' ')):
            return bad("b 槽须为权限 token 表")
        if c or d: return bad("c/d 槽须空")
    elif kind in (2, 8):
        if not (_reg_token(a) and _reg_token(b)): return bad("a/b 槽须为名")
        if c or d: return bad("c/d 槽须空")
    elif kind == 3:
        # phase40: b 槽可为命名 sensitivity 别名 (SystemLow 等),
        # 别名不得为 sN 正典形 (防解析歧义); level/range 登记
        # 仍只用 sN 正典形, 别名在打包期解析 (清单 6)
        if not _reg_num(a, 's', 15): return bad("a 槽须为 s0..s15")
        if b and (not _reg_token(b) or _reg_num(b, 's', 15)):
            return bad("b 槽须为空或 sensitivity 别名")
        if c or d: return bad("c/d 槽须空")
    elif kind == 4:
        if not _reg_num(a, 'c', 1023): return bad("a 槽须为 c0..c1023")
        if b and (not _reg_token(b) or _reg_num(b, 'c', 1023)):
            return bad("b 槽须为空或 category 别名")
        if c or d: return bad("c/d 槽须空")
    elif kind == 5:
        if not _reg_token(a): return bad("a 槽须为名")
        if b and not all(_reg_cat(t) for t in b.split(' ')):
            return bad("b 槽须为 category 表")
        if c or d: return bad("c/d 槽须空")
    elif kind == 6:
        if not _reg_token(a) or (b and not _reg_token(b)):
            return bad("a 槽须为名, b 槽为空或名")
        if c or d: return bad("c/d 槽须空")
    elif kind == 7:
        if not all(_reg_token(x) for x in (a, b, c, d)):
            return bad("四槽须为名")
    else:  # 9/10
        if not _reg_token(a): return bad("a 槽须为 class 名")
        if not b: return bad("b 槽登记串须非空")
        if d: return bad("d 槽须空")
    return None

def _reg_cat_ref_error(spec, categories):
    """category 引用: cN 须已声明; cN.cM 区间内逐个须已声明
    (只声明端点不算齐全)。畸形 spec 返回错误串。"""
    if not _reg_cat(spec):
        return "category 引用形态非法: %s" % spec
    if '.' in spec:
        lo, _, hi = spec.partition('.')
        nums = range(int(lo[1:]), int(hi[1:]) + 1)
    else:
        nums = [int(spec[1:])]
    for n in nums:
        if "c%d" % n not in categories:
            return "未声明 category: c%d" % n
    return None

def _reg_level_ref_error(spec, sensitivities, categories):
    """range 端点 level 引用: sens[:cat[,cat...]] (cat 为 cN 或
    cN.cM), sens/category 须已声明。畸形 spec 返回错误串。"""
    sens, colon, cats = spec.partition(':')
    if not sens or sens not in sensitivities:
        return "未声明 sensitivity: %s" % sens
    if colon:
        if not cats:
            return "level 引用形态非法: %s" % spec
        for cat in cats.split(','):
            err = _reg_cat_ref_error(cat, categories)
            if err:
                return err
    return None

def registry_ref_error(kind, a, b, c, d, classes, types, roles, commons,
                       sensitivities=(), categories=()):
    """phase36/37 (清单 6): registry 引用存在性加载期对账。

    与 ukp_pack 打包期校验同口径: classcommon 的 class/common、
    level 的 sensitivity/category 表、range 两端 level 引用
    (sens[:cat[,cat...]])、roletransition 的
    role/type 或 attribute (phase47, types 参数为
    types+attrs 命名空间)/class ('-' 合法)/role、
    roleallow 的两 role、
    constraint/validatetrans 的 class 须已声明 (common/
    sensitivity/category 声明 = registry kind 1/3/4 的 a 槽
    全集, 与记录顺序无关; cN.cM 区间逐个须声明)。其余 kind
    无引用面返回 None。只拒绝引用未声明的登记, 不参与放行
    决策 (只放行铁律)。
    C uk_registry_ref_check / Rust registry_ref_error 同口径。"""
    if kind == 2:
        if a not in classes:
            return "registry classcommon 未声明 class: %s" % a
        if b not in commons:
            return "registry classcommon 未声明 common: %s" % b
    elif kind == 7:
        if a not in roles:
            return "registry roletransition 未声明 role: %s" % a
        if b not in types:
            return "registry roletransition 未声明 type: %s" % b
        if c != '-' and c not in classes:
            return "registry roletransition 未声明 class: %s" % c
        if d not in roles:
            return "registry roletransition 未声明 role: %s" % d
    elif kind == 8:
        if a not in roles:
            return "registry roleallow 未声明 role: %s" % a
        if b not in roles:
            return "registry roleallow 未声明 role: %s" % b
    elif kind == 5:
        if a not in sensitivities:
            return "registry level 未声明 sensitivity: %s" % a
        for cat in b.split(' ') if b else ():
            err = _reg_cat_ref_error(cat, categories)
            if err:
                return "registry level %s" % err
    elif kind == 6:
        for spec in (a, b) if b else (a,):
            err = _reg_level_ref_error(spec, sensitivities, categories)
            if err:
                return "registry range %s" % err
    elif kind in (9, 10):
        if a not in classes:
            return "registry %s 未声明 class: %s" % (REGNAME[kind], a)
    return None

def _reg_cat_set(specs, sep):
    """category spec 表展开为集合; 重复/区间重叠/畸形返回
    (None, 错误串)。空表返回空集。"""
    out = set()
    if not specs:
        return out, None
    for spec in specs.split(sep):
        if not _reg_cat(spec):
            return None, "category 引用形态非法: %s" % spec
        if '.' in spec:
            lo, _, hi = spec.partition('.')
            nums = range(int(lo[1:]), int(hi[1:]) + 1)
        else:
            nums = [int(spec[1:])]
        for n in nums:
            if n in out:
                return None, "category 重复/重叠: c%d" % n
            out.add(n)
    return out, None

def _reg_level_sem(spec):
    """range 端点 -> (sens 序, category 集) 或 (None, 错误串)。"""
    sens, colon, cats = spec.partition(':')
    if not _reg_num(sens, 's', 15):
        return None, "sensitivity 形态非法: %s" % sens
    catset, err = _reg_cat_set(cats if colon else '', ',')
    if err:
        return None, err
    if colon and not cats:
        return None, "level 引用形态非法: %s" % spec
    return (int(sens[1:]), catset), None

_CEXPR_ATTRS = {'u1', 'r1', 't1', 'target', 'xtarget', 'l1l2',
                'l1h2', 'l2h1', 'h1l2', 'h1h2', 'l1h1', 'l2h2'}
_CEXPR_OPS = {'eq', 'neq', 'dom', 'domby', 'incomp'}

def _ctx_level_resolve(spec, sens_alias, cat_alias):
    """单个 level sens[:cat[,cat...]] 别名解析 -> (sens 序,
    category 集, 正典串, 错误串)。sens/category 可为正典
    sN/cN (含 cN.cM 区间) 或已声明别名 (phase40 kind 3/4
    b 槽); 未声明别名大声报错不猜测。category 重复/区间
    重叠拒绝 (与 registry level 语义同口径)。"""
    sens, colon, cats = spec.partition(':')
    if _reg_num(sens, 's', 15):
        sens_canon = sens
    elif sens in (sens_alias or {}):
        sens_canon = sens_alias[sens]
        if not _reg_num(sens_canon, 's', 15):
            return None, None, None, "sensitivity 别名目标非法: %s" % sens
    else:
        return None, None, None, "上下文 level 未声明 sensitivity/别名: %s" % sens
    if colon and not cats:
        return None, None, None, "level 引用形态非法: %s" % spec
    catset, canon_cats = set(), []
    for cat in cats.split(',') if colon else ():
        if '.' in cat:
            lo_s, _, hi_s = cat.partition('.')
            pair = []
            for x in (lo_s, hi_s):
                if _reg_num(x, 'c', 1023):
                    pair.append(x)
                elif x in (cat_alias or {}):
                    pair.append(cat_alias[x])
                else:
                    return None, None, None, \
                        "上下文 level 未声明 category/别名: %s" % x
            if not all(_reg_num(x, 'c', 1023) for x in pair) or \
                    int(pair[0][1:]) > int(pair[1][1:]):
                return None, None, None, "category 区间非法: %s" % cat
            canon = pair[0] + '.' + pair[1]
            nums = range(int(pair[0][1:]), int(pair[1][1:]) + 1)
        elif _reg_num(cat, 'c', 1023):
            canon, nums = cat, [int(cat[1:])]
        elif cat in (cat_alias or {}):
            canon = cat_alias[cat]
            if not _reg_num(canon, 'c', 1023):
                return None, None, None, "category 别名目标非法: %s" % cat
            nums = [int(canon[1:])]
        else:
            return None, None, None, \
                "上下文 level 未声明 category/别名: %s" % cat
        for n in nums:
            if n in catset:
                return None, None, None, "category 重复/重叠: c%d" % n
            catset.add(n)
        canon_cats.append(canon)
    out = sens_canon + (':' + ','.join(canon_cats) if colon else '')
    return int(sens_canon[1:]), catset, out, None

def context_level_resolve(ctx, sens_alias=None, cat_alias=None):
    """phase41 (清单 6): 上下文串命名 level 别名解析面。

    user:role:type[:level[-level]] 中 level 的 sensitivity/
    category 可用 phase40 登记的命名别名 (如
    u:r:app:SystemLow:System,Private), 解析回 sN/cN 正典形
    返回 (正典上下文串, 错误串); 无 level 段原样返回。
    range 低端须被高端支配 (sens 序 + category 子集, 与
    registry range 同口径)。别名限 ident 字符集 (含 '-' 的
    别名与 range 分隔符歧义, 不支持)。只解析登记, 不参与
    放行决策 (只放行铁律)。C uk_sectx_parse_alias / Rust
    context_level_resolve 同口径。"""
    parts = ctx.split(':')
    if len(parts) < 3:
        return None, "上下文形态非法: %s" % ctx
    for f in parts[:3]:
        if not f or not all(ch.isalnum() or ch in '_.' for ch in f):
            return None, "上下文形态非法: %s" % ctx
    if len(parts) == 3:
        return ctx, None
    level = ':'.join(parts[3:])
    if not level:
        return None, "上下文 level 为空: %s" % ctx
    sides = level.split('-')
    if len(sides) > 2 or not all(sides):
        return None, "上下文 level range 形态非法: %s" % level
    parsed = []
    for side in sides:
        sens, catset, canon, err = _ctx_level_resolve(
            side, sens_alias, cat_alias)
        if err:
            return None, err
        parsed.append((sens, catset, canon))
    if len(parsed) == 2 and (parsed[0][0] > parsed[1][0]
                             or not parsed[0][1] <= parsed[1][1]):
        return None, "上下文 level 低端未被高端支配: %s" % level
    return ':'.join(parts[:3] + ['-'.join(p[2] for p in parsed)]), None

def context_level_error(ctx):
    """加载期上下文正典校验: UKP 内上下文 level 须已是 sN/cN
    正典形 (别名在打包期解析, phase41); 别名/未知 sens/
    category 重复/range 未支配均拒绝。与 C uk_sectx_parse
    (无别名表) / Rust context_level_error 同口径。"""
    resolved, err = context_level_resolve(ctx)
    if err:
        return err
    if resolved != ctx:
        return "上下文 level 非正典形: %s" % ctx
    return None

def _reg_values_error(seg, tables):
    """phase40 (清单 6): constraint 登记串尾 values= value 表
    解析: values=t:name=value,...;r:...;u:... (段可缺省/为空?
    不可: 段出现须非空)。返回 ({ns: {name: value}}, 错误串)。
    同 ns 内名/value 均不得重复, value>=1; tables 给定时名
    须属对应命名空间。value 表由 import_sepolicy 从 policydb
    真 value 生成, 使 ebitmap 位下标与 value 对应可三方对账
    (UKP type 池序与 policydb value 无对应, attribute 不入
    池, 故登记串自带 value 表而非池序钉版)。"""
    out = {}
    if not seg:
        return None, "values 表为空"
    for part in seg.split(';'):
        ns, colon, entries = part.partition(':')
        if ns not in ('t', 'r', 'u') or not colon or not entries:
            return None, "values 段形态非法: %s" % part
        if ns in out:
            return None, "values 命名空间重复: %s" % ns
        tab = (tables or {}).get(
            {'t': 'types', 'r': 'roles', 'u': 'users'}[ns])
        m = {}
        for ent in entries.split(','):
            nm, eq, val = ent.partition('=')
            if not eq or not _reg_token(nm) or not val.isdigit() \
                    or int(val) < 1:
                return None, "values 条目形态非法: %s" % ent
            if nm in m or int(val) in m.values():
                return None, "values 名/value 重复: %s" % ent
            if tab is not None and nm not in tab:
                return None, "values 名不属命名空间: %s" % nm
            # phase42 (清单 6): values t 表序/attribute 池序
            # 钉版评估结论: 不钉版、不设池总上界。t value 为
            # 外部 policydb symtab 编号 (type/attribute 交错),
            # UKP 池分段 (types|attrs) 且可为 symtab 子集
            # (phase40 values t domain=3 / 2 名表为合法口径),
            # value 与池下标/总数均无对应; 可对账不变量只有
            # 名成员 + ebitmap 位+1=value (phase40 已落地)。
            # phase41 (清单 6): RBAC ebitmap 位对应扩面: roles/
            # users 表为有序表 (RBAC 尾段顺序 / 打包声明顺序)
            # 时, r/u value 须与表序对应 (value-1 为下标,
            # policydb role/user symtab value 稠密且 import 按
            # value 排序声明); t 命名空间含 attribute 不入
            # type 池, 池序与 value 无对应, 不查表序 (phase40
            # 边界)。无序 set 表为旧调用兼容只查成员。
            if ns in ('r', 'u') and isinstance(tab, (list, tuple)):
                if int(val) > len(tab) or tab[int(val) - 1] != nm:
                    return None, ("values 名与 RBAC 表序不对应: "
                                  "%s=%s" % (nm, val))
            m[nm] = int(val)
        out[ns] = m
    return out, None

def _reg_ebitmap_error(spec, table, values=None, ordered=False):
    """constraint NAMES ebitmap 登记对账: 位严格递增无重复;
    位[名] 的名须属命名空间表 (table 给定时; type 命名空间
    含 attribute, UKP type 池不含 attribute 故位下标与池序
    无对应, 只查成员不查下标); 位[?value] 明示未知须
    value == 位+1 (phase25 口径)。空串为空集合法。
    phase43 (清单 6): ordered=True (r1/u1 有序 RBAC 表) 时
    无 values 段也须位 == 名在表中的下标 (policydb ebitmap
    位 = value-1, import 按 value 排序声明 role/user, 故
    位与 roletype/userrole pair 的 id 同源对账); ?value
    明示未知形保留旧口径不查表。"""
    if not spec:
        return None
    prev = -1
    for entry in spec.split(','):
        bit, bracket, rest = entry.partition('[')
        if not bit.isdigit():
            return "ebitmap 位形态非法: %s" % entry
        bit = int(bit)
        if bit <= prev:
            return "ebitmap 位重复/未递增: %d" % bit
        prev = bit
        if bracket:
            if not rest.endswith(']') or len(rest) < 2:
                return "ebitmap 名表未闭合: %s" % entry
            nm = rest[:-1]
            if nm.startswith('?'):
                if not nm[1:].isdigit() or int(nm[1:]) != bit + 1:
                    return "ebitmap ?value 与位不对应: %s" % entry
            elif table is not None and nm not in table:
                return "ebitmap 名不属命名空间: %s" % nm
            elif ordered and table is not None and (
                    bit >= len(table) or table[bit] != nm):
                return ("ebitmap 位与 RBAC 表序不对应: %s 位 %d"
                        % (nm, bit))
            if not nm.startswith('?') and values is not None:
                # phase40: values 表在场时名须在表内且
                # value == 位+1 (位下标与 value 对应)
                if nm not in values:
                    return "ebitmap 名不在 values 表: %s" % nm
                if values[nm] != bit + 1:
                    return ("ebitmap 位与 values 不对应: %s 位 %d "
                            "value %d" % (nm, bit, values[nm]))
    return None

def _reg_expr_error(expr, tables, values=None):
    """constraint expr= RPN 叶子语义对账 (phase39): attr:/names:
    叶子 attr/op 须为已知形 (或 attrN/opN 数字明示形, 同
    policydb 登记口径); names 叶子的 names=/types=/neg=
    ebitmap 按 attr 命名空间 (t1/xtarget/target/types/neg
    -> types+attrs, r1 -> roles, u1 -> users) 对账, flags
    须数字。and/or/not 与无冒号裸叶子为旧形兼容不查;
    含冒号的未知前缀拒绝。tables 缺项时只查形态/递增/?value。"""
    tables = tables or {}
    ns = {'t1': tables.get('types'), 'xtarget': tables.get('types'),
          'target': tables.get('types'), 'r1': tables.get('roles'),
          'u1': tables.get('users')}
    for tok in expr.split():
        if tok in ('and', 'or', 'not') or ':' not in tok:
            continue
        parts = tok.split(':')
        if len(parts) < 3 or parts[0] not in ('attr', 'names'):
            return "expr 叶子形态非法: %s" % tok
        attr, op = parts[1], parts[2]
        if attr not in _CEXPR_ATTRS and not (
                attr.startswith('attr') and attr[4:].isdigit()):
            return "expr 未知 attr: %s" % attr
        if op not in _CEXPR_OPS and not (
                op.startswith('op') and op[2:].isdigit()):
            return "expr 未知 op: %s" % op
        if parts[0] == 'attr':
            if len(parts) != 3:
                return "expr attr 叶子形态非法: %s" % tok
            continue
        # names 叶子: names=<ebitmap>[:types=..:neg=..:flags=N]
        rest = parts[3:]
        if not rest or not rest[0].startswith('names='):
            return "expr names 叶子缺 names=: %s" % tok
        vns = {'r1': 'r', 'u1': 'u'}.get(attr, 't')
        err = _reg_ebitmap_error(
            rest[0][6:], ns.get(attr),
            values.get(vns, {}) if values is not None else None,
            # phase43: r1/u1 有序 RBAC 表位序全量对账
            ordered=attr in ('r1', 'u1')
            and isinstance(ns.get(attr), (list, tuple)))
        if err:
            return err
        rest = rest[1:]
        if rest:
            if (len(rest) != 3 or not rest[0].startswith('types=')
                    or not rest[1].startswith('neg=')
                    or not rest[2].startswith('flags=')
                    or not rest[2][6:].isdigit()):
                return "expr type_set 形态非法: %s" % tok
            for seg in rest[:2]:
                err = _reg_ebitmap_error(
                    seg.split('=', 1)[1], tables.get('types'),
                    values.get('t', {}) if values is not None else None)
                if err:
                    return err
    return None

def registry_semantic_error(kind, a, b, c, d, class_perms=None,
                            tables=None):
    """phase38/39 (清单 6): registry 语义面加载期对账。

    range (kind 6) 低端须被高端支配 (MLS dominance:
    sens_lo <= sens_hi 且 category_lo 是 category_hi 子集;
    b 空时高=低); level/range 的 category 集重复/区间重叠
    拒绝; constraint/validatetrans (kind 9/10) 登记串
    perms=0xHEX[[名,...]] 语义: 掩码 u32、括号名个数 =
    popcount 且无重复、名须属该 class 权限表 (class_perms
    给定时; UKP class 权限表已含 common 合并)、bitN 明示
    未知位 (phase24 口径保留) 须与掩码置位逐位对应,
    超出 class 权限表宽度的置位无 bitN 明示即拒绝;
    expr= 叶子 names/types/neg ebitmap 名对 type(+attr)/
    role/user 命名空间对账 (tables 给定时)。
    common (kind 1) 权限表重复拒绝; classcommon (kind 2)
    common 权限须已并入 class 权限表且合并表无重复
    (自有权限与 common 重名即合并重复)。
    只拒绝语义不一致的登记, 不参与放行决策 (只放行铁律)。
    C uk_registry_semantic_check / Rust
    registry_semantic_error 同口径。"""
    if kind == 1:
        perms = b.split(' ') if b else []
        if '' in perms or len(set(perms)) != len(perms):
            return "registry common 权限重复: %s" % a
        return None
    if kind == 2:
        commons = (tables or {}).get('commons') or {}
        cperms = (class_perms or {}).get(a)
        if cperms is not None and len(set(cperms)) != len(cperms):
            return "registry classcommon 合并权限重复: %s" % a
        if cperms is not None and b in commons:
            for p in commons[b]:
                if p not in cperms:
                    return ("registry classcommon common 权限未并入"
                            " class %s: %s" % (a, p))
        return None
    if kind == 5:
        _, err = _reg_cat_set(b, ' ')
        return "registry level %s" % err if err else None
    if kind == 6:
        lo, err = _reg_level_sem(a)
        if err:
            return "registry range %s" % err
        hi, err = _reg_level_sem(b if b else a)
        if err:
            return "registry range %s" % err
        if lo[0] > hi[0] or not lo[1] <= hi[1]:
            return "registry range 低端未被高端支配: %s - %s" % (a, b or a)
        return None
    if kind in (9, 10):
        name = REGNAME[kind]
        if not b.startswith('perms=0x'):
            return "registry %s 登记串须以 perms=0x 开头" % name
        rest = b[len('perms=0x'):]
        i = 0
        while i < len(rest) and rest[i] in '0123456789abcdefABCDEF':
            i += 1
        if not i:
            return "registry %s perms 掩码形态非法" % name
        mask = int(rest[:i], 16)
        if mask > 0xffffffff:
            return "registry %s perms 掩码超 u32" % name
        tail = rest[i:]
        names = None
        if tail.startswith('['):
            j = tail.find(']')
            if j < 0:
                return "registry %s perms 名表未闭合" % name
            inner = tail[1:j]
            names = inner.split(',') if inner else []
            tail = tail[j + 1:]
        if tail and not tail.startswith(' '):
            return "registry %s perms 后缀形态非法" % name
        bits = [n for n in range(32) if mask & (1 << n)]
        perms = (class_perms or {}).get(a)
        if names is not None:
            if len(names) != len(bits):
                return ("registry %s perms 名个数与掩码置位不一致"
                        % name)
            if len(set(names)) != len(names):
                return "registry %s perms 名重复" % name
            for idx, nm in enumerate(names):
                if nm.startswith('bit') and nm[3:].isdigit():
                    if int(nm[3:]) != bits[idx]:
                        return ("registry %s perms %s 与掩码置位"
                                "不对应" % (name, nm))
                elif perms is not None and nm not in perms:
                    return ("registry %s perms 名不属 class %s"
                            " 权限表: %s" % (name, a, nm))
        if perms is not None:
            for bit in bits:
                if bit >= len(perms) and (
                        names is None
                        or 'bit%d' % bit not in names):
                    return ("registry %s perms 位 %d 超出 class %s"
                            " 权限表且无 bit%d 明示"
                            % (name, bit, a, bit))
        # phase39/40: expr= 叶子 ebitmap 名对命名空间对账;
        # 登记串尾 values= value 表在场时位下标与 value 对应
        i = b.find(' expr=')
        expr = b[i + 6:] if i >= 0 else ''
        values = None
        j = expr.find(' values=')
        if j >= 0:
            values, err = _reg_values_error(expr[j + 8:], tables)
            if err:
                return "registry %s %s" % (name, err)
            expr = expr[:j]
        elif ' values=' in b:
            return "registry %s values 段须在 expr= 之后" % name
        if i >= 0:
            err = _reg_expr_error(expr, tables, values)
            if err:
                return "registry %s %s" % (name, err)
    return None

# phase75: BDD 候选试建计数 (门禁观测去重面,
# 非语义面; 每次实际 attempt +1)
_reg_expr_attempt_count = 0

def _reg_expr_canon(expr):
    """phase55/56 (清单 6): constraint expr= RPN 逻辑等价
    规范形。叶子为单 token, and/or 二元、not 一元;
    规范化 = 否定下推 (De Morgan + 双重否定消去, not
    只剩叶子前) + and/or 结合律展平 + 交换律操作数
    按规范串排序 + 幂等去重 (a a and = a) + 吸收律
    (a and (a or b) = a, 变体 a and (not a or b) =
    a and b, 对偶同) + 互补 (a and not a = const(false),
    a or not a = const(true), 常量传播; 反对子全操作数
    否定同现亦互补) + 叶子 eq/neq 极性归一 (attr/names
    叶子 neq = not(eq), not(neq) = eq; dom/domby/incomp
    无单 op 互补不合并) + 叶子数值形归一 (phase57:
    attrN/opN、names/types/neg ebitmap 位与 ?value、
    flags 前导零同值; 名标注在场/缺席与 type_set
    默认形不合并) + 有界真值表规范形 (phase58:
    异叶 <= 10 时以本质叶集 + 真值投影掩码为规范形,
    分配/共识/无关叶等全部逻辑等价同值; 异叶 > 10
    回退上列化简口径, 跨界等价不合并如实标注)。
    畸形 RPN (栈下溢/终栈 != 1/空)
    返回 ('raw', token 序) 旧口径不合并 (旧形裸叶子对
    u1 eq 非 RPN); 良构返回 ('rpn', 规范串)。
    C uk_sem_expr_canon / Rust expr_canon 同口径。"""
    toks = expr.split()
    if len(toks) > 256:
        # 深度护栏: 超长 expr 回退旧口径不合并 (三方同),
        # 真 constraint expr 远小于此
        return ('raw', tuple(toks))
    stack = []  # (kind, payload): leaf 名 / not 子 / and|or (l, r)
    for tok in toks:
        if tok == 'not':
            if not stack:
                return ('raw', tuple(toks))
            stack.append(('not', stack.pop()))
        elif tok in ('and', 'or'):
            if len(stack) < 2:
                return ('raw', tuple(toks))
            r = stack.pop()
            stack.append((tok, (stack.pop(), r)))
        else:
            stack.append(('leaf', tok))
    if len(stack) != 1:
        return ('raw', tuple(toks))

    def leaf_canon(tok, neg):
        # phase56: attr/names 叶子 eq/neq 极性归一
        # phase57: 数值形归一 (attrN/opN、ebitmap 位/
        # ?value、flags 前导零同值); 名标注在场与
        # 缺席不合并, type_set 默认形不合并 (vers 面)
        seg = tok.split(':')
        if len(seg) >= 3 and seg[0] in ('attr', 'names'):
            for i, pre in ((1, 'attr'), (2, 'op')):
                if seg[i].startswith(pre) \
                        and seg[i][len(pre):].isdigit():
                    seg[i] = pre + str(
                        int(seg[i][len(pre):]))
            if seg[0] == 'names':
                for i in range(3, len(seg)):
                    key, eq, val = seg[i].partition('=')
                    if not eq:
                        continue
                    if key in ('names', 'types', 'neg') \
                            and val:
                        ent = []
                        for e in val.split(','):
                            bit, br, rest = e.partition('[')
                            if bit.isdigit() and (
                                    not br or (
                                        rest.endswith(']')
                                        and len(rest) >= 2)):
                                bit = str(int(bit))
                                if br and rest[0] == '?' \
                                        and rest[1:-1].isdigit():
                                    rest = '?%d]' % int(
                                        rest[1:-1])
                                e = bit + br + rest
                            ent.append(e)
                        seg[i] = key + '=' + ','.join(ent)
                    elif key == 'flags' and val.isdigit():
                        seg[i] = 'flags=' + str(int(val))
            tok = ':'.join(seg)
            if seg[2] in ('eq', 'neq'):
                if seg[2] == 'neq':
                    neg = not neg
                    seg[2] = 'eq'
                    tok = ':'.join(seg)
        return 'not(%s)' % tok if neg else tok

    def neg_leaf(s):
        if s.startswith('not(') and s.endswith(')'):
            return s[4:-1]
        return 'not(%s)' % s

    def is_leaf(s):
        return not s.startswith(('and(', 'or(', 'const('))

    def operands(s, op):
        # s 为 op(...) 形时返回顶层操作数表, 否则 None
        pre = op + '('
        if not s.startswith(pre) or not s.endswith(')'):
            return None
        inner, out, depth, cur = s[len(pre):-1], [], 0, ''
        for ch in inner:
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            if ch == ',' and depth == 0:
                out.append(cur)
                cur = ''
            else:
                cur += ch
        out.append(cur)
        return out

    def simplify(op, parts):
        # phase56: 吸收/变体/互补/常量传播, 迭代至不动点
        other = 'or' if op == 'and' else 'and'
        absorbing = 'const(false)' if op == 'and' \
            else 'const(true)'
        identity = 'const(true)' if op == 'and' \
            else 'const(false)'
        while True:
            parts = sorted(set(parts))
            if absorbing in parts:
                return absorbing
            parts = [p for p in parts if p != identity]
            if not parts:
                return identity
            if len(parts) == 1:
                return parts[0]
            pset = set(parts)
            # 互补: 叶子与否定同现; 反对子全操作数否定同现
            for p in parts:
                if is_leaf(p) and neg_leaf(p) in pset:
                    return absorbing
                ops = operands(p, other)
                if ops and all(is_leaf(o)
                               and neg_leaf(o) in pset
                               for o in ops):
                    return absorbing
            def implied(o):
                # o 被同级操作数集蕴含: 本身在集内, 或
                # 同 op 复合且全操作数被蕴含 (复合吸收)
                if o in pset:
                    return True
                sub = operands(o, op)
                return bool(sub) and all(
                    implied(s) for s in sub)

            changed = False
            out = []
            for p in parts:
                ops = operands(p, other)
                if ops is None:
                    out.append(p)
                    continue
                if any(implied(o) for o in ops):
                    changed = True  # 吸收: 整反对子冗余
                    continue
                keep = [o for o in ops
                        if not (is_leaf(o)
                                and neg_leaf(o) in pset)]
                if len(keep) != len(ops):
                    changed = True  # 变体: 去否定操作数
                    if len(keep) == 1:
                        out.append(keep[0])
                    elif keep:
                        out.append('%s(%s)' % (
                            other, ','.join(sorted(set(keep)))))
                    # keep 空: 反对子恒假/真, 已由互补面
                    # 返回 absorbing, 不会到此
                    continue
                out.append(p)
            parts = out
            if not changed:
                parts = sorted(set(parts))
                if len(parts) == 1:
                    return parts[0]
                return '%s(%s)' % (op, ','.join(parts))

    def canon(node, neg):
        kind, payload = node
        if kind == 'leaf':
            return leaf_canon(payload, neg)
        if kind == 'not':
            return canon(payload, not neg)
        op = kind
        if neg:
            op = 'or' if op == 'and' else 'and'
        parts = []

        def collect(nd, ng):
            k, pl = nd
            if k == 'not':
                collect(pl, not ng)
                return
            if k in ('and', 'or'):
                eff = k
                if ng:
                    eff = 'or' if eff == 'and' else 'and'
                if eff == op:
                    collect(pl[0], ng)
                    collect(pl[1], ng)
                    return
            parts.append(canon(nd, ng))

        collect(payload[0], neg)
        collect(payload[1], neg)
        return simplify(op, parts)

    # phase59/60: ROBDD 规范形 (phase58 真值表扩面,
    # 清单 6)。约化有序 BDD (low==high 消去 + 唯一表
    # 共享) 对给定叶序逻辑函数唯一, 故异叶数不限
    # (<=128, 256 token 界) 时分配/共识/无关叶/常量
    # 等全部逻辑等价同值。phase60 变量序启发: 先排序
    # 叶序试建, 本质节点 <=64 直接用 (小函数形与
    # phase59 同); 排序序超预算或节点 >64 时以本质叶
    # 集 (函数决定, 与语法/无关叶无关) 生成候选序
    # (排序/二分交错/四分交错/逆序, 非本质叶殿后),
    # 取 (本质节点数, 序列化串) 最小者为规范形, 收窄
    # 乘积型函数 (如 a_i/b_i 分组命名) 超预算不合并面。
    # 每候选内部节点预算 8192/apply 缓存 65536
    # (phase61 预算扩面: 节点预算 4096->8192, 缓存
    # 不变 -- apply 缓存条目与创建节点同阶, 8192 节点
    # 时远未触 65536, 扩缓存只增 C 哈希表内存/清零
    # 成本; 18 对随机匹配排序序创建 5112 节点/本
    # 质 2590, 由全候选回退转为 bdd 形等价合并。
    # sifting 动态变量序评估未落地: 单变量全位置
    # 移动需 O(n^2) 次试建 (36 叶 1260 次), 加载期
    # 逐对比较口径成本过高, 预算扩面以至多 2x 单
    # 候选成本收窄同一面; 留清单 6 余面), 全候选
    # 超限回退 phase55-57 化简规范形, 等价可能不合并
    # 如实标注, 永不误合并 (BDD/化简皆健全)。
    def leaf_base(tok):
        s = leaf_canon(tok, False)
        if s.startswith('not(') and s.endswith(')'):
            return s[4:-1], True
        return s, False

    bases = set()

    def walk(node):
        kind, payload = node
        if kind == 'leaf':
            bases.add(leaf_base(payload)[0])
        elif kind == 'not':
            walk(payload)
        else:
            walk(payload[0])
            walk(payload[1])

    walk(stack[0])
    leaves = sorted(bases)
    index = {b: i for i, b in enumerate(leaves)}

    def attempt(order):
        global _reg_expr_attempt_count
        _reg_expr_attempt_count += 1
        # order: 全部叶下标的变量序排列; 返回
        # (本质节点数, 序列化串, 本质叶下标排序表),
        # 常量为 (0, const 串, []), 超预算 None。
        # 序列化: 本质叶排序表 + 节点 DFS 先序
        # (low 后 high) 编号, 三方同编码。
        pos = [0] * len(leaves)
        for rank, li in enumerate(order):
            pos[li] = rank
        nodes = [None, None]  # 0/1 终端; (var,low,high)
        uniq = {}
        neg_cache = {}
        apply_cache = {}

        def mk(var, low, high):
            if low == high:
                return low
            key = (var, low, high)
            hit = uniq.get(key)
            if hit is not None:
                return hit
            if len(nodes) - 2 >= 8192:
                raise OverflowError
            uniq[key] = len(nodes)
            nodes.append(key)
            return len(nodes) - 1

        def bdd_neg(a):
            if a < 2:
                return 1 - a
            hit = neg_cache.get(a)
            if hit is None:
                var, low, high = nodes[a]
                hit = mk(var, bdd_neg(low),
                         bdd_neg(high))
                neg_cache[a] = hit
            return hit

        def bdd_apply(op, a, b):
            if a < 2 and b < 2:
                return int(bool(a and b) if op == 'and'
                           else bool(a or b))
            if op == 'and':
                if a == 0 or b == 0:
                    return 0
                if a == 1:
                    return b
                if b == 1 or a == b:
                    return a
            else:
                if a == 1 or b == 1:
                    return 1
                if a == 0:
                    return b
                if b == 0 or a == b:
                    return a
            if a > b:
                a, b = b, a
            key = (op, a, b)
            hit = apply_cache.get(key)
            if hit is not None:
                return hit
            va = nodes[a][0] if a >= 2 else len(leaves)
            vb = nodes[b][0] if b >= 2 else len(leaves)
            var = min(va, vb)
            alo, ahi = (nodes[a][1], nodes[a][2]) \
                if va == var else (a, a)
            blo, bhi = (nodes[b][1], nodes[b][2]) \
                if vb == var else (b, b)
            hit = mk(var, bdd_apply(op, alo, blo),
                     bdd_apply(op, ahi, bhi))
            if len(apply_cache) >= 65536:
                raise OverflowError
            apply_cache[key] = hit
            return hit

        def build(node):
            kind, payload = node
            if kind == 'leaf':
                base, neg = leaf_base(payload)
                var = pos[index[base]]
                return mk(var, 1, 0) if neg \
                    else mk(var, 0, 1)
            if kind == 'not':
                return bdd_neg(build(payload))
            return bdd_apply(kind, build(payload[0]),
                             build(payload[1]))

        try:
            root = build(stack[0])
        except OverflowError:
            return None
        if root < 2:
            return (0, 'const(true)' if root
                    else 'const(false)', [],
                    [0] * len(leaves))
        reach = set()
        todo = [root]
        while todo:
            n = todo.pop()
            if n >= 2 and n not in reach:
                reach.add(n)
                todo.append(nodes[n][1])
                todo.append(nodes[n][2])
        used = sorted({order[nodes[n][0]]
                       for n in reach})
        remap = {pos[li]: i for i, li in enumerate(used)}
        ids = {0: 0, 1: 1}
        seq = []

        def visit(n):
            if n in ids:
                return
            ids[n] = len(seq) + 2
            seq.append(n)
            visit(nodes[n][1])
            visit(nodes[n][2])

        visit(root)
        counts = [0] * len(leaves)
        for n in reach:
            counts[order[nodes[n][0]]] += 1
        return (len(reach), 'bdd(%s;%d;%s)' % (
            ','.join('%d:%s' % (
                len(leaves[v].encode()), leaves[v])
                for v in used),
            ids[root],
            ';'.join('%d:%d,%d,%d' % (
                ids[n], remap[nodes[n][0]],
                ids[nodes[n][1]], ids[nodes[n][2]])
                for n in seq)), used, counts)

    def candidates(idxs):
        # idxs 排序叶下标表 -> 候选变量序 (仅 idxs 部分):
        # 排序/二分交错/四分交错/逆序, 去重保序
        def interleave(k):
            n = len(idxs)
            chunks = []
            start = 0
            for c in range(k):
                size = n // k + (1 if c < n % k else 0)
                chunks.append(idxs[start:start + size])
                start += size
            out = []
            for i in range(max(
                    (len(c) for c in chunks), default=0)):
                for c in chunks:
                    if i < len(c):
                        out.append(c[i])
            return out

        out = []
        for cand in (list(idxs), interleave(2),
                     interleave(4),
                     list(reversed(idxs))):
            if cand not in out:
                out.append(cand)
        return out

    def full_order(cand):
        chosen = set(cand)
        return cand + [i for i in range(len(leaves))
                       if i not in chosen]

    # phase75: 跨阶段试建去重 -- 已试全序不再重建
    # (排序序首试与本质候选首项同序为常见重复,
    # hard18 型每对省一次 5112 节点试建); 首个成功
    # 结果 seed best, 跳过其同序候选不丢最优面。
    # 规范形不变 (候选集/取小口径同 phase60/61)。
    tried = set()
    all_idx = list(range(len(leaves)))
    # phase83: 非救援候选最佳 (函数/叶名确定, 与
    # 语法无关) 供节点计数序迭代种子; 救援结果
    # 不入种子, 等价异形计数序逐字相同。
    cand_best = None
    cand_order = None

    def note_cand(r, order):
        nonlocal cand_best, cand_order
        if r is not None and (cand_best is None
                              or (r[0], r[1])
                              < (cand_best[0],
                                 cand_best[1])):
            cand_best = r
            cand_order = list(order)

    tried.add(tuple(all_idx))
    first = attempt(all_idx)
    note_cand(first, all_idx)
    if first is not None and first[0] <= 64:
        return ('rpn', first[1])
    essential = first[2] if first is not None else None
    best = first
    if essential is None:
        for cand in candidates(all_idx)[1:]:
            order = full_order(cand)
            if tuple(order) in tried:
                continue
            tried.add(tuple(order))
            r = attempt(order)
            note_cand(r, order)
            if r is not None:
                if r[0] == 0:
                    return ('rpn', r[1])
                essential = r[2]
                best = r
                break
    if essential is None:
        # phase80: 全候选超预算救援序 (清单 5 余面)。
        # 此前 over24 型 (24 对随机匹配) 四候选全超
        # 8192 回退化简, 跨化简等价不合并。救援序由
        # 化简规范串本身导出: 叶按其基名在化简串中
        # 首现位置排序 (未现者殿后按叶序), 及逆序,
        # 两序试建取 (节点数, 序列化串) 最小 seed
        # best 后再走本质候选段。化简串相同的等价
        # 异形 (逆序/对内交换/De Morgan) 救援序逐字
        # 相同, 不破既有合并面; 化简串不同的等价形
        # 仍可能不合并 (如实标注), BDD 串健全永不
        # 误合并。仅全候选超预算时触发, 既有 bdd
        # 规范形 (小函数/hard18/pair14) 逐字不变;
        # 成本至多 +2 次试建且只在已烧 4 次超预算
        # 试建的罕见面。sifting 全位置移动仍不落地
        # (O(n^2) 试建成本, phase61 评估不变)。
        fallback = canon(stack[0], False)

        # phase81: 词界首现 -- 子串查找使互为前缀
        # 的叶名 (u1/u10) 位置被长名内嵌命中提前。
        # phase82: 结构化扫描 -- 操作数起点 (串首
        # 或 '(' ',' 之后) 以最长叶整叶匹配并跳过,
        # names 段内逗号后内嵌同形名 (如
        # names=0[a],u47 中的 u47) 不再误认作叶
        # u47 的首现 (phase81 边界余面); 未现
        # (化简消去) 者殿后按叶序。化简串相同则
        # 扫描逐字相同, 等价异形救援序不变。
        first_pos = [len(fallback) + 1] * len(leaves)
        scan = 0
        while scan < len(fallback):
            if scan == 0 or fallback[scan - 1] in '(,':
                hit = None
                for li, leaf in enumerate(leaves):
                    end = scan + len(leaf)
                    if fallback.startswith(leaf, scan) \
                            and (end == len(fallback)
                                 or fallback[end] in ',)') \
                            and (hit is None or len(leaf)
                                 > len(leaves[hit])):
                        hit = li
                if hit is not None:
                    if first_pos[hit] > scan:
                        first_pos[hit] = scan
                    scan += len(leaves[hit])
                    continue
            scan += 1

        rescue = sorted(range(len(leaves)),
                        key=lambda li: (first_pos[li], li))
        for order in (rescue, list(reversed(rescue))):
            if tuple(order) in tried:
                continue
            tried.add(tuple(order))
            r = attempt(order)
            if r is not None:
                if r[0] == 0:
                    return ('rpn', r[1])
                if essential is None:
                    essential = r[2]
                if best is None or (r[0], r[1]) \
                        < (best[0], best[1]):
                    best = r
        if essential is None:
            return ('rpn', fallback)
    for cand in candidates(essential):
        order = full_order(cand)
        if tuple(order) in tried:
            continue
        tried.add(tuple(order))
        r = attempt(order)
        note_cand(r, order)
        if r is not None and (best is None
                              or (r[0], r[1])
                              < (best[0], best[1])):
            best = r
    # phase83: 节点计数序迭代 (清单 5 sifting 余面
    # 的有界替代)。sifting 全位置移动 O(n^2) 试建
    # 仍不落地; 改以候选最佳 BDD 的每叶节点数
    # 降序 (同数按叶序) 生成新序试建, 改善则以
    # 新计数再迭代, 至多 4 轮、不改善即停。种子
    # 与计数皆函数确定 (救援不入种子), 等价异形
    # 迭代逐字相同不破合并; 仅 best 与候选最佳
    # 皆 >64 节点时触发, 小函数/救援小形逐字
    # 不变。mux32 型 (地址叶被数据叶分隔) 候选
    # 最佳 550 节点经计数序迭代降至 72。
    if best is not None and best[0] > 64 \
            and cand_best is not None \
            and cand_best[0] > 64:
        cur = cand_best
        cur_order = cand_order
        ess_set = set(essential)
        # phase86: 计数序+前移交替 2 周期 (清单 5
        # 种子扩面)。前移停在局部最优后以 cur 计数
        # 再播种计数序, 再前移; 第二周期计数序若已
        # 试则跳过, 前移只试新序 (去重)。评估面
        # 14 例 (mux/hard/pair18x6/dnf14x3x3/pair22x3):
        # 总节点 6080->4030, 试建 295->443; K=8
        # 4810/375、前移 8 轮 4396/421、计数 8 轮
        # 零收益、K8+交替 3737/554 成本过高不取。
        # 种子/计数皆函数确定, 救援不入种子不变,
        # 等价异形逐字相同; 试建上界每周期 4+24,
        # 两周期 +56, 小函数/救援小形不变。
        # phase87: 大面自适应追加周期 (清单 5
        # 余面评估)。17 例面 (mux/hard/pair18x6/
        # dnf14x3x3/pair22x3/dnf18x3x3): 交替
        # 3 周期节点零收益 (10012 不变, 试建
        # 454->458) 不落地; K=8 无条件 5807/779
        # 成本过高; 取 2 周期后 cur>512 (触发
        # 阈值 64 的 8 倍, 大 BDD 序列化主导面)
        # 才追加 1 周期且前移 top-K 6->8:
        # 6476/595 (节点 -35%, 试建 +31%), mux/
        # hard (<=512) 逐字不变。cur 计数/节点
        # 皆函数确定, 阈值判定不破等价合并;
        # 追加周期试建至多 4+32, 全序上界 102。
        # phase88: 阈值下探 512->256 (清单 5 余面
        # 评估)。18 例面 (mux/hard/big/pair18x6/
        # pair22x3/dnf14x3x3/dnf18x3x3): 基线
        # 6184 节点/720 试建; 阈值 256 为
        # 5996/760 (节点 -3.0%, 试建 +5.6%),
        # hard18 342->174 节点/4643->2339;
        # 阈值 128 节点同 5996 试建 762 无额外
        # 收益; 追加 2 周期 (256) 5962/824
        # (-34 节点/+64 试建) 与 K=10+2 周期
        # 5640/949 成本过高不取。阈值 256 为
        # 触发阈值 64 的 4 倍; cur 函数确定,
        # mux/big/小形/救援小形逐字不变,
        # 试建上界不变 (仍至多 +36, 全序 102)。
        # phase89: K=10 大面限定触发 (清单 5
        # 余面评估)。18 例面 (mux/hard/big/
        # pair18x6/pair22x3/dnf14x3x3/
        # dnf18x3x3, seed89): 基线 4330 节点/
        # 838 试建; 追加周期入口 cur>512 时
        # 前移 top-K 8->10 为 4008/900 (节点
        # -7.4%, 试建 +7.4%, 无单例变差),
        # big 342->326 节点/4690->4416 共 58
        # 次 (原 50); K=10 无条件 (cur>256)
        # 3824/966 成本高且有单例变差、
        # K=10 限 cur>1024 零触发、K=12 限
        # cur>512 为 4050/918 皆不取。多候选
        # 种子扩面 interleave8 4579/834、
        # interleave3 4905/813: 候选最佳种子
        # 换盆地反而变差, 不落地。cur 入口值
        # 函数确定不破等价合并; 追加周期试建
        # 至多 4+40, 全序上界 110 (C tried
        # 表 112 不变); mux/hard/小形/救援
        # 小形逐字不变。
        # phase90: K=10 触发阈值 512->320
        # (清单 5 入口 cur 分档评估)。18 例面
        # seed90 (mux/hard/big/pair18x6/
        # pair22x3/dnf14x3x3/dnf18x3x3): 基线
        # 5218 节点/882 试建; 分档 K=12
        # (>1024) 5459/890、(>768) 5459/898
        # 贪心换径变差, K=11 (>512) 5218/902
        # 零收益, K=9 中档 5210/898 微收益,
        # K=10 阈值 448 5218/890 零收益、
        # 384 为 5050/924、320 为 4930/962
        # (节点 -5.5%, 试建 +9.1%, 无单例
        # 变差, hard18 174->160 节点/
        # 2339->2144 共 90 次), 288 同 320,
        # 256 (无条件) 4907/994 仅再 -23
        # 节点/+32 试建且 seed89 面有单例
        # 变差不取。320 为触发阈值 64 的
        # 5 倍; cur 入口函数确定, 试建上界
        # 不变 (K 上限仍 10, 全序 110);
        # mux/big/小形/救援小形逐字不变。
        # phase91: 计数序双盆地 (清单 5 种子
        # 二选一盆地评估)。seed91 18 例面
        # (mux/hard/big/pair18x6/pair22x3/
        # dnf14x3x3/dnf18x3x3): 基线 2519
        # 节点/695 试建; 同数序单换逆序
        # 2690/645、cur 序同数 2660/689、
        # 首试种子 2632/713 皆变差; 双盆地
        # 无条件 (正/逆同数序各跑交替周期
        # 取小, 共享 tried) 2315/1049 成本
        # 过高; 首盆地 best>256 才跑逆盆地
        # 为 2335/816 (节点 -7.3%, 试建
        # +17.4%, 无单例变差, big 326->154
        # 节点/4416->2052 共 113 次), 阈值
        # 192 同节点 900 试建、128 为
        # 2315/1024、320 为 2347/750 皆不取;
        # 逆盆地只跑 1/2 周期零收益 (收益在
        # 第 3 周期)。best 入口函数确定不破
        # 等价合并, 救援不入种子不变; 试建
        # 上界 110+104=214 (C tried 表堆分配
        # 224); mux/hard/小形/救援小形不变。
        # phase92: 奇偶第三盆地 (清单 5 三盆地
        # 评估)。同数序奇偶交错 (li%2, li) 为
        # 第三盆地, 双盆地后 best>320 才跑
        # (共享 tried 取小): seed92 18 例面
        # 3335->3223 节点/934->1005 试建,
        # seed93 面 3453->3345/1176->1262,
        # seed91 面逐字不变 (best<=320 不触发);
        # 哈希同数序第三盆地 3283/1072 与
        # 奇偶阈值 256 (seed91 +33 试建零收益)
        # 评估不取。best 入口函数确定不破等价
        # 合并, 救援不入种子不变; 试建上界
        # 214+104=318 (C tried 表堆 320);
        # mux/hard/big/小形/救援小形不变。
        # phase93: mod3 第四盆地 (清单 5 四盆地
        # 评估)。同数序 (li%3, li), 三盆地后
        # best>448 才跑 (共享 tried 取小):
        # seed93 18 例面 5619->5371 节点/
        # 1539->1701 试建 (dnf14 452->204
        # 共 279 次), seed94 面 6365->6255/
        # 1381->1508; 阈值 320 两面同节点
        # 试建多 6/30 不取, mod4 第四盆地
        # seed93 子集 3904->3750、哈希
        # 3904->3740 皆逊 mod3 3656 不取。
        # best 入口函数确定不破等价合并,
        # 救援不入种子不变; 试建上界
        # 318+104=422 (C tried 表堆 424);
        # mux/hard/big/小形/救援小形不变。
        # phase94: 五盆地评估不落地 (清单 5)。
        # mod4 (li%4, li) 阈值 384/512 与哈希
        # 同数序阈值 512, seed94 15 例面
        # (pair18x6/pair22x3/dnf14x3/dnf18x3)
        # 节点 5538 不变/试建 1106->1156,
        # seed95 面 5515 不变/821->823, 两面
        # 零收益无单例变差; 试建上界与 tried
        # 表维持 422/424, 四盆地口径不变。
        # phase95: Rust phase89/90 单测高负载
        # 编译超时未完成、新种子大面评估未
        # 完成, 盆地线维持收口不重开。
        # phase96: 新种子低负载收窄评估
        # (清单 5)。seed97 pair18 36 节点/
        # 6 次、dnf14 271 节点/93 次 (第二
        # 盆地触发、第三不触发), seed98
        # pair18 同 36/6; 四盆地口径不变,
        # 15 例大面与 Rust 单测仍未跑。
        # phase97: 新种子收窄续 (清单 5)。
        # seed99 pair18 298/96、dnf14
        # 301/100 (第二盆地触发、第三不
        # 触发), seed100 pair18 354/91
        # (第三触发、第四不触发); 四盆地
        # 口径不变, 大面余面/Rust 未跑。
        # phase98: 新种子收窄续 (清单 5)。
        # seed101 pair18 710/75 (第四盆地
        # 触发仍远离最优 36, 登记发现)、
        # dnf14 304/71, seed102 pair18
        # 234/55; 四盆地口径不变。
        # phase99: 新种子收窄续 (清单 5)。
        # seed103 pair18 408/138、dnf14
        # 334/91, seed104 pair18 374/101
        # (pair 仍远离最优 36, 登记评估
        # 面); 四盆地口径不变。
        # phase100: 新种子收窄续 (清单 5)。
        # seed105 pair18 374/138、dnf14
        # 389/88, seed106 pair18 274/106
        # (pair 仍远离最优 36, 登记评估
        # 面); 四盆地口径不变。
        # phase101: 新种子收窄续 (清单 5)。
        # seed107 pair18 916/152、dnf14
        # 295/193, seed108 pair18 276/116
        # (pair 仍远离最优 36, 登记评估
        # 面); 四盆地口径不变。
        # phase102: 新种子收窄续 (清单 5)。
        # seed109 pair18 442/130、dnf14
        # 230/54, seed110 pair18 36/6 达
        # 最优形 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase103: 新种子收窄续 (清单 5)。
        # seed111 pair18 494/236、dnf14
        # 168/56, seed112 pair18 36/6 达
        # 最优形 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase104: 新种子收窄续 (清单 5)。
        # seed113 pair18 334/157、dnf14
        # 401/117, seed114 pair18 378/105
        # (pair 仍远离最优形, 登记评估
        # 面); 四盆地口径不变。
        # phase105: 新种子收窄续 (清单 5)。
        # seed115 pair18 36/6 达最优形、
        # dnf14 199/36, seed116 pair18
        # 214/89 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase106: 新种子收窄续 (清单 5)。
        # seed117 pair18 190/21、dnf14
        # 440/160, seed118 pair18 262/109
        # (pair 仍远离最优形, 登记评估
        # 面); 四盆地口径不变。
        # phase107: 新种子收窄续 (清单 5)。
        # seed119 pair18 36/6 达最优形、
        # dnf14 264/114, seed120 pair18
        # 702/114 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase108: 新种子收窄续 (清单 5)。
        # seed121 pair18 36/6 达最优形、
        # dnf14 372/95, seed122 pair18
        # 374/144 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase109: 新种子收窄续 (清单 5)。
        # seed123 pair18 156/71、dnf14
        # 220/64, seed124 pair18 342/118
        # (pair 失效面种子相关, 登记评估
        # 面); 四盆地口径不变。
        # phase110: 新种子收窄续 (清单 5)。
        # seed125 pair18 302/124、dnf14
        # 249/178, seed126 pair18 36/6
        # 最优形 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase111: 新种子收窄续 (清单 5)。
        # seed127 pair18 550/137、dnf14
        # 97/56, seed128 pair18 390/66
        # (pair 失效面种子相关, 登记评估
        # 面); 四盆地口径不变。
        # phase112: 新种子收窄续 (清单 5)。
        # seed129 pair18 306/112、dnf14
        # 716/72, seed130 pair18 162/53
        # (pair 失效面种子相关, 登记评估
        # 面); 四盆地口径不变。
        # phase113: 新种子收窄续 (清单 5)。
        # seed131 pair18 210/154、dnf14
        # 172/51, seed132 pair18 36/6
        # 最优形 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase114: 新种子收窄续 (清单 5)。
        # seed133 pair18 36/6 最优形、
        # dnf14 285/87, seed134 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase115: 新种子收窄续 (清单 5)。
        # seed135 pair18 314/68、dnf14
        # 254/87, seed136 pair18 686/139
        # (pair 远离最优 36, 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase116: 新种子收窄续 (清单 5)。
        # seed137 pair18 36/6 最优形、
        # dnf14 257/100, seed138 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase117: 新种子收窄续 (清单 5)。
        # seed139 pair18 36/6 最优形、
        # dnf14 224/72, seed140 pair18
        # 302/113 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase118: 新种子收窄续 (清单 5)。
        # seed141 pair18 36/6 最优形、
        # dnf14 148/48, seed142 pair18
        # 214/50 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase119: 新种子收窄续 (清单 5)。
        # seed143 pair18 286/142、
        # dnf14 223/43, seed144 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase120: 新种子收窄续 (清单 5)。
        # seed145 pair18 318/122、
        # dnf14 552/121, seed146 pair18
        # 410/95 (pair 远离最优 36, 失效
        # 面种子相关, 登记评估面); 四盆
        # 地口径不变。
        # phase121: 新种子收窄续 (清单 5)。
        # seed147 pair18 194/89、
        # dnf14 156/32, seed148 pair18
        # 246/118 (pair 远离最优 36, 失效
        # 面种子相关, 登记评估面); 四盆
        # 地口径不变。
        # phase122: 新种子收窄续 (清单 5)。
        # seed149 pair18 282/113、
        # dnf14 170/30, seed150 pair18
        # 200/170 (pair 远离最优 36, 失效
        # 面种子相关, 登记评估面); 四盆
        # 地口径不变。
        # phase123: 新种子收窄续 (清单 5)。
        # seed151 pair18 36/6 最优形、
        # dnf14 228/67, seed152 pair18
        # 258/99 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase124: 新种子收窄续 (清单 5)。
        # seed153 pair18 36/6 最优形、
        # dnf14 238/72, seed154 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase125: 新种子收窄续 (清单 5)。
        # seed155 pair18 242/96、
        # dnf14 302/99, seed156 pair18
        # 350/165 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase126: 新种子收窄续 (清单 5)。
        # seed157 pair18 274/101、
        # dnf14 267/102, seed158 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase127: 新种子收窄续 (清单 5)。
        # seed159 pair18 270/108、
        # dnf14 192/90, seed160 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase128: 新种子收窄续 (清单 5)。
        # seed161 pair18 208/36、
        # dnf14 248/83, seed162 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase129: 新种子收窄续 (清单 5)。
        # seed163 pair18 528/113、
        # dnf14 302/127, seed164 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase130: 新种子收窄续 (清单 5)。
        # seed165 pair18 226/141、
        # dnf14 228/257, seed166 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase131: 新种子收窄续 (清单 5)。
        # seed167 pair18 182/117、
        # dnf14 234/54, seed168 pair18
        # 542/86 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase132: 新种子收窄续 (清单 5)。
        # seed169 pair18 264/77、
        # dnf14 187/55, seed170 pair18
        # 562/48 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase133: 新种子收窄续 (清单 5)。
        # seed171 pair18 220/65、
        # dnf14 216/26, seed172 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase134: 新种子收窄续 (清单 5)。
        # seed173 pair18 438/72、
        # dnf14 297/68, seed174 pair18
        # 36/6 最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase135: 新种子收窄续 (清单 5)。
        # seed175 pair18 36/6 最优形、
        # dnf14 608/87, seed176 pair18
        # 462/100 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase136: 新种子收窄续 (清单 5)。
        # seed177 pair18 286/132、
        # dnf14 302/115, seed178 pair18
        # 240/91 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase137: 新种子收窄续 (清单 5)。
        # seed179 pair18 222/62、
        # dnf14 302/105, seed180 pair18
        # 342/130 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase138: 新种子收窄续 (清单 5)。
        # seed181 pair18 256/161、
        # dnf14 227/79, seed182 pair18
        # 330/203 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase139: 新种子收窄续 (清单 5)。
        # seed183 pair18 670/40、
        # dnf14 319/99, seed184 pair18
        # 490/209 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase140: 新种子收窄续 (清单 5)。
        # seed185 pair18 36/6、
        # dnf14 304/105, seed186 pair18
        # 188/79 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase141: 新种子收窄续 (清单 5)。
        # seed187 pair18 250/169、
        # dnf14 149/37, seed188 pair18
        # 258/43 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase142: 新种子收窄续 (清单 5)。
        # seed189 pair18 1186/48、
        # dnf14 705/94, seed190 pair18
        # 430/76 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase143: 新种子收窄续 (清单 5)。
        # seed191 pair18 262/62、
        # dnf14 165/71, seed192 pair18
        # 1006/117 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase144: 新种子收窄续 (清单 5)。
        # seed193 pair18 36/6、
        # dnf14 266/62, seed194 pair18
        # 178/78 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase145: 新种子收窄续 (清单 5)。
        # seed195 pair18 208/42、
        # dnf14 254/140, seed196 pair18
        # 36/6 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase146: 新种子收窄续 (清单 5)。
        # seed197 pair18 486/190、
        # dnf14 132/26, seed198 pair18
        # 36/6 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase147: 新种子收窄续 (清单 5)。
        # seed199 pair18 422/104、
        # dnf14 326/124, seed200 pair18
        # 422/134 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase148: 新种子收窄续 (清单 5)。
        # seed201 pair18 442/83、
        # dnf14 115/55, seed202 pair18
        # 226/49 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase149: 新种子收窄续 (清单 5)。
        # seed203 pair18 358/110、
        # dnf14 258/156, seed204 pair18
        # 362/103 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase150: 新种子收窄续 (清单 5)。
        # seed205 pair18 370/154、
        # dnf14 325/270, seed206 pair18
        # 156/85 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase151: 新种子收窄续 (清单 5)。
        # seed207 pair18 250/48、
        # dnf14 377/113, seed208 pair18
        # 398/130 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase152: 新种子收窄续 (清单 5)。
        # seed209 pair18 210/174、
        # dnf14 278/57, seed210 pair18
        # 374/85 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase153: 新种子收窄续 (清单 5)。
        # seed211 pair18 320/62、
        # dnf14 429/91, seed212 pair18
        # 36/6 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase154: 新种子收窄续 (清单 5)。
        # seed213 pair18 238/95、
        # dnf14 326/100, seed214 pair18
        # 1150/135 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase155: 新种子收窄续 (清单 5)。
        # seed215 pair18 414/82、
        # dnf14 262/93, seed216 pair18
        # 376/142 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase156: 新种子收窄续 (清单 5)。
        # seed217 pair18 36/6、
        # dnf14 195/49, seed218 pair18
        # 438/81 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase157: 新种子收窄续 (清单 5)。
        # seed219 pair18 36/6、
        # dnf14 390/119, seed220 pair18
        # 310/125 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase158: 新种子收窄续 (清单 5)。
        # seed221 pair18 228/70、
        # dnf14 275/38, seed222 pair18
        # 350/90 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase159: 新种子收窄续 (清单 5)。
        # seed223 pair18 430/71、
        # dnf14 264/163, seed224 pair18
        # 244/47 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase160: 新种子收窄续 (清单 5)。
        # seed225 pair18 422/121、
        # dnf14 290/106, seed226 pair18
        # 306/121 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase161: 新种子收窄续 (清单 5)。
        # seed227 pair18 482/176、
        # dnf14 318/71, seed228 pair18
        # 36/6 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase162: 新种子收窄续 (清单 5)。
        # seed229 pair18 298/135、
        # dnf14 314/80, seed230 pair18
        # 278/118 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase163: 新种子收窄续 (清单 5)。
        # seed231 pair18 304/73、
        # dnf14 163/55, seed232 pair18
        # 234/48 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase164: 新种子收窄续 (清单 5)。
        # seed233 pair18 558/90、
        # dnf14 355/94, seed234 pair18
        # 444/130 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase165: 新种子收窄续 (清单 5)。
        # seed235 pair18 394/145、
        # dnf14 187/49, seed236 pair18
        # 36/6 达最优形 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase166: 新种子收窄续 (清单 5)。
        # seed237 pair18 358/133、
        # dnf14 450/131, seed238 pair18
        # 414/78 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase167: 新种子收窄续 (清单 5)。
        # seed239 pair18 290/176、
        # dnf14 156/96, seed240 pair18
        # 1054/65 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase168: 新种子收窄续 (清单 5)。
        # seed241 pair18 574/120、
        # dnf14 161/77, seed242 pair18
        # 246/83 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase169: 新种子收窄续 (清单 5)。
        # seed243 pair18 36/6 达最优形、
        # dnf14 204/43, seed244 pair18
        # 430/92 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase170: 新种子收窄续 (清单 5)。
        # seed245 pair18 148/70、
        # dnf14 186/51, seed246 pair18
        # 254/96 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase171: 新种子收窄续 (清单 5)。
        # seed247 pair18 298/93、
        # dnf14 91/24, seed248 pair18
        # 798/116 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase172: 新种子收窄续 (清单 5)。
        # seed249 pair18 36/6 达最优形、
        # dnf14 252/55, seed250 pair18
        # 100/56 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase173: 新种子收窄续 (清单 5)。
        # seed251 pair18 226/59、
        # dnf14 216/37, seed252 pair18
        # 222/70 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase174: 新种子收窄续 (清单 5)。
        # seed253 pair18 36/6 达最优形、
        # dnf14 126/55, seed254 pair18
        # 286/90 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase175: 新种子收窄续 (清单 5)。
        # seed255 pair18 310/151、
        # dnf14 264/163, seed256 pair18
        # 362/106 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase176: 新种子收窄续 (清单 5)。
        # seed257 pair18 36/6 达最优形、
        # dnf14 208/54, seed258 pair18
        # 822/51 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase177: 新种子收窄续 (清单 5)。
        # seed259 pair18 450/233、
        # dnf14 522/89, seed260 pair18
        # 366/139 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase178: 新种子收窄续 (清单 5)。
        # seed261 pair18 710/77、
        # dnf14 348/102, seed262 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase179: 新种子收窄续 (清单 5)。
        # seed263 pair18 488/109、
        # dnf14 433/58, seed264 pair18
        # 262/122 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase180: 新种子收窄续 (清单 5)。
        # seed265 pair18 750/101、
        # dnf14 262/94, seed266 pair18
        # 240/77 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase181: 新种子收窄续 (清单 5)。
        # seed267 pair18 550/122、
        # dnf14 210/121, seed268 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase182: 新种子收窄续 (清单 5)。
        # seed269 pair18 294/157、
        # dnf14 171/31, seed270 pair18
        # 582/105 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase183: 新种子收窄续 (清单 5)。
        # seed271 pair18 510/127、
        # dnf14 137/33, seed272 pair18
        # 290/160 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase184: 新种子收窄续 (清单 5)。
        # seed273 pair18 198/72、
        # dnf14 228/56, seed274 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase185: 新种子收窄续 (清单 5)。
        # seed275 pair18 266/106、
        # dnf14 249/54, seed276 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase186: 新种子收窄续 (清单 5)。
        # seed277 pair18 382/78、
        # dnf14 106/39, seed278 pair18
        # 554/103 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase187: 新种子收窄续 (清单 5)。
        # seed279 pair18 510/82、
        # dnf14 214/36, seed280 pair18
        # 256/43 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase188: 新种子收窄续 (清单 5)。
        # seed281 pair18 272/94、
        # dnf14 264/94, seed282 pair18
        # 286/99 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase189: 新种子收窄续 (清单 5)。
        # seed283 pair18 322/157、
        # dnf14 209/96, seed284 pair18
        # 426/129 (pair 失效面种子
        # 相关, 登记评估面); 四盆地
        # 口径不变。
        # phase190: 新种子收窄续 (清单 5)。
        # seed285 pair18 324/152、
        # dnf14 259/93, seed286 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase191: 新种子收窄续 (清单 5)。
        # seed287 pair18 214/54、
        # dnf14 175/42, seed288 pair18
        # 36/6 达最优形 (pair 失效面
        # 种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase192: 新种子收窄续 (清单 5)。
        # seed289 pair18 36/6 达最优形、
        # dnf14 291/118, seed290 pair18
        # 282/93 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase193: 新种子收窄续 (清单 5)。
        # seed291 pair18 1182/64、
        # dnf14 230/64, seed292 pair18
        # 542/64 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase194: 新种子收窄续 (清单 5)。
        # seed293 pair18 576/88、
        # dnf14 237/42, seed294 pair18
        # 250/97 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase195: 新种子收窄续 (清单 5)。
        # seed295 pair18 290/139、
        # dnf14 413/112, seed296 pair18
        # 262/89 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase196: 新种子收窄续 (清单 5)。
        # seed297 pair18 36/6、
        # dnf14 194/55, seed298 pair18
        # 350/87 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase197: 新种子收窄续 (清单 5)。
        # seed299 pair18 36/6、
        # dnf14 253/31, seed300 pair18
        # 36/6 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase198: 新种子收窄续 (清单 5)。
        # seed301 pair18 514/109、
        # dnf14 291/156, seed302 pair18
        # 422/168 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase199: 新种子收窄续 (清单 5)。
        # seed303 pair18 212/121、
        # dnf14 304/63, seed304 pair18
        # 242/55 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase200: 新种子收窄续 (清单 5)。
        # seed305 pair18 580/94、
        # dnf14 383/97, seed306 pair18
        # 262/113 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase201: 新种子收窄续 (清单 5)。
        # seed307 pair18 36/6、
        # dnf14 246/37, seed308 pair18
        # 494/152 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase202: 新种子收窄续 (清单 5)。
        # seed309 pair18 438/122、
        # dnf14 370/202, seed310 pair18
        # 294/191 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase203: 新种子收窄续 (清单 5)。
        # seed311 pair18 36/6、
        # dnf14 188/87, seed312 pair18
        # 36/6 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase204: 新种子收窄续 (清单 5)。
        # seed313 pair18 410/119、
        # dnf14 183/96, seed314 pair18
        # 486/48 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase205: 新种子收窄续 (清单 5)。
        # seed315 pair18 346/122、
        # dnf14 216/31, seed316 pair18
        # 192/64 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase206: 新种子收窄续 (清单 5)。
        # seed317 pair18 406/136、
        # dnf14 135/33, seed318 pair18
        # 266/110 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase207: 新种子收窄续 (清单 5)。
        # seed319 pair18 378/122、
        # dnf14 205/42, seed320 pair18
        # 350/131 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase208: 新种子收窄续 (清单 5)。
        # seed321 pair18 294/124、
        # dnf14 177/116, seed322 pair18
        # 314/124 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase209: 新种子收窄续 (清单 5)。
        # seed323 pair18 238/55、
        # dnf14 207/144, seed324 pair18
        # 672/103 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase210: 新种子收窄续 (清单 5)。
        # seed325 pair18 230/52、
        # dnf14 133/56, seed326 pair18
        # 36/6 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase211: 新种子收窄续 (清单 5)。
        # seed327 pair18 36/6、
        # dnf14 305/76, seed328 pair18
        # 472/81 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase212: 新种子收窄续 (清单 5)。
        # seed329 pair18 36/6、
        # dnf14 262/114, seed330 pair18
        # 798/98 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase213: 新种子收窄续 (清单 5)。
        # seed331 pair18 36/6、
        # dnf14 383/103, seed332 pair18
        # 334/96 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase214: 新种子收窄续 (清单 5)。
        # seed333 pair18 36/6、
        # dnf14 483/286, seed334 pair18
        # 258/88 (pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase215: 新种子收窄续 (清单 5)。
        # seed335 pair18 354/93、
        # dnf14 194/46, seed336 pair18
        # 566/94 (两 pair 均远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase216: 新种子收窄续 (清单 5)。
        # seed337 pair18 342/105、
        # dnf14 256/41, seed338 pair18
        # 182/50 (两 pair 均远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase217: 新种子收窄续 (清单 5)。
        # seed339 pair18 36/6 达最优形、
        # dnf14 199/84, seed340 pair18
        # 394/142 (一达最优一远离,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase218: 新种子收窄续 (清单 5)。
        # seed341 pair18 36/6 达最优形、
        # dnf14 270/132, seed342 pair18
        # 216/49 (一达最优一远离,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase219: 新种子收窄续 (清单 5)。
        # seed343 pair18 344/126、
        # dnf14 192/46, seed344 pair18
        # 286/121 (双远离最优形 36,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase220: 新种子收窄续 (清单 5)。
        # seed345 pair18 36/6 达最优形、
        # dnf14 200/54, seed346 pair18
        # 480/60 (一达最优一远离,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase221: 新种子收窄续 (清单 5)。
        # seed347 pair18 36/6、dnf14 325/94,
        # seed348 pair18 36/6 (双达最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase222: 新种子收窄续 (清单 5)。
        # seed349 pair18 266/113、dnf14 239/55,
        # seed350 pair18 36/6 (一远离一达最优,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase223: 新种子收窄续 (清单 5)。
        # seed351 pair18 226/70、dnf14 242/164,
        # seed352 pair18 36/6 (一远离一达最优,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase224: 新种子收窄续 (清单 5)。
        # seed353 pair18 358/121、dnf14 234/54,
        # seed354 pair18 286/95 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase225: 新种子收窄续 (清单 5)。
        # seed355 pair18 258/231、dnf14 440/240,
        # seed356 pair18 308/106 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase226: 新种子收窄续 (清单 5)。
        # seed357 pair18 318/128、dnf14 130/31,
        # seed358 pair18 486/41 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase227: 新种子收窄续 (清单 5)。
        # seed359 pair18 330/104、dnf14 336/88,
        # seed360 pair18 468/98 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase228: 新种子收窄续 (清单 5)。
        # seed361 pair18 36/6 (最优形)、dnf14 250/130,
        # seed362 pair18 230/98 (远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase229: 新种子收窄续 (清单 5)。
        # seed363 pair18 258/135、dnf14 276/119,
        # seed364 pair18 498/91 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase230: 新种子收窄续 (清单 5)。
        # seed365 pair18 582/119、dnf14 222/182,
        # seed366 pair18 312/113 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase231: 新种子收窄续 (清单 5)。
        # seed367 pair18 36/6、dnf14 202/133,
        # seed368 pair18 36/6 (双达最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase232: 新种子收窄续 (清单 5)。
        # seed369 pair18 738/105、dnf14 235/95,
        # seed370 pair18 210/101 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase233: 新种子收窄续 (清单 5)。
        # seed371 pair18 534/110、dnf14 232/90,
        # seed372 pair18 36/6 (一远离一最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase234: 新种子收窄续 (清单 5)。
        # seed373 pair18 36/6、dnf14 250/80,
        # seed374 pair18 342/92 (一最优一远离形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase235: 新种子收窄续 (清单 5)。
        # seed375 pair18 226/80、dnf14 282/141,
        # seed376 pair18 386/138 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase236: 新种子收窄续 (清单 5)。
        # seed377 pair18 698/111、dnf14 602/85,
        # seed378 pair18 486/67 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase237: 新种子收窄续 (清单 5)。
        # seed379 pair18 370/140、dnf14 244/54,
        # seed380 pair18 230/79 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase238: 新种子收窄续 (清单 5)。
        # seed381 pair18 286/115、dnf14 232/31,
        # seed382 pair18 662/123 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase239: 新种子收窄续 (清单 5)。
        # seed383 pair18 272/147、dnf14 402/95,
        # seed384 pair18 834/118 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase240: 新种子收窄续 (清单 5)。
        # seed385 pair18 244/71、dnf14 230/48,
        # seed386 pair18 36/6 达最优形
        # (一远一达, pair 失效面种子相关,
        # 登记评估面); 四盆地口径不变。
        # phase241: 新种子收窄续 (清单 5)。
        # seed387 pair18 36/6、dnf14 122/55,
        # seed388 pair18 36/6 双达最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase242: 新种子收窄续 (清单 5)。
        # seed389 pair18 332/131、dnf14 276/119,
        # seed390 pair18 366/115 (双远离最优形,
        # pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase243: 新种子收窄续 (清单 5)。
        # seed391 pair18 36/6、dnf14 368/84,
        # seed392 pair18 36/6 双达最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase244: 新种子收窄续 (清单 5)。
        # seed393 pair18 478/135、dnf14 299/98,
        # seed394 pair18 598/67 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase245: 新种子收窄续 (清单 5)。
        # seed395 pair18 1190/99、dnf14 229/85,
        # seed396 pair18 314/87 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase246: 新种子收窄续 (清单 5)。
        # seed397 pair18 218/54、dnf14 241/101,
        # seed398 pair18 350/192 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase247: 新种子收窄续 (清单 5)。
        # seed399 pair18 188/110、dnf14 235/129,
        # seed400 pair18 208/54 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase248: 新种子收窄续 (清单 5)。
        # seed401 pair18 36/6 达最优形、dnf14 248/77,
        # seed402 pair18 292/73 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase249: 新种子收窄续 (清单 5)。
        # seed403 pair18 130/152、dnf14 755/90,
        # seed404 pair18 204/44 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase250: 新种子收窄续 (清单 5)。
        # seed405 pair18 36/6 达最优形、dnf14 324/239,
        # seed406 pair18 370/157 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase251: 新种子收窄续 (清单 5)。
        # seed407 pair18 36/6 达最优形、dnf14 344/113,
        # seed408 pair18 36/6 双达最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase252: 新种子收窄续 (清单 5)。
        # seed409 pair18 36/6 达最优形、dnf14 182/71,
        # seed410 pair18 36/6 双达最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase253: 新种子收窄续 (清单 5)。
        # seed411 pair18 36/6 达最优形、dnf14 206/56,
        # seed412 pair18 214/77 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase254: 新种子收窄续 (清单 5)。
        # seed413 pair18 242/83、dnf14 109/56,
        # seed414 pair18 240/120 双远离最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase255: 新种子收窄续 (清单 5)。
        # seed415 pair18 378/88、dnf14 389/140,
        # seed416 pair18 36/6 一远一达最优形
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase256: 新种子收窄续 (清单 5)。
        # seed417 pair18 36/6、dnf14 169/87,
        # seed418 pair18 198/135 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase257: 新种子收窄续 (清单 5)。
        # seed419 pair18 250/54、dnf14 367/95,
        # seed420 pair18 36/6 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase258: 新种子收窄续 (清单 5)。
        # seed421 pair18 390/85、dnf14 197/54,
        # seed422 pair18 316/110 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase259: 新种子收窄续 (清单 5)。
        # seed423 pair18 292/97、dnf14 313/87,
        # seed424 pair18 294/92 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase260: 新种子收窄续 (清单 5)。
        # seed425 pair18 36/6 达最优形、
        # dnf14 200/25, seed426 pair18
        # 342/85 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase261: 新种子收窄续 (清单 5)。
        # seed427 pair18 258/144 远离、
        # dnf14 247/54, seed428 pair18
        # 36/6 达最优形, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase262: 新种子收窄续 (清单 5)。
        # seed429 pair18 386/153 远离、
        # dnf14 120/55, seed430 pair18
        # 464/90 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase263: 新种子收窄续 (清单 5)。
        # seed431 pair18 254/58 远离、
        # dnf14 438/71, seed432 pair18
        # 340/132 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase264: 新种子收窄续 (清单 5)。
        # seed433 pair18 294/103 远离、
        # dnf14 186/43, seed434 pair18
        # 366/72 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase265: 新种子收窄续 (清单 5)。
        # seed435 pair18 218/87 远离、
        # dnf14 222/21, seed436 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase266: 新种子收窄续 (清单 5)。
        # seed437 pair18 200/114 远离、
        # dnf14 217/49, seed438 pair18
        # 292/109 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase267: 新种子收窄续 (清单 5)。
        # seed439 pair18 486/134 远离、
        # dnf14 351/38, seed440 pair18
        # 244/89 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase268: 新种子收窄续 (清单 5)。
        # seed441 pair18 288/124 远离、
        # dnf14 214/38, seed442 pair18
        # 390/133 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase269: 新种子收窄续 (清单 5)。
        # seed443 pair18 36/6 达最优、
        # dnf14 316/102, seed444 pair18
        # 36/6 达最优, 双达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase270: 新种子收窄续 (清单 5)。
        # seed445 pair18 366/178 远离、
        # dnf14 83/39, seed446 pair18
        # 386/223 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase271: 新种子收窄续 (清单 5)。
        # seed447 pair18 306/133 远离、
        # dnf14 392/119, seed448 pair18
        # 430/115 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase272: 新种子收窄续 (清单 5)。
        # seed449 pair18 502/48 远离、
        # dnf14 256/70, seed450 pair18
        # 218/83 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase273: 新种子收窄续 (清单 5)。
        # seed451 pair18 1218/141 远离、
        # dnf14 494/120, seed452 pair18
        # 278/78 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase274: 新种子收窄续 (清单 5)。
        # seed453 pair18 228/50 远离、
        # dnf14 255/36, seed454 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase275: 新种子收窄续 (清单 5)。
        # seed455 pair18 36/6 达最优、
        # dnf14 350/227, seed456 pair18
        # 320/110 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase276: 新种子收窄续 (清单 5)。
        # seed457 pair18 148/79 远离、
        # dnf14 177/128, seed458 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase277: 新种子收窄续 (清单 5)。
        # seed459 pair18 212/78 远离、
        # dnf14 259/151, seed460 pair18
        # 398/96 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase278: 新种子收窄续 (清单 5)。
        # seed461 pair18 516/240 远离、
        # dnf14 213/42, seed462 pair18
        # 386/127 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase279: 新种子收窄续 (清单 5)。
        # seed463 pair18 310/131 远离、
        # dnf14 224/232, seed464 pair18
        # 362/101 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase280: 新种子收窄续 (清单 5)。
        # seed465 pair18 204/84 远离、
        # dnf14 244/126, seed466 pair18
        # 504/264 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase281: 新种子收窄续 (清单 5)。
        # seed467 pair18 36/6 达最优、
        # dnf14 193/76, seed468 pair18
        # 238/150 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase282: 新种子收窄续 (清单 5)。
        # seed469 pair18 36/6 达最优、
        # dnf14 172/31, seed470 pair18
        # 218/55 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase283: 新种子收窄续 (清单 5)。
        # seed471 pair18 36/6 达最优、
        # dnf14 174/33, seed472 pair18
        # 36/6 达最优, 双达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase284: 新种子收窄续 (清单 5)。
        # seed473 pair18 374/88 远离、
        # dnf14 231/25, seed474 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase285: 新种子收窄续 (清单 5)。
        # seed475 pair18 188/72 远离、
        # dnf14 594/90, seed476 pair18
        # 408/125 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase286: 新种子收窄续 (清单 5)。
        # seed477 pair18 546/65 远离、
        # dnf14 323/100, seed478 pair18
        # 318/89 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase287: 新种子收窄续 (清单 5)。
        # seed479 pair18 420/172 远离、
        # dnf14 310/112, seed480 pair18
        # 386/93 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase288: 新种子收窄续 (清单 5)。
        # seed481 pair18 36/6 达最优形、
        # dnf14 281/86, seed482 pair18
        # 340/113 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase289: 新种子收窄续 (清单 5)。
        # seed483 pair18 36/6 达最优形、
        # dnf14 438/203, seed484 pair18
        # 284/138 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase290: 新种子收窄续 (清单 5)。
        # seed485 pair18 188/119 远离、
        # dnf14 539/96, seed486 pair18
        # 514/184 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase291: 新种子收窄续 (清单 5)。
        # seed487 pair18 462/188 远离、
        # dnf14 319/145, seed488 pair18
        # 396/128 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase292: 新种子收窄续 (清单 5)。
        # seed489 pair18 424/102 远离、
        # dnf14 180/69, seed490 pair18
        # 318/130 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase293: 新种子收窄续 (清单 5)。
        # seed491 pair18 232/54 远离、
        # dnf14 152/59, seed492 pair18
        # 366/81 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase294: 新种子收窄续 (清单 5)。
        # seed493 pair18 36/6 达最优形、
        # dnf14 159/55, seed494 pair18
        # 246/150 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase295: 新种子收窄续 (清单 5)。
        # seed495 pair18 258/81 远离、
        # dnf14 294/102, seed496 pair18
        # 36/6 达最优形, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase296: 新种子收窄续 (清单 5)。
        # seed497 pair18 166/50 远离、
        # dnf14 203/54, seed498 pair18
        # 306/105 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase297: 新种子收窄续 (清单 5)。
        # seed499 pair18 36/6 达最优形、
        # dnf14 209/25, seed500 pair18
        # 226/77 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase298: 新种子收窄续 (清单 5)。
        # seed501 pair18 330/134 远离、
        # dnf14 312/33, seed502 pair18
        # 370/91 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase299: 新种子收窄续 (清单 5)。
        # seed503 pair18 218/67 远离、
        # dnf14 270/88, seed504 pair18
        # 300/105 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase300: 新种子收窄续 (清单 5)。
        # seed505 pair18 36/6 达最优形、
        # dnf14 329/88, seed506 pair18
        # 408/111 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase301: 新种子收窄续 (清单 5)。
        # seed507 pair18 334/61 远离、
        # dnf14 184/31, seed508 pair18
        # 180/97 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase302: 新种子收窄续 (清单 5)。
        # seed509 pair18 36/6 达最优形、
        # dnf14 233/27, seed510 pair18
        # 182/161 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase303: 新种子收窄续 (清单 5)。
        # seed511 pair18 268/61 远离、
        # dnf14 181/67, seed512 pair18
        # 878/45 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase304: 新种子收窄续 (清单 5)。
        # seed513 pair18 228/70 远离、
        # dnf14 363/95, seed514 pair18
        # 302/100 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase305: 新种子收窄续 (清单 5)。
        # seed515 pair18 238/87 远离、
        # dnf14 366/113, seed516 pair18
        # 428/92 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase306: 新种子收窄续 (清单 5)。
        # seed517 pair18 36/6 达最优、
        # dnf14 289/88, seed518 pair18
        # 190/64 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase307: 新种子收窄续 (清单 5)。
        # seed519 pair18 262/94 远离、
        # dnf14 334/81, seed520 pair18
        # 402/91 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase308: 新种子收窄续 (清单 5)。
        # seed521 pair18 36/6 达最优、
        # dnf14 239/74, seed522 pair18
        # 36/6 达最优, 双达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase309: 新种子收窄续 (清单 5)。
        # seed523 pair18 36/6 达最优、
        # dnf14 176/76, seed524 pair18
        # 36/6 达最优, 双达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase310: 新种子收窄续 (清单 5)。
        # seed525 pair18 382/102 远离、
        # dnf14 234/85, seed526 pair18
        # 264/94 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase311: 新种子收窄续 (清单 5)。
        # seed527 pair18 198/145 远离、
        # dnf14 586/96, seed528 pair18
        # 256/164 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase312: 新种子收窄续 (清单 5)。
        # seed529 pair18 454/92 远离、
        # dnf14 409/95, seed530 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase313: 新种子收窄续 (清单 5)。
        # seed531 pair18 36/6 达最优、
        # dnf14 513/131, seed532 pair18
        # 1406/48 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase314: 新种子收窄续 (清单 5)。
        # seed533 pair18 36/6 达最优、
        # dnf14 292/80, seed534 pair18
        # 254/103 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase315: 新种子收窄续 (清单 5)。
        # seed535 pair18 36/6 达最优、
        # dnf14 193/75, seed536 pair18
        # 330/130 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase316: 新种子收窄续 (清单 5)。
        # seed537 pair18 202/54 远离、
        # dnf14 125/56, seed538 pair18
        # 224/74 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase317: 新种子收窄续 (清单 5)。
        # seed539 pair18 124/59 远离、
        # dnf14 874/29, seed540 pair18
        # 582/107 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase318: 新种子收窄续 (清单 5)。
        # seed541 pair18 284/101 远离、
        # dnf14 504/77, seed542 pair18
        # 646/67 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase319: 新种子收窄续 (清单 5)。
        # seed543 pair18 654/103 远离、
        # dnf14 247/189, seed544 pair18
        # 36/6 达最优, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase320: 新种子收窄续 (清单 5)。
        # seed545 pair18 830/48 远离、
        # dnf14 281/123, seed546 pair18
        # 592/81 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase321: 新种子收窄续 (清单 5)。
        # seed547 pair18 142/95 远离、
        # dnf14 255/24, seed548 pair18
        # 514/87 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase322: 新种子收窄续 (清单 5)。
        # seed549 pair18 386/141 远离、
        # dnf14 439/53, seed550 pair18
        # 258/120 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase323: 新种子收窄续 (清单 5)。
        # seed551 pair18 210/30 远离、
        # dnf14 314/130, seed552 pair18
        # 1010/101 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase324: 新种子收窄续 (清单 5)。
        # seed553 pair18 36/6 达最优形、
        # dnf14 242/30, seed554 pair18
        # 566/126 远离, 一达一远
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase325: 新种子收窄续 (清单 5)。
        # seed555 pair18 218/72 远离、
        # dnf14 250/55, seed556 pair18
        # 36/6 达最优形, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase326: 新种子收窄续 (清单 5)。
        # seed557 pair18 390/112 远离、
        # dnf14 188/54, seed558 pair18
        # 36/6 达最优形, 一远一达
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        # phase327: 新种子收窄续 (清单 5)。
        # seed559 pair18 350/179 远离、
        # dnf14 299/73, seed560 pair18
        # 222/65 远离, 双远离
        # (pair 失效面种子相关, 登记评估面);
        # 四盆地口径不变。
        def _tie(d, li):
            if d == 1:
                return (li, 0)
            if d == -1:
                return (-li, 0)
            if d == 3:
                return (li % 2, li)
            return (li % 3, li)

        for _dir in (1, -1, 3, 4):
            if _dir == -1 and best[0] <= 256:
                break
            if _dir == 3 and best[0] <= 320:
                break
            if _dir == 4 and best[0] <= 448:
                break
            cur = cand_best
            cur_order = cand_order
            for _cycle in range(3):
                _k = 6 if _cycle < 2 else \
                    (10 if cur[0] > 320 else 8)
                if _cycle >= 2 and cur[0] <= 256:
                    break
                for _ in range(4):
                    order = sorted(
                        essential,
                        key=lambda li: (-cur[3][li],
                               _tie(_dir, li))) \
                        + [i for i in range(len(leaves))
                           if i not in ess_set]
                    if tuple(order) in tried:
                        break
                    tried.add(tuple(order))
                    r = attempt(order)
                    if r is None or (r[0], r[1]) \
                            >= (cur[0], cur[1]):
                        break
                    cur = r
                    cur_order = order
                    if (r[0], r[1]) < (best[0], best[1]):
                        best = r
                # phase84: 前移精修 (清单 5 sifting 余面
                # 再收窄)。计数序停在局部最优时, 每轮取
                # cur 计数最高 6 叶 (phase85 top-K 扩面,
                # 同数按叶序) 各前移
                # 至序首试建, 取节点严格改善最佳者续轮,
                # 至多 4 轮、无节点改善即停 (序列化同节
                # 点改善不续, 防等值游走)。种子/计数/序
                # 皆函数确定 (救援不入种子不变), 等价
                # 异形逐字相同; 仅计数序触发面内追加
                # 至多 24 次试建, 小函数/救援小形不变。
                # phase85 评估: 非序首插入位置 (1/2) 实测
                # 无收益 (贪心路径甚至略差) 不落地; top-K
                # 2->6 与轮数扩面对比后取 K=6/4 轮 (11 例
                # 面总节点 9147->4587, 试建 112->278)。
                # mux32 计数序 72 节点经 b3/b2 前移降至
                # 63 (地址叶全居前最优序)。全超预算救援
                # 种子计数序评估未落地: 救援最佳已局部
                # 最优的实测面 (mux+随机对/DNF) 计数序
                # 只增试建无改善, 且种子语法依赖, 故
                # 救援面口径不变如实登记。
                for _ in range(4):
                    top = sorted(
                        essential,
                        key=lambda li: (-cur[3][li],
                               _tie(_dir, li)))[:_k]
                    pick = None
                    for li in top:
                        if cur_order[0] == li:
                            continue
                        order = [li] + [i for i in cur_order
                                        if i != li]
                        if tuple(order) in tried:
                            continue
                        tried.add(tuple(order))
                        r = attempt(order)
                        if r is not None and r[0] < cur[0] \
                                and (pick is None
                                     or (r[0], r[1])
                                     < (pick[0][0],
                                        pick[0][1])):
                            pick = (r, order)
                    if pick is None:
                        break
                    cur, cur_order = pick
                    if (cur[0], cur[1]) < (best[0], best[1]):
                        best = cur
    if best is None:
        return ('rpn', canon(stack[0], False))
    return ('rpn', best[1])

def registry_semantic_key(kind, a, b, c, d):
    """phase54 (清单 6): registry 语义重复登记对账键。

    kind5 level (sens 序 + category 集展开: c0 c1 /
    c1 c0 / c0.c1 同值)、kind6 range (两端 level 语义,
    b 空 = 高端同低端: s0:c0,c1 与 s0:c1,c0-s0:c0.c1
    同值)、kind9/10 constraint/validatetrans (class +
    perms 掩码数值 + 名集 + expr 逻辑规范形 (phase55-58:
    and/or 交换/结合/幂等 + 否定下推 + 吸收/互补/
    eq-neq 极性等价同值) +
    values 集; 掩码前导零/名序/空白/values 段序/c 槽
    树在场与否皆非语义面) 同值异形即双份登记。合法
    多记录不属本面: level 同 sens 异 category 集、
    range 异端点、constraint 同 class 同 perms 异 expr
    (policydb constraint 链表多条目) 键互异不报。
    kind1 common 权限表序决定位序, 同集异序为冲突
    登记 (phase53 同键冲突面) 非同值, 本面不合并
    (phase55 评估结论)。畸形登记返回 None 跳过本面
    (形态/引用/语义面对账拒绝, 不双报)。
    只拒绝双份登记, 不参与放行决策 (只放行铁律)。
    C uk_registry_semantic_dup_check / Rust
    registry_semantic_key 同口径。"""
    if kind == 5:
        if not _reg_num(a, 's', 15):
            return None
        cats, err = _reg_cat_set(b, ' ')
        if err:
            return None
        return (5, int(a[1:]), frozenset(cats))
    if kind == 6:
        lo, err = _reg_level_sem(a)
        if err:
            return None
        hi, err = _reg_level_sem(b if b else a)
        if err:
            return None
        return (6, (lo[0], frozenset(lo[1])),
                (hi[0], frozenset(hi[1])))
    if kind in (9, 10):
        if not b.startswith('perms=0x'):
            return None
        rest = b[len('perms=0x'):]
        i = 0
        while i < len(rest) and rest[i] in \
                '0123456789abcdefABCDEF':
            i += 1
        if not i:
            return None
        mask = int(rest[:i], 16)
        if mask > 0xffffffff:
            return None
        tail = rest[i:]
        names = None
        if tail.startswith('['):
            j = tail.find(']')
            if j < 0:
                return None
            inner = tail[1:j]
            names = frozenset(inner.split(',')) if inner \
                else frozenset()
            if inner and len(names) != len(inner.split(',')):
                return None
            if len(names) != bin(mask).count('1'):
                return None
            tail = tail[j + 1:]
        if tail and not tail.startswith(' '):
            return None
        i = b.find(' expr=')
        expr = b[i + 6:] if i >= 0 else ''
        values = None
        j = expr.find(' values=')
        if j >= 0:
            parsed, err = _reg_values_error(expr[j + 8:], None)
            if err:
                return None
            values = frozenset(
                (ns, nm, val) for ns, tab in parsed.items()
                for nm, val in tab.items())
            expr = expr[:j]
        elif ' values=' in b:
            return None
        return (kind, a, mask, names,
                _reg_expr_canon(expr), values)
    return None

class Reader:
    def __init__(self, data):
        self.d = data; self.o = 0
        self.utf8_errors = 0  # 本体 phase37: 非法 UTF-8 计数
    def take(self, n):
        if self.o + n > len(self.d): raise ValueError("truncated at byte %d" % self.o)
        b = self.d[self.o:self.o+n]; self.o += n; return b
    def u8(self):  return struct.unpack('<B', self.take(1))[0]
    def u16(self): return struct.unpack('<H', self.take(2))[0]
    def u32(self): return struct.unpack('<I', self.take(4))[0]
    def u64(self): return struct.unpack('<Q', self.take(8))[0]
    def s(self):
        n = self.u16(); b = self.take(n)
        try:
            return b.decode('utf-8')
        except UnicodeDecodeError:
            # 本体 phase37: 非法 UTF-8 正典对账 (三方同
            # 口径): replace 折叠 U+FFFD 与 C 字节分叉,
            # 计数供 check() 报错; 串本身仍 replace 保留
            self.utf8_errors += 1
            return b.decode('utf-8', 'replace')

class Policy:
    def __init__(self, path):
        self.path = path
        self.d = open(path, 'rb').read()
        r = Reader(self.d)
        self._rdr = r  # 本体 phase37: utf8_errors 供 check()
        self.pad_errors = []  # 本体 phase31: pad/保留字节非零登记
        self.magic, self.fmt, self.policyvers, self.flags = r.u32(), r.u32(), r.u32(), r.u32()
        if self.magic != UKP_MAGIC or self.fmt != 1: raise ValueError("not a UKP v1 file")
        if self.flags & ~0xff: raise ValueError("unknown UKP flags 0x%x" % self.flags)  # phase21 三方篡改对拍, 与 C 加载器同口径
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
        self.class_nids = []
        for i in range(self.nclass):
            nid, n = r.u32(), r.u16()
            ps = [r.u32() for _ in range(n)]
            self.class_nids.append(nid)
            self.classes.append((self.pool[nid] if nid < self.npool else self.classnames[i], ps))
        self.bools = []
        self.bool_nids = []
        for i in range(self.nbool):
            nid, val = r.u32(), r.u8()
            self.bool_nids.append(nid)
            self.bools.append((self.pool[nid] if nid < self.npool else self.boolnames[i], val))
        self.conds = []                   # [(boolid, expect, negate)]
        for _ in range(self.ncond):
            n, _pad = r.u16(), r.u16()
            if _pad: self.pad_errors.append("cond pad 非零")
            ts = []
            for _ in range(n):
                bid, expect, negate, _p = r.u32(), r.u8(), r.u8(), r.u16()
                if _p: self.pad_errors.append("term pad 非零")
                ts.append((bid, expect, negate))
            self.conds.append(ts)
        self.rules = []
        for _ in range(self.nrule):
            src, tgt, cls, mask, cond, kind = r.u32(), r.u32(), r.u32(), r.u64(), r.u32(), r.u8()
            if any(r.take(3)): self.pad_errors.append("rule pad 非零")
            self.rules.append(dict(src=src, tgt=tgt, cls=cls, mask=mask, cond=cond, kind=kind))
        self.ctxs = []
        for _ in range(self.nctx):
            name = r.s(); ty = r.u32(); self.ctxs.append((name, ty))
        self.paths = []
        for _ in range(self.npath):
            pat = r.s(); cx = r.u32(); mode = r.u8()
            if any(r.take(3)): self.pad_errors.append("path pad 非零")
            self.paths.append((pat, cx, mode))
        # ---- 可选尾段: 扩展权限 (flags & UKP_FLAG_XPERM) ----
        # 老 UKP v1 文件 flags=1, 无此段, 字节级不变; 新段追加在路径标签之后。
        self.xperms = []
        if self.flags & UKP_FLAG_XPERM:
            nx = r.u32()
            for _ in range(nx):
                src, tgt, cls, specified, driver, kind, _pad, cond = r.u32(), r.u32(), r.u32(), r.u8(), r.u8(), r.u8(), r.u8(), r.u32()
                if _pad: self.pad_errors.append("xperm pad 非零")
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
                ptype = r.u8(); nvals = r.u8()
                if any(r.take(1)): self.pad_errors.append("propcon 保留字节非零")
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
                name = r.s(); otype = r.u32(); match = r.u8()
                if any(r.take(3)): self.pad_errors.append("nametrans pad 非零")
                self.nametrans.append(dict(src=src, tgt=tgt, cls=cls, name=name,
                                           otype=otype, match=match))
        # ---- 可选尾段 5: RBAC (flags & UKP_FLAG_RBAC) 只登记校验 ----
        self.roles, self.users = [], []
        self.roletype, self.userrole, self.typebounds = [], [], []
        if self.flags & UKP_FLAG_RBAC:
            self.roles = [r.s() for _ in range(r.u32())]
            self.users = [r.s() for _ in range(r.u32())]
            self.roletype = [(r.u32(), r.u32()) for _ in range(r.u32())]
            self.userrole = [(r.u32(), r.u32()) for _ in range(r.u32())]
            self.typebounds = [(r.u32(), r.u32()) for _ in range(r.u32())]
        # ---- 可选尾段 6: 登记表 (flags & UKP_FLAG_REGISTRY) 只登记 ----
        self.registry = []
        if self.flags & UKP_FLAG_REGISTRY:
            for _ in range(r.u32()):
                kind = r.u8()
                rec = (kind, r.s(), r.s(), r.s(), r.s())
                if not 1 <= kind <= 10: raise ValueError("unknown registry kind %d" % kind)
                if rec in self.registry: raise ValueError("duplicate registry record")
                self.registry.append(rec)
        # ---- 可选尾段 7: portcon/nodecon (本体 phase18) ----
        self.portcons, self.nodecons = [], []
        if self.flags & UKP_FLAG_NETCON:
            for _ in range(r.u32()):
                proto = r.u8()
                if any(r.take(1)): self.pad_errors.append("portcon pad8 非零")
                lo, hi = r.u16(), r.u16()
                if any(r.take(2)): self.pad_errors.append("portcon pad16 非零")
                cx = r.u32()
                if proto not in (6, 17) or lo > hi or cx >= self.nctx:
                    raise ValueError("bad portcon record")
                self.portcons.append(dict(proto=proto, lo=lo,
                                          hi=hi, ctx=cx))
            for _ in range(r.u32()):
                fam = r.u8()
                if any(r.take(3)): self.pad_errors.append("nodecon pad 非零")
                addr, mask, cx = r.take(16), r.take(16), r.u32()
                if fam not in (2, 10) or cx >= self.nctx:
                    raise ValueError("bad nodecon record")
                self.nodecons.append(dict(family=fam, addr=addr,
                                          mask=mask, ctx=cx))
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
    def alias_tables(self):
        """phase42 (清单 6): registry kind 3/4 别名表导出
        (a=正典 sN/cN, b=命名别名) -> (sens_alias, cat_alias)
        dict。供 guest 运行时别名上下文解析; 与 C
        uk_registry_alias_tables / Rust alias_tables 同口径。"""
        sens, cat = {}, {}
        for kind, a, b, _c, _d in self.registry:
            if not b:
                continue
            if kind == 3:
                sens[b] = a
            elif kind == 4:
                cat[b] = a
        return sens, cat
    def resolve_ctx(self, ctx):
        """phase42: guest 运行时别名上下文 -> (正典串, 错误串),
        用本策略 registry 别名表解析 (phase41 打包期同口径)。
        只解析登记, 不参与放行决策。"""
        sens, cat = self.alias_tables()
        return context_level_resolve(ctx, sens, cat)
    def ctx_id(self, ctx):
        """phase42: 别名/正典上下文查 ctx 表下标, 未知/畸形 -1
        (与 C uk_ctx_id 别名接线同口径)。"""
        canon, err = self.resolve_ctx(ctx)
        if err:
            return -1
        for i, (nm, _ty) in enumerate(self.ctxs):
            if nm == canon:
                return i
        return -1
    def typebounds_findings(self):
        """phase43 (清单 6): typebounds 权限子集登记评估。

        policydb bounds 语义: child 的 allow 权限须为 parent
        子集 (源面 allow child X 与目标面 allow X child 两面,
        attribute 展开, 条件 allow/auditallow 一并计入为保守
        登记)。超集只登记 FINDING 清单, 永不拒绝放行
        (只放行铁律), check() 不因此报错。返回排序的
        (child, parent, side, other, cls, excess_mask) 名元组,
        side='src'|'tgt'; dontaudit/neverallow/transition
        不在本面, xperm 见 phase44
        typebounds_xperm_findings (登记边界)。与 C
        uk_typebounds_findings / Rust typebounds_findings
        同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side in ('src', 'tgt'):
                cmap, pmap = {}, {}
                for q in self.rules:
                    if q['kind'] not in (1, 2):
                        continue
                    near, far = ((q['src'], q['tgt']) if side == 'src'
                                 else (q['tgt'], q['src']))
                    for who, mp in ((child, cmap), (parent, pmap)):
                        if who in expand(near):
                            for other in expand(far):
                                k = (other, q['cls'])
                                mp[k] = mp.get(k, 0) | q['mask']
                for (other, cls), mask in sorted(cmap.items()):
                    excess = mask & ~pmap.get((other, cls), 0)
                    if excess:
                        out.append((self.types[child],
                                    self.types[parent], side,
                                    self.types[other],
                                    self.classname(cls), excess))
        return out
    def typebounds_xperm_findings(self):
        """phase44 (清单 6): typebounds xperm 子集登记评估。

        child 的 allowxperm/auditallowxperm (kind 6/7, 条件
        规则一并计入为保守登记, attribute 展开) 源/目标两面
        须为 parent 子集; 超集只登记 FINDING 清单, 永不拒绝
        放行 (只放行铁律), check() 不因此报错。规范化:
        IOCTLFUNCTION (specified=1) 按 (1,driver) 位图;
        IOCTLDRIVER (2) 展开为每个 driver 的全函数位图
        (1,driver)=0xff*32, 与 function 形同域比较 (parent
        driver 折叠覆盖 child function、child driver 折叠
        对 parent function 只剩未覆盖函数位); NLMSG (3) 独立
        域 (3,0), driver!=0 运行时永不命中故不计授予。
        dontauditxperm/neverallowxperm 不计。返回排序的
        (child, parent, side, other, cls, specified, driver,
        excess_bits bytes32) 名元组。与 C
        uk_typebounds_xperm_findings / Rust
        typebounds_xperm_findings 同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        def norm(x):
            if x['specified'] == 1:
                yield (1, x['driver']), x['bits']
            elif x['specified'] == 2:
                for d in range(256):
                    if x['bits'][d >> 3] & (1 << (d & 7)):
                        yield (1, d), b'\xff' * 32
            elif x['specified'] == 3 and x['driver'] == 0:
                yield (3, 0), x['bits']
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side in ('src', 'tgt'):
                cmap, pmap = {}, {}
                for q in self.xperms:
                    if q['kind'] not in (6, 7):
                        continue
                    if q['cls'] >= self.nclass:
                        continue
                    near, far = ((q['src'], q['tgt']) if side == 'src'
                                 else (q['tgt'], q['src']))
                    near_set = set(expand(near))
                    for who, mp in ((child, cmap), (parent, pmap)):
                        if who not in near_set:
                            continue
                        for other in expand(far):
                            for (spec, drv), bits in norm(q):
                                k = (other, q['cls'], spec, drv)
                                cur = mp.get(k)
                                if cur is None:
                                    mp[k] = bytearray(bits)
                                else:
                                    for i in range(32):
                                        cur[i] |= bits[i]
                for (other, cls, spec, drv), bits in sorted(
                        cmap.items()):
                    pb = pmap.get((other, cls, spec, drv))
                    excess = bytes(
                        bits[i] & ~(pb[i] if pb else 0)
                        for i in range(32))
                    if any(excess):
                        out.append((self.types[child],
                                    self.types[parent], side,
                                    self.types[other],
                                    self.classname(cls), spec, drv,
                                    excess))
        return out
    def set_bool(self, name, val):
        """phase49 (清单 6): boolean 运行时切换。

        按名切换当前 boolean 值 (未知返回 False 不改),
        之后 cond_class/typebounds_cond_findings/
        typebounds_xperm_cond_findings 按新值 refacet
        (本面现算无快照; C 侧 SETBOOL 同步重算登记,
        Rust set_bool 同口径)。只登记分面, 不参与
        放行决策 (只放行铁律)。"""
        for i, (n, _v) in enumerate(self.bools):
            if n == name:
                self.bools[i] = (n, 1 if val else 0)
                return True
        return False
    def cond_class(self, cid):
        """phase45 (清单 6): 条件规则 boolean 真值分面分类。

        返回 2=active (无条件, 或条件在当前 boolean 值下
        成立; 空条件同运行时 cond_eval 恒真), 1=dormant
        (当前不成立但存在 boolean 赋值使其成立),
        0=unsatisfiable/malformed (同 boolean 要求互斥,
        或 cond/bool 引用越界; 畸形登记 check() 另行报错,
        本面不计授予)。term 要求值 = expect ^ negate
        (与 C uk_cond_eval / Rust cond_eval 同口径)。
        只登记分类, 不参与放行决策 (只放行铁律)。"""
        if cid == UK_NOCOND:
            return 2
        if cid >= self.ncond:
            return 0
        req = {}
        active = True
        for bid, expect, negate in self.conds[cid]:
            if bid >= self.nbool:
                return 0
            want = (1 if expect else 0) ^ (1 if negate else 0)
            if req.get(bid, want) != want:
                return 0
            req[bid] = want
            if (1 if self.bools[bid][1] else 0) != want:
                active = False
        return 2 if active else 1
    def typebounds_cond_findings(self):
        """phase45 (清单 6): typebounds 条件分面登记评估。

        在 phase43 保守一并计入之上按 boolean 真值分面:
        active_excess = 当前 boolean 值下 child allow/
        auditallow (kind 1/2, attribute 展开, 源/目标两面)
        超出 parent 当前授予的部分; dormant_excess =
        潜在面 (条件可满足的授予全集, 矛盾条件不计)
        超集去掉 active 部分, 即仅在 boolean 切换后才
        显现的超集。parent 条件授予当前不成立时不覆盖
        active 面 (child 无条件授予可为 active 超集而
        保守面无 finding), 反之 parent 潜在覆盖使
        dormant 为空。超集只登记 FINDING, 永不拒绝放行。
        返回排序的 (child, parent, side, other, cls,
        active_mask, dormant_mask) 名元组, 两面皆零不报。
        与 C uk_typebounds_cond_findings / Rust
        typebounds_cond_findings 同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side in ('src', 'tgt'):
                maps = [{}, {}, {}, {}]  # c_act c_pot p_act p_pot
                for q in self.rules:
                    if q['kind'] not in (1, 2):
                        continue
                    cc = self.cond_class(q['cond'])
                    if cc == 0:
                        continue
                    near, far = ((q['src'], q['tgt'])
                                 if side == 'src'
                                 else (q['tgt'], q['src']))
                    for who, base in ((child, 0), (parent, 2)):
                        if who not in expand(near):
                            continue
                        for other in expand(far):
                            k = (other, q['cls'])
                            maps[base + 1][k] = (maps[base + 1]
                                .get(k, 0) | q['mask'])
                            if cc == 2:
                                maps[base][k] = (maps[base]
                                    .get(k, 0) | q['mask'])
                keys = sorted(set(maps[0]) | set(maps[1]))
                for other, cls in keys:
                    k = (other, cls)
                    active = maps[0].get(k, 0) & ~maps[2].get(k, 0)
                    dormant = (maps[1].get(k, 0)
                               & ~maps[3].get(k, 0) & ~active)
                    if active or dormant:
                        out.append((self.types[child],
                                    self.types[parent], side,
                                    self.types[other],
                                    self.classname(cls),
                                    active, dormant))
        return out
    def typebounds_xperm_cond_findings(self):
        """phase45 (清单 6): typebounds xperm 条件分面。

        同 typebounds_cond_findings 分面口径, 授予面为
        allowxperm/auditallowxperm (kind 6/7), 规范化同
        phase44 (IOCTLDRIVER 折叠展开、NLMSG 独立域
        driver!=0 不计)。返回排序的 (child, parent,
        side, other, cls, specified, driver, active_bits,
        dormant_bits) 名元组, 两面皆零不报。只登记
        FINDING, 永不拒绝放行。与 C
        uk_typebounds_xperm_cond_findings / Rust
        typebounds_xperm_cond_findings 同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        def norm(x):
            if x['specified'] == 1:
                yield (1, x['driver']), x['bits']
            elif x['specified'] == 2:
                for d in range(256):
                    if x['bits'][d >> 3] & (1 << (d & 7)):
                        yield (1, d), b'\xff' * 32
            elif x['specified'] == 3 and x['driver'] == 0:
                yield (3, 0), x['bits']
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side in ('src', 'tgt'):
                maps = [{}, {}, {}, {}]
                for q in self.xperms:
                    if q['kind'] not in (6, 7):
                        continue
                    if q['cls'] >= self.nclass:
                        continue
                    cc = self.cond_class(q['cond'])
                    if cc == 0:
                        continue
                    near, far = ((q['src'], q['tgt'])
                                 if side == 'src'
                                 else (q['tgt'], q['src']))
                    near_set = set(expand(near))
                    for who, base in ((child, 0), (parent, 2)):
                        if who not in near_set:
                            continue
                        for other in expand(far):
                            for (spec, drv), bits in norm(q):
                                k = (other, q['cls'], spec, drv)
                                for mp in ((maps[base + 1],)
                                           if cc != 2 else
                                           (maps[base],
                                            maps[base + 1])):
                                    cur = mp.get(k)
                                    if cur is None:
                                        mp[k] = bytearray(bits)
                                    else:
                                        for i in range(32):
                                            cur[i] |= bits[i]
                keys = sorted(set(maps[0]) | set(maps[1]))
                for other, cls, spec, drv in keys:
                    k = (other, cls, spec, drv)
                    def get(mp):
                        return mp.get(k) or bytes(32)
                    active = bytes(get(maps[0])[i]
                                   & ~get(maps[2])[i]
                                   for i in range(32))
                    dormant = bytes(get(maps[1])[i]
                                    & ~get(maps[3])[i]
                                    & ~active[i]
                                    for i in range(32))
                    if any(active) or any(dormant):
                        out.append((self.types[child],
                                    self.types[parent], side,
                                    self.types[other],
                                    self.classname(cls), spec, drv,
                                    active, dormant))
        return out
    def typebounds_nametrans_findings(self):
        """phase46 (清单 6): typebounds filename_trans
        子集登记评估。nametrans 先按 attribute 展开为
        具体 (src,tgt,cls,name,otype) 元组集 (去重);
        对每对 (child,parent) 三面核对: src 面元组
        (child,tgt,cls,name,otype) 须有 parent 对应
        (parent,tgt,...), tgt 面 (src,child,...) 须有
        (src,parent,...), otype 面 (...,otype=child)
        须有 (...,otype=parent)。缺对应只登记 FINDING,
        永不拒绝放行 (只放行铁律), check() 不因此
        报错; 不冒充 policydb bounds 展开等价 (kind5
        type_transition 规则面见 phase48
        typebounds_transition_findings)。
        返回排序的 (child,parent,side,src,tgt,cls,
        name,otype) 名元组, side='src'|'tgt'|'otype',
        按 bounds 序/side/src/tgt/cls/name/otype。
        与 C uk_typebounds_nametrans_findings / Rust
        typebounds_nametrans_findings 同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        tuples = set()
        for q in self.nametrans:
            if q['cls'] >= self.nclass:
                continue
            if q['otype'] & UK_ATTR_BIT or \
                    q['otype'] >= self.ntype:
                continue
            for s in expand(q['src']):
                for t in expand(q['tgt']):
                    tuples.add((s, t, q['cls'], q['name'],
                                q['otype']))
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side, pos in (('src', 0), ('tgt', 1),
                              ('otype', 4)):
                excess = []
                for tup in tuples:
                    if tup[pos] != child:
                        continue
                    counterpart = list(tup)
                    counterpart[pos] = parent
                    if tuple(counterpart) not in tuples:
                        excess.append(tup)
                for s, t, cls, name, otype in sorted(excess):
                    out.append((self.types[child],
                                self.types[parent], side,
                                self.types[s], self.types[t],
                                self.classname(cls), name,
                                self.types[otype]))
        return out
    def typebounds_transition_findings(self):
        """phase48 (清单 6): typebounds type_transition
        (kind5) 子集登记评估。kind5 规则 mask 低 32 位
        为新类型 id (高 32 位须零, check() 校验),
        条件规则一并计入为保守登记 (同 phase43 口径,
        cond 不入元组身份); 先按 attribute 展开为具体
        (src,tgt,cls,newtype) 元组集去重, 每对
        (child,parent) 三面核对: src 面元组
        (child,tgt,cls,newtype) 须有 parent 对应,
        tgt 面 (src,child,...) 须有 (src,parent,...),
        newtype 面 (...,newtype=child) 须有
        (...,newtype=parent)。缺对应只登记 FINDING,
        永不拒绝放行 (只放行铁律), check() 不因此
        报错; 不冒充 policydb bounds 展开等价。返回
        排序的 (child,parent,side,src,tgt,cls,newtype)
        名元组, side='src'|'tgt'|'newtype', 按 bounds
        序/side/src/tgt/cls/newtype。与 C
        uk_typebounds_transition_findings / Rust
        typebounds_transition_findings 同口径 (id 形)。"""
        def expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        tuples = set()
        for q in self.rules:
            if q['kind'] != 5 or q['cls'] >= self.nclass:
                continue
            newtype = q['mask'] & 0xffffffff
            if q['mask'] >> 32 or newtype >= self.ntype:
                continue
            for src in expand(q['src']):
                for tgt in expand(q['tgt']):
                    tuples.add((src, tgt, q['cls'], newtype))
        out = []
        for child, parent in self.typebounds:
            if child >= self.ntype or parent >= self.ntype:
                continue
            for side, pos in (('src', 0), ('tgt', 1),
                              ('newtype', 3)):
                excess = []
                for tup in tuples:
                    if tup[pos] != child:
                        continue
                    counterpart = list(tup)
                    counterpart[pos] = parent
                    if tuple(counterpart) not in tuples:
                        excess.append(tup)
                for src, tgt, cls, newtype in sorted(excess):
                    out.append((self.types[child],
                                self.types[parent], side,
                                self.types[src],
                                self.types[tgt],
                                self.classname(cls),
                                self.types[newtype]))
        return out
    def roletransition_findings(self):
        """phase46/47 (清单 6): roletransition 目标 role
        授权登记评估。registry kind7 (role,type,class,
        newrole) 两面: roletype 面——roletype 表非空时
        (newrole,type) 须在 roletype 登记中; type 为
        attribute 名 (phase47, 非具体类型时) 按成员
        展开逐个核对 (newrole,member), 缺授权成员
        逐条登记 issue='roletype_attr' (type 槽保留
        attribute 名, member 槽为成员名, 成员按 type
        id 序); 同名既是 type 又是 attribute 时具体
        类型优先 (phase46 口径不变)。roleallow 面——
        roleallow (kind8) 登记非空且 role!=newrole 时
        (role,newrole) 须在其中。表为空不评估该面
        (老策略无表不误报)。缺授权只登记 FINDING,
        永不拒绝放行, check() 不因此报错。返回
        registry 序的 (role,type,class,newrole,issue,
        member) 名元组, issue='roletype'|
        'roletype_attr'|'roleallow', member 仅
        roletype_attr 非空 (同条多面皆缺 roletype 面
        先于 roleallow)。与 C uk_roletransition_findings
        / Rust roletransition_findings 同口径。"""
        roleallow = {(a, b) for kind, a, b, _c, _d
                     in self.registry if kind == 8}
        roletype = {(self.roles[r], self.types[t])
                    for r, t in self.roletype
                    if r < len(self.roles) and t < self.ntype}
        out = []
        for kind, a, b, c, d in self.registry:
            if kind != 7:
                continue
            if self.roletype and d in self.roles:
                if b in self.types:
                    if (d, b) not in roletype:
                        out.append((a, b, c, d,
                                    'roletype', ''))
                elif b in self.attrs:
                    ai = self.attrs.index(b)
                    for t in range(self.ntype):
                        if ai in self.attrmap[t] and \
                                (d, self.types[t]) \
                                not in roletype:
                            out.append(
                                (a, b, c, d,
                                 'roletype_attr',
                                 self.types[t]))
            if roleallow and a != d and \
                    (a, d) not in roleallow:
                out.append((a, b, c, d, 'roleallow', ''))
        return out
    def rule_str(self, q):
        # phase48: kind5 mask 低 32 位为新类型 id,
        # 还原为 CIL (typetransition s t class newtype)
        # 可往返重打包; 条件面由 cond 槽承载不在串内
        # (同其余 kind 规则串口径)。
        if q['kind'] == 5:
            return "(typetransition %s %s %s %s)" % (
                self.specname(q['src']),
                self.specname(q['tgt']),
                self.classname(q['cls']),
                self.specname(q['mask'] & 0xffffffff))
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
    def rbac_strs(self):
        out = ['(role %s)' % n for n in self.roles]
        out += ['(user %s)' % n for n in self.users]
        out += ['(roletype %s %s)' % (self.roles[a], self.types[b])
                for a, b in self.roletype]
        out += ['(userrole %s %s)' % (self.users[a], self.roles[b])
                for a, b in self.userrole]
        out += ['(typebounds %s %s)' % (self.types[a], self.types[b])
                for a, b in self.typebounds]
        return out
    def registry_strs(self):
        out = []
        for kind, a, b, c, d in self.registry:
            name = REGNAME.get(kind, 'registry#%d' % kind)
            if kind == 1: out.append('(common %s (%s))' % (a, b))
            elif kind == 5: out.append('(level %s (%s))' % (a, b))
            elif kind in (9, 10):
                # constraint/validatetrans: b 为登记串 (含空格), 引号包裹
                # 转义与 ukp_pack tokenizer 对称, 可往返重打包;
                # phase33 c 槽树形登记 (expr_tree=..) 非空时作第三参
                esc = b.replace('\\', '\\\\').replace('"', '\\"')
                if c:
                    escc = c.replace('\\', '\\\\').replace('"', '\\"')
                    out.append('(%s %s "%s" "%s")' % (name, a, esc, escc))
                else:
                    out.append('(%s %s "%s")' % (name, a, esc))
            else:
                args = ' '.join(x for x in (a, b, c, d) if x)
                out.append('(%s %s)' % (name, args))
        return out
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
        # 本体 phase29: 池五段段内重名/空名 + class/bool
        # nameid 正典位对账 (三方同口径; 跨段同名合法)
        for segname, seg in (("type", self.types), ("attr", self.attrs),
                             ("class", self.classnames),
                             ("perm", self.perms), ("bool", self.boolnames)):
            if "" in seg: e.append("%s 段空名" % segname)
            if len(set(seg)) != len(seg):
                e.append("%s 段重名" % segname)
        for i, nid in enumerate(self.class_nids):
            if nid != self.base_class + i:
                e.append("class %d nameid 非正典位 %d" % (i, nid))
        for i, nid in enumerate(self.bool_nids):
            if nid != self.base_bool + i:
                e.append("bool %d nameid 非正典位 %d" % (i, nid))
        # 本体 phase30: 五段恰好填满 npool (池尾孤儿串拒绝)
        # + boolean 默认值/expect/negate 须 0/1 正典 (三方同口径)
        if self.base_bool + self.nbool != self.npool:
            e.append("npool 与五段和不一致 (池尾孤儿串)")
        for i, (_nm, val) in enumerate(self.bools):
            if val > 1: e.append("bool %d 默认值非 0/1 %d" % (i, val))
        # 本体 phase31: 记录 pad/保留字节须全零正典 (三方同口径)
        e.extend(getattr(self, "pad_errors", []))
        # 本体 phase36: 字符串内嵌 NUL 正典对账 (三方同口径):
        # C 面截断/Python 全长分叉, 任一字符串含 NUL 拒绝
        _strs = list(self.pool)
        _strs += [n for n, _t in self.ctxs]
        _strs += [p for p, _c, _m in self.paths]
        for _c in self.propcons:
            _strs.append(_c['key']); _strs += _c['vals']
        _strs += [t['name'] for t in self.nametrans]
        _strs += list(self.roles) + list(self.users)
        for _rec in self.registry:
            _strs += list(_rec[1:])
        if any("\x00" in _s for _s in _strs):
            e.append("字符串内嵌 NUL 非正典")
        # 本体 phase37: 字符串非法 UTF-8 正典对账 (三方
        # 同口径): C 字节/Python replace/Rust lossy 分叉
        if getattr(getattr(self, "_rdr", None),
                   "utf8_errors", 0):
            e.append("字符串非法 UTF-8 非正典")
        # 本体 phase38: 字符串控制字符/空键正典对账
        # (三方同口径): C0/DEL 在行式文本面注入伪行/
        # 拆字段/污染终端; pat/key/enum值/nametrans名/
        # role/user 空串为无键登记 (空格/registry 空槽合法)
        if any(any(ord(_ch) < 0x20 or ord(_ch) == 0x7f
                   for _ch in _s) for _s in _strs):
            e.append("字符串含控制字符非正典")
        # 本体 phase39: Unicode 控制/格式字符正典对账
        # (三方同口径): C1/NEL/行段分隔符伪行注入,
        # 零宽/双向控制/BOM/软连字符视觉同形异名
        def _ucf(_o):
            return (0x80 <= _o <= 0x9f or _o == 0xad or
                    _o == 0x61c or 0x200b <= _o <= 0x200f or
                    0x2028 <= _o <= 0x202e or
                    0x2060 <= _o <= 0x2064 or
                    0x2066 <= _o <= 0x206f or _o == 0xfeff)
        if any(any(_ucf(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含Unicode控制/格式字符非正典")
        # 本体 phase40: 不可见/非字符正典对账 (三方同
        # 口径): 其余 Cf/变体选择符/隐形填充符视觉
        # 同形异名, 非字符永不作交换字符
        def _inv(_o):
            return (_o == 0x34f or 0x600 <= _o <= 0x605 or
                    _o == 0x6dd or _o == 0x70f or
                    0x890 <= _o <= 0x891 or _o == 0x8e2 or
                    _o in (0x115f, 0x1160, 0x17b4, 0x17b5) or
                    0x180b <= _o <= 0x180f or
                    _o in (0x2800, 0x3164, 0xffa0) or
                    0xfe00 <= _o <= 0xfe0f or
                    0xfff0 <= _o <= 0xfffb or
                    0xfdd0 <= _o <= 0xfdef or
                    (_o & 0xfffe) == 0xfffe or
                    _o in (0x110bd, 0x110cd, 0xe0001) or
                    0x13430 <= _o <= 0x1343f or
                    0x1bca0 <= _o <= 0x1bca3 or
                    0x1d173 <= _o <= 0x1d182 or
                    0xe0020 <= _o <= 0xe007f or
                    0xe0100 <= _o <= 0xe01ef)
        if any(any(_inv(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含不可见/非字符非正典")
        # 本体 phase41: 私用/替换/异形空白正典对账
        # (三方同口径): Co 无交换语义, FFFC/FFFD
        # 占位非名, 非 ASCII Zs 与空格同形异名;
        # 未分配 Cn 不拒 (Unicode 版本表分叉登记)
        def _puz(_o):
            return (0xe000 <= _o <= 0xf8ff or
                    0xf0000 <= _o <= 0xffffd or
                    0x100000 <= _o <= 0x10fffd or
                    _o in (0xfffc, 0xfffd, 0xa0, 0x1680,
                           0x202f, 0x205f, 0x3000) or
                    0x2000 <= _o <= 0x200a)
        if any(any(_puz(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含私用/替换/异形空白非正典")
        # 本体 phase42: 全角/半角兼容形正典对账
        # (三方同口径): FF01-FF9F/FFE0-FFE6/
        # FFE8-FFEE 冒充 ASCII 分隔符/下划线同形异名
        def _fw(_o):
            return (0xff01 <= _o <= 0xff9f or
                    0xffe0 <= _o <= 0xffe6 or
                    0xffe8 <= _o <= 0xffee)
        if any(any(_fw(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含全角/半角兼容形非正典")
        # 本体 phase43: letterlike/兼容字母数字形正典
        # 对账 (三方同口径): 00B5/2070-209F/2100-218F/
        # 2460-24FF/1F100-1F1FF 冒充普通字母数字同形
        # 异名; 组合序列 NFC 因 filecon NFD 合法面登记
        def _ll(_o):
            return (_o == 0xb5 or
                    0x2070 <= _o <= 0x209f or
                    0x2100 <= _o <= 0x218f or
                    0x2460 <= _o <= 0x24ff or
                    0x1f100 <= _o <= 0x1f1ff)
        if any(any(_ll(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含letterlike/兼容字母数字形非正典")
        # 本体 phase44: 余兼容分解形正典对账
        # (三方同口径): 序数/上标/分数/间距重音/
        # 修饰上标/点线/圈方框CJK/表现形/CJK兼容
        # 表意/竖排小形/Kaktovik/数学字母数字冒充
        # 普通形同形异名; 标点冒充与组合NFC登记
        def _cp44(_o):
            return (_o in (0xaa, 0xba, 0xb2, 0xb3, 0xb9,
                           0xa8, 0xaf, 0xb4, 0xb8) or
                    0xbc <= _o <= 0xbe or
                    0x2b0 <= _o <= 0x2b8 or
                    0x2e0 <= _o <= 0x2e4 or
                    0x1d2c <= _o <= 0x1d6a or
                    0x1d9b <= _o <= 0x1dbf or
                    0x2024 <= _o <= 0x2026 or
                    0x3200 <= _o <= 0x33ff or
                    0xfb00 <= _o <= 0xfdff or
                    0xf900 <= _o <= 0xfaff or
                    0xfe10 <= _o <= 0xfe19 or
                    0xfe30 <= _o <= 0xfe4f or
                    0xfe50 <= _o <= 0xfe6f or
                    0xfe70 <= _o <= 0xfefe or
                    0x1d2c0 <= _o <= 0x1d2ff or
                    0x1d400 <= _o <= 0x1d7ff or
                    0x2f800 <= _o <= 0x2fa1f)
        if any(any(_cp44(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含余兼容分解形非正典")
        # 本体 phase45: 标点冒充形正典对账 (三方同
        # 口径): 通用标点余段 2010-2023/2027/
        # 2030-205E 与数学/修饰冒充符 (00A1/00B7/
        # 00BF/00D7/00F7/02D0/02F8/A789/2212/
        # 2215/2217/2223/2225/2236/22C5/29F5/
        # 29F8) 冒充 ASCII 分隔符同形异名;
        # ASCII 标点照常, 组合 NFC 登记
        def _cp45(_o):
            return (0x2010 <= _o <= 0x2023 or
                    _o == 0x2027 or
                    0x2030 <= _o <= 0x205e or
                    _o in (0xa1, 0xb7, 0xbf, 0xd7,
                           0xf7, 0x2d0, 0x2f8,
                           0xa789, 0x2212, 0x2215,
                           0x2217, 0x2223, 0x2225,
                           0x2236, 0x22c5, 0x29f5,
                           0x29f8))
        if any(any(_cp45(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含标点冒充形非正典")
        # 本体 phase46: CJK标点/同形字母正典对账
        # (三方同口径): 3001-303F/30FB 与希腊/
        # 西里尔拉丁同形字母冒充 ASCII 同形异名;
        # 非同形希腊/西里尔/汉字/假名照常
        def _cp46(_o):
            return (0x3001 <= _o <= 0x303f or
                    _o in (0x30fb, 0x391, 0x392,
                           0x395, 0x396, 0x397,
                           0x399, 0x39a, 0x39c,
                           0x39d, 0x39f, 0x3a1,
                           0x3a4, 0x3a7, 0x3b9,
                           0x3ba, 0x3bd, 0x3bf,
                           0x3c1, 0x3c4, 0x3c5,
                           0x3c7, 0x410, 0x412,
                           0x415, 0x41a, 0x41c,
                           0x41d, 0x41e, 0x420,
                           0x421, 0x422, 0x425,
                           0x430, 0x435, 0x43a,
                           0x43e, 0x440, 0x441,
                           0x443, 0x445, 0x455,
                           0x456, 0x458, 0x4bb))
        if any(any(_cp46(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含CJK标点/同形字母非正典")
        # 本体 phase47: 其余脚本同形字母正典对账
        # (三方同口径): 亚美尼亚拉丁同形子集与
        # 切罗基/傈僳/奥塞奇拉丁源整段、科普特
        # 希腊同形子集冒充 ASCII 同形异名;
        # 非同形亚美尼亚/科普特/汉字照常
        def _cp47(_o):
            return (0x13a0 <= _o <= 0x13f4 or
                    0xab70 <= _o <= 0xabbf or
                    0xa4d0 <= _o <= 0xa4ff or
                    0x104b0 <= _o <= 0x104d3 or
                    0x104d8 <= _o <= 0x104fb or
                    _o in (0x555, 0x561, 0x563,
                           0x566, 0x570, 0x575,
                           0x578, 0x57c, 0x57d,
                           0x581, 0x584, 0x585,
                           0x11fb0, 0x2c80, 0x2c82,
                           0x2c88, 0x2c8c, 0x2c8e,
                           0x2c92, 0x2c94, 0x2c98,
                           0x2c9a, 0x2c9e, 0x2ca2,
                           0x2ca6, 0x2caa, 0x2c81,
                           0x2c89, 0x2c8d, 0x2c8f,
                           0x2c93, 0x2c95, 0x2c99,
                           0x2c9b, 0x2c9f, 0x2ca3,
                           0x2ca7, 0x2cab))
        if any(any(_cp47(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含其余脚本同形字母非正典")
        # 本体 phase48: IPA/小大写/语音扩展同形
        # 字母正典对账 (三方同口径): IPA 扩展
        # 0250-02AF 与语音扩展余段 1D00-1D2B/
        # 1D6B-1D7F/1D80-1D9A 冒充 ASCII 同形
        # 异名; 普通拉丁扩展/非同形希腊照常
        def _cp48(_o):
            return (0x250 <= _o <= 0x2af or
                    0x1d00 <= _o <= 0x1d2b or
                    0x1d6b <= _o <= 0x1d7f or
                    0x1d80 <= _o <= 0x1d9a)
        if any(any(_cp48(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含IPA/小大写/语音扩展同形字母非正典")
        # 本体 phase49: 间距修饰字母余段正典
        # 对账 (三方同口径): 02B9-02FF 冒充
        # ASCII 标点/变音符/上标字母异名;
        # 普通拉丁扩展/非同形希腊照常
        if any(any(0x2b9 <= ord(_ch) <= 0x2ff
                   for _ch in _s) for _s in _strs):
            e.append("字符串含间距修饰字母非正典")
        # 本体 phase50: 补充标点/控制图符/修饰
        # 音调正典对账 (三方同口径): 2E00-2E7F/
        # 2400-245F/A700-A71F 冒充 ASCII 标点/
        # 控制名/空格异名; 普通拉丁扩展照常
        def _cp50(_o):
            return (0x2e00 <= _o <= 0x2e7f or
                    0x2400 <= _o <= 0x245f or
                    0xa700 <= _o <= 0xa71f)
        if any(any(_cp50(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含补充标点/控制图符/修饰音调非正典")
        # 本体 phase51: 拉丁扩展 D/E 同形字母
        # 正典对账 (三方同口径): A720-A7FF/
        # AB30-AB6F 小大写/连字/中世纪/岛式/
        # 铭文/修饰形冒充 ASCII 字母异名;
        # 普通拉丁扩展现代正字法字母照常
        def _cp51(_o):
            return (0xa720 <= _o <= 0xa7ff or
                    0xab30 <= _o <= 0xab6f)
        if any(any(_cp51(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含拉丁扩展D/E同形字母非正典")
        # 本体 phase52: 拉丁扩展 C 同形字母
        # 正典对账 (三方同口径): 2C60-2C7F
        # 双横/划线/下伸/钩/倒置/半形/花尾/
        # 修饰形冒充 ASCII 字母异名; 普通
        # 拉丁扩展现代正字法字母/非同形
        # 科普特照常
        if any(any(0x2c60 <= ord(_ch) <= 0x2c7f
                   for _ch in _s) for _s in _strs):
            e.append("字符串含拉丁扩展C同形字母非正典")
        # 本体 phase53: 拉丁扩展 A/B 同形子集
        # 正典对账 (三方同口径): 0100-024F
        # 只拒语音/古形/声调字母/咂音/单码点
        # 双字母/花尾/喉塞子集异名; 现代
        # 正字法 (é/ł/ạ/Ɔ/Ɛ/Ə/Ơ/Ư/Ǎ/Ș 等)
        # 照常
        def _cp53(_o):
            return (0x184 <= _o <= 0x185 or
                    0x19a <= _o <= 0x19c or
                    0x1a7 <= _o <= 0x1a8 or
                    0x1bb <= _o <= 0x1bd or
                    0x1c0 <= _o <= 0x1cc or
                    0x1f1 <= _o <= 0x1f3 or
                    0x21c <= _o <= 0x21d or
                    0x220 <= _o <= 0x225 or
                    0x234 <= _o <= 0x239 or
                    0x23f <= _o <= 0x242 or
                    _o in (0x138, 0x17f, 0x18d,
                           0x18e, 0x195, 0x1a6,
                           0x1aa, 0x1ab, 0x1ae,
                           0x1ba, 0x1be, 0x1bf,
                           0x1dd, 0x1f6, 0x1f7,
                           0x245))
        if any(any(_cp53(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含拉丁扩展A/B同形子集非正典")
        # 本体 phase54: 拉丁扩展补充同形子集
        # 正典对账 (三方同口径): 1E00-1EFF
        # 只拒 a 半环/长 s 形/大写 ß/小 delta/
        # 中古威尔士 LL-V/Y 环古形异名; 现代
        # 正字法 (ạ/ế/ộ/ứ/ỳ/ḅ/ḥ/ṣ 等) 照常
        def _cp54(_o):
            return (0x1e9a <= _o <= 0x1e9f or
                    0x1efa <= _o <= 0x1eff)
        if any(any(_cp54(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含拉丁扩展补充同形子集非正典")
        # 本体 phase55: 拉丁扩展 A/B 余形逐形
        # 正典对账 (三方同口径): 钩/划线非洲
        # 正字法现代形保留, 只拒 IJ/OE/OI
        # 连字/撇n/顶横 B-D/旧语音 n长腿-O
        # 中波浪/反转 ezh 异名; 现代正字法照常
        def _cp55(_o):
            return (0x132 <= _o <= 0x133 or
                    0x152 <= _o <= 0x153 or
                    0x182 <= _o <= 0x183 or
                    0x18b <= _o <= 0x18c or
                    0x19e <= _o <= 0x19f or
                    0x1a2 <= _o <= 0x1a3 or
                    0x1b8 <= _o <= 0x1b9 or
                    _o == 0x149)
        if any(any(_cp55(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含拉丁扩展A/B余形同形子集非正典")
        # 本体 phase56: 拉丁-1 非字母符号余形
        # + 划线语音余形逐形正典对账 (三方同
        # 口径): 现代字母/划线正字法保留, 只拒
        # 货币/断竖线/节号/版权/引号/非号/注册/
        # 度/正负/微号/段落与 Z 划线异名
        def _cp56(_o):
            return (0xa2 <= _o <= 0xa7 or
                    0x1b5 <= _o <= 0x1b6 or
                    _o in (0xa9, 0xab, 0xac, 0xae,
                           0xb0, 0xb1, 0xb5, 0xb6,
                           0xbb))
        if any(any(_cp56(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含拉丁-1符号余形同形子集非正典")
        # 本体 phase57: 符号块正典对账 (三方同
        # 口径): 20A0-2BFF 整段货币/符号组合/
        # 箭头/数学算符/杂项技术/制表几何/
        # 杂项符号/装饰/盲文/补充数学箭头
        # 异名 (段内字母仅已拦 2100-218F);
        # 现代正字法照常
        def _cp57(_o):
            return 0x20a0 <= _o <= 0x2bff
        if any(any(_cp57(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含符号块同形子集非正典")
        # 本体 phase58: 余符号段正典对账 (三方同
        # 口径): CJK 部首/康熙/表意描述
        # 2E80-2FFF、音乐/太玄/算筹
        # 1D000-1D3FF、象形/表情/补充符号
        # 1F000-1FBFF 异名 (段内无字母);
        # 现代正字法照常
        def _cp58(_o):
            return (0x2e80 <= _o <= 0x2fff or
                    0x1d000 <= _o <= 0x1d3ff or
                    0x1f000 <= _o <= 0x1fbff)
        if any(any(_cp58(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含余符号段同形子集非正典")
        # 本体 phase59: 脚本段非字母子集正典
        # 对账 (三方同口径): 科普特符号/标点/
        # 分数 2CE4-2CEA/2CF9-2CFF、手语书写
        # 1D800-1DAAF 整段、阿拉伯数学字母
        # 1EE00-1EEFF、Siyaq 数字形
        # 1EC70-1ECBF/1ED00-1ED4F 异名;
        # 脚本字母/现代正字法照常
        def _cp59(_o):
            return (0x2ce4 <= _o <= 0x2cea or
                    0x2cf9 <= _o <= 0x2cff or
                    0x1d800 <= _o <= 0x1daaf or
                    0x1ec70 <= _o <= 0x1ecbf or
                    0x1ed00 <= _o <= 0x1ed4f or
                    0x1ee00 <= _o <= 0x1eeff)
        if any(any(_cp59(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含脚本段非字母子集非正典")
        # 本体 phase60: 符号性脚本余段正典对账
        # (三方同口径): 彝文部首 A490-A4CF、
        # 唐古特部件 18800-18AFF、旧计算补充
        # 1CC00-1CEBF 异名; 埃及象形/唐古特
        # 表意字/彝音节/假名补充小形脚本字母
        # 与现代正字法照常
        def _cp60(_o):
            return (0xa490 <= _o <= 0xa4cf or
                    0x18800 <= _o <= 0x18aff or
                    0x1cc00 <= _o <= 0x1cebf)
        if any(any(_cp60(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含符号性脚本余段非正典")
        # 本体 phase61: 楔形数字标点/埃及格式
        # 余段/杂项符号补充正典对账 (三方同
        # 口径): 12400-1247F、13440-13455、
        # 1CEC0-1CEFF 异名; 楔形/契丹小字/
        # 唐古特补充/埃及象形脚本字母与现代
        # 正字法照常
        def _cp61(_o):
            return (0x12400 <= _o <= 0x1247f or
                    0x13440 <= _o <= 0x13455 or
                    0x1cec0 <= _o <= 0x1ceff)
        if any(any(_cp61(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含楔形埃及格式杂项符号补充余段非正典")
        # 本体 phase62: 古代数字符号/兹纳缅尼
        # 记谱正典对账 (三方同口径):
        # 10100-101FF、102E0-102FF、
        # 1CF00-1CFCF 异名; 玛雅/计数棒已在
        # 1D000-1D3FF 内, 吕基亚/卡里亚/古
        # 意大利/女书/苗文/唐古特脚本字母与
        # 现代正字法照常
        def _cp62(_o):
            return (0x10100 <= _o <= 0x101ff or
                    0x102e0 <= _o <= 0x102ff or
                    0x1cf00 <= _o <= 0x1cfcf)
        if any(any(_cp62(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含古代数字符号兹纳缅尼记谱非正典")
        # 本体 phase63: 表意注释/笔画/易经卦象/
        # 古代脚本数字标点正典对账 (三方同
        # 口径): 3190-319F、31C0-31E3、
        # 4DC0-4DFF、10857-1085F、
        # 10916-1091B/1091F、10A40-10A48/
        # 10A50-10A58、11047-1104D/
        # 11052-11065/1107F、111E1-111F4
        # 异名; 注音扩展/古代脚本字母/婆罗米
        # Nd 数字/汉字与现代正字法照常
        def _cp63(_o):
            return (0x3190 <= _o <= 0x319f or
                    0x31c0 <= _o <= 0x31e3 or
                    0x4dc0 <= _o <= 0x4dff or
                    0x10857 <= _o <= 0x1085f or
                    0x10916 <= _o <= 0x1091b or
                    _o == 0x1091f or
                    0x10a40 <= _o <= 0x10a48 or
                    0x10a50 <= _o <= 0x10a58 or
                    0x11047 <= _o <= 0x1104d or
                    0x11052 <= _o <= 0x11065 or
                    _o == 0x1107f or
                    0x111e1 <= _o <= 0x111f4)
        if any(any(_cp63(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含表意注释笔画易经古代脚本数字标点非正典")
        # 本体 phase64: 其余古代脚本数字标点
        # 符号正典对账 (三方同口径):
        # 10877-1087F、108FB-108FF、
        # 10A7D-10A7F、10A9D-10A9F、10AC8、
        # 10AEB-10AF6、10F1D-10F26、
        # 10F51-10F59、10FC5-10FCB 异名;
        # 纳巴泰/埃利迈斯全字母、僧伽罗余段
        # 现代面与各脚本字母/组合记号照常
        def _cp64(_o):
            return (0x10877 <= _o <= 0x1087f or
                    0x108fb <= _o <= 0x108ff or
                    0x10a7d <= _o <= 0x10a7f or
                    0x10a9d <= _o <= 0x10a9f or
                    _o == 0x10ac8 or
                    0x10aeb <= _o <= 0x10af6 or
                    0x10f1d <= _o <= 0x10f26 or
                    0x10f51 <= _o <= 0x10f59 or
                    0x10fc5 <= _o <= 0x10fcb)
        if any(any(_cp64(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含其余古代脚本数字标点符号非正典")
        # 本体 phase65: 中古脚本数字标点正典
        # 对账 (三方同口径): 10B58-10B5F、
        # 10B78-10B7F、10B99-10B9C、
        # 10BA9-10BAF、10CFA-10CFF 异名;
        # 古突厥全字母与各脚本字母照常
        def _cp65(_o):
            return (0x10b58 <= _o <= 0x10b5f or
                    0x10b78 <= _o <= 0x10b7f or
                    0x10b99 <= _o <= 0x10b9c or
                    0x10ba9 <= _o <= 0x10baf or
                    0x10cfa <= _o <= 0x10cff)
        if any(any(_cp65(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含中古脚本数字标点非正典")
        # 本体 phase66: 近古阿拉伯符号数字标点
        # 正典对账 (三方同口径): 0606-060B、
        # 060E-060F、06DE、06E9、06FD-06FE、
        # 10E60-10E7E、10EAD、10F86-10F89
        # 异名; 哈尼菲字母/Nd 数字/组合记号、
        # 耶齐迪/古回鹘字母、阿拉伯/希伯来
        # 字母与现代标点照常
        def _cp66(_o):
            return (0x606 <= _o <= 0x60b or
                    0x60e <= _o <= 0x60f or
                    _o == 0x6de or _o == 0x6e9 or
                    0x6fd <= _o <= 0x6fe or
                    0x10e60 <= _o <= 0x10e7e or
                    _o == 0x10ead or
                    0x10f86 <= _o <= 0x10f89)
        if any(any(_cp66(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含近古阿拉伯符号数字标点非正典")
        # 本体 phase67: 叙利亚/蒙古/藏文余段与
        # 阿拉伯余符号正典对账 (三方同口径):
        # 061D-061E/066D、070B-070D、
        # 0830-083E/085E、藏文 So/No 面、
        # 1800/1806/11660-1166C 异名; 各脚本
        # 字母/组合记号/现代标点/Nd 数字照常
        def _cp67(_o):
            return (0x61d <= _o <= 0x61e or _o == 0x66d or
                    0x70b <= _o <= 0x70d or
                    0x830 <= _o <= 0x83e or _o == 0x85e or
                    0xf01 <= _o <= 0xf03 or _o == 0xf13 or
                    0xf15 <= _o <= 0xf17 or
                    0xf1a <= _o <= 0xf1f or
                    0xf2a <= _o <= 0xf33 or
                    _o in (0xf34, 0xf36, 0xf38) or
                    0xfbe <= _o <= 0xfc5 or
                    0xfc7 <= _o <= 0xfcc or
                    0xfce <= _o <= 0xfcf or
                    0xfd5 <= _o <= 0xfd8 or
                    _o in (0x1800, 0x1806) or
                    0x11660 <= _o <= 0x1166c)
        if any(any(_cp67(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含叙利亚蒙古藏文余段符号标点非正典")
        # 本体 phase68: 泰/老挝/缅甸/高棉余段
        # 与希伯来余标点正典对账 (三方同
        # 口径): 05C0/05C6/05F4、0E3F/0E4F/
        # 0E5A-0E5B、104C-104F/109E-109F、
        # 17D8-17DB/17F0-17F9 异名; 老挝段
        # 无符号标点 No 面, 各脚本字母/组合
        # 记号/现代标点/Nd 数字照常
        def _cp68(_o):
            return (_o in (0x5c0, 0x5c6, 0x5f4,
                           0xe3f, 0xe4f) or
                    0xe5a <= _o <= 0xe5b or
                    0x104c <= _o <= 0x104f or
                    0x109e <= _o <= 0x109f or
                    0x17d8 <= _o <= 0x17db or
                    0x17f0 <= _o <= 0x17f9)
        if any(any(_cp68(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含泰老挝缅甸高棉余段符号标点非正典")
        # 本体 phase69: 南亚诸脚本余段与希腊/
        # 西里尔符号面正典对账 (三方同口径):
        # 0375/0384-0385/03F6/0482/0970、
        # 09F2-09FB/09FD/0A76/0AF0-0AF1、
        # 0B70/0B72-0B77/0BF0-0BFA、
        # 0C77-0C7F/0C84/0D4F/0D58-0D5E/
        # 0D70-0D79、希腊扩展 Sk 面、
        # A673/A67E 异名; 希腊问号/ano
        # teleia、danda、kunddaliya 现代
        # 标点与各脚本字母/组合记号/Nd 照常
        def _cp69(_o):
            return (_o in (0x375, 0x3f6, 0x482,
                           0x970, 0x9fd, 0xa76,
                           0xb70, 0xc84, 0xd4f,
                           0x1fbd, 0xa673, 0xa67e) or
                    0x384 <= _o <= 0x385 or
                    0x9f2 <= _o <= 0x9fb or
                    0xaf0 <= _o <= 0xaf1 or
                    0xb72 <= _o <= 0xb77 or
                    0xbf0 <= _o <= 0xbfa or
                    0xc77 <= _o <= 0xc7f or
                    0xd58 <= _o <= 0xd5e or
                    0xd70 <= _o <= 0xd79 or
                    0x1fbf <= _o <= 0x1fc1 or
                    0x1fcd <= _o <= 0x1fcf or
                    0x1fdd <= _o <= 0x1fdf or
                    0x1fed <= _o <= 0x1fef or
                    0x1ffd <= _o <= 0x1ffe)
        if any(any(_cp69(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含南亚希腊西里尔余段符号标点非正典")
        # 本体 phase70: 东南亚/南亚补充段与
        # 亚美尼亚/格鲁吉亚符号面正典对账
        # (三方同口径): 058D-058F/10FB、
        # A828-A82B/A8F8-A8FA/A8FC/1CD3、
        # 11B00-11B09/19E0-19FF/1940、
        # 19DA/19DE-19DF/1A1E-1A1F、
        # 1AA0-1AA6/1AA8-1AAD、
        # 1B5A-1B6A/1B74-1B7E/1C3B-1C3F、
        # A92E-A92F/A95F/A9C1-A9CD、
        # A9DE-A9DF/AA5C/AADE-AADF/
        # 1CC0-1CC7 异名; 现代标点/danda/
        # 字母/组合记号/Nd 照常
        def _cp70(_o):
            return (0x58d <= _o <= 0x58f or
                    _o in (0x10fb, 0xa8fc, 0x1cd3,
                           0x1940, 0x19da, 0xa95f,
                           0xaa5c) or
                    0xa828 <= _o <= 0xa82b or
                    0xa8f8 <= _o <= 0xa8fa or
                    0x11b00 <= _o <= 0x11b09 or
                    0x19e0 <= _o <= 0x19ff or
                    0x19de <= _o <= 0x19df or
                    0x1a1e <= _o <= 0x1a1f or
                    0x1aa0 <= _o <= 0x1aa6 or
                    0x1aa8 <= _o <= 0x1aad or
                    0x1b5a <= _o <= 0x1b6a or
                    0x1b74 <= _o <= 0x1b7e or
                    0x1c3b <= _o <= 0x1c3f or
                    0xa92e <= _o <= 0xa92f or
                    0xa9c1 <= _o <= 0xa9cd or
                    0xa9de <= _o <= 0xa9df or
                    0xaade <= _o <= 0xaadf or
                    0x1cc0 <= _o <= 0x1cc7)
        if any(any(_cp70(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含东南亚南亚补充亚美尼亚格鲁吉亚符号非正典")
        # 本体 phase71: 非洲/美洲原住民脚本
        # 符号面正典对账 (三方同口径):
        # 07F6-07F7/07FE-07FF、1360-1361/
        # 1366/1368/1369-137C/1390-1399、
        # 2D70/A6F2/166D/169B-169C、
        # 16EB-16F0/16B37-16B3F/
        # 16B44-16B45/16B5B-16B61、
        # 16E80-16E96/16E99-16E9A、
        # 118EA-118F2/1E8C7-1E8CF 异名;
        # 现代标点/字母/组合记号/Nd 照常
        def _cp71(_o):
            return (0x7f6 <= _o <= 0x7f7 or
                    0x7fe <= _o <= 0x7ff or
                    0x1360 <= _o <= 0x1361 or
                    _o in (0x1366, 0x1368, 0x2d70,
                           0xa6f2, 0x166d) or
                    0x1369 <= _o <= 0x137c or
                    0x1390 <= _o <= 0x1399 or
                    0x169b <= _o <= 0x169c or
                    0x16eb <= _o <= 0x16f0 or
                    0x16b37 <= _o <= 0x16b3f or
                    0x16b44 <= _o <= 0x16b45 or
                    0x16b5b <= _o <= 0x16b61 or
                    0x16e80 <= _o <= 0x16e96 or
                    0x16e99 <= _o <= 0x16e9a or
                    0x118ea <= _o <= 0x118f2 or
                    0x1e8c7 <= _o <= 0x1e8cf)
        if any(any(_cp71(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含非洲美洲原住民脚本符号非正典")
        # 本体 phase72: 东亚脚本符号面正典
        # 对账 (三方同口径): 1801/1805/
        # 1807-1809、0F04-0F0A/0F0C/
        # 0F0E-0F12/0F14/0F3B-0F3D/0F85/
        # 0FD0-0FD4/0FD9-0FDA、1BFC-1BFF、
        # 16FE2 异名; 现代标点/字母照常
        def _cp72(_o):
            return (_o in (0x1801, 0x1805, 0xf0c,
                           0xf14, 0xf85, 0x16fe2) or
                    0x1807 <= _o <= 0x1809 or
                    0xf04 <= _o <= 0xf0a or
                    0xf0e <= _o <= 0xf12 or
                    0xf3b <= _o <= 0xf3d or
                    0xfd0 <= _o <= 0xfd4 or
                    0xfd9 <= _o <= 0xfda or
                    0x1bfc <= _o <= 0x1bff)
        if any(any(_cp72(ord(_ch)) for _ch in _s)
               for _s in _strs):
            e.append("字符串含东亚脚本符号非正典")
        if (any(not _p for _p, _c, _m in self.paths) or
                any(not _c['key'] or
                    any(not _v for _v in _c['vals'])
                    for _c in self.propcons) or
                any(not _t['name'] for _t in self.nametrans) or
                any(not _s for _s in self.roles) or
                any(not _s for _s in self.users)):
            e.append("键字符串空串非正典")
        # 本体 phase32: 标签/尾段表单值键重复 + 精确重复
        # 双份登记拒绝 (三方同口径; portcon/nodecon 异 ctx
        # 冲突 phase18 C 面已有, 本面补齐 Python)
        if len({n for n, _t in self.ctxs}) != len(self.ctxs):
            e.append("context 名重复定义")
        if len({(p, m) for p, _c, m in self.paths}) != len(self.paths):
            e.append("filecon (pat,mode) 重复定义")
        if len({(c['kind'], c['key']) for c in self.propcons}) != \
                len(self.propcons):
            e.append("propertycon (kind,key) 重复定义")
        if len({(t['src'], t['tgt'], t['cls'], t['name'])
                for t in self.nametrans}) != len(self.nametrans):
            e.append("typetransition 同键重复定义")
        # 本体 phase33: nametrans attr 展开同键冲突 (三方
        # 同口径): 同 (cls,name) 且 src/tgt 展开均相交、
        # otype 相异拒绝; 同 otype 展开重叠结果唯一不拒
        def _expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return {t for t, al in enumerate(self.attrmap)
                        if a in al}
            return {spec}
        for _i, _a in enumerate(self.nametrans):
            for _b in self.nametrans[:_i]:
                if _a['cls'] == _b['cls'] and \
                        _a['name'] == _b['name'] and \
                        _a['otype'] != _b['otype'] and \
                        _expand(_a['src']) & _expand(_b['src']) and \
                        _expand(_a['tgt']) & _expand(_b['tgt']):
                    e.append("typetransition attr 展开同键冲突")
        _xp = [(x['src'], x['tgt'], x['cls'], x['specified'],
                x['driver'], x['kind'], x['cond'], x['bits'])
               for x in self.xperms]
        if len(set(_xp)) != len(_xp):
            e.append("xperm 精确重复登记")
        _pc = [(c['proto'], c['lo'], c['hi'], c['ctx'])
               for c in self.portcons]
        if len(set(_pc)) != len(_pc):
            e.append("portcon 精确重复登记")
        for _i, _a in enumerate(self.portcons):
            for _b in self.portcons[:_i]:
                if _a['proto'] == _b['proto'] and \
                        _a['ctx'] != _b['ctx'] and \
                        _a['lo'] <= _b['hi'] and _b['lo'] <= _a['hi']:
                    e.append("portcon 区间重叠异 ctx 冲突")
        _nc = [(c['family'], c['addr'], c['mask'], c['ctx'])
               for c in self.nodecons]
        if len(set(_nc)) != len(_nc):
            e.append("nodecon 精确重复登记")
        # 本体 phase34: nodecon 同长相交冲突对账 (C/Python
        # 同口径; Rust 无 netcon 尾段既有面): 同 family
        # 同掩码位数匹配集相交异 ctx 拒绝 (查找最长掩码
        # 同长首条胜出顺序相关); 同匹配集同 ctx 语义
        # 双份拒绝; family2 尾 12 字节非零非正典拒绝。
        # 异位数重叠/同长不交/同长相交同 ctx 不误拒
        for _c in self.nodecons:
            if _c['family'] == 2 and \
                    (any(_c['addr'][4:]) or any(_c['mask'][4:])):
                e.append("nodecon v4 尾字节非零")
        for _i, _a in enumerate(self.nodecons):
            for _b in self.nodecons[:_i]:
                if _a['family'] != _b['family']:
                    continue
                if _a['ctx'] != _b['ctx'] and \
                        _a['addr'] == _b['addr'] and \
                        _a['mask'] == _b['mask']:
                    e.append("nodecon 同 addr/mask 异 ctx 冲突")
                _n = 4 if _a['family'] == 2 else 16
                _same = all(
                    _a['mask'][_j] == _b['mask'][_j] and
                    (_a['addr'][_j] & _a['mask'][_j]) ==
                    (_b['addr'][_j] & _b['mask'][_j])
                    for _j in range(_n))
                if _same and _a['ctx'] == _b['ctx']:
                    e.append("nodecon 同匹配集语义双份登记")
                _inter = all(
                    not ((_a['addr'][_j] ^ _b['addr'][_j]) &
                         _a['mask'][_j] & _b['mask'][_j])
                    for _j in range(_n))
                _abits = sum(bin(_a['mask'][_j]).count("1")
                             for _j in range(_n))
                _bbits = sum(bin(_b['mask'][_j]).count("1")
                             for _j in range(_n))
                if _inter and _abits == _bbits and \
                        _a['ctx'] != _b['ctx']:
                    e.append("nodecon 同长相交异 ctx 冲突")
        for ti, al in enumerate(self.attrmap):
            # 本体 phase28: 条数超全集/重复 id 拒绝 (三方同口径)
            if len(al) > self.nattr: e.append("type %d attrmap 条数超 nattr" % ti)
            if len(set(al)) != len(al): e.append("type %d attrmap 重复属性" % ti)
            for a in al:
                if a >= self.nattr: e.append("type %d 引用越界属性 %d" % (ti, a))
        for i, (nm, ps) in enumerate(self.classes):
            if len(ps) > self.nperm: e.append("class %s perm 条数超 nperm" % nm)
            if len(set(ps)) != len(ps): e.append("class %s 重复 perm" % nm)
            for p in ps:
                if p >= self.nperm: e.append("class %s 引用越界权限 %d" % (nm, p))
        for bid, ex, ng in [t for c in self.conds for t in c]:
            if bid >= self.nbool: e.append("cond 引用越界布尔 %d" % bid)
            if ex > 1 or ng > 1:
                e.append("cond term expect/negate 非 0/1 %d/%d" % (ex, ng))
        # 本体 phase27: nterm 须等 cond 实际 term 总数 (孤儿/超声明拒绝, 三方同口径)
        if sum(len(c) for c in self.conds) != self.nterm:
            e.append("nterm 与 cond term 总数不一致")
        for i, q in enumerate(self.rules):
            if q['cls'] >= self.nclass: e.append("rule %d 越界 class" % i)
            if q['cond'] != UK_NOCOND and q['cond'] >= self.ncond: e.append("rule %d 越界 cond" % i)
            for sp in ('src', 'tgt'):
                v = q[sp]
                if (v & UK_ATTR_BIT) and (v & ~UK_ATTR_BIT) >= self.nattr: e.append("rule %d 越界属性" % i)
                if not (v & UK_ATTR_BIT) and v >= self.ntype: e.append("rule %d 越界类型" % i)
            if q['kind'] not in KINDNAME: e.append("rule %d 未知 kind=%d" % (i, q['kind']))
            # phase48 (清单 6): kind5 type_transition
            # mask 低 32 位为新类型 id (须具体类型),
            # 高 32 位须零; 畸形登记拒绝, 不参与放行
            # 决策 (三方同口径)。
            if q['kind'] == 5 and (q['mask'] >> 32 or
                    (q['mask'] & 0xffffffff) >= self.ntype):
                e.append("rule %d transition 新类型非法" % i)
        # phase48: kind5 同键单值对账: policydb avtab
        # 键 (src,tgt,class,cond) 展开后 datum (新类型)
        # 单值, 同键异新类型即冲突登记 (精确重复合法
        # 去重面); 只拒绝冲突登记, 不参与放行决策
        # (三方同口径)。
        def _expand(spec):
            if spec & UK_ATTR_BIT:
                a = spec & ~UK_ATTR_BIT
                return [t for t in range(self.ntype)
                        if a in self.attrmap[t]]
            return [spec] if spec < self.ntype else []
        _trans = {}
        for q in self.rules:
            if q['kind'] != 5 or q['cls'] >= self.nclass or \
                    q['mask'] >> 32 or \
                    (q['mask'] & 0xffffffff) >= self.ntype:
                continue
            for _s in _expand(q['src']):
                for _t in _expand(q['tgt']):
                    _k = (_s, _t, q['cls'], q['cond'])
                    if _k in _trans and \
                            _trans[_k] != (q['mask'] &
                                           0xffffffff):
                        e.append(
                            "transition 同键冲突: %s %s %s"
                            % (self.types[_s],
                               self.types[_t],
                               self.classname(q['cls'])))
                    _trans[_k] = q['mask'] & 0xffffffff
        for nm, ty in self.ctxs:
            if ty >= self.ntype: e.append("context %s 越界类型" % nm)
            # phase41: 上下文 level 须正典形 (别名打包期解析)
            err = context_level_error(nm)
            if err: e.append(err)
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
        if len(set(self.roles)) != len(self.roles): e.append("role 重复定义")
        if len(set(self.users)) != len(self.users): e.append("user 重复定义")
        for a, b in self.roletype:
            if a >= len(self.roles) or b >= self.ntype: e.append("roletype 越界")
        for a, b in self.userrole:
            if a >= len(self.users) or b >= len(self.roles): e.append("userrole 越界")
        # phase41: RBAC ebitmap 位重复 (roletype/userrole pair
        # 重复即同一 ebitmap 位双份登记) 拒绝, 三方同口径
        if len(set(self.roletype)) != len(self.roletype):
            e.append("roletype 重复登记")
        if len(set(self.userrole)) != len(self.userrole):
            e.append("userrole 重复登记")
        # phase50 (清单 6): RBAC 表序对账: pair 须 (a,b)
        # 严格递增 (ebitmap 迭代序正典形), 三方同口径
        if list(self.roletype) != sorted(self.roletype):
            e.append("roletype 表序非正典")
        if list(self.userrole) != sorted(self.userrole):
            e.append("userrole 表序非正典")
        # phase51 (清单 6): typebounds 表序对账: (child,
        # parent) 严格递增 (child 单亲唯一, 即 child 递增,
        # policydb types 表迭代序正典形), 三方同口径
        if list(self.typebounds) != sorted(self.typebounds):
            e.append("typebounds 表序非正典")
        # phase42 (清单 6): typebounds 语义面: policydb
        # type_datum.bounds 单值 -> 每 child 至多一个 parent,
        # bounds 链无环 (森林), 重复 pair 为双份登记; 与 C
        # uk_typebounds_check / Rust check 同口径, 只拒绝
        # 畸形登记不参与放行决策。
        tb_parent = {}
        for a, b in self.typebounds:
            if a >= self.ntype or b >= self.ntype: e.append("typebounds 越界")
            if a == b: e.append("typebounds 自引用")
            if a in tb_parent:
                e.append("typebounds 重复/多亲: %s" % (
                    self.types[a] if a < self.ntype else a))
            tb_parent[a] = b
        for a in tb_parent:
            cur, steps = a, 0
            while cur in tb_parent and steps <= len(tb_parent):
                cur = tb_parent[cur]
                steps += 1
                if cur == a:
                    e.append("typebounds 环: %s" % (
                        self.types[a] if a < self.ntype else a))
                    break
        seen = set()
        # phase36: 引用存在性对账的声明全集 (与记录顺序无关:
        # classcommon 记录可排在 common 记录之前)
        reg_classes = set(self.classnames)
        # phase47: roletransition type 槽可为已声明
        # attribute (展开核对见 roletransition_findings),
        # 引用存在性命名空间 = types + attrs
        reg_types = set(self.types) | set(self.attrs)
        reg_roles = set(self.roles)
        reg_commons = {r[1] for r in self.registry if r[0] == 1}
        reg_sens = {r[1] for r in self.registry if r[0] == 3}
        reg_cats = {r[1] for r in self.registry if r[0] == 4}
        # phase40: sensitivity/category 别名整表对账: 别名不得
        # 重复、不得与正典名或其他别名冲突 (三方同口径)
        for kind, canon in ((3, reg_sens), (4, reg_cats)):
            aliases = [r[2] for r in self.registry
                       if r[0] == kind and r[2]]
            if len(set(aliases)) != len(aliases) or \
                    set(aliases) & canon:
                e.append("registry %s 别名冲突" % REGNAME[kind])
        # phase44 (清单 6): roletransition 同键单值对账:
        # policydb role_trans 键 (role,type,class) -> new role
        # 为单值, 同键异目标即冲突登记 (精确重复已由重复
        # 登记拒绝); roleallow 为集合面, 反向 pair 合法不查。
        # 只拒绝冲突登记, 不参与放行决策 (只放行, 三方同口径)
        rt_seen = {}
        for rec in self.registry:
            if rec[0] != 7:
                continue
            key = rec[1:4]
            if key in rt_seen and rt_seen[key] != rec[4]:
                e.append("registry roletransition 同键冲突: %s %s %s"
                         % key)
            rt_seen[key] = rec[4]
        # phase53 (清单 6): registry 同键冲突余面评估:
        # kind1 common (名->权限表) / kind2 classcommon
        # (class->common) 为 policydb 单值键, 同 a 异 b
        # 即冲突登记拒绝 (精确重复已由重复登记拒绝);
        # kind3/4 sensitivity/category 的 b 槽为别名标注
        # 非单值: 声明 (b 空) + 别名记录、多别名同 a
        # 异 b 合法, 别名重复/与正典冲突已由 phase40
        # 整表对账拒绝, 本面不查。只拒绝冲突登记,
        # 不参与放行决策 (只放行, 三方同口径)
        _key_seen = {}
        for rec in self.registry:
            if rec[0] not in (1, 2):
                continue
            key = (rec[0], rec[1])
            if key in _key_seen and _key_seen[key] != rec[2]:
                e.append("registry %s 同键冲突: %s"
                         % (REGNAME[rec[0]], rec[1]))
            _key_seen[key] = rec[2]
        # phase54/55 (清单 6): registry 语义重复登记对账:
        # kind5/6/9/10 同值异形 (level category 表序/区间
        # 形、range b 空与明示同端点、constraint 掩码
        # 前导零/名序/空白/values 段序/树在场、phase55/56
        # expr 逻辑等价) 为双份
        # 登记拒绝; 合法多记录 (同 sens 异集、同 class
        # 同 perms 异 expr) 键互异不报。精确重复已由
        # 重复登记拒绝, 本面只报异形同值 (三方同口径)
        _sem_seen = {}
        for rec in self.registry:
            _sk = registry_semantic_key(*rec)
            if _sk is None:
                continue
            if _sk in _sem_seen and _sem_seen[_sk] != rec:
                e.append("registry %s 语义重复登记: %s"
                         % (REGNAME[rec[0]], rec[1]))
            _sem_seen[_sk] = rec
        # phase50 (清单 6): roletransition/roleallow 子序列
        # 与 RBAC roles 表序对账: 键严格递增 (kind7
        # (role 下标,type,class,newrole 下标), kind8
        # (role 下标,newrole 下标)); 未声明 role 跳过本面
        # (引用存在性对账拒绝), 三方同口径只拒绝畸形登记
        _ridx = {nm: i for i, nm in enumerate(self.roles)}
        _prev = {7: None, 8: None}
        for rec in self.registry:
            if rec[0] == 8 and rec[1] in _ridx \
                    and rec[2] in _ridx:
                key = (_ridx[rec[1]], _ridx[rec[2]])
            elif rec[0] == 7 and rec[1] in _ridx \
                    and rec[4] in _ridx:
                key = (_ridx[rec[1]], rec[2], rec[3],
                       _ridx[rec[4]])
            else:
                continue
            if _prev[rec[0]] is not None \
                    and key <= _prev[rec[0]]:
                e.append("registry %s 表序非正典"
                         % REGNAME[rec[0]])
            _prev[rec[0]] = key
        # phase52 (清单 6): registry 其余 kind 子序列序:
        # kind1/2/5/6/9/10 按 (a,b,c,d) 字典序严格递增,
        # kind3/4 按 (数值,b,c,d) 严格递增 (s2<s10/c2<c10
        # 数值序非字典序); 畸形 sN/cN 跳过本面 (形态对账
        # 拒绝)。正典为本项目登记定义, 不冒充 policydb
        # symtab 内部序; 三方同口径只拒绝畸形登记
        _prev52 = {}
        for rec in self.registry:
            if rec[0] in (3, 4):
                _pre, _hi = ('s', 15) if rec[0] == 3 else ('c', 1023)
                if not _reg_num(rec[1], _pre, _hi):
                    continue
                key = (int(rec[1][1:]), rec[2], rec[3], rec[4])
            elif rec[0] in (1, 2, 5, 6, 9, 10):
                key = rec[1:]
            else:
                continue
            if rec[0] in _prev52 and key <= _prev52[rec[0]]:
                e.append("registry %s 表序非正典"
                         % REGNAME[rec[0]])
            _prev52[rec[0]] = key
        for rec in self.registry:
            if rec[0] not in REGNAME: e.append("registry 未知 kind=%d" % rec[0])
            if rec in seen: e.append("registry 重复登记 %r" % (rec,))
            seen.add(rec)
            # phase35: 其余 kind 槽位形态加载期校验 (三方同口径)
            err = registry_shape_error(*rec)
            if err: e.append(err)
            # phase36: 引用存在性加载期对账 (三方同口径)
            err = registry_ref_error(rec[0], rec[1], rec[2], rec[3],
                                     rec[4], reg_classes, reg_types,
                                     reg_roles, reg_commons,
                                     reg_sens, reg_cats)
            if err: e.append(err)
            # phase38/39: 语义面对账 (range 支配序 / category 集 /
            # constraint perms 对 class 权限表 / expr ebitmap 名
            # 对命名空间 / common 合并, 三方同口径)
            err = registry_semantic_error(
                rec[0], rec[1], rec[2], rec[3], rec[4],
                {nm: [self.perms[p] for p in ps if p < self.nperm]
                 for nm, ps in self.classes},
                {'types': set(self.types) | set(self.attrs),
                 # phase41: roles/users 有序表供 values 表序对账
                 'roles': list(self.roles), 'users': list(self.users),
                 'commons': {r[1]: r[2].split(' ') if r[2] else []
                             for r in self.registry if r[0] == 1}})
            if err: e.append(err)
            if rec[0] in (9, 10):
                # phase34: 加载期树-RPN 对账 (篡改 c 槽不再静默通过)
                err = constraint_tree_error(rec[2], rec[3], rec[4])
                if err: e.append(err)
        return e
