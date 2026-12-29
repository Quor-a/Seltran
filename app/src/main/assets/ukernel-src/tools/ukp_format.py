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
                    else 'const(false)', [])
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
        return (len(reach), 'bdd(%s;%d;%s)' % (
            ','.join('%d:%s' % (
                len(leaves[v].encode()), leaves[v])
                for v in used),
            ids[root],
            ';'.join('%d:%d,%d,%d' % (
                ids[n], remap[nodes[n][0]],
                ids[nodes[n][1]], ids[nodes[n][2]])
                for n in seq)), used)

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

    all_idx = list(range(len(leaves)))
    first = attempt(all_idx)
    if first is not None and first[0] <= 64:
        return ('rpn', first[1])
    essential = first[2] if first is not None else None
    if essential is None:
        for cand in candidates(all_idx)[1:]:
            r = attempt(full_order(cand))
            if r is not None:
                if r[0] == 0:
                    return ('rpn', r[1])
                essential = r[2]
                break
    if essential is None:
        return ('rpn', canon(stack[0], False))
    best = None
    for cand in candidates(essential):
        r = attempt(full_order(cand))
        if r is not None and (best is None
                              or (r[0], r[1])
                              < (best[0], best[1])):
            best = r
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
        if self.flags & ~0x7f: raise ValueError("unknown UKP flags 0x%x" % self.flags)  # phase21 三方篡改对拍, 与 C 加载器同口径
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
