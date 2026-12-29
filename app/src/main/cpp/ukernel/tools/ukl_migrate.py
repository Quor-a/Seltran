#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukl_migrate.py — 旧 .ukl (无头 legacy v0) 迁移到模块头 v1。

第七阶段升级 (legacy 迁移债推进): 不再只正则扫 `loadi r8,N`, 而是
全寄存器常量集数据流分析 (join=并集, 上限 16 个值, 超限/动态来源
= UNKNOWN): mov/addi/subi/算术链算出的 r8 能力号可解析; load/
syscall 返回/call clobber (caller-saved) 后的 r8 为 UNKNOWN, 在
syscall 处记 unresolved (行号+原因)。--strict 时 unresolved 拒绝
迁移 (rc=2), 不生成需求集不完整的头冒充已迁移。

第十阶段 (legacy 迁移债清一项: pop 派生 r8): 数据流状态扩为
(寄存器常量集, 抽象栈), 栈元素同为常量集/UNKNOWN, 深度上限 64
(超限 widen 为未知栈)。push 常量/pop 回 r8 可解析, 分支 join
同深度逐元素并集、异深度 widen 未知栈 (保守 unresolved); call
目标边栈顶压 UNKNOWN 返回地址 (callee 内 push/pop 仍可解析),
call 返回边寄存器全 clobber 且栈未知 (callee 栈效应任意, 保守);
空栈 pop/动态值 push 后 pop 仍 UNKNOWN。load/call 返回/syscall
返回派生 r8 仍不可解析, 登记残量不冒充清零。

未登记能力号不写入 caps=: 带头模块需求未登记能力会被加载期
rc=126 拒绝, 改变旧语义; 不声明则执行期能力门给 -ENOSYS, 与
legacy 未知能力结果一致 (探测程序语义保留)。排除项在报告登记。
能力登记表实物解析 src/uk_ukl.inc (与运行时同源, 防漂移)。

--fuel-bound: 无环 CFG 最长路径成本上界 (成本表 v2, syscall 按
登记档/deny 512) 写入 fuel=; 有环拒绝 (rc=2, 静态上界不存在,
不冒充)。--json-report PATH 写分析报告。

第十七阶段 (legacy 迁移债清一项: 条件边精化对齐运行时):
状态扩最近 cmp 操作数对 (写操作数/r14 失效、join 不一致失效,
同 uk_ukl_tag.inc cmp_a/cmp_b 纪律); 条件跳转双边按有符号
关系对双侧常量集存在性过滤 (同运行时常量集 x 常量集精化),
过滤为空的边判不可行不传播。不可行分支上的未登记能力号
不再误报 excluded_unregistered、重档能力不再抬高
--fuel-bound 的 syscall 最大档 (上界收紧仍 sound: 实际轨迹
必满足边关系)。一侧 UNKNOWN/自比较/双边同目标不精化保守
保留; load/call/syscall 返回派生 r8 仍 unresolved 不冒充。
报告新增 cond_edges_refined/cond_edges_pruned (按最终不动点
状态计, 非 worklist 迭代计数)。
用法: ukl_migrate.py [--fuel N|--fuel-bound] [--strict]
                     [--json-report PATH] in.ukl [out.ukl]
migrate(text, fuel=0) 兼容旧接口返回 (out, caps)。
"""
import argparse, json, os, re, sys

OPS = ["nop", "loadi", "mov", "add", "sub", "mul", "and", "or", "xor",
       "shl", "shr", "div", "mod", "addi", "subi", "muli", "divi",
       "modi", "andi", "ori", "xori", "cmp", "jmp", "jz", "jnz", "jg",
       "jl", "call", "ret", "push", "pop", "load", "store", "loadw",
       "storew", "syscall", "halt"]
FORM = [0,1,2,3,3,3,3,3,3,3,3,3,3, 4,4,4,4,4,4,4,4,2,5,5,5,5,5,
        5,0,7,7,4,4,4,4,0,6]
OPIDX = {n: i for i, n in enumerate(OPS)}
MAX_CONST_SET = 16
MAX_ABSTRACT_STACK = 64  # 抽象栈深度上限, 超限 widen 未知栈 (第十阶段)
UNKNOWN = None  # 寄存器/栈元素抽象值: frozenset[int] 或 UNKNOWN
# 抽象栈: tuple[元素,...] (已知深度) 或 UNKNOWN_STACK (深度/内容未知)
UNKNOWN_STACK = None

def load_registry():
    """从 src/uk_ukl.inc 实物解析能力登记表 {cap: cost}。"""
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "..", "src", "uk_ukl.inc")
    text = open(path).read()
    m = re.search(r"uk_ukl_caps\[\] = \{(.*?)\};", text, re.S)
    reg = {}
    for cap, cost in re.findall(r"\{(\d+),(\d+),\"", m.group(1)):
        reg[int(cap)] = int(cost)
    return reg

def parse_program(text):
    """解析 .ukl 文本 -> (insns, labels)。insn: dict(op,a,b,c,imm,
    imm_sym,label_ref,line)。只解析迁移分析所需形态; 坏行抛 ValueError
    带行号 (汇编器是最终裁判, 此处不静默跳过未知指令)。"""
    insns, labels = [], {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        s = raw.split(";")[0].strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(".ukl ") or s.startswith(".ukl\t"):
            continue
        if s.endswith(":") and " " not in s and "\t" not in s:
            name = s[:-1]
            if name in labels:
                raise ValueError("line %d: duplicate label %s" % (lineno, name))
            labels[name] = len(insns)
            continue
        parts = s.split(None, 1)
        name = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if name in (".str", ".file", ".handler"):
            continue
        if name not in OPIDX:
            raise ValueError("line %d: unknown op %s" % (lineno, name))
        op = OPIDX[name]
        args = [x.strip() for x in rest.split(",")] if rest.strip() else []
        ins = {"op": op, "name": name, "a": 0, "b": 0, "c": 0,
               "imm": 0, "imm_sym": None, "label_ref": None,
               "line": lineno}
        def reg(x):
            if not re.fullmatch(r"[rR]\d+", x) or not 0 <= int(x[1:]) <= 15:
                raise ValueError("line %d: bad reg %s" % (lineno, x))
            return int(x[1:])
        def imm(x):
            if x.startswith("@"):
                ins["imm_sym"] = x[1:]
                return 0
            return int(x, 0) & 0xffffffff
        form = FORM[op]
        want = {0: 0, 1: 2, 2: 2, 3: 3, 4: 3, 5: 1, 6: 1, 7: 1}[form]
        if len(args) != want:
            raise ValueError("line %d: %s expects %d operands, got %d"
                             % (lineno, name, want, len(args)))
        if form == 1:
            ins["a"] = reg(args[0]); ins["imm"] = imm(args[1])
        elif form == 2:
            ins["a"] = reg(args[0]); ins["b"] = reg(args[1])
        elif form == 3:
            ins["a"] = reg(args[0]); ins["b"] = reg(args[1])
            ins["c"] = reg(args[2])
        elif form == 4:
            ins["a"] = reg(args[0]); ins["b"] = reg(args[1])
            ins["imm"] = imm(args[2])
        elif form == 5:
            ins["label_ref"] = args[0]
        elif form == 6:
            ins["imm"] = imm(args[0])
        elif form == 7:
            ins["a"] = reg(args[0])
        insns.append(ins)
    for ins in insns:
        if ins["label_ref"] is not None:
            if ins["label_ref"] not in labels:
                raise ValueError("line %d: unknown label %s"
                                 % (ins["line"], ins["label_ref"]))
            ins["imm"] = labels[ins["label_ref"]]
    return insns, labels

def successors(insns, pc):
    """AI 边: call 目标+返回 (clobber 在 transfer), ret 无出边。"""
    ins = insns[pc]
    op = ins["name"]
    fall = [pc + 1] if pc + 1 < len(insns) else []
    if op == "halt" or op == "ret":
        return []
    if op == "jmp":
        return [ins["imm"]]
    if op in ("jz", "jnz", "jg", "jl"):
        return [ins["imm"]] + fall
    if op == "call":
        return [ins["imm"]] + fall
    return fall

def _binop(name, x, y):
    if name in ("add", "addi"): return (x + y) & 0xffffffff
    if name in ("sub", "subi"): return (x - y) & 0xffffffff
    if name in ("mul", "muli"): return (x * y) & 0xffffffff
    if name in ("and", "andi"): return x & y
    if name in ("or", "ori"): return x | y
    if name in ("xor", "xori"): return x ^ y
    if name == "shl": return (x << (y & 31)) & 0xffffffff
    if name == "shr": return x >> (y & 31)
    if name in ("div", "divi"): return x // y if y else 0
    if name in ("mod", "modi"): return x % y if y else 0
    raise AssertionError(name)

def _combine(name, xs, ys):
    if xs is UNKNOWN or ys is UNKNOWN:
        return UNKNOWN
    out = {_binop(name, x, y) for x in xs for y in ys}
    return frozenset(out) if len(out) <= MAX_CONST_SET else UNKNOWN

def _join_val(old, new):
    """常量集 join: UNKNOWN 吸收, 并集超限 widen。返回 (值, changed)。"""
    if old is UNKNOWN:
        return UNKNOWN, False
    if new is UNKNOWN:
        return UNKNOWN, True
    merged = old | new
    if len(merged) > MAX_CONST_SET:
        return UNKNOWN, True
    return merged, merged != old

def _join_stack(old, new):
    """抽象栈 join: 任一未知/异深度 -> 未知栈; 同深度逐元素 join。"""
    if old is UNKNOWN_STACK:
        return UNKNOWN_STACK, False
    if new is UNKNOWN_STACK or len(old) != len(new):
        return UNKNOWN_STACK, True
    out, changed = [], False
    for x, y in zip(old, new):
        v, ch = _join_val(x, y)
        out.append(v); changed = changed or ch
    return tuple(out), changed

def _signed(v):
    return v - (1 << 32) if v >> 31 else v

def _edge_refine(regs, cmp_pair, op, taken):
    """条件边常量集精化 (第十七阶段)。返回 (regs, refined):
    regs=None 表示边不可行 (过滤为空) 不传播; refined 表示
    本边实际收紧了任一侧集。双侧集精确、实际执行对必满足
    边关系, 存在性过滤 sound; 一侧 UNKNOWN/无 cmp/自比较
    不精化原样返回。"""
    if cmp_pair is None:
        return regs, False
    ra, rb = cmp_pair
    if ra == rb or regs[ra] is UNKNOWN or regs[rb] is UNKNOWN:
        return regs, False
    rel = {("jz", True): "eq", ("jz", False): "ne",
           ("jnz", True): "ne", ("jnz", False): "eq",
           ("jg", True): "gt", ("jg", False): "le",
           ("jl", True): "lt", ("jl", False): "ge"}[(op, taken)]
    def ok(x, y):
        sx, sy = _signed(x), _signed(y)
        return {"eq": sx == sy, "ne": sx != sy, "lt": sx < sy,
                "le": sx <= sy, "gt": sx > sy, "ge": sx >= sy}[rel]
    ka = frozenset(x for x in regs[ra]
                   if any(ok(x, y) for y in regs[rb]))
    kb = frozenset(y for y in regs[rb]
                   if any(ok(x, y) for x in regs[ra]))
    if not ka or not kb:
        return None, True
    if ka == regs[ra] and kb == regs[rb]:
        return regs, False
    out = list(regs)
    out[ra], out[rb] = ka, kb
    return out, True

def analyze(text, registry=None):
    """常量集+抽象栈数据流。返回报告 dict: caps (已登记, 入头),
    excluded (未登记能力号), unresolved [{line,reason}], syscalls,
    syscalls_resolved, dynamic_r8_writes, pop_resolved (pop 回的
    已知常量集次数, 第十阶段), insns。"""
    if registry is None:
        registry = load_registry()
    insns, labels = parse_program(text)
    n = len(insns)
    # 状态: (regs[16], stack, cmp_pair) ; stack=tuple 或
    # UNKNOWN_STACK; cmp_pair=(ra,rb) 最近 cmp 操作数或 None
    # (第十七阶段, 同运行时 cmp_a/cmp_b 失效纪律)
    states = [None] * n
    if n:
        states[0] = ([frozenset([0])] * 16, (), None)
    work = [0] if n else []
    inwork = set(work)
    while work:
        pc = work.pop()
        inwork.discard(pc)
        st, stack, cmp_pair = states[pc]
        ins = insns[pc]
        op, a, b, c = ins["name"], ins["a"], ins["b"], ins["c"]
        out = list(st)
        out_stack = stack
        if op == "loadi":
            out[a] = UNKNOWN if ins["imm_sym"] else frozenset([ins["imm"]])
        elif op == "mov":
            out[a] = st[b]
        elif op in ("add", "sub", "mul", "and", "or", "xor", "shl",
                    "shr", "div", "mod"):
            out[a] = _combine(op, st[b], st[c])
        elif op in ("addi", "subi", "muli", "divi", "modi", "andi",
                    "ori", "xori"):
            ys = UNKNOWN if ins["imm_sym"] else frozenset([ins["imm"]])
            out[a] = _combine(op, st[b], ys)
        elif op == "cmp":
            if st[a] is not UNKNOWN and st[b] is not UNKNOWN:
                vals = set()
                for x in st[a]:
                    for y in st[b]:
                        sx = x - (1 << 32) if x >> 31 else x
                        sy = y - (1 << 32) if y >> 31 else y
                        vals.add((sx > sy) - (sx < sy))
                out[14] = frozenset(v & 0xffffffff for v in vals)
            else:
                out[14] = UNKNOWN
        elif op in ("load", "loadw"):
            out[a] = UNKNOWN
        elif op == "push":
            if stack is UNKNOWN_STACK or len(stack) >= MAX_ABSTRACT_STACK:
                out_stack = UNKNOWN_STACK  # 超限 widen, 不冒充已知深度
            else:
                out_stack = stack + (st[a],)
        elif op == "pop":
            if stack is UNKNOWN_STACK or not stack:
                out[a] = UNKNOWN  # 未知栈/空栈 (underflow trap 路径) 保守
                out_stack = stack
            else:
                out[a] = stack[-1]
                out_stack = stack[:-1]
        elif op == "syscall":
            out[0] = UNKNOWN
        # cmp 对跟踪: cmp 本身登记; 写 cmp 操作数或 r14 失效
        if op == "cmp":
            out_cmp = (a, b)
        else:
            written = None
            if op in ("loadi", "mov", "add", "sub", "mul", "and",
                      "or", "xor", "shl", "shr", "div", "mod",
                      "addi", "subi", "muli", "divi", "modi",
                      "andi", "ori", "xori", "load", "loadw", "pop"):
                written = a
            elif op == "syscall":
                written = 0
            out_cmp = cmp_pair
            if cmp_pair is not None and written is not None and \
                    written in (cmp_pair[0], cmp_pair[1], 14):
                out_cmp = None
        succs = successors(insns, pc)
        for succ in succs:
            if op == "call" and succ == pc + 1:
                # caller-saved 全 clobber + callee 栈效应任意: 栈未知
                sout, sstack, scmp = [UNKNOWN] * 16, UNKNOWN_STACK, None
            elif op == "call":
                # 目标边: 栈顶压 UNKNOWN 返回地址, 其下 caller 栈保留
                sout = out
                sstack = (UNKNOWN_STACK if stack is UNKNOWN_STACK
                          or len(stack) >= MAX_ABSTRACT_STACK
                          else stack + (UNKNOWN,))
                scmp = out_cmp
            elif op in ("jz", "jnz", "jg", "jl") and len(set(succs)) > 1:
                # 条件边精化: 双边同目标时不精化 (并集=原状态)
                sout, _refined = _edge_refine(
                    out, out_cmp, op, succ == ins["imm"])
                if sout is None:
                    continue  # 边不可行不传播
                sstack, scmp = out_stack, out_cmp
            else:
                sout, sstack, scmp = out, out_stack, out_cmp
            if states[succ] is None:
                states[succ] = (list(sout), sstack, scmp)
                changed = True
            else:
                changed = False
                regs, sstk, scmp_old = states[succ]
                for r in range(16):
                    regs[r], ch = _join_val(regs[r], sout[r])
                    changed = changed or ch
                sstk, ch = _join_stack(sstk, sstack)
                changed = changed or ch
                if scmp_old != scmp and scmp_old is not None:
                    scmp_old = None
                    changed = True
                states[succ] = (regs, sstk, scmp_old)
            if changed and succ not in inwork:
                work.append(succ); inwork.add(succ)
    # pop_resolved 按最终不动点状态计 (中间态已知不算, join widen 后不冒充)
    pop_resolved = {pc for pc, ins in enumerate(insns)
                    if ins["name"] == "pop" and states[pc] is not None
                    and states[pc][1] is not UNKNOWN_STACK
                    and states[pc][1] and states[pc][1][-1] is not UNKNOWN}
    caps, excluded, unresolved = set(), set(), []
    syscalls = resolved = 0
    for pc, ins in enumerate(insns):
        if ins["name"] != "syscall" or states[pc] is None:
            continue
        syscalls += 1
        r8 = states[pc][0][8]
        if r8 is UNKNOWN:
            unresolved.append({"line": ins["line"], "pc": pc,
                               "reason": "r8 dynamic/unknown at syscall"})
        else:
            resolved += 1
            for v in r8:
                (caps if v in registry else excluded).add(v)
    # 条件边精化计数按最终不动点状态计 (非 worklist 迭代数)
    cond_refined = cond_pruned = 0
    for pc, ins in enumerate(insns):
        if ins["name"] not in ("jz", "jnz", "jg", "jl") or \
                states[pc] is None:
            continue
        regs, _stk, cmp_pair = states[pc]
        for taken in (True, False):
            _out, refined = _edge_refine(regs, cmp_pair,
                                         ins["name"], taken)
            if _out is None:
                cond_pruned += 1
            elif refined:
                cond_refined += 1
    dyn_writes = sum(1 for ins in insns
                     if ins["a"] == 8 and ins["name"] not in
                     ("loadi", "cmp", "store", "storew", "push")
                     and FORM[ins["op"]] in (1, 2, 3, 4, 7))
    return {"caps": sorted(caps), "excluded_unregistered": sorted(excluded),
            "unresolved": unresolved, "syscalls": syscalls,
            "syscalls_resolved": resolved,
            "dynamic_r8_writes": dyn_writes,
            "pop_resolved": len(pop_resolved), "insns": n,
            "cond_edges_refined": cond_refined,
            "cond_edges_pruned": cond_pruned,
            "registry_size": len(registry)}

# 成本表 v2 逐 opcode (与 src/uk_ukl.inc uk_ukl_op_cost 一致, 门禁断言)
OP_COST = [1]*27 + [2, 1, 1, 1, 32, 32, 32, 32, 0, 1]

def fuel_bound(text, registry=None):
    """无环 CFG 最长路径上界。返回 bound int; 有环抛 ValueError。
    轨迹边: ret 至全部 call 返回点; syscall 按 caps 最大档
    (UNKNOWN 按封顶 8192, 未登记 deny 512)。"""
    if registry is None:
        registry = load_registry()
    insns, _ = parse_program(text)
    n = len(insns)
    rep = analyze(text, registry)
    cap_costs = [registry[v] for v in rep["caps"]] + \
                [512] * len(rep["excluded_unregistered"])
    if rep["unresolved"]:
        cap_costs.append(8192)
    max_cap = max(cap_costs) if cap_costs else 512
    call_falls = [pc + 1 for pc, ins in enumerate(insns)
                  if ins["name"] == "call" and pc + 1 < n]
    def trace_succ(pc):
        ins = insns[pc]
        op = ins["name"]
        fall = [pc + 1] if pc + 1 < n else []
        if op == "halt":
            return []
        if op == "jmp":
            return [ins["imm"]]
        if op in ("jz", "jnz", "jg", "jl"):
            return [ins["imm"]] + fall
        if op == "call":
            return [ins["imm"]]
        if op == "ret":
            return list(call_falls)
        return fall
    color = [0] * n
    best = [0] * n
    if n == 0:
        return 0
    stack = [(0, iter(trace_succ(0)))]
    color[0] = 1
    order = []
    while stack:
        pc, it = stack[-1]
        advanced = False
        for succ in it:
            if color[succ] == 1:
                raise ValueError("reachable cycle at pc=%d: "
                                 "static fuel bound does not exist" % succ)
            if color[succ] == 0:
                color[succ] = 1
                stack.append((succ, iter(trace_succ(succ))))
                advanced = True
                break
        if not advanced:
            color[pc] = 2
            order.append(pc)
            stack.pop()
    for pc in order:
        cost = max_cap if insns[pc]["name"] == "syscall" \
            else OP_COST[insns[pc]["op"]]
        best[pc] = cost + max([best[s] for s in trace_succ(pc)] or [0])
    return best[0]

def migrate(text, fuel=0, strict=False, registry=None):
    for line in text.splitlines():
        s = line.split(";")[0].strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(".ukl ") or s.startswith(".ukl\t"):
            raise ValueError("already has module header")
        break
    rep = analyze(text, registry)
    if strict and rep["unresolved"]:
        raise ValueError("unresolved dynamic r8 at syscall lines %s "
                         "(strict: refuse incomplete caps)"
                         % [u["line"] for u in rep["unresolved"]])
    caps = rep["caps"]
    feats = 3 if fuel else 1
    head = ".ukl UKL1 major=1 features=%d cost=2 caps=%s" % (
        feats, ",".join(map(str, caps)) if caps else "none")
    if fuel:
        head += " fuel=%d" % fuel
    return head + "\n" + text, caps

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fuel", type=int, default=0)
    ap.add_argument("--fuel-bound", action="store_true",
                    help="compute acyclic fuel bound and set fuel=bound")
    ap.add_argument("--strict", action="store_true",
                    help="refuse migration if any syscall r8 unresolved")
    ap.add_argument("--json-report", metavar="PATH")
    ap.add_argument("inp"); ap.add_argument("out", nargs="?")
    a = ap.parse_args()
    text = open(a.inp).read()
    try:
        rep = analyze(text)
        fuel = a.fuel
        if a.fuel_bound:
            fuel = fuel_bound(text)
            rep["fuel_bound"] = fuel
        out, caps = migrate(text, fuel, strict=a.strict)
    except ValueError as e:
        print("ukl_migrate: %s: %s" % (a.inp, e), file=sys.stderr)
        return 2
    if a.json_report:
        with open(a.json_report, "w") as f:
            json.dump(rep, f, indent=1, sort_keys=True)
    print("ukl_migrate: %s caps=%s excluded_unregistered=%s "
          "syscalls=%d/%d resolved unresolved=%s"
          % (a.inp, caps, rep["excluded_unregistered"],
             rep["syscalls_resolved"], rep["syscalls"],
             [u["line"] for u in rep["unresolved"]]), file=sys.stderr)
    if a.out:
        open(a.out, "w").write(out)
    else:
        sys.stdout.write(out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
