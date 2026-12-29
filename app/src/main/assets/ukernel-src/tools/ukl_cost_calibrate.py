#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukl_cost_calibrate.py — .ukl 成本表 v2 宿主实测校准 + src-L3 销账台账
(第九阶段切片 D)。

定位: ukernel 是用户态内核/执行环境, 不是虚拟机; SELinux 只放行
(avc_denial 类测的是 would-deny FINDING 路径, 事务仍放行, 不做拒绝);
不加 LICENSE。

承 UKL-FREEZE-phase5/6/7 成本阻断: "成本 calibrated=false、src-L3:
宿主序已拟合, 真机量级带未采集"。本工具把未校准项逐项拆开销账:
  - 37 opcode 逐个登记: 能在循环里真跑的给宿主实测比 (HOST-MEASURED),
    语义上不能循环的 (halt/ret 单独/syscall 按能力档) 登记原因;
  - 能力档 query/avc/io/ctl/heavy/deny 各选幂等代表 syscall 真跑;
  - 冷/热、访存 miss/reclaim、AVC permissive、真机量级带等宿主测不了
    的登记 BLOCKED-DEVICE / NOT-MEASURED, 不冒充已校准。
宿主实测只证明本机解释器相对成本序与价格序/不低价关系 (src-L1 宿主
证据), 不升档: calibrated 恒 false、src 恒 src-L3, 真机证据包落地前
成本表不冻结。改价须成本表版本递增 + 耗尽点向量重跑, 本工具只报
UNDERPRICED 候选不自动改值。

第十阶段证据补强 (不升档): phase9 同类推定的 13 opcode
(or/xor/shr/subi/muli/divi/modi/andi/ori/xori/jnz/jg/jl) 全部改
直测类, 条件跳转四 op 各测 taken/not-taken 两形态 (cmp+jcc 为一
单位); AVC permissive 档 (--permissive + would-deny 上下文) 由
NOT-MEASURED 改宿主实测。仍未测: 冷/热缓存、访存 miss/reclaim、
真机量级带 (BLOCKED-DEVICE), calibrated=false/src-L3 不变。

方法 (与 fuel_microbench.py 同口径并扩展): 每类循环 x 展开 100,
空循环对照扣除, 预热不计, 重复取中位并报 min/p25/p75 离散度;
慢类 (syscall/AVC) 降迭代。价格实物解析 src/uk_ukl.inc
(uk_ukl_op_cost + uk_ukl_caps), 与运行时同源防漂移。

用法: python3 tools/ukl_cost_calibrate.py [--repeats 5] [--iters 20000]
      [--json out.json] [--quick]
"""
import argparse, hashlib, json, os, platform, re, statistics, subprocess
import sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, "build", "ukernel")
UNROLL = 100

OPS = ["nop", "loadi", "mov", "add", "sub", "mul", "and", "or", "xor",
       "shl", "shr", "div", "mod", "addi", "subi", "muli", "divi",
       "modi", "andi", "ori", "xori", "cmp", "jmp", "jz", "jnz", "jg",
       "jl", "call", "ret", "push", "pop", "load", "store", "loadw",
       "storew", "syscall", "halt"]


def load_prices():
    """实物解析 src/uk_ukl.inc: (op_cost[37], {cap:(cost,klass)})。"""
    text = open(os.path.join(ROOT, "src", "uk_ukl.inc")).read()
    m = re.search(r"uk_ukl_op_cost\[37\] = \{(.*?)\};", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    op_cost = [int(x) for x in re.findall(r"\d+", body)]
    assert len(op_cost) == 37, op_cost
    m = re.search(r"uk_ukl_caps\[\] = \{(.*?)UK_UKL_NCAPS", text, re.S)
    caps = {}
    for cap, cost, klass in re.findall(r'\{(\d+),(\d+),"(\w+)"\}', m.group(1)):
        caps[int(cap)] = (int(cost), klass)
    return op_cost, caps


# 类别 -> dict(body=展开体模板({i}=展开序号), pre=前置, ipu=每单位指令数,
#              price_ops=[opcode 名...] 或 price_caps=[cap...] 计价,
#              iter_div, policy=需 --policy, head=模块头)
# 寄存器: r9=计数 r10=1 r11=0(零初始化) r0..r7 工作 r8=syscall 号
BUF = '.str buf "0123456789abcdef0123456789abcdef"\n'
CLASSES = {
    "control_empty": dict(body="", pre="", ipu=0, price=0),
    "op_nop": dict(body="nop\n", pre="", ipu=1, price_ops=["nop"]),
    "op_loadi": dict(body="loadi r1, 12345\n", pre="", ipu=1,
                     price_ops=["loadi"]),
    "op_mov": dict(body="mov r1, r2\n", pre="loadi r2, 7\n", ipu=1,
                   price_ops=["mov"]),
    "op_add": dict(body="add r1, r1, r2\n",
                   pre="loadi r1, 1\nloadi r2, 3\n", ipu=1,
                   price_ops=["add"]),
    "op_sub": dict(body="sub r1, r1, r2\n",
                   pre="loadi r1, 1000000\nloadi r2, 1\n", ipu=1,
                   price_ops=["sub"]),
    "op_mul": dict(body="mul r1, r1, r2\n",
                   pre="loadi r1, 1\nloadi r2, 1\n", ipu=1,
                   price_ops=["mul"]),
    "op_and": dict(body="and r1, r1, r2\n",
                   pre="loadi r1, 65535\nloadi r2, 255\n", ipu=1,
                   price_ops=["and"]),
    # 第十阶段: phase9 同类推定 13 opcode 改直测 (or/xor/shr/立即数族)
    "op_or": dict(body="or r1, r1, r2\n",
                  pre="loadi r1, 65535\nloadi r2, 255\n", ipu=1,
                  price_ops=["or"]),
    "op_xor": dict(body="xor r1, r1, r2\n",
                   pre="loadi r1, 65535\nloadi r2, 255\n", ipu=1,
                   price_ops=["xor"]),
    "op_shl": dict(body="shl r1, r2, r3\n",
                   pre="loadi r2, 1\nloadi r3, 3\n", ipu=1,
                   price_ops=["shl"]),
    "op_shr": dict(body="shr r3, r1, r2\n",
                   pre="loadi r1, 1000000\nloadi r2, 3\n", ipu=1,
                   price_ops=["shr"]),
    "op_div": dict(body="div r3, r1, r2\n",
                   pre="loadi r1, 1000000\nloadi r2, 7\n", ipu=1,
                   price_ops=["div"]),
    "op_mod": dict(body="mod r3, r1, r2\n",
                   pre="loadi r1, 1000000\nloadi r2, 7\n", ipu=1,
                   price_ops=["mod"]),
    "op_addi": dict(body="addi r1, r1, 3\n", pre="loadi r1, 1\n", ipu=1,
                    price_ops=["addi"]),
    "op_subi": dict(body="subi r1, r1, 3\n", pre="loadi r1, 1000000\n",
                    ipu=1, price_ops=["subi"]),
    "op_muli": dict(body="muli r1, r1, 1\n", pre="loadi r1, 7\n", ipu=1,
                    price_ops=["muli"]),
    "op_divi": dict(body="divi r3, r1, 7\n", pre="loadi r1, 1000000\n",
                    ipu=1, price_ops=["divi"]),
    "op_modi": dict(body="modi r3, r1, 7\n", pre="loadi r1, 1000000\n",
                    ipu=1, price_ops=["modi"]),
    "op_andi": dict(body="andi r1, r1, 255\n", pre="loadi r1, 65535\n",
                    ipu=1, price_ops=["andi"]),
    "op_ori": dict(body="ori r1, r1, 255\n", pre="loadi r1, 65535\n",
                   ipu=1, price_ops=["ori"]),
    "op_xori": dict(body="xori r1, r1, 255\n", pre="loadi r1, 65535\n",
                    ipu=1, price_ops=["xori"]),
    "op_cmp": dict(body="cmp r1, r2\n", pre="loadi r1, 5\nloadi r2, 7\n",
                   ipu=1, price_ops=["cmp"]),
    "op_jmp": dict(body="jmp L{i}\nL{i}:\n", pre="", ipu=1,
                   price_ops=["jmp"]),
    # 条件跳转: cmp+jcc 两指令为一单位; 第十阶段四 op taken/not-taken
    # 两形态全直测 (taken 跳至紧邻标签, 走 dispatch 取边路径)
    "op_jz_nottaken": dict(body="cmp r1, r2\njz L{i}\nL{i}:\n",
                           pre="loadi r1, 5\nloadi r2, 7\n", ipu=2,
                           price_ops=["cmp", "jz"]),
    "op_jz_taken": dict(body="cmp r1, r2\njz L{i}\nL{i}:\n",
                        pre="loadi r1, 5\nloadi r2, 5\n", ipu=2,
                        price_ops=["cmp", "jz"]),
    "op_jnz_nottaken": dict(body="cmp r1, r2\njnz L{i}\nL{i}:\n",
                            pre="loadi r1, 5\nloadi r2, 5\n", ipu=2,
                            price_ops=["cmp", "jnz"]),
    "op_jnz_taken": dict(body="cmp r1, r2\njnz L{i}\nL{i}:\n",
                         pre="loadi r1, 5\nloadi r2, 7\n", ipu=2,
                         price_ops=["cmp", "jnz"]),
    "op_jg_nottaken": dict(body="cmp r1, r2\njg L{i}\nL{i}:\n",
                           pre="loadi r1, 5\nloadi r2, 7\n", ipu=2,
                           price_ops=["cmp", "jg"]),
    "op_jg_taken": dict(body="cmp r1, r2\njg L{i}\nL{i}:\n",
                        pre="loadi r1, 7\nloadi r2, 5\n", ipu=2,
                        price_ops=["cmp", "jg"]),
    "op_jl_nottaken": dict(body="cmp r1, r2\njl L{i}\nL{i}:\n",
                           pre="loadi r1, 7\nloadi r2, 5\n", ipu=2,
                           price_ops=["cmp", "jl"]),
    "op_jl_taken": dict(body="cmp r1, r2\njl L{i}\nL{i}:\n",
                        pre="loadi r1, 5\nloadi r2, 7\n", ipu=2,
                        price_ops=["cmp", "jl"]),
    "op_call_ret": dict(body="call sub\n", pre="", ipu=2,
                        price_ops=["call", "ret"], tail="sub:\nret\n"),
    "op_push_pop": dict(body="push r1\npop r1\n", pre="loadi r1, 5\n",
                        ipu=2, price_ops=["push", "pop"]),
    "op_load": dict(body="load r3, r0, 0\n", pre=BUF + "loadi r0, @buf\n",
                    ipu=1, price_ops=["load"]),
    "op_store": dict(body="store r3, r0, 4\n",
                     pre=BUF + "loadi r0, @buf\nloadi r3, 65\n", ipu=1,
                     price_ops=["store"]),
    "op_loadw": dict(body="loadw r3, r0, 0\n", pre=BUF + "loadi r0, @buf\n",
                     ipu=1, price_ops=["loadw"]),
    "op_storew": dict(body="storew r3, r0, 4\n",
                      pre=BUF + "loadi r0, @buf\nloadi r3, 305419896\n",
                      ipu=1, price_ops=["storew"]),
    # 能力档代表 (幂等/只读/查询形态, r0 每单位复位防结果串扰)
    "cap_query_getpid": dict(body="syscall\n", pre="loadi r8, 172\n",
                             ipu=1, price_caps=[172], iter_div=20),
    "cap_query_api": dict(body="syscall\n", pre="loadi r8, 1030\n",
                          ipu=1, price_caps=[1030], iter_div=20),
    "cap_io_brk": dict(body="mov r0, r11\nsyscall\n", pre="loadi r8, 214\n",
                       ipu=2, price_ops=["mov"], price_caps=[214],
                       iter_div=20),
    "cap_ctl_membarrier": dict(
        body="mov r0, r11\nmov r1, r11\nsyscall\n", pre="loadi r8, 283\n",
        ipu=3, price_ops=["mov", "mov"], price_caps=[283], iter_div=20),
    "cap_heavy_sync": dict(body="syscall\n", pre="loadi r8, 81\n",
                           ipu=1, price_caps=[81], iter_div=20),
    "cap_heavy_prlimit": dict(
        body="mov r0, r11\nloadi r1, 7\nmov r2, r11\nmov r3, r12\nsyscall\n",
        pre=BUF + "loadi r12, @buf\nloadi r8, 261\n", ipu=5,
        price_ops=["mov", "loadi", "mov", "mov"], price_caps=[261],
        iter_div=20),
    "cap_avc_grant": dict(
        body="mov r0, r12\nmov r1, r13\nmov r2, r15\nsyscall\n",
        pre='.str tc "u:object_r:app_data_file:s0"\n.str cls "file"\n'
            '.str perm "write"\nloadi r12, @tc\nloadi r13, @cls\n'
            'loadi r15, @perm\nloadi r8, 1040\n',
        ipu=4, price_ops=["mov"] * 3, price_caps=[1040], iter_div=20,
        policy=True),
    # would-deny FINDING 路径: 只放行口径下仍 granted, 测审计格式化成本
    "cap_avc_would_deny": dict(
        body="mov r0, r12\nmov r1, r13\nmov r2, r15\nsyscall\n",
        pre='.str tc "u:object_r:system_data_file:s0"\n.str cls "file"\n'
            '.str perm "write"\nloadi r12, @tc\nloadi r13, @cls\n'
            'loadi r15, @perm\nloadi r8, 1040\n',
        ipu=4, price_ops=["mov"] * 3, price_caps=[1040], iter_div=20,
        policy=True),
    # 第十阶段: AVC permissive 档实测 (--permissive + would-deny 上下文;
    # 只放行口径下仍 granted, 与 enforcing would-deny 对照审计成本)
    "cap_avc_permissive": dict(
        body="mov r0, r12\nmov r1, r13\nmov r2, r15\nsyscall\n",
        pre='.str tc "u:object_r:system_data_file:s0"\n.str cls "file"\n'
            '.str perm "write"\nloadi r12, @tc\nloadi r13, @cls\n'
            'loadi r15, @perm\nloadi r8, 1040\n',
        ipu=4, price_ops=["mov"] * 3, price_caps=[1040], iter_div=20,
        policy=True, permissive=True),
    "cap_deny_unregistered": dict(body="syscall\n", pre="loadi r8, 9999\n",
                                  ipu=1, price=512, iter_div=20),
    # 带头未声明能力: 执行期 -ENOSYS + deny 档扣费路径 (探测不免费)
    "cap_deny_undeclared": dict(
        body="syscall\n", pre="loadi r8, 172\n", ipu=1, price=512,
        iter_div=20,
        head=".ukl UKL1 major=1 features=3 cost=2 caps=none "
             "fuel=2000000000\n"),
}

# 37 opcode -> 测量类 (None = 不能循环真跑, 登记原因)
OP_COVERAGE = {
    "nop": "op_nop", "loadi": "op_loadi", "mov": "op_mov",
    "add": "op_add", "sub": "op_sub", "mul": "op_mul", "and": "op_and",
    "or": "op_or", "xor": "op_xor", "shl": "op_shl", "shr": "op_shr",
    "div": "op_div", "mod": "op_mod", "addi": "op_addi",
    "subi": "op_subi", "muli": "op_muli", "divi": "op_divi",
    "modi": "op_modi", "andi": "op_andi", "ori": "op_ori",
    "xori": "op_xori", "cmp": "op_cmp", "jmp": "op_jmp",
    # 条件跳转主类 not-taken; taken 形态另有 op_*_taken 行同测
    "jz": "op_jz_nottaken", "jnz": "op_jnz_nottaken",
    "jg": "op_jg_nottaken", "jl": "op_jl_nottaken",
    "call": "op_call_ret", "ret": "op_call_ret",
    "push": "op_push_pop", "pop": "op_push_pop",
    "load": "op_load", "store": "op_store", "loadw": "op_loadw",
    "storew": "op_storew",
    "syscall": None,  # 按能力档逐项计价, 见 cap_* 类
    "halt": None,     # 终止指令, 无循环形态; 价格 base=1 登记
}
# 同类推定 (非直测) 的 opcode: 第十阶段 13 项全改直测, 现为空集
# (保留名字兼容旧引用; 新 opcode 无直测类时须登记于此, 不得静默推定)
INFERRED_OPS = set()


def class_price(spec, op_cost, caps):
    if "price" in spec:
        return spec["price"]
    total = sum(op_cost[OPS.index(o)] for o in spec.get("price_ops", []))
    total += sum(caps[c][0] for c in spec.get("price_caps", []))
    return total


def gen_program(cls, iters):
    spec = CLASSES[cls]
    head = spec.get("head", "")
    if cls.startswith("cap_") and not head and cls != "cap_deny_unregistered":  # 未登记能力带头会被类型层 strict 拒, 保持 legacy audit
        # 能力档价格 x 单位数超默认燃料 2 亿: 带头显式大预算 (features
        # bit0+bit1), caps 声明该代表能力 (deny 类 caps=none)
        caps = spec.get("price_caps", [])
        head = (".ukl UKL1 major=1 features=3 cost=2 caps=%s "
                "fuel=2000000000\n"
                % (",".join(map(str, caps)) if caps else "none"))
    body = "".join(spec["body"].replace("{i}", str(i))
                   for i in range(UNROLL))
    return (head + spec["pre"]
            + "loadi r9, %d\nloadi r10, 1\nloop:\n" % iters
            + body
            + "sub r9, r9, r10\ncmp r9, r11\njnz loop\nhalt 0\n"
            + spec.get("tail", ""))


def _bench_cmd(cls, iters, tmp):
    spec = CLASSES[cls]
    iters = max(iters // spec.get("iter_div", 1), 100)
    path = os.path.join(tmp, cls + ".ukl")
    with open(path, "w") as f:
        f.write(gen_program(cls, iters))
    cmd = [UK, "--api", "37"]
    if spec.get("policy"):
        cmd += ["--policy",
                os.path.join(ROOT, "build", "policies", "android37.ukp")]
    if spec.get("permissive"):
        cmd.append("--permissive")
    cmd.append(path)
    return cmd, iters

def _row(cls, iters, times, repeats):
    times = sorted(times)
    return {"class": cls, "units": iters * UNROLL, "iters": iters,
            "median_s": statistics.median(times), "min_s": times[0],
            "p25_s": times[len(times) // 4],
            "p75_s": times[(3 * len(times)) // 4],
            "repeats": repeats, "instr_per_unit": CLASSES[cls]["ipu"]}

def bench(cls, iters, repeats, tmp):
    cmd, iters = _bench_cmd(cls, iters, tmp)
    r = subprocess.run(cmd, capture_output=True, timeout=120)  # 预热不计
    if r.returncode != 0:
        raise RuntimeError("%s warmup rc=%d %s"
                           % (cls, r.returncode, r.stderr.decode()[:200]))
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        times.append(time.perf_counter() - t0)
        if r.returncode != 0:
            raise RuntimeError("%s rc=%d" % (cls, r.returncode))
    return _row(cls, iters, times, repeats)

def bench_all(iters, repeats, tmp):
    """第十阶段: 跨类交错轮次测量。逐类顺序测在宿主负载漂移时比值
    系统性偏斜 (后测类吃负载峰值); 交错后每类样本分布在全部轮次,
    与 base 同轮对照, 中位比更可比。预热逐类不计。"""
    cmds = {cls: _bench_cmd(cls, iters, tmp) for cls in CLASSES}
    for cls, (cmd, _it) in cmds.items():
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError("%s warmup rc=%d %s"
                               % (cls, r.returncode,
                                  r.stderr.decode()[:200]))
    times = {cls: [] for cls in CLASSES}
    for _round in range(repeats):
        for cls, (cmd, _it) in cmds.items():
            t0 = time.perf_counter()
            r = subprocess.run(cmd, capture_output=True, timeout=120)
            times[cls].append(time.perf_counter() - t0)
            if r.returncode != 0:
                raise RuntimeError("%s rc=%d" % (cls, r.returncode))
    return {cls: _row(cls, cmds[cls][1], times[cls], repeats)
            for cls in CLASSES}


def calibrate(iters=20000, repeats=5):
    """真跑全部类, 返回报告 dict (含 src-L3 销账台账)。"""
    if not os.path.isfile(UK):
        raise RuntimeError("build/ukernel 不存在, 先 make build")
    if iters * (UNROLL * 2 + 3) >= 5000000:
        raise RuntimeError("iters 过大: 超 VM 步数上限 5000000")
    op_cost, caps = load_prices()
    tmp = tempfile.mkdtemp(prefix="ukl-cost9-")
    rows = bench_all(iters, repeats, tmp)  # 交错轮次, 见 bench_all
    # 第十阶段估计量: min (宿主噪声只增时延, min 最接近无干扰真值;
    # 中位在并行负载突发下系统性偏斜)。median/p25/p75 仍登记离散度。
    # 与 phase9 中位口径比值不直接可比, 存档 fingerprint 记 estimator。
    ctrl = rows["control_empty"]["min_s"]
    for cls, row in rows.items():
        net = max(row["min_s"] - ctrl, 0.0)
        row["net_s"] = net
        row["ns_per_unit"] = net / row["units"] * 1e9 if row["units"] else 0.0
        row["ns_per_instr"] = (row["ns_per_unit"] / row["instr_per_unit"]
                               if row["instr_per_unit"] else 0.0)
        row["price"] = class_price(CLASSES[cls], op_cost, caps)
    base = rows["op_add"]["ns_per_unit"]
    for row in rows.values():
        row["ratio_to_base_unit"] = (row["ns_per_unit"] / base
                                     if base else 0.0)
        # 不低价判据: 价格 >= 实测比 (base 档价格 1, 实测比 ~1 容噪声)
        row["underpriced"] = bool(
            row["price"] and row["ratio_to_base_unit"] > row["price"] * 1.25)
        row["headroom"] = (round(row["price"] / row["ratio_to_base_unit"], 3)
                           if row["ratio_to_base_unit"] else None)

    # ---- src-L3 未校准项逐项销账台账 ----
    ledger = []
    for op in OPS:
        cls = OP_COVERAGE[op]
        if cls is None:
            ledger.append({
                "item": "opcode:%s" % op, "status": "REGISTERED",
                "price": op_cost[OPS.index(op)],
                "note": ("按能力档逐项计价 (cap_* 类)" if op == "syscall"
                         else "终止指令无循环形态, base 档登记")})
        elif op in INFERRED_OPS:
            ledger.append({
                "item": "opcode:%s" % op, "status": "HOST-INFERRED",
                "measured_class": cls, "price": op_cost[OPS.index(op)],
                "ratio_to_base_unit":
                    round(rows[cls]["ratio_to_base_unit"], 3),
                "note": "同 form/同 dispatch 形态同类推定, 非直测"})
        else:
            ledger.append({
                "item": "opcode:%s" % op, "status": "HOST-MEASURED",
                "measured_class": cls, "price": op_cost[OPS.index(op)],
                "ratio_to_base_unit":
                    round(rows[cls]["ratio_to_base_unit"], 3),
                "underpriced": rows[cls]["underpriced"],
                "note": "宿主解释器实测 (src-L1 宿主证据), 真机带未采"})
    tiers = {}
    for cap, (cost, klass) in caps.items():
        tiers.setdefault(klass, []).append(cap)
    tier_rep = {"query": "cap_query_getpid", "avc": "cap_avc_grant",
                "io": "cap_io_brk", "ctl": "cap_ctl_membarrier",
                "heavy": "cap_heavy_sync"}
    for klass in sorted(tiers):
        cls = tier_rep.get(klass)
        ledger.append({
            "item": "cap_tier:%s" % klass,
            "status": "HOST-MEASURED-REP" if cls else "REGISTERED",
            "caps_in_tier": len(tiers[klass]),
            "price_range": [min(caps[c][0] for c in tiers[klass]),
                            max(caps[c][0] for c in tiers[klass])],
            "measured_class": cls,
            "ratio_to_base_unit":
                round(rows[cls]["ratio_to_base_unit"], 3) if cls else None,
            "underpriced": rows[cls]["underpriced"] if cls else None,
            "note": "代表 syscall 宿主实测; 档内逐项成本未逐个测, "
                    "重活 (ioctl/exec 类) 靠封顶档保守计"})
    ledger += [
        {"item": "cap_deny_path", "status": "HOST-MEASURED",
         "measured_class": "cap_deny_unregistered",
         "ratio_to_base_unit":
             round(rows["cap_deny_unregistered"]["ratio_to_base_unit"], 3),
         "note": "未登记 9999 与带头未声明两条 deny 路径均真跑"},
        {"item": "avc_would_deny_finding", "status": "HOST-MEASURED",
         "measured_class": "cap_avc_would_deny",
         "ratio_to_base_unit":
             round(rows["cap_avc_would_deny"]["ratio_to_base_unit"], 3),
         "note": "SELinux 只放行: would-deny 记 FINDING 仍 granted, "
                 "测审计格式化成本, 非拒绝路径"},
        {"item": "cold_hot_cache", "status": "NOT-MEASURED",
         "note": "预热后热态中位; 冷启动/指令缓存冷态未测 (batch-73 四档)"},
        {"item": "mem_miss_reclaim", "status": "NOT-MEASURED",
         "note": "访存走 uk_mem_check 热路径; 页回收/miss 形态宿主无对应物"},
        {"item": "avc_permissive", "status": "HOST-MEASURED",
         "measured_class": "cap_avc_permissive",
         "ratio_to_base_unit":
             round(rows["cap_avc_permissive"]["ratio_to_base_unit"], 3),
         "note": "第十阶段宿主实测: --permissive + would-deny 上下文 "
                 "仍 granted (只放行); 真机带未采, 不升档"},
        {"item": "real_device_band", "status": "BLOCKED-DEVICE",
         "note": "真机量级带未采集 (无真机证据包); 宿主比不得升档, "
                 "calibrated=false / src-L3 不变"},
        {"item": "guest_aarch64_channel", "status": "REGISTERED",
         "note": ".ukl 成本表只计量 VM 指令; AArch64 双通道不走此表, "
                 "不在本台账校准范围"},
    ]
    cpu = "?"
    try:
        for ln in open("/proc/cpuinfo"):
            if ln.startswith("model name"):
                cpu = ln.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "schema": "ukl-cost-calibrate/10",
        "calibrated": False, "src": "src-L3", "cost_table_version": 2,
        "state": "FREEZE-PARTIAL",
        "evidence": "host interpreter relative cost only (src-L1 host); "
                    "no real-device pack; multipliers stay L3",
        "fingerprint": {
            "system": platform.system(), "machine": platform.machine(),
            "kernel": platform.release(), "cpu": cpu,
            "python": platform.python_version(),
            "ukernel_sha256_16": hashlib.sha256(
                open(UK, "rb").read()).hexdigest()[:16],
            "iters": iters, "unroll": UNROLL, "repeats": repeats,
            "method": "interleaved-rounds", "estimator": "min"},
        "op_cost": op_cost, "registry_caps": len(caps),
        "tiers": {k: len(v) for k, v in sorted(tiers.items())},
        "rows": rows, "ledger": ledger,
        "underpriced_classes": sorted(c for c, r in rows.items()
                                      if r["underpriced"]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--iters", type=int, default=20000)
    ap.add_argument("--quick", action="store_true",
                    help="iters=4000 repeats=3 (门禁/冒烟)")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    if a.quick:
        a.iters, a.repeats = 4000, 3
    rep = calibrate(a.iters, a.repeats)
    print("环境: %s" % json.dumps(rep["fingerprint"], ensure_ascii=False))
    print("%-24s %10s %10s %8s %8s %s"
          % ("class", "ns/unit", "ratio", "price", "headroom", "flag"))
    for cls in sorted(rep["rows"], key=lambda c:
                      rep["rows"][c]["ratio_to_base_unit"]):
        r = rep["rows"][cls]
        if cls == "control_empty":
            continue
        print("%-24s %10.2f %10.3f %8d %8s %s"
              % (cls, r["ns_per_unit"], r["ratio_to_base_unit"],
                 r["price"], r["headroom"],
                 "UNDERPRICED?" if r["underpriced"] else ""))
    from collections import Counter
    print("台账: %s" % dict(Counter(e["status"] for e in rep["ledger"])))
    print("calibrated=false src-L3 FREEZE-PARTIAL (宿主实测不升档); "
          "underpriced=%s" % rep["underpriced_classes"])
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rep, f, ensure_ascii=False, indent=1, sort_keys=True)
        print("json -> %s" % a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
