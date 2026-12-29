#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fuel_microbench.py — batch-69 §2.2 步骤1: .ukl 解释器指令类相对成本微基准。

方法(预冻结口径, 跑前写死):
- 每类生成循环程序: 外层计数循环 x 内层展开 U=100 条同类指令, 总指令数
  低于 VM 步数上限 5,000,000 (src/ukernel.c uk_vm_run 调用点)。
- 空循环对照组(同迭代数、无展开体)扣除循环/进程启动开销; 每类重复 R 次
  取中位, 报 ns/op 与相对 base(add) 比值。冷/热: 首跑预热不计。
- 这是解释器实现成本 (src-L1 本机实测), 不是 guest 语义成本真值 (batch-69
  §2.2-1); 燃料是确定性计量语义不是时序模拟 (§2.1), 校准判据是相对成本序
  与总量级, 不是与本机 ns 对齐。无真机证据包前倍率维持 L3/FREEZE-PARTIAL,
  本工具不升档、不改 profiles.json。
- 拟合 (batch-69 §2.2-2): 内存档 {2,4,8}、call 档 {4,8,16} 网格, 选
  "价格序与实测序一致且价格比 >= 实测比(不低价绕过计量, 43 §5 封顶条)"
  的最小档; 若实测比 < 最小档, 结论为现行档保守(过价)而非下调——下调须
  成本表版本递增+耗尽点向量全量重跑, 不在本工具内自动改值。

用法: python3 tools/fuel_microbench.py [--repeats 7] [--iters 20000]
      [--json out.json]
"""
import argparse, hashlib, json, os, platform, statistics, subprocess, sys
import tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, "build", "ukernel")
UNROLL = 100

# 类别 -> (展开体行模板, 前置行, 每展开体指令数)
# 寄存器约定: r9=循环计数, r10=1, r0..r7 工作, r8=syscall 号
CLASSES = {
    "control_empty": ("", "", 0),
    "base_add": ("add r1, r1, r2\n", "loadi r1, 1\nloadi r2, 3\n", 1),
    "imm_addi": ("addi r1, r1, 3\n", "loadi r1, 1\n", 1),
    "mul": ("mul r1, r1, r2\n", "loadi r1, 1\nloadi r2, 1\n", 1),
    "div": ("div r3, r1, r2\n", "loadi r1, 1000000\nloadi r2, 7\n", 1),
    "mem_loadw": ("loadw r3, r0, 0\n",
                  '.str buf "0123456789abcdef0123456789abcdef"\nloadi r0, @buf\n', 1),
    "mem_storew": ("storew r3, r0, 4\n",
                   '.str buf "0123456789abcdef0123456789abcdef"\nloadi r0, @buf\nloadi r3, 305419896\n', 1),
    "call_ret": ("call sub\n", "", 1),          # +ret 在 sub 内, 计 2 指令/次
    "push_pop": ("push r1\npop r1\n", "loadi r1, 5\n", 2),
    "syscall_getpid": ("syscall\n", "loadi r8, 172\n", 1),
    # batch-73 AVC 四档中可测两档: UK_AVC_CHECK(1040) grant/denial(audit 格式化)
    "avc_grant": ("mov r0, r12\nmov r1, r13\nmov r2, r15\nsyscall\n",
                  '.str tc "u:object_r:app_data_file:s0"\n.str cls "file"\n'
                  '.str perm "write"\nloadi r12, @tc\nloadi r13, @cls\n'
                  'loadi r15, @perm\nloadi r8, 1040\n', 4),
    "avc_denial": ("mov r0, r12\nmov r1, r13\nmov r2, r15\nsyscall\n",
                   '.str tc "u:object_r:system_data_file:s0"\n.str cls "file"\n'
                   '.str perm "write"\nloadi r12, @tc\nloadi r13, @cls\n'
                   'loadi r15, @perm\nloadi r8, 1040\n', 4),
}
# 慢类降迭代 (单位数仍 >= 20000, 统计口径同: 中位/扣对照)
ITER_DIV = {"syscall_getpid": 20, "avc_grant": 20, "avc_denial": 20}
POLICY_CLASSES = {"avc_grant", "avc_denial"}
INSTR_PER_UNIT = {"call_ret": 2, "push_pop": 2, "avc_grant": 4, "avc_denial": 4}


def gen_program(cls, iters):
    body, pre, _ = CLASSES[cls]
    lines = []
    if pre:
        lines.append(pre)
    lines.append("loadi r9, %d\nloadi r10, 1\nloop:\n" % iters)
    lines.append(body * UNROLL)
    lines.append("sub r9, r9, r10\ncmp r9, r11\njnz loop\nhalt 0\n")
    if cls == "call_ret":
        lines.append("sub:\nret\n")
    return "".join(lines)


def bench(cls, iters, repeats, tmp):
    iters = max(iters // ITER_DIV.get(cls, 1), 100)
    path = os.path.join(tmp, cls + ".ukl")
    with open(path, "w") as f:
        f.write(gen_program(cls, iters))
    cmd = [UK, "--api", "37", path]
    if cls in POLICY_CLASSES:
        cmd = [UK, "--api", "37", "--policy",
               os.path.join(ROOT, "build", "policies", "android37.ukp"), path]
    r = subprocess.run(cmd, capture_output=True, timeout=120)  # 预热
    if r.returncode != 0:
        raise RuntimeError("%s rc=%d %s" % (cls, r.returncode,
                                            r.stderr.decode()[:200]))
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        times.append(time.perf_counter() - t0)
        if r.returncode != 0:
            raise RuntimeError("%s rc=%d" % (cls, r.returncode))
    units = iters * UNROLL
    return {"class": cls, "units": units, "median_s": statistics.median(times),
            "min_s": min(times), "repeats": repeats,
            "instr_per_unit": INSTR_PER_UNIT.get(cls, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=7)
    ap.add_argument("--iters", type=int, default=20000)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    if not os.path.exists(UK):
        print("build/ukernel 不存在, 先 make build")
        return 1
    # 步数上限核: 每程序总指令 ~= iters*(UNROLL*ipu+3) 必须 < 5,000,000
    worst = a.iters * (UNROLL * 2 + 3)
    if worst >= 5000000:
        print("iters 过大: 最坏总指令 %d >= VM 步数上限 5000000" % worst)
        return 1
    tmp = tempfile.mkdtemp(prefix="fuel-bench-")
    rows = {}
    for cls in CLASSES:
        rows[cls] = bench(cls, a.iters, a.repeats, tmp)
    ctrl = rows["control_empty"]["median_s"]
    for cls, row in rows.items():
        net = max(row["median_s"] - ctrl, 0.0)
        row["net_s"] = net
        row["ns_per_unit"] = net / row["units"] * 1e9 if row["units"] else 0.0
        row["ns_per_instr"] = row["ns_per_unit"] / row["instr_per_unit"]
    base = rows["base_add"]["ns_per_instr"]
    for row in rows.values():
        row["ratio_to_base"] = row["ns_per_instr"] / base if base else 0.0

    cpu = "?"
    try:
        for ln in open("/proc/cpuinfo"):
            if ln.startswith("model name"):
                cpu = ln.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    fingerprint = {
        "system": platform.system(), "machine": platform.machine(),
        "kernel": platform.release(), "cpu": cpu,
        "python": platform.python_version(),
        "ukernel_sha256_16": hashlib.sha256(open(UK, "rb").read()).hexdigest()[:16],
        "src_ukernel_c_sha256_16": hashlib.sha256(
            open(os.path.join(ROOT, "src", "ukernel.c"), "rb").read()).hexdigest()[:16],
        "iters": a.iters, "unroll": UNROLL, "repeats": a.repeats,
        "evidence": "src-L1 host interpreter cost only; not guest semantic cost; "
                    "no real-device pack, multipliers stay L3/FREEZE-PARTIAL",
    }
    # 网格拟合 (batch-69 §2.2-2): 最小档使价格比 >= 实测比 (防低价绕过)
    def fit(ratio, grid):
        for g in grid:
            if g >= ratio:
                return g
        return None
    mem_ratio = max(rows["mem_loadw"]["ratio_to_base"],
                    rows["mem_storew"]["ratio_to_base"])
    call_ratio = rows["call_ret"]["ratio_to_base"]
    fitres = {
        "mem_measured_ratio": round(mem_ratio, 3),
        "mem_grid": [2, 4, 8], "mem_fitted": fit(mem_ratio, [2, 4, 8]),
        "mem_current": 4,
        "call_measured_ratio": round(call_ratio, 3),
        "call_grid": [4, 8, 16], "call_fitted": fit(call_ratio, [4, 8, 16]),
        "call_current": 8,
        "syscall_measured_ratio": round(rows["syscall_getpid"]["ratio_to_base"], 3),
        "avc_grant_ns_per_unit": round(rows["avc_grant"]["ns_per_unit"], 1),
        "avc_denial_ns_per_unit": round(rows["avc_denial"]["ns_per_unit"], 1),
        "avc_denial_over_grant": round(rows["avc_denial"]["ns_per_unit"] /
                                       rows["avc_grant"]["ns_per_unit"], 3)
        if rows["avc_grant"]["ns_per_unit"] else None,
        "order": sorted((c for c in rows if c != "control_empty"),
                        key=lambda c: rows[c]["ratio_to_base"]),
    }
    print("环境指纹: %s" % json.dumps(fingerprint, ensure_ascii=False))
    print("%-16s %10s %10s %8s" % ("class", "ns/instr", "median_ms", "ratio"))
    for cls in fitres["order"]:
        r = rows[cls]
        print("%-16s %10.2f %10.3f %8.3f" % (cls, r["ns_per_instr"],
                                             r["median_s"] * 1000,
                                             r["ratio_to_base"]))
    print("control_empty median_ms=%.3f (已扣除)" % (ctrl * 1000))
    print("相对成本序: %s" % " < ".join(fitres["order"]))
    print("拟合: mem 实测比 %.3f 网格最小够档=%s 现行=4; call 实测比 %.3f "
          "最小够档=%s 现行=8; syscall 实测比 %.3f"
          % (mem_ratio, fitres["mem_fitted"], call_ratio,
             fitres["call_fitted"], fitres["syscall_measured_ratio"]))
    out = {"fingerprint": fingerprint, "rows": rows, "fit": fitres}
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, ensure_ascii=False, indent=1, sort_keys=True)
        print("json -> %s" % a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
