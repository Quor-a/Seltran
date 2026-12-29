#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukl_freeze_evidence.py — .ukl ABI 冻结五件套证据 + 八哈希互引。

第五阶段版依据 batch-31/43/57/69/72/73; 第六阶段切片 B 更新: 模块头
(magic UKL1+主版本1+特性位+能力需求集+成本表版本2)、燃料扣费、成本表
按实测序重定版 (call<mem<<cap) 已实现于 src/uk_ukl.inc 并于第六阶段
集成收尾接入 ukernel.c 出厂运行时 (接入点见 inc 文件头五步)。
从实物提取(不手填): ukernel.c 的 OPS/枚举序/验证器 form/uk_sys_inner
顶层分派 case/errno, uk_ukl.inc 的头常量/逐 opcode 成本/能力逐项登记,
profiles.json 成本参数, examples/*.ukl 向量集。
诚实判定: 九格在 inc+harness 与出厂 binary 两层 PASS, oracle C 类
三仓已钉 commit 清零 (第六阶段 D, GPU-ORACLE-phase6.md); 但 B3/B4
tag、F1 验证器类型层、真机校准、legacy 迁移债未清 -> 仍
FREEZE-PARTIAL, 不得宣称 ABI 已冻结/READY。
用法: python3 tools/ukl_freeze_evidence.py [--out ...] | --check
"""
import argparse, hashlib, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "UKL-FREEZE-MANIFEST.json")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode()


def read(p):
    with open(os.path.join(ROOT, p), "rb") as f:
        return f.read()


def extract(src):
    text = src.decode("utf-8", "replace")
    m = re.search(r"enum \{\s*(OP_NOP.*?OP_MAX)\s*\};", text, re.S)
    enum_ops = [x.strip() for x in m.group(1).split(",") if x.strip()]
    ops = [{"name": n, "op": o, "form": int(f), "code": enum_ops.index(o)}
           for n, o, f in re.findall(r'\{"([a-z]+)",(OP_[A-Z]+),(\d)\}', text)]
    m = re.search(r"static const uint8_t form\[OP_MAX\] = \{([^}]*)\};", text)
    vform = [int(x) for x in re.findall(r"\d+", m.group(1))]
    # uk_sys_inner 顶层分派 case (括号深度=1; 嵌套 clock/fcntl 子 case 不计,
    # a64 svc 分派不计) — 能力登记表必须与此集逐项相等, 新增分派未登记即漂移红
    i = text.index("static int32_t uk_sys_inner(uk_kernel *k) {")
    j = text.index("switch (nr) {", i)
    depth, cases = 0, []
    for line in text[j:].splitlines():
        if depth == 1:
            cases += [int(x) for x in re.findall(r"case (\d+):", line)]
        depth += line.count("{") - line.count("}")
        if depth == 0:
            break
    cases = sorted(set(cases))
    errnos = {n: int(v) for n, v in
              re.findall(r"#define (UK_E[A-Z]+)\s+(\d+)", text)}
    m = re.search(r"static int ukl_verify\(.*?\n\}\n", text, re.S)
    verifier_src = m.group(0) if m else ""
    return enum_ops, ops, vform, cases, errnos, verifier_src


def extract_inc(inc):
    text = inc.decode("utf-8", "replace")
    defs = {n: int(v) for n, v in
            re.findall(r"#define (UK_UKL_[A-Z_]+) (\d+)", text)}
    m = re.search(r"uk_ukl_op_cost\[37\] = \{(.*?)\};", text, re.S)
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    op_cost = [int(x) for x in re.findall(r"\d+", body)]
    registry = [{"cap": int(c), "cost": int(v), "klass": k}
                for c, v, k in re.findall(r'\{(\d+),(\d+),"([a-z]+)"\}', text)]
    integrated = '#include "uk_ukl.inc"' in read("src/ukernel.c").decode(
        "utf-8", "replace")
    return defs, op_cost, registry, integrated


def build():
    src = read("src/ukernel.c")
    inc = read("src/uk_ukl.inc")
    enum_ops, ops, vform, cases, errnos, verifier_src = extract(src)
    defs, op_cost, registry, integrated = extract_inc(inc)
    profiles = json.loads(read("profiles.json"))
    cc = profiles["cost_calibration"]
    examples = sorted(f for f in os.listdir(os.path.join(ROOT, "examples"))
                      if f.endswith(".ukl"))
    reg_caps = sorted(r["cap"] for r in registry)
    components = {}
    components["isa"] = {
        "name": "ukl", "major_version": defs["UK_UKL_MAJOR"],
        "format": "text assembly -> 2xu32 words (w0=op|a<<8|b<<16|c<<24, w1=imm32)",
        "registers": 16, "flags_reg": 14, "stack_depth": 256,
        "module_header": ".ukl UKL1 major=1 features=<bits> cost=2 "
                         "caps=<csv|none> [fuel=<n>] (首个非注释行, 至多一行)",
        "feature_bits": {"known_mask": defs["UK_UKL_FEATURE_KNOWN_MASK"],
                         "bit0_cap_demand": defs["UK_UKL_FEATURE_CAP_DEMAND"],
                         "bit1_fuel_budget": defs["UK_UKL_FEATURE_FUEL_BUDGET"],
                         "unknown_bits": "fail-closed 加载拒绝 rc=126"},
        "legacy_no_header": "v0 接受运行, 按成本表 v2 扣燃料, 能力需求未知"
                            "不求交 (迁移债, tools/ukl_migrate.py)",
        "implemented_in": "src/uk_ukl.inc",
        "integrated_into_runtime": integrated,
        "note": "未知主版本/特性位/成本版本/畸形头一律拒绝不降级 legacy; "
                "出厂运行时接入状态见 integrated_into_runtime",
    }
    components["encoding_table"] = {
        "opcodes": ops, "op_max": len(enum_ops) - 1,
        "verifier_form": vform,
        "form_legend": "0=无 1=rA,imm 2=rA,rB 3=rA,rB,rC 4=rA,rB,imm 5=label 6=imm 7=rA",
        "unknown_opcode": "汇编期拒绝 rc=2; 验证器 op>=OP_MAX 拒绝 rc=126",
        "reserved_bits": "w0 高字节为操作数 c, 无保留位登记 (57 A3 部分阻断)",
    }
    components["capability_table"] = {
        "dispatch_cases": cases,
        # 私有号上界从实物分派集推导 (UK_PRIV_MAX=1090, 第十五阶段扩至
        # 1081-1090 能力面); 写死旧上界会漏登记新私有 case 冒充相等
        "private_range": [1024, max(c for c in cases if c >= 1024)],
        "private_cases": [c for c in cases if c >= 1024],
        "unknown_syscall": "-ENOSYS (实测登记, 见九格矩阵 cell-8); 未声明能力同 -ENOSYS",
        "demand_set_in_module": "header caps= (bit0); 加载期与授予集求交, "
                                "被撤销/未登记能力 rc=126 拒绝; legacy 无需求集不求交",
        "cost_registry": registry,
        "registry_equals_dispatch": reg_caps == cases,
        "note": "能力=uk_sys_inner 顶层分派 syscall 号; 逐项成本登记封顶 "
                "[512,8192]; 新增分派 case 未同步登记即 registry!=dispatch 漂移红",
    }
    components["trap_tag_registry"] = {
        "exit_codes": {"124": "step limit / fuel exhausted (诊断区分, pc 确定, 不可续跑)",
                       "125": "stack overflow / empty pop",
                       "126": "ukl verify reject / module header reject / capability load reject",
                       "127": "bad opcode (防御)",
                       "2": "assemble error"},
        "errno_defines": errnos,
        "tag_registry": None,
        "note": "无 throw/catch/tag opcode (57 B3/B4 仍阻断); trap 不可捕获因无 handler 而平凡成立",
    }
    per_op = {o["name"]: op_cost[o["code"]] for o in ops}
    per_op["syscall"] = defs["UK_UKL_COST_CAP_FLOOR"]  # 下限; 逐项见登记表
    components["cost_table"] = {
        "version": defs["UK_UKL_COST_VERSION"],
        "previous_version": "1 (隐式旧表 mem x4/call x8; 显式 cost=1 头拒绝迁移)",
        "state": cc["cost_table_state"],
        "calibrated": cc["calibrated"], "src": cc["src"],
        "fuel_memory_multiplier": cc["fuel_memory_multiplier"],
        "fuel_call_multiplier": cc["fuel_call_multiplier"],
        "weakness": cc["weakness"],
        "rule": "base=1, call=2/ret=1, mem=32, 能力逐项登记封顶[512,8192] "
                "(query/avc=1024, io=2048, ctl=4096, heavy=8192, deny=512); "
                "价格序 base<call<<mem<<cap 与宿主实测序 call<mem<<cap 一致",
        "measured_order": "alu~=call/ret(0.83-1.08x) << mem(14.6-25.1x) "
                          "<< AVC(530/586x) << syscall getpid(885-1220x) "
                          "(fuel-microbench-phase5.json)",
        "per_opcode": per_op,
        "cap_cost_floor": defs["UK_UKL_COST_CAP_FLOOR"],
        "cap_cost_ceil": defs["UK_UKL_COST_CAP_CEIL"],
        "cap_cost_deny": defs["UK_UKL_COST_CAP_DENY"],
        "fuel_default": defs["UK_UKL_FUEL_DEFAULT"],
        "implemented_in_inc": True,
        "implemented_in_vm": integrated,
        "note": "燃料逐指令执行前扣, 耗尽确定性 trap rc=124 带 pc/cost/remaining; "
                "inc 层 harness + 出厂 binary 双层实测, 接入状态见 implemented_in_vm; "
                "无真机证据包 calibrated=false 维持 src-L3",
    }
    components["vector_set"] = {
        "examples_ukl": {f: sha(read(os.path.join("examples", f)))[:16]
                         for f in examples},
        "isa_version_binding": {"isa_major": defs["UK_UKL_MAJOR"],
                                "cost_version": defs["UK_UKL_COST_VERSION"],
                                "legacy_corpus_major": 0,
                                "magic": "UKL1"},
        "note": "向量=examples/*.ukl legacy v0 语料, 与 ISA major1/cost2 双号"
                "绑定登记; 混版改任一号即清单漂移红",
    }
    components["verifier"] = {
        "source_sha256": sha(verifier_src.encode()),
        "layers": ["opcode 合法", "寄存器号<16 (按 form)", "跳转/调用目标在代码内",
                   "模块头/版本/特性位 (uk_ukl.inc)", "能力需求求交+执行期未声明拦截 (uk_ukl.inc)"],
        "missing_layers": ["类型/栈效应 (寄存器 VM 无值栈)", "燃料上界证明",
                           "异常边"],
        "note": "结构层在 ukernel.c, 头/能力层在 uk_ukl.inc 已接入运行时; "
                "非 batch-27 三层全绿 (57 F1 部分阻断)",
    }
    components["vertical_slice_evidence"] = {
        "test_file": "tests/vertical_slice_check.py",
        "test_sha256": sha(read("tests/vertical_slice_check.py")),
        "note": "纵切测试文件哈希; oracle C 类三仓第六阶段 D 已钉 commit "
                "清零 (sail-arm 329d5009/ASLi 16260979/AARCHMRS 44c80854, "
                "许可实物 src-L2, 见 GPU-ORACLE-phase6.md); 残余为引入前"
                "条件 (sail-arm 专利审查/ASLi 子模块/AARCHMRS schema/docs "
                "逐文件登记), 非 oracle 用途阻断",
    }
    hashes = {k: sha(canon(v)) for k, v in components.items()}
    blockers = [
        "B3/B4 无 tag/异常边",
        "F1 验证器类型层/燃料上界证明/异常边缺失 (头/能力层已入 inc)",
        "成本 calibrated=false src-L3: 宿主微基准序已拟合, 真机量级带未采集",
        "真机证据包缺失 (batch-70 未连真机), 参数维持 L3",
        "legacy 无头语料能力需求未知不求交 (迁移债, ukl_migrate.py 静态扫描限)",
    ]
    if not integrated:
        blockers.insert(0, "集成待接入: src/uk_ukl.inc 未被 ukernel.c include, "
                           "出厂运行时尚无头/燃料行为 (接入点见 inc 文件头)")
    manifest = {
        "schema": "ukl-freeze-manifest/2",
        "state": "FREEZE-PARTIAL",
        "frozen_subset": ["encoding_table", "verifier form 形态",
                          "module header v1 (inc)", "cost table v2 价格序 (inc, L3)"],
        "not_frozen": ["trap/tag 注册表", "cost calibrated 值",
                       "出厂运行时头/燃料行为 (待集成)" if not integrated
                       else "cost calibrated 值"],
        "components": components,
        "hashes": hashes,
        "manifest_hash": sha(canon(hashes)),
        "source_snapshot": {
            "src/ukernel.c_sha256_16": sha(src)[:16],
            "src/uk_ukl.inc_sha256_16": sha(inc)[:16],
            "profiles.json_sha256_16": sha(read("profiles.json"))[:16],
        },
        "blockers": blockers,
    }
    return manifest


def verify(manifest):
    """内部互引校验: 组件哈希与 manifest_hash 重算一致。返回错误列表。"""
    errs = []
    for k, v in manifest["components"].items():
        if sha(canon(v)) != manifest["hashes"].get(k):
            errs.append("component hash mismatch: %s" % k)
    if sha(canon(manifest["hashes"])) != manifest["manifest_hash"]:
        errs.append("manifest_hash mismatch")
    if set(manifest["hashes"]) != {"isa", "encoding_table", "capability_table",
                                   "trap_tag_registry", "cost_table",
                                   "vector_set", "verifier",
                                   "vertical_slice_evidence"}:
        errs.append("eight-hash set incomplete")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=MANIFEST)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    cur = build()
    if a.check:
        if not os.path.exists(MANIFEST):
            print("FAIL manifest 不存在, 先生成")
            return 1
        old = json.load(open(MANIFEST))
        errs = verify(old)
        if old["hashes"] != cur["hashes"]:
            drift = [k for k in cur["hashes"]
                     if old["hashes"].get(k) != cur["hashes"][k]]
            errs.append("drift vs committed manifest: %s "
                        "(改一字节即新冻结候选, 重跑生成器并登记)" % drift)
        for e in errs:
            print("FAIL", e)
        print("ukl freeze manifest check:", "ALL PASS" if not errs else "RED")
        return 1 if errs else 0
    with open(a.out, "w") as f:
        json.dump(cur, f, ensure_ascii=False, indent=1, sort_keys=True)
    print("state=%s manifest_hash=%s" % (cur["state"], cur["manifest_hash"][:16]))
    for k in sorted(cur["hashes"]):
        print("  %-26s %s" % (k, cur["hashes"][k][:16]))
    print("opcodes=%d dispatch_cases=%d private=%d examples=%d"
          % (len(cur["components"]["encoding_table"]["opcodes"]),
             len(cur["components"]["capability_table"]["dispatch_cases"]),
             len(cur["components"]["capability_table"]["private_cases"]),
             len(cur["components"]["vector_set"]["examples_ukl"])))
    print("-> %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
