#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""perf_baseline.py — 性能基线（第三阶段 C，测量先行，不做语义优化）。

可复跑：每项重复 N 次取中位/最小，含进程启动开销（明示）；吞吐项用
生成的循环程序测进程内速率。数字只作基线登记，不设通过阈值——
回归判定由整合方按同机前后对比做。输出表格 + 可选 JSON。

用法: python3 tools/perf_baseline.py [--repeats 15] [--json out.json]
"""
import argparse, hashlib, json, os, platform, statistics, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, "build", "ukernel")


def pct(sorted_times, q):
    if not sorted_times:
        return 0.0
    i = min(len(sorted_times) - 1, int(q * len(sorted_times)))
    return sorted_times[i]


def bench(name, cmd, repeats, unit="ms/run", scale=1.0, cwd=ROOT, env=None):
    # batch-41: 预热 1 次（不计入），报 p50/p95/p99/均值/标准差，不静默删离群
    subprocess.run(cmd, capture_output=True, cwd=cwd, env=env, timeout=120)
    times = []
    rc = None
    for _ in range(repeats):
        t0 = time.perf_counter()
        r = subprocess.run(cmd, capture_output=True, cwd=cwd, env=env, timeout=120)
        times.append((time.perf_counter() - t0) * 1000.0)
        rc = r.returncode
    med, mn = statistics.median(times), min(times)
    st = sorted(times)
    row = {"name": name, "rc": rc, "profile": "api37", "median_ms": round(med, 3),
           "min_ms": round(mn, 3), "p95_ms": round(pct(st, 0.95), 3),
           "p99_ms": round(pct(st, 0.99), 3),
           "mean_ms": round(statistics.mean(times), 3),
           "stdev_ms": round(statistics.pstdev(times), 3) if len(times) > 1 else 0.0,
           "repeats": repeats}
    if scale != 1.0:
        row["throughput"] = round(scale / (med / 1000.0))
        row["unit"] = unit
        print("%-42s rc=%d p50=%9.3f p95=%9.3f p99=%9.3f mean=%9.3f sd=%7.3fms  %s=%d" %
              (name, rc, med, row["p95_ms"], row["p99_ms"], row["mean_ms"],
               row["stdev_ms"], unit, row["throughput"]))
    else:
        print("%-42s rc=%d p50=%9.3f p95=%9.3f p99=%9.3f mean=%9.3f sd=%7.3fms" %
              (name, rc, med, row["p95_ms"], row["p99_ms"], row["mean_ms"], row["stdev_ms"]))
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=15)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    if not os.path.exists(UK):
        print("build/ukernel 不存在，先 make build")
        return 1
    env = {k: v for k, v in os.environ.items() if k != "UK_SEED"}  # batch-41: 真机语义模式测量
    tmp = tempfile.mkdtemp(prefix="perf-")
    rows = []
    cpu_model = "?"
    try:
        for ln in open("/proc/cpuinfo"):
            if ln.startswith("model name"):
                cpu_model = ln.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    uk_hash = hashlib.sha256(open(UK, "rb").read()).hexdigest()[:16]
    prof_hash = hashlib.sha256(open(os.path.join(ROOT, "profiles.json"), "rb").read()).hexdigest()[:16]
    fingerprint = {"system": platform.system(), "machine": platform.machine(),
                   "kernel": platform.release(), "cpu": cpu_model,
                   "python": platform.python_version(),
                   "ukernel_sha256": uk_hash, "profiles_sha256": prof_hash,
                   "ukernel_bytes": os.path.getsize(UK), "mode": "real-semantics(no --seed)"}
    print("环境指纹(batch-41): %s" % json.dumps(fingerprint, ensure_ascii=False))

    rows.append(bench("startup --dump", [UK, "--dump"], a.repeats, env=env))
    rows.append(bench("selftest", [UK, "--selftest"], a.repeats, env=env))
    rows.append(bench("ukl hello", [UK, "--api", "37", "examples/hello.ukl"], a.repeats, env=env))
    rows.append(bench("ukl selinux_demo", [UK, "--api", "37", "--allow-control",
                                           "examples/selinux_demo.ukl"], a.repeats, env=env))
    rows.append(bench("arm64 alu.s", [UK, "--api", "37", "--arm64",
                                      "examples/arm64_alu.s"], a.repeats, env=env))
    rows.append(bench("arm64 simd_fp.s", [UK, "--api", "37", "--arm64",
                                          "examples/arm64_simd_fp.s"], a.repeats, env=env))
    rows.append(bench("arm64 sme.s", [UK, "--api", "37", "--arm64",
                                      "examples/arm64_sme.s"], a.repeats, env=env))
    rows.append(bench("arm64 elf_exec.elf", [UK, "--api", "37", "--arm64",
                                             "tests/arm64_elf_exec.elf"], a.repeats, env=env))
    rows.append(bench("ukp_pack api37", [sys.executable, "tools/ukp_pack.py", "--api", "37",
                                         "-o", os.path.join(tmp, "p.ukp"),
                                         "policies/android_base.cil"], a.repeats, env=env))
    rows.append(bench("ukp_dump android37_full", [sys.executable, "tools/ukp_dump.py",
                                                  "policies/android37_full.ukp"], a.repeats, env=env))
    rows.append(bench("ukp_equivalence_check(全量)",
                      [sys.executable, "tests/ukp_equivalence_check.py"], 1, env=env))
    rows.append(bench("deterministic_replay_check(全量)",
                      [sys.executable, "tests/deterministic_replay_check.py"], 1, env=env))

    # 进程内吞吐：ukl 循环 1e6 次迭代（每迭代 addi+cmp+jnz ≈ 3 条 VM 指令）
    ukl_loop = os.path.join(tmp, "loop.ukl")
    open(ukl_loop, "w").write(
        "loadi r0, 0\nloadi r1, 1000000\nloop:\naddi r0, r0, 1\ncmp r0, r1\njnz loop\nhalt 0\n")
    rows.append(bench("ukl loop 1e6 iter", [UK, "--api", "37", ukl_loop],
                      a.repeats, unit="VM-insn/s(约3/iter)", scale=3_000_000, env=env))
    # AVC 查询吞吐：ukl 循环 20000 次 AVC_QUERY
    ukl_avc = os.path.join(tmp, "avc.ukl")
    open(ukl_avc, "w").write(
        '.str sc "u:r:untrusted_app:s0"\n.str tc "u:object_r:app_data_file:s0"\n'
        '.str cl "file"\n.str pm "write"\n'
        "loadi r10, 0\nloadi r11, 20000\nloop:\n"
        "loadi r0, @sc\nloadi r1, @tc\nloadi r2, @cl\nloadi r3, @pm\n"
        "loadi r8, 1026\nsyscall\naddi r10, r10, 1\ncmp r10, r11\njnz loop\nhalt 0\n")
    rows.append(bench("AVC_QUERY 20000 次", [UK, "--api", "37", ukl_avc],
                      a.repeats, unit="AVC/s", scale=20_000, env=env))
    # A64 循环 1e6 次（subs+b.ne，2 条/迭代，maxsteps 5M 内）
    a64_loop = os.path.join(tmp, "loop.s")
    open(a64_loop, "w").write(
        "movz x0, #0x4240\nmovk x0, #0xf, lsl #16\n"  # 1000000
        "loop: subs x0, x0, #1\nb.ne loop\n"
        "movz x8, #93\nmovz x0, #0\nsvc #0\n")
    rows.append(bench("A64 loop 1e6 iter", [UK, "--api", "37", "--arm64", a64_loop],
                      a.repeats, unit="A64-insn/s(约2/iter)", scale=2_000_000, env=env))

    if a.json:
        json.dump({"fingerprint": fingerprint, "rows": rows},
                  open(a.json, "w"), indent=1, ensure_ascii=False)
        print("JSON -> %s" % a.json)
    print("PERF-BASELINE rows=%d repeats=%d（数字含进程启动；吞吐为中位换算）" %
          (len(rows), a.repeats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
