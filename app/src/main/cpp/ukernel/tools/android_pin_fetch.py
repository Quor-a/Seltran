#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""android_pin_fetch.py -- 安卓 8-17 (API26-37) 内核/SELinux/Seccomp/libbinder 钉版核实。

真下载 AOSP gitiles 文件并记 sha256/字节/ref commit; 下载失败逐项标
FAILED 并记错误, 绝不以推断值冒充已核实。生成:
  tools/android_pin_phase6.json  (机检清单, tests/android_pin_phase6_check.py 验)
  ANDROID-PIN-phase6.md         (人读表)
用法: python3 tools/android_pin_fetch.py [--offline-check]
分支选择: 内核取 VERSIONS.md 的启动内核档 (launch), 备选档在 note 登记;
API26-29 旧分支在 kernel/common 的 deprecated/ 前缀下 (实测 200),
deprecated/android-3.18 实测 404, 不登记为可用。
SELinux 只放行口径不变: 本钉版只核策略面文件存在性/哈希, 不做拒绝判定。
"""
import base64, concurrent.futures, hashlib, json, os, re, sys
import urllib.request, urllib.error
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JSON_OUT = os.path.join(ROOT, "tools", "android_pin_phase6.json")
MD_OUT = os.path.join(ROOT, "ANDROID-PIN-phase6.md")
BASE = "https://android.googlesource.com"

# api -> (tag, kernel_branch_launch, kernel_note, seccomp_path)
APIS = {
    26: ("android-8.0.0_r1", "deprecated/android-4.9", "备选 3.18/4.4; deprecated/android-3.18 实测404", "libc/SECCOMP_WHITELIST.TXT"),
    27: ("android-8.1.0_r1", "deprecated/android-4.9", "备选 4.4", "libc/SECCOMP_WHITELIST.TXT"),
    28: ("android-9.0.0_r1", "deprecated/android-4.14", "备选 4.4/4.9", "libc/SECCOMP_WHITELIST_APP.TXT"),
    29: ("android-10.0.0_r1", "deprecated/android-4.19", "备选 4.9/4.14", "libc/SECCOMP_WHITELIST_APP.TXT"),
    30: ("android-11.0.0_r1", "android11-5.4", "备选 4.14/4.19; GKI1.0", "libc/SECCOMP_WHITELIST_APP.TXT"),
    31: ("android-12.0.0_r1", "android12-5.10", "功能档 android12-5.4", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    32: ("android-12.1.0_r1", "android12-5.10", "12L", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    33: ("android-13.0.0_r1", "android13-5.15", "功能档 android13-5.10", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    34: ("android-14.0.0_r1", "android14-6.1", "功能档 android14-5.15", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    35: ("android-15.0.0_r1", "android15-6.6", "功能档 android14-6.1", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    36: ("android-16.0.0_r1", "android16-6.12", "", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
    37: ("android-17.0.0_r1", "android17-6.18", "GKI分支代际, 非每台设备 uname", "libc/SECCOMP_ALLOWLIST_APP.TXT"),
}
# batch-79 九档 kernel profile 额外分支 (与 binder_model.BINDER_KERNEL_PROFILES 对账)
KERNEL_PROFILES = ["android11-5.4", "android12-5.4", "android12-5.10",
                   "android13-5.10", "android13-5.15", "android14-5.15",
                   "android14-6.1", "android15-6.6", "android16-6.12"]


def _get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "ukernel-pin/6"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_file(repo, ref, path):
    """返回 dict; 失败 status=FAILED + error, 不抛。"""
    url = "%s/%s/+/%s/%s?format=TEXT" % (BASE, repo, ref, path)
    try:
        raw = base64.b64decode(_get(url))
    except Exception as e:  # noqa: BLE001 - 失败如实登记
        return {"status": "FAILED", "repo": repo, "ref": ref, "path": path,
                "url": url, "error": "%s: %s" % (type(e).__name__, e)}
    return {"status": "OK", "repo": repo, "ref": ref, "path": path, "url": url,
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "_raw": raw}


def fetch_ref_commit(repo, ref):
    """gitiles +refs JSON: tag 取 peeled, branch 取 value。失败返回 None+error。"""
    short = ref[len("refs/"):] if ref.startswith("refs/") else ref
    url = "%s/%s/+refs/%s?format=JSON" % (BASE, repo, short)
    try:
        body = _get(url).decode()
        body = body[body.index("{"):]
        info = json.loads(body).get("refs/" + short, {})
        return info.get("peeled") or info.get("value"), None
    except Exception as e:  # noqa: BLE001
        return None, "%s: %s" % (type(e).__name__, e)


def _metrics(kind, raw):
    text = raw.decode(errors="replace")
    if kind == "selinux_access_vectors":
        return {"class_count": len(re.findall(r"(?m)^class\s", text)),
                "common_count": len(re.findall(r"(?m)^common\s", text))}
    if kind == "seccomp_app":
        lines = [l.strip() for l in text.splitlines()
                 if l.strip() and not l.strip().startswith("#")]
        return {"entry_lines": len(lines)}
    if kind == "kernel_binder_h":
        return {"br_codes": sorted(set(re.findall(r"\b(BR_[A-Z_]+)\s*=", text))),
                "bc_codes": sorted(set(re.findall(r"\b(BC_[A-Z_]+)\s*=", text))),
                "protocol_version": (re.search(
                    r"BINDER_CURRENT_PROTOCOL_VERSION\s+(\d+)", text) or [None, None])[1]}
    if kind == "kernel_binder_c":
        return {"lines": text.count("\n") + (0 if text.endswith("\n") else 1)}
    if kind == "libbinder_ibinder_h":
        return {"transaction_codes": sorted(set(re.findall(
            r"\b([A-Z_]+_TRANSACTION)\s*=", text)))}
    return {}


def build_manifest():
    jobs = {}   # key -> (repo, ref, path, kind)
    for api, (tag, branch, _note, seccomp) in APIS.items():
        tref = "refs/tags/" + tag
        jobs[(api, "selinux_access_vectors")] = ("platform/system/sepolicy", tref, "private/access_vectors")
        jobs[(api, "selinux_security_classes")] = ("platform/system/sepolicy", tref, "private/security_classes")
        jobs[(api, "seccomp_app")] = ("platform/bionic", tref, seccomp)
        jobs[(api, "libbinder_ibinder_h")] = ("platform/frameworks/native", tref, "libs/binder/include/binder/IBinder.h")
        jobs[(api, "kernel_binder_h")] = ("kernel/common", "refs/heads/" + branch, "include/uapi/linux/android/binder.h")
        jobs[(api, "kernel_binder_c")] = ("kernel/common", "refs/heads/" + branch, "drivers/android/binder.c")
    for prof in KERNEL_PROFILES:
        jobs[("profile", prof)] = ("kernel/common", "refs/heads/" + prof,
                                   "include/uapi/linux/android/binder.h")
        jobs[("profile_c", prof)] = ("kernel/common", "refs/heads/" + prof,
                                     "drivers/android/binder.c")
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fetch_file, r, ref, p): k
                for k, (r, ref, p) in jobs.items()}
        for fut in concurrent.futures.as_completed(futs):
            results[futs[fut]] = fut.result()
    # ref commit (去重)
    refs = {(r, ref) for r, ref, _p in jobs.values()}
    commits = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fetch_ref_commit, r, ref): (r, ref) for r, ref in refs}
        for fut in concurrent.futures.as_completed(futs):
            commits[futs[fut]] = fut.result()

    def finish(key, kind):
        e = dict(results[key])
        raw = e.pop("_raw", None)
        commit, err = commits.get((e["repo"], e["ref"]), (None, "not-fetched"))
        e["ref_commit"] = commit
        if err:
            e["ref_commit_error"] = err
        if raw is not None:
            e["metrics"] = _metrics(kind, raw)
        return e

    apis = {}
    for api, (tag, branch, note, _s) in sorted(APIS.items()):
        apis[str(api)] = {
            "tag": tag, "kernel_branch": branch, "kernel_note": note,
            "files": {kind: finish((api, kind), kind) for kind in
                      ("selinux_access_vectors", "selinux_security_classes",
                       "seccomp_app", "libbinder_ibinder_h", "kernel_binder_h",
                       "kernel_binder_c")},
        }
    profiles = {p: finish(("profile", p), "kernel_binder_h")
                for p in KERNEL_PROFILES}
    for p in KERNEL_PROFILES:
        profiles[p]["binder_c"] = finish(("profile_c", p), "kernel_binder_c")
    all_entries = [f for a in apis.values() for f in a["files"].values()] + \
                  list(profiles.values()) + \
                  [p["binder_c"] for p in profiles.values()]
    return {
        "schema": "ukernel-android-pin/6",
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "android.googlesource.com gitiles ?format=TEXT (真下载, sha256 对解码后原文)",
        "honesty": "status=FAILED 的项未核实, 禁止引用其推断值; branch 为浮动头, 以 ref_commit 钉版",
        "apis": apis, "kernel_profiles": profiles,
        "summary": {"total": len(all_entries),
                    "ok": sum(1 for e in all_entries if e["status"] == "OK"),
                    "failed": sum(1 for e in all_entries if e["status"] != "OK")},
    }


def render_md(m):
    lines = ["# ANDROID-PIN-phase6 — 安卓 8–17 钉版核实 (真下载)",
             "",
             "生成: `python3 tools/android_pin_fetch.py`；抓取时间 %s；"
             "清单 `tools/android_pin_phase6.json`。失败项标 FAILED 不冒充。"
             "内核分支为浮动头, 以 ref_commit 为钉。SELinux 只放行口径不变。"
             % m["fetched_at_utc"], "",
             "合计 %d 项: OK %d / FAILED %d。" % (m["summary"]["total"],
             m["summary"]["ok"], m["summary"]["failed"]), "",
             "| API | tag | kernel分支@commit | sepolicy av/classes sha256[:12] | seccomp条目 | binder.h BR/BC |",
             "|---|---|---|---|---|---|"]
    for api, a in m["apis"].items():
        f = a["files"]
        def h(kind):
            e = f[kind]
            return e["sha256"][:12] if e["status"] == "OK" else "FAILED"
        kb = f["kernel_binder_h"]
        brbc = ("%d/%d" % (len(kb["metrics"]["br_codes"]),
                           len(kb["metrics"]["bc_codes"]))
                if kb["status"] == "OK" else "FAILED")
        sec = f["seccomp_app"]
        lines.append("| %s | %s | %s@%s | %s / %s | %s | %s |" % (
            api, a["tag"], a["kernel_branch"],
            (kb.get("ref_commit") or "FAILED")[:12],
            h("selinux_access_vectors"), h("selinux_security_classes"),
            sec["metrics"]["entry_lines"] if sec["status"] == "OK" else "FAILED",
            brbc))
    lines += ["", "## kernel profile 九档 binder.h (batch-79 对账)", ""]
    for prof, e in m["kernel_profiles"].items():
        if e["status"] == "OK":
            lines.append("- %s @%s sha256[:12]=%s BR=%d BC=%d protocol=%s" % (
                prof, (e.get("ref_commit") or "?")[:12], e["sha256"][:12],
                len(e["metrics"]["br_codes"]), len(e["metrics"]["bc_codes"]),
                e["metrics"]["protocol_version"]) +
                (" binder.c lines=%s sha256[:12]=%s" % (
                    e["binder_c"]["metrics"]["lines"], e["binder_c"]["sha256"][:12])
                 if e["binder_c"]["status"] == "OK"
                 else " binder.c FAILED: %s" % e["binder_c"].get("error")))
        else:
            lines.append("- %s FAILED: %s" % (prof, e.get("error")))
    failed = [(api, k, e.get("error")) for api, a in m["apis"].items()
              for k, e in a["files"].items() if e["status"] != "OK"]
    lines += ["", "## FAILED 明细", ""]
    lines += ["- API%s %s: %s" % x for x in failed] or ["- 无"]
    return "\n".join(lines) + "\n"


def main():
    if "--offline-check" in sys.argv:
        m = json.load(open(JSON_OUT, encoding="utf-8"))
        print("offline manifest summary:", m["summary"], m["fetched_at_utc"])
        return 0
    m = build_manifest()
    with open(JSON_OUT, "w", encoding="utf-8") as fh:
        json.dump(m, fh, ensure_ascii=False, indent=1, sort_keys=True)
    with open(MD_OUT, "w", encoding="utf-8") as fh:
        fh.write(render_md(m))
    print("android_pin: total=%d ok=%d failed=%d -> %s" % (
        m["summary"]["total"], m["summary"]["ok"], m["summary"]["failed"],
        os.path.relpath(JSON_OUT, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
