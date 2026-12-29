#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukl_migrate_batch.py — legacy 无头 .ukl 批量迁移 + 验证 + 回滚
(第九阶段切片 D, 承 UKL-FREEZE-phase7 legacy 迁移债)。

定位: ukernel 是用户态内核/执行环境, 不是虚拟机; SELinux 只放行;
不加 LICENSE。单文件分析/迁移复用 tools/ukl_migrate.py (常量集
数据流, --strict 动态 r8 拒绝), 本工具只补批量事务层:

  plan     扫描目录树 *.ukl, 逐文件分类 headed/legacy/error 与
           caps/unresolved, 不写任何文件 (dry-run)。
  apply    全有全无事务: 先全量 plan, 任一 error (strict 下含
           unresolved) 整批拒绝不写; 写入前把原文存入备份目录
           (默认 <root>/.ukl-migrate-backup/<ts>/) 并写 manifest.json
           (逐文件 orig_sha256/migrated_sha256/caps/rc 验证结果);
           逐文件原子写 (tmp+os.replace), 中途失败自动回滚已写文件。
           已带头文件跳过 (幂等: 二次 apply 零写入)。
  verify   对 manifest 逐文件核: 当前文件 sha == migrated_sha256;
           可选 --run-bin 用出厂 binary 对比迁移前 (备份原文) 与
           迁移后 rc 一致 (exec_demo 类已知非零 rc 同样比对一致性,
           不要求 rc=0)。
  rollback 按 manifest 恢复原文: 恢复前核当前 sha == migrated_sha256
           (被人改过则拒绝覆盖该文件并报错, --force 才覆盖);
           恢复后核 sha == orig_sha256 逐字节一致。

诚实边界: 迁移只加模块头 (caps 需求集), 不改程序体; 动态 r8
(unresolved) strict 拒绝、非 strict 头需求集不完整靠执行期 -ENOSYS
兜底 (与 phase7 登记一致); 运行时仍接受无头 legacy, 本工具不强制
语料回写。verify 的 rc 一致是宿主 binary 证据, 非真机证据。

用法:
  ukl_migrate_batch.py plan ROOT [--strict] [--json out.json]
  ukl_migrate_batch.py apply ROOT [--strict] [--fuel N|--fuel-bound]
                       [--backup-dir DIR] [--run-bin] [--json out.json]
  ukl_migrate_batch.py verify MANIFEST [--run-bin]
  ukl_migrate_batch.py rollback MANIFEST [--force]
退出码: 0 成功; 2 拒绝/验证失败/回滚冲突 (不静默)。
"""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import ukl_migrate as mig

UK = os.path.join(ROOT_REPO, "build", "ukernel")
BACKUP_NAME = ".ukl-migrate-backup"


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _is_headed(text):
    for line in text.splitlines():
        s = line.split(";")[0].strip()
        if not s or s.startswith("#"):
            continue
        return s.startswith(".ukl ") or s.startswith(".ukl\t")
    return False


def scan(root):
    """递归 *.ukl (跳过备份目录), 返回相对路径排序列表。"""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != BACKUP_NAME)
        for fn in sorted(filenames):
            if fn.endswith(".ukl"):
                out.append(os.path.relpath(os.path.join(dirpath, fn), root))
    return sorted(out)


def plan(root, strict=False, fuel=0, fuel_bound=False):
    """逐文件分类+迁移预览, 不写文件。返回 report dict。"""
    entries = []
    for rel in scan(root):
        path = os.path.join(root, rel)
        raw = open(path, "rb").read()
        text = raw.decode("utf-8", errors="replace")
        e = {"path": rel, "orig_sha256": _sha(raw), "bytes": len(raw)}
        if _is_headed(text):
            e["status"] = "headed-skip"
            entries.append(e)
            continue
        try:
            rep = mig.analyze(text)
            f = mig.fuel_bound(text) if fuel_bound else fuel
            out, caps = mig.migrate(text, f, strict=strict)
        except ValueError as ex:
            e["status"] = "error"
            e["error"] = str(ex)
            entries.append(e)
            continue
        e.update(status="migrate", caps=caps,
                 excluded_unregistered=rep["excluded_unregistered"],
                 unresolved=rep["unresolved"],
                 syscalls=rep["syscalls"],
                 syscalls_resolved=rep["syscalls_resolved"],
                 fuel=f or None,
                 migrated_sha256=_sha(out.encode()),
                 _migrated_text=out)
        entries.append(e)
    return {"root": os.path.abspath(root), "strict": strict,
            "entries": entries,
            "summary": {
                s: sum(1 for e in entries if e["status"] == s)
                for s in ("migrate", "headed-skip", "error")},
            "total_syscalls": sum(e.get("syscalls", 0) for e in entries),
            "total_resolved": sum(e.get("syscalls_resolved", 0)
                                  for e in entries),
            "total_unresolved": sum(len(e.get("unresolved", []))
                                    for e in entries)}


def _public(rep):
    """去掉内部字段的 JSON 形态。"""
    out = dict(rep)
    out["entries"] = [{k: v for k, v in e.items()
                       if not k.startswith("_")} for e in rep["entries"]]
    return out


def _run_rc(path):
    r = subprocess.run([UK, "--api", "37", path], capture_output=True,
                       timeout=60, cwd=ROOT_REPO)
    return r.returncode


def _atomic_write(path, data_bytes):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                               prefix=".ukl-mig-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def apply(root, strict=False, fuel=0, fuel_bound=False, backup_dir=None,
          run_bin=False):
    """全有全无批量迁移。返回 (rc, manifest_or_report)。"""
    rep = plan(root, strict=strict, fuel=fuel, fuel_bound=fuel_bound)
    if rep["summary"]["error"]:
        return 2, _public(rep)  # 整批拒绝, 零写入
    todo = [e for e in rep["entries"] if e["status"] == "migrate"]
    if backup_dir is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        backup_dir = os.path.join(root, BACKUP_NAME, ts)
    os.makedirs(backup_dir, exist_ok=True)
    manifest = {
        "schema": "ukl-migrate-batch/9",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": os.path.abspath(root), "strict": strict,
        "backup_dir": os.path.abspath(backup_dir),
        "entries": [], "skipped_headed": rep["summary"]["headed-skip"],
    }
    # 先全量备份原文, 再逐个原子写; 任一步失败回滚已写
    written = []
    try:
        for e in todo:
            src = os.path.join(root, e["path"])
            raw = open(src, "rb").read()
            if _sha(raw) != e["orig_sha256"]:
                raise RuntimeError("plan 后文件被改: %s" % e["path"])
            bak = os.path.join(backup_dir, e["path"])
            os.makedirs(os.path.dirname(bak), exist_ok=True)
            with open(bak, "wb") as f:
                f.write(raw)
            e["_backup"] = bak
        for e in todo:
            src = os.path.join(root, e["path"])
            data = e["_migrated_text"].encode()
            _atomic_write(src, data)
            if _sha(open(src, "rb").read()) != e["migrated_sha256"]:
                raise RuntimeError("写入后 sha 不符: %s" % e["path"])
            written.append(e)
            me = {k: e[k] for k in
                  ("path", "orig_sha256", "migrated_sha256", "caps",
                   "excluded_unregistered", "unresolved", "syscalls",
                   "syscalls_resolved", "fuel")}
            me["backup"] = os.path.relpath(e["_backup"], backup_dir)
            manifest["entries"].append(me)
        if run_bin:
            for me in manifest["entries"]:
                bak = os.path.join(backup_dir, me["backup"])
                cur = os.path.join(root, me["path"])
                me["rc_before"] = _run_rc(bak)
                me["rc_after"] = _run_rc(cur)
                me["rc_preserved"] = me["rc_before"] == me["rc_after"]
            bad = [m["path"] for m in manifest["entries"]
                   if not m["rc_preserved"]]
            if bad:
                raise RuntimeError("迁移后 rc 不一致, 整批回滚: %s" % bad)
    except BaseException as ex:
        for e in written:  # 回滚已写文件到原文
            _atomic_write(os.path.join(root, e["path"]),
                          open(e["_backup"], "rb").read())
        manifest["error"] = str(ex)
        manifest["rolled_back"] = [e["path"] for e in written]
        with open(os.path.join(backup_dir, "manifest.json"), "w") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=1,
                      sort_keys=True)
        return 2, manifest
    mpath = os.path.join(backup_dir, "manifest.json")
    with open(mpath, "w") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=1, sort_keys=True)
    manifest["manifest_path"] = os.path.abspath(mpath)
    return 0, manifest


def verify(manifest_path, run_bin=False):
    """核 manifest: 当前 sha==migrated; 可选 rc 前后一致。返回 (rc, errs)。"""
    m = json.load(open(manifest_path))
    if m.get("schema") != "ukl-migrate-batch/9":
        return 2, ["schema 不符 %r" % m.get("schema")]
    root, backup_dir = m["root"], m["backup_dir"]
    errs = []
    for me in m["entries"]:
        cur = os.path.join(root, me["path"])
        bak = os.path.join(backup_dir, me["backup"])
        if not os.path.isfile(cur):
            errs.append("%s 当前文件缺失" % me["path"]); continue
        if _sha(open(cur, "rb").read()) != me["migrated_sha256"]:
            errs.append("%s 当前 sha != migrated_sha256 (被改/未迁移)"
                        % me["path"])
        if not os.path.isfile(bak):
            errs.append("%s 备份缺失" % me["path"]); continue
        if _sha(open(bak, "rb").read()) != me["orig_sha256"]:
            errs.append("%s 备份 sha != orig_sha256" % me["path"])
        if run_bin:
            rb, ra = _run_rc(bak), _run_rc(cur)
            if rb != ra:
                errs.append("%s rc 前后不一致 %d != %d"
                            % (me["path"], rb, ra))
    return (0 if not errs else 2), errs


def rollback(manifest_path, force=False):
    """按 manifest 恢复原文。当前被改且非 force 拒绝该文件。"""
    m = json.load(open(manifest_path))
    if m.get("schema") != "ukl-migrate-batch/9":
        return 2, ["schema 不符 %r" % m.get("schema")]
    root, backup_dir = m["root"], m["backup_dir"]
    errs, restored = [], []
    for me in m["entries"]:
        cur = os.path.join(root, me["path"])
        bak = os.path.join(backup_dir, me["backup"])
        if not os.path.isfile(bak) or \
                _sha(open(bak, "rb").read()) != me["orig_sha256"]:
            errs.append("%s 备份缺失/损坏, 不恢复" % me["path"]); continue
        if os.path.isfile(cur) and not force and \
                _sha(open(cur, "rb").read()) != me["migrated_sha256"]:
            errs.append("%s 当前文件已被改 (sha != migrated), "
                        "拒绝覆盖 (--force 才覆盖)" % me["path"])
            continue
        _atomic_write(cur, open(bak, "rb").read())
        if _sha(open(cur, "rb").read()) != me["orig_sha256"]:
            errs.append("%s 恢复后 sha != orig" % me["path"]); continue
        restored.append(me["path"])
    return (0 if not errs else 2), {"restored": restored, "errors": errs}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "apply"):
        p = sub.add_parser(name); p.add_argument("root")
        p.add_argument("--strict", action="store_true")
        p.add_argument("--fuel", type=int, default=0)
        p.add_argument("--fuel-bound", action="store_true")
        p.add_argument("--json", default=None)
        if name == "apply":
            p.add_argument("--backup-dir", default=None)
            p.add_argument("--run-bin", action="store_true")
    p = sub.add_parser("verify"); p.add_argument("manifest")
    p.add_argument("--run-bin", action="store_true")
    p = sub.add_parser("rollback"); p.add_argument("manifest")
    p.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.cmd == "plan":
        rep = _public(plan(a.root, a.strict, a.fuel, a.fuel_bound))
        print(json.dumps(rep["summary"], ensure_ascii=False),
              "syscalls %d/%d resolved unresolved=%d"
              % (rep["total_resolved"], rep["total_syscalls"],
                 rep["total_unresolved"]))
        for e in rep["entries"]:
            print("  %-40s %s %s" % (e["path"], e["status"],
                  e.get("caps", e.get("error", ""))))
        if a.json:
            json.dump(rep, open(a.json, "w"), ensure_ascii=False,
                      indent=1, sort_keys=True)
        return 2 if rep["summary"]["error"] else 0
    if a.cmd == "apply":
        rc, man = apply(a.root, a.strict, a.fuel, a.fuel_bound,
                        a.backup_dir, a.run_bin)
        print("apply rc=%d migrated=%d skipped_headed=%s manifest=%s %s"
              % (rc, len(man.get("entries", [])),
                 man.get("skipped_headed"),
                 man.get("manifest_path", "-"), man.get("error", "")))
        if a.json:
            json.dump(man, open(a.json, "w"), ensure_ascii=False,
                      indent=1, sort_keys=True)
        return rc
    if a.cmd == "verify":
        rc, errs = verify(a.manifest, a.run_bin)
        print("verify rc=%d" % rc)
        for e in errs:
            print(" -", e)
        return rc
    rc, res = rollback(a.manifest, a.force)
    print("rollback rc=%d restored=%s" % (rc, res.get("restored")))
    for e in res.get("errors", []):
        print(" -", e)
    return rc


if __name__ == "__main__":
    sys.exit(main())
