#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""guest_policy.py — guest 自有 SELinux 策略内容面校验 + 映射清单。

三件同源: type/attribute 表、allow 记录、context/filecon 规则引用同一
类型表; 任一引用未声明类型/属性/类/权限即构建失败。neverallow 仅
构建期校验 (与 allow 交集即失败), 不参与运行时决策; 运行时只放行
不拒绝, 未覆盖不产生拒绝行为 (lookup 只报告有无记录)。

用法:
  python3 tools/guest_policy.py check [policies/guest_distro.cil]
  python3 tools/guest_policy.py manifest [-o policies/guest_policy_mapping.json]
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ukp_pack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DISTROS = {
    "alpine": {"pkg": "apk", "init": "openrc",
               "markers": ["/etc/apk/", "/lib/apk/", "/var/cache/apk/",
                           "/etc/init.d/", "/etc/runlevels/"]},
    "debian13": {"pkg": "dpkg+apt", "init": "systemd-style",
                 "markers": ["/var/lib/dpkg/", "/var/lib/apt/",
                             "/var/cache/apt/", "/etc/apt/",
                             "/lib/systemd/system/"]},
    "ubuntu2404": {"pkg": "dpkg+apt", "init": "systemd-style",
                   "markers": ["/var/lib/dpkg/", "/var/lib/apt/",
                               "/var/cache/apt/", "/etc/apt/",
                               "/usr/lib/systemd/system/"]},
}


class PolicyBuildError(ValueError):
    pass


def load_builder(path):
    text = open(path, encoding="utf-8").read()
    cfg = json.load(open(os.path.join(ROOT, "profiles.json"), encoding="utf-8"))
    return ukp_pack.build_from_text(text, cfg), text


def expand(B, spec):
    """spec: 规则 src/tgt 物化形式 (type index 或 UK_ATTR_BIT|attr)。"""
    if spec & ukp_pack.UK_ATTR_BIT:
        ai = spec & ~ukp_pack.UK_ATTR_BIT
        return {t for t, attrs in B.attrmap.items() if ai in attrs}
    return {spec}


def validate(B):
    """三件同源 + neverallow 构建期校验。返回统计 dict。"""
    types, attrs = set(B.types), set(B.attrs)
    if len(types) != len(B.types):
        raise PolicyBuildError("duplicate type declaration")
    # context 三件同源: context 类型必须已声明 (builder 已保证 index 合法,
    # 这里再查上下文串里的 type 段与声明一致)
    for name, ty in B.ctxs:
        seg = name.split(":")
        if len(seg) < 4 or seg[2] != B.types[ty]:
            raise PolicyBuildError("context %s type segment != declared %s"
                                   % (name, B.types[ty]))
    # filecon 引用的 context 必须存在
    for pat, ci, _mode in B.paths:
        if ci >= len(B.ctxs):
            raise PolicyBuildError("filecon %s -> unknown context" % pat)
    # allow/neverallow 记录: 类与权限同源 (权限属于该类声明集)
    class_perms = {}
    for cname, pids in B.classes:
        class_perms[cname] = {B.perms[i] for i in pids}
    allow, never = [], []
    for r in B.rules:
        src, tgt, cls, perms, _cond, kind = r
        # kind5 (type_transition) 的 perms 槽编码 newtype id, 非权限位
        # (与 uk_selinux.inc uk_trans_rule_bad 同口径), 跳过权限位校验。
        if kind == 5:
            continue
        cname = B.classes[cls][0]
        used = {B.perms[i] for i in range(len(B.perms)) if perms & (1 << i)}
        if not used <= class_perms[cname]:
            raise PolicyBuildError("rule perms %s not in class %s"
                                   % (sorted(used - class_perms[cname]), cname))
        (never if kind == ukp_pack.KIND["neverallow"] else allow).append(r)
    # neverallow 仅构建期: 与 allow/auditallow 交集即构建失败
    for n in never:
        for a in allow:
            if a[5] not in (ukp_pack.KIND["allow"], ukp_pack.KIND["auditallow"]):
                continue
            if a[2] != n[2] or not (a[3] & n[3]):
                continue
            if expand(B, a[0]) & expand(B, n[0]) and \
                    expand(B, a[1]) & expand(B, n[1]):
                raise PolicyBuildError(
                    "neverallow violated at build time: %s -> %s class %s"
                    % (B.types[min(expand(B, a[0]))],
                       B.types[min(expand(B, a[1]))], B.classes[a[2]][0]))
    # xperm neverallow 仅构建期: allowxperm 与 neverallowxperm 同
    # src/tgt/class/driver 位图交集即构建失败 (不参与运行时)
    for n in B.xperms:
        if n["kind"] != ukp_pack.XKIND["neverallowxperm"]:
            continue
        for a in B.xperms:
            if a["kind"] != ukp_pack.XKIND["allowxperm"]:
                continue
            if a["cls"] != n["cls"] or a["driver"] != n["driver"] or \
                    a["specified"] != n["specified"]:
                continue
            if expand(B, a["src"]) & expand(B, n["src"]) and \
                    expand(B, a["tgt"]) & expand(B, n["tgt"]) and \
                    any(x & y for x, y in zip(a["bits"], n["bits"])):
                raise PolicyBuildError(
                    "neverallowxperm violated at build time: class %s "
                    "driver 0x%x" % (B.classes[a["cls"]][0], a["driver"]))
    # typetransition 三件同源: src/tgt/otype 引用已声明类型或属性
    for src, tgt, cls, _name, otype in B.nametrans:
        for spec in (src, tgt, otype):
            if not expand(B, spec):
                raise PolicyBuildError("typetransition undeclared spec")
        if cls >= len(B.classes):
            raise PolicyBuildError("typetransition undeclared class")
    return {"types": len(B.types), "attrs": len(B.attrs),
            "xperms": len(B.xperms), "nametrans": len(B.nametrans),
            "booleans": [b for b, _v in B.bools],
            "classes": len(B.classes), "perms": len(B.perms),
            "allow_records": len(allow), "neverallow_build_only": len(never),
            "contexts": len(B.ctxs), "filecons": len(B.paths),
            "type_names": sorted(types), "attr_names": sorted(attrs)}


def lookup_allow(B, src, tgt, cls, perm):
    """报告有无 allow 记录; 无记录不是拒绝 (只放行铁律)。"""
    if src not in B.types or tgt not in B.types:
        raise PolicyBuildError("undefined type: %s/%s" % (src, tgt))
    si, ti = B.types.index(src), B.types.index(tgt)
    hits = 0
    for r in B.rules:
        if r[5] != ukp_pack.KIND["allow"] or B.classes[r[2]][0] != cls:
            continue
        if perm not in B.perms or not (r[3] & (1 << B.perms.index(perm))):
            continue
        if si in expand(B, r[0]) and ti in expand(B, r[1]):
            hits += 1
    return hits


def is_allowed(B, src, tgt, cls, perm):
    """运行时只放行: 恒 True; 有无记录由 lookup_allow 单独报告。"""
    return True


def context_for_path(B, path):
    """filecon 具体度命中: exact/prefix 按长, regex 按 stem 长
    (phase23 与 C uk_label_for_path_c 同口径), 否则默认客体。"""
    import re as _re
    best, best_len = None, -1
    for pat, ci, mode in B.paths:
        if mode == 3:
            if not _re.fullmatch(pat, path):
                continue
            stem = len(pat)
            for i, ch in enumerate(pat):
                if ch in ".^$?*+|[({":
                    stem = i
                    break
            if stem >= best_len:
                best, best_len = B.ctxs[ci][0], stem
            continue
        prefix = pat[:-2] if pat.endswith(".*") else pat
        hit = (path == pat) if mode == 0 else path.startswith(prefix)
        if hit and len(prefix) > best_len:
            best, best_len = B.ctxs[ci][0], len(prefix)
    return best if best is not None else B.ctxs[0][0]


EXEC_TARGETS = os.path.join(ROOT, "policies", "guest_exec_targets.json")
EXEC_INC = os.path.join(ROOT, "src", "uk_guest_exec_targets.inc")


def load_exec_targets(B=None):
    """phase24: exec 路径->guest 域同源数据 (清单 7 数据化)。
    校验 kind 合法、context 类型已声明; 返回 targets 列表。"""
    data = json.load(open(EXEC_TARGETS, encoding="utf-8"))
    out = []
    for t in data["targets"]:
        if t["kind"] not in ("prefix", "basename", "basename_prefix"):
            raise PolicyBuildError("exec target bad kind %s" % t["kind"])
        if not t["match"] or not t["context"]:
            raise PolicyBuildError("exec target empty match/context")
        if B is not None:
            seg = t["context"].split(":")
            if len(seg) < 4 or seg[2] not in B.types:
                raise PolicyBuildError(
                    "exec target context undeclared type %s" % t["context"])
        out.append({"kind": t["kind"], "match": t["match"],
                    "context": t["context"]})
    check_exec_shadowing(out)
    return out


def _exec_shadows(a, b):
    """phase25 清单 8: a 在前且 b 的全部命中路径都被 a 先命中。
    prefix 只遮蔽同前缀 prefix (basename 可在任意目录, 不被
    单目录 prefix 全遮); basename 只遮蔽同名 basename;
    basename_prefix 遮蔽以其为前缀的 basename/basename_prefix。"""
    if a["kind"] == "prefix":
        return b["kind"] == "prefix" and b["match"].startswith(a["match"])
    if a["kind"] == "basename":
        return b["kind"] == "basename" and b["match"] == a["match"]
    return (b["kind"] in ("basename", "basename_prefix")
            and b["match"].startswith(a["match"]))


def check_exec_shadowing(targets):
    for j, b in enumerate(targets):
        for a in targets[:j]:
            if _exec_shadows(a, b):
                raise PolicyBuildError(
                    "exec target shadowed: %s %r unreachable behind "
                    "%s %r (reorder or remove)"
                    % (b["kind"], b["match"], a["kind"], a["match"]))


def _exec_matches(t, path):
    base = path.rsplit("/", 1)[-1]
    if t["kind"] == "prefix":
        return path.startswith(t["match"])
    if t["kind"] == "basename":
        return base == t["match"]
    return base.startswith(t["match"])


def _overlap_witness(a, b):
    """phase26 清单 8: a 在前、b 在后且存在同时命中两者的路径
    (部分重叠, 顺序敏感) 时返回见证路径, 否则 None。
    全遮蔽情形已由 check_exec_shadowing 构建期报错, 不在此登记。"""
    ka, kb = a["kind"], b["kind"]
    if ka == "prefix" and kb == "prefix":
        if a["match"].startswith(b["match"]) and a["match"] != b["match"]:
            return a["match"] + "x"
        return None
    if ka == "prefix":
        tail = b["match"] + ("x" if kb == "basename_prefix" else "")
        return a["match"] + (tail if a["match"].endswith("/")
                             else "/" + tail)
    if kb == "prefix":
        return None  # basename 先行不预占目录 prefix 的其余路径
    if ka == "basename" and kb == "basename_prefix":
        if a["match"].startswith(b["match"]):
            return "/usr/bin/" + a["match"]
        return None
    if ka == "basename_prefix" and kb == "basename":
        return None  # 命中即全遮蔽, 已报错
    if ka == "basename_prefix" and kb == "basename_prefix":
        if a["match"].startswith(b["match"]) and a["match"] != b["match"]:
            return "/usr/bin/" + a["match"] + "x"
        return None
    return None


def exec_overlaps(targets):
    """部分重叠登记: 同 context 顺序无关不登记; prefix 先行
    按条目聚合其预占的后行 basename 面 (附见证例), 其余逐对。"""
    out, grouped = [], {}
    for j, b in enumerate(targets):
        for a in targets[:j]:
            if a["context"] == b["context"]:
                continue
            w = _overlap_witness(a, b)
            if w is None:
                continue
            assert _exec_matches(a, w) and _exec_matches(b, w), w
            if a["kind"] == "prefix":
                g = grouped.setdefault(
                    a["match"],
                    {"earlier": a, "preempts": {}, "witness_example": w})
                g["preempts"].setdefault(b["context"], []).append(b["match"])
            else:
                out.append({"earlier": a, "later": b, "witness": w,
                            "winner_context": a["context"]})
    for g in grouped.values():
        g["preempts"] = [{"context": c, "matches": sorted(m)}
                         for c, m in sorted(g["preempts"].items())]
        out.append(g)
    return out


# phase27 清单 8: exec 重叠审阅处置。prefix 先行预占后行
# basename 面逐项审阅结论: 全部保留现序 (目录语义优先于
# basename: 包管理目录内同名脚本是 maintainer/apt 方法,
# 不是 shell/toolchain 本体)。未审阅的新重叠使 manifest
# 构建失败, 逼审阅后登记, 不静默改序。
EXEC_OVERLAP_REVIEW = {
    "/var/lib/dpkg/info/": "retain: maintainer scripts preempt "
                           "basename domains by directory semantics",
    "/usr/libexec/dpkg/": "retain: dpkg helpers are maintainer "
                          "surface, not shell/toolchain",
    "/var/lib/apk/": "retain: apk script surface preempts basename",
    "/usr/lib/apt/methods/": "retain: apt methods run in "
                             "_apt sandbox domain",
    "/usr/lib/apt/solvers/": "retain: apt solvers run in "
                             "_apt sandbox domain"}


def exec_overlap_review(targets):
    """每条登记重叠必须有审阅处置; 缺处置即构建失败。"""
    out = []
    for e in exec_overlaps(targets):
        key = e["earlier"]["match"]
        if key not in EXEC_OVERLAP_REVIEW:
            raise PolicyBuildError(
                "exec overlap unreviewed: %r (review and register "
                "disposition in EXEC_OVERLAP_REVIEW)" % key)
        out.append({"earlier_match": key,
                    "winner_context": e["earlier"]["context"],
                    "disposition": EXEC_OVERLAP_REVIEW[key]})
    return out


# phase26 清单 5: 与阿部 guest_selinux.py 模型 (批次 282) 对账登记。
# 一致项与分歧项均登记; 分歧以 ukernel CIL 面为准, 不改运行时只放行。
ABE_MODEL_RECONCILIATION = {
    "source": "batch-282 guest_selinux.py (outsourcing 3)",
    "agreements": [
        "is_allowed always True (allow-only, lookup reports records)",
        "neverallow build-time validation only, never runtime",
        "context longest-prefix wins, default context fallback",
        "undefined type in context/allow data is a build error"],
    "divergences": [
        {"item": "lookup_allow undefined type",
         "abe_model": "returns empty list",
         "ukernel": "raises PolicyBuildError (loud at build/check)",
         "disposition": "keep ukernel; runtime is_allowed unaffected"},
        {"item": "root context rule",
         "abe_model": "'/' context covers all absolute paths, "
                      "default unreachable",
         "ukernel": "'/' filecon -> guest_file likewise; guest_default "
                    "only for non-absolute/unmatched paths",
         "disposition": "agree in effect; registered"},
        {"item": "regex filecon",
         "abe_model": "prefix contexts only",
         "ukernel": "regex filecon with stem specificity (phase23)",
         "disposition": "keep ukernel superset"},
        {"item": "candidate type surface",
         "abe_model": "guest_terminal/guest_data/guest_device/"
                      "guest_audio_device/guest_socket/guest_sysfs",
         "ukernel": "not adopted; guest_shell+guest_tty, guest_home, "
                    "guest_dev, guest_input_device, guest_socket_file, "
                    "guest_sys cover the surface",
         "disposition": "registered, not adopted"}]}


def render_exec_inc(targets):
    kind = {"prefix": 0, "basename": 1, "basename_prefix": 2}
    lines = ["/* uk_guest_exec_targets.inc — 由 tools/guest_policy.py "
             "gen-exec 从",
             " * policies/guest_exec_targets.json 生成, 勿手改 (phase24 "
             "策略线清单 7)。",
             " * kind: 0=path prefix 1=basename exact 2=basename prefix。",
             " * 只放行: 命中只决定目标域登记, 无 transition 记录回落"
             "原域, 永不拒绝 exec。 */",
             "static const struct { uint8_t kind; const char *match;",
             "                      const char *ctx; }",
             "uk_guest_exec_targets[] = {"]
    for t in targets:
        lines.append('    { %d, "%s", "%s" },'
                     % (kind[t["kind"]], t["match"], t["context"]))
    lines.append("};")
    return "\n".join(lines) + "\n"


def android_crosswalk(B):
    """phase28 清单 1: api26-37 guest<->host 交叉登记。
    guest 类型命名空间与宿主 sepolicy 分离, 不做类型等价映射
    (等价会冒充宿主语义); 逐 api 登记 sepolicy/policyvers、
    compat mapping 组合 (sepolicy_mapping_matrix 53 组合)、
    guest 面同源计数, 并校验 guest 类型与 profile 样本宿主
    类型无交集。只放行口径不变。"""
    cfg = json.load(open(os.path.join(ROOT, "profiles.json"),
                         encoding="utf-8"))
    matrix = json.load(open(os.path.join(
        ROOT, "policies", "sepolicy_mapping_matrix.json"),
        encoding="utf-8"))
    by_api = {pl["api"]: pl for pl in matrix["platforms"]}
    guest_types = set(B.types)
    out = []
    for prof in cfg["profiles"]:
        api = prof["api"]
        pl = by_api.get(api, {})
        host_sample = set(prof.get("types") or [])
        overlap = sorted(guest_types & host_sample)
        if overlap:
            raise PolicyBuildError(
                "guest/host type namespace overlap api%d: %s"
                % (api, overlap))
        out.append({
            "api": api, "sepolicy": prof.get("sepolicy"),
            "policyvers": prof.get("policyvers"),
            "compat_versions": pl.get("compat_versions", []),
            "compat_entries": len(pl.get("entries", [])),
            "guest_types": len(guest_types),
            "guest_policy": "policies/guest_distro.cil",
            "type_mapping": "none: guest namespace disjoint from "
                            "host sepolicy, no equivalence claimed",
            "namespace_overlap_with_profile_sample": overlap})
    return {"combo_count": matrix.get("combo_count"),
            "complete": matrix.get("complete"),
            "profiles": out}


def manifest(path):
    B, _text = load_builder(path)
    stats = validate(B)
    pats = [p for p, _ci, _m in B.paths]
    distros = {}
    for name, d in DISTROS.items():
        covered = [m for m in d["markers"]
                   if any(m.rstrip("/") in p for p in pats)]
        distros[name] = {"pkg": d["pkg"], "init": d["init"],
                         "markers_covered": covered,
                         "markers_missing": [m for m in d["markers"]
                                             if m not in covered]}
    cfg = json.load(open(os.path.join(ROOT, "profiles.json"), encoding="utf-8"))
    android = [{"api": p["api"], "sepolicy": p.get("sepolicy"),
                "policyvers": p.get("policyvers"),
                "ukp": "policies/android%d.ukp" % p["api"],
                "guest_policy": "policies/guest_distro.cil (same guest "
                                "surface on every profile; guest policy "
                                "separate from host sepolicy)"}
               for p in cfg["profiles"]]
    return {"schema": "ukernel-guest-selinux-policy/1",
            "allow_only": True,
            "neverallow": "build-time validation only; never runtime",
            "stats": {k: v for k, v in stats.items()
                      if k not in ("type_names", "attr_names")},
            "types": stats["type_names"], "attributes": stats["attr_names"],
            "distros": distros, "android_profiles": android,
            "exec_targets": load_exec_targets(B),
            "exec_overlaps": exec_overlaps(load_exec_targets(B)),
            "exec_overlap_review": exec_overlap_review(load_exec_targets(B)),
            "abe_model_reconciliation": ABE_MODEL_RECONCILIATION,
            "android_guest_crosswalk": android_crosswalk(B),
            "domain_transitions": [
                {"from": "guest_pkg", "to": "guest_maintainer",
                 "via": "maintainer script exec (dpkg info / apk scripts)"},
                {"from": "guest_pkg", "to": "guest_apt_sandbox",
                 "via": "apt _apt download sandbox drop"},
                {"from": "guest_shell", "to": "guest_sudo",
                 "via": "sudo/su exec (guest uid view only)"},
                {"from": "guest_sudo", "to": "guest_shell",
                 "via": "sudo target shell"},
                {"from": "guest_sudo", "to": "guest_init",
                 "via": "sudo service control"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_sshd",
                 "via": "sshd unit exec (phase24)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_cron",
                 "via": "cron/crond unit exec (phase24)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_syslog",
                 "via": "rsyslogd/syslogd/journald unit exec (phase25)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_dbus",
                 "via": "dbus-daemon/dbus-broker unit exec (phase25)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_network",
                 "via": "NetworkManager/dhcpcd exec (phase24; "
                        "networkd/wpa phase32 拆独立域)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_udev",
                 "via": "systemd-udevd/udevd unit exec (phase26)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_login",
                 "via": "agetty/getty/login exec (phase26)"},
                {"from": "guest_svc_sshd", "to": "guest_sshd_session",
                 "via": "sshd-session exec after auth (phase27)"},
                {"from": "guest_sshd_session", "to": "guest_shell",
                 "via": "session shell exec (phase27)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_timesync",
                 "via": "systemd-timesyncd unit exec (phase27)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_resolved",
                 "via": "systemd-resolved unit exec (phase27)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_modem",
                 "via": "ModemManager unit exec (phase27)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_polkit",
                 "via": "polkitd unit exec (phase27)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_logind",
                 "via": "systemd-logind unit exec (phase28)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_hostnamed",
                 "via": "systemd-hostnamed unit exec (phase28)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_timedated",
                 "via": "systemd-timedated unit exec (phase28)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_accounts",
                 "via": "accounts-daemon unit exec (phase28)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_machined",
                 "via": "systemd-machined unit exec (phase29)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_importd",
                 "via": "systemd-importd unit exec (phase29)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_udisks",
                 "via": "udisksd unit exec (phase29)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_homed",
                 "via": "systemd-homed unit exec (phase30)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_userdbd",
                 "via": "systemd-userdbd unit exec (phase30)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_oomd",
                 "via": "systemd-oomd unit exec (phase30)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_fwupd",
                 "via": "fwupd unit exec (phase30)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_portabled",
                 "via": "systemd-portabled unit exec (phase31)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_sysext",
                 "via": "systemd-sysext/confext unit exec (phase31)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_bluetooth",
                 "via": "bluetoothd unit exec (phase31)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_nmdisp",
                 "via": "nm-dispatcher exec (phase31)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_repart",
                 "via": "systemd-repart exec (phase32)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_crypt",
                 "via": "systemd-cryptsetup/cryptenroll exec (phase32)"},
                {"from": "guest_init/guest_service/guest_svc_network/"
                        "guest_svc_networkd",
                 "to": "guest_svc_wpa",
                 "via": "wpa_supplicant exec (phase32)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_networkd",
                 "via": "systemd-networkd exec (phase32)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_storagetm",
                 "via": "systemd-storagetm exec (phase33)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_pstore",
                 "via": "systemd-pstore exec (phase33)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_blessboot",
                 "via": "systemd-bless-boot exec (phase33)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_dhcpcd",
                 "via": "dhcpcd exec (phase33)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_iwd",
                 "via": "iwd exec (phase33)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_journalremote",
                 "via": "systemd-journal-remote/upload exec (phase34)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_netgen",
                 "via": "systemd-network-generator exec (phase34)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_connman",
                 "via": "connmand exec (phase34)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_rfkill",
                 "via": "systemd-rfkill exec (phase34)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_backlight",
                 "via": "systemd-backlight exec (phase34)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_journalgw",
                 "via": "systemd-journal-gatewayd exec (phase35)"},
                {"from": "guest_init/guest_service/guest_svc_machined",
                 "to": "guest_svc_nspawn",
                 "via": "systemd-nspawn exec (phase35)"},
                {"from": "guest_init/guest_service/guest_svc_machined",
                 "to": "guest_svc_vmspawn",
                 "via": "systemd-vmspawn exec (phase35)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_sshgen",
                 "via": "systemd-ssh-generator exec (phase35)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_avahi",
                 "via": "avahi-daemon exec (phase35)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_oneshot",
                 "via": "systemd-sysusers/sysctl/tmpfiles exec (phase35)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_coredump",
                 "via": "systemd-coredump exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_modload",
                 "via": "systemd-modules-load exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_randseed",
                 "via": "systemd-random-seed exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_firstboot",
                 "via": "systemd-firstboot exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_fsck",
                 "via": "systemd-fsck exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_quotacheck",
                 "via": "systemd-quotacheck exec (phase36)"},
                {"from": "guest_init/guest_service/guest_svc_network",
                 "to": "guest_svc_cups",
                 "via": "cupsd exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_snapd",
                 "via": "snapd exec (phase36)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nm",
                 "via": "NetworkManager exec (phase37 拆自 network)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_flatpak",
                 "via": "flatpak exec (phase37)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ostree",
                 "via": "ostree exec (phase37)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_docker",
                 "via": "docker/dockerd exec (phase37)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_podman",
                 "via": "podman exec (phase37)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_sysusers",
                 "via": "systemd-sysusers exec (phase37 拆自 oneshot)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_sysctl",
                 "via": "systemd-sysctl exec (phase37 拆自 oneshot)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_tmpfiles",
                 "via": "systemd-tmpfiles exec (phase37 拆自 oneshot)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_containerd",
                 "via": "containerd exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_crio",
                 "via": "crio exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_lxc",
                 "via": "lxc exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_incus",
                 "via": "incus exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nix",
                 "via": "nix exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_guix",
                 "via": "guix exec (phase38)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_kubelet",
                 "via": "kubelet exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_etcd",
                 "via": "etcd exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_vault",
                 "via": "vault exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_consul",
                 "via": "consul exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nomad",
                 "via": "nomad exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_zookeeper",
                 "via": "zookeeper exec (phase39)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_apiserver",
                 "via": "kube-apiserver exec (phase40)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_scheduler",
                 "via": "kube-scheduler exec (phase40)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_controller",
                 "via": "kube-controller-manager exec (phase40)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_kafka",
                 "via": "kafka exec (phase40)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_redis",
                 "via": "redis-server exec (phase40)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_postgres",
                 "via": "postgres exec (phase40)"},                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mysql",
                 "via": "mysqld exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mariadb",
                 "via": "mariadbd exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mongodb",
                 "via": "mongod exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_elasticsearch",
                 "via": "elasticsearch exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_rabbitmq",
                 "via": "rabbitmq-server exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nats",
                 "via": "nats-server exec (phase41)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_memcached",
                 "via": "memcached exec (phase42)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_cassandra",
                 "via": "cassandra exec (phase42)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_clickhouse",
                 "via": "clickhouse-server exec (phase42)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_minio",
                 "via": "minio exec (phase42)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ceph",
                 "via": "ceph-mon exec (phase42)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_influxdb",
                 "via": "influxd exec (phase42)"},                {"from": "guest_init/guest_service",
                 "to": "guest_svc_prometheus",
                 "via": "prometheus exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_grafana",
                 "via": "grafana-server exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_loki",
                 "via": "loki exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_traefik",
                 "via": "traefik exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_envoy",
                 "via": "envoy exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_alertmanager",
                 "via": "alertmanager exec (phase43)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_tempo",
                 "via": "tempo exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_thanos",
                 "via": "thanos exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mimir",
                 "via": "mimir exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_haproxy",
                 "via": "haproxy exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_caddy",
                 "via": "caddy exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_vector",
                 "via": "vector exec (phase44)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nginx",
                 "via": "nginx exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_apache",
                 "via": "apache2 exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_lighttpd",
                 "via": "lighttpd exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_fluentbit",
                 "via": "fluent-bit exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_filebeat",
                 "via": "filebeat exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_telegraf",
                 "via": "telegraf exec (phase45)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_squid",
                 "via": "squid exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_varnish",
                 "via": "varnishd exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_named",
                 "via": "named exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_syslogng",
                 "via": "syslog-ng exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_auditd",
                 "via": "auditd exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_unbound",
                 "via": "unbound exec (phase46)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_knot",
                 "via": "knotd exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_pdns",
                 "via": "pdns_server exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_dnsmasq",
                 "via": "dnsmasq exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_coredns",
                 "via": "coredns exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ntpd",
                 "via": "ntpd exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ptp4l",
                 "via": "ptp4l exec (phase47)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_dhcpd",
                 "via": "dhcpd exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_kea",
                 "via": "kea-dhcp4 exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_gpsd",
                 "via": "gpsd exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_lldpd",
                 "via": "lldpd exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_hostapd",
                 "via": "hostapd exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_radvd",
                 "via": "radvd exec (phase48)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_bird",
                 "via": "bird exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_frr",
                 "via": "bgpd exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_strongswan",
                 "via": "charon exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_openvpn",
                 "via": "openvpn exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_wireguard",
                 "via": "wg-quick exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_tailscale",
                 "via": "tailscaled exec (phase49)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_zerotier",
                 "via": "zerotier-one exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_netbird",
                 "via": "netbird exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_keepalived",
                 "via": "keepalived exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_exim",
                 "via": "exim4 exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_postfix",
                 "via": "postfix exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_dovecot",
                 "via": "dovecot exec (phase50)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_amavis",
                 "via": "amavisd-new exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_spamassassin",
                 "via": "spamd exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_opendkim",
                 "via": "opendkim exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_radicale",
                 "via": "radicale exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ejabberd",
                 "via": "ejabberd exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_prosody",
                 "via": "prosody exec (phase51)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_synapse",
                 "via": "synapse exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_dendrite",
                 "via": "dendrite exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_nextcloud",
                 "via": "nextcloud exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_owncloud",
                 "via": "owncloud exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_gitea",
                 "via": "gitea exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_forgejo",
                 "via": "forgejo exec (phase52)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_gitlab",
                 "via": "gitlab exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_wordpress",
                 "via": "wordpress exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_discourse",
                 "via": "discourse exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mastodon",
                 "via": "mastodon exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_pleroma",
                 "via": "pleroma exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_lemmy",
                 "via": "lemmy exec (phase53)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_jellyfin",
                 "via": "jellyfin exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_plex",
                 "via": "plex exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_immich",
                 "via": "immich exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_photoprism",
                 "via": "photoprism exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_vaultwarden",
                 "via": "vaultwarden exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_bitwarden",
                 "via": "bitwarden exec (phase54)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_homeassistant",
                 "via": "hass exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_esphome",
                 "via": "esphome exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_frigate",
                 "via": "frigate exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_zoneminder",
                 "via": "zmc exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_syncthing",
                 "via": "syncthing exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_resilio",
                 "via": "rslsync exec (phase55)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_paperless",
                 "via": "paperless exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mealie",
                 "via": "mealie exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_actual",
                 "via": "actual exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_firefly",
                 "via": "firefly exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_bookstack",
                 "via": "bookstack exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_outline",
                 "via": "outline exec (phase56)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_searxng",
                 "via": "searxng exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_whoogle",
                 "via": "whoogle exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_rsshub",
                 "via": "rsshub exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_freshrss",
                 "via": "freshrss exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_joplin",
                 "via": "joplin exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_trilium",
                 "via": "trilium exec (phase57)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_shaarli",
                 "via": "shaarli exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_linkding",
                 "via": "linkding exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_miniflux",
                 "via": "miniflux exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_wallabag",
                 "via": "wallabag exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_hedgedoc",
                 "via": "hedgedoc exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_cryptpad",
                 "via": "cryptpad exec (phase58)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_calibreweb",
                 "via": "calibre-web exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_kavita",
                 "via": "kavita exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_audiobookshelf",
                 "via": "audiobookshelf exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_navidrome",
                 "via": "navidrome exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_uptimekuma",
                 "via": "uptime-kuma exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_gatus",
                 "via": "gatus exec (phase59)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_komga",
                 "via": "komga exec (phase60)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_mihon",
                 "via": "mihon exec (phase60)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_stirlingpdf",
                 "via": "stirling-pdf exec (phase60)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_ittools",
                 "via": "it-tools exec (phase60)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_changedetection",
                 "via": "changedetection exec (phase60)"},
                {"from": "guest_init/guest_service",
                 "to": "guest_svc_healthchecks",
                 "via": "healthchecks exec (phase60)"}],
            "runtime": "dual policy: android UKP + guest UKP when "
                       "--distro; guest would-deny recorded as FINDING, "
                       "always granted (allow-only)"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "manifest", "gen-exec"])
    ap.add_argument("cil", nargs="?",
                    default=os.path.join(ROOT, "policies", "guest_distro.cil"))
    ap.add_argument("-o", "--out", default=None)
    a = ap.parse_args()
    try:
        if a.cmd == "gen-exec":
            B, _ = load_builder(a.cil)
            validate(B)
            out = a.out or EXEC_INC
            with open(out, "w", encoding="utf-8") as f:
                f.write(render_exec_inc(load_exec_targets(B)))
            print("wrote %s targets=%d" % (out, len(load_exec_targets(B))))
        elif a.cmd == "check":
            B, _ = load_builder(a.cil)
            print(json.dumps(validate(B), ensure_ascii=False, indent=1))
        else:
            m = manifest(a.cil)
            out = a.out or os.path.join(ROOT, "policies",
                                        "guest_policy_mapping.json")
            with open(out, "w", encoding="utf-8") as f:
                json.dump(m, f, ensure_ascii=False, indent=1)
                f.write("\n")
            print("wrote %s distros=%s android=%d"
                  % (out, {k: len(v["markers_missing"])
                           for k, v in m["distros"].items()},
                     len(m["android_profiles"])))
    except (PolicyBuildError, ValueError, KeyError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
