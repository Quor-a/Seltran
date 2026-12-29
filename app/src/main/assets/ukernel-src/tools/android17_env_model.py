#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""android17_env_model.py -- 第六阶段切片F: Android 17 / API 37 系统环境
模拟整合层。

把已有规格模型接成一个可启动、可注入失败、可逐项核对的环境:
  boot_chain_model (init/property/servicemanager/zygote 阶段机)
  binder_model     (binder/hwbinder/vndbinder 三域)
  hwsm_vintf_model (hwservicemanager 三态 + vintf)
  property_contexts(类型校验) + profiles.json API37 画像
  + android_pin_phase6.json API37 钉版 (android-17.0.0_r1 /
    android17-6.18, 真下载清单) 做版本锚点。

诚实标注 (不得删改后冒充):
* 这是**系统环境模拟整合层**, 不是完整复刻真机 Android 17: 没有真
  init/servicemanager/zygote/system_server 进程, 没有 /dev/binder,
  没有真 HAL 服务进程; 服务清单为关键子集的画像注入, 注册顺序是
  本模型声明的依赖序, 未与 AOSP SystemServer.java 逐行对账。
* 真机未验证: 全部顺序/失败形态只对既有规格模型与钉版清单自洽。
* 能接运行时真路径的只有终端 (build/ukernel --terminal 进 guest
  uksh) 与 seccomp/SELinux 运行时探针, 由
  tests/android17_env_phase6_check.py 实测; 本文件只给出其命令规格,
  不自称已执行。
* SELinux 策略决策只放行不拒绝 (岡田原话): 策略本应拒绝一律记录
  would_deny/FINDING 后放行; 结构性错误 (重复注册、跨 binder 域、
  ro.* 二次写、超长属性值、未知 zygote 字段等) 不是策略决策, 仍
  显式失败, 不静默成功。
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import binder_model as binder
import boot_chain_model as bootm
import hwsm_vintf_model as hwsm
import property_contexts as propctx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = 37
TAG = "android-17.0.0_r1"

# init 服务清单 (关键子集, 画像注入): (name, class, stage_to_start)
INIT_SERVICES = (
    ("ueventd", "core", "early-init"),
    ("servicemanager", "core", "init"),
    ("hwservicemanager", "core", "init"),
    ("vndservicemanager", "core", "init"),
    ("surfaceflinger", "main", "late-init"),
    ("audioserver", "main", "late-init"),
    ("cameraserver", "main", "late-init"),
    ("zygote", "main", "zygote-start"),
)
# system_server 关键服务注册序 (模型声明的依赖序, 非 AOSP 逐行对账):
# 先基础 (activity/package/window), 后依赖它们的服务。
SYSTEM_SERVER_SERVICES = (
    "activity", "package", "window", "power", "alarm", "notification",
    "input", "display", "connectivity", "location", "sensorservice",
    "appops", "usagestats", "job_scheduler", "device_policy",
)
# HAL 脚本态登记子集 (fqName, instance)
HAL_SCRIPTED = (
    ("android.hardware.graphics.allocator", "default"),
    ("android.hardware.graphics.composer", "default"),
    ("android.hardware.audio", "default"),
    ("android.hardware.camera.provider", "default"),
    ("android.hardware.sensors", "default"),
    ("android.hardware.keymaster", "default"),
)
# 属性注入 (build.prop 形, 先到先得): 值均为画像注入, 非真机 build.prop。
BUILD_PROPS = (
    ("ro.build.version.sdk", "37"),
    ("ro.build.version.release", "17"),
    ("ro.build.version.security_patch", "2026-04-05"),
    ("ro.product.cpu.abi", "arm64-v8a"),
    ("ro.product.cpu.abilist", "arm64-v8a"),
    ("ro.build.type", "userdebug"),
    ("ro.build.fingerprint",
     "ukernel/android17/ukernel:17/API37/ukernel:userdebug/test-keys"),
    ("ro.hardware", "ukernel"),
    ("sys.usb.config", "none"),
)
# 类型化 property_contexts 注入 (与 policies/property_contexts 实物并查)
TYPED_CONTEXTS = """\
ro.build.version.sdk u:object_r:build_prop:s0 exact int
sys.boot_completed u:object_r:system_prop:s0 exact bool
dev.bootcomplete u:object_r:system_prop:s0 exact bool
ro. u:object_r:build_prop:s0 prefix
sys. u:object_r:system_prop:s0 prefix
persist. u:object_r:persist_prop:s0 prefix
* u:object_r:default_prop:s0
"""

ORACLE_GAPS = [
    "真机未验证: 无 Android 17 真机启动轨迹差分, 顺序/失败窗口只对既有规格模型自洽",
    "服务清单为关键子集画像注入: .rc 实物/SystemServer.java 全表未逐行对账, 注册序为模型依赖序",
    "binder 三域为规格模型: 无 /dev/binder 真驱动, 事务不进 guest 运行时 (guest 侧 binder 面缺口)",
    "HAL 三态为 hwsm 规格模型 + 登记表解析: 无真 HAL 服务进程, vintf XML 实物未下载",
    "seccomp API37 只有画像计数/差分集 (profiles.json) + 钉版条目数, 允许集全名表未入仓",
    "property 为模型 trie + 类型校验: 非真 property_service 共享内存面, guest getprop 真路径未接",
    "终端真路径是 guest uksh (Linux 形 shell), 不是 Android init 拉起的 console/adbd shell",
]


def load_api37_profile():
    with open(os.path.join(ROOT, "profiles.json"), encoding="utf-8") as f:
        prof = json.load(f)
    return [p for p in prof["profiles"] if p["api"] == API][0]


def load_api37_pin():
    with open(os.path.join(ROOT, "tools", "android_pin_phase6.json"),
              encoding="utf-8") as f:
        return json.load(f)["apis"][str(API)]


def hal_registry_histogram():
    """只读解析 src/uk_hwbridge.inc 的 HAL 登记表状态分布 (不改该文件)。"""
    text = open(os.path.join(ROOT, "src", "uk_hwbridge.inc"),
                encoding="utf-8").read()
    names = re.findall(r'\{\s*"([a-z0-9-]+)",', text)
    statuses = re.findall(r"UK_HAL_(ABSENT|REGISTERED|HOST_STUB|IMPLEMENTED|"
                          r"NATIVE_DESIGN)", text)
    hist = {}
    for s in statuses:
        hist[s] = hist.get(s, 0) + 1
    return {"entries": len(names), "names": names, "status_histogram": hist}


class Android17Env:
    """API37 系统环境: boot() 走完启动链或停在显式失败形态。

    fail_at: None | 'servicemanager' | 'hwservicemanager' | 'zygote'
             | 'system_server:<service>' | 'surfaceflinger'
    hal_mode: hwsm.ABSENT | PRESENT_IDLE | SCRIPTED (HAL 桥三态)
    policy_deny: set of points the (model) SELinux policy would deny;
                 命中只记 would_deny 并放行 (只放行不拒绝)。
    """

    def __init__(self, hal_mode=hwsm.SCRIPTED, fail_at=None,
                 policy_deny=()):
        assert hal_mode in (hwsm.ABSENT, hwsm.PRESENT_IDLE, hwsm.SCRIPTED)
        self.hal_mode = hal_mode
        self.fail_at = fail_at
        self.policy_deny = set(policy_deny)
        self.trace = []            # (seq, event, detail) 启动轨迹
        self.audit = []            # SELinux 只放行审计 (would_deny 记录)
        self.result = None         # boot() 结果 dict
        self.chain = bootm.BootChain()
        self.binder = binder.BinderWorld()
        if self.policy_deny:
            self.binder.policy = lambda action, caller, obj: \
                ("binder:" + action) not in self.policy_deny
        self.hw = hwsm.HwServiceRegistry(
            mode=hal_mode,
            manifest=[(fq, inst) for fq, inst in HAL_SCRIPTED])
        self._ctx_refs = {}        # binder domain -> context manager ref
        self._pids = {}
        self.system_server_pid = None
        self.registered = []       # system_server 已注册服务 (序)
        entries, errs = propctx.parse_text(TYPED_CONTEXTS)
        assert not errs, errs
        self.prop_entries = entries
        real = os.path.join(ROOT, "policies", "property_contexts")
        if os.path.exists(real):
            rentries, rerrs = propctx.parse_text(
                open(real, encoding="utf-8").read())
            self.real_prop_entries = rentries if not rerrs else []
        else:
            self.real_prop_entries = []

    # ---- 内部: 轨迹 / 只放行审计 ----
    def _log(self, event, detail=""):
        self.trace.append((len(self.trace), event, detail))

    def _selinux(self, point, detail=""):
        """策略判定点: 本应拒绝只记 would_deny, 恒放行。返回 True。"""
        would = point in self.policy_deny
        self.audit.append({"point": point, "detail": detail,
                           "allow_only": 1,
                           "policy_would_deny": 1 if would else 0,
                           "granted": 1})
        return True

    # ---- property 服务 (类型校验 + 只放行 + 结构性失败保留) ----
    def set_property(self, name, value, caller="init"):
        entry = propctx.lookup(self.prop_entries, name)
        ok, why = propctx.check_value(entry, value)
        if not ok:
            return ("TypeMismatch", why)     # 结构性: 类型强制, 非策略决策
        self._selinux("property_service:set", name)
        return self.chain.props.set(name, value, caller=caller)

    def get_property(self, name):
        self._selinux("property_service:get", name)
        return self.chain.props.get(name)

    # ---- servicemanager (只放行包装: 策略拒绝不阻断注册/查找) ----
    def add_service(self, name, binder_id, owner_pid, caller="system"):
        self._selinux("service_manager:add", name)
        return self.chain.sm.add_service(name, binder_id, owner_pid,
                                        caller=caller)

    def check_service(self, name, caller="app"):
        self._selinux("service_manager:find", name)
        return self.chain.sm.check_service(name, caller=caller)

    def get_service(self, name, caller="app"):
        self._selinux("service_manager:find", name)
        return self.chain.sm.get_service(name, caller=caller)

    # ---- binder 三域 ----
    def _setup_binder_domains(self):
        """每域一个上下文管理器进程 (handle 0 独占), 域间互不可见。"""
        owners = {"binder": ("servicemanager", 100),
                  "hwbinder": ("hwservicemanager", 101),
                  "vndbinder": ("vndservicemanager", 102)}
        for domain, (svc, pid) in owners.items():
            self.binder.add_process(pid, uid=1000, name=svc)
            ref = self.binder.create_object(
                pid, domain, "android.os.IServiceManager")
            self.binder.set_context_manager(pid, ref)
            self._ctx_refs[domain] = ref
            self._pids[svc] = pid
            self._log("binder-context-manager", "%s pid=%d" % (domain, pid))

    def binder_register(self, domain, name, owner_pid, descriptor,
                        handler=None):
        ref = self.binder.create_object(owner_pid, domain, descriptor,
                                        handler=handler)
        self.binder.register_service(self._ctx_refs[domain], name, ref)
        return ref

    def binder_lookup(self, domain, name, caller_pid):
        ctx = self.binder.get_context_object(caller_pid, domain)
        return self.binder.lookup_service(ctx, name)

    # ---- 启动链 ----
    def boot(self):
        b = self.chain
        for name, cls, _stage in INIT_SERVICES:
            b.init.define(bootm.ServiceDef(
                name, svc_class=cls,
                exec_ok=(self.fail_at != name),
                critical_max_crashes=4))
        degraded = []

        def fail(kind, detail):
            self._log("boot-failed", "%s:%s" % (kind, detail))
            self.result = {"boot_completed": False, "failure": kind,
                           "detail": detail, "degraded": degraded,
                           "registered": list(self.registered),
                           "stage": b.stage}
            return self.result

        # first-stage -> PropertyInit: build.prop 注入 (ro 先到先得)
        b.advance_stage("first-stage"); self._log("stage", "first-stage")
        b.advance_stage("PropertyInit"); self._log("stage", "PropertyInit")
        for k, v in BUILD_PROPS:
            st = self.set_property(k, v)
            assert st[0] == "Ok", (k, st)
        self._log("property-init", "%d props" % len(BUILD_PROPS))

        b.advance_stage("selinux-label"); self._log("stage", "selinux-label")
        self._selinux("selinux:load_policy", "api37 policyvers=33")

        b.advance_stage("early-init"); self._log("stage", "early-init")
        self._start_init_service("ueventd")

        # init: servicemanager/hwservicemanager/vndservicemanager (core)
        b.advance_stage("init"); self._log("stage", "init")
        for svc in ("servicemanager", "hwservicemanager",
                    "vndservicemanager"):
            rc = self._start_init_service(svc)
            if rc != "Started":
                if svc == "servicemanager":
                    b.sm.ready = False
                    return fail("servicemanager-exec-failed", rc)
                degraded.append(svc + ":" + rc)   # hw/vnd 失败 = 降级形态
                if svc == "hwservicemanager":
                    self.hw = hwsm.HwServiceRegistry(mode=hwsm.ABSENT)
        if "hwservicemanager:ExecFailed" not in degraded:
            self._setup_binder_domains()
            self._register_hal_scripted()
        else:
            # hwsm 缺席: binder/hwbinder 域仍在, HAL 面 absent 拒绝形态
            self._setup_binder_domains()

        b.advance_stage("late-init"); self._log("stage", "late-init")
        for svc in ("surfaceflinger", "audioserver", "cameraserver"):
            rc = self._start_init_service(svc)
            if rc != "Started":
                degraded.append(svc + ":" + rc)

        b.advance_stage("post-fs"); self._log("stage", "post-fs")
        b.advance_stage("post-fs-data"); self._log("stage", "post-fs-data")
        self.set_property("persist.sys.timezone", "Asia/Shanghai")

        # zygote-start: preload -> fork system_server -> 服务注册序
        b.advance_stage("zygote-start"); self._log("stage", "zygote-start")
        rc = self._start_init_service("zygote")
        if rc != "Started":
            return fail("zygote-exec-failed", rc)
        self.system_server_pid = b.zygote.fork_system_server()
        self._log("system_server-forked", "pid=%d" % self.system_server_pid)
        self.binder.add_process(self.system_server_pid, uid=1000,
                                name="system_server")
        for svc in SYSTEM_SERVER_SERVICES:
            if self.fail_at == "system_server:" + svc:
                return fail("system_server-service-failed", svc)
            st = self.add_service(svc, svc + "-binder",
                                  self.system_server_pid)
            if st != "Ok":
                return fail("system_server-register-failed",
                            "%s:%s" % (svc, st))
            self.binder_register(
                "binder", svc, self.system_server_pid,
                "android.app.I%s" % svc.title(),
                handler=lambda ctx, code, payload, s=svc:
                {"service": s, "code": code, "payload": payload})
            self.registered.append(svc)
            self._log("service-registered", svc)

        b.advance_stage("boot"); self._log("stage", "boot")
        b.advance_stage("boot_completed"); self._log("stage", "boot_completed")
        self.set_property("dev.bootcomplete", "1")
        self.result = {"boot_completed": True, "failure": None,
                       "degraded": degraded,
                       "registered": list(self.registered),
                       "stage": b.stage,
                       "system_server_pid": self.system_server_pid}
        return self.result

    def _start_init_service(self, name):
        rc = self.chain.init.start(name)
        self._log("init-service", "%s:%s" % (name, rc))
        if rc == "Started":
            self.chain.props.set("init.svc." + name, "running")
        return rc

    def _register_hal_scripted(self):
        if self.hal_mode != hwsm.SCRIPTED:
            self._log("hal", "mode=%s (no scripted HALs)" % self.hal_mode)
            return
        pid = 200
        for fq, inst in HAL_SCRIPTED:
            st, _ = self.hw.register(fq, inst, pid)
            self._log("hal-registered", "%s/%s:%s" % (fq, inst, st))
            pid += 1

    # ---- HAL 桥三态查询 ----
    def hal_get(self, fq, inst="default", client_pid=3000):
        self._selinux("hwservice_manager:find", fq)
        return self.hw.get(fq, inst, client_pid=client_pid)

    def vintf_check(self):
        """vintf 三段兼容 (模型): manifest/matrix 注入子集。"""
        entries = [hwsm.HalEntry(fq, "1", (inst,))
                   for fq, inst in HAL_SCRIPTED]
        v = hwsm.Vintf(layers={
            "device_vendor": entries, "framework_system": entries,
            "framework_matrix": entries, "device_matrix": entries},
            runtime_info={"kernel_fcm": 8})
        return v.check_compatibility()

    # ---- seccomp API37 画像判定 (计数/差分级, 全名表未入仓) ----
    def seccomp_profile(self):
        p = load_api37_profile()
        pin = load_api37_pin()
        return {"api": API, "tag": TAG,
                "kernel_branch": pin["kernel_branch"],
                "seccomp": p["seccomp"],
                "pin_seccomp_entry_lines":
                    pin["files"]["seccomp_app"]["metrics"]["entry_lines"],
                "pin_binder_br":
                    len(pin["files"]["kernel_binder_h"]["metrics"]
                        ["br_codes"]),
                "pin_binder_bc":
                    len(pin["files"]["kernel_binder_h"]["metrics"]
                        ["bc_codes"]),
                "sepolicy": p["sepolicy"], "policyvers": p["policyvers"]}

    def seccomp_decide(self, syscall_name, profile="app"):
        """block_common -> SIGSYS; API37 差分引入 -> Allow; 其余 Uncovered
        (允许集全名表未入仓, 不默认放行冒充画像)。"""
        s = load_api37_profile()["seccomp"]
        if syscall_name in s["block_common"]:
            return "SIGSYS"
        if syscall_name in s["diff_add_vs_prev"]:
            return "Allow"
        return "Uncovered"

    # ---- 终端真路径规格 (执行由测试实测, 本模型不自称已跑) ----
    @staticmethod
    def terminal_command(binary, rootfs, tty_input):
        return [binary, "--api", str(API), "--terminal",
                "--rootfs", rootfs, "--tty-input", tty_input,
                "--hw-chan", "interp", "--uid", "0", "--gid", "0"]

    # ---- 逐项状态: 真路径 / 模型 / 缺口 ----
    def component_status(self):
        return [
            {"component": "boot-chain init->zygote->system_server",
             "kind": "model",
             "note": "boot_chain_model 阶段机 + 关键服务子集注册序; "
                     "非真 init/zygote 进程, 真机未验证"},
            {"component": "binder 三域隔离",
             "kind": "model",
             "note": "binder_model 三域 handle0/注册表隔离; 无 /dev/binder, "
                     "guest 运行时 binder 面为缺口"},
            {"component": "property 服务",
             "kind": "model",
             "note": "模型 trie + property_contexts 类型校验; "
                     "guest getprop/setprop 真路径未接 (缺口)"},
            {"component": "SELinux 只放行不拒绝",
             "kind": "runtime+model",
             "note": "模型审计 would_deny 恒放行; 运行时 verbose avc "
                     "allow_only=1 由测试探针实测"},
            {"component": "seccomp API37 画像",
             "kind": "runtime+model",
             "note": "profiles.json 计数/差分 + 钉版条目; 运行时 app "
                     "SIGSYS 探针实测; 允许集全名表未入仓 (缺口)"},
            {"component": "HAL 桥三态 + vintf",
             "kind": "model",
             "note": "hwsm Absent/PresentIdle/Scripted + vintf 三段; "
                     "无真 HAL 进程, XML 实物未下载"},
            {"component": "终端 guest shell",
             "kind": "runtime",
             "note": "build/ukernel --terminal --api 37 进 guest uksh "
                     "(PTY), 测试实测; 非 Android console/adbd"},
            {"component": "完整复刻真机 Android 17",
             "kind": "gap",
             "note": "不宣称: 无真机证据, 服务/HAL/属性均为关键子集"},
        ]


if __name__ == "__main__":
    env = Android17Env()
    res = env.boot()
    print(json.dumps(res, ensure_ascii=False, indent=1))
    print("trace events=%d audit=%d would_deny=%d" % (
        len(env.trace), len(env.audit),
        sum(a["policy_would_deny"] for a in env.audit)))
    for c in env.component_status():
        print("%-12s %s" % (c["kind"], c["component"]))
