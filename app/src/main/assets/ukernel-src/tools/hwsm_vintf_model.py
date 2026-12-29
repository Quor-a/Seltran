#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hwsm_vintf_model.py — batch-80 hwservicemanager/vintf 落地规格模型。

规格模型 (非真机证据): 锚点 AOSP android-15.0.0_r1 hwsm-ServiceManager.cpp /
vintf-*.cpp / hidl-ServiceManagement.cpp (src-L2); 启动入口/AccessControl/
IServiceManager 生成代码/XML 实物未下载 = src-L3, 不冒充。
三域不混: AIDL servicemanager / hwservicemanager(HIDL) / passthrough 分开。
SELinux 策略决策只放行不拒绝 (岡田原话): 访问判定记录 would_deny 并放行,
不私设旁路拒绝; 注册表结构性错误 (重复注册等) 仍显式失败, 不静默成功。
"""
from dataclasses import dataclass, field

ABSENT, PRESENT_IDLE, SCRIPTED = "Absent", "PresentIdle", "Scripted"


@dataclass
class HwService:
    fq_name: str
    instance: str
    pid: int
    interfaces: tuple = ()          # 同服务多接口 cast, 客户端计数合并
    alive: bool = True
    client_count: int = 0
    generation: int = 1


class HwServiceRegistry:
    """单一事实源: fqName x instance -> 服务/监听者/passthrough pid 集。"""

    def __init__(self, mode=PRESENT_IDLE, manifest=()):
        assert mode in (ABSENT, PRESENT_IDLE, SCRIPTED)
        self.mode = mode
        self.services = {}          # (fq, inst) -> HwService
        self.listeners = []         # (fq, cookie, callback, kind) kind=package/service
        self.passthrough_clients = {}   # (fq, inst) -> set(pid)
        self.manifest = set(manifest)   # (fq, inst) vintf 声明, 与注册表可不一致
        self.audit = []             # 只放行审计: would_deny 记录
        self.warnings = []
        self._gen = 0

    # ---- SELinux 只放行判定点 (记录 would-deny, 恒放行) ----
    def _access(self, pid, fq, inst, policy_allow=True):
        self.audit.append({"pid": pid, "fq": fq, "instance": inst,
                           "allow_only": 1,
                           "policy_would_deny": 0 if policy_allow else 1,
                           "granted": 1})
        return True

    def _absent(self):
        return self.mode == ABSENT

    # ---- 注册 / 查询 / 监听 (batch-80 §2) ----
    def register(self, fq, inst, pid, interfaces=(), policy_allow=True):
        """重复注册显式失败不静默覆盖; 成功触发监听者 preexisting=False。"""
        if self._absent():
            return ("Denied", "hwservicemanager-absent")
        self._access(pid, fq, inst, policy_allow)
        key = (fq, inst)
        if key in self.services and self.services[key].alive:
            return ("Error", "duplicate-registration")
        self._gen += 1
        svc = HwService(fq, inst, pid, tuple(interfaces) or (fq,),
                        generation=self._gen)
        self.services[key] = svc
        for lfq, _cookie, cb, _kind in list(self.listeners):
            if lfq == fq:
                cb(fq, inst, False)
        return ("Ok", svc)

    def add_listener(self, fq, cookie, callback, kind="service"):
        """后登记监听者收到存量服务 preexisting=True 投递 (与新注册分开)。"""
        if self._absent():
            return ("Denied", "hwservicemanager-absent")
        self.listeners.append((fq, cookie, callback, kind))
        for (sfq, inst), svc in sorted(self.services.items()):
            if sfq == fq and svc.alive:
                callback(sfq, inst, True)
        return ("Ok", None)

    def get(self, fq, inst, client_pid=None, interface=None,
            policy_allow=True):
        """不存在返回空 (None), 不抛错、不回退 AIDL 注册表。"""
        if self._absent():
            return None
        self._access(client_pid, fq, inst, policy_allow)
        svc = self.services.get((fq, inst))
        if svc is None or not svc.alive:
            return None
        if client_pid is not None:
            # 同服务多接口 cast 命中: 客户端计数按服务合并, 不按接口重复计
            svc.client_count += 1
        return svc

    def list_manifest_by_interface(self, fq):
        """来自 manifest 而非注册表 (§2.3): 声明未注册也列出。"""
        return sorted(inst for (mfq, inst) in self.manifest if mfq == fq)

    def list_registered(self, fq):
        return sorted(inst for (sfq, inst), s in self.services.items()
                      if sfq == fq and s.alive)

    def manifest_registry_gaps(self):
        """两格不一致形态作差分分母, 不强制一致 (§4.4)。"""
        reg = {(fq, i) for (fq, i), s in self.services.items() if s.alive}
        return {"declared_not_registered": sorted(self.manifest - reg),
                "registered_not_declared": sorted(reg - self.manifest)}

    # ---- 死亡 / 重注册世代 ----
    def service_died(self, fq, inst):
        """死亡恰一次: 移除+通知监听者; 重复死亡通知无副作用。"""
        svc = self.services.get((fq, inst))
        if svc is None or not svc.alive:
            return False
        svc.alive = False
        del self.services[(fq, inst)]
        self.passthrough_clients.pop((fq, inst), None)
        for lfq, _c, cb, _k in list(self.listeners):
            if lfq == fq:
                cb(fq, inst, None)   # None = 死亡投递, 与注册两路分开
        return True

    def listener_died(self, cookie):
        before = len(self.listeners)
        self.listeners = [x for x in self.listeners if x[1] != cookie]
        return len(self.listeners) != before

    # ---- passthrough (§2.5): 空 instance 只警告不拒绝 ----
    def register_passthrough_client(self, fq, inst, pid):
        if self._absent():
            return ("Denied", "hwservicemanager-absent")
        if not inst:
            self.warnings.append("passthrough empty instance name")
        self.passthrough_clients.setdefault((fq, inst), set()).add(pid)
        return ("Ok", None)

    def passthrough_client_died(self, pid):
        for key in list(self.passthrough_clients):
            self.passthrough_clients[key].discard(pid)
            if not self.passthrough_clients[key]:
                del self.passthrough_clients[key]


# ---------------- vintf (§4) ----------------
@dataclass
class HalEntry:
    fq: str
    version: str
    instances: tuple = ("default",)
    optional: bool = False


class Vintf:
    """分层来源 + 合并 + 三段兼容判定。层缺失 != 层为空; legacy 只在主层
    缺失时回退, 不叠加双计; required 不得静默降 optional。"""

    LAYERS = ("device_vendor", "device_odm", "device_fragment",
              "device_legacy", "framework_system", "framework_product",
              "framework_legacy", "framework_matrix", "device_matrix")

    def __init__(self, layers=None, runtime_info=None):
        self.layers = layers or {}      # name -> list[HalEntry] | None(缺失)
        self.runtime_info = runtime_info  # dict(kernel_fcm=..) | None

    def _merged(self, names, legacy):
        out, seen = {}, {}
        present = [n for n in names if self.layers.get(n) is not None]
        use = present if present else ([legacy] if self.layers.get(legacy)
                                       is not None else [])
        for name in use:
            for e in self.layers[name]:
                key = (e.fq, e.version)
                if key in seen and seen[key].instances != e.instances:
                    raise ValueError("fragment conflict: %s %s" % key)
                if key in seen and seen[key].optional != e.optional:
                    # optional 降级只许指定路径: 合并冲突显式报错
                    raise ValueError("optional downgrade conflict: %s %s" % key)
                seen[key] = e
                out[key] = e
        return out

    def device_manifest(self):
        if all(self.layers.get(n) is None for n in
               ("device_vendor", "device_odm", "device_fragment",
                "device_legacy")):
            return None
        return self._merged(("device_vendor", "device_odm",
                             "device_fragment"), "device_legacy")

    def framework_manifest(self):
        if all(self.layers.get(n) is None for n in
               ("framework_system", "framework_product",
                "framework_legacy")):
            return None
        return self._merged(("framework_system", "framework_product"),
                            "framework_legacy")

    def _matrix(self, name):
        if self.layers.get(name) is None:
            return None
        return self._merged((name,), name)

    @staticmethod
    def _compatible(manifest, matrix):
        """逐 matrixHal 匹配; optional 缺失容忍, required 缺失不兼容。"""
        for (fq, ver), need in matrix.items():
            got = manifest.get((fq, ver))
            if got is None:
                if need.optional:
                    continue
                return False
            if not set(need.instances) <= set(got.instances):
                return False
        return True

    def check_compatibility(self):
        """三段: device×fw-matrix / framework×device-matrix / runtime×fw-matrix。
        任一对象 null 直接不兼容, 不跳过缺失段宣称兼容 (§4.3)。"""
        dm, fm = self.device_manifest(), self.framework_manifest()
        fmx, dmx = self._matrix("framework_matrix"), self._matrix("device_matrix")
        if dm is None or fm is None or fmx is None or dmx is None \
                or self.runtime_info is None:
            return False
        if not self._compatible(dm, fmx):
            return False
        if not self._compatible(fm, dmx):
            return False
        # runtime info: kernel FCM 标志与 framework matrix 要求比对;
        # 无 GKI 不报错 (§4.5), FCM 低于 matrix 要求才不兼容
        need_fcm = max([int(e.version) for (fq, _v), e in fmx.items()
                        if fq == "kernel.fcm"] or [0])
        return int(self.runtime_info.get("kernel_fcm", 0)) >= need_fcm


ORACLE_GAPS = [
    "hwsm 启动入口 main 路径未核 (batch-80 §0 404), src-L3",
    "AccessControl.cpp / IServiceManager 生成代码 / manifest-matrix XML 实物未下载, src-L3",
    "重注册世代旧监听者投递、未就绪窗口形态待逐档差分, src-L3",
    "真机 hwservicemanager 轨迹无, 模型只对规格文本自洽",
]
