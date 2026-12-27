# Android 8 ~ 17：内核 / GKI / SELinux 策略版本矩阵

数据来源（AOSP 官方文档，检索于 2026-12-18）：

- 《Android 通用内核》《内核分支及其构建系统》《开发 Android 内核》——启动内核/功能内核与 common-androidXX-Y.YY 分支
- 《GKI release builds》《Generic Kernel Image (GKI) release process》——GKI 分支清单（含 android17-6.18）与 16KB 页支持
- 《产品代号、标记和版本号》——API 级别（Android 17 = API 37，26Q2）
- 《政策兼容性》《构建 SELinux 政策》《实现 SELinux》——PLATFORM_SEPOLICY_VERSION 为 `<SDK>.0`、Treble 拆分策略、compat 映射
- libsepol `policydb.h` 版本常量——二进制策略格式上限 33（COMP_FTRANS）
- 《Android 17、QPR1、QPR2 版本说明》——API 37、ION 移除、eBPF 内核遥测
- `platform/system/sepolicy/private/access_vectors`、`security_classes`——class 与权限名
- `private/app.te`、`private/surfaceflinger.te`、`private/hal_telephony.te`——TE 规则形态
- AOSP 提交 "Stop granting permissions on keystore_key class"——Android 12 起 keystore_key → keystore2_key

## 版本表

| API / 版本 | 内核分支 | GKI / sepolicy / policyvers |
|---|---|---|
| 26 · 8.0 Oreo | common-android-4.4 / 4.9（3.18/4.4/4.9） | 无 GKI · 26.0 · 30 |
| 27 · 8.1 Oreo MR1 | common-android-4.4 / 4.9 | 无 GKI · 27.0 · 30 |
| 28 · 9 Pie | common-android-4.9 / 4.14（4.4/4.9/4.14） | 无 GKI · 28.0 · 30 |
| 29 · 10 Q | common-android-4.14 / 4.19（4.9/4.14/4.19） | 无 GKI · 29.0 · 31 |
| 30 · 11 R | common-android11-5.4（4.14/4.19/5.4） | GKI 1.0 · 30.0 · 31 |
| 31 · 12 S | common-android12-5.4 / 5.10 | GKI · 31.0 · 32 |
| 32 · 12L | common-android12-5.10 | GKI · 32.0 · 32 |
| 33 · 13 T | common-android13-5.10 / 5.15 | GKI 2.0 · 33.0 · 32 |
| 34 · 14 U | common-android14-5.15 / 6.1 | GKI · 34.0 · 33 |
| 35 · 15 V | common-android15-6.6（启动 android15-6.6，功能 android14-6.1） | GKI · 35.0 · 33 |
| 36 · 16 | common-android16-6.12 | GKI · 36.0 · 33 |
| 37 · 17 | common-android17-6.18 | GKI · 37.0 · 33 |

注：Android 15 的启动内核为 android15-6.6、功能内核含 android14-6.1；Android 14 启动内核 android14-6.1、
功能内核 android14-5.15；Android 13 启动内核 android13-5.15、功能内核 android13-5.10。
Android 12 起进入 GKI 时代，内核必须 ≤ `/sys/fs/selinux/policyvers` 支持范围（checkpolicy -V，当前上限 33）。

## 策略演进要点

- **8.0（26.0）**：SELinux 与 Treble 配合，平台/供应商策略拆分（plat / nonplat CIL），引入
  `hwservice_manager`、`vndbinder` 等类与 `26.0` 起的 compat 映射文件。
- **9~10（28.0~29.0）**：compat 映射链逐级增加（26.0 → 27.0 → 28.0 …），属性版本化（type_foo_vN）。
- **11（30.0）**：GKI 1.0 / KMI freeze；策略版本 `PLATFORM_SEPOLICY_VERSION` 继续按 SDK 递增。
- **12（31.0/32.0）**：Keystore 2.0 引入 `keystore2_key` 类与命名空间标签。
- **13（33.0）**：新增 `33.0` board compat map / ignore.cil / 映射链，启用 treble_sepolicy_tests_33.0。
- **15~16（35.0/36.0）**：16KB 页 GKI 从 android15-6.6（2026-01）、android16-6.12（2026-03）开始提供。
- **17（37.0）**：`android17-6.18` 支持 16KB GKI（2026-06 起）；memfd_class 策略功能启用后
  `tmpfs_domain()` 迁移到 `memfd_file` 类；ION 弃用；引入 eBPF 内核遥测（GKI 6.1+）。

## class / 权限名的官方依据

`policies/android_base.cil` 的 class 名与权限名尽量对齐 AOSP `access_vectors` / `security_classes`：

- `common file`：`ioctl read write create getattr setattr lock relabelfrom relabelto append map unlink link rename execute … open execmod`；
  `class dir inherits file` 追加 `add_name remove_name reparent search rmdir`；`class file inherits file` 追加 `execute_no_trans entrypoint`；`class fd { use }`。
- `class process`：`fork transition sigchld sigkill … ptrace setcurrent dyntransition getpgid setpgid` 等。
- userspace 类（由 userspace object manager 强制，见 `security_classes`）：`property_service`、
  `service_manager`、`keystore_key`、`keystore2`、`keystore2_key`、`hwservice_manager`。
- `keystore2_key` 权限（AOSP microdroid access_vectors diff）：
  `convert_storage_key_to_ephemeral delete gen_unique_id get_info grant manage_blob rebind req_forced_op update use use_dev_id`。
- 上下文描述文件（《实现 SELinux》）：`property_contexts`、`service_contexts`、`keystore2_key_contexts`
  分别决定属性、binder 服务、keystore2 命名空间的标签；本工程用 `(context ...)` + `(filecon ...)` 等价表达。
- 常见 TE 形态：`allow surfaceflinger system_prop:property_service set`、
  `allow atfwd atfwd_service:service_manager find`、`binder_call(a, b)`、
  `neverallow appdomain system_data_file:dir_file_class_set { create write … }`。

版本差异在策略里是真实生效的：`keystore_key` 类只出现在 API 26~30 画像，API 31 起换为
`keystore2_key`；`memfd_file` 只出现在 API 37（memfd_class 策略功能启用后，`tmpfs_domain()`
迁移到 `memfd_file`）。`tools/ukp_diff.py --matrix policies/` 可直接打印这条演进线。

## 安卓专属 AVC 钩子（本轮新增）

| 私有 syscall | AVC 检查 | API 26 | API 37 |
|---|---|---|---|
| 1042 SET_PROP | `property_service:set` | 拒绝 | 拒绝（permissive 下放行并审计） |
| 1041 BINDER_TRANSACTION | `binder:call/transfer` + `fd:use` | 放行 | 放行 |
| 1045 HWSERVICE_FIND | `hwservice_manager:find` | 放行 | 放行 |
| 1043 KEYSTORE2_USE | `keystore2_key:use`（条件布尔） | `-ENOSYS` | 布尔关拒绝 / 开放行 |
| 1044 MEMFD_CREATE | `memfd_file:create/map`（条件布尔） | `-ENOSYS` | 布尔关拒绝 / 开放行 |

## 依据上游定义做的修正（本轮）

把 `upstream/access_vectors.snapshot` 接入 `ukp_pack.py` 的编译期校验后，纠正了此前凭直觉写的近似：

| 项 | 修正前 | AOSP 官方 | 影响 |
|---|---|---|---|
| `property_service` | `set get` | `{ set }` | 读属性改走 `file:read/getattr` |
| `vndbinder` | 当作 object class | 不是 SELinux class | 从 12 代 `classes` 画像移除 |
| `memfd_file` | `create read write getattr map` | `COMMON_FILE_PERMS + execute_no_trans + entrypoint`（27 项） | 权限池按官方定义裁剪 |
| `keystore2_key` | 含 `get_state` | 无 `get_state`，有 `get_info` | 版本规则改用 `get_info` |

`memfd_file` 来自内核补丁 *"[PATCH] memfd,selinux: call security_inode_init_security_anon"*
（Thiébaud Weksteen, 2025-08-26）：`secclass_map` 新增
`{ "memfd_file", { COMMON_FILE_PERMS, "execute_no_trans", "entrypoint" } }`，
由新 policy capability `memfd_class` 保护；真机报告显示 Android 17 / kernel 6.12 的设备
（Pixel 11）已启用 `memfd_class`，因此「android17-6.18」是 GKI 分支代际而非每台设备的
`uname -r`。

## 在本工程中的落地

`profiles.json` 把上表编码成运行时画像，`tools/gen_profiles.py` 生成 C 头文件，
`tools/ukp_pack.py --api N` 按该代的 class 集/type 集/policyvers/特性注入策略，
`ukernel --api N` 时用私有 syscall 1024~1039 查询（`GETAPI` / `POLICYVERS` / `GETKVER` /
`GETSEPOL` / `CLASSID` / `FEATURE`）。例如 `memfd_file` 类只在 API 37 画像里出现：

```
$ ukernel --api 26 examples/cross_version.ukl
api=26 policyvers=30 kernel=3.18 / 4.4 / 4.9 sepolicy=26.0
 memfd_file_class=absent
 16kb_gki=0
$ ukernel --api 37 examples/cross_version.ukl
api=37 policyvers=33 kernel=6.18 sepolicy=37.0
 memfd_file_class=9
 16kb_gki=1
```

### 真机 policydb 头部与画像对照

`tools/sepolicy_probe.py` 直接按官方 `policydb_read` 的头部顺序读
`/sys/fs/selinux/policy` 或 `precompiled_sepolicy`，把读到的 `policyvers` 与上表画像对照：

```
$ python3 tools/sepolicy_probe.py --body build/sepolicy_fixture.bin
magic       : 0xf97cff8c   POLICYDB_STRING=SELinux
policyvers  : 30  (XPERMS_IOCTL)
config      : 0x0  non-MLS
policycaps  : 0,1
画像对照    : 本工程 policyvers=30 的代际 API 26, 27, 28
主体解析    : 完成
  逐段      : role_trans=0 role_allow=0 filename_trans=1 genfs=1 range=0
  ocontexts : isid=1 fs=1 port=1 netif=1 node=1 fsuse=1 node6=1 ibpkey=1
  attr_map  : 4 个 ebitmap, 路径标签 5 条, 属性成员 {'3': 2}
  class dflt: dir=(u1,r2,range0,t2) file=(u1,r2,range0,t1)
  消费      : 1018 / 1018 字节 (完整)
```

注意 `policyvers` 由编译时 libsepol 支持的最大版本决定，**不等于 Android API**；本工程画像里
30 对应 API 26~28、31 对应 API 29~30、32 对应 API 31~33、33 对应 API 34~37；
`make_sepolicy_fixture.py --all` 正好为这四个 policyvers 各生成一份夹具，逐份验证
解析器能走到 `policydb_read` 尾部并与画像代际对照。详见
`upstream/POLICYDB.md`。

### AArch64 指令路径共享同一画像

`ukernel --arm64` 执行的是标准 A64 机器码，`SVC` 前把 `x0..x8` 交给同一个 `uk_sys()`，
因此 A64 程序与 `.ukl` 程序查到的是同一份画像与同一份 UKP 策略：

```
$ ukernel --api 26 --arm64 examples/arm64_hello.s
hello from AArch64 interpreter
api=26 policyvers=30 set_prop=-13 audit: type=1400 ... tclass=property_service permissive=0
 movz+movk=2882343476
$ ukernel --api 37 --arm64 examples/arm64_hello.s
hello from AArch64 interpreter
api=37 policyvers=33 set_prop=-13 audit: type=1400 ... tclass=property_service permissive=0
 movz+movk=2882343476
```
