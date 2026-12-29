# upstream/ —— AOSP 上游策略定义快照

> 另两个独立主题：[POLICYDB.md](POLICYDB.md) 是 libsepol kernel binary policy 的
> 二进制格式依据、字段顺序与本工程探测/导入工具的诚实边界；
> [A64.md](A64.md) 是 AArch64 ARMv8.1 原子类指令的官方编码位图与 LLVM MC 黄金值对照。

外网出口受限，无法 `repo sync` `platform/system/sepolicy` 全量仓库。本目录把**通过官方页面检索到的**
AOSP 策略定义整理成机器可解析的片段快照，用于：

1. 让策略编译器 `tools/ukp_pack.py` 用真实的 class/权限名定义，**校验** `policies/android_base.cil`，
   而不是依赖硬编码表；
2. 让版本画像按各代真实 class 演进注入策略；
3. 保留来源追溯，避免把「工程近似」误当成「上游原文」。

## 文件

| 文件 | 说明 |
|---|---|
| `access_vectors.snapshot` | 按官方 `access_vectors` 语法整理的 `common` / `class` / `inherits` 定义（片段） |
| `security_classes.snapshot` | 官方 `private/security_classes` 的 class 名单与 `userspace` 标记（片段） |
| `access_vectors.json` | 由 `tools/extract_av.py` 从上述快照生成：展开继承后的 class → 有序权限表 |

## 来源（检索日期 2026-12-18）

- `platform/system/sepolicy/private/access_vectors`（Android Code Search 与 gitiles 页面）：
  `common file/socket/ipc/cap/cap2`、`class file/dir/anon_inode/fd/process/process2/security/system/...`
  的完整权限列表。
- `platform/system/sepolicy/private/security_classes`（gitiles 页面）：class 名单与
  `# userspace` 标记。
- 提交 *"Remove keystore from microdroid sepolicy"* 的 diff：`keystore_key`、`keystore2`、
  `keystore2_key` 的权限集原文。
- 提交 *"Remove vndservice_manager object classes"* 的 diff：`class vndservice_manager { add find list }`
  被删除，且说明 `hwservice_manager` 目前映射到现有 servicemanager 权限。
- 提交 *"Define smc_socket security class"* 的 diff：`class property_service { set }` 原文
  —— **AOSP 的 property_service 只有 `set` 一个权限**，读属性走 `file` 类权限。
- 提交 *"Add some new classes and access vectors"* 的 diff：`class io_uring { override_creds sqpoll cmd }`。
- Linux 内核补丁 *"[PATCH] memfd,selinux: call security_inode_init_security_anon"*
  (Thiébaud Weksteen, 2025-08-26)：`secclass_map` 中
  `{ "memfd_file", { COMMON_FILE_PERMS, "execute_no_trans", "entrypoint" } }`、
  新增 policy capability `memfd_class`、`POLICYDB_CAP_MEMFD_CLASS`。
- AOSP 文档《添加系统属性》《实现 SELinux》《使用 Binder IPC》与
  `app.te` / `surfaceflinger.te` / `service_manager.c`：TE 规则形态与上下文描述文件语义。

## 诚实边界

- **不是全量仓库**：只覆盖本工程用到的 class；`security_classes.snapshot` 是名单片段，
  不含 AOSP 全部历史/设备专属 class。
- 快照中带 `# inferred` 的定义（`binder`、`service_manager`、`hwservice_manager`、`vndbinder`）
  由 AOSP TE 规则与内核 `secclass_map` **推定**，未直接抄录 `access_vectors` 原文；
  `extract_av.py` 对其做软校验（警告不报错）。
- **`vndbinder` 不是 SELinux object class**：AOSP `security_classes` 无此项，它是 binder
  设备/驱动上下文名。本工程早期版本画像误将其当作 class，本轮依据上游快照从
  `profiles.json` 的 12 代 `classes` 中移除；`security_classes.snapshot` 刻意不收录它，
  使 `--check` 能再次抓到同类回归。
- `memfd_file` 是内核 `secclass_map` 新增类（受 `memfd_class` policycap 保护），
  不属于 `security_classes` 里的 userspace 类；快照中单独标注。
- 真机上 Android 17 设备可能仍使用 `android16-6.12` KMI（例如 Pixel 11 的 6.12 内核），
  「`android17-6.18`」是 GKI 分支代际而非每台设备的 `uname -r`。

## 用法

```sh
python3 tools/extract_av.py                       # 重新生成 access_vectors.json
python3 tools/extract_av.py --check               # 校验 CIL 的 class/权限名是否合规
python3 tools/ukp_pack.py --all policies/android_base.cil -o build/policies
```
