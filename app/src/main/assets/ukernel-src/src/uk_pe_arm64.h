/* uk_pe_arm64.h — Windows NT ARM64 PE/COFF 加载器 phase1
 * (WINDOWS-NT-PE-LOADER-phase1)。
 *
 * 背景 (岡田 2027-01-01 真机实测): Seltran 1.0.4 无 NT 命令、
 * 无 PE 入口、--distro nt/windows 被拒; 既有 Windows 线为模型层
 * + x86-64 PE 加载器 (uk_pe.c phase1-9, AMD64 PE 转合成 ELF 走
 * 翻译器), ARM64 PE (machine=0xAA64) 此前被 uk_pe.c 响亮拒绝。
 * 本面 clean-room 按公开 PE/COFF 规范自研 ARM64 PE 真执行加载:
 * DOS/PE 头校验、节表映射 guest VA (重定基低址平坦镜像, 同
 * uk_macho 口径)、基址重定位 (DIR64/HIGHLOW)、导入表解析
 * (DLL/函数名登记, IAT 填桩 VA)、最小 PEB 面; 执行走既有
 * AArch64 解释器 + trap 分发 Win32 子集桩 (kernel32 已知函数
 * 真服务, 未知函数桩响亮停机登记不静默成功)。x86-64 PE 仍走
 * uk_pe.c + 翻译器接口, 本面不另造第二套 x86 执行器。
 *
 * 边界 (响亮拒绝不冒充): DLL 镜像、TLS 回调、延迟导入、
 * W+X 节、未知重定位类型、证书/签名校验、真 DLL 加载、
 * Win32 全面/NT 内核面 (对象/注册表/ALPC) 均未做, 显式拒绝
 * 或登记。真机未验证不宣称 Windows 程序普遍可跑。
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef UK_PE_ARM64_H
#define UK_PE_ARM64_H
#include <stdint.h>
#include <stddef.h>
#include "uk_arm64.h"

#define UK_PE_ARM64_MAX_DLL 16
#define UK_PE_ARM64_MAX_STUB 256
#define UK_PE_ARM64_BASE 0x10000u   /* guest 重定基址 */

typedef struct {
    uint16_t machine;            /* 0xAA64 */
    uint16_t characteristics;
    uint64_t image_base;         /* PE 声明基址 */
    uint32_t entry_rva;
    uint32_t size_of_image;
    int nsec;
    int ndll;
    char dll[UK_PE_ARM64_MAX_DLL][64];
    uint32_t entry;              /* guest 入口 VA */
    uint32_t stub_base;          /* 导入桩页 guest VA */
    uint32_t peb_va;             /* 最小 PEB guest VA (桩页尾) */
    int nstub;
    char stub_dll[UK_PE_ARM64_MAX_STUB][64];
    char stub_name[UK_PE_ARM64_MAX_STUB][96];
    int stub_known[UK_PE_ARM64_MAX_STUB]; /* 1=Win32 子集真服务 */
    uint32_t nreloc, nimport;
    uint32_t ndelay_import;      /* phase2 延迟导入加载时解析计数 */
    uint32_t ntls_callback;      /* phase3 TLS 回调真调用计数 */
    uint32_t tls_va;             /* phase3 TLS 模板块 guest VA */
    uint32_t teb_va;             /* phase3 最小 TEB guest VA */
    char summary[512];
} uk_pe_arm64_info;

/* 判 MZ+PE 签名且 machine=ARM64 (0xAA64)。 */
int uk_pe_is_arm64_pe(const void *buf, size_t n);

/* 解析+映射 ARM64 PE 到平坦 guest 镜像 (img->data 调用方
 * uk_arm64_image_free)。成功 0; 失败非 0, img->err 显式拒绝。 */
int uk_pe_arm64_load(const void *buf, size_t n,
                     uk_arm64_image *img, uk_pe_arm64_info *info);

/* Win32 子集桩分发上下文 (trap opaque 固定, 进程级登记,
 * 单 guest 串行口径同 uk_macho)。 */
typedef struct {
    uint8_t *mem;
    uint32_t memsz;
    const uk_pe_arm64_info *info;
    uint32_t last_error;
    uint32_t heap_cur;           /* VirtualAlloc/HeapAlloc bump 游标 */
    uint32_t heap_base;
    uint64_t stub_calls, unknown_calls;
    char last_unknown[160];
} uk_pe_arm64_ctx;

/* NT Object phase8: 设 guest rootfs 后 CreateFileA/W 与
 * DeleteFileA/W 经 Object 命名空间校验 + Native NtCreateFile
 * 服务 (uk_pe_nt_bridge.c); NULL 清除回宿主 cwd 旧面。 */
int uk_pe_arm64_set_nt_rootfs(const char *rootfs);

/* NT 入口 phase3 参数/环境/工作目录面: 入口在 load 前登记
 * Windows 命令行 (argv0 + -- 后 guest 参数引号形)、映像路径
 * (guest 形 C:\name, 不泄宿主路径) 与 guest 工作目录
 * (C:\sub / \sub / sub 形, .. 逃逸响亮拒绝); NULL 回缺省
 * (ukernel-pe.exe / C:\)。--env NAME=VALUE 逐条登记 (上限
 * 16, value 上限 511 phase9, 覆盖缺省同名), 环境块与
 * GetEnvironmentVariable 同源;
 * 不透传宿主 env。成功 0, 非法/超限 -1。 */
int uk_pe_arm64_set_launch(const char *cmdline, const char *image_path,
                           const char *cwd);
int uk_pe_arm64_add_env(const char *name, const char *value);
void uk_pe_arm64_arm(uk_pe_arm64_ctx *ctx);
int32_t uk_pe_arm64_trap(void *opaque, uint64_t *x, uint64_t pc,
                         uint32_t *nzcv, int *halt, int *exitcode);

#endif /* UK_PE_ARM64_H */
