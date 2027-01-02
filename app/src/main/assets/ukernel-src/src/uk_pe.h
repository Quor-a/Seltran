/* uk_pe.h — Windows PE/COFF 加载器 phase1 (WINDOWS-PE-LOADER-phase1)。
 *
 * 岡田原话 (2026-12-30): “下一步扩展可运行windows，仍然是解释器，
 * 内核方面优先开发”。本面 clean-room 按公开 PE/COFF 规范自研:
 * PE32+/PE32 解析校验、节映射、基址重定位、导入表 (kernel32 子集
 * 桩)、TLS 模板/回调、Win64 入口约定与 TEB/PEB 最小面, 产物是
 * 合成静态 x86-64 ELF, 接现有 uk_x86 翻译+双通道执行面 (解释模拟
 * 通道同源), 不另造第二套 x86 执行器。
 *
 * 边界 (响亮拒绝不冒充): PE32 (ia32) 只解析校验、执行子集外;
 * DLL、序号导入、未知 DLL/函数、W+X 节、未知重定位类型全部
 * 显式拒绝。延迟导入加载时解析填 IAT (首调用懒解析未做),
 * 导出表解析供 GetProcAddress 自有模块面 (转发导出不解析)。
 * 导入桩只覆盖目录内函数, 其余 Windows API (Win32 全面/
 * NT 内核面) 属后续 phase。
 */
#ifndef UK_PE_H
#define UK_PE_H
#include <stdint.h>
#include <stddef.h>

/* 判 MZ 魔数 (PE 候选)。 */
int uk_pe_is_pe(const void *buf, size_t n);

/* PE -> 合成静态 x86-64 ELF。成功 0, *elf_out 为 malloc 缓冲
 * (调用方 free), info 写加载摘要; 失败非 0, err 写显式拒绝原因。 */
int uk_pe_to_elf(const void *buf, size_t n,
                 uint8_t **elf_out, size_t *elf_n,
                 char *info, size_t infocap,
                 char *err, size_t errcap);

/* NT 入口 phase5: x86-64 面 launch 接线 (与 ARM64 面 phase3 同
 * 口径)。set_launch 登记 Windows 命令行 (上限 127, cmdlineA 格
 * 0x100/cmdlineW 格 0x80 宽字, 超限响亮 -1 不截断) 并校验
 * guest cwd 形 (C:\a\b / \a / a/b / . ; 异盘/.. 分量/控制字符
 * 拒绝), rel_out 回相对 C:\ 子路径 (正斜杠形, 空=根) 供入口
 * 设 guest cwd。add_env 登记 --env (name<64 value<128 上限 16,
 * 覆盖缺省同名大小写不敏感, 不透传宿主 env); 环境块/environ
 * 数组与 GetEnvironmentVariable 同源。未登记时缺省
 * ukernel-pe.exe + NT 缺省环境不变。 */
int uk_pe_set_launch(const char *cmdline, const char *cwd,
                     char *rel_out, size_t rel_cap);
int uk_pe_add_env(const char *name, const char *value);

#endif /* UK_PE_H */
