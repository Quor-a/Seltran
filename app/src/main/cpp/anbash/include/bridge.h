/* Anbash → SeltranShell 引擎桥（进程间 IPC，让两套 shell 不分彼此）。
 * 纯 C11 + POSIX socket；不链接任何第三方库。
 *
 * 协议与 App 侧 SeltranEngineBridge.kt 严格对应（大端）：
 *   请求 [int32 tokenLen][token][int32 cmdLen][cmd]
 *   响应 [int32 exitCode][int32 outLen][out]  (v2: 真实退出码透传, 如 ukernel 42)
 */
#ifndef ANBASH_BRIDGE_H
#define ANBASH_BRIDGE_H

/*
 * 把一条命令行发给引擎桥执行，输出直接写到 fd（通常是 stdout，这样能被
 * 管道/命令替换捕获）。返回进程退出状态（0 成功，非 0 失败）。
 *
 * 环境变量 SELTRAN_ENGINE_PORT / SELTRAN_ENGINE_TOKEN 缺失时返回 -1，
 * 表示「桥不可用」，调用方据此决定是否回退到本地行为。
 */
int bridge_exec(const char *command_line, int out_fd);

/* 桥是否已配置（两个环境变量都在且合法）。 */
int bridge_configured(void);

#endif
