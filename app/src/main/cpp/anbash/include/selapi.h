/* selapi —— 设备侧索引查询接口（Anbash 内建层与宿主共用同一份索引）
 *
 * 索引由 scripts/build-seltranshell-index.py 生成，格式说明见 src/selapi.c。
 * 不依赖 python3、不 fork、不 exec：安卓运行时没有解释器可用。
 */
#ifndef ANBASH_SELAPI_H
#define ANBASH_SELAPI_H

#include <stdio.h>

/* 执行一次 selapi 子命令，输出写 out，返回进程退出码（0 成功 / 非 0 失败）。 */
int selapi_run(int argc, char **argv, FILE *out);

#endif
