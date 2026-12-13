/* rga —— 文本检索接口（Anbash 内建层）
 *
 * 语义与输出格式说明见 src/rga.c。语料范围与 App 侧 rga 有意不同，
 * 共同部分由 scripts/check-rga-parity.sh 比对命中集合。
 */
#ifndef ANBASH_RGA_H
#define ANBASH_RGA_H

#include <stdio.h>

/* 执行一次 rga，输出写 out（stdout 只放命中行，统计与提示走 stderr）。
 * 返回 0 = 正常（含「没命中」），1 = 语料读不到，2 = 参数错误。 */
int rga_run(int argc, char **argv, FILE *out);

#endif
