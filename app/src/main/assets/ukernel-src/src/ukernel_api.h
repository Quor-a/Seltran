/* ukernel_api.h — 用户态内核层对外的最小嵌入接口 (JNI/UI 桥接用)。
 * CLI 默认行为不变: sink 为 NULL 时 syscall write(1/2) 仍走 stdout/stderr。
 */
#ifndef UKERNEL_API_H
#define UKERNEL_API_H
#include <stddef.h>

/* 把 syscall write 到 fd=1/2 的输出交给 sink (buf 非 NUL 结尾, 长度 n)。
 * sink 必须在返回前复制 buf。线程模型: 同一时刻只允许一个解释器实例运行。 */
void uk_set_output_sink(void (*sink)(void *opaque, int fd, const char *buf, size_t n),
                        void *opaque);

#endif /* UKERNEL_API_H */
