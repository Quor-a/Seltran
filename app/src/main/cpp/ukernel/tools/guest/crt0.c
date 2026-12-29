/* crt0: 解析初始栈 argc/argv/envp (ukernel 与 QEMU 同布局), 调 main。 */
#include "uklibc.h"
extern int main(int argc, char **argv, char **envp);
void __uk_start(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    int rc;
    environ = envp;
    rc = main(argc, argv, envp);
    _exit(rc);
}
