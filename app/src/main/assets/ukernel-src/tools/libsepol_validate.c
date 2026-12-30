/* libsepol_validate.c — 用官方 libsepol 公共 API 校验一份 kernel binary policy。
 *
 * 只依赖 libsepol-dev 的公共头文件, 可独立编译:
 *   gcc -O2 -o build/libsepol_validate tools/libsepol_validate.c -lsepol
 * 用法: ./build/libsepol_validate <policy.bin> [-o roundtrip.bin]
 * 输出: 官方 libsepol 接受与否、read->write 往返字节数、官方版本范围。
 *       -o 把 libsepol 重新写出的二进制落盘, 供本工程解析器反向核对。
 * 本工程本体不依赖它; 仅用于可选的「与官方实现交叉复核」。
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sepol/policydb.h>

int main(int argc, char **argv) {
    FILE *f; long n; unsigned char *data; const char *out = NULL;
    sepol_handle_t *h; sepol_policydb_t *p = NULL;
    void *img = NULL; size_t len = 0;
    if (argc != 2 && !(argc == 4 && strcmp(argv[2], "-o") == 0)) {
        fprintf(stderr, "usage: %s <policy.bin> [-o roundtrip.bin]\n", argv[0]); return 2;
    }
    if (argc == 4) out = argv[3];
    f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 2; }
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return 2; }
    data = (unsigned char *)malloc((size_t)n);
    if (!data || fread(data, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(data); return 2; }
    fclose(f);
    h = sepol_handle_create();
    if (sepol_policydb_create(&p)) { fprintf(stderr, "sepol_policydb_create failed\n"); return 2; }
    if (sepol_policydb_from_image(h, data, (size_t)n, p)) {
        /* phase71 实测 (libsepol 3.5): from_image 失败时已内部释放
         * policydb, 再 sepol_policydb_free(p) 必 SIGSEGV (垃圾文件与
         * v34/v35 超版本夹具均复现 rc=139)。失败路径只释放 handle/data。 */
        printf("libsepol: REJECT (from_image failed), bytes=%ld kern_vers=%d..%d\n",
               n, sepol_policy_kern_vers_min(), sepol_policy_kern_vers_max());
        sepol_handle_destroy(h); free(data); return 1;
    }
    if (sepol_policydb_to_image(h, p, &img, &len)) {
        printf("libsepol: REJECT (to_image failed), bytes=%ld\n", n);
        sepol_policydb_free(p); sepol_handle_destroy(h); free(data); return 1;
    }
    printf("libsepol: ACCEPT bytes=%ld roundtrip=%zu equal=%d kern_vers=%d..%d\n",
           n, len, (len == (size_t)n), sepol_policy_kern_vers_min(), sepol_policy_kern_vers_max());
    if (out) {
        FILE *g = fopen(out, "wb");
        if (!g || fwrite(img, 1, len, g) != len) { perror("fwrite"); if (g) fclose(g); return 2; }
        fclose(g);
        printf("libsepol: wrote %s (%zu bytes)\n", out, len);
    }
    free(img); sepol_policydb_free(p); sepol_handle_destroy(h); free(data);
    return 0;
}
