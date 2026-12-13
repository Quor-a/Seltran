/* Anbash 安卓特化层。
 * Android 上直接调 Bionic 的 system property 接口；host 上是显式标注的
 * 回退（ANBASH_PROP_* 环境变量），不代表 Android 行为，仅用于本地测试。
 */
#include "anbash.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
extern int __system_property_get(const char *key, char *value);
extern int __system_property_set(const char *key, const char *value);
#endif

int an_is_android(void) {
#ifdef __ANDROID__
    return 1;
#else
    return 0;
#endif
}

int an_prop_get(const char *key, char *out, size_t n) {
    if (!key || !out || !n) return 0;
    out[0] = 0;
#ifdef __ANDROID__
    return __system_property_get(key, out);
#else
    /* host 回退：ANBASH_PROP_<key>，. : - 统一转 _ */
    size_t len = strlen(key);
    char *envname = xmalloc(len + 16);
    memcpy(envname, "ANBASH_PROP_", 12);
    for (size_t i = 0; i < len; i++) {
        char c = key[i];
        envname[12 + i] = (c == '.' || c == ':' || c == '-') ? '_' : c;
    }
    envname[12 + len] = 0;
    const char *v = getenv(envname);
    free(envname);
    if (!v) return 0;
    size_t vl = strlen(v);
    if (vl >= n) vl = n - 1;
    memcpy(out, v, vl); out[vl] = 0;
    return (int)vl;
#endif
}

int an_prop_set(const char *key, const char *val) {
#ifdef __ANDROID__
    return __system_property_set(key, val);
#else
    /* host 回退：进程内 setenv，不持久化、不写系统属性 */
    size_t len = strlen(key);
    char *envname = xmalloc(len + 16);
    memcpy(envname, "ANBASH_PROP_", 12);
    for (size_t i = 0; i < len; i++) {
        char c = key[i];
        envname[12 + i] = (c == '.' || c == ':' || c == '-') ? '_' : c;
    }
    envname[12 + len] = 0;
    int r = setenv(envname, val, 1);
    free(envname);
    (void)val;
    return r;
#endif
}
