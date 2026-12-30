/* uk_vintf.inc - VINTF manifest/matrix 面 (完整安卓对齐 phase3, P0)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * clean-room 按公开 VINTF 格式: manifest 声明设备/框架提供的
 * HAL (format aidl/hidl, name, version, interface/instance 或
 * fqname), compatibility matrix 声明要求 (optional, version
 * 单值/区间/逗号集)。资料分离 research/android-completeness/
 * vintf-*.html 只读。判定: matrix 必需 HAL 须在 manifest 同
 * name+format 存在且版本落区间; optional 缺失不报。
 * root 口径同步 (岡田 2026-12-30): guest root 为完整安卓
 * 12-17 系统内 uid0 身份 (su 域/SELinux 只放行), 非宿主真
 * root; 本面只读判定不削弱 rootfs/guest 写入/读取/删除。
 * 边界: 不解析 kernel/sepolicy/vendor-ndk/system-sdk/avb
 * 子面 (init-boot python 模型已有), 不是 libvintf/apexd。
 * 退出码 0 兼容/2 格式/3 不兼容/4 缺失。
 */
#ifndef UK_VINTF_INC
#define UK_VINTF_INC
#define UK_VINTF_MAX_HAL 64
typedef struct {
    char format[16], name[128], version[64];
    int optional;
} uk_vintf_hal;
typedef struct {
    uk_vintf_hal hal[UK_VINTF_MAX_HAL]; int n;
    char level[32], type[32];
} uk_vintf_doc;
/* 在 [s,e) 内取 <tag>text</tag> 首个, 填 out; 无回 0 */
static int uk_vintf_tag_text(const char *s, const char *e,
                             const char *tag, char *out, size_t cap) {
    char open[64], close[64]; const char *p, *q; size_t n;
    snprintf(open, sizeof(open), "<%s>", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    p = strstr(s, open); if (!p || p >= e) return 0;
    p += strlen(open); q = strstr(p, close); if (!q || q > e) return 0;
    while (p < q && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    while (q > p && (q[-1] == ' ' || q[-1] == '\t' || q[-1] == '\n' || q[-1] == '\r')) q--;
    n = (size_t)(q - p); if (n >= cap) n = cap - 1;
    memcpy(out, p, n); out[n] = 0; return n > 0;
}
static int uk_vintf_attr(const char *s, const char *e, const char *attr,
                         char *out, size_t cap) {
    char pat[64]; const char *p, *q; size_t n;
    snprintf(pat, sizeof(pat), "%s=\"", attr);
    p = strstr(s, pat); if (!p || p >= e) return 0;
    p += strlen(pat); q = strchr(p, '"'); if (!q || q > e) return 0;
    n = (size_t)(q - p); if (n >= cap) n = cap - 1;
    memcpy(out, p, n); out[n] = 0; return 1;
}
/* 解析一份 manifest/matrix 文本; 坏根/无 hal 回 -1 */
static int uk_vintf_parse(const char *xml, uk_vintf_doc *doc) {
    const char *p = xml;
    memset(doc, 0, sizeof(*doc));
    if (!strstr(xml, "<manifest") && !strstr(xml, "<compatibility-matrix"))
        return -1;
    uk_vintf_attr(xml, xml + strlen(xml), "type", doc->type, sizeof(doc->type));
    if (!uk_vintf_tag_text(xml, xml + strlen(xml), "level",
                           doc->level, sizeof(doc->level)))
        uk_vintf_attr(xml, xml + strlen(xml), "target-level",
                      doc->level, sizeof(doc->level));
    while ((p = strstr(p, "<hal")) != NULL) {
        const char *tag_end = strchr(p, '>'), *end;
        uk_vintf_hal *h;
        if (!tag_end) return -1;
        if (tag_end > p && tag_end[-1] == '/') { p = tag_end + 1; continue; }
        end = strstr(tag_end, "</hal>"); if (!end) return -1;
        if (doc->n >= UK_VINTF_MAX_HAL) return -1;
        h = &doc->hal[doc->n]; memset(h, 0, sizeof(*h));
        uk_vintf_attr(p, tag_end, "format", h->format, sizeof(h->format));
        if (!h->format[0]) strcpy(h->format, "hidl");
        { char opt[16] = "";
          uk_vintf_attr(p, tag_end, "optional", opt, sizeof(opt));
          h->optional = !strcmp(opt, "true"); }
        if (!uk_vintf_tag_text(tag_end, end, "name", h->name, sizeof(h->name)))
            return -1;
        /* version 可多条 (matrix 逗号集逐条): 拼逗号串 */
        { const char *v = tag_end; h->version[0] = 0;
          for (;;) { char one[64];
              const char *nv = strstr(v, "<version>");
              if (!nv || nv >= end) break;
              if (!uk_vintf_tag_text(nv, end, "version", one, sizeof(one))) break;
              if (h->version[0]) strncat(h->version, ",", sizeof(h->version) - strlen(h->version) - 1);
              strncat(h->version, one, sizeof(h->version) - strlen(h->version) - 1);
              v = nv + 9; } }
        doc->n++; p = end + 6;
    }
    return doc->n > 0 ? 0 : -1;
}
/* 版本 "1" / "1.0" 拆 major.minor */
static void uk_vintf_ver(const char *s, long *maj, long *min) {
    *maj = strtol(s, NULL, 10);
    { const char *d = strchr(s, '.'); *min = d ? strtol(d + 1, NULL, 10) : 0; }
}
/* manifest 版本是否落 matrix spec (逗号集, 项为单值或 lo-hi) */
static int uk_vintf_version_ok(const char *have, const char *spec) {
    long hmaj, hmin; char buf[128], *save = NULL, *tok;
    if (!spec[0]) return 1;
    uk_vintf_ver(have, &hmaj, &hmin);
    snprintf(buf, sizeof(buf), "%s", spec);
    for (tok = strtok_r(buf, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        char *dash = strchr(tok, '-');
        if (dash) { long lmaj, lmin, umaj, umin;
            *dash = 0; uk_vintf_ver(tok, &lmaj, &lmin);
            uk_vintf_ver(dash + 1, &umaj, &umin);
            /* 区间: major 落 [lo,hi]; 同 major 时 minor 不低于 lo */
            if (hmaj > lmaj && hmaj < umaj) return 1;
            if (hmaj == lmaj && hmaj == umaj && hmin >= lmin && hmin <= umin) return 1;
            if (hmaj == lmaj && hmaj < umaj && hmin >= lmin) return 1;
            if (hmaj == umaj && hmaj > lmaj) return 1;
        } else { long tmaj, tmin; uk_vintf_ver(tok, &tmaj, &tmin);
            if (hmaj == tmaj && hmin >= tmin) return 1; }
    }
    return 0;
}
static int uk_vintf_read(const char *path, char **out) {
    uint8_t *img = NULL; size_t n = 0; int r;
    r = uk_avb_read_all(path, &img, &n);
    if (r) return r;
    *out = malloc(n + 1); if (!*out) { free(img); return 4; }
    memcpy(*out, img, n); (*out)[n] = 0; free(img); return 0;
}
static int uk_vintf_cmd(const char *manifest_path, const char *matrix_path) {
    char *mxml = NULL, *xxml = NULL; uk_vintf_doc man, mat;
    int i, j, bad = 0;
    if (uk_vintf_read(manifest_path, &mxml)) {
        printf("vintf file=%s missing\n", manifest_path); return 4; }
    if (uk_vintf_parse(mxml, &man)) {
        printf("vintf format=invalid manifest\n"); free(mxml); return 2; }
    printf("vintf manifest_type=%s level=%s hals=%d\n",
           man.type[0] ? man.type : "?", man.level[0] ? man.level : "?", man.n);
    for (i = 0; i < man.n; i++)
        printf("vintf_hal format=%s name=%s version=%s\n",
               man.hal[i].format, man.hal[i].name,
               man.hal[i].version[0] ? man.hal[i].version : "?");
    printf("vintf root_model=guest-uid0-android12-17 host_root=no\n");
    if (!matrix_path) { free(mxml); return 0; }
    if (uk_vintf_read(matrix_path, &xxml)) {
        printf("vintf file=%s missing\n", matrix_path); free(mxml); return 4; }
    if (uk_vintf_parse(xxml, &mat)) {
        printf("vintf format=invalid matrix\n"); free(mxml); free(xxml); return 2; }
    for (i = 0; i < mat.n; i++) {
        uk_vintf_hal *req = &mat.hal[i]; int found = -1;
        for (j = 0; j < man.n; j++)
            if (!strcmp(man.hal[j].name, req->name) &&
                !strcmp(man.hal[j].format, req->format)) { found = j; break; }
        if (found < 0) {
            if (req->optional) {
                printf("vintf_optional_missing name=%s\n", req->name); continue; }
            printf("vintf_missing format=%s name=%s required=%s\n",
                   req->format, req->name, req->version); bad++; continue;
        }
        if (!uk_vintf_version_ok(man.hal[found].version, req->version)) {
            printf("vintf_version_mismatch name=%s have=%s required=%s\n",
                   req->name, man.hal[found].version, req->version); bad++;
        }
    }
    printf("vintf compatible=%s required=%d mismatches=%d\n",
           bad ? "no" : "yes", mat.n, bad);
    free(mxml); free(xxml);
    return bad ? 3 : 0;
}
#endif
