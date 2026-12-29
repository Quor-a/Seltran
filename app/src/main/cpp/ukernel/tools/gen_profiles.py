#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_profiles.py — profiles.json -> src/uk_profiles.h (编译期内嵌版本画像)"""
import json, sys, os

def cstr(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

def main(src='profiles.json', dst='src/uk_profiles.h'):
    cfg = json.load(open(src, encoding='utf-8'))
    o = []
    o.append('/* 自动生成, 请勿手改: python3 tools/gen_profiles.py */')
    o.append('#ifndef UK_PROFILES_H')
    o.append('#define UK_PROFILES_H')
    o.append('#include <stdint.h>')
    o.append('typedef struct { int api; const char *rel, *kernel, *branch, *sepolicy;')
    o.append('  int gki, policyvers;')
    # 第十五阶段 G (真机 bugfix): seccomp 列曾从 --dump 消失, 数据在
    # profiles.json seccomp 段却未进运行时画像; 三计数入结构体供
    # dump_profiles/KSP 矩阵/私有 syscall 1086 同源读取 (-1=该档无
    # app/system 分档, API26..30)。
    o.append('  int seccomp_common, seccomp_app, seccomp_system;')
    o.append('  const char *const *classes; int nclasses;')
    o.append('  const char *const *features; int nfeatures;')
    o.append('} uk_profile;')
    o.append('static const uk_profile uk_profiles[] = {')
    arrays = []
    for i, p in enumerate(cfg['profiles']):
        cn = 'uk_classes_%d' % p['api']; fn = 'uk_features_%d' % p['api']
        arrays.append('static const char *const %s[] = {%s};' % (cn, ','.join(cstr(c) for c in p['classes'])))
        arrays.append('static const char *const %s[] = {%s};' % (fn, ','.join(cstr(c) for c in p['features'])))
        sc = p.get('seccomp') or {}
        def cnt(key):
            v = sc.get(key)
            return -1 if v is None else int(v)
        o.append('  {%d, %s, %s, %s, %s, %d, %d, %d, %d, %d, %s, %d, %s, %d},' % (
            p['api'], cstr(p['rel']), cstr(p['kernel']), cstr(p['branch']), cstr(p['sepolicy']),
            1 if p['gki'] else 0, p['policyvers'],
            cnt('common_allow_count'), cnt('app_allow_count'),
            cnt('system_allow_count'),
            cn, len(p['classes']), fn, len(p['features'])))
    o.append('};')
    o.append('static const int uk_nprofiles = (int)(sizeof(uk_profiles)/sizeof(uk_profiles[0]));')
    o.append('static const uk_profile *uk_profile_by_api(int api) {')
    o.append('  int i; for (i = 0; i < uk_nprofiles; i++) if (uk_profiles[i].api == api) return &uk_profiles[i];')
    o.append('  return (const uk_profile *)0;')
    o.append('}')
    # 第十八阶段: seccomp 分类表数据驱动片段 (tools/seccomp_classify.py
    # emit_c, 数据 tools/seccomp_data.json)。Makefile 每次构建重生成
    # 本文件, 分类表必须经生成器写入, 手改 uk_profiles.h 会被覆盖。
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import seccomp_classify as _sc
    o.append(_sc.emit_c(_sc.load()).rstrip())
    o.append('#endif')
    text = o[0] + '\n' + o[1] + '\n' + o[2] + '\n' + '\n'.join(arrays) + '\n' + '\n'.join(o[3:]) + '\n'
    open(dst, 'w', encoding='utf-8').write(text)
    print('generated %s: %d profiles' % (dst, len(cfg['profiles'])))

if __name__ == '__main__':
    try:
        main(*(sys.argv[1:3]))
    except (ValueError, IndexError, KeyError, OSError, RecursionError, TypeError) as e:
        print('error: %s' % e, file=sys.stderr)
        sys.exit(2)
