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
    o.append('  const char *const *classes; int nclasses;')
    o.append('  const char *const *features; int nfeatures;')
    o.append('} uk_profile;')
    o.append('static const uk_profile uk_profiles[] = {')
    arrays = []
    for i, p in enumerate(cfg['profiles']):
        cn = 'uk_classes_%d' % p['api']; fn = 'uk_features_%d' % p['api']
        arrays.append('static const char *const %s[] = {%s};' % (cn, ','.join(cstr(c) for c in p['classes'])))
        arrays.append('static const char *const %s[] = {%s};' % (fn, ','.join(cstr(c) for c in p['features'])))
        o.append('  {%d, %s, %s, %s, %s, %d, %d, %s, %d, %s, %d},' % (
            p['api'], cstr(p['rel']), cstr(p['kernel']), cstr(p['branch']), cstr(p['sepolicy']),
            1 if p['gki'] else 0, p['policyvers'], cn, len(p['classes']), fn, len(p['features'])))
    o.append('};')
    o.append('static const int uk_nprofiles = (int)(sizeof(uk_profiles)/sizeof(uk_profiles[0]));')
    o.append('static const uk_profile *uk_profile_by_api(int api) {')
    o.append('  int i; for (i = 0; i < uk_nprofiles; i++) if (uk_profiles[i].api == api) return &uk_profiles[i];')
    o.append('  return (const uk_profile *)0;')
    o.append('}')
    o.append('#endif')
    text = o[0] + '\n' + o[1] + '\n' + o[2] + '\n' + '\n'.join(arrays) + '\n' + '\n'.join(o[3:]) + '\n'
    open(dst, 'w', encoding='utf-8').write(text)
    print('generated %s: %d profiles' % (dst, len(cfg['profiles'])))

if __name__ == '__main__':
    main(*(sys.argv[1:3]))
