#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sepolicy_probe.py — 探测真机 SELinux 二进制策略的 policydb 头部，并与
本工程 Android 8~17 的 12 代画像对照。

用法:
  python3 tools/sepolicy_probe.py /sys/fs/selinux/policy
  python3 tools/sepolicy_probe.py --fixture build/sepolicy_fixture.bin
  python3 tools/sepolicy_probe.py --json /path/to/precompiled_sepolicy
  python3 tools/sepolicy_probe.py --body /path/to/sepolicy   # 逐段解析主体（已与官方 libsepol 3.4 交叉验证）

只读取文件，不做任何修改；对 SELinux 关闭的宿主或不存在的文件给出明确提示。
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from policydb import (PolicyDB, PolDBError, VERSION_NAMES, SYM_NAMES, OCON_NAMES,
                      ocon_num_for_vers,
                      POLICYDB_VERSION_POLCAP, POLICYDB_VERSION_PERMISSIVE,
                      POLICYDB_VERSION_MAX)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def profile_for(api):
    cfg = json.load(open(os.path.join(ROOT, 'profiles.json'), encoding='utf-8'))
    for p in cfg['profiles']:
        if p['api'] == api: return p
    return None

def guess_api(vers):
    """把二进制 policyvers 映射到本工程画像里最贴近的代际（policyvers 非 API，只是
    编译策略时 libsepol 支持的最大版本，因此仅作参考对照）。"""
    cfg = json.load(open(os.path.join(ROOT, 'profiles.json'), encoding='utf-8'))
    hits = [p['api'] for p in cfg['profiles'] if p['policyvers'] == vers]
    return sorted(set(hits))

def probe(db, body=False):
    out = dict(magic='0x%08x' % db.magic, string=db.string.decode(),
               policyvers=db.policyvers, version_name=VERSION_NAMES.get(db.policyvers),
               config=db.config, mls=db.mls, reject_unknown=db.reject_unknown,
               allow_unknown=db.allow_unknown, sym_num=db.sym_num, ocon_num=db.ocon_num,
               policycaps=sorted(db.policycaps['bits']),
               permissive_map=sorted(db.permissive_map['bits']),
               neveraudit_map=sorted(db.neveraudit_map['bits']),
               head_bytes=db.head_end, ocon_num_expected=ocon_num_for_vers(db.policyvers),
               version_max=POLICYDB_VERSION_MAX, above_max=db.above_max,
               image_bytes=len(db.data),
               candidate_apis=guess_api(db.policyvers))
    if body or db.nprim:
        out['body'] = dict(nprim={k: db.nprim[k] for k in db.nprim},
                          te_rules=db.te_nel, cond_nodes=db.cond_len,
                          role_trans=db.role_trans_n, role_allow=db.role_allow_n,
                          filename_trans=db.filename_trans_n,
                          ocontexts={OCON_NAMES[i]: len(g) for i, g in enumerate(db.ocontexts)
                                     if i < len(OCON_NAMES)},
                          genfs=db.genfs_n, range_trans=db.range_trans_n,
                          type_attr_map=len(db.type_attr_map),
                          path_labels=len(db.path_labels()),
                          attr_members={str(a): len(v) for a, v in db.attr_members().items()},
                          class_defaults={c['name']: c['defaults'] for c in db.syms.get('classes', [])
                                          if c.get('defaults')},
                          xperm_rules=[dict(src=it['src'], tgt=it['tgt'], cls=it['cls'],
                                            kind=it['kind'], driver=it['xperms']['driver'],
                                            specified=it['xperms']['specified'])
                                       for it in db.xperm_rules],
                          cond_xperm_rules=[dict(src=it['src'], tgt=it['tgt'], cls=it['cls'],
                                                 kind=it['kind'], driver=it['xperms']['driver'],
                                                 specified=it['xperms']['specified'])
                                            for it in db.cond_xperm_rules],
                          filename_trans_items=[{k: v for k, v in it.items() if k != 'datums'}
                                                for it in db.filename_trans],
                          consumed=db.consumed, image_bytes=len(db.data),
                          unsupported=db.unsupported, parsed=db.body)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('path', nargs='?', default='/sys/fs/selinux/policy')
    ap.add_argument('--body', action='store_true', help='逐段解析主体结构（已与官方 libsepol 3.4 交叉验证）')
    ap.add_argument('--json', action='store_true', help='输出 JSON')
    ap.add_argument('--fixture', action='store_true', help='标记为夹具（仅影响提示文案）')
    a = ap.parse_args()
    if not os.path.exists(a.path):
        print('策略文件不存在: %s' % a.path, file=sys.stderr)
        if a.path == '/sys/fs/selinux/policy':
            print('（宿主未启用 SELinux；可用 --fixture 指定本工程生成的最小策略夹具）', file=sys.stderr)
        return 2
    data = open(a.path, 'rb').read()
    try:
        db = PolicyDB(data, body=a.body)
    except PolDBError as e:
        print('policydb 解析失败: %s' % e, file=sys.stderr)
        return 2
    o = probe(db, a.body)
    if a.json:
        print(json.dumps(o, ensure_ascii=False, indent=2)); return 0
    print('file        : %s (%d bytes)' % (a.path, len(data)))
    print('magic       : %s   POLICYDB_STRING=%s' % (o['magic'], o['string']))
    print('policyvers  : %d  (%s)' % (o['policyvers'], o['version_name'] or '未知版本'))
    print('官方上限    : POLICYDB_VERSION_MAX=%d (NEVERAUDIT, libsepol 3.12.1)' % o['version_max'])
    if o['above_max']:
        print('注意        : policyvers=%d 超出官方上限, 可能是下游扩展/未来版本, 按 v%d 字段表尽力解析'
              % (o['policyvers'], o['version_max']))
    print('config      : 0x%x  %s  reject_unknown=%d allow_unknown=%d' %
          (o['config'], 'MLS' if o['mls'] else 'non-MLS', o['reject_unknown'], o['allow_unknown']))
    print('tables      : sym_num=%d ocon_num=%d (官方 compat 表期望 %d, 头部 %d 字节)' %
          (o['sym_num'], o['ocon_num'], o['ocon_num_expected'], o['head_bytes']))
    print('policycaps  : %s' % (','.join(map(str, o['policycaps'])) or '(none)'))
    print('permissive  : %s' % (','.join(map(str, o['permissive_map'])) or '(none)'))
    print('neveraudit  : %s' % (','.join(map(str, o['neveraudit_map'])) or '(none)'))
    if o['candidate_apis']:
        print('画像对照    : 本工程 policyvers=%d 的代际 API %s' %
              (o['policyvers'], ', '.join(map(str, o['candidate_apis']))))
        for api in o['candidate_apis'][:3]:
            p = profile_for(api)
            if p: print('              API %d %s kernel=%s sepolicy=%s' %
                        (api, p['rel'], p['kernel'], p['sepolicy']))
    else:
        print('画像对照    : 本工程 12 代画像中无 policyvers=%d 的取值（真机 policyvers 由编译时 libsepol 决定）' % o['policyvers'])
    if 'body' in o:
        b = o['body']
        print('主体解析    : %s' % ('完成' if b['parsed'] else '部分（见 unsupported）'))
        print('  nprim     : %s' % ' '.join('%s=%d' % (k, v) for k, v in b['nprim'].items()))
        print('  te_avtab  : %d 条规则, %d 个条件节点' % (b['te_rules'], b['cond_nodes']))
        print('  逐段      : role_trans=%d role_allow=%d filename_trans=%d genfs=%d range=%d' %
              (b['role_trans'], b['role_allow'], b['filename_trans'], b['genfs'], b['range_trans']))
        print('  ocontexts : %s' % (' '.join('%s=%d' % (k, v) for k, v in b['ocontexts'].items() if v) or '(none)'))
        print('  attr_map  : %d 个 ebitmap, 路径标签 %d 条, 属性成员 %s' %
              (b['type_attr_map'], b['path_labels'], b['attr_members'] or '{}'))
        if b['cond_xperm_rules']:
            print('  cond xperm: %d 条 %s' % (len(b['cond_xperm_rules']),
                  ' '.join('(kind=0x%x specified=%d driver=0x%02x)' %
                           (x['kind'], x['specified'], x['driver']) for x in b['cond_xperm_rules'])))
        if b['xperm_rules']:
            print('  xperm     : %d 条 %s' % (len(b['xperm_rules']),
                  ' '.join('(kind=0x%x specified=%d driver=0x%02x)' %
                           (x['kind'], x['specified'], x['driver']) for x in b['xperm_rules'])))
        if b['class_defaults']:
            print('  class dflt: %s' % ' '.join('%s=(u%d,r%d,range%d,t%d)' %
                  (k, v['user'], v['role'], v['range'], v['type'])
                  for k, v in sorted(b['class_defaults'].items())))
        print('  消费      : %d / %d 字节 %s' % (b['consumed'], b['image_bytes'],
                                              '(完整)' if b['consumed'] == b['image_bytes'] else '(尾部未解析)'))
        if b['unsupported']:
            print('  unsupported: %s' % ', '.join(b['unsupported']))
    return 0

if __name__ == '__main__':
    sys.exit(main())
