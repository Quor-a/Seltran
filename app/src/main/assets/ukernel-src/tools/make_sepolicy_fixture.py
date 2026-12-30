#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_sepolicy_fixture.py — 按 libsepol POLICY_KERN 二进制格式生成 policydb 夹具，
作为 sepolicy_probe.py / import_sepolicy.py 的回归夹具。

本环境没有真机 sepolicy 文件；夹具由 tools/policydb.py 的编码器按与解码器
完全对称的字段表生成。格式已与官方 libsepol 3.4 做双向交叉验证：官方
sepol_policydb_from_image 接受 v30~v33 夹具，官方重新写出的二进制也能被本工程
解析器完整消费（可复现流程见 tools/cross_validate_libsepol.sh）。
phase71 复测系统 libsepol 3.5: v30~v33 被 policydb_validate 拒绝
(constraint/type datum), 待真样本定版, 见 policydb.py 诚实边界 2。

用法:
  python3 tools/make_sepolicy_fixture.py build/sepolicy_fixture.bin [--vers 30]
  python3 tools/make_sepolicy_fixture.py --all build/fixtures   # 30/31/32/33/34/35 六份
"""
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from policydb import (build_fixture, PolicyDB, PolDBError, VERSION_NAMES,
                      ocon_num_for_vers)

VERS = (30, 31, 32, 33, 34, 35)  # 30~33 为 12 代画像全范围; 34/35 为官方新增版本

def generate(out, vers):
    data, rules = build_fixture(vers)
    # 自检: 生成后立刻用解析器读回, 保证编解码对称
    try:
        db = PolicyDB(data, body=True)
    except PolDBError as e:
        print('夹具自检失败(v%d): %s' % (vers, e), file=sys.stderr); return 1
    if not db.body or db.te_nel != len(rules) or db.consumed != len(data):
        print('夹具自检失败(v%d): body=%s te_nel=%d expect=%d consumed=%d/%d' %
              (vers, db.body, db.te_nel, len(rules), db.consumed, len(data)),
              file=sys.stderr); return 1
    if db.ocon_num != ocon_num_for_vers(vers):
        print('夹具自检失败(v%d): ocon_num=%d' % (vers, db.ocon_num), file=sys.stderr); return 1
    os.makedirs(os.path.dirname(out) or '.', exist_ok=True)
    open(out, 'wb').write(data)
    print('generated %s: %d bytes, policyvers=%d (%s), ocon_num=%d, %d TE rules, %d cond nodes, consumed=full' %
          (out, len(data), db.policyvers, VERSION_NAMES.get(db.policyvers, '?'),
           db.ocon_num, db.te_nel, db.cond_len))
    return 0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('out', nargs='?', default='build/sepolicy_fixture.bin')
    ap.add_argument('--vers', type=int, default=30, choices=VERS)
    ap.add_argument('--all', action='store_true', help='一次生成 30/31/32/33/34/35 六份夹具')
    a = ap.parse_args()
    if a.all:
        d = a.out
        os.makedirs(d, exist_ok=True)
        for v in VERS:
            if generate(os.path.join(d, 'sepolicy_v%d.bin' % v), v): return 1
        return 0
    return generate(a.out, a.vers)

if __name__ == '__main__':
    sys.exit(main())
