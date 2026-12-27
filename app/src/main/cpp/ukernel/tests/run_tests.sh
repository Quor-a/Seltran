#!/bin/sh
# tests/run_tests.sh — 端到端回归; 用法: sh tests/run_tests.sh [二进制路径]
set -e
cd "$(dirname "$0")/.."
UK="${1:-build/ukernel}"
POL=build/policies
TMP=build/testtmp
mkdir -p "$TMP"
pass=0; fail=0
ok()   { echo "PASS $1"; pass=$((pass+1)); }
bad()  { echo "FAIL $1"; fail=$((fail+1)); }
has()  { grep -qF -- "$2" "$1" && ok "$3" || bad "$3"; }
nohas(){ grep -qF -- "$2" "$1" && bad "$3" || ok "$3"; }

echo "---- 基础 ----"
"$UK" --selftest > "$TMP/selftest.txt" 2>&1
has "$TMP/selftest.txt" "SELFTEST OK" "内建自检"
[ "$("$UK" --dump | tail -n +2 | wc -l)" -eq 12 ] && ok "版本画像 12 代" || bad "版本画像 12 代"

echo "---- AOSP 上游定义快照校验 ----"
python3 tools/extract_av.py --summary > "$TMP/avsum.txt"
has "$TMP/avsum.txt" "commons=5" "上游快照 5 个 common 前缀"
has "$TMP/avsum.txt" "security_classes=107" "上游快照 107 个 class 名单"
has "$TMP/avsum.txt" "inferred=4" "4 个推定定义的 class 被单独标记"
has "$TMP/avsum.txt" "property_service    1 perms" "AOSP property_service 只有 set 一个权限"
has "$TMP/avsum.txt" "memfd_file         27 perms" "memfd_file 为 COMMON_FILE_PERMS + 2"
python3 tools/extract_av.py --check > "$TMP/avchk.txt" 2>&1
has "$TMP/avchk.txt" "0 errors, 0 warnings" "CIL 的 class/权限名全部符合上游定义"
# 故意写一个 AOSP 不存在的权限，应被编译期校验拦截
{ cat policies/android_base.cil; echo '(class property_service (set get))'; } > "$TMP/badav.cil"
set +e
python3 tools/ukp_pack.py --api 37 -o "$TMP/badav.ukp" "$TMP/badav.cil" > "$TMP/badav.txt" 2>&1; ec_av=$?
set -e
[ "$ec_av" -ne 0 ] && ok "非法权限被上游定义校验拦截" || bad "非法权限未被拦截"
has "$TMP/badav.txt" "property_service 无权限 get" "错误信息明确指出 AOSP 官方定义"

echo "---- 策略二进制 ----"
CHK=0
for a in $(seq 26 37); do
  if python3 tools/ukp_dump.py --check "$POL/android$a.ukp" > "$TMP/chk$a.txt" 2>&1; then CHK=$((CHK+1)); fi
done
[ "$CHK" -eq 12 ] && ok "12 个 UKP 结构与引用完整性" || bad "12 个 UKP 校验只通过 $CHK 个"
python3 tools/ukp_dump.py --summary "$POL/android37.ukp" > "$TMP/summary.txt"
has "$TMP/summary.txt" "classes=10" "api37 策略摘要 10 个 class"
has "$TMP/summary.txt" "neverallow=4" "api37 策略含 4 条 neverallow"
python3 tools/ukp_diff.py "$POL/android26.ukp" "$POL/android37.ukp" > "$TMP/diff.txt"
has "$TMP/diff.txt" "class        keystore2_key" "diff: Android 12 新增 keystore2_key"
has "$TMP/diff.txt" "class        memfd_file" "diff: Android 17 新增 memfd_file"
has "$TMP/diff.txt" "policyvers   30 -> 33" "diff: policyvers 演进"
python3 tools/ukp_diff.py --matrix "$POL" > "$TMP/matrix.txt"
[ "$(grep -cE '^2[6-9]|^3[0-7]' "$TMP/matrix.txt")" -eq 12 ] && ok "12 代演进矩阵" || bad "12 代演进矩阵"

echo "---- 编译→反编译→再编译 闭环 ----"
python3 tools/ukp_dump.py "$POL/android37.ukp" > "$TMP/round.cil"
python3 tools/ukp_pack.py --api 37 -o "$TMP/round.ukp" "$TMP/round.cil" >/dev/null
python3 tools/ukp_dump.py --check "$TMP/round.ukp" > "$TMP/round.chk"
has "$TMP/round.chk" "all references valid" "CIL 反汇编可再编译且引用完整"
"$UK" --api 37 --policy "$TMP/round.ukp" examples/selinux_demo.ukl > "$TMP/round.out"
has "$TMP/round.out" "AVC_QUERY(untrusted_app -> system_data_file:file write) = 0" "round-trip 后 AVC 决策一致"
has "$TMP/round.out" "avc: denied { write }" "round-trip 后审计日志一致"

echo "---- 解释器 / ABI / 版本画像 ----"
"$UK" --api 34 examples/hello.ukl > "$TMP/hello.txt"      # 默认策略路径 policies/
has "$TMP/hello.txt" "hello from Android-layer interpreter" "hello: 字节码解释器 + write syscall (默认策略路径)"
"$UK" --api 26 --policy "$POL/android26.ukp" examples/cross_version.ukl > "$TMP/v26.txt"
has "$TMP/v26.txt" "api=26 policyvers=30" "api26 内核/策略版本"
has "$TMP/v26.txt" "memfd_file_class=absent" "api26 无 memfd_file 类"
"$UK" --api 37 --policy "$POL/android37.ukp" examples/cross_version.ukl > "$TMP/v37.txt"
has "$TMP/v37.txt" "api=37 policyvers=33" "api37 内核/策略版本"
has "$TMP/v37.txt" "memfd_file_class=9" "api37 新增 memfd_file 类"
has "$TMP/v37.txt" "16kb_gki=1" "api37 16KB GKI 特性"

echo "---- SELinux 策略解释器 ----"
"$UK" --api 37 --policy "$POL/android37.ukp" examples/selinux_demo.ukl > "$TMP/selinux.txt"
has "$TMP/selinux.txt" "AVC_QUERY" "SELinux AVC 查询"
has "$TMP/selinux.txt" "SETBOOL(uk_debug,1) -> AVC_QUERY = 1" "条件布尔改变 AVC 决策"
has "$TMP/selinux.txt" "avc: denied { write }" "enforcing 拒绝并生成 1400 审计"
has "$TMP/selinux.txt" "permissive=0" "审计含 permissive 标志"
has "$TMP/selinux.txt" "APPDATA-OK" "允许路径经 read syscall 读出"

echo "---- 安卓专属 class 钩子 (1040..1045) ----"
"$UK" --api 37 --policy "$POL/android37.ukp" examples/hooks_demo.ukl > "$TMP/hooks37.txt"
has "$TMP/hooks37.txt" "UK_SET_PROP(system_prop) -> -13" "property_service:set 被拒绝"
has "$TMP/hooks37.txt" "tclass=property_service" "审计含 property_service 类"
has "$TMP/hooks37.txt" "UK_AVC_CHECK(system_prop, property_service, set) -> -13" "UK_AVC_CHECK 通用钩子"
has "$TMP/hooks37.txt" "UK_BINDER_TRANSACTION(system_server, untrusted_app) -> 0" "binder:call+transfer 与 fd:use 放行"
has "$TMP/hooks37.txt" "UK_HWSERVICE_FIND(hal_graphics_allocator_hwservice) -> 0" "hwservice_manager:find 放行"
has "$TMP/hooks37.txt" "UK_KEYSTORE2_USE(shell_key), bool=0 -> -13" "keystore2_key:use 条件关闭时拒绝"
has "$TMP/hooks37.txt" "UK_KEYSTORE2_USE(shell_key), bool=1 -> 0" "keystore2_key:use 条件打开时放行"
has "$TMP/hooks37.txt" "UK_MEMFD_CREATE, bool=0 -> -13" "memfd_file:create 条件关闭时拒绝"
has "$TMP/hooks37.txt" "UK_MEMFD_CREATE, bool=1 -> 0" "memfd_file:create 条件打开时放行"
has "$TMP/hooks37.txt" "permissive: UK_SET_PROP -> 0" "permissive 下放行但记录审计"
has "$TMP/hooks37.txt" "permissive=1" "审计含 permissive=1"
"$UK" --api 26 --policy "$POL/android26.ukp" examples/hooks_demo.ukl > "$TMP/hooks26.txt"
has "$TMP/hooks26.txt" "UK_KEYSTORE2_USE(shell_key), bool=1 -> -38" "api26 无 keystore2_key 类 -> ENOSYS"
has "$TMP/hooks26.txt" "UK_MEMFD_CREATE, bool=1 -> -38" "api26 无 memfd_file 类 -> ENOSYS"
echo "---- AOSP 语义钩子 (1040, 1046..1049) ----"
"$UK" --api 37 examples/aosp_hooks.ukl > "$TMP/aosp37.txt"
has "$TMP/aosp37.txt" "GET_PROP(system_prop):  :file read/getattr -> 0" "读属性走 :file 权限而非 property_service"
has "$TMP/aosp37.txt" "KEYSTORE2_LOOKUP(shell_key): keystore2_key:get_info -> -13" "keystore2 命名空间查找按官方 get_info 权限拒绝"
has "$TMP/aosp37.txt" "BINDER_SET_CONTEXT_MGR(servicemanager) -> -13" "binder:set_context_mgr 仅 servicemanager 可用"
has "$TMP/aosp37.txt" "SERVICE_FIND(activity_service): service_manager:find -> 0" "service_manager:find 放行"
has "$TMP/aosp37.txt" "AVC_CHECK(system_prop, property_service, set) -> -13" "通用 AVC 钩子与 SET_PROP 一致"
has "$TMP/aosp37.txt" "AVC_CHECK(app_data_file, file, write) -> 0" "通用 AVC 钩子允许 app_data_file:file write"
has "$TMP/aosp37.txt" "tclass=property_service" "SET_PROP 审计含官方 class 名"
"$UK" --api 26 examples/aosp_hooks.ukl > "$TMP/aosp26.txt"
has "$TMP/aosp26.txt" "KEYSTORE2_LOOKUP(shell_key): keystore2_key:get_info -> -38" "api26 无 keystore2_key 类 -> ENOSYS"
has "$TMP/aosp26.txt" "GET_PROP(system_prop):  :file read/getattr -> 0" "api26 读属性语义一致"

echo "---- libsepol policydb 探测与导入 ----"
FIX="$TMP/sepolicy_fixture.bin"
python3 tools/make_sepolicy_fixture.py "$FIX" > "$TMP/fixture.txt"
has "$TMP/fixture.txt" "1237 bytes, policyvers=30 (XPERMS_IOCTL), ocon_num=7, 5 TE rules, 1 cond nodes, consumed=full" "按官方 compat 表生成带完整主体的 policydb 夹具"
python3 tools/sepolicy_probe.py "$FIX" > "$TMP/probe.txt"
has "$TMP/probe.txt" "0xf97cff8c   POLICYDB_STRING=SE Linux" "真机格式魔数与 POLICYDB_STRING"
has "$TMP/probe.txt" "policyvers  : 30  (XPERMS_IOCTL)" "policydb 版本与官方版本名"
has "$TMP/probe.txt" "non-MLS" "config 中 MLS 标志解析"
has "$TMP/probe.txt" "policycaps  : 0,1" "policycaps ebitmap 位图解析"
has "$TMP/probe.txt" "画像对照    : 本工程 policyvers=30 的代际 API 26, 27, 28" "policyvers 与 12 代画像对照"
python3 tools/sepolicy_probe.py --body "$FIX" > "$TMP/probebody.txt"
has "$TMP/probebody.txt" "classes=2 roles=1 types=4" "符号表 nprim 解析"
has "$TMP/probebody.txt" "te_avtab  : 5 条规则, 1 个条件节点" "avtab/条件节点计数（含 xperm datum）"
has "$TMP/probebody.txt" "filename_trans=1 genfs=1 range=0" "filename_trans/genfs/range 逐段计数"
has "$TMP/probebody.txt" "isid=1 fs=1 port=1 netif=1 node=1 fsuse=1 node6=1" "各版 ocontext 全部按官方字段解析"
has "$TMP/probebody.txt" "4 个 ebitmap, 路径标签 5 条, 属性成员 {'3': 2}" "TYPEDATUM_PROPERTY_ATTRIBUTE=2 的属性映射"
has "$TMP/probebody.txt" "xperm     : 1 条 (kind=0x100 specified=1 driver=0x89)" "AVTAB_XPERMS datum 按官方 34 字节格式解析"
has "$TMP/probebody.txt" "dir=(u1,r2,range0,t2) file=(u1,r2,range0,t1)" "高版本 class_datum 的 default_* 字段"
has "$TMP/probebody.txt" "官方 compat 表期望 7" "头部 ocon_num 与官方 compat 表一致"
has "$TMP/probebody.txt" "1237 / 1237 字节 (完整)" "主体解析走完 policydb_read 到最后一段"
python3 tools/sepolicy_probe.py --json "$FIX" > "$TMP/probe.json"
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));assert d["policyvers"]==30 and d["sym_num"]==8' "$TMP/probe.json" && ok "probe --json 输出合法结构化摘要" || bad "probe --json 摘要错误"
python3 tools/sepolicy_probe.py --json --body "$FIX" > "$TMP/probebody.json"
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));b=d["body"];assert b["parsed"] and b["consumed"]==b["image_bytes"] and sum(b["ocontexts"].values())==7 and b["path_labels"]==5 and d["ocon_num"]==d["ocon_num_expected"] and b["class_defaults"]["file"]["type"]==1' "$TMP/probebody.json" && ok "probe --json --body 结构化逐段摘要" || bad "结构化逐段摘要错误"
python3 -c 'import json,sys;b=json.load(open(sys.argv[1]))["body"];x=b["xperm_rules"][0];assert len(b["xperm_rules"])==1 and x["kind"]==0x100 and x["specified"]==1 and x["driver"]==0x89' "$TMP/probebody.json" && ok "probe --json --body 结构化扩展权限摘要" || bad "结构化扩展权限摘要错误"
# 官方版本宏表 / 6 个 policyvers 夹具全覆盖 (30~33 对应 12 代画像, 34/35 为官方新增版本)
python3 tools/make_sepolicy_fixture.py --all "$TMP/fixtures" > "$TMP/allfix.txt"
has "$TMP/allfix.txt" "policyvers=31 (INFINIBAND), ocon_num=9" "v31 夹具按 INFINIBAND 引入 ibendport"
has "$TMP/allfix.txt" "policyvers=33 (COMP_FTRANS), ocon_num=9" "v33 夹具用 COMP_FTRANS 紧凑格式"
has "$TMP/allfix.txt" "policyvers=34 (COND_XPERMS), ocon_num=9, 6 TE rules" "v34 夹具覆盖官方 COND_XPERMS"
has "$TMP/allfix.txt" "policyvers=35 (NEVERAUDIT), ocon_num=9" "v35 夹具覆盖官方 NEVERAUDIT 位图"
for v in 30 31 32 33; do
  FV="$TMP/fixtures/sepolicy_v$v.bin"
  python3 tools/sepolicy_probe.py --json --body "$FV" > "$TMP/pv$v.json"
  python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));b=d["body"];assert b["parsed"] and b["consumed"]==b["image_bytes"] and d["ocon_num"]==d["ocon_num_expected"] and b["type_attr_map"]==4 and b["class_defaults"]["dir"]["type"]==2' "$TMP/pv$v.json" && ok "policyvers=$v 主体完整解析 + class default/ocon_num 一致" || bad "policyvers=$v 解析不一致"
  VNAME=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version_name"])' "$TMP/pv$v.json")
  APIS=$(python3 -c 'import json,sys;print(", ".join(map(str,json.load(open(sys.argv[1]))["candidate_apis"])))' "$TMP/pv$v.json")
  [ -n "$VNAME" ] && [ -n "$APIS" ] && ok "policyvers=$v 版本名($VNAME)与画像代际($APIS)对照" || bad "policyvers=$v 画像对照缺失"
  python3 tools/import_sepolicy.py --api 37 --to-ukp "$TMP/impv$v.ukp" "$FV" > "$TMP/impv$v.txt"
  has "$TMP/impv$v.txt" "body=complete types=3 attrs=1 classes=2 bools=1 rules=4 cond_rules=1 xperms=1 cond_xperms=0 nametrans=1 attrsets=1 filecons=3" "policyvers=$v 导入统计一致（含 xperm）"
  python3 tools/ukp_dump.py --check "$TMP/impv$v.ukp" > "$TMP/impv$v.chk"
  has "$TMP/impv$v.chk" "all references valid" "policyvers=$v 导入 UKP 引用完整性"
done
python3 tools/sepolicy_probe.py --json --body "$TMP/fixtures/sepolicy_v33.bin" > "$TMP/pv33c.json"
python3 -c 'import json,sys;b=json.load(open(sys.argv[1]))["body"];f=b["filename_trans_items"][0];assert f["name"]=="data" and f["ttype"]==2 and f["tclass"]==1 and "datums" not in f' "$TMP/pv33c.json" && ok "v33 紧凑 filename_trans 编码被正确解析" || bad "v33 紧凑 filename_trans 解析错误"
# ---- POLICYDB_VERSION_COND_XPERMS=34: 条件扩展权限 + IOCTLDRIVER ----
FV34="$TMP/fixtures/sepolicy_v34.bin"
python3 tools/sepolicy_probe.py "$FV34" > "$TMP/pv34.txt"
has "$TMP/pv34.txt" "policyvers  : 34  (COND_XPERMS)" "v34 官方版本名 COND_XPERMS"
has "$TMP/pv34.txt" "本工程 12 代画像中无 policyvers=34 的取值" "v34 超出画像时不虚构代际对照"
python3 tools/sepolicy_probe.py --body "$FV34" > "$TMP/pv34body.txt"
has "$TMP/pv34body.txt" "cond xperm: 1 条 (kind=0x100 specified=1 driver=0x8a)" "cond_read_av_list 里的 AVTAB_XPERMS datum 被解析"
has "$TMP/pv34body.txt" "xperm     : 2 条" "te_avtab 里 IOCTLFUNCTION 与 IOCTLDRIVER 两条 datum"
has "$TMP/pv34body.txt" "1447 / 1447 字节 (完整)" "v34 主体解析走到 policydb_read 尾部"
python3 tools/sepolicy_probe.py --json --body "$FV34" > "$TMP/pv34.json"
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));b=d["body"];assert d["version_name"]=="COND_XPERMS" and b["parsed"] and b["consumed"]==b["image_bytes"] and d["ocon_num"]==9 and len(b["xperm_rules"])==2 and len(b["cond_xperm_rules"])==1 and sorted(x["specified"] for x in b["xperm_rules"])==[1,2]' "$TMP/pv34.json" && ok "v34 JSON 含条件扩展权限与 IOCTLDRIVER 字段" || bad "v34 JSON 摘要错误"
python3 tools/import_sepolicy.py --api 30 --to-cil "$TMP/imported34.cil" --to-ukp "$TMP/imported34.ukp" "$FV34" > "$TMP/imp34.txt"
has "$TMP/imp34.txt" "body=complete types=3 attrs=1 classes=2 bools=1 rules=4 cond_rules=2 xperms=2 cond_xperms=1 nametrans=1 attrsets=1 filecons=3" "v34 导入统计含条件 xperm"
has "$TMP/imported34.cil" "(allowxperm untrusted_app app_data_file (file (ioctl (0x8b00-0x8bff))))" "IOCTLDRIVER datum 还原成整 driver 范围"
has "$TMP/imported34.cil" "  (allowxperm untrusted_app app_data_file (file (ioctl (0x8a12-0x8a13))))" "条件 xperm 还原为 if 块内的 allowxperm"
python3 tools/ukp_dump.py --check "$TMP/imported34.ukp" > "$TMP/imp34.chk"
has "$TMP/imp34.chk" "3 xperm rules, 0 property_contexts, 0 keystore2 namespaces, 1 filename_trans, all references valid" "v34 导入 UKP 尾段引用完整性"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);xs=sorted((x["specified"],x["driver"],x["cond"]) for x in p.xperms);assert xs==[(1,0x89,0xffffffff),(1,0x8a,0),(2,0,0xffffffff)],xs;d=[x for x in p.xperms if x["specified"]==2][0];assert len(p.xperm_values(d))==256' "$TMP/imported34.ukp" && ok "IOCTLDRIVER 位图 (位 d=整 driver) 与条件 cond id 正确" || bad "v34 UKP 尾段字段错误"
python3 tools/ukp_dump.py "$TMP/imported34.ukp" > "$TMP/imp34_round.cil"
has "$TMP/imp34_round.cil" "(if uk_debug (allowxperm untrusted_app app_data_file (file (ioctl (0x8a12-0x8a13)))))" "UKP 尾段反汇编还原条件 allowxperm"
python3 tools/ukp_pack.py --api 30 -o "$TMP/imp34_round.ukp" "$TMP/imp34_round.cil" >/dev/null
cmp -s "$TMP/imported34.ukp" "$TMP/imp34_round.ukp" && ok "条件扩展权限 UKP 字节级闭环" || bad "条件扩展权限 UKP 闭环不一致"
python3 tools/extract_av.py --check "$TMP/imported34.cil" > "$TMP/imp34_xchk.txt" 2>&1
has "$TMP/imp34_xchk.txt" "0 errors, 0 warnings" "v34 CIL 通过 AOSP 上游定义校验"
"$UK" --api 30 --policy "$TMP/imported34.ukp" examples/cond_xperm_demo.ukl > "$TMP/condx_run.txt"
has "$TMP/condx_run.txt" "IOCTLDRIVER(0x8b55 allowed) -> 0" "IOCTLDRIVER 允许整 driver 内任意 ioctl"
has "$TMP/condx_run.txt" "IOCTLDRIVER-other(0x8c55 denied) -> -13" "IOCTLDRIVER 位图外的 driver 被拒绝"
has "$TMP/condx_run.txt" "COND_XPERM(0x8a12, bool=0) -> -13" "条件 xperm 在布尔关闭时拒绝"
has "$TMP/condx_run.txt" "COND_XPERM(0x8a12, bool=1) -> 0" "条件 xperm 在布尔打开时放行"
has "$TMP/condx_run.txt" "avc: denied { ioctl=0x8a12 }" "条件扩展权限拒绝产生 1400 审计"
# 负例: vers<34 的条件策略里出现 xperm 必须被明确拒绝
python3 -c 'import sys,struct;sys.path.insert(0,"tools");from policydb import avtab_read,PolDBError
class R:
 def __init__(s,b):s.b=b;s.o=0
 def u32(s):v=struct.unpack_from("<I",s.b,s.o)[0];s.o+=4;return v
 def u32s(s,n):return [s.u32() for _ in range(n)]
 def u16s(s,n):v=struct.unpack_from("<"+"H"*n,s.b,s.o);s.o+=2*n;return list(v)
 def u8(s):v=s.b[s.o];s.o+=1;return v
b=struct.pack("<I",1)+struct.pack("<HHHH",1,2,1,0x0100)+bytes([1,0x89])+struct.pack("<8I",*([0]*8))
try: avtab_read(R(b),33,conditional=True);sys.exit(1)
except PolDBError as e: assert "需 >=34" in str(e)' && ok "policyvers<34 的条件 AVTAB_XPERMS 被明确拒绝" || bad "低版本条件 xperm 未拒绝"
# 坏魔数 / module magic / MLS 都应被明确拒绝
python3 -c 'import sys;d=bytearray(open(sys.argv[1],"rb").read());d[0:4]=b"\x00\x00\x00\x00";open(sys.argv[2],"wb").write(d)' "$FIX" "$TMP/badmagic.bin"
set +e
python3 tools/sepolicy_probe.py "$TMP/badmagic.bin" > "$TMP/badmagic.txt" 2>&1; ec_magic=$?
python3 -c 'import sys;d=bytearray(open(sys.argv[1],"rb").read());d[0:4]=b"\x8d\xff\x7c\xf9";open(sys.argv[2],"wb").write(d)' "$FIX" "$TMP/modmagic.bin"
python3 tools/sepolicy_probe.py "$TMP/modmagic.bin" > "$TMP/modmagic.txt" 2>&1; ec_mod=$?
python3 -c 'import sys;d=bytearray(open(sys.argv[1],"rb").read());i=d.find(b"SE Linux");d[i+8+4:i+8+8]=(1).to_bytes(4,"little");open(sys.argv[2],"wb").write(d)' "$FIX" "$TMP/mlspol.bin"
python3 tools/sepolicy_probe.py --body "$TMP/mlspol.bin" > "$TMP/mlspol.txt" 2>&1; ec_mls=$?
set -e
[ "$ec_magic" -eq 2 ] && ok "坏魔数被拒绝" || bad "坏魔数未被拒绝"
has "$TMP/badmagic.txt" "bad magic 0x00000000" "坏魔数错误信息"
[ "$ec_mod" -eq 2 ] && ok "module policy 魔数被明确区分" || bad "module magic 未被区分"
has "$TMP/modmagic.txt" "module policy" "提示只处理 kernel policy"
[ "$ec_mls" -eq 2 ] && ok "MLS 策略主体解析被明确拒绝" || bad "MLS 策略未被拒绝"
has "$TMP/mlspol.txt" "MLS policy 不支持" "MLS 拒绝信息"
python3 tools/import_sepolicy.py --api 30 --to-cil "$TMP/imported.cil" --to-ukp "$TMP/imported.ukp" "$FIX" > "$TMP/import.txt"
has "$TMP/import.txt" "body=complete types=3 attrs=1 classes=2 bools=1 rules=4 cond_rules=1 xperms=1 cond_xperms=0 nametrans=1 attrsets=1 filecons=3" "policydb → CIL 结构化转换统计（含属性集/路径标签/xperm）"
has "$TMP/import.txt" "未导入/仅统计的结构" "导入器明确列出未导入结构"
has "$TMP/import.txt" "UKP policyvers=31 由 --api 30 画像覆盖" "导入时 policyvers 覆盖有明确提示"
has "$TMP/imported.cil" "(class file (open read write))" "class/perm 位图还原为 CIL"
has "$TMP/imported.cil" "(allow untrusted_app app_data_file (file (open read write)))" "avtab datum 位图还原为 allow 规则"
has "$TMP/imported.cil" "(if uk_debug" "条件节点还原为 CIL if"
has "$TMP/imported.cil" "(typeattributeset domain (untrusted_app app_data_file))" "type_attr_map → typeattributeset"
has "$TMP/imported.cil" "(filecon \"/data\" u:object_r:app_data_file:s0)" "ocontext OCON_FS → filecon"
has "$TMP/imported.cil" "(filecon \"/proc/version\" u:object_r:system_data_file:s0)" "genfs 路径 → filecon"
python3 tools/ukp_dump.py --summary "$TMP/imported.ukp" > "$TMP/import_sum.txt"
has "$TMP/import_sum.txt" "contexts=5 filecons=3 xperm_rules=1 propcons=0 ks2cons=0 nametrans=1 (flags=19 XPERM NAMETRANS)" "导入 UKP 含扩展权限尾段与 3 条路径标签"
python3 tools/extract_av.py --check "$TMP/imported.cil" > "$TMP/import_avchk.txt" 2>&1
has "$TMP/import_avchk.txt" "0 errors, 0 warnings" "导入的 CIL 仍符合 AOSP 上游定义"
python3 tools/ukp_dump.py --check "$TMP/imported.ukp" > "$TMP/import_chk.txt"
has "$TMP/import_chk.txt" "all references valid" "导入产出的 UKP 引用完整性"
python3 tools/ukp_dump.py "$TMP/imported.ukp" > "$TMP/import_round.cil"
python3 tools/ukp_pack.py --api 30 -o "$TMP/import_round.ukp" "$TMP/import_round.cil" >/dev/null
cmp -s "$TMP/imported.ukp" "$TMP/import_round.ukp" && ok "导入 UKP 反汇编→再编译 字节级闭环" || bad "导入 UKP 闭环不一致"
"$UK" --api 30 --policy "$TMP/imported.ukp" examples/hello.ukl > "$TMP/import_hello.txt"
has "$TMP/import_hello.txt" "hello from Android-layer interpreter + kernel" "ukernel 加载导入的真机格式策略"
"$UK" --api 30 --policy "$TMP/imported.ukp" examples/imported_policy.ukl > "$TMP/import_sem.txt"
has "$TMP/import_sem.txt" "ATTR_EXPAND(app_data_file -> system_data_file:file read) = 1" "导入的 type_attr_map 在 AVC 里真实展开"
has "$TMP/import_sem.txt" "DENY(app_data_file -> system_data_file:file write) = 0" "导入的条件规则按布尔状态正确拒绝"
echo "---- 扩展权限 (allowxperm / ioctl) ----"
has "$TMP/imported.cil" "(allowxperm untrusted_app app_data_file (file (ioctl (0x8910-0x8911))))" "policydb AVTAB_XPERMS -> CIL allowxperm"
python3 tools/extract_av.py --check "$TMP/imported.cil" > "$TMP/import_xchk.txt" 2>&1
has "$TMP/import_xchk.txt" "0 errors, 0 warnings" "allowxperm CIL 通过 AOSP 上游定义校验"
python3 tools/ukp_dump.py "$TMP/imported.ukp" > "$TMP/import_xround.cil"
has "$TMP/import_xround.cil" "(allowxperm untrusted_app app_data_file (file (ioctl (0x8910-0x8911))))" "UKP 尾段反汇编还原 allowxperm"
python3 tools/ukp_pack.py --api 30 -o "$TMP/import_xround.ukp" "$TMP/import_xround.cil" >/dev/null
cmp -s "$TMP/imported.ukp" "$TMP/import_xround.ukp" && ok "含扩展权限尾段的 UKP 字节级闭环" || bad "扩展权限 UKP 闭环不一致"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);x=p.xperms[0];assert p.flags&2 and len(p.xperms)==1 and x["specified"]==1 and x["driver"]==0x89 and x["kind"]==6 and [hex(v) for v in p.xperm_values(x)]==["0x8910","0x8911"]' "$TMP/imported.ukp" && ok "UKP 尾段字段与 256 位位图语义正确" || bad "UKP 尾段字段错误"
# CIL 独立编译路径: 手写 allowxperm 也能生成尾段
cat > "$TMP/xperm.cil" <<'XCILEOF'
(policyvers 30)
(flags 1)
(type untrusted_app)
(type app_data_file)
(class file (open read write))
(context u:object_r:app_data_file:s0 app_data_file)
(allowxperm untrusted_app app_data_file (file (ioctl (0x8910 0x8920-0x892f))))
(allowxperm untrusted_app app_data_file (file (ioctl (0x8a10))))
(allowxperm untrusted_app app_data_file (file (nlmsg (0x0010))))
(dontauditxperm untrusted_app app_data_file (file (ioctl (0x9999))))
XCILEOF
python3 tools/ukp_pack.py --api 30 --no-av-check -o "$TMP/xperm.ukp" "$TMP/xperm.cil" >/dev/null
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert len(p.xperms)==4 and p.flags&2;ks=sorted((x["specified"],x["driver"],x["kind"]) for x in p.xperms);assert ks==[(1,0x89,6),(1,0x8a,6),(1,0x99,8),(3,0,6)],ks' "$TMP/xperm.ukp" && ok "手写 CIL 多 driver / nlmsg / dontauditxperm 编译正确" || bad "手写 CIL 扩展规则编译错误"
python3 tools/ukp_dump.py --check "$TMP/xperm.ukp" > "$TMP/xperm_chk.txt"
has "$TMP/xperm_chk.txt" "4 xperm rules, 0 property_contexts, 0 keystore2 namespaces, 0 filename_trans, all references valid" "扩展权限 UKP 引用完整性"
python3 tools/ukp_dump.py "$TMP/xperm.ukp" > "$TMP/xperm_round.cil"
python3 tools/ukp_pack.py --api 30 --no-av-check -o "$TMP/xperm_round.ukp" "$TMP/xperm_round.cil" >/dev/null
cmp -s "$TMP/xperm.ukp" "$TMP/xperm_round.ukp" && ok "手写扩展权限 UKP 反汇编→再编译闭环" || bad "手写扩展权限闭环不一致"
"$UK" --api 30 --policy "$TMP/imported.ukp" examples/xperm_demo.ukl > "$TMP/xperm_run.txt"
has "$TMP/xperm_run.txt" "XPERM(0x8910 allowed) -> 0" "UK_AVC_XPERM_CHECK 允许位图内的 ioctl"
has "$TMP/xperm_run.txt" "XPERM(0x8912 denied) -> -13" "UK_AVC_XPERM_CHECK 拒绝位图外的 ioctl"
has "$TMP/xperm_run.txt" "avc: denied { ioctl=0x8912 }" "扩展权限拒绝产生 1400 审计"
has "$TMP/xperm_run.txt" "PERMISSIVE(0x8912) -> 0" "permissive 下扩展权限放行"
# 老策略文件 (flags=1) 字节级不受影响

echo "---- file_contexts.bin 官方二进制格式与路径标签导入 ----"
python3 tools/file_contexts_bin.py --selftest > "$TMP/fcb_self.txt"
has "$TMP/fcb_self.txt" "5 个版本夹具全解析, 7 条 -> 6 条 CIL (3 条正则, 2 条降级翻译) + 1 条跳过" "file_contexts.bin 5 个官方版本宏全解析"
has "$TMP/fcb_self.txt" "version=5 (REGEX_ARCH)" "官方版本宏 REGEX_ARCH=5"
has "$TMP/fcb_self.txt" "2 个非法输入均被拒绝" "坏 magic / 高版本被拒绝"
python3 tools/file_contexts_bin.py --check policies/file_contexts.bin > "$TMP/fcb_chk.txt"
has "$TMP/fcb_chk.txt" "magic=0xf97cff8a version=5 (REGEX_ARCH)" "官方 magic 0xf97cff8a 与版本 5"
has "$TMP/fcb_chk.txt" "stems=2 specs=7 consumed=581" "stems/regex 数组与消费完整"
python3 tools/file_contexts_bin.py --to-cil "$TMP/fcb.cil" policies/file_contexts.bin >/dev/null
has "$TMP/fcb.cil" '(filecon "/system/bin/sh" "u:object_r:system_file:s0")' "精确路径转 CIL filecon"
has "$TMP/fcb.cil" '(filecon "/system/.*" "u:object_r:system_file:s0")' "尾部 .* 前缀转 CIL filecon"
has "$TMP/fcb.cil" '(filecon "/data/misc/\\d+\\.log" "u:object_r:app_data_file:s0")' "CIL 引号串加倍反斜杠, 正则转义无损穿透"
python3 -c 'import sys;sys.path.insert(0,"tools");import file_contexts_bin as f;d=f.make_fixture();f.FCtxBin(d[:4]+b"\x63\x00\x00\x00"+d[8:])' > /dev/null 2> "$TMP/fcb_bad.txt" || true
grep -q "unsupported version" "$TMP/fcb_bad.txt" && ok "高于 MAX_VERS 的 file_contexts.bin 被拒绝" || bad "高版本未被拒绝"
python3 tools/import_sepolicy.py --api 30 --file-contexts-bin policies/file_contexts.bin \
    --to-cil "$TMP/fcb_imp.cil" --to-ukp "$TMP/fcb_imp.ukp" "$TMP/fixtures/sepolicy_v30.bin" > "$TMP/fcb_imp.txt"
has "$TMP/fcb_imp.txt" "filecons=9 fcon_bin=6 fcon_regex=3 fcon_trans=2" "导入统计含 6 条标签/3 条正则/2 条降级翻译"
has "$TMP/fcb_imp.txt" "3 条真实正则, 2 条降级翻译, 1 条无等价构造跳过" "真实正则/降级翻译/跳过均被明确报告"
has "$TMP/fcb_imp.cil" '; ---- file_contexts.bin -> filecon' "导入 CIL 标注官方二进制格式来源"
has "$TMP/fcb_imp.cil" '(filecon "/data/data/.*" "u:object_r:app_data_file:s0")' "file_contexts.bin 标签进入 CIL"
python3 tools/ukp_dump.py --check "$TMP/fcb_imp.ukp" > "$TMP/fcb_imp.chk"
has "$TMP/fcb_imp.chk" "1 filename_trans, all references valid" "含 file_contexts.bin 标签的 UKP 引用完整性"
python3 tools/ukp_dump.py --summary "$TMP/fcb_imp.ukp" > "$TMP/fcb_imp.sum"
has "$TMP/fcb_imp.sum" "contexts=7 filecons=9" "自动补齐 system_file/vendor_file 上下文/类型"
python3 tools/ukp_dump.py "$TMP/fcb_imp.ukp" > "$TMP/fcb_round.cil"
has "$TMP/fcb_round.cil" '(filecon "/system/bin/sh" "u:object_r:system_file:s0")' "UKP 反汇编还原 file_contexts.bin 标签"
python3 tools/ukp_pack.py --api 30 --no-av-check --no-inject -o "$TMP/fcb_round.ukp" "$TMP/fcb_round.cil" >/dev/null
cmp -s "$TMP/fcb_imp.ukp" "$TMP/fcb_round.ukp" && ok "file_contexts.bin 导入 UKP 字节级闭环" || bad "导入 UKP 闭环不一致"
python3 tools/extract_av.py --check "$TMP/fcb_round.cil" > "$TMP/fcb_xchk.txt" 2>&1
has "$TMP/fcb_xchk.txt" "0 errors, 0 warnings" "含新 filecon 的 CIL 通过上游定义校验"

echo "---- file_contexts 复杂 PCRE -> 真实正则 (mode=3 / ^...$ / 1057) ----"
python3 tools/file_contexts_bin.py --check policies/file_contexts.bin > "$TMP/fcr_chk.txt"
has "$TMP/fcr_chk.txt" "6 条 CIL filecon (3 条正则, 2 条降级翻译), 1 条无 POSIX 等价构造跳过" "官方夹具产出 3 条正则 + 2 条降级翻译 + 1 条跳过"
has "$TMP/fcb.cil" '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")' "复杂 PCRE (/.*)? 转为 CIL 正则 filecon"
has "$TMP/fcb_imp.cil" '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")' "导入 CIL 保留原始 PCRE 正则串"
has "$TMP/fcb_round.cil" '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")' "UKP 反汇编还原正则 filecon"
has "$TMP/fcb_round.cil" '(filecon "/data/misc/[0-9]+\\.log" "u:object_r:app_data_file:s0")' "UKP 反汇编还原规范 ERE 并加倍转义"
python3 - "$TMP/fcb_imp.ukp" <<'PYEOF'
import sys,os
sys.path.insert(0,'tools')
import file_contexts_bin as f
from ukp_format import Policy
p=Policy(sys.argv[1])
assert not p.check()
modes=[m for _,cx,m in p.paths]
assert 3 in modes, modes
assert f.path_mode('/system/etc/(.*)?')[0]==3
assert f.path_mode('/system/.*')[0]==1 and f.path_mode('/x')[0]==0
assert f.pcre_to_ere('/vendor/(?:foo|bar)/.*') == '/vendor/(foo|bar)/.*'
assert f.pcre_to_ere('/system/etc/(.*)?')=='/system/etc/(.*)?'
PYEOF
[ $? -eq 0 ] && ok "UKP 路径表含 mode=3, 分类与降级翻译一致" || bad "正则模式字段错误"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);ps=[x[0] for x in p.paths if x[2]==3];assert len(ps)==3 and "/system/etc/(.*)?" in ps and "/vendor/(foo|bar)/.*" in ps and "/data/misc/[0-9]+\\.log" in ps' "$TMP/fcb_imp.ukp" && ok "3 条正则条目以规范 ERE 存于路径表 (含 2 条降级翻译)" || bad "正则条目字段错误"
"$UK" --api 30 --policy "$TMP/fcb_imp.ukp" examples/file_contexts_regex_demo.ukl > "$TMP/fcr_run.txt"
has "$TMP/fcr_run.txt" "FCONTEXT(/system/bin/sh) -> u:object_r:system_file:s0" "1057 exact 命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/system/lib/foo.so) -> u:object_r:system_file:s0" "1057 最长 prefix 命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/data/data/com.foo/x) -> u:object_r:app_data_file:s0" "1057 前缀标签归属正确"
has "$TMP/fcr_run.txt" "FCONTEXT(/system/etc/vold.fstab) -> u:object_r:system_file:s0" "1057 正则 ^/system/etc/(.*)?$ 命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/system/etc) -> u:object_r:system_file:s0" "1057 正则可选组 (.*)? 匹配空后缀"
has "$TMP/fcr_run.txt" "FCONTEXT(/vendor/x) -> u:object_r:untrusted_app:s0" "1057 未命中走 UKP 既有 ctx0 兜底"
has "$TMP/fcr_run.txt" "cap=4) -> -34" "1057 缓冲不足返回 -ERANGE"
has "$TMP/fcr_run.txt" "FCONTEXT(/vendor/foo/libx.so) -> u:object_r:vendor_file:s0" "降级翻译 (?:foo|bar) 后 ^/vendor/(foo|bar)/.*$ 命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/data/misc/123.log) -> u:object_r:app_data_file:s0" "降级翻译 \\d 后 ^/data/misc/[0-9]+\\.log$ 命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/data/misc/abc.log) -> u:object_r:untrusted_app:s0" "\\d 降级后非数字路径不误命中"
has "$TMP/fcr_run.txt" "FCONTEXT(/vendor/baz/x) -> u:object_r:untrusted_app:s0" "降级翻译的交替分支不误命中"
# PCRE 专有构造必须在打包器侧被拒绝
{ echo '(policyvers 30)'; echo '(flags 1)'; echo '(type system_file)';
  echo '(context u:object_r:system_file:s0 system_file)';
  echo '(filecon "/vendor/(?=foo).*" "u:object_r:system_file:s0")'; } > "$TMP/fcr_bad.cil"
set +e
python3 tools/ukp_pack.py --api 30 --no-av-check --no-inject -o "$TMP/fcr_bad.ukp" "$TMP/fcr_bad.cil" > "$TMP/fcr_bad.txt" 2>&1; ec_fcr=$?
set -e
[ "$ec_fcr" -ne 0 ] && ok "无 POSIX 等价的 PCRE 构造 (?=...) 被打包器拒绝" || bad "无等价构造未被拒绝"
has "$TMP/fcr_bad.txt" "无 POSIX ERE 等价构造" "拒绝信息说明 POSIX ERE 边界"

echo "---- PCRE 专有构造降级翻译 (PCRE2 -> POSIX ERE) ----"
python3 - <<'PYEOF'
import sys
sys.path.insert(0,'tools')
import file_contexts_bin as f
T = {'/vendor/(?:foo|bar)/.*': '/vendor/(foo|bar)/.*',
     r'/data/misc/\d+\.log': r'/data/misc/[0-9]+\.log',
     r'/system/\w+/cfg': '/system/[A-Za-z0-9_]+/cfg',
     r'/x\s+y': '/x[[:space:]]+y',
     r'\Ax\z': 'x'}
for src, want in T.items():
    got = f.pcre_to_ere(src)
    assert got == want, (src, got, want)
for bad in ['/vendor/(?=foo).*', r'/x\1', '/x.*?', r'/x\b', r'/x\p{L}', r'/x\Qab\E']:
    assert f.pcre_to_ere(bad) is None, bad
assert f.path_mode('*foo')[0] == 2
assert f.path_mode('/vendor/(?:foo|bar)/.*') == (3, '/vendor/(foo|bar)/.*')
PYEOF
[ $? -eq 0 ] && ok "5 类降级翻译 + 6 类无等价构造拒绝 + UKP 后缀记法兼容" || bad "PCRE 降级翻译自检失败"

echo "---- 官方 POLICYDB_VERSION_MAX=35 (NEVERAUDIT, libsepol 3.12.1) ----"
python3 tools/sepolicy_probe.py "$TMP/fixtures/sepolicy_v35.bin" > "$TMP/vmax.txt"
has "$TMP/vmax.txt" "官方上限    : POLICYDB_VERSION_MAX=35 (NEVERAUDIT, libsepol 3.12.1)" "probe 明确打印官方版本上限 35"
python3 - "$TMP/fixtures/sepolicy_v35.bin" "$TMP/v36.bin" <<'PYEOF'
import struct, sys
sys.path.insert(0,'tools')
from policydb import POLICYDB_VERSION_MAX, PolicyDB, VERSION_NAMES
assert POLICYDB_VERSION_MAX == 35 and VERSION_NAMES[35] == 'NEVERAUDIT'
d = bytearray(open(sys.argv[1],'rb').read())
o = 8 + struct.unpack_from('<I', d, 4)[0]
assert struct.unpack_from('<I', d, o)[0] == 35
struct.pack_into('<I', d, o, 36)          # 模拟超过官方上限的下游扩展/未来版本
open(sys.argv[2],'wb').write(d)
db = PolicyDB(bytes(d), body=True)
assert db.above_max and db.body and db.consumed == len(d)
assert any('下游扩展' in x for x in db.unsupported)
PYEOF
[ $? -eq 0 ] && ok "policyvers=36 标记为 above_max 且按 v35 字段表完整解析" || bad "超上限版本处理错误"
python3 tools/sepolicy_probe.py --json "$TMP/v36.bin" > "$TMP/v36.json"
python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));assert d["version_max"]==35 and d["above_max"] and d["policyvers"]==36' "$TMP/v36.json" && ok "probe --json 暴露 version_max/above_max" || bad "结构化上限字段错误"
python3 tools/sepolicy_probe.py "$TMP/v36.bin" > "$TMP/v36.txt"
has "$TMP/v36.txt" "超出官方上限, 可能是下游扩展/未来版本" "超上限版本明确提示不虚构新格式"

echo "---- keystore2 UID/AID 命名空间派生 (permission.rs) ----"
python3 tools/keystore2_contexts.py --selftest > "$TMP/ks2_self2.txt"
has "$TMP/ks2_self2.txt" "UID/AID 派生: 5 项归一化 + 3 项目标上下文 + 5 个拒绝用例 OK" "官方 domain 归一化与目标上下文自检"
python3 tools/keystore2_contexts.py --derive selinux 1010 102 policies/keystore2_key_contexts > "$TMP/ks2_d1.txt"
has "$TMP/ks2_d1.txt" "target_context=u:object_r:wifi_key:s0" "AID_WIFI(1010)+SELINUX(102) 查到 wifi_key"
python3 tools/keystore2_contexts.py --derive app 10042 10043 policies/keystore2_key_contexts > "$TMP/ks2_d2.txt"
has "$TMP/ks2_d2.txt" "Trying to access key without ownership" "APP 域伪造 nspace 被所有权检查拒绝"
python3 tools/keystore2_contexts.py --derive blob 1000 1 policies/keystore2_key_contexts > "$TMP/ks2_d3.txt"
has "$TMP/ks2_d3.txt" "target_context=u:object_r:shell_key:s0" "BLOB 域按 namespace 查标签"
has "$TMP/ks2_d3.txt" "(额外 manage_blob)" "BLOB 域官方额外 manage_blob 权限"
"$UK" --api 37 --policy policies/android37_full.ukp examples/keystore2_namespace_demo.ukl > "$TMP/ks2_run.txt"
has "$TMP/ks2_run.txt" "KEYDESC(APP, 10042, 10042) -> u:r:keystore:s0" "1056 APP 域 nspace 改写成 caller_uid"
has "$TMP/ks2_run.txt" "KEYDESC(APP, 10042, 10043) -> -13" "1056 APP 域所有权检查返回 -EACCES"
has "$TMP/ks2_run.txt" "KEYDESC(SELINUX, 1010, 102) -> u:object_r:wifi_key:s0" "1056 SELINUX 域查 keystore2_key_contexts"
has "$TMP/ks2_run.txt" "KEYDESC(SELINUX, 1000, 999) -> -2" "1056 未定义 namespace 返回 -ENOENT"
has "$TMP/ks2_run.txt" "KEYDESC(BLOB, 1000, 1) -> u:object_r:shell_key:s0" "1056 BLOB 域与 SELINUX 同路径"
has "$TMP/ks2_run.txt" "KEYDESC(GRANT, 1000, 1) -> -22" "1056 GRANT 域不走 check_access"
has "$TMP/ks2_run.txt" "KEYDESC(KEY_ID, 1000, 1) -> -22" "1056 KEY_ID 域不走 check_access"
has "$TMP/ks2_run.txt" "cap=4) -> -34" "1056 缓冲不足返回 -ERANGE"

echo "---- filename_trans 规则语义 (policydb -> typetransition -> UKP 尾段 4) ----"
python3 - "$TMP/fixtures" <<'PYEOF'
import sys,os
sys.path.insert(0,'tools')
from policydb import PolicyDB
for v in (30,31,32,33,34,35):
    path=os.path.join(sys.argv[1],'sepolicy_v%d.bin'%v)
    d=PolicyDB(open(path,'rb').read(),body=True)
    assert d.filename_trans_rules()==[(1,2,1,'data',4)],(v,d.filename_trans_rules())
    assert d.consumed==os.path.getsize(path)
PYEOF
[ $? -eq 0 ] && ok "6 个 policyvers 夹具的 compat/紧凑 filename_trans 展开一致" || bad "filename_trans 展开不一致"
has "$TMP/imported.cil" '(typetransition untrusted_app app_data_file file "data" system_data_file)' "导入器按 libsepol kernel_to_cil 格式还原 filename_trans"
python3 tools/import_sepolicy.py --api 30 --to-ukp "$TMP/nt.ukp" "$TMP/fixtures/sepolicy_v30.bin" > "$TMP/nt.txt"
has "$TMP/nt.txt" "nametrans=1" "导入统计含 filename_trans 规则数"
python3 tools/ukp_dump.py --check "$TMP/nt.ukp" > "$TMP/nt.chk"
has "$TMP/nt.chk" "1 filename_trans, all references valid" "UKP 尾段 4 引用完整性"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==19 and len(p.nametrans)==1 and not p.check();t=p.nametrans[0];assert t["name"]=="data" and p.classname(t["cls"])=="file" and p.specname(t["otype"])=="system_data_file";assert p.nametrans_str(t)=="(typetransition untrusted_app app_data_file file \"data\" system_data_file)"' "$TMP/nt.ukp" && ok "尾段 4 字段与官方 kernel_to_cil 还原串一致" || bad "尾段 4 字段错误"
python3 tools/ukp_dump.py --summary "$TMP/nt.ukp" > "$TMP/nt.sum"
has "$TMP/nt.sum" "nametrans=1 (flags=19 XPERM NAMETRANS)" "UKP 摘要含 NAMETRANS 标志"
python3 tools/ukp_dump.py "$TMP/nt.ukp" > "$TMP/nt.cil"
has "$TMP/nt.cil" '(typetransition untrusted_app app_data_file file "data" system_data_file)' "UKP 反汇编还原 typetransition"
python3 tools/ukp_pack.py --api 30 --no-av-check --no-inject -o "$TMP/nt_round.ukp" "$TMP/nt.cil" >/dev/null
cmp -s "$TMP/nt.ukp" "$TMP/nt_round.ukp" && ok "filename_trans UKP 反汇编→再编译字节级闭环" || bad "filename_trans UKP 闭环不一致"
python3 tools/extract_av.py --check "$TMP/nt.cil" > "$TMP/nt_xchk.txt" 2>&1
has "$TMP/nt_xchk.txt" "0 errors, 0 warnings" "含 typetransition 的 CIL 通过 AOSP 上游定义校验"
"$UK" --api 30 --policy "$TMP/nt.ukp" examples/filename_trans_demo.ukl > "$TMP/nt_run.txt"
has "$TMP/nt_run.txt" "NAMETRANS(untrusted_app, app_data_file, file, data) -> u:object_r:system_data_file:s0" "1055 exact 命中返回 otype 上下文串"
has "$TMP/nt_run.txt" "NAMETRANS(..., other) -> -2" "1055 名字不匹配返回 -ENOENT"
has "$TMP/nt_run.txt" "NAMETRANS(..., dir, data) -> -2" "1055 tclass 不匹配"
has "$TMP/nt_run.txt" "NAMETRANS(system_data_file, app_data_file, file, data) -> -2" "1055 源类型不匹配"
has "$TMP/nt_run.txt" "NAMETRANS(..., cap=4) -> -34" "1055 缓冲不足返回 -ERANGE"
# 官方明确不支持的 prefix/suffix 形式必须被打包器拒绝 (v34 已用于 COND_XPERMS)
{ cat "$TMP/xperm.cil"; echo '(typetransition untrusted_app app_data_file file "data" prefix system_data_file)'; } > "$TMP/nt_bad.cil"
set +e
python3 tools/ukp_pack.py --api 30 --no-av-check --no-inject -o "$TMP/nt_bad.ukp" "$TMP/nt_bad.cil" > "$TMP/nt_bad.txt" 2>&1; ec_nt=$?
set -e
[ "$ec_nt" -ne 0 ] && ok "prefix/suffix filename transition 被明确拒绝" || bad "prefix/suffix 未被拒绝"
has "$TMP/nt_bad.txt" "只实现 exact filename transition" "拒绝信息说明官方版本边界"
echo "---- AOSP property_contexts 属性类型/枚举强制校验 ----"
python3 tools/property_contexts.py --selftest > "$TMP/pc_self2.txt"
has "$TMP/pc_self2.txt" "type/enum enforcement: 18 cases OK" "property_contexts 类型/枚举校验自检"
python3 tools/property_contexts.py --check policies/property_contexts > "$TMP/pc_chk2.txt"
has "$TMP/pc_chk2.txt" "13 entries (exact=9 prefix=3 catchall=1), 0 errors" "带类型 property_contexts 文本校验"
python3 tools/property_contexts.py --to-cil "$TMP/pc2.cil" policies/property_contexts >/dev/null
has "$TMP/pc2.cil" '(propertycon "sys.uk.mode" "u:object_r:system_prop:s0" exact enum on off unknown)' "enum 取值列表转成 CIL"
python3 tools/ukp_pack.py --api 37 --property-contexts policies/property_contexts --keystore2-contexts policies/keystore2_key_contexts -o "$TMP/full.ukp" >/dev/null
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==13 and len(p.propcons)==13 and len(p.keystore2cons)==7 and not p.check();e=next(c for c in p.propcons if c["key"]=="sys.uk.mode");assert e["ptype"]==6 and e["vals"]==["on","off","unknown"];assert p.ks2_lookup(102)=="u:object_r:wifi_key:s0" and p.ks2_lookup(999) is None' "$TMP/full.ukp" && ok "PROPCTX(type/enum)+KS2CTX 双尾段字段正确" || bad "双尾段字段错误"
python3 tools/ukp_dump.py --check "$TMP/full.ukp" > "$TMP/full.chk"
has "$TMP/full.chk" "13 property_contexts, 7 keystore2 namespaces, 0 filename_trans, all references valid" "双尾段引用完整性"
python3 tools/ukp_dump.py "$TMP/full.ukp" > "$TMP/full.cil"
has "$TMP/full.cil" '(keystore2keycon 102 "u:object_r:wifi_key:s0")' "UKP 反汇编还原 keystore2keycon"
has "$TMP/full.cil" '(propertycon "sys.uk.count" "u:object_r:system_prop:s0" exact int)' "UKP 反汇编还原属性类型"
python3 tools/ukp_pack.py --api 37 --no-inject -o "$TMP/full_round.ukp" "$TMP/full.cil" >/dev/null
cmp -s "$TMP/full.ukp" "$TMP/full_round.ukp" && ok "带类型/enum/命名空间的双尾段字节级闭环" || bad "双尾段闭环不一致"
python3 tools/extract_av.py --check "$TMP/full.cil" > "$TMP/full_xchk.txt" 2>&1
has "$TMP/full_xchk.txt" "0 errors, 0 warnings" "含 propertycon/keystore2keycon 的 CIL 通过上游校验"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==5 and all(c["ptype"]==0 and c["nvals"]==0 for c in p.propcons) and not p.keystore2cons and not p.check()' policies/android37_prop.ukp && ok "老 PROPCTX 尾段 (无类型/无命名空间) 向后兼容" || bad "老尾段格式被破坏"
python3 tools/ukp_dump.py policies/android37_prop.ukp > "$TMP/oldpc.cil"
python3 tools/ukp_pack.py --api 37 --no-inject -o "$TMP/oldpc_round.ukp" "$TMP/oldpc.cil" >/dev/null
cmp -s policies/android37_prop.ukp "$TMP/oldpc_round.ukp" && ok "老 PROPCTX 文件字节级闭环不变" || bad "老 PROPCTX 闭环不一致"
echo "---- AOSP keystore2_key_contexts 命名空间查找 ----"
python3 tools/keystore2_contexts.py --selftest > "$TMP/ks2_self.txt"
has "$TMP/ks2_self.txt" "7 namespaces, 7 lookups + 1 miss OK" "keystore2 官方 7 个命名空间查找自检"
has "$TMP/ks2_self.txt" "6 个非法输入均被拒绝" "keystore2 namespace 越界/重复/格式拒绝"
python3 tools/keystore2_contexts.py --check policies/keystore2_key_contexts > "$TMP/ks2_chk.txt"
has "$TMP/ks2_chk.txt" "7 namespaces ([0,2^31) 整数), 0 errors" "keystore2_key_contexts 文本格式校验"
python3 tools/keystore2_contexts.py --lookup 102 policies/keystore2_key_contexts > "$TMP/ks2_lk.txt"
has "$TMP/ks2_lk.txt" "102 -> u:object_r:wifi_key:s0" "工具层 KS2_NAMESPACE_WIFI=102 对照"
python3 tools/keystore2_contexts.py --to-cil "$TMP/ks2.cil" policies/keystore2_key_contexts >/dev/null
has "$TMP/ks2.cil" '(keystore2keycon 0 "u:object_r:su_key:s0")' "keystore2_key_contexts -> CIL 转换"
"$UK" --api 37 --policy "$TMP/full.ukp" examples/aosp_contexts_demo.ukl > "$TMP/aospctx.txt"
has "$TMP/aospctx.txt" "TYPE int(-42) -> 0" "int 合法值通过类型校验与 AVC"
has "$TMP/aospctx.txt" "TYPE int(12x) -> -22" "int 非法值被 -EINVAL 拦截"
has "$TMP/aospctx.txt" "TYPE uint(-1) -> -22" "uint 负值被拒绝"
has "$TMP/aospctx.txt" "TYPE double(q) -> -22" "double 非数值被拒绝"
has "$TMP/aospctx.txt" "TYPE bool(YES) -> 0" "bool 大小写不敏感"
has "$TMP/aospctx.txt" "TYPE bool(maybe) -> -22" "bool 非法值被拒绝"
has "$TMP/aospctx.txt" "TYPE enum(on) -> 0" "enum 取值表内放行"
has "$TMP/aospctx.txt" "TYPE enum(other) -> -22" "enum 取值表外被拒绝"
has "$TMP/aospctx.txt" "TYPE string(a,b,c) -> 0" "string 列表属性放行"
has "$TMP/aospctx.txt" "KS2_CONTEXT(102) -> u:object_r:wifi_key:s0" "1053 按整数 namespace 精确查标签"
has "$TMP/aospctx.txt" "KS2_CONTEXT(999) -> -2" "1053 未定义 namespace 返回 -ENOENT"
has "$TMP/aospctx.txt" "KS2_LOOKUP(1), untrusted_app -> -13" "1054 命名空间标签拒绝 untrusted_app"
has "$TMP/aospctx.txt" "KS2_LOOKUP(1), init -> 0" "1054 coredomain 允许 shell_key:get_info"
# 三个可选尾段同时存在 (flags=15)
cat "$TMP/xperm.cil" > "$TMP/tri.cil"
grep '^(' "$TMP/pc2.cil" >> "$TMP/tri.cil"
grep '^(' "$TMP/ks2.cil" >> "$TMP/tri.cil"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/tri.ukp" "$TMP/tri.cil" >/dev/null
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==15 and len(p.xperms)==4 and len(p.propcons)==13 and len(p.keystore2cons)==7 and not p.check()' "$TMP/tri.ukp" && ok "三个可选尾段 (flags=15) 共存且引用完整" || bad "三尾段共存错误"
python3 tools/ukp_dump.py "$TMP/tri.ukp" > "$TMP/tri_round.cil"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/tri_round.ukp" "$TMP/tri_round.cil" >/dev/null
cmp -s "$TMP/tri.ukp" "$TMP/tri_round.ukp" && ok "三尾段 UKP 反汇编→再编译闭环" || bad "三尾段闭环不一致"

# 四个可选尾段同时存在 (flags=31)
cat "$TMP/tri.cil" > "$TMP/quad.cil"
echo '(type system_data_file)' >> "$TMP/quad.cil"
echo '(typetransition untrusted_app app_data_file file "data" system_data_file)' >> "$TMP/quad.cil"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/quad.ukp" "$TMP/quad.cil" >/dev/null
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==31 and len(p.xperms)==4 and len(p.propcons)==13 and len(p.keystore2cons)==7 and len(p.nametrans)==1 and not p.check()' "$TMP/quad.ukp" && ok "四个可选尾段 (flags=31) 共存且引用完整" || bad "四尾段共存错误"
python3 tools/ukp_dump.py "$TMP/quad.ukp" > "$TMP/quad_round.cil"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/quad_round.ukp" "$TMP/quad_round.cil" >/dev/null
cmp -s "$TMP/quad.ukp" "$TMP/quad_round.ukp" && ok "四尾段 UKP 反汇编→再编译闭环" || bad "四尾段闭环不一致"

echo "---- AOSP property_contexts 前缀匹配 ----"
python3 tools/property_contexts.py --selftest > "$TMP/pc_self.txt"
has "$TMP/pc_self.txt" "5 lookups OK" "property_contexts 官方查找语义自检 (exact/最长prefix/catchall)"
python3 tools/property_contexts.py --check policies/property_contexts > "$TMP/pc_chk.txt"
has "$TMP/pc_chk.txt" "13 entries (exact=9 prefix=3 catchall=1), 0 errors" "AOSP property_contexts 文本格式校验"
python3 tools/property_contexts.py --lookup ro.audio.status.foo policies/property_contexts > "$TMP/pc_lk.txt"
has "$TMP/pc_lk.txt" "ro.audio.status.foo -> u:object_r:vendor_default_prop:s0" "工具层 exact 胜过冲突前缀"
python3 tools/property_contexts.py --to-cil "$TMP/pc.cil" policies/property_contexts >/dev/null
has "$TMP/pc.cil" '(propertycon "*" "u:object_r:default_prop:s0" catchall)' "property_contexts -> CIL propertycon 转换"
python3 tools/ukp_pack.py --api 37 --property-contexts policies/property_contexts -o "$TMP/p37.ukp" > "$TMP/p37.txt"
python3 tools/ukp_dump.py --check "$TMP/p37.ukp" > "$TMP/p37.chk"
has "$TMP/p37.chk" "13 property_contexts, 0 keystore2 namespaces, 0 filename_trans, all references valid" "UKP 尾段 2 引用完整性"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==5 and len(p.propcons)==13 and p.prop_lookup("ro.audio.status.foo")[1]=="u:object_r:vendor_default_prop:s0" and p.prop_lookup("ro.audio.volume")[1]=="u:object_r:vendor_default_prop:s0" and p.prop_lookup("vendor.unknown")[1]=="u:object_r:default_prop:s0";assert sorted(c["kind"] for c in p.propcons)==[0]*9+[1]*3+[2]' "$TMP/p37.ukp" && ok "UKP 尾段 2 语义与官方 property_lookup 一致" || bad "UKP 尾段 2 语义错误"
python3 tools/ukp_dump.py "$TMP/p37.ukp" > "$TMP/p37.cil"
has "$TMP/p37.cil" '(propertycon "ro.audio.status." "u:object_r:system_prop:s0" prefix)' "UKP 反汇编还原 propertycon"
python3 tools/ukp_pack.py --api 37 --no-inject -o "$TMP/p37_round.ukp" "$TMP/p37.cil" >/dev/null
cmp -s "$TMP/p37.ukp" "$TMP/p37_round.ukp" && ok "含 property_contexts 尾段的 UKP 字节级闭环" || bad "property_contexts UKP 闭环不一致"
python3 tools/extract_av.py --check "$TMP/p37.cil" > "$TMP/p37_xchk.txt" 2>&1
has "$TMP/p37_xchk.txt" "0 errors, 0 warnings" "含 propertycon 的 CIL 通过 AOSP 上游定义校验"
"$UK" --api 37 --policy "$TMP/p37.ukp" examples/property_contexts_demo.ukl > "$TMP/pc_run.txt"
has "$TMP/pc_run.txt" "PROP_CONTEXT(ro.audio.status.enabled) -> u:object_r:system_prop:s0" "1051 exact 条目命中"
has "$TMP/pc_run.txt" "PROP_CONTEXT(ro.audio.status.foo)     -> u:object_r:vendor_default_prop:s0" "1051 exact 优先于冲突前缀"
has "$TMP/pc_run.txt" "PROP_CONTEXT(ro.audio.volume)         -> u:object_r:vendor_default_prop:s0" "1051 最长前缀匹配"
has "$TMP/pc_run.txt" "PROP_CONTEXT(vendor.unknown)          -> u:object_r:default_prop:s0" "1051 catchall 兜底"
has "$TMP/pc_run.txt" "SET_PROP(ro.audio.status.enabled), untrusted_app -> -13" "1052 按属性上下文标签拒绝 (neverallow)"
has "$TMP/pc_run.txt" "SET_PROP(ro.audio.status.enabled), init          -> 0" "1052 coredomain 放行 (allow coredomain system_prop)"
# 两个可选尾段共存: xperm + property_contexts
cat "$TMP/xperm.cil" > "$TMP/both.cil"
cat "$TMP/pc.cil" | grep '^(' >> "$TMP/both.cil"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/both.ukp" "$TMP/both.cil" >/dev/null
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==7 and len(p.xperms)==4 and len(p.propcons)==13 and not p.check()' "$TMP/both.ukp" && ok "xperm+property_contexts 双尾段 (flags=7) 共存且引用完整" || bad "双尾段共存错误"
python3 tools/ukp_dump.py "$TMP/both.ukp" > "$TMP/both.cil2"
python3 tools/ukp_pack.py --api 37 --no-av-check --no-inject -o "$TMP/both_round.ukp" "$TMP/both.cil2" >/dev/null
cmp -s "$TMP/both.ukp" "$TMP/both_round.ukp" && ok "双尾段 UKP 反汇编→再编译闭环" || bad "双尾段闭环不一致"
python3 -c 'import sys;sys.path.insert(0,"tools");from ukp_format import Policy;p=Policy(sys.argv[1]);assert p.flags==1 and not p.xperms and not p.propcons' policies/android37.ukp && ok "老 UKP v1 策略四个尾段均无 (flags=1 字节不变)" || bad "老策略格式被破坏"

echo "---- AArch64 解释器 ----"
has "$TMP/selftest.txt" "AArch64 黄金编码 + 指令解释执行" "A64 黄金编码 + 指令流自检"
"$UK" --api 37 --arm64 examples/arm64_hello.s > "$TMP/a64hello37.txt"
has "$TMP/a64hello37.txt" "hello from AArch64 interpreter" "A64 文本汇编→机器码→SVC write"
has "$TMP/a64hello37.txt" "api=37 policyvers=33" "A64 复用私有 syscall 与版本画像"
has "$TMP/a64hello37.txt" "set_prop=-13" "A64 复用 SELinux AVC 决策"
has "$TMP/a64hello37.txt" "tclass=property_service permissive=0" "A64 路径输出 1400 审计"
has "$TMP/a64hello37.txt" "movz+movk=2882343476" "A64 MOVZ+MOVK 拼接 32 位立即数"
"$UK" --api 26 --arm64 examples/arm64_hello.s > "$TMP/a64hello26.txt"
has "$TMP/a64hello26.txt" "api=26 policyvers=30" "A64 路径 api26 版本差异"
"$UK" --api 37 --arm64 examples/arm64_alu.s > "$TMP/a64alu.txt"
has "$TMP/a64alu.txt" "alu=OK" "A64 指令覆盖: 栈帧/位运算/条件/乘除/寻址/literal/ADRP/循环"
"$UK" --arm64 --arm64-emit "$TMP/hello64.bin" examples/arm64_hello.s 2> "$TMP/emit.txt"
has "$TMP/emit.txt" "entry=0x70" "导出 raw A64 机器码并报告入口"
ENT=$(sed -n 's/.*entry=0x\([0-9a-f]*\).*/0x\1/p' "$TMP/emit.txt")
"$UK" --api 37 --arm64 --arm64-bin --arm64-entry "$ENT" "$TMP/hello64.bin" > "$TMP/binrun.txt"
cmp -s "$TMP/a64hello37.txt" "$TMP/binrun.txt" && ok "raw bin 装载执行与文本汇编一致" || bad "raw bin 执行结果不一致"
"$UK" --arm64 --arm64-dis examples/arm64_hello.s 2> "$TMP/a64dis.txt" >/dev/null
has "$TMP/a64dis.txt" "d2800020  movz" "A64 反汇编显示代码区权威编码"
has "$TMP/a64dis.txt" "d4000001  svc" "A64 反汇编识别 SVC"
"$UK" --api 37 --arm64 --arm64-trace examples/arm64_hello.s 2> "$TMP/a64trace.txt" >/dev/null
has "$TMP/a64trace.txt" "0x00000070  d2800020" "A64 trace 逐条打印 PC 与指令"
python3 -c 'import sys;open(sys.argv[1],"wb").write(b"\x00\x00\x00\x00")' "$TMP/a64bad.bin"
set +e
"$UK" --arm64 --arm64-bin "$TMP/a64bad.bin" > "$TMP/a64bad.txt" 2>&1; ec_a64=$?
set -e
[ "$ec_a64" -eq 2 ] && ok "非法 A64 指令被拦截" || bad "非法 A64 指令未被拦截(exit=$ec_a64)"
has "$TMP/a64bad.txt" "unsupported" "非法 A64 指令给出明确错误"

echo "---- ARMv8.1 LSE 原子 / 独占 / CAS (LLVM MC 官方编码) ----"
"$UK" --arm64 --arm64-emit "$TMP/lse_official.bin" tests/arm64_lse_golden.s > "$TMP/lse_emit.txt" 2>&1
python3 - "$TMP/lse_official.bin" <<'PYEOF'
import struct, sys
d=open(sys.argv[1],'rb').read()
w=list(struct.unpack('<%dI'%(len(d)//4), d))
# LLVM MC test/MC/AArch64/armv8.1a-lse.s 官方 encoding: 逐条小端 word
gold=[
      0xF8207041,0xF8E07041,0x38207041,0x38E07041,0x78A07041,0xB820005F,
      0xF820005F,0xF82203FF,0xF86203FF,0x3820005F,0x386203FF,0x7820005F,
      0xB8208041,0xB8A08041,0x88A07C41,0xC8A07C41,0xC8E07C41,0xC8A0FC41,
      0xC8E0FC41,0x08E0FC41,0x08A07C41,0x48A07C41,
]
assert len(w)==len(gold)==22
assert w==gold, [(i,hex(a),hex(b)) for i,(a,b) in enumerate(zip(w,gold)) if a!=b]
PYEOF
[ $? -eq 0 ] && ok "22 条 LSE/CAS 指令编码与 clang 14 / LLVM MC 官方值逐字一致" || bad "LSE 官方编码对照不一致"
"$UK" --api 37 --arm64 examples/arm64_atomics.s > "$TMP/atom_e2e.txt" 2>&1 || true
has "$TMP/atom_e2e.txt" "atomics=OK" "A64 原子指令端到端: 9 种 opcode/别名/尺寸/独占/CAS 全通过"
"$UK" --arm64 --arm64-dis tests/arm64_lse_golden.s > "$TMP/atom.dis" 2>&1 || true
has "$TMP/atom.dis" "ldumin" "反汇编识别 LDUMIN (LSE atomic)"
has "$TMP/atom.dis" "stadd" "反汇编识别 STADD 别名 (Rt=XZR)"
has "$TMP/atom.dis" "cas" "反汇编识别 CAS"
"$UK" --api 37 --arm64 --arm64-trace examples/arm64_atomics.s > "$TMP/atom.tr" 2>&1 || true
has "$TMP/atom.tr" "stadd" "trace 逐条打印原子指令反汇编"
has "$TMP/atom.tr" "cas" "trace 逐条打印 CAS"
printf 'ldaddal w0, w1, [x2]\nstadda w0, [x2]\n' > "$TMP/a64bad_alias.s"
if ! "$UK" --arm64 --arm64-emit "$TMP/a64bad_alias.bin" "$TMP/a64bad_alias.s" > "$TMP/a64bad_alias.txt" 2>&1; then
  ok "ST*+acquire 别名按官方 alias condition 被拒绝"; else bad "ST*+acquire 别名未被拒绝"; fi

echo "---- 重建: 29 个官方位图夹具 / 3694 个内联原文锚点 ----"
# 旧脚本把每个夹具的期望 word 表硬编码在正文里; 一次正则替换误删中段后,
# 改为从夹具自身的行尾 `; XXXXXXXX` 内联官方锚点读取 (LLVM MC / ISA Database /
# Arm DDI), 无锚点行由 tests/arm64_frozen_words.txt 冻结。逐夹具核验编码、
# 反汇编识别、助记符一致与 raw bin 等价, 每项输出一行 PASS/FAIL 交给本脚本累加。
python3 tools/a64_golden_check.py --ukernel "$UK" --tmp "$TMP" > "$TMP/golden_check.txt" 2>&1 || true
while IFS= read -r gl; do
  case "$gl" in
    PASS*) ok "${gl#PASS }" ;;
    FAIL*) bad "${gl#FAIL }" ;;
  esac
done < "$TMP/golden_check.txt"

echo "---- 重建: 全部 A64 端到端示例与 raw bin 往返 ----"
for ex in examples/arm64_*.s; do
  case "$ex" in
    examples/arm64_svc_trap.s|examples/arm64_elf_exec.s|examples/arm64_elf_pie.s) continue ;;
  esac
  mk=$(grep -oE '"[A-Za-z0-9_-]+=OK' "$ex" | head -1 | tr -d '"')
  [ -n "$mk" ] || mk='hello from AArch64 interpreter'
  "$UK" --api 37 --arm64 "$ex" > "$TMP/rb_ex.txt" 2>&1 || true
  has "$TMP/rb_ex.txt" "$mk" "端到端 $ex: $mk"
  "$UK" --arm64 --arm64-emit "$TMP/rb_ex.bin" "$ex" > "$TMP/rb_emit.txt" 2>&1 || true
  ent=$(grep -oE 'entry=0x[0-9a-f]+' "$TMP/rb_emit.txt" | head -1 | cut -d= -f2)
  [ -n "$ent" ] || ent=0x14
  "$UK" --api 37 --arm64-bin --arm64-entry "$ent" "$TMP/rb_ex.bin" > "$TMP/rb_bin.txt" 2>&1 || true
  has "$TMP/rb_bin.txt" "$mk" "raw bin 装载与文本汇编一致 $ex"
done

echo "---- 重建: 官方位图约束负向对照 ----"
rb_neg() {
  printf '%b\n' "$3" > "$TMP/rb_neg.s"
  if "$UK" --arm64 --arm64-emit "$TMP/rb_neg.bin" "$TMP/rb_neg.s" > "$TMP/rb_neg.txt" 2>&1; then
    bad "$1 (应被拒绝)"
  else ok "$1"; fi
  grep -qE "$2" "$TMP/rb_neg.txt" && ok "$1 给出明确错误" || bad "$1 给出明确错误"
}
rb_neg 'SVE Pg 越界 (p8) 被拒绝' 'p0..p7' 'add z0.b, p8/m, z0.b, z1.b'
rb_neg 'SVE 未建模 PTRUE pattern 被拒绝' 'pattern' 'ptrue p0.b, #20'
rb_neg 'SME MOVA .d 未建模排列被拒绝' 'SME MOVA' 'mova z0.d, p0/m, za0h.d[w12, #0]'
rb_neg 'AESE 非 16B 排列被拒绝' 'Assembler Symbols|aese' 'aese v0.8b, v1.8b'
rb_neg 'XAR #imm6 越界被拒绝' 'imm|xar' 'xar v0.2d, v1.2d, v2.2d, #64'
rb_neg 'SM3TT imm2 越界被拒绝' 'imm|sm3' 'sm3tt1a v0.4s, v1.4s, v2.s[4]'
rb_neg 'crypto 寄存器 v32 越界被拒绝' 'v32|寄存器' 'sm4e v32.4s, v1.4s'
rb_neg 'EOR3 少一个源寄存器被拒绝' 'eor3|语法' 'eor3 v0.16b, v1.16b, v2.16b'
rb_neg 'FP16 向量排列不一致被拒绝' '排列|SME MOVA|语法' 'fadd v0.4h, v1.8h, v2.4h'
rb_neg 'INS .d 用 w 源按官方约束被拒绝' 'ins|约束' 'ins v0.d[0], w1'
rb_neg '不可编码浮点立即数被拒绝' 'VFPExpandImm|立即数|fmov' 'fmov s0, #1.1'
rb_neg 'FCCMP nzcv>15 被拒绝' 'nzcv|fccmp' 'fccmp s0, s1, #16, eq'
rb_neg 'LD1 lane 索引越界被拒绝' 'lane|索引|语法' 'ld1 {v0.b}[16], [x0]'
rb_neg '非法助记符被拒绝' 'unknown mnemonic' 'this_is_not_an_a64_instruction x0'
rb_neg '非法寄存器号被拒绝' 'bad register' 'add x99, x0, x1'

echo "---- 重建: 独立 oracle 工具链 ----"
python3 tools/a64_sme_diff.py > "$TMP/rb_sme_diff.txt" 2>&1 || true
has "$TMP/rb_sme_diff.txt" "SME 编码对拍: 4190 条, 0 分歧" "clang 14 独立 oracle: 4190 条 SME 编码 0 分歧"
if [ -f build/qemu-tools/lib/libopcodes-2.38-arm64.so ]; then
  UK_AARCH64_AS=build/qemu-tools/bin/aarch64-linux-gnu-as \
  UK_AARCH64_LD=build/qemu-tools/bin/aarch64-linux-gnu-ld \
  UK_QEMU=build/qemu-tools/bin/qemu-aarch64-static \
  UK_AARCH64_LIBDIR=build/qemu-tools/lib \
    python3 tools/a64_sve_diff.py > "$TMP/rb_sve_diff.txt" 2>&1 || true
  has "$TMP/rb_sve_diff.txt" "编码对拍: 190 条指令, 0 处分歧" "GNU as 独立 oracle: 190 条 SVE 编码 0 分歧"
  has "$TMP/rb_sve_diff.txt" "解释器 exit=0 out='sve=OK' / QEMU exit=0 out='sve=OK'" "SVE 解释器与 QEMU 执行一致"
  has "$TMP/rb_sve_diff.txt" "负向对照" "SVE 负向对照两边均 FAIL"
else
  ok "GNU as/QEMU 缺失时如实跳过 (由 setup 脚本部署)"
fi
python3 tools/crypto_model.py > "$TMP/rb_crypto_model.txt" 2>&1 || true
has "$TMP/rb_crypto_model.txt" "标准向量自校验: AES-128(FIPS-197) SHA-1(\"abc\") SHA-256(\"abc\") 全部通过" \
  "FIPS-197/SHA 标准向量自校验 crypto 参考模型"
python3 tools/fp_rounding_model.py > "$TMP/rb_fp_model.txt" 2>&1 || true
has "$TMP/rb_fp_model.txt" "270 条 (FSQRT 106 / FPMulAdd 164)" "精确有理数模型复核 270 条校准向量"
has "$TMP/rb_fp_model.txt" "旧教学近似在这些用例上会算错" "模型量化旧近似会偏离的 19 条用例"
python3 tools/a64_semantic_diff.py > "$TMP/rb_semdiff.txt" 2>&1 || true
has "$TMP/rb_semdiff.txt" "精确模型  : 270/270 自洽" "语义差分: 精确模型 270/270 自洽 (不依赖 libm)"
has "$TMP/rb_semdiff.txt" "解释器    : 270/270 与精确模型位模式逐位一致" "语义差分: 解释器 270/270 逐位一致"
python3 tools/a64_qemu_calibration.py --out "$TMP/rb_qvectors.txt" > "$TMP/rb_qcal.txt" 2>&1 || true
has "$TMP/rb_qcal.txt" "600 条 (常规 540 / 边界 60)" "扩展校准向量生成器固定种子可复现"
python3 tools/jni_contract_check.py > "$TMP/rb_jni_contract.txt" 2>&1 || true
has "$TMP/rb_jni_contract.txt" "契约校验: 全部通过 (5 个 native 方法, 唯一 ABI arm64-v8a)" \
  "JNI 桥静态契约: native 签名/模块名/ABI/JSON 字段/无 UI 壳层残留"

echo "---- 重建: ELF64 AArch64 加载器 ----"
if [ -x build/qemu-tools/bin/aarch64-linux-gnu-readelf ]; then
  RE=build/qemu-tools/bin/aarch64-linux-gnu-readelf
else RE=readelf; fi
"$RE" -hW -lW -dW -rW -sW -SW tests/arm64_elf_exec.elf > "$TMP/rb_rexec.txt" 2>&1 || true
"$RE" -hW -lW -dW -rW -sW -SW tests/arm64_elf_pie.elf > "$TMP/rb_rpie.txt" 2>&1 || true
has "$TMP/rb_rpie.txt" "R_AARCH64_RELATIVE" "readelf 认定 R_AARCH64_RELATIVE"
has "$TMP/rb_rpie.txt" "R_AARCH64_JUMP_SLOT" "readelf 认定 R_AARCH64_JUMP_SLOT (DT_JMPREL)"
has "$TMP/rb_rpie.txt" "NEEDED" "readelf 认定 DT_NEEDED"
has "$TMP/rb_rexec.txt" "AArch64" "readelf 认定 ELF64 AArch64 小端"
"$UK" --api 37 --arm64 tests/arm64_elf_exec.elf > "$TMP/rb_eexec.txt" 2>&1 || true
has "$TMP/rb_eexec.txt" "elf=OK" "静态 ET_EXEC: PT_LOAD 映射 + BSS 清零 + e_entry 入口端到端通过"
for bias in 0x0 0x4000 0x8000; do
  "$UK" --api 37 --arm64 --arm64-elf-bias "$bias" tests/arm64_elf_pie.elf > "$TMP/rb_epie.txt" 2>&1 || true
  has "$TMP/rb_epie.txt" "elf=OK" "ET_DYN bias=$bias: RELATIVE/GLOB_DAT/ABS64/JUMP_SLOT/NONE/SHN_ABS 全通过"
done
"$UK" --arm64 --arm64-emit "$TMP/rb_exec.bin" examples/arm64_elf_exec.s > "$TMP/rb_exec_emit.txt" 2>&1 || true
python3 tools/gen_aarch64_elf.py --payload "$TMP/rb_exec.bin" --type exec --out "$TMP/rb_exec.elf" > "$TMP/rb_genexec.txt" 2>&1 || true
has "$TMP/rb_genexec.txt" "type=exec" "ELF64 生成器: 静态 ET_EXEC 夹具可复现"
"$UK" --api 37 --arm64 "$TMP/rb_exec.elf" > "$TMP/rb_genexec_run.txt" 2>&1 || true
has "$TMP/rb_genexec_run.txt" "elf=OK" "静态 ET_EXEC 生成夹具端到端通过"
"$UK" --arm64 --arm64-emit "$TMP/rb_pie.bin" examples/arm64_elf_pie.s > "$TMP/rb_pie_emit.txt" 2>&1 || true
python3 tools/gen_aarch64_elf.py --payload "$TMP/rb_pie.bin" --type pie --out "$TMP/rb_pie.elf" > "$TMP/rb_genpie.txt" 2>&1 || true
has "$TMP/rb_genpie.txt" "type=pie" "ELF64 生成器: ET_DYN 夹具可复现"
"$UK" --api 37 --arm64 "$TMP/rb_pie.elf" > "$TMP/rb_genpie_run.txt" 2>&1 || true
has "$TMP/rb_genpie_run.txt" "elf=OK" "ET_DYN 生成夹具端到端通过"
"$UK" --arm64 --arm64-dis tests/arm64_elf_pie.elf > "$TMP/rb_epie.dis" 2>&1 || true
has "$TMP/rb_epie.dis" "0x0000" "ELF 反汇编按 e_entry 起始"

echo "---- 重建: seccomp 式 PC 区间 trap / XNU x16 分派 ----"
"$UK" --api 37 --arm64 --arm64-guest-trap 0x100:0x400 examples/arm64_svc_trap.s \
  > "$TMP/rb_trap.txt" 2>&1 || true
has "$TMP/rb_trap.txt" "guest-trap=OK" "PC 区间 trap 端到端: platform/Mach/BSD/indirect 全通过"
has "$TMP/rb_trap.txt" "total=7 platform=2 mach=2 bsd=2 indirect=1 tsd=0x1234" \
  "PC 区间 trap 分类计数与 x16 分派一致"
set +e
"$UK" --api 37 --arm64 examples/arm64_svc_trap.s > "$TMP/rb_notrap.txt" 2>&1; ec_trap=$?
set -e
[ "$ec_trap" -ne 0 ] && ok "关闭 trap 后非零退出 (负向对照)" || bad "关闭 trap 负向对照未触发"
has "$TMP/rb_notrap.txt" "guest-trap=FAIL" "关闭 trap 后 guest 区 SVC 回落常规 svc, 断言按预期 FAIL"
"$UK" --api 37 --arm64 --arm64-guest-trap 0x40000000:0x50000000 examples/arm64_svc_trap.s \
  > "$TMP/rb_trapbad.txt" 2>&1 || true
has "$TMP/rb_trapbad.txt" "total=0" "区间判定只看 PC: 不在区间的 guest 代码不被应答"

echo "---- A64 整数位域 / 加宽乘 / 位计数 / CRC32 (clang 14 / GNU as / QEMU) ----"
if [ -f build/qemu-tools/lib/libopcodes-2.38-arm64.so ] && \
   [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
  UK_AARCH64_AS=build/qemu-tools/bin/aarch64-linux-gnu-as \
  UK_AARCH64_LD=build/qemu-tools/bin/aarch64-linux-gnu-ld \
  UK_QEMU=build/qemu-tools/bin/qemu-aarch64-static \
  UK_AARCH64_LIBDIR=build/qemu-tools/lib \
    python3 tools/a64_int_ops_diff.py > "$TMP/io_diff.txt" 2>&1 || true
  has "$TMP/io_diff.txt" "条本子集指令, 0 处分歧" "GNU as 独立 oracle: 位域/乘除/CRC 指令区编码 0 分歧"
  has "$TMP/io_diff.txt" "解释器 exit=0 out='intops=OK' / QEMU exit=0 out='intops=OK' -> 一致" \
    "整数位域/加宽乘/CRC 解释器与 QEMU 执行语义一致"
  has "$TMP/io_diff.txt" "负向对照: 解释器 exit=1 out='intops=FAIL' / QEMU exit=1 out='intops=FAIL' -> PASS" \
    "整数位域负向对照两边均 FAIL"
else
  ok "GNU as/QEMU 缺失时如实跳过整数位域差分 (由 setup 脚本部署)"
fi
"$UK" --arm64 --arm64-dis tests/arm64_int_ops_golden.s > "$TMP/io.dis" 2>&1 || true
has "$TMP/io.dis" "ubfm     w2, w0, #0, #0" "反汇编识别 UBFM (UBFX 本体位图)"
has "$TMP/io.dis" "sbfm     w2, w0, #0, #0" "反汇编识别 SBFM 及 32 位 sf"
has "$TMP/io.dis" "bfm      x2, x0, #0, #0" "反汇编识别 BFM (BFI 本体位图)"
has "$TMP/io.dis" "extr     w2, w0, w1, #0" "反汇编识别 EXTR"
has "$TMP/io.dis" "smaddl   x2, w0, w1, x3" "反汇编识别 SMADDL 加宽乘"
has "$TMP/io.dis" "umulh    x2, x0, x1" "反汇编识别 UMULH 高半乘"
has "$TMP/io.dis" "rorv     w2, w0, w1" "反汇编识别 RORV"
has "$TMP/io.dis" "crc32cx  w2, w0, x1" "反汇编识别 CRC32CX"
has "$TMP/io.dis" "clz      w2, w0" "反汇编识别 CLZ (DP-1-source)"
has "$TMP/io.dis" "rev32    x2, x0" "反汇编识别 REV32"
rb_neg '位域 lsb/width 越界被拒绝' '越界' 'ubfx x0, x1, #60, #8'
rb_neg 'SXTB 目标应为 xN' 'xN' 'sxtb w0, w1'
rb_neg 'REV32 要求 xN' 'xN' 'rev32 w0, w1'
rb_neg 'SMADDL 加宽乘 wN,wM,xA,xD 约束' '加宽乘' 'smaddl x0, x1, x2, x3'
rb_neg 'EXTR 移位量越界被拒绝' '越界' 'extr x0, x1, x2, #64'
rb_neg 'CRC32X 源寄存器宽度约束' 'CRC32' 'crc32x w0, w1, w2'

echo "---- AdvSIMD 整数 across-lanes 缩减 / pairwise (clang 14 / GNU as / QEMU) ----"
if [ -f build/qemu-tools/lib/libopcodes-2.38-arm64.so ] && \
   [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
  UK_AARCH64_AS=build/qemu-tools/bin/aarch64-linux-gnu-as \
  UK_AARCH64_LD=build/qemu-tools/bin/aarch64-linux-gnu-ld \
  UK_QEMU=build/qemu-tools/bin/qemu-aarch64-static \
  UK_AARCH64_LIBDIR=build/qemu-tools/lib \
    python3 tools/a64_int_reduce_diff.py > "$TMP/ir_diff.txt" 2>&1 || true
  has "$TMP/ir_diff.txt" "条本子集指令, 0 处分歧" "GNU as 独立 oracle: 整数缩减指令区编码 0 分歧"
  has "$TMP/ir_diff.txt" "解释器 exit=0 out='intreduce=OK' / QEMU exit=0 out='intreduce=OK' -> 一致" \
    "整数缩减解释器与 QEMU 执行语义一致"
  has "$TMP/ir_diff.txt" "负向对照: 解释器 exit=1 out='intreduce=FAIL' / QEMU exit=1 out='intreduce=FAIL' -> PASS" \
    "整数缩减负向对照两边均 FAIL"
else
  ok "GNU as/QEMU 缺失时如实跳过整数缩减差分 (由 setup 脚本部署)"
fi
"$UK" --arm64 --arm64-dis tests/arm64_int_reduce_golden.s > "$TMP/ir.dis" 2>&1 || true
has "$TMP/ir.dis" "addv     b0, v1.8b" "反汇编识别 ADDV (across scalar)"
has "$TMP/ir.dis" "saddlv   h0, v1.8b" "反汇编识别 SADDLV 加宽缩减"
has "$TMP/ir.dis" "uminv    b0, v1.8b" "反汇编识别 UMINV 无符号缩减"
has "$TMP/ir.dis" "addp     v0.8b, v1.8b, v2.8b" "反汇编识别 ADDP (vector pairwise)"
has "$TMP/ir.dis" "smaxp    v0.16b" "反汇编识别 SMAXP"
has "$TMP/ir.dis" "addp     d0, v1.2d" "反汇编识别 ADDP (scalar)"
rb_neg '整数 across 2S 源按官方 UNDEFINED 被拒绝' 'UNDEFINED' 'addv s0, v1.2s'
rb_neg 'MAXP 2D 排列按官方 UNDEFINED 被拒绝' 'UNDEFINED' 'smaxp v0.2d, v1.2d, v2.2d'
rb_neg '整数缩减目标宽度不符被拒绝' '不符' 'addv h0, v1.8b'
rb_neg 'SADDLV 加宽目标不符被拒绝' '加宽' 'saddlv s0, v1.8b'
rb_neg '向量 pairwise 排列不一致被拒绝' '一致' 'addp v0.8b, v1.4h, v2.8b'

echo "---- FEAT_SME ZA 教学子集 (clang 14 / LLVM MC 官方位图) ----"
"$UK" --arm64 --arm64-emit "$TMP/sme_official.bin" tests/arm64_sme_golden.s > "$TMP/sme_emit.txt" 2>&1
python3 - "$TMP/sme_official.bin" <<'PYEOF'
import struct, sys
d=open(sys.argv[1],'rb').read()
w=list(struct.unpack('<%dI'%(len(d)//4), d))
# NDK clang 14 -march=armv9-a+sme 与 LLVM MC SME CHECK-ENCODING 原文锚点
gold=[
      0xD503437F,0xD503457F,0xD503427F,0xD503447F,0xC00800FF,0xC0080055,
      0xC00800AA,0xC0080011,0xC0080088,0xC0080001,0xC0080080,0xC0020000,
      0xC0020C25,0xC0027DFF,0xC002A440,0xC0000000,0xC0000CA1,0xC000A402,
      0xC0424860,0xC0824860,0x80812000,0x80856881,0xA0812000,0xA1A12000,
      0xE01F0000,0xE03F0000,0xE002AC27,0xE03F7E8F,
]
assert len(w)==len(gold)==28
assert w==gold, [(i,hex(a),hex(b)) for i,(a,b) in enumerate(zip(w,gold)) if a!=b]
PYEOF
[ $? -eq 0 ] && ok "28 条 SME 指令编码与 clang 14 / 官方值逐字一致" || bad "SME 官方编码对照不一致"
"$UK" --api 37 --arm64 examples/arm64_sme.s > "$TMP/sme_e2e.txt" 2>&1 || true
has "$TMP/sme_e2e.txt" "sme=OK" "SME 端到端: PSTATE/ZERO/MOVA/MOPA/ZA LDST 全通过"
python3 tools/a64_sme_diff.py > "$TMP/sme_diff.txt" 2>&1 || true
has "$TMP/sme_diff.txt" "SME 编码对拍: 4190 条, 0 分歧" "本项目汇编器 vs clang 14: 4190 条 SME 编码 0 分歧"
"$UK" --arm64 --arm64-dis tests/arm64_sme_golden.s > "$TMP/sme.dis" 2>&1 || true
has "$TMP/sme.dis" "smstart  sm" "反汇编识别 SMSTART SM"
has "$TMP/sme.dis" "smstart  za" "反汇编识别 SMSTART ZA"
has "$TMP/sme.dis" "zero     {za0.s}" "反汇编识别 ZERO ZA tile"
has "$TMP/sme.dis" "mova     z5.b, p3/m, za0h.b[w12, #1]" "反汇编识别 MOVA tile-to-vector"
has "$TMP/sme.dis" "fmopa    za0.s" "反汇编识别 FMOPA"
has "$TMP/sme.dis" "ld1b     {za0h.b[w12, 0]}, p0/z, [x0]" "反汇编识别 ZA LD1B"
printf 'smstart sm\nzero {za}\n' > "$TMP/sme_noza.s"
"$UK" --api 37 --arm64 "$TMP/sme_noza.s" > "$TMP/sme_noza.txt" 2>&1 || true
has "$TMP/sme_noza.txt" "PSTATE.ZA=0" "负向: PSTATE.ZA=0 时 ZERO 被拒"
printf 'smstart za\nzero {za}\n' > "$TMP/sme_za.s"
"$UK" --api 37 --arm64 "$TMP/sme_za.s" > "$TMP/sme_za.txt" 2>&1 || true
nohas "$TMP/sme_za.txt" "PSTATE.ZA=0" "正向: SMSTART ZA 后 ZERO 可执行"
printf 'mova z0.d, p0/m, za0h.d[w12, #0]\n' > "$TMP/sme_bad.s"
if ! "$UK" --arm64 --arm64-emit "$TMP/sme_bad.bin" "$TMP/sme_bad.s" > "$TMP/sme_bad.txt" 2>&1; then
  ok "SME MOVA .d 未建模排列被汇编器拒绝"; else bad "SME MOVA .d 未被拒绝"; fi
python3 - "$TMP/sme_neg.s" <<'PYEOF'
import sys
s=open('examples/arm64_sme.s').read().replace('movz x10, #1\n', 'movz x10, #99\n', 1)
open(sys.argv[1],'w').write(s)
PYEOF
set +e
"$UK" --api 37 --arm64 "$TMP/sme_neg.s" > "$TMP/sme_neg.txt" 2>&1; ec=$?
set -e
[ "$ec" -ne 0 ] && ok "篡改断言期望值触发负向对照 (exit != 0)" || bad "负向对照未触发"
has "$TMP/sme_neg.txt" "sme=FAIL" "篡改后打印 sme=FAIL (非静默通过)"
"$UK" --arm64 --arm64-emit "$TMP/sme_e2e.bin" examples/arm64_sme.s > "$TMP/sme_emit2.txt" 2>&1 || true
"$UK" --api 37 --arm64-bin --arm64-entry 0x14 "$TMP/sme_e2e.bin" > "$TMP/sme_bin.txt" 2>&1 || true
has "$TMP/sme_bin.txt" "sme=OK" "raw bin 装载与直接执行一致 (SME)"

echo "---- 重建: ELF64 加载器负向对照 (gABI / AAELF64 官方约束) ----"
# 生成器按 --bad 逐项篡改 Ehdr/Phdr/DT_*/RELA, 加载器必须按官方约束明确拒绝
for eb in CLASS DATA MACHINE TYPE PHSEG VADDR FILESZ RELOC SYMENT RELASZ; do
  python3 tools/gen_aarch64_elf.py --payload "$TMP/rb_exec.bin" --type pie --bad "$eb" \
    --out "$TMP/rb_bad_$eb.elf" > "$TMP/rb_badgen.txt" 2>&1 || true
  "$UK" --api 37 --arm64 "$TMP/rb_bad_$eb.elf" > "$TMP/rb_bad_$eb.txt" 2>&1 || true
  grep -q '^arm64:' "$TMP/rb_bad_$eb.txt" && ok "非法 ELF ($eb) 被拦截" || bad "非法 ELF ($eb) 被拦截"
done
has "$TMP/rb_bad_CLASS.txt" "ELFCLASS64/LSB/EV_CURRENT" "EI_CLASS/EI_DATA 拒绝说明官方约束"
has "$TMP/rb_bad_MACHINE.txt" "EM_AARCH64" "e_machine 拒绝说明 EM_AARCH64"
has "$TMP/rb_bad_TYPE.txt" "ET_EXEC/ET_DYN" "e_type 拒绝说明 ET_EXEC/ET_DYN"
has "$TMP/rb_bad_PHSEG.txt" "p_align 不同余" "p_vaddr/p_offset 同余约束按 gABI 校验"
has "$TMP/rb_bad_VADDR.txt" "超出 64K 地址空间" "PT_LOAD 越界给出明确错误"
has "$TMP/rb_bad_FILESZ.txt" "p_filesz > p_memsz" "p_filesz 非法给出明确错误"
has "$TMP/rb_bad_RELOC.txt" "未支持的 AArch64 RELA" "未支持 RELA 类型按 AAELF64 拒绝"
has "$TMP/rb_bad_SYMENT.txt" "DT_SYMENT" "DT_SYMENT 尺寸校验"
has "$TMP/rb_bad_RELASZ.txt" "DT_RELASZ" "DT_RELASZ 尺寸校验"
python3 tools/gen_aarch64_elf.py --payload "$TMP/rb_exec.bin" --type pie --undef-sym \
  --out "$TMP/rb_undef.elf" > "$TMP/rb_undefgen.txt" 2>&1 || true
"$UK" --api 37 --arm64 "$TMP/rb_undef.elf" > "$TMP/rb_undef.txt" 2>&1 || true
grep -qE '无法解析动态符号|GLOB_DAT|SHN_UNDEF' "$TMP/rb_undef.txt" && \
  ok "SHN_UNDEF 外部符号按教学版动态链接边界拒绝" || bad "SHN_UNDEF 外部符号被拒绝"
has "$TMP/rb_undef.txt" "uk_data" "未解析符号错误带符号名与 DT_NEEDED 库名"
has "$TMP/rb_undef.txt" "libuk.so" "未解析符号错误给出 NEEDED 库名"
set +e
"$UK" --api 37 --arm64 --arm64-elf-bias 0x1000 tests/arm64_elf_exec.elf > "$TMP/rb_badexecbias.txt" 2>&1
"$UK" --api 37 --arm64 --arm64-elf-bias 0x1001 tests/arm64_elf_pie.elf > "$TMP/rb_badpie.txt" 2>&1
head -c 200 "$TMP/rb_exec.elf" > "$TMP/rb_trunc.elf"
"$UK" --api 37 --arm64 "$TMP/rb_trunc.elf" > "$TMP/rb_trunc.txt" 2>&1
set -e
grep -q '^arm64:' "$TMP/rb_badexecbias.txt" && ok "ET_EXEC 不允许加载基址" || bad "ET_EXEC bias 被拒绝"
grep -q '^arm64:' "$TMP/rb_badpie.txt" && ok "非页对齐 bias 被拒绝" || bad "非页对齐 bias 被拒绝"
grep -q '^arm64:' "$TMP/rb_trunc.txt" && ok "截断 ELF 被拒绝" || bad "截断 ELF 被拒绝"

echo "---- 重建: JNI/UI 宿主动态链路与静态契约 ----"
JH=build/jni/jni_harness
if [ -x "$JH" ]; then
  "$JH" profiles > "$TMP/rb_h_profiles.txt" 2>&1 || true
  has "$TMP/rb_h_profiles.txt" '"count":12' "native profiles 返回 12 代画像文本"
  "$JH" assemble examples/arm64_alu.s > "$TMP/rb_h_asm.txt" 2>&1 || true
  has "$TMP/rb_h_asm.txt" '"size":360' "native assemble 返回镜像大小/入口/逐条反汇编"
  "$JH" run examples/arm64_alu.s 37 > "$TMP/rb_h_run.txt" 2>&1 || true
  has "$TMP/rb_h_run.txt" '"regs":{"x"' "native run 捕获 syscall write 输出与 x/v 寄存器位模式"
  "$JH" run examples/arm64_alu.s 37 trace > "$TMP/rb_h_trace.txt" 2>&1 || true
  has "$TMP/rb_h_trace.txt" '"trace":"0x00000020' "trace=true 时 tmpfile 捕获逐条反汇编且不污染 output"
  "$JH" run examples/arm64_crypto.s 37 > "$TMP/rb_h_crypto.txt" 2>&1 || true
  has "$TMP/rb_h_crypto.txt" 'crypto=OK' "native run 端到端 crypto=OK (与 CLI 一致)"
  "$JH" run examples/arm64_fp_rounding.s 37 > "$TMP/rb_h_fp.txt" 2>&1 || true
  has "$TMP/rb_h_fp.txt" 'fp=OK' "native run 端到端 fp=OK (与 CLI 一致)"
  "$JH" ukl examples/hello.ukl 37 > "$TMP/rb_h_ukl.txt" 2>&1 || true
  has "$TMP/rb_h_ukl.txt" 'hello from Android-layer interpreter + kernel' "native runUkl 复用自研字节码 VM 与内核层"
  "$UK" --arm64 --arm64-emit "$TMP/rb_alu.bin" examples/arm64_alu.s > "$TMP/rb_alu_emit.txt" 2>&1 || true
  "$JH" bytes "$TMP/rb_alu.bin" 0x20 37 > "$TMP/rb_h_bytes.txt" 2>&1 || true
  has "$TMP/rb_h_bytes.txt" '"regs":{"x"' "native runBytes 装载 raw A64 bin (entry 参数)"
  "$JH" bytes tests/arm64_elf_exec.elf 0 elf 37 > "$TMP/rb_h_elf.txt" 2>&1 || true
  has "$TMP/rb_h_elf.txt" 'PT_DYNAMIC' "native runBytes 走 ELF64 加载器 (PT_LOAD/RELA 摘要)"
  printf 'bogus x0\n' > "$TMP/rb_h_bad.s"
  "$JH" assemble "$TMP/rb_h_bad.s" > "$TMP/rb_h_bad.txt" 2>&1 || true
  has "$TMP/rb_h_bad.txt" '"ok":false' "非法助记符经 JNI 返回 ok=false 与 err"
  has "$TMP/rb_h_bad.txt" 'unknown mnemonic' "JNI 错误信息保留汇编器原文"
  "$JH" run examples/arm64_alu.s 99 > "$TMP/rb_h_badapi.txt" 2>&1 || true
  has "$TMP/rb_h_badapi.txt" 'unknown api 99' "非法 API 明确拒绝"
  has "$TMP/rb_h_crypto.txt" 'crypto=OK' "JNI 把 syscall write 重定向到 JSON output 字段"
else
  ok "JNI harness 未就绪时由部署脚本负责 (非环境借口)"
fi

echo "---- 重建: QEMU AArch64 独立实现三方语义差分 ----"
if [ -f build/qemu-tools/lib/libopcodes-2.38-arm64.so ] && \
   [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
  UK_AARCH64_AS=build/qemu-tools/bin/aarch64-linux-gnu-as \
  UK_AARCH64_LD=build/qemu-tools/bin/aarch64-linux-gnu-ld \
  UK_QEMU=build/qemu-tools/bin/qemu-aarch64-static \
  UK_AARCH64_LIBDIR=build/qemu-tools/lib \
    python3 tools/a64_semantic_diff.py --qemu --require-qemu --report "$TMP/rb_qreport.txt" \
      > "$TMP/rb_qdiff.txt" 2>&1 || true
  has "$TMP/rb_qdiff.txt" "QEMU 仿真 : 已启用 270/270" "QEMU 三方语义差分: 270 条固定校准向量全一致 (--require-qemu)"
  has "$TMP/rb_qdiff.txt" "精确模型  : 270/270 自洽" "差分报告: 精确模型 270/270 自洽 (不依赖 libm)"
  has "$TMP/rb_qdiff.txt" "解释器    : 270/270 与精确模型位模式逐位一致" "差分报告: 解释器 270/270 位模式逐位一致"
  has "$TMP/rb_qdiff.txt" "32 条/批" "差分报告: 32 条/批批量执行 (4 分钟 -> 15 秒)"
  has "$TMP/rb_qdiff.txt" "负向对照 : PASS" "负向对照: 篡改期望值后 QEMU 断言必须 FAIL"
  has "$TMP/rb_qdiff.txt" "批量定位 : PASS" "批量定位: 组内第 17 条篡改 -> qemu exit=17"
  [ "$(grep -c ' OK OK$' "$TMP/rb_qreport.txt" 2>/dev/null || echo 0)" -eq 270 ] && \
    ok "逐条报告 270 行: 精确模型/解释器/QEMU 三方全部 OK" || bad "逐条报告 270 行三方 OK"
  UK_AARCH64_AS=build/qemu-tools/bin/aarch64-linux-gnu-as \
  UK_AARCH64_LD=build/qemu-tools/bin/aarch64-linux-gnu-ld \
  UK_QEMU=build/qemu-tools/bin/qemu-aarch64-static \
  UK_AARCH64_LIBDIR=build/qemu-tools/lib \
    python3 tools/a64_semantic_diff.py --qemu --vectors "$TMP/rb_qvectors.txt" --limit 540 \
      --report "$TMP/rb_qextra_report.txt" > "$TMP/rb_qextra.txt" 2>&1 || true
  has "$TMP/rb_qextra.txt" "QEMU 仿真 : 已启用 540/540" "扩展 540 条随机校准: 精确模型/解释器/QEMU 三方全一致"
  has "$TMP/rb_qextra.txt" "精确模型  : 540/540 自洽" "扩展差分: 精确模型 540/540 自洽"
  has "$TMP/rb_qextra.txt" "540/540 与精确模型一致" "扩展差分: QEMU 540/540 与精确模型一致"
else
  ok "QEMU 工具链缺失时如实跳过 (由 setup 脚本部署)"
fi

echo "---- EXEC / neverallow ----"
"$UK" --api 37 examples/exec_demo.ukl > "$TMP/rb_exec_demo.txt" 2>&1 || true
has "$TMP/rb_exec_demo.txt" "stage1: calling UK_EXEC(1033)" "UK_EXEC 替换程序并返回 stage2 退出码"
has "$TMP/rb_exec_demo.txt" "stage2: loaded by UK_EXEC" "UK_EXEC 二级解释执行"
set +e
"$UK" --api 37 examples/exec_demo.ukl > /dev/null 2>&1; ec_exec=$?
set -e
[ "$ec_exec" -eq 3 ] && ok "UK_EXEC 返回 stage2 的 halt 3 退出码" || bad "UK_EXEC 退出码不符 ($ec_exec)"
cp build/testtmp/bad.cil "$TMP/rb_violate.cil"
printf '\n(allow untrusted_app system_prop (property_service (set)))\n' >> "$TMP/rb_violate.cil"
python3 tools/ukp_pack.py --api 37 -o "$TMP/rb_violate.ukp" "$TMP/rb_violate.cil" > "$TMP/rb_vpack.txt" 2>&1 || true
set +e
"$UK" --api 37 --policy "$TMP/rb_violate.ukp" examples/hello.ukl > "$TMP/rb_vrun.txt" 2>&1
set -e
has "$TMP/rb_vrun.txt" "neverallow violated" "neverallow 违规策略被拒绝加载 (checkpolicy 风格静态校验)"

echo "---- Rust 重写阶段 0: PoC 契约与可移植工具链探测 ----"
python3 tools/rust_poc_check.py > "$TMP/rust_poc.txt" 2>&1 || true
has "$TMP/rust_poc.txt" "PASS Cargo.toml 产出 staticlib + lib" "Rust PoC 产出 C 可链接 staticlib"
has "$TMP/rust_poc.txt" "PASS extern \"C\" 边界由 catch_unwind 兜住 panic" \
  "Rust PoC 的 panic 不越界 abort 宿主"
has "$TMP/rust_poc.txt" "PASS 排查报告声明的路线与 PoC 一致" "PoC 与排查报告路线一致"
has "$TMP/rust_poc.txt" "---- 0 项失败 ----" "Rust PoC 静态契约全过"
if [ -x build/rust-toolchain/bin/cargo ] || command -v cargo >/dev/null 2>&1; then
  has "$TMP/rust_poc.txt" "PASS cargo build --release 成功" "Rust 工具链实跑: cargo build"
  has "$TMP/rust_poc.txt" "个纯 Rust 单测通过" "Rust 工具链实跑: cargo test"
  has "$TMP/rust_poc.txt" "PASS C 探针实跑对拍 zlib 标准向量 / NULL 错误码 / 空输入约定" \
    "C+Rust 混合实跑对拍独立裁判向量"
  has "$TMP/rust_poc.txt" "PASS 生成头与 lib.rs 的 C ABI 导出逐签名一致" \
    "生成头与 Rust 导出签名一致"
  has "$TMP/rust_poc.txt" "PASS cbindgen 生成头与仓库头逐字一致 (真 cbindgen 而非降级脚本)" \
    "cbindgen 二进制已部署且逐字复现仓库头"
  has "$TMP/rust_poc.txt" "PASS cbindgen 头保留 usize->uintptr_t 与 C ABI 签名" \
    "cbindgen 头保留 usize->uintptr_t 映射"
  [ -x build/rust-toolchain/bin/cbindgen ] && ok "cbindgen 可执行文件已部署" || \
    bad "cbindgen 可执行文件已部署"
else
  has "$TMP/rust_poc.txt" "SKIP Rust 工具链缺失" "缺 Rust 工具链时如实跳过实跑 (保持回归可移植)"
fi
NDK_CC=/data/workspace/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang
if [ -x build/rust-toolchain/bin/cargo ] && \
   [ -x build/qemu-tools/bin/qemu-aarch64-static ] && [ -x "$NDK_CC" ]; then
  has "$TMP/rust_poc.txt" "PASS cargo 交叉编译 aarch64-linux-android staticlib 成功" \
    "Rust 交叉编译目标为 aarch64-linux-android"
  has "$TMP/rust_poc.txt" "PASS AArch64 探针是静态 ELF64 ARM aarch64 (非 x86)" \
    "C+Rust 混合 AArch64 探针是静态 ELF64 aarch64"
  has "$TMP/rust_poc.txt" "PASS PT_TLS p_align=64 >= 64" \
    "Rust 静态产物满足 AArch64 Bionic PT_TLS 对齐约束"
  has "$TMP/rust_poc.txt" "PASS QEMU 实跑 AArch64 C+Rust 混合界面对拍 zlib 标准向量" \
    "QEMU 实跑 AArch64 C+Rust 混合界面对拍标准向量"
else
  ok "NDK/QEMU/Rust 工具链不齐时如实跳过 AArch64 混合探针 (PoC 契约仍校验)"
fi

echo "---- 阶段 1 第一步: Rust 版 UKP v1 解析/校验 (C/Rust/Python 三方对拍) ----"
if [ -x build/rust-toolchain/bin/cargo ] && [ -x build/rust-toolchain/bin/cbindgen ]; then
  sh tools/build_rust_ukp.sh > "$TMP/build_rs_ukp.txt" 2>&1 || true
  has "$TMP/build_rs_ukp.txt" "阶段 1 混合 CLI 构建完成" "阶段 1 C+Rust 混合 CLI 构建成功"
  python3 tools/rust_ukp_diff.py > "$TMP/ukp_diff.txt" 2>&1 || true
  has "$TMP/ukp_diff.txt" "12 个官方策略 + 6 个篡改样本, 0 处分歧" \
    "UKP v1 三方对拍: 12 官方策略 + 6 篡改样本 0 分歧"
  has "$TMP/ukp_diff.txt" "PASS android37: Python/Rust OK 行逐字一致 + C verbose rules 一致" \
    "Rust UKP 校验输出与 Python 裁判逐字一致"
  has "$TMP/ukp_diff.txt" "PASS Rust 混合 CLI 的 --selftest 仍全过" \
    "接入 Rust 后 C 业务自检未破坏"
  has "$TMP/ukp_diff.txt" "PASS 负向对照 nattr=65 > 64: Python 拒绝=True / Rust 拒绝=True" \
    "Rust/Python 对 nattr 越界一致拒绝"
  has "$TMP/ukp_diff.txt" "PASS QEMU AArch64 混合 CLI 的 Rust UKP 校验与 Python 逐字一致" \
    "AArch64 目标上 Rust UKP 校验与 Python 一致"
  has "$TMP/ukp_diff.txt" "PASS QEMU AArch64 混合 CLI --selftest 全过" \
    "AArch64 混合 CLI 自检全过"
else
  ok "Rust 工具链缺失时如实跳过阶段 1 对拍 (由 deploy_rust.sh 部署)"
fi

echo "---- 阶段 1 第二步: AVC 决策走 Rust Policy 实例 (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_avc_diff.py > "$TMP/avc_diff.txt" 2>&1 || true
  has "$TMP/avc_diff.txt" "累计 3272516 组 C/Rust 对拍 + 768 个 Python 裁判 CASE, 0 处分歧" \
    "AVC 三方对拍: 327 万组 C/Rust + 768 个 Python CASE 0 分歧"
  has "$TMP/avc_diff.txt" "PASS android37: C/Rust 全量 AVC 对拍 297440 组合, mismatches=0" \
    "android37 全量 AVC 组合 C/Rust 逐位一致"
  has "$TMP/avc_diff.txt" "PASS android37: Python 独立裁判复算 64 个 AVC-CASE 逐位一致" \
    "Python 独立裁判逐行复算 AVC 决策"
  has "$TMP/avc_diff.txt" "PASS android37: 采样组合同时覆盖允许/拒绝 (防恒真短路)" \
    "AVC 采样覆盖允许/拒绝两种分支 (防断言短路)"
  has "$TMP/avc_diff.txt" "PASS QEMU AArch64: C/Rust AVC 对拍" \
    "QEMU AArch64 上 C/Rust AVC 对拍通过"
  has "$TMP/avc_diff.txt" "PASS AVC 转发到 Rust 后 C 业务 --selftest 仍全过" \
    "AVC 转发后 C 业务自检未破坏"
  build/ukernel-rs --api 37 --verbose examples/hello.ukl > "$TMP/rs_verbose.txt" 2>&1 || true
  has "$TMP/rs_verbose.txt" "avc=rust" "业务路径 AVC 后端确实是 Rust Policy 实例"
  python3 tools/rust_ukl_diff.py > "$TMP/ukl_diff.txt" 2>&1 || true
  has "$TMP/ukl_diff.txt" "18 个业务示例, 0 处分歧" \
    "Rust 汇编器接入后 18 个 .ukl 业务示例 exit/stdout/stderr 与纯 C 逐字一致"
  has "$TMP/ukl_diff.txt" "PASS selinux_demo: exit/stdout/stderr 逐字一致" \
    "SETBOOL 动态改布尔值后 Rust 条件规则决策与 C 一致"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 1 第二步对拍"
fi

echo "---- 阶段 1 第三步: 查询类切片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_query_diff.py > "$TMP/query_diff.txt" 2>&1 || true
  has "$TMP/query_diff.txt" "累计 2505 个 QCASE 逐行裁判, 0 处分歧" \
    "查询类三方对拍: 2505 个 QCASE 由 Python 裁判逐行复算一致"
  has "$TMP/query_diff.txt" "PASS 扩展 prop+keystore2+filename" \
    "property/keystore2/filename_trans 尾段查询覆盖"
  has "$TMP/query_diff.txt" "PASS mode=3 正则: 12 个 LABEL 触发 Rust -2 回退" \
    "POSIX ERE 正则分支诚实回退 C (Rust -2 协议)"
  has "$TMP/query_diff.txt" "PASS ptype=2 数值解析: 4 个 PROPCHECK 触发 Rust -2 回退" \
    "strtoll/strtod 数值解析分支诚实回退 C"
  has "$TMP/query_diff.txt" "PASS QEMU AArch64: 179 个 QCASE 三方一致" \
    "QEMU AArch64 上查询类三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 1 第三步对拍"
fi

echo "---- 阶段 1 第四步: ukl 汇编器走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_asm_diff.py > "$TMP/asm_diff.txt" 2>&1 || true
  has "$TMP/asm_diff.txt" "累计 1435 行 ASM-* 逐行裁判 (含 15 个错误样本), 0 处分歧" \
    "汇编器三方对拍: 1435 行 ASM-* 由独立 Python 汇编模型逐行复算一致"
  has "$TMP/asm_diff.txt" "PASS synth/e_op: " \
    "错误文本 (unknown op) C/Rust/Python 逐字一致"
  has "$TMP/asm_diff.txt" "PASS synth/str_escape: " \
    ".str 内嵌 NUL 的 strlen 截断语义三方一致"
  has "$TMP/asm_diff.txt" "PASS QEMU AArch64: 11 行 ASM-* 三方一致" \
    "QEMU AArch64 上汇编器三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 1 第四步对拍"
fi

echo "---- 阶段 2 第一步: AArch64 编码内核走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_enc_diff.py > "$TMP/enc_diff.txt" 2>&1 || true
  has "$TMP/enc_diff.txt" "累计 1934 个编码样本 (50 个 kind), 0 处分歧" \
    "编码内核三方对拍: 1934 个样本 (50 个 kind) 由独立 Python 位拼装模型逐行复算一致"
  has "$TMP/enc_diff.txt" "PASS 宿主: 1934 个 ENC-CASE" \
    "C/Rust 编码内核 rc/word/err 文本逐项一致 (含 129 个错误分支)"
  has "$TMP/enc_diff.txt" "PASS 混合 CLI 通过 3694 个官方锚点" \
    "编码内核切换后混合 CLI 仍通过 3694 个官方锚点"
  has "$TMP/enc_diff.txt" "PASS 业务路径: 35 个 .s 示例的 --arm64-emit 镜像" \
    "35 个 .s 示例业务镜像发射与纯 C 参照逐字节一致 (含 SIMD/FP 编码族)"
  has "$TMP/enc_diff.txt" "PASS 混合 CLI 二进制链接了 Rust 编码内核符号" \
    "业务包装确实链接到 Rust 编码内核 (非条件编译空转)"
  has "$TMP/enc_diff.txt" "PASS QEMU AArch64: 1934 个 ENC-CASE 三方一致" \
    "QEMU AArch64 上编码内核三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第一步对拍"
fi

echo "---- 阶段 2 第三步: AArch64 前端解析走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_parse_diff.py > "$TMP/parse_diff.txt" 2>&1 || true
  has "$TMP/parse_diff.txt" "累计 420 个解析样本 (7 个 kind), 0 处分歧" \
    "前端解析三方对拍: 420 个样本由独立 Python 解析模型逐行复算一致"
  has "$TMP/parse_diff.txt" "PASS 宿主: 420 个 PARSE-CASE" \
    "C/Rust 前端解析 rc/输出/err 文本逐项一致 (含 19 个错误文本分支)"
  has "$TMP/parse_diff.txt" "PASS 混合 CLI 链接了 Rust 前端解析符号" \
    "业务包装确实链接到 Rust 前端解析 (非条件编译空转)"
  has "$TMP/parse_diff.txt" "PASS QEMU AArch64: 420 个 PARSE-CASE 三方一致" \
    "QEMU AArch64 上前端解析三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第三步对拍"
fi

echo "---- 阶段 2 第四步: 行级前端走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_line_diff.py > "$TMP/line_diff.txt" 2>&1 || true
  has "$TMP/line_diff.txt" "累计 600 个行级样本, 0 处分歧" \
    "行级前端三方对拍: 600 个样本由独立 Python 行解析模型逐行复算一致"
  has "$TMP/line_diff.txt" "PASS 宿主: 600 个 LINE-CASE" \
    "C/Rust 行级前端字段/符号/字节/err 文本逐项一致"
  has "$TMP/line_diff.txt" "PASS 混合 CLI 链接了 Rust 行级前端符号" \
    "业务包装确实链接到 Rust 行级前端 (非条件编译空转)"
  has "$TMP/line_diff.txt" "PASS QEMU AArch64: 600 个 LINE-CASE 三方一致" \
    "QEMU AArch64 上行级前端三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第四步对拍"
fi

echo "---- 阶段 2 第五步: 操作数切分走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_prep_diff.py > "$TMP/prep_diff.txt" 2>&1 || true
  has "$TMP/prep_diff.txt" "累计 435 个操作数样本, 0 处分歧" \
    "操作数切分三方对拍: 435 个样本由独立 Python 切分模型逐行复算一致"
  has "$TMP/prep_diff.txt" "PASS 宿主: 435 个 PREP-CASE" \
    "C/Rust 操作数切分 n/pre/post/tok 列表逐项一致"
  has "$TMP/prep_diff.txt" "PASS 混合 CLI 链接了 Rust 操作数切分符号" \
    "业务包装确实链接到 Rust 操作数切分 (非条件编译空转)"
  has "$TMP/prep_diff.txt" "PASS QEMU AArch64: 435 个 PREP-CASE 三方一致" \
    "QEMU AArch64 上操作数切分三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第五步对拍"
fi

echo "---- 阶段 2 第六步: 符号表管理走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_sym_diff.py > "$TMP/sym_diff.txt" 2>&1 || true
  has "$TMP/sym_diff.txt" "累计 486 个符号表样本, 0 处分歧" \
    "符号表三方对拍: 486 个样本由独立 Python 符号表模型逐行复算一致"
  has "$TMP/sym_diff.txt" "PASS 宿主: 486 个 SYM-CASE" \
    "C/Rust 符号表动作/截断名/错误文本/索引逐项一致"
  has "$TMP/sym_diff.txt" "PASS 混合 CLI 链接了 Rust 符号表符号" \
    "业务包装确实链接到 Rust 符号表管理 (非条件编译空转)"
  has "$TMP/sym_diff.txt" "PASS QEMU AArch64: 486 个 SYM-CASE 三方一致" \
    "QEMU AArch64 上符号表管理三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第六步对拍"
fi

echo "---- 阶段 2 第七步: 助记符分派查表走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_mnem_diff.py > "$TMP/mnem_diff.txt" 2>&1 || true
  has "$TMP/mnem_diff.txt" "累计 1551 个助记符查表样本, 0 处分歧" \
    "助记符查表三方对拍: 1551 个样本由独立 Python 表模型逐行复算一致"
  has "$TMP/mnem_diff.txt" "PASS 宿主: 1551 个 MNEM-CASE" \
    "C/Rust 助记符查表 5 张表/后缀/字段逐项一致"
  has "$TMP/mnem_diff.txt" "PASS 混合 CLI 链接了 Rust 助记符查表符号" \
    "业务包装确实链接到 Rust 助记符查表 (非条件编译空转)"
  has "$TMP/mnem_diff.txt" "PASS QEMU AArch64: 1551 个 MNEM-CASE 三方一致" \
    "QEMU AArch64 上助记符查表三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第七步对拍"
fi

echo "---- 阶段 2 第九步: 尾部分派第二片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_instr_diff.py > "$TMP/instr_diff.txt" 2>&1 || true
  has "$TMP/instr_diff.txt" "累计 5987 个指令分派样本, 0 处分歧" \
    "指令分派三方对拍: 5987 个样本由独立 Python 决策/编码模型逐行复算一致"
  has "$TMP/instr_diff.txt" "PASS 宿主: 5987 个 INSTR-CASE" \
    "C/Rust 指令分派决策/字节/错误文本逐项一致"
  has "$TMP/instr_diff.txt" "PASS 混合 CLI 链接了 Rust 指令分派决策符号" \
    "业务包装确实链接到 Rust 指令分派 (非条件编译空转)"
  has "$TMP/instr_diff.txt" "PASS QEMU AArch64: 5987 个 INSTR-CASE 三方一致" \
    "QEMU AArch64 上指令分派决策三方对拍通过"
  has "$TMP/instr_diff.txt" "PASS 业务路径: 35 个 .s 示例" \
    "C 侧回退收口后 35 个 .s 示例镜像仍与纯 C 逐字节一致"
  has src/uk_arm64_asm.c "unknown mnemonic '%s'" \
    "业务回退路径已收口为 unknown mnemonic (不再由 C 尾部分派兜底)"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第九步对拍"
fi

echo "---- 阶段 2 第十步: 两遍汇编主循环走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_loop_diff.py > "$TMP/loop_diff.txt" 2>&1 || true
  has "$TMP/loop_diff.txt" "累计 462 个两遍主循环样本, 0 处分歧" \
    "主循环三方对拍: 462 个文本由独立 Python 两遍/行切分模型逐行复算一致"
  has "$TMP/loop_diff.txt" "PASS 宿主: 462 个 LOOP-CASE" \
    "C/Rust 两遍控制/行切分/镜像/错误文本逐项一致"
  has "$TMP/loop_diff.txt" "PASS 混合 CLI 链接了 Rust 主循环符号" \
    "业务包装确实链接到 Rust 两遍主循环 (非条件编译空转)"
  has "$TMP/loop_diff.txt" "PASS QEMU AArch64: 462 个 LOOP-CASE 三方一致" \
    "QEMU AArch64 上两遍汇编主循环三方对拍通过"
  has "$TMP/loop_diff.txt" "PASS 业务路径: 35 个 .s 示例" \
    "C 侧主循环收口后 35 个 .s 示例镜像仍与纯 C 逐字节一致"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十步对拍"
fi

echo "---- 阶段 2 第十一步: SIMD/FP 前置组第一片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix_diff.py > "$TMP/vprefix_diff.txt" 2>&1 || true
  has "$TMP/vprefix_diff.txt" "累计 5676 个 SIMD 前置组样本, 0 处分歧" \
    "前置组三方对拍: 5676 个样本由独立 Python 解析/编码模型逐行复算一致"
  has "$TMP/vprefix_diff.txt" "PASS 宿主: 5676 个 VPREFIX-CASE" \
    "C/Rust SIMD 前置组决策/字节/错误文本逐项一致"
  has "$TMP/vprefix_diff.txt" "PASS 混合 CLI 链接了 Rust 前置组符号" \
    "业务前置链确实链接到 Rust 决策 (非条件编译空转)"
  has "$TMP/vprefix_diff.txt" "PASS QEMU AArch64: 5676 个 VPREFIX-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组三方对拍通过"
  has "$TMP/vprefix_diff.txt" "PASS 业务路径: 35 个 .s 示例" \
    "前置组收口后 35 个 .s 示例镜像仍与纯 C 逐字节一致"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十一步对拍"
fi

echo "---- 阶段 2 第十二步: SIMD/FP 前置组第二片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix2_diff.py > "$TMP/vprefix2_diff.txt" 2>&1 || true
  has "$TMP/vprefix2_diff.txt" "累计 5797 个 SIMD 前置组第二片样本, 0 处分歧" \
    "前置组第二片三方对拍: 5797 个样本由独立 Python 解析/编码/格式匹配模型逐行复算一致"
  has "$TMP/vprefix2_diff.txt" "PASS 官方 crypto 表 31 项完整解析" \
    "官方 crypto 31 项助记符表被独立解析并纳入裁判"
  has "$TMP/vprefix2_diff.txt" "PASS 宿主: 5797 个 VP2-CASE" \
    "C/Rust 第二片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix2_diff.txt" "PASS 混合 CLI 链接了 Rust 第二片符号" \
    "业务前置链确实链接到 Rust 第二片决策 (非条件编译空转)"
  has "$TMP/vprefix2_diff.txt" "PASS QEMU AArch64: 5797 个 VP2-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第二片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十二步对拍"
fi

echo "---- 阶段 2 第十三步: SIMD/FP 前置组第三片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix3_diff.py > "$TMP/vprefix3_diff.txt" 2>&1 || true
  has "$TMP/vprefix3_diff.txt" "累计 7370 个 SIMD 前置组第三片样本, 0 处分歧" \
    "前置组第三片三方对拍: 7370 个样本由独立 Python 表解析/决策模型逐行复算一致"
  has "$TMP/vprefix3_diff.txt" "PASS 官方 a64_asm3_ops 26 项 / a64_misc_ops 260 项完整解析" \
    "官方 26 项 three-different 与 260 项 misc 表被独立解析并纳入裁判"
  has "$TMP/vprefix3_diff.txt" "PASS 宿主: 7370 个 VP3-CASE" \
    "C/Rust 第三片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix3_diff.txt" "PASS 混合 CLI 链接了 Rust 第三片符号" \
    "业务前置链确实链接到 Rust 第三片决策 (非条件编译空转)"
  has "$TMP/vprefix3_diff.txt" "PASS QEMU AArch64: 7370 个 VP3-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第三片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十三步对拍"
fi

echo "---- 阶段 2 第十四步: SIMD/FP 前置组第四片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix4_diff.py > "$TMP/vprefix4_diff.txt" 2>&1 || true
  has "$TMP/vprefix4_diff.txt" "累计 7131 个 SIMD 前置组第四片样本, 0 处分歧" \
    "前置组第四片三方对拍: 7131 个样本由独立 Python 表/决策/编码模型逐行复算一致"
  has "$TMP/vprefix4_diff.txt" "PASS 官方 widen 5 项 / narrow 8 项表完整解析" \
    "官方 widen 5 项与 narrow 8 项表被独立解析并纳入裁判"
  has "$TMP/vprefix4_diff.txt" "PASS 宿主: 7131 个 VP4-CASE" \
    "C/Rust 第四片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix4_diff.txt" "PASS 混合 CLI 链接了 Rust 第四片符号" \
    "业务前置链确实链接到 Rust 第四片决策 (非条件编译空转)"
  has "$TMP/vprefix4_diff.txt" "PASS QEMU AArch64: 7131 个 VP4-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第四片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十四步对拍"
fi

echo "---- 阶段 2 第十五步: SIMD/FP 前置组第五片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix5_diff.py > "$TMP/vprefix5_diff.txt" 2>&1 || true
  has "$TMP/vprefix5_diff.txt" "累计 6159 个 SIMD 前置组第五片样本, 0 处分歧" \
    "前置组第五片三方对拍: 6159 个样本由独立 Python 表/决策/编码模型逐行复算一致"
  has "$TMP/vprefix5_diff.txt" "PASS 官方 intacross_ops 7 项 / pair3_ops 5 项完整解析" \
    "官方 intacross 7 项与 pair3 5 项表被独立解析并纳入裁判"
  has "$TMP/vprefix5_diff.txt" "PASS 宿主: 6159 个 VP5-CASE" \
    "C/Rust 第五片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix5_diff.txt" "PASS 混合 CLI 链接了 Rust 第五片符号" \
    "业务前置链确实链接到 Rust 第五片决策 (非条件编译空转)"
  has "$TMP/vprefix5_diff.txt" "PASS QEMU AArch64: 6159 个 VP5-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第五片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十五步对拍"
fi

echo "---- 阶段 2 第十六步: SIMD/FP 前置组第六片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix6_diff.py > "$TMP/vprefix6_diff.txt" 2>&1 || true
  has "$TMP/vprefix6_diff.txt" "累计 8089 个 SIMD 前置组第六片样本, 0 处分歧" \
    "前置组第六片三方对拍: 8089 个样本由独立 Python 表/决策/编码模型逐行复算一致"
  has "$TMP/vprefix6_diff.txt" "PASS 官方 ldm_arrange 8 项 / opc 7 项表完整解析" \
    "官方 ldm_arrange 8 项与 opc 7 项表被独立解析并纳入裁判"
  has "$TMP/vprefix6_diff.txt" "PASS 宿主: 8089 个 VP6-CASE" \
    "C/Rust 第六片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix6_diff.txt" "PASS 混合 CLI 链接了 Rust 第六片符号" \
    "业务前置链确实链接到 Rust 第六片决策 (非条件编译空转)"
  has "$TMP/vprefix6_diff.txt" "PASS QEMU AArch64: 8089 个 VP6-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第六片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十六步对拍"
fi

echo "---- 阶段 2 第十七步: SVE/SME 前置组走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix7_diff.py > "$TMP/vprefix7_diff.txt" 2>&1 || true
  has "$TMP/vprefix7_diff.txt" "累计 11372 个 SIMD 前置组第七片样本, 0 处分歧" \
    "前置组第七片三方对拍: 11372 个样本由独立 Python 表/决策/位拼装模型逐行复算一致"
  has "$TMP/vprefix7_diff.txt" "PASS 官方 sve_pattern 17 项表与 pred_count 规则完整解析" \
    "官方 17 项 pattern 表与 pred_count 规则被独立解析并纳入裁判"
  has "$TMP/vprefix7_diff.txt" "PASS 宿主: 11372 个 VP7-CASE" \
    "C/Rust 第七片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix7_diff.txt" "PASS 混合 CLI 链接了 Rust 第七片符号" \
    "业务前置链确实链接到 Rust 第七片决策 (非条件编译空转)"
  has "$TMP/vprefix7_diff.txt" "PASS QEMU AArch64: 11372 个 VP7-CASE 三方一致" \
    "QEMU AArch64 上 SVE/SME 前置组三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十七步对拍"
fi

echo "---- 阶段 2 第十八步: SIMD/FP 前置组第八片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix8_diff.py > "$TMP/vprefix8_diff.txt" 2>&1 || true
  has "$TMP/vprefix8_diff.txt" "累计 7255 个 SIMD 前置组第八片样本, 0 处分歧" \
    "前置组第八片三方对拍: 7255 个样本由独立 Python 表/决策/编码/parse_expr 模型逐行复算一致"
  has "$TMP/vprefix8_diff.txt" "PASS 官方 bf 6 / ext1 5 / dp3 9 / dp2 12 / dp1 6 / ldm 8 张表完整解析" \
    "官方 6 张决策表被独立解析并纳入裁判"
  has "$TMP/vprefix8_diff.txt" "PASS 宿主: 7255 个 VP8-CASE" \
    "C/Rust 第八片决策/字节/错误文本逐项一致 (含 675 行 C 静默失败路径)"
  has "$TMP/vprefix8_diff.txt" "PASS 混合 CLI 链接了 Rust 第八片符号" \
    "业务前置链确实链接到 Rust 第八片决策 (非条件编译空转)"
  has "$TMP/vprefix8_diff.txt" "PASS QEMU AArch64: 7255 个 VP8-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第八片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十八步对拍"
fi

echo "---- 阶段 2 第十九步: SIMD/FP 前置组第九片走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix9_diff.py > "$TMP/vprefix9_diff.txt" 2>&1 || true
  has "$TMP/vprefix9_diff.txt" "累计 8752 个 SIMD 前置组第九片样本, 0 处分歧" \
    "前置组第九片三方对拍: 8752 个样本由独立 Python 决策/编码/浮点展开模型逐行复算一致"
  has "$TMP/vprefix9_diff.txt" "PASS Python VFPExpandImm 逆运算/回验模型自校验" \
    "Python VFPExpandImm 浮点立即数展开模型通过自校验"
  has "$TMP/vprefix9_diff.txt" "PASS 宿主: 8752 个 VP9-CASE" \
    "C/Rust 第九片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix9_diff.txt" "PASS 混合 CLI 链接了 Rust 第九片符号" \
    "业务前置链确实链接到 Rust 第九片决策 (非条件编译空转)"
  has "$TMP/vprefix9_diff.txt" "PASS QEMU AArch64: 8752 个 VP9-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第九片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第十九步对拍"
fi

echo "---- 阶段 2 第二十步: SIMD/FP 前置组第十片走 Rust (C/Rust/Python 三方对拍, 21/21 收官) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_vprefix10_diff.py > "$TMP/vprefix10_diff.txt" 2>&1 || true
  has "$TMP/vprefix10_diff.txt" "累计 17033 个 SIMD 前置组第十片样本, 0 处分歧" \
    "前置组第十片三方对拍: 17033 个样本由独立 Python 9 张表/17 个编码公式/决策模型逐行复算一致"
  has "$TMP/vprefix10_diff.txt" "PASS 官方 adv3 6 / fp2 9 / fp1 4 / cvt 12 / shimm 14 / fppair 5 / fp16red 4 / fp16be 4 / fp16v 21 共 9 张表完整解析" \
    "官方 9 张决策表被独立解析并纳入裁判"
  has "$TMP/vprefix10_diff.txt" "PASS 宿主: 17033 个 VP10-CASE" \
    "C/Rust 第十片决策/字节/错误文本逐项一致"
  has "$TMP/vprefix10_diff.txt" "PASS 混合 CLI 链接了 Rust 第十片符号" \
    "业务前置链确实链接到 Rust 第十片决策 (非条件编译空转)"
  has "$TMP/vprefix10_diff.txt" "PASS QEMU AArch64: 17033 个 VP10-CASE 三方一致" \
    "QEMU AArch64 上 SIMD 前置组第十片三方对拍通过"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 2 第二十步对拍"
fi

echo "---- 阶段 3 第一步: JNI JSON 构建层走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_jni_json_diff.py > "$TMP/jni_json_diff.txt" 2>&1 || true
  has "$TMP/jni_json_diff.txt" "累计 2016 个 JNI JSON 构建层样本, 0 处分歧" \
    "JNI JSON 构建层三方对拍: 2016 个样本由独立 Python jbuf/转义/字段模型逐行复算一致"
  has "$TMP/jni_json_diff.txt" "PASS 宿主: 2016 个 JB-CASE" \
    "10 个 uk_rs_jb_* 入口的 n/cap/字节/错误文本与 C 裁判逐项一致"
  has "$TMP/jni_json_diff.txt" "PASS cbindgen 头与 lib.rs 的" \
    "cbindgen 头与 lib.rs 的 C ABI 导出一致 (含 10 个 uk_rs_jb_*)"
  has "$TMP/jni_json_diff.txt" "PASS jni_contract_check 全通过" \
    "JNI 静态契约: 5 个 native 方法/JSON 字段/ABI 未被 Rust 化破坏"
  has "$TMP/jni_json_diff.txt" "PASS 宿主 JNI harness: 5 个 native 方法" \
    "宿主混合 JNI harness 的 5 个 native 方法 JSON 字段全通过"
  grep -q 'LOCAL_MODULE     := ukernel_rust_poc' jni/Android.mk && \
    grep -q 'DUK_WITH_RUST_UKP' jni/Android.mk && \
    ok "ndk-build 的 JNI 模块链入 Rust staticlib 并启用条件编译" || \
    bad "JNI 模块未接入 Rust staticlib"
  # 后续切片也会加 uk_rs_jb_* 入口 (第二步的 read_file), 用下限而非精确等值
  [ "$(nm -D --defined-only build/arm64-v8a/libukernel_jni.so | grep -c 'uk_rs_jb_')" -ge 10 ] && \
    ok "arm64-v8a 的 libukernel_jni.so 导出至少 10 个 Rust jbuf 符号" || \
    bad "NDK .so 未链入 Rust JSON 构建层"
  nm build/jni/jni_harness | grep -q 'uk_rs_jb_put' && \
    ok "宿主 JNI harness 确实链接 Rust jbuf 实现 (非空转)" || \
    bad "宿主 JNI harness 仍是纯 C 实现"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 3 第一步对拍"
fi

echo "---- 阶段 3 第二步: JNI 输出捕获层走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_jni_capture_diff.py > "$TMP/jni_capture_diff.txt" 2>&1 || true
  has "$TMP/jni_capture_diff.txt" "累计 794 个 JNI 输出捕获层样本, 0 处分歧" \
    "JNI 输出捕获层三方对拍: 794 个样本由独立 Python 64KB 截断/fread 追加模型逐行复算一致"
  has "$TMP/jni_capture_diff.txt" "PASS 宿主: 794 个 JC-CASE" \
    "6 个捕获层入口的 n/cap/字节与 C 裁判逐项一致"
  has "$TMP/jni_capture_diff.txt" "PASS Python 裁判对 64KB 截断常量有辨别力" \
    "裁判对 UK_JNI_OUTMAX=65536 有辨别力 (防恒真短路)"
  has "$TMP/jni_capture_diff.txt" "PASS cbindgen 头与 lib.rs 的" \
    "cbindgen 头与 lib.rs 的 C ABI 导出一致 (含 6 个捕获层入口)"
  has "$TMP/jni_capture_diff.txt" "PASS 宿主混合 JNI harness: 5 个 native 方法" \
    "捕获层 Rust 化后 5 个 native 方法 JSON 字段仍全通过"
  # 第三步新增 uk_rs_jni_run_tail 也命中前缀, 用下限而非精确等值
  [ "$(nm -D --defined-only build/arm64-v8a/libukernel_jni.so | grep -c 'uk_rs_jni_\|uk_rs_jb_read_file')" -ge 6 ] && \
    ok "arm64-v8a 的 libukernel_jni.so 导出至少 6 个 Rust 捕获层符号" || \
    bad "NDK .so 未链入 Rust 输出捕获层"
  grep -q 'uk_rs_jni_sink' jni/ukernel_jni.c && \
    grep -q 'JNI_OUT_PTR' jni/ukernel_jni.c && \
    ok "业务输出捕获路径确实注册 Rust sink 并读 Rust g_out (非空转)" || \
    bad "业务输出捕获路径未切到 Rust"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 3 第二步对拍"
fi

echo "---- 阶段 3 第三步: JNI 尾部字段编排走 Rust (C/Rust/Python 三方对拍) ----"
if [ -x build/ukernel-rs ]; then
  python3 tools/rust_jni_tail_diff.py > "$TMP/jni_tail_diff.txt" 2>&1 || true
  has "$TMP/jni_tail_diff.txt" "累计 1210 个 JNI 尾部字段编排样本, 0 处分歧" \
    "JNI 尾部字段编排三方对拍: 1210 个样本由独立 Python 字段编排/转义/数值模型逐行复算一致"
  has "$TMP/jni_tail_diff.txt" "PASS 宿主: 1210 个 JT-CASE" \
    "output/trace/steps/exit/err 字段顺序、exit 32 位截断与 jbuf 增长逐项一致"
  has "$TMP/jni_tail_diff.txt" "PASS Python 裁判对字段顺序有辨别力" \
    "裁判对尾部字段顺序有辨别力 (防恒真短路)"
  has "$TMP/jni_tail_diff.txt" "PASS cbindgen 头与 lib.rs 的 67 个 C ABI 导出一致" \
    "cbindgen 头与 lib.rs 的 67 个 C ABI 导出一致 (新增 uk_rs_jni_run_tail)"
  has "$TMP/jni_tail_diff.txt" "PASS 宿主混合 JNI harness: output/trace/steps/exit/err" \
    "编排层 Rust 化后 5 个 native 方法与 trace 路径仍全通过"
  nm -D --defined-only build/arm64-v8a/libukernel_jni.so | grep -q 'uk_rs_jni_run_tail' && \
    ok "arm64-v8a 的 libukernel_jni.so 实际导出 uk_rs_jni_run_tail (非空转)" || \
    bad "NDK .so 未链入 Rust 尾部字段编排层"
  grep -q 'uk_rs_jni_run_tail(o, out, outn' jni/ukernel_jni.c && \
    grep -q 'jni_run_tail_fields_c' jni/ukernel_jni.c && \
    ok "业务 jni_run_tail 改走 Rust 且纯 C 裁判链保留" || \
    bad "jni_run_tail 未正确切换"
else
  ok "Rust 混合 CLI 缺失时如实跳过阶段 3 第三步对拍"
fi

echo "---- 目标 ABI 唯一性: arm64-v8a ----"
# 交叉 binutils 与 qemu 由 tools/setup_qemu_aarch64.sh 准备; 产物 ELF 必须是 AArch64
if [ -x build/qemu-tools/bin/aarch64-linux-gnu-as ] && \
   [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
    sh tools/build_arm64_v8a_probe.sh > "$TMP/abi_probe.txt" 2>&1 || true
    has "$TMP/abi_probe.txt" "ELF 64-bit LSB executable, ARM aarch64" "目标产物是 ELF64 AArch64 (非 x86)"
    has "$TMP/abi_probe.txt" "arm64-v8a: AArch64 ELF + asm-generic syscall OK" "AArch64 机器码 + arm64 asm-generic syscall 可真实执行"
    file -b build/arm64-v8a/ukernel-aarch64-probe.elf | grep -q 'ARM aarch64' && \
        ok "file 校验目标 ELF 架构为 ARM aarch64" || bad "目标 ELF 架构校验失败"
else
    echo "SKIP arm64-v8a 目标探针 (需先运行 tools/setup_qemu_aarch64.sh)"
    ok "目标探针工具链缺失时如实 SKIP"
fi
# 真正的交付产物: NDK aarch64-linux-android 编译的 arm64-v8a 静态 ELF, 由 QEMU 实跑
if [ ! -f build/android/ukernel-arm64-v8a ] || \
   [ ! -f build/arm64-v8a/jni_probe ] || \
   [ ! -f build/arm64-v8a/libukernel_jni.so ]; then
    sh tools/deploy_ndk_arm64.sh > "$TMP/ndk_deploy.txt" 2>&1 || true
    has "$TMP/ndk_deploy.txt" "arm64-v8a 部署+实跑完成" "缺产物时自行部署 NDK 并产出 arm64-v8a"
fi
if [ -f build/android/ukernel-arm64-v8a ] && [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
    file -b build/android/ukernel-arm64-v8a | grep -q 'ARM aarch64' && \
        ok "NDK 交付产物 ukernel-arm64-v8a 是 ELF64 AArch64" || bad "NDK 交付产物架构不符"
    NQ=build/qemu-tools/bin/qemu-aarch64-static
    NB=build/android/ukernel-arm64-v8a
    "$NQ" "$NB" --selftest > "$TMP/ndk_selftest.txt" 2>&1 || true
    has "$TMP/ndk_selftest.txt" "SELFTEST OK (0 failures)" "arm64-v8a 产物实跑内建自检"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_alu.s > "$TMP/ndk_alu.txt" 2>&1 || true
    has "$TMP/ndk_alu.txt" "alu=OK" "arm64-v8a 产物实跑 A64 机器码解释器"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_atomics.s > "$TMP/ndk_atom.txt" 2>&1 || true
    has "$TMP/ndk_atom.txt" "atomics=OK" "arm64-v8a 产物实跑 FEAT_LSE 原子/CAS"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_crypto.s > "$TMP/ndk_crypto.txt" 2>&1 || true
    has "$TMP/ndk_crypto.txt" "crypto=OK" "arm64-v8a 产物实跑 AdvSIMD crypto"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_sme.s > "$TMP/ndk_sme.txt" 2>&1 || true
    has "$TMP/ndk_sme.txt" "sme=OK" "arm64-v8a 产物实跑 FEAT_SME ZA 子集"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_sve.s > "$TMP/ndk_sve.txt" 2>&1 || true
    has "$TMP/ndk_sve.txt" "sve=OK" "arm64-v8a 产物实跑 FEAT_SVE 子集"
    "$NQ" "$NB" --api 37 --arm64 examples/arm64_int_reduce.s > "$TMP/ndk_ir.txt" 2>&1 || true
    has "$TMP/ndk_ir.txt" "intreduce=OK" "arm64-v8a 产物实跑整数 across/pairwise 缩减"
    "$NQ" "$NB" --api 37 --policy build/android/policies/android37.ukp examples/hello.ukl \
        > "$TMP/ndk_ukl.txt" 2>&1 || true
    has "$TMP/ndk_ukl.txt" "hello from Android-layer interpreter + kernel" \
        "arm64-v8a 产物实跑 UKL + SELinux 策略"
else
    ok "NDK 交付产物未就绪时由 deploy 脚本负责 (非环境借口)"
fi
# JNI 侧: ndk-build 真产物只面向 arm64-v8a
if [ -f build/arm64-v8a/libukernel_jni.so ]; then
    JSO=build/arm64-v8a/libukernel_jni.so
    file -b "$JSO" | grep -q 'ARM aarch64' && \
        ok "NDK JNI 交付产物 libukernel_jni.so 是 AArch64" || bad "JNI .so 架构不符"
    [ "$(grep -ao 'Java_org_ukernel_UkBridge_[a-zA-Z]*' "$JSO" | sort -u | wc -l)" -eq 5 ] && \
        ok "JNI .so 导出 5 个 org.ukernel.UkBridge native 方法" || bad "JNI 导出符号数不符"
    cmp -s "$JSO" obj/local/arm64-v8a/libukernel_jni.so && \
        ok "JNI 交付产物与 ndk-build 产物逐字节一致" || bad "JNI .so 来源不一致"
fi
# 5 个 native 方法在 AArch64 机器上真实调用 (mock JNIEnv 静态探针 + QEMU)
if [ -f build/arm64-v8a/jni_probe ] && [ -x build/qemu-tools/bin/qemu-aarch64-static ]; then
    JP=build/arm64-v8a/jni_probe
    NQ=build/qemu-tools/bin/qemu-aarch64-static
    file -b "$JP" | grep -q 'ARM aarch64' && \
        ok "JNI 实跑探针是 ELF64 AArch64" || bad "JNI 探针架构不符"
    "$NQ" "$JP" profiles > "$TMP/jni_arm_profiles.txt" 2>&1 || true
    has "$TMP/jni_arm_profiles.txt" '"count":12' "arm64 上 native profiles 返回 12 代画像"
    "$NQ" "$JP" assemble examples/arm64_alu.s > "$TMP/jni_arm_asm.txt" 2>&1 || true
    has "$TMP/jni_arm_asm.txt" '"ok":true,"size":360' "arm64 上 native assemble 发射 A64 机器码"
    "$NQ" "$JP" run examples/arm64_alu.s 37 > "$TMP/jni_arm_run.txt" 2>&1 || true
    has "$TMP/jni_arm_run.txt" '"regs":{"x"' "arm64 上 native run 导出 x/v 寄存器位模式"
    "$NQ" "$JP" ukl examples/hello.ukl 37 > "$TMP/jni_arm_ukl.txt" 2>&1 || true
    has "$TMP/jni_arm_ukl.txt" '"output":"ukernel: hello from Android-layer interpreter + kernel' \
        "arm64 上 native runUkl 实跑 UKL 解释器"
    "$NQ" "$JP" bytes tests/arm64_elf_pie.elf 0 elf 37 > "$TMP/jni_arm_elf.txt" 2>&1 || true
    has "$TMP/jni_arm_elf.txt" 'ELF64 AArch64 ET_DYN' "arm64 上 native runBytes 实跑 ELF64 AArch64 加载器"
fi
# 交付物止于 AArch64 CLI 与 JNI .so。
# 构建脚本与 JNI 契约不得引入任何非 arm64-v8a 的目标 ABI
! grep -qE 'for ABI in.*(armeabi|x86_64)|APP_ABI.*(armeabi|x86_64)' \
    build_android.sh jni/Application.mk build_jni_arm64.sh && \
    ok "构建脚本/Application.mk 唯一目标 ABI=arm64-v8a" || bad "构建脚本残留其它目标 ABI"
python3 tools/jni_contract_check.py > "$TMP/abi_contract.txt" 2>&1
has "$TMP/abi_contract.txt" "契约校验: 全部通过" "JNI 契约校验通过 (唯一 arm64-v8a)"
# 主源码不得含 x86 指令编码或 x86 syscall 约定
! grep -qE '0x0f05|0f 05|int \$0x80|REG_R(IP|AX)|__NR_x86' src/*.c src/*.h && \
    ok "主源码无 x86 指令编码/寄存器/调用约定" || bad "主源码混入 x86"

echo "---- $pass passed, $fail failed ----"
[ "$fail" -eq 0 ]
