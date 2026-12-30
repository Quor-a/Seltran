#!/usr/bin/env bash
# SeltranShell 自身 API 面核对
#
# 为什么要有这个：命令散落在几十个 Cmds*.java / Cmd*.kt 里，注册链在 Shell.java。
# 「写了命令却忘了 register」= AI 永远看不到它；「register 了却没实现 name()」= 启动即崩。
# 这两类缺口靠肉眼读代码排查，一次两次可以，每次改动都靠眼睛必然漏。
#
# 🔴 必须**按类**解析：一个 CmdsAccess.java 里有 11 个命令内部类，
#    按文件取第一个 name() 会把另外 10 个当成不存在 —— 第一版就踩过这个坑，
#    报出 20 个「未注册」全是误报。
#
# 不启动 App、不依赖 Android SDK，普通 Python 3 即可。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python}"
"$PY" - "$ROOT" <<'PY'
import glob, os, re, sys

root = sys.argv[1]
eng = os.path.join(root, 'app/src/main/java/com/seltran/shell/kit/engine')
files = glob.glob(os.path.join(eng, '*.java')) + glob.glob(os.path.join(eng, '*.kt'))
shell = open(os.path.join(eng, 'Shell.java'), encoding='utf-8').read()

def block(src, start):
    """从 '{' 位置开始按花括号配平找块尾（字符串里的花括号极少，够用）。"""
    depth = 0
    for i in range(start, len(src)):
        if src[i] == '{': depth += 1
        elif src[i] == '}':
            depth -= 1
            if depth == 0: return i
    return len(src)

def method_str(body, name):
    """取 return "..." 或 = "..."，只认字面量，拼出来的用法不猜。"""
    m = re.search(r'String\s+' + name + r'\s*\([^)]*\)\s*(?::\s*String\s*)?\{?\s*(?:return\s*)?"([^"]*)"', body)
    return m.group(1) if m else None

def kotlin_method_str(body, name):
    """Kotlin override fun name(): String = "..." / { return "..." }。"""
    m = re.search(r'fun\s+' + name + r'\s*\([^)]*\)\s*:\s*String\s*(?:=\s*|\{\s*(?:return\s*)?)"([^"]*)"', body)
    return m.group(1) if m else None

# 1) 按类扫描所有实现 Shell.Command 的类
declared = {}     # 类名 -> (命令名, desc, usage, 文件)
all_classes = set()
for p in files:
    src = open(p, encoding='utf-8').read()
    base = os.path.basename(p).split('.')[0]
    pats = [
        r'(?:public\s+|private\s+|static\s+|final\s+|open\s+)*class\s+(\w+)[^{;]*implements\s+Shell\.Command[^{]*\{',
        r'(?:object|class)\s+(\w+)[^{;]*:\s*Shell\.Command[^{]*\{',
    ]
    for pat in pats:
        for m in re.finditer(pat, src):
            cls = m.group(1)
            end = block(src, src.index('{', m.start()))
            body = src[m.end():end]
            all_classes.add(cls)
            n = method_str(body, 'name')
            if n:
                def value(method):
                    v = method_str(body, method)
                    if v is not None: return v
                    # 由同文件另一个方法拼出来的（如 CmdShellUid.usage -> usageText()）
                    return 'x' if re.search(
                        r'String\s+' + method + r'\s*\([^)]*\)[^;{]*\{[^}]*return\s+\w+\s*\(\s*\)',
                        body) else ''
                declared[cls] = (n, value('desc'), value('usage'), base)
    # Kotlin 匿名 object : Shell.Command 赋给 val Xxx（如 CmdPriv.kt 的 ExecCmd/PrivCmd/ShellPermCmd）
    for m in re.finditer(r'val\s+(\w+)\s*=\s*object\s*:\s*Shell\.Command\s*\{', src):
        cls = m.group(1)
        end = block(src, m.end() - 1)
        body = src[m.end():end]
        all_classes.add(cls)
        n = kotlin_method_str(body, 'name')
        if n:
            def kvalue(method):
                v = kotlin_method_str(body, method)
                if v is not None: return v
                return 'x' if re.search(r'fun\s+' + method + r'\s*\([^)]*\)\s*:\s*String\s*=\s*buildString', body) else ''
            declared[cls] = (n, kvalue('desc'), kvalue('usage'), base)

# 2) 注册链：Shell.java 里 Xxx.register(this) -> 对应文件的 register 方法 -> new 了哪些类
reg_files = set(re.findall(r'\b([A-Za-z_]\w*)\.register\(this\)', shell))
registered = {}     # 命令类名 -> 来源文件
register_found = set()
for p in files:
    src = open(p, encoding='utf-8').read()
    base = os.path.basename(p).split('.')[0]
    if base not in reg_files:
        continue
    register_found.add(base)
    reg_pats = [
        r'(?:(?:public|private|protected|static|final|@JvmStatic)\s+)*void\s+register\s*\([^)]*Shell[^)]*\)\s*\{',
        r'(?:@JvmStatic\s+)*fun\s+register\s*\([^)]*Shell[^)]*\)\s*\{',
    ]
    for rp in reg_pats:
        for m in re.finditer(rp, src):
            end = block(src, src.index('{', m.start()))
            body = src[m.end():end]
            for n in re.findall(r'new\s+([A-Za-z_]\w*)\s*\(', body):
                registered[n] = base
            # Kotlin: sh.register(ExecCmd) / sh.register(PrivCmd)（仅 .kt；排除 Java 的 CmdsSig.register(sh)）
            if p.endswith('.kt'):
                for n in re.findall(r'\b\w+\.register\s*\(\s*([A-Za-z_]\w*)\s*\)', body):
                    registered[n] = base

print('SeltranShell API 面静态核对')
print('─' * 60)
print('实现 Shell.Command 的类：%d' % len(all_classes))
print('声明命令名            ：%d' % len(declared))
print('注册链调用            ：%d 组' % len(register_found))
print('注册链实际注册命令    ：%d' % len(registered))
names = sorted(set(v[0] for v in declared.values()))
print('命令名（去重）        ：%d 个' % len(names))
print('  ' + ' '.join(names))
print('─' * 60)

bad = 0
miss_reg = sorted((c, v) for c, v in declared.items() if c not in registered)
miss_cls = sorted(c for c in registered if c in all_classes and c not in declared)
miss_regfile = sorted(reg_files - register_found)
empty = sorted((c, w) for c, v in declared.items()
               for w, val in (('desc', v[1]), ('usage', v[2])) if not val.strip())

if miss_reg:
    bad += 1
    print('✘ 有命令名但不在注册链（AI 永远看不到）：')
    for c, v in miss_reg:
        print('    %-22s %-14s (%s)' % (c, v[0], v[3]))
if miss_cls:
    bad += 1
    print('✘ 注册链里有这个类但没有 name()（启动即失败）：')
    for c in miss_cls:
        print('    ' + c)
if miss_regfile:
    bad += 1
    print('✘ Shell.java 调了 register 但找不到方法实现：' + ', '.join(miss_regfile))
if empty:
    bad += 1
    print('✘ 空 desc / usage：' + ', '.join('%s.%s' % e for e in empty))

if bad == 0:
    print('✔ 命令声明与注册链一致，没有脱线命令，desc/usage 均非空')
    print('  注：这是静态核对；命令能否真跑还要靠设备端验证。')
sys.exit(1 if bad else 0)
PY
