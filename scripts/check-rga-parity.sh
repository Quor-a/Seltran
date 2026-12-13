#!/usr/bin/env bash
# C 与 Java 两端 rga 的命中集合对照测试
#
# 为什么要有这个：`rga` 是同一个名字的两套实现 ——
#   · App 侧（CmdsRga.java）：命令表 / 系统提示词 / 权限面 / 源码面 / 元信息
#                              / API 索引 / 命令历史 / 任意目录文件
#   · anbash 侧（rga.c）：索引目录里的纯文本表 + 任意目录文件
# 语料范围**有意不同**（api.idx 是前缀压缩格式，grep 出来没意义；即 App 侧独有），
# 但重叠的那部分——四张表的文本检索与文件检索——必须是同一套语义：
# 同样忽略大小写、同样 AND、同样 `出处:行号: 内容` 的输出。谁改了一边，这里立刻红。
#
# 怎么做到的：把**真实的** CmdsRga.java + SelapiIndex.java 用 javac 编起来，
# 只把 android.* 那三层（Context / SelapiAssets / Shell）换成替身 ——
# 不是重写一份逻辑去对拍，那份逻辑本身就是被测对象。
#
# 依赖：一个 C 编译器（zig / gcc / clang 任一）+ JDK。缺依赖时明确报「跳过」并返回 0，
# 但会打印缺什么 —— 不假装通过。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IDX="$ROOT/app/src/main/assets/seltranshell"
WORK="$ROOT/.wb-tmp/rga-parity"
SRC_RGA="$ROOT/app/src/main/cpp/anbash/src/rga.c"
SRC_UTIL="$ROOT/app/src/main/cpp/anbash/src/util.c"
SRC_INC="$ROOT/app/src/main/cpp/anbash/include"
JAVA_RGA="$ROOT/app/src/main/java/com/seltran/shell/kit/engine/CmdsRga.java"
JAVA_IDX="$ROOT/app/src/main/java/com/seltran/shell/kit/engine/SelapiIndex.java"

# ── 找 C 编译器 ──
CC=""
if command -v zig >/dev/null 2>&1; then CC="zig cc"
elif [ -x "D:/zigpkg/x/ziglang/zig.exe" ]; then CC="D:/zigpkg/x/ziglang/zig.exe cc"
elif command -v gcc >/dev/null 2>&1; then CC="gcc"
elif command -v clang >/dev/null 2>&1; then CC="clang"
fi

JAVAC=""
command -v javac >/dev/null 2>&1 && JAVAC="javac"
JAVA=""
command -v java >/dev/null 2>&1 && JAVA="java"

if [ -z "$CC" ] || [ -z "$JAVAC" ] || [ -z "$JAVA" ]; then
  echo "… 跳过：$([ -z "$CC" ] && echo '没有 C 编译器 ')$([ -z "$JAVAC" ] && echo '没有 javac ')$([ -z "$JAVA" ] && echo '没有 java ')"
  echo "  （这不是通过，是没有验证手段；装上任一 C 编译器 + JDK 后重跑）"
  exit 0
fi

if [ ! -f "$IDX/api.idx" ]; then
  echo "✘ 索引资产缺失：$IDX/api.idx"
  echo "  先跑 python scripts/build-seltranshell-index.py <Seltranshell 解压目录>"
  exit 1
fi

mkdir -p "$WORK/stub/android/content" \
         "$WORK/stub/com/seltran/data" \
         "$WORK/stub/com/seltran/shell/kit/engine" \
         "$WORK/harness" "$WORK/out" "$WORK/files/sub/deep" "$WORK/files/.git" "$WORK/files/node_modules"

# ══════════════════════════════════════════════════════════════════
#  Java 侧的三个替身：只替换 android.* 依赖，逻辑一行不改
# ══════════════════════════════════════════════════════════════════

cat > "$WORK/stub/android/content/Context.java" <<'EOF'
package android.content;
/** 测试替身：CmdsRga 只把 Context 透传给 SelapiAssets，本身不碰任何成员。 */
public class Context { }
EOF

cat > "$WORK/stub/com/seltran/data/SelapiAssets.java" <<'EOF'
package com.seltran.data;

import java.io.File;

/**
 * 测试替身：真实实现从 APK assets 解压到 filesDir，宿主机上没有这一套。
 * 这里直接读 -Dselapi.dir 给的目录 —— 索引内容与设备上完全是同一份文件。
 */
public final class SelapiAssets {
    public static final SelapiAssets INSTANCE = new SelapiAssets();

    public String getLastError() { return "harness"; }

    public static File ensure(android.content.Context ctx) {
        String d = System.getProperty("selapi.dir");
        return (d == null || d.isEmpty()) ? null : new File(d);
    }
}
EOF

cat > "$WORK/stub/com/seltran/shell/kit/engine/Shell.java" <<'EOF'
package com.seltran.shell.kit.engine;

import android.content.Context;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 测试替身：只保留 CmdsRga 用到的契约（接口 + 三张表 + padW）。
 * 真实 Shell 依赖 android.* 的 Settings / PackageManager，宿主机起不来。
 */
public class Shell {

    public interface Command {
        String name();
        String usage();
        String desc();
        String exec(String[] argv, Shell sh);
    }

    public static class CmdException extends RuntimeException {
        public CmdException(String msg) { super(msg); }
    }

    public interface RowFn { void on(int no, String text); }

    public interface DocSource {
        String id();
        String label();
        String size();
        String hint();
        void each(String kw, RowFn fn);
    }

    private final Map<String, Command> mCmds = new LinkedHashMap<>();
    private final Map<String, DocSource> mDocs = new LinkedHashMap<>();
    private final List<String> mHist = new ArrayList<>();

    public Context context() { return null; }
    public Map<String, Command> commands() { return mCmds; }
    public Map<String, DocSource> docSources() { return mDocs; }
    public List<String> history() { return mHist; }
    public void register(Command c) { mCmds.put(c.name(), c); }
    public void registerDocSource(DocSource s) { if (s != null) mDocs.put(s.id(), s); }

    /** 与真实 Shell.padW 同一实现（只影响对齐显示，--flat 输出用不到）。 */
    public static String padW(String s, int width) {
        int w = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            w += (c >= 0x1100 && c <= 0xFF60) ? 2 : 1;
        }
        StringBuilder sb = new StringBuilder(s);
        for (int i = w; i < width; i++) sb.append(' ');
        return sb.toString();
    }
}
EOF

cat > "$WORK/harness/RgaMain.java" <<'EOF'
package harness;

import com.seltran.shell.kit.engine.CmdsRga;
import com.seltran.shell.kit.engine.Shell;

/**
 * 桌面 harness：跑**真实的** CmdsRga + 真实的索引文件，只把 android.* 换成替身。
 *
 * 存在理由：rga 的一半语料是 APK 内置索引与系统提示词，宿主机上没有 Context 就
 * 起不来整个 Shell。但若因此「只编译不运行」，就等于拿编译通过当验证 ——
 * 本项目已经在「编译过了但语义错」上踩过太多次。
 */
public final class RgaMain {

    public static void main(String[] args) {
        Shell sh = new Shell();
        add(sh, "sms", "★ 发短信 / 读短信（需 SEND_SMS / READ_SMS）");
        add(sh, "content", "用 ContentResolver 查联系人/日历/通话/短信/媒体（别名 contacts、calendar…）");
        add(sh, "camera", "拍照 / 前摄 / 手电筒（需 CAMERA）");
        add(sh, "keyguard", "锁屏状态 / 解锁 / 设密码（需 DISMISS_KEYGUARD 或无障碍）");
        add(sh, "pip", "画中画进入/退出（enter / exit / state）");
        add(sh, "rga", "★ 按功能/描述找命令、找提示词口径、找索引条目、在文件里 grep");

        sh.registerDocSource(prompt());
        CmdsRga.register(sh);

        String[] rest = new String[Math.max(0, args.length - 1)];
        System.arraycopy(args, 1, rest, 0, rest.length);

        Shell.Command c = sh.commands().get("rga");
        try {
            System.out.print(c.exec(rest, sh));
        } catch (Shell.CmdException e) {
            System.out.println("✘ " + e.getMessage());
            System.exit(1);
        } catch (Throwable t) {
            t.printStackTrace();
            System.exit(2);
        }
    }

    private static void add(Shell sh, final String name, final String desc) {
        sh.register(new Shell.Command() {
            public String name() { return name; }
            public String desc() { return desc; }
            public String usage() { return name; }
            public String exec(String[] argv, Shell s) { return ""; }
        });
        sh.history().add("settings get global adb_enabled");
    }

    /** 系统提示词替身：几行真实口径，用于验证 prompt 源的打分与「正文在前」布局。 */
    private static Shell.DocSource prompt() {
        return new Shell.DocSource() {
            public String id() { return "prompt"; }
            public String label() { return "系统提示词"; }
            public String size() { return "5 行"; }
            public String hint() { return "AI 看到的原文；改口径要改代码"; }

            public void each(String kw, Shell.RowFn fn) {
                String[] lines = {
                    "",
                    "- **内容与个人数据**（这些不是「读不到」，只是要用户授权）：",
                    "  `content query` 一条命令覆盖联系人/日历/通话记录/短信/媒体；",
                    "  拍照数据用 `camera`，锁屏用 `keyguard`，闹钟用 `alarm`，输入法用 `ime`，",
                    "  发短信用 `sms`，拨号用 `tel`，蓝牙用 `bt`，录音用 `mic`，悬浮窗用 `overlay`。",
                    "- 🔴 **记不清命令名时先 `rga <功能关键词>`，不要靠猜。**"
                };
                for (int i = 0; i < lines.length; i++) {
                    if (lines[i].isEmpty()) continue;
                    fn.on(i + 1, lines[i] + " · L" + (i + 1));
                }
            }
        };
    }

    private RgaMain() { }
}
EOF

# ── 编 C 端 ──
printf '#include <stdio.h>\nint rga_run(int, char **, FILE *);\nint main(int c, char **v){return rga_run(c,v,stdout);}\n' \
  > "$WORK/cmain.c"
set -e
# shellcheck disable=SC2086
$CC -std=c11 -O2 -w -D_POSIX_C_SOURCE=200809L -I"$SRC_INC" \
    "$WORK/cmain.c" "$SRC_RGA" "$SRC_UTIL" -o "$WORK/rga-c"
# ── 编 Java 端（真实源文件 + 三个替身）──
"$JAVAC" -encoding UTF-8 -d "$WORK/out" \
    "$WORK/stub/android/content/Context.java" \
    "$WORK/stub/com/seltran/data/SelapiAssets.java" \
    "$WORK/stub/com/seltran/shell/kit/engine/Shell.java" \
    "$JAVA_RGA" "$JAVA_IDX" "$WORK/harness/RgaMain.java"
set +e

# ── 文件搜索用的固定语料（内容固定，两端读同一份）──
printf 'alpha\nneedle here\nomega\n' > "$WORK/files/a.txt"
printf 'x\nneedle in sub\n'       > "$WORK/files/sub/b.md"
printf 'needle deep\n'            > "$WORK/files/sub/deep/c.log"
printf 'needle in git\n'          > "$WORK/files/.git/d.txt"
printf 'needle in node_modules\n' > "$WORK/files/node_modules/e.js"
printf 'bin\0needle\n'            > "$WORK/files/bin.dat"

run_c()  { SELAPI_ROOT="$IDX" "$WORK/rga-c" "$@" > "$WORK/c.out" 2>/dev/null; }
run_j()  {
  "$JAVA" -Dfile.encoding=UTF-8 "-Dselapi.dir=$IDX" -cp "$WORK/out" \
      harness.RgaMain rga --flat "$@" > "$WORK/j.out" 2>/dev/null
}

bad=0
n=0
# 两端选项拼写已统一（C 侧也收 --path / --limit / --ctx / --case）；
# 上限给 50 是为了取消截断：两端截断顺序不同（一端按相关度、一端按文件序），
# 那样比出来的差异是排序策略，不是匹配语义。
check() {
  local desc="$1"; shift
  n=$((n + 1))
  run_c "$@" --limit 50
  run_j --limit 50 "$@"
  # CRLF 与路径分隔符都要归一化：Windows 上 C 的 stdout 是文本模式，
  # 而 Java 的 File.getAbsolutePath 用反斜杠 —— 这两样都不是实现差异。
  sed -i 's/\r$//' "$WORK/c.out" "$WORK/j.out"
  sed -i 's|\\|/|g' "$WORK/c.out" "$WORK/j.out"
  # 一端按相关度排序、一端按文件顺序：比较的是**命中集合**，所以排序归一化
  LC_ALL=C sort "$WORK/c.out" > "$WORK/c.sorted"
  LC_ALL=C sort "$WORK/j.out" > "$WORK/j.sorted"
  if ! diff -q "$WORK/c.sorted" "$WORK/j.sorted" >/dev/null; then
    bad=$((bad + 1))
    echo "✘ $desc   ($*)"
    diff "$WORK/c.sorted" "$WORK/j.sorted" | head -8
  fi
}

# 只比「重叠语料」：四张表 + 文件。cmd / prompt / api / history 是 App 侧独有。
#
# ⚠ 这里刻意不放中文关键词：C 程序的 argv 在 Windows 上按本地代码页（GBK）转码，
#   而索引文件是 UTF-8 —— 中文词过 argv 后必然对不上。那是宿主的编码问题，
#   不是两侧语义差异。中文匹配只在设备上验证（终端里直接敲 `rga 相机`）。
check "limits 大小写混合"      --src limits camera
check "limits 权限名"          --src limits android.permission.CAMERA
check "limits 归因层"          --src limits T1
check "limits 多词 AND"        --src limits camera T1
check "tiers 全表"             --src tiers T
check "bash 内建"              --src bash selapi
check "bash 分类过滤"          --src bash builtin
check "meta 计数"              --src meta rows
check "无命中"                 --src limits zzzznotexist
check "文件递归+跳二进制"      --path "$WORK/files" needle
check "文件 + 上下文"          --path "$WORK/files" -C 1 needle
check "文件只列路径"          --path "$WORK/files" --list needle

# 大小写敏感：C 用 -s，Java 用 --case（拼写不同，单独一轮）
n=$((n + 1))
SELAPI_ROOT="$IDX" "$WORK/rga-c" --src tiers -s t1 -n 50 > "$WORK/c.out" 2>/dev/null
"$JAVA" -Dfile.encoding=UTF-8 "-Dselapi.dir=$IDX" -cp "$WORK/out" \
    harness.RgaMain rga --flat --src tiers --case t1 --limit 50 > "$WORK/j.out" 2>/dev/null
sed -i 's/\r$//' "$WORK/c.out" "$WORK/j.out"
if ! diff -q "$WORK/c.out" "$WORK/j.out" >/dev/null; then
  bad=$((bad + 1)); echo "✘ 大小写敏感（-s t1，两端都应为 0 命中）"
  diff "$WORK/c.out" "$WORK/j.out" | head -6
fi

# 大小写敏感：大写该命中（同时守住「上一项是不是因为都错了才一致」）
n=$((n + 1))
SELAPI_ROOT="$IDX" "$WORK/rga-c" --src tiers -s T1 -n 50 > "$WORK/c.out" 2>/dev/null
"$JAVA" -Dfile.encoding=UTF-8 "-Dselapi.dir=$IDX" -cp "$WORK/out" \
    harness.RgaMain rga --flat --src tiers --case T1 --limit 50 > "$WORK/j.out" 2>/dev/null
sed -i 's/\r$//' "$WORK/c.out" "$WORK/j.out"
LC_ALL=C sort "$WORK/c.out" > "$WORK/c.sorted"
LC_ALL=C sort "$WORK/j.out" > "$WORK/j.sorted"
if ! diff -q "$WORK/c.sorted" "$WORK/j.sorted" >/dev/null; then
  bad=$((bad + 1)); echo "✘ 大小写敏感（-s T1，两端都该命中）"
  diff "$WORK/c.sorted" "$WORK/j.sorted" | head -6
fi
if [ ! -s "$WORK/j.out" ] || [ ! -s "$WORK/c.out" ]; then
  bad=$((bad + 1)); echo "✘ 大小写敏感：大写 T1 有一端没命中 —— 这一项本身失效了，不能算过"
fi

echo
if [ "$bad" -eq 0 ]; then
  echo "✔ rga 两端对照：$n 项全一致（重叠语料同一套匹配语义）"
  echo "  重叠范围：limits/tiers/bash/meta 四张表 + 文件检索；"
  echo "  App 侧独有：cmd / prompt / api（结构化）/ history —— 见 CmdsRga 头顶注释"
  exit 0
fi
echo "✘ rga 两端对照：$n 项中 $bad 项不一致 —— 匹配语义必须两端同时改"
exit 1
