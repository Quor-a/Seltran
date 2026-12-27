package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.AnbashRunner;

/**
 * `bash` —— 跑 Anbash（安卓自己的 shell，原创 C11 实现）。
 *
 * <h3>它和终端不是一条路</h3>
 * 终端 = Alpine rootfs + proot + 真 PTY，重、但完整；anbash = 单个 90 KB 的
 * 原生可执行文件，不依赖 rootfs / proot / busybox，装完即用。两者并存：
 * 要 `apk add python3` 那种生态用终端，要「一条命令跑个 shell 片段」用这里。
 *
 * <h3>它不是兼容层</h3>
 * anbash 自己切词、自己建语法树、自己展开、自己 fork/exec，不转发给
 * bash/sh/mksh，不调 system()/popen()/wordexp()。所以 `bash -c` 里的语法
 * 由它自己解释 —— 这也意味着 `set -x` / `trap` / here-doc `<<` 等未实现，
 * 遇到时如实报错比假装支持好。
 */
public final class CmdsBash {

    private CmdsBash() { }

    public static void register(Shell sh) {
        sh.register(new CmdBash());
    }

    static class CmdBash implements Shell.Command {
        public String name() { return "bash"; }

        public String desc() {
            return "跑 Anbash（安卓原生 shell，免 rootfs；API 28+）";
        }

        public String usage() {
            return "bash -c <脚本>              执行一段脚本（引号原样保留）\n"
                 + "bash <词...>                把整行当一个脚本执行\n"
                 + "bash version                版本与能力\n"
                 + "bash help                   内建命令表\n"
                 + "bash selapi <子命令>         在 shell 里查 API 索引（等价于 api 命令）\n"
                 + "\n"
                 + "已实现: 变量/参数修饰(${V#p}/${V%p}/${V/p/r}、${x-d}/${x:-d}/${x+d}/${x?e})、\n"
                 + "        $(...)、$((算术))、索引数组/关联数组(declare -a/-A、a+=(...) 追加、\n"
                 + "        ${m[$k]} 下标展开)、glob、if/for/while/until/case、函数、管道、重定向、\n"
                 + "        后台作业、set -e/-u/-x、嵌套 bash -c（设备上没有 bash 也走自执行）、\n"
                 + "        内建含 selapi/rga（cd/echo/printf/test/eval/source/jobs/getprop/setprop/...；\n"
                 + "        bash help 看全部）\n"
                 + "已实现: trap EXIT/INT/TERM/HUP/QUIT/USR1/USR2（信号只置标志，\n"
                 + "        命令在安全点执行）、here-doc <<（基础形式，正文可含 $VAR）。\n"
                 + "here-doc 限制: 结束符后只能跟换行；不支持 <<- 去 tab、\n"
                 + "        也不支持 <<'EOF' 禁止变量展开（明确报错比假装支持好）。\n"
                 + "未实现（如实）: 完整 POSIX 兼容（它不是 bash/mksh/ash 的移植或包装）\n"
                 + "\n"
                 + "要求 Android 9+（API 28）：依赖 bionic 的 glob(3)，该符号 API 28 起才有。\n"
                 + "只查 API 面不需要它，用 api 命令（纯 App 进程内，全版本可用）。";
        }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            if (!AnbashRunner.available(ctx)) {
                return "✘ " + AnbashRunner.whyUnavailable(ctx)
                     + "\n  只查 API 面请用 api 命令（不需要 anbash）。";
            }
            if (argv.length == 0) return usage();

            String first = argv[0];
            if (first.equals("version") || first.equals("--version")) {
                // 直接问 anbash 自己的 --version：main.c 里那一条只 printf 一行。
                //
                // 旧实现为了凑「版本 + 内建数量 + uname」跑了一整段分号脚本
                // （echo …; echo …; uname …），真机上版本行会被重复输出几遍。
                // 版本事实只在 C 侧那一份printf里，这里不再拼脚本、不再抄版本号。
                AnbashRunner.Result r = AnbashRunner.exec(ctx, listOf(bin(ctx), "--version"));
                StringBuilder sb = new StringBuilder();
                if (r.ok() && !r.out.trim().isEmpty()) {
                    sb.append(r.out.trim());
                } else {
                    sb.append("anbash (Seltran 内置) — 版本读取失败：")
                      .append(r.err.trim().isEmpty() ? "(无错误输出)" : r.err.trim());
                }
                sb.append("\n实现: 原创 C11 shell，非 bash/mksh 的移植或包装\n")
                  .append("能力: 变量/参数展开、$(...)、if/for/while/case、函数、管道、重定向、后台作业\n")
                  .append("内建命令: bash help\n")
                  .append("最低版本: Android 9 / API 28（bionic 的 glob(3)）\n");
                return sb.toString();
            }
            if (first.equals("help") && argv.length == 1) {
                AnbashRunner.Result r = AnbashRunner.exec(ctx, listOf(bin(ctx), "-c", "help"));
                return r.ok() ? r.out : ("✘ " + r.err + r.out);
            }
            if (first.equals("--help") || first.equals("-h") || first.equals("-?")) {
                // 旧实现把 "--help" 当脚本名扔进 `-c`（报 command not found）；
                // 现在直接问 anbash 自己的 --help（用法 + 内建表），与原生执行一致。
                AnbashRunner.Result r = AnbashRunner.exec(ctx, listOf(bin(ctx), "--help"));
                return r.ok() ? r.out : ("✘ " + r.err + r.out);
            }

            String script;
            if (first.equals("-c")) {
                // 引号由调用方保留：后面整段就是脚本，不再拼接
                StringBuilder sb = new StringBuilder();
                for (int i = 1; i < argv.length; i++) {
                    if (i > 1) sb.append(' ');
                    sb.append(argv[i]);
                }
                script = sb.toString();
            } else {
                // 无 -c：整行当一个脚本（`bash selapi class Activity` 走这条）
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < argv.length; i++) {
                    if (i > 0) sb.append(' ');
                    sb.append(argv[i]);
                }
                script = sb.toString();
            }
            if (script.trim().isEmpty()) return "✘ 空脚本";

            AnbashRunner.Result r = AnbashRunner.runScript(ctx, script);
            StringBuilder out = new StringBuilder();
            out.append(r.out);
            if (!r.err.isEmpty()) {
                if (out.length() > 0 && out.charAt(out.length() - 1) != '\n') out.append('\n');
                out.append(r.err);
            }
            if (!r.ok()) {
                out.append("\n[anbash 退出码 ").append(r.code).append(']');
            }
            if (out.length() == 0) out.append("（无输出，退出码 ").append(r.code).append("）");
            return out.toString();
        }

        private static String bin(Context ctx) {
            return AnbashRunner.binary(ctx).getAbsolutePath();
        }

        private static java.util.List<String> listOf(String... a) {
            return java.util.Arrays.asList(a);
        }
    }
}
