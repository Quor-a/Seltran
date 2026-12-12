package com.seltran.shell;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * 常驻服务的**守护进程**（第三个 shell uid 进程，职责只有一件：把 {@link ShellServer} 拉回来）。
 *
 * <h3>为什么 Shizuku 不需要、而我们必须有</h3>
 * Shizuku 的 ServiceStarter 靠 binder 把服务挂到 App 的 ContentProvider 上，App 侧是
 * 常驻前台服务，明白地持有 binder 并在死亡时提示用户。Seltran 走的是**自己实现的回环 socket**，
 * 没有 binder 可挂，一旦 {@code ShellServer} 因为任何原因退出（lmkd 回收 / ART 崩溃 /
 * accept 历史 bug / 用户清了后台），App 侧只有「下次要用的时候才发现连不上」——
 * 表现出来就是用户说的「几分钟就没了，还得重新连一次无线调试」。
 *
 * 这个 keeper 补的就是这一环：
 * <ul>
 *   <li>每 20 秒对自己进程内的 {@code 127.0.0.1:port} 做一次**带 token 的握手**（不是裸 TCP 探测，
 *       半死的 accept 队列会被判成活）；</li>
 *   <li>握手失败就按 Shizuku 的 {@code USER_SERVICE_CMD_FORMAT} 重新 {@code app_process} 起一个，
 *       并且**连自己起的子进程也套 setsid**，避免"守护拉起的服务跟着守护一起被会话清理带走"；</li>
 *   <li>失败退避：连续失败时间隔从 20s 翻到 120s，不让死循环把电量烧掉；</li>
 *   <li>把「存活 / 重启次数 / 最后一次错误」写进 {@code seltran_keeper.status}，
 *       App 的「复制诊断」直接 cat 出来 —— 下次再出问题不用猜。</li>
 * </ul>
 *
 * <h3>它自己怎么活</h3>
 * 由 {@code AdbBootstrap} 用 {@code setsid} 拉起，脱离 adbd 的会话；本身不做任何重活，
 * 就是一个 sleep 循环，被 lmkd 挑中的概率远低于主服务。
 *
 * <h3>参数</h3>
 * <pre>ShellKeeper &lt;port&gt; &lt;token&gt; &lt;apkPath&gt; &lt;logPath&gt;</pre>
 */
public final class ShellKeeper {

    private static final String TAG = "SeltranKeeper";
    public static final String PID_FILE = "/data/local/tmp/seltran_keeper.pid";
    public static final String STATUS_FILE = "/data/local/tmp/seltran_keeper.status";

    /** 正常巡检间隔。 */
    private static final long INTERVAL_OK_MS = 20_000L;
    /** 连续失败后的最大间隔。 */
    private static final long INTERVAL_MAX_MS = 120_000L;

    public static void main(String[] args) {
        int port = 38271;
        String token = "";
        String apk = "";
        String log = "/data/local/tmp/seltran_starter.log";
        try {
            if (args.length >= 1) port = Integer.parseInt(args[0].trim());
            if (args.length >= 2) token = args[1];
            if (args.length >= 3) apk = args[2];
            if (args.length >= 4) log = args[3];
        } catch (Throwable ignored) {
        }
        if (token.isEmpty() || apk.isEmpty()) {
            System.err.println("ERR missing args");
            return;
        }

        // 单实例：已经有 keeper 在跑就别再来一个（两个 keeper 会互相把对方拉起的实例顶掉）
        int myPid = android.os.Process.myPid();
        int running = readPid(PID_FILE);
        if (running > 0 && running != myPid && processAlive(running) && isKeeper(running)) {
            System.err.println("ALREADY keeper pid=" + running);
            return;
        }
        writeText(PID_FILE, String.valueOf(myPid));

        // 尽力调低 oom_score_adj（uid 2000 通常写不进负值，失败就退到 0）
        try (FileOutputStream f = new FileOutputStream("/proc/self/oom_score_adj")) {
            f.write("-1000\n".getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            try (FileOutputStream f = new FileOutputStream("/proc/self/oom_score_adj")) {
                f.write("0\n".getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored2) {
            }
        }

        System.out.println("KEEPER-READY " + port + " pid=" + myPid);
        System.out.flush();

        int restarts = 0;
        int consecutiveFail = 0;
        long startedAt = System.currentTimeMillis();
        String lastErr = "";

        while (true) {
            // 🔴 APK 路径失效就自己退出。App 一旦更新/重装，/data/app/~~xxx/com.seltran-1/base.apk
            //    这个路径就变了；老 keeper 手里攥着的是**旧路径**，它好心拉起的服务必定
            //    ClassNotFoundException。它自己退出之后，AdbBootstrap 下次固化会带上新路径起一个新的。
            if (!new File(apk).exists()) {
                System.err.println("APK-GONE " + apk);
                return;
            }
            boolean alive = handshake(port, token);
            long now = System.currentTimeMillis();
            if (alive) {
                consecutiveFail = 0;
                writeStatus(port, myPid, restarts, startedAt, now, lastErr);
            } else {
                String err = relaunch(port, token, apk, log);
                boolean back = handshake(port, token) || handshake(port, token);
                if (back) {
                    restarts++;
                    consecutiveFail = 0;
                    lastErr = err.isEmpty() ? "服务曾离线，已重启" : err;
                    writeStatus(port, myPid, restarts, startedAt, System.currentTimeMillis(), lastErr);
                } else {
                    consecutiveFail++;
                    lastErr = err.isEmpty() ? "重启后仍连不上" : err;
                    writeStatus(port, myPid, restarts, startedAt, System.currentTimeMillis(), lastErr);
                }
            }

            long sleep = alive ? INTERVAL_OK_MS
                    : Math.min(INTERVAL_MAX_MS, INTERVAL_OK_MS * (1L << Math.min(consecutiveFail, 3)));
            try {
                Thread.sleep(sleep);
            } catch (InterruptedException ignored) {
                // 被要求停下（例如手机即将重启），直接退出即可，不要重试
                return;
            }
        }
    }

    /**
     * 重新拉起 ShellServer。
     *
     * 🔴 与 {@code AdbBootstrap.launchCmd} 用**同一套**结构（setsid + CLASSPATH + --nice-name + 重定向），
     *    两处不一致就会出现「手动固化能活、守护拉起来的活不了」这种最难查的偏差。
     */
    private static String relaunch(int port, String token, String apk, String log) {
        String inner = "CLASSPATH='" + apk + "' exec app_process /system/bin"
                + " --nice-name='seltran_sh' com.seltran.shell.ShellServer " + port + " '" + token + "'";
        // > /dev/null：守护拉起的实例不需要别人读它的 stdout，日志由 log 文件负责
        // 结构与 AdbBootstrap.launchShellCmd 完全一致：setsid 优先，缺失则退回 ( ... & )。
        // 注意不能写成 "A & || B" —— `&` 已经是列表分隔符，后面直接跟 `||` 是语法错。
        String launch = "if command -v setsid >/dev/null 2>&1; then "
                + "setsid sh -c \"" + inner + "\" >>" + log + " 2>&1 </dev/null & "
                + "else ( " + inner + " >>" + log + " 2>&1 </dev/null & ); fi";
        try {
            ProcessBuilder pb = new ProcessBuilder("/system/bin/sh", "-c", launch);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            // 等外层 sh 自己退出（后台作业 + 脚本结束，通常 50ms 内）。
            // 旧写法是 sleep 后再 destroy() —— 万一 sh 还没 fork 完，destroy 会把
            // 父进程连同还没成型的 app_process 一起干掉，等于这次自愈白做。
            try {
                p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            // 还活着说明 setsid 没 detach 成功，此时才需要强行收掉，避免 keeper 攒僵尸
            if (p.isAlive()) {
                try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
            // 再给 app_process 一点冷启动时间（ART 加载 APK 的 dex 通常 0.3~1.2s）
            Thread.sleep(900);
            return "";
        } catch (Throwable e) {
            return "relaunch 失败：" + e;
        }
    }

    /** 带 token 的握手探测 —— 裸 TCP connect 成功不代表服务真的能执行命令。 */
    private static boolean handshake(int port, String token) {
        Socket s = null;
        try {
            s = new Socket();
            s.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 700);
            s.setSoTimeout(1500);
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
            DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
            out.writeUTF(token);
            out.flush();
            return "OK".equals(in.readUTF());
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static int readPid(String path) {
        try (RandomAccessFile f = new RandomAccessFile(path, "r")) {
            return Integer.parseInt(f.readLine().trim());
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static boolean processAlive(int pid) {
        return new File("/proc/" + pid).exists();
    }

    /** pid 可能被系统复用，所以还要核 cmdline 里确实是 ShellKeeper。 */
    private static boolean isKeeper(int pid) {
        try (RandomAccessFile f = new RandomAccessFile("/proc/" + pid + "/cmdline", "r")) {
            byte[] buf = new byte[512];
            int n = f.read(buf);
            if (n <= 0) return false;
            String s = new String(buf, 0, n, StandardCharsets.UTF_8);
            return s.contains("ShellKeeper");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void writeStatus(int port, int pid, int restarts, long startedAt, long now, String lastErr) {
        String body = "port=" + port
                + "\npid=" + pid
                + "\nrestarts=" + restarts
                + "\nkeeper_uptime_s=" + ((now - startedAt) / 1000)
                + "\nalive_at=" + now
                + "\nlast_err=" + (lastErr == null ? "" : lastErr.replace('\n', ' '));
        writeText(STATUS_FILE, body);
    }

    private static void writeText(String path, String body) {
        try (FileOutputStream f = new FileOutputStream(path)) {
            f.write(body.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }
}
