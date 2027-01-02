package com.seltran.shell;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Seltran特权命令服务（shell uid 常驻进程）—— 本项目的「starter」。
 *
 * <h3>为什么需要它</h3>
 * Android 11+ 的无线调试有两个致命性质：
 * <ol>
 *   <li>连接端口每次开关无线调试都会变，断了要重新连；</li>
 *   <li><b>关掉 Wi-Fi 无线调试服务就停</b>，adb 连接随之失效，权限立刻没了。</li>
 * </ol>
 * 官方 adb 是靠电脑上常驻的 adb server 解决的；手机端自连只能靠「把权限固化下来」——
 * 也就是 Shizuku 走的 starter 路线：借一次 adb shell 的 shell 身份，用 app_process
 * 拉起一个自己的常驻进程。这个进程 uid = 2000(shell)，**从此与 adb 连接无关**：
 * 断 Wi-Fi、关无线调试、拔线都不影响，直到手机重启。
 *
 * <h3>怎么被拉起</h3>
 * <pre>
 * CLASSPATH=&lt;APK 路径&gt; /system/bin/app_process /system/bin \
 *     --nice-name=seltran_sh com.seltran.shell.ShellServer &lt;port&gt; &lt;token&gt;
 * </pre>
 * 由 {@code net.AdbBootstrap} 通过已建立的 adb 通道（无线 / USB）下发，
 * 并且必须套 {@code setsid}（见 {@code AdbBootstrap.launchCmd}：不脱离会话，
 * 关无线调试时 adbd 清会话会把它一起带走 —— 这就是「几分钟就没了」的根因之一）。
 *
 * <h3>协议</h3>
 * 只听 127.0.0.1，握手先发 token（一行），之后每条命令：
 * 请求 = [4 字节大端长度][UTF-8 命令]，响应 = [4 字节大端长度][UTF-8 输出]。
 * 输出含 stdout+stderr 与一行退出码，调用方据此判断成败。
 *
 * <h3>2026-12-12 加固（对齐 Shizuku ServiceStarter 的存活策略）</h3>
 * <ul>
 *   <li><b>accept 异常不再退出进程</b>：旧版 {@code catch (Throwable) { print; }} 在 main 里，
 *       只要 accept 抛一次（信号中断 / fd 耗尽 / OOM 建线程失败），main 返回 → 进程死 →
 *       固化永久失效，而且 App 侧只有下次调用才发现。现在只 sleep 200ms 继续。</li>
 *   <li><b>SO_REUSEADDR + 绑定重试</b>：旧版 {@code new ServerSocket(port)} 没开 REUSEADDR，
 *       上一个实例的 TIME_WAIT 会让重启直接 {@code Address already in use} → FATAL → 死。</li>
 *   <li><b>单实例判定</b>：启动前先握手自己一次，已经有人在服务就直接退出，
 *       避免 keeper 和手动重启互相抢端口（旧版两个实例必定一个 FATAL）。</li>
 *   <li><b>尽力调低 oom_score_adj</b>：uid 2000 没有 CAP_SYS_RESOURCE，写 -1000 会被拒，
 *       静默忽略；能写进去的设备就少被 lmkd 收一次。</li>
 * </ul>
 */
public final class ShellServer {

    private static final String TAG = "SeltranShell";
    /** 单条命令输出上限，防止 `cat /dev/urandom` 类命令把 App 内存打爆。 */
    private static final int MAX_OUTPUT = 512 * 1024;

    /** pid 文件：守护进程（ShellKeeper）与「复制诊断」都读它，判断主服务是不是同一代实例。 */
    public static final String PID_FILE = "/data/local/tmp/seltran_starter.pid";

    public static void main(String[] args) {
        int port = 38271;
        String token = "";
        try {
            if (args.length >= 1) port = Integer.parseInt(args[0].trim());
            if (args.length >= 2) token = args[1];
        } catch (Throwable ignored) {
        }
        if (token.isEmpty()) {
            System.err.println("ERR missing token");
            return;
        }

        // ① 单实例：端口上已经有人在用同一 token 正常握手，就认它，别再起一个抢端口
        if (alreadyServing(port, token)) {
            System.err.println("ALREADY " + port);
            return;
        }

        // ② 尽力让自己更不容易被回收。没权限就静默失败（uid 2000 通常写不进负值）
        try (FileOutputStream f = new FileOutputStream("/proc/self/oom_score_adj")) {
            f.write("-1000\n".getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            // 试一次 0：正值一定能写，至少别被算成"最该杀的后台"
            try (FileOutputStream f = new FileOutputStream("/proc/self/oom_score_adj")) {
                f.write("0\n".getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored2) {
            }
        }

        // ③ pid 落盘（纯诊断用，失败不影响服务）
        try (FileOutputStream f = new FileOutputStream(PID_FILE)) {
            f.write(String.valueOf(android.os.Process.myPid()).getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }

        // ④ 绑定：必须 REUSEADDR + 重试。inline 的 TIME_WAIT 是重启失败的头号原因
        ServerSocket server = null;
        for (int i = 0; i < 20 && server == null; i++) {
            try {
                ServerSocket s = new ServerSocket();
                s.setReuseAddress(true);
                s.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 16);
                server = s;
            } catch (Throwable e) {
                System.err.println("BIND-RETRY " + i + " " + e);
                try {
                    Thread.sleep(300);
                } catch (InterruptedException ignored) {
                }
            }
        }
        if (server == null) {
            System.err.println("FATAL bind failed");
            return;
        }

        System.out.println("READY " + port);
        System.out.flush();

        // 内置 adbd：上次通过控制命令开过（/data/local/tmp/seltran_adb.cfg 有记录）就自动恢复监听，
        // 这样 keeper 拉起新的 ShellServer 后 127.0.0.1:5555 也还在。绑不上（如真 adbd 已占端口）静默跳过。
        try {
            MiniAdbd.autoStartFromCfg();
        } catch (Throwable ignored) {
        }

        // ⑤ accept 循环：任何异常都只记录并继续，绝不让 main 返回（返回 = 进程退出 = 固化失效）
        while (true) {
            try {
                Socket s = server.accept();
                Thread t = new Thread(new Conn(s, token), TAG + "-" + port);
                t.setDaemon(true);
                t.start();
            } catch (Throwable e) {
                System.err.println("ACCEPT-ERR " + e);
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ignored) {
                }
            }
        }
    }

    /** 端口上是否已有一个**能正常握手**的同 token 实例。连不上/握手不对都算没有。 */
    private static boolean alreadyServing(int port, String token) {
        Socket s = null;
        try {
            s = new Socket();
            s.connect(new InetSocketAddress("127.0.0.1", port), 500);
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

    /** 单连接处理：一次握手，之后可复用多条命令。 */
    private static final class Conn implements Runnable {
        private final Socket socket;
        private final String token;

        Conn(Socket s, String token) {
            this.socket = s;
            this.token = token;
        }

        @Override
        public void run() {
            try {
                socket.setSoTimeout(0);          // 长连接：命令可能很久
                DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                String hello = in.readUTF();
                if (!token.equals(hello.trim())) {
                    out.writeUTF("ERR auth");
                    out.flush();
                    socket.close();
                    return;
                }
                out.writeUTF("OK");
                out.flush();
                while (true) {
                    int len;
                    try {
                        len = in.readInt();
                    } catch (Exception eof) {
                        break;                    // 客户端正常断开
                    }
                    if (len <= 0 || len > 64 * 1024) break;
                    byte[] buf = new byte[len];
                    in.readFully(buf);
                    String cmd = new String(buf, StandardCharsets.UTF_8);
                    String result = exec(cmd);
                    byte[] body = result.getBytes(StandardCharsets.UTF_8);
                    out.writeInt(body.length);
                    out.write(body);
                    out.flush();
                }
            } catch (Throwable ignored) {
            } finally {
                try {
                    socket.close();
                } catch (IOException ignored) {
                }
            }
        }

        /** 执行一条命令，返回「输出 + 退出码」，超时强杀。 */
        private static String exec(String cmd) {
            // 内置 adbd 的内部控制指令：在进程内直接处理（不经过 sh）
            if (cmd.startsWith("__seltran_adbd__")) {
                String r;
                try {
                    r = MiniAdbd.control(cmd);
                } catch (Throwable e) {
                    r = "ERR " + e;
                }
                return r + "\n[__CY_EXIT__]0";
            }
            Process p = null;
            try {
                p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                        .redirectErrorStream(true)
                        .start();
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                InputStream is = p.getInputStream();
                byte[] chunk = new byte[8192];
                long deadline = System.currentTimeMillis() + 60_000L;
                int r;
                while ((r = is.read(chunk)) > 0) {
                    if (bos.size() < MAX_OUTPUT) bos.write(chunk, 0, Math.min(r, MAX_OUTPUT - bos.size()));
                    if (System.currentTimeMillis() > deadline) {
                        p.destroy();
                        return new String(bos.toByteArray(), StandardCharsets.UTF_8) + "\n[__CY_TIMEOUT__]";
                    }
                }
                int code = p.waitFor();
                String text = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                return text + "\n[__CY_EXIT__]" + code;
            } catch (Throwable e) {
                return "ERR " + e + "\n[__CY_EXIT__]127";
            } finally {
                if (p != null) try {
                    p.destroy();
                } catch (Throwable ignored) {
                }
            }
        }
    }
}
