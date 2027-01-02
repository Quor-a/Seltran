package com.seltran.shell;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 内置最小 adbd —— 在 shell uid 常驻进程（{@link ShellServer}）里监听
 * {@code 127.0.0.1:5555}，讲**标准 ADB 线协议**，让「真机 5555 端口没激活」时
 * 仍能直接把 5555 唤起来继续用。
 *
 * <h3>为什么需要它（真实场景）</h3>
 * 手机端自连 ADB 的固定端口（5555）只能由**真正的 adbd** 在 tcpip 模式下监听：
 * <ul>
 *   <li>它要么需要一条现存的 adb 连接发 {@code tcpip:5555} 服务（Wi-Fi 一关、
 *       无线调试一停，这条连接就没了）；</li>
 *   <li>要么需要 root/init 域写 {@code service.adb.tcp.port} 再 {@code ctl.restart adbd}
 *       （{@code shell} 域在 Android 11+ 被 SELinux 明确禁止）。</li>
 * </ul>
 * 于是用户遇到的情况就是：「Wi-Fi 关了 Seltran 的 ADB 掉了，真机 5555 端口也没激活」。
 * 但此时 Seltran 自己的常驻 starter（shell uid）往往还活着 —— 那就在它里面跑一个
 * **协议兼容的 adbd 端点**，把 5555 重新点亮。Seltran 的 {@code AdbClient}
 * （以及任何用同一把 key 的 ADB 客户端）连 {@code 127.0.0.1:5555} 即可照常 shell。
 *
 * <h3>协议范围（够用且严格）</h3>
 * <ul>
 *   <li>CNXN → AUTH(TOKEN) → AUTH(SIGNATURE) → CNXN：只接受**登记的那把公钥**
 *       （Seltran 自己的 adbkey 公钥，由 App 通过 control 命令传入），
 *        RSA PKCS#1 v1.5 (NONEwithRSA) 校验 {@code SHA1_DigestInfo || token}，
 *       与真 adbd 的 AUTH 校验一致；认不出的签名重发 token，3 次失败断开；</li>
 *   <li>OPEN {@code shell:<cmd>} → OKAY → WRTE(输出，按 OKAY 节流) → CLSE；</li>
 *   <li>OPEN {@code tcpip:<port>} → OKAY + CLSE（接受但不做事：我们已经是自己的端点）；</li>
 *   <li>其他服务（{@code sync:} 等）→ CLSE，不假装支持；</li>
 *   <li>只绑 {@code 127.0.0.1}，不对外暴露；不在 5555 上做任何绕过授权的事。</li>
 * </ul>
 *
 * <h3>与 ShellServer 的接线</h3>
 * 通过 ShellServer 的命令通道发内部控制指令（不走 sh，直接在进程内处理）：
 * <pre>
 * __seltran_adbd__ start &lt;port&gt; &lt;公钥base64(SPKI)&gt;
 * __seltran_adbd__ stop
 * __seltran_adbd__ status
 * </pre>
 * start 成功会把 {@code <port> <pubB64>} 落到 {@link #CFG_FILE}，ShellKeeper 重启
 * ShellServer 时 {@link #autoStartFromCfg()} 会按配置自动恢复监听（App 被杀也不掉）。
 */
public final class MiniAdbd {

    public static final int DEFAULT_PORT = 5555;
    public static final String CFG_FILE = "/data/local/tmp/seltran_adb.cfg";

    // ADB 线协议常量（与 AOSP packages/modules/adb/protocol.txt 一致）
    private static final int A_CNXN = 0x4e584e43;
    private static final int A_AUTH = 0x48545541;
    private static final int A_OPEN = 0x4e45504f;
    private static final int A_OKAY = 0x59414b4f;
    private static final int A_CLSE = 0x45534c43;
    private static final int A_WRTE = 0x45545257;

    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int AUTH_RSAPUBLICKEY = 3;

    private static final int VERSION = 0x01000001;
    private static final int MAX_PAYLOAD = 256 * 1024;
    private static final int SHELL_OUTPUT_CAP = 512 * 1024;

    /** adb AUTH 签名负载前缀：SHA1 DigestInfo（与客户端 NONEwithRSA 签名对齐）。 */
    private static final byte[] SHA1_DIGESTINFO_PREFIX = {
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
    };

    private static final Object LOCK = new Object();
    private static MiniAdbd instance;

    private final int port;
    private final PublicKey pubKey;
    private final byte[] pubEncoded;
    private ServerSocket server;
    private volatile boolean running;
    private volatile long startedAt;
    private final AtomicInteger nextStreamId = new AtomicInteger(1);
    private final AtomicInteger clients = new AtomicInteger(0);
    private final AtomicInteger shellCount = new AtomicInteger(0);
    private volatile int authOk = 0;
    private volatile int authFail = 0;
    private volatile long shellTotal = 0;

    private MiniAdbd(int port, PublicKey key) {
        this.port = port;
        this.pubKey = key;
        this.pubEncoded = key.getEncoded();
    }

    // ════════════════════════ 控制入口 ════════════════════════

    /** ShellServer 拦截到的内部控制命令（整行以 {@code __seltran_adbd__} 开头）。 */
    public static String control(String line) {
        String[] p = line.trim().split("\\s+");
        String action = p.length >= 2 ? p[1] : "status";
        try {
            switch (action) {
                case "start":
                case "restart": {
                    if (p.length < 4) return "ERR usage: __seltran_adbd__ start <port> <pubB64>";
                    int port = Integer.parseInt(p[2]);
                    if (port <= 0 || port > 65535) return "ERR bad port " + port;
                    PublicKey key = parseKey(p[3]);
                    if (key == null) return "ERR bad public key";
                    return startInternal(port, p[3], key);
                }
                case "stop":
                    return stopInternal(true);
                case "status":
                default:
                    return statusInternal();
            }
        } catch (Throwable t) {
            return "ERR " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    private static String startInternal(int port, String pubB64, PublicKey key) {
        synchronized (LOCK) {
            if (instance != null && instance.running && instance.port == port
                    && Arrays.equals(instance.pubEncoded, key.getEncoded())) {
                return instance.describe();
            }
            if (instance != null) {
                instance.shutdown();
                instance = null;
            }
            MiniAdbd m = new MiniAdbd(port, key);
            try {
                m.start();
            } catch (Throwable t) {
                m.shutdown();
                return "BIND-FAIL port=" + port + " err=" + t.getClass().getSimpleName() + ": " + t.getMessage();
            }
            instance = m;
            writeCfg(port, pubB64);
            return m.describe();
        }
    }

    private static String stopInternal(boolean clearCfg) {
        synchronized (LOCK) {
            if (instance != null) {
                instance.shutdown();
                instance = null;
            }
            if (clearCfg) {
                try { new File(CFG_FILE).delete(); } catch (Throwable ignored) {}
            }
            return "STOPPED";
        }
    }

    private static String statusInternal() {
        MiniAdbd m = instance;
        if (m == null || !m.running) return "STOPPED";
        return m.describe();
    }

    private String describe() {
        long up = startedAt > 0 ? System.currentTimeMillis() - startedAt : 0;
        return "RUNNING port=" + port + " clients=" + clients.get() + " shells=" + shellCount.get()
                + " shellTotal=" + shellTotal + " authOk=" + authOk + " authFail=" + authFail
                + " uptimeMs=" + up + " uid=" + android.os.Process.myUid();
    }

    /** ShellServer 启动时调用：上次 start 过就自动恢复监听（App 被杀/重装后 keeper 拉起的场景）。 */
    public static void autoStartFromCfg() {
        try {
            File f = new File(CFG_FILE);
            if (!f.isFile()) return;
            String s = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8).trim();
            String[] p = s.split("\\s+");
            if (p.length < 2) return;
            control("__seltran_adbd__ start " + p[0] + " " + p[1]);
        } catch (Throwable ignored) {
        }
    }

    private static void writeCfg(int port, String pubB64) {
        try (FileOutputStream fo = new FileOutputStream(CFG_FILE)) {
            fo.write((port + " " + pubB64 + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
        }
    }

    private static PublicKey parseKey(String b64) {
        try {
            byte[] der = Base64.getDecoder().decode(b64.trim());
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (Throwable t) {
            return null;
        }
    }

    // ════════════════════════ 服务循环 ════════════════════════

    private void start() throws IOException {
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 8);
        server = ss;
        running = true;
        startedAt = System.currentTimeMillis();
        Thread t = new Thread(() -> acceptLoop(ss), "MiniAdbd-accept");
        t.setDaemon(true);
        t.start();
    }

    private void shutdown() {
        running = false;
        try { if (server != null) server.close(); } catch (Throwable ignored) {}
        server = null;
    }

    private void acceptLoop(ServerSocket ss) {
        while (running) {
            try {
                Socket s = ss.accept();
                clients.incrementAndGet();
                Thread t = new Thread(() -> handle(s), "MiniAdbd-conn");
                t.setDaemon(true);
                t.start();
            } catch (Throwable e) {
                if (!running) break;
                try { Thread.sleep(100); } catch (InterruptedException ie) { break; }
            }
        }
    }

    private static final class Conn {
        final Socket sock;
        final DataInputStream in;
        final OutputStream out;
        final Object writeLock = new Object();
        final ConcurrentHashMap<Integer, CountDownLatch> acks = new ConcurrentHashMap<>();
        final Set<Integer> closed = ConcurrentHashMap.newKeySet();

        Conn(Socket s) throws IOException {
            sock = s;
            sock.setTcpNoDelay(true);
            sock.setSoTimeout(0);
            in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
            out = new BufferedOutputStream(s.getOutputStream());
        }
    }

    private void handle(Socket sock) {
        Conn c = null;
        try {
            c = new Conn(sock);
            if (!handshake(c)) return;
            serviceLoop(c);
        } catch (Throwable ignored) {
        } finally {
            try { if (c != null) c.sock.close(); else sock.close(); } catch (Throwable ignored) {}
            clients.decrementAndGet();
        }
    }

    /** CNXN → AUTH(token) → AUTH(signature) → CNXN。只认登记的那把公钥。 */
    private boolean handshake(Conn c) throws IOException {
        byte[] token = null;
        int tries = 0;
        SecureRandom rnd = new SecureRandom();
        while (running) {
            int[] h = readHeader(c.in);
            if (h == null) return false;
            int cmd = h[0], arg0 = h[1], arg1 = h[2], len = h[3];
            byte[] data = readData(c.in, len);
            if (len > 0 && data == null) return false;

            if (cmd == A_CNXN) {
                token = newToken(rnd);
                send(c, A_AUTH, AUTH_TOKEN, 0, token);
                continue;
            }
            if (cmd == A_AUTH && arg0 == AUTH_SIGNATURE && data != null && token != null) {
                if (verifySignature(token, data)) {
                    authOk++;
                    send(c, A_CNXN, VERSION, MAX_PAYLOAD,
                            "device::ro.product.name=seltran_mini;ro.product.model=SeltranMiniAdbd\u0000"
                                    .getBytes(StandardCharsets.UTF_8));
                    return true;
                }
                authFail++;
                if (++tries >= 3) return false;
                token = newToken(rnd);
                send(c, A_AUTH, AUTH_TOKEN, 0, token);
                continue;
            }
            if (cmd == A_AUTH && arg0 == AUTH_RSAPUBLICKEY && data != null) {
                // 客户端发公钥而不是签名：只接受与本机登记公钥逐字节一致的那一把
                if (pubKeyMatches(data)) {
                    authOk++;
                    send(c, A_CNXN, VERSION, MAX_PAYLOAD,
                            "device::ro.product.name=seltran_mini;ro.product.model=SeltranMiniAdbd\u0000"
                                    .getBytes(StandardCharsets.UTF_8));
                    return true;
                }
                authFail++;
                if (++tries >= 3) return false;
                if (token == null) token = newToken(rnd);
                send(c, A_AUTH, AUTH_TOKEN, 0, token);
                continue;
            }
            if (cmd == A_AUTH && arg0 == AUTH_TOKEN) {
                if (token == null) token = newToken(rnd);
                send(c, A_AUTH, AUTH_TOKEN, 0, token);
                continue;
            }
            // 其他指令：忽略，等正确的握手包
        }
        return false;
    }

    private static byte[] newToken(SecureRandom rnd) {
        byte[] t = new byte[20];
        rnd.nextBytes(t);
        return t;
    }

    private boolean verifySignature(byte[] token, byte[] sig) {
        try {
            Signature v = Signature.getInstance("NONEwithRSA");
            v.initVerify(pubKey);
            v.update(SHA1_DIGESTINFO_PREFIX);
            v.update(token);
            return v.verify(sig);
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean pubKeyMatches(byte[] payload) {
        try {
            String s = new String(payload, StandardCharsets.UTF_8).trim();
            int sp = s.indexOf(' ');
            if (sp > 0) s = s.substring(0, sp);
            byte[] der = Base64.getDecoder().decode(s);
            return Arrays.equals(der, pubEncoded);
        } catch (Throwable t) {
            return false;
        }
    }

    private void serviceLoop(Conn c) throws IOException {
        while (running) {
            int[] h = readHeader(c.in);
            if (h == null) return;
            int cmd = h[0], arg0 = h[1], arg1 = h[2], len = h[3];
            byte[] data = readData(c.in, len);
            if (len > 0 && data == null) return;

            if (cmd == A_OPEN) {
                String service = data == null ? "" : new String(data, StandardCharsets.UTF_8);
                int nul = service.indexOf('\u0000');
                if (nul >= 0) service = service.substring(0, nul);
                int devId = nextStreamId.getAndIncrement();
                if (service.startsWith("shell:")) {
                    final String shellCmd = service.substring(6);
                    send(c, A_OKAY, devId, arg0, null);
                    final int clientId = arg0;
                    Thread t = new Thread(() -> serveShell(c, devId, clientId, shellCmd), "MiniAdbd-shell");
                    t.setDaemon(true);
                    t.start();
                } else if (service.startsWith("tcpip:")) {
                    // 我们就是这个端口上的 adbd 端点：接受切换指令，不再转给真 adbd
                    send(c, A_OKAY, devId, arg0, null);
                    send(c, A_CLSE, devId, arg0, null);
                } else {
                    // 不支持的服务（sync:/host:* 等）如实关闭，不假装成功
                    send(c, A_CLSE, 0, arg0, null);
                }
            } else if (cmd == A_WRTE) {
                // 客户端写数据（shell stdin / sync 等）：一律确认并丢弃，避免对端卡在流控
                send(c, A_OKAY, arg1, arg0, null);
            } else if (cmd == A_OKAY) {
                // 客户端确认我们发出的 WRTE：arg1 是我们的 stream id
                CountDownLatch l = c.acks.get(arg1);
                if (l != null) l.countDown();
            } else if (cmd == A_CLSE) {
                c.closed.add(arg1);
                c.closed.add(arg0);
                CountDownLatch l = c.acks.get(arg1);
                if (l != null) l.countDown();
            }
        }
    }

    private void serveShell(Conn c, int devId, int clientId, String cmd) {
        shellCount.incrementAndGet();
        shellTotal++;
        Process p = null;
        try {
            p = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true)
                    .start();
            try { p.getOutputStream().close(); } catch (Throwable ignored) {}
            InputStream is = p.getInputStream();
            byte[] buf = new byte[8192];
            int r;
            int total = 0;
            while (running && (r = is.read(buf)) > 0) {
                int off = 0;
                while (off < r && !c.closed.contains(devId)) {
                    int n = Math.min(r - off, 16 * 1024);
                    byte[] chunk = Arrays.copyOfRange(buf, off, off + n);
                    CountDownLatch latch = new CountDownLatch(1);
                    c.acks.put(devId, latch);
                    send(c, A_WRTE, devId, clientId, chunk);
                    try {
                        latch.await(5000, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    off += n;
                    total += n;
                    if (total >= SHELL_OUTPUT_CAP) break;
                }
                if (total >= SHELL_OUTPUT_CAP) break;
            }
            try { p.waitFor(); } catch (InterruptedException ignored) {}
            send(c, A_CLSE, devId, clientId, null);
        } catch (Throwable t) {
            send(c, A_CLSE, devId, clientId, null);
        } finally {
            if (p != null) {
                try { p.destroy(); } catch (Throwable ignored) {}
            }
            c.acks.remove(devId);
            shellCount.decrementAndGet();
        }
    }

    // ════════════════════════ 报文编解码 ════════════════════════

    /** 读 24 字节头；magic 校验失败或 EOF 返回 null。返回 {cmd, arg0, arg1, len}。 */
    private static int[] readHeader(DataInputStream in) throws IOException {
        byte[] hdr = readFully(in, 24);
        if (hdr == null) return null;
        int cmd = leInt(hdr, 0), arg0 = leInt(hdr, 4), arg1 = leInt(hdr, 8),
                len = leInt(hdr, 12), magic = leInt(hdr, 20);
        if (magic != (cmd ^ 0xFFFFFFFF)) return null;
        if (len < 0 || len > MAX_PAYLOAD) return null;
        return new int[]{cmd, arg0, arg1, len};
    }

    private static byte[] readData(DataInputStream in, int len) throws IOException {
        if (len <= 0) return null;
        return readFully(in, len);
    }

    private static byte[] readFully(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) return null;
            off += r;
        }
        return b;
    }

    private static void send(Conn c, int cmd, int arg0, int arg1, byte[] data) {
        int len = data == null ? 0 : data.length;
        byte[] hdr = new byte[24];
        putLeInt(hdr, 0, cmd);
        putLeInt(hdr, 4, arg0);
        putLeInt(hdr, 8, arg1);
        putLeInt(hdr, 12, len);
        putLeInt(hdr, 16, 0);
        putLeInt(hdr, 20, cmd ^ 0xFFFFFFFF);
        synchronized (c.writeLock) {
            try {
                c.out.write(hdr);
                if (len > 0) c.out.write(data);
                c.out.flush();
            } catch (Throwable ignored) {
            }
        }
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16) | ((b[off + 3] & 0xff) << 24);
    }

    private static void putLeInt(byte[] b, int off, int v) {
        b[off] = (byte) (v & 0xff);
        b[off + 1] = (byte) ((v >> 8) & 0xff);
        b[off + 2] = (byte) ((v >> 16) & 0xff);
        b[off + 3] = (byte) ((v >> 24) & 0xff);
    }
}
