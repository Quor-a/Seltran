package ai.seltran.vm.utils;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class SeltranAdbClient {
    private static final int A_CNXN = 0x4e584e43;
    private static final int A_AUTH = 0x48545541;
    private static final int A_OPEN = 0x4e45504f;
    private static final int A_OKAY = 0x59414b4f;
    private static final int A_CLSE = 0x45534c43;
    private static final int A_WRTE = 0x45545257;
    private static final int ADB_VERSION = 0x01000000;
    private static final int MAX_PAYLOAD = 4096;
    private static final int MAX_OUTSTANDING = 6;
    private static final int SYNC_DATA_CHUNK = 64 * 1024;

    private final Socket socket;
    private final InputStream input;
    private final OutputStream output;
    private int nextLocalId = 1;
    private int maxPayload = MAX_PAYLOAD;

    public SeltranAdbClient(String host, int port, int timeoutMs) throws IOException {
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), timeoutMs);
        socket.setTcpNoDelay(true);
        input = socket.getInputStream();
        output = socket.getOutputStream();
        handshake();
    }

    public void close() {
        try {
            socket.close();
        } catch (Throwable ignored) {
        }
    }

    private static void putLe32(byte[] dst, int off, int value) {
        dst[off] = (byte) value;
        dst[off + 1] = (byte) (value >>> 8);
        dst[off + 2] = (byte) (value >>> 16);
        dst[off + 3] = (byte) (value >>> 24);
    }

    private static int getLe32(byte[] src, int off) {
        return (src[off] & 0xff)
                | ((src[off + 1] & 0xff) << 8)
                | ((src[off + 2] & 0xff) << 16)
                | ((src[off + 3] & 0xff) << 24);
    }

    private static byte[] header(int cmd, int arg0, int arg1, byte[] payload) {
        byte[] h = new byte[24];
        putLe32(h, 0, cmd);
        putLe32(h, 4, arg0);
        putLe32(h, 8, arg1);
        putLe32(h, 12, payload == null ? 0 : payload.length);
        int sum = 0;
        if (payload != null) {
            for (byte b : payload) sum += (b & 0xff);
        }
        putLe32(h, 16, sum);
        putLe32(h, 20, cmd ^ 0xffffffff);
        return h;
    }

    private static int checksum(byte[] payload) {
        int sum = 0;
        for (byte b : payload) sum += (b & 0xff);
        return sum;
    }

    private static final class Packet {
        int cmd;
        int arg0;
        int arg1;
        byte[] payload;
    }

    private void writePacket(int cmd, int arg0, int arg1, byte[] payload) throws IOException {
        byte[] h = header(cmd, arg0, arg1, payload);
        output.write(h);
        if (payload != null && payload.length > 0) output.write(payload);
        output.flush();
    }

    private byte[] readFully(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) throw new EOFException("adb stream closed");
            off += n;
        }
        return buf;
    }

    private Packet readPacketRaw() throws IOException {
        byte[] h = readFully(input, 24);
        Packet p = new Packet();
        p.cmd = getLe32(h, 0);
        p.arg0 = getLe32(h, 4);
        p.arg1 = getLe32(h, 8);
        int len = getLe32(h, 12);
        int sum = getLe32(h, 16);
        int magic = getLe32(h, 20);
        if (magic != (p.cmd ^ 0xffffffff)) throw new IOException("bad adb packet magic");
        if (len < 0 || len > 16 * 1024 * 1024) throw new IOException("bad adb payload length");
        p.payload = len == 0 ? new byte[0] : readFully(input, len);
        if (p.cmd == A_WRTE && sum != 0 && checksum(p.payload) != sum) {
            throw new IOException("bad adb payload checksum");
        }
        return p;
    }

    private void handshake() throws IOException {
        byte[] banner = "host::".getBytes(StandardCharsets.UTF_8);
        byte[] payload = Arrays.copyOf(banner, 8);
        writePacket(A_CNXN, ADB_VERSION, MAX_PAYLOAD, payload);
        for (int i = 0; i < 4; i++) {
            Packet p = readPacketRaw();
            if (p.cmd == A_CNXN) {
                if (p.arg1 > 0) maxPayload = Math.min(p.arg1, 1024 * 1024);
                return;
            }
            if (p.cmd == A_AUTH) {
                throw new IOException("guest adbd requested authentication");
            }
        }
        throw new IOException("adb handshake failed");
    }

    private final class Stream {
        final int localId;
        final int remoteId;
        byte[] buf = new byte[8192];
        int start;
        int end;
        int outstanding;
        boolean closed;

        Stream(int localId, int remoteId) {
            this.localId = localId;
            this.remoteId = remoteId;
        }

        private void append(byte[] data) {
            if (data == null || data.length == 0) return;
            if (end - start + data.length > buf.length) {
                int avail = end - start;
                int target = Math.max(avail + data.length, buf.length * 2);
                byte[] nb = new byte[target];
                System.arraycopy(buf, start, nb, 0, avail);
                buf = nb;
                start = 0;
                end = avail;
            }
            System.arraycopy(data, 0, buf, end, data.length);
            end += data.length;
        }

        private int available() {
            return end - start;
        }

        private void processPacketForAck(Packet p) throws IOException {
            if (p.cmd == A_WRTE && p.arg1 == localId) {
                append(p.payload);
                writePacket(A_OKAY, localId, remoteId, null);
            } else if (p.cmd == A_OKAY && p.arg1 == localId) {
                if (outstanding > 0) outstanding--;
            } else if (p.cmd == A_CLSE && p.arg1 == localId) {
                closed = true;
            }
        }

        private void waitOutstanding() throws IOException {
            while (outstanding > 0 && !closed) {
                processPacketForAck(readPacketRaw());
            }
        }

        void write(byte[] data) throws IOException {
            int off = 0;
            int chunk = Math.max(256, maxPayload - 128);
            while (off < data.length) {
                if (closed) throw new IOException("adb stream closed during write");
                int n = Math.min(chunk, data.length - off);
                byte[] part = (off == 0 && n == data.length)
                        ? data
                        : Arrays.copyOfRange(data, off, off + n);
                writePacket(A_WRTE, localId, remoteId, part);
                outstanding++;
                off += n;
                if (outstanding >= MAX_OUTSTANDING) waitOutstanding();
            }
            waitOutstanding();
        }

        byte[] readFully(int len) throws IOException {
            byte[] out = new byte[len];
            int off = 0;
            while (off < len) {
                if (available() > 0) {
                    int n = Math.min(available(), len - off);
                    System.arraycopy(buf, start, out, off, n);
                    start += n;
                    off += n;
                    continue;
                }
                if (closed) throw new EOFException("adb stream closed");
                processPacketForAck(readPacketRaw());
            }
            return out;
        }

        byte[] readAll() throws IOException {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            for (;;) {
                if (available() > 0) {
                    bos.write(buf, start, available());
                    start = end;
                }
                if (closed) break;
                processPacketForAck(readPacketRaw());
            }
            return bos.toByteArray();
        }

        void close() {
            if (!closed) {
                closed = true;
                try {
                    writePacket(A_CLSE, localId, remoteId, null);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private Stream openService(String name) throws IOException {
        int localId = nextLocalId++;
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        int len = nameBytes.length + 1;
        int padded = (len + 3) & ~3;
        byte[] payload = new byte[padded];
        System.arraycopy(nameBytes, 0, payload, 0, nameBytes.length);
        payload[nameBytes.length] = 0;
        writePacket(A_OPEN, localId, 0, payload);
        for (;;) {
            Packet p = readPacketRaw();
            if (p.cmd == A_OKAY && p.arg1 == localId) {
                return new Stream(localId, p.arg0);
            }
            if (p.cmd == A_CLSE && p.arg1 == localId) {
                throw new IOException("adb service refused");
            }
        }
    }

    private static byte[] syncFrame(String id, byte[] body) {
        byte[] out = new byte[8 + body.length];
        byte[] idb = id.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(idb, 0, out, 0, 4);
        putLe32(out, 4, body.length);
        System.arraycopy(body, 0, out, 8, body.length);
        return out;
    }

    private String readSyncStatus(Stream s) throws IOException {
        byte[] st = s.readFully(4);
        String status = new String(st, StandardCharsets.US_ASCII);
        if ("OKAY".equals(status)) return status;
        if ("FAIL".equals(status)) {
            byte[] lb = s.readFully(4);
            int len = getLe32(lb, 0);
            if (len < 0 || len > 64 * 1024) len = Math.min(64 * 1024, Math.max(0, len));
            String msg = new String(s.readFully(len), StandardCharsets.UTF_8);
            throw new IOException("adb sync failed: " + msg);
        }
        throw new IOException("unexpected sync status: " + status);
    }

    public void pushFile(File file, String remotePath) throws IOException {
        Stream s = openService("sync:");
        try {
            byte[] path = remotePath.getBytes(StandardCharsets.UTF_8);
            s.write(syncFrame("SEND", path));
            readSyncStatus(s);

            byte[] chunk = new byte[SYNC_DATA_CHUNK];
            try (FileInputStream fis = new FileInputStream(file)) {
                for (;;) {
                    int n = fis.read(chunk);
                    if (n < 0) break;
                    if (n == 0) continue;
                    byte[] body = n == chunk.length ? chunk : Arrays.copyOf(chunk, n);
                    s.write(syncFrame("DATA", body));
                }
            }
            byte[] done = new byte[4];
            putLe32(done, 0, (int) (System.currentTimeMillis() / 1000L));
            s.write(syncFrame("DONE", done));
            readSyncStatus(s);
        } finally {
            s.close();
        }
    }

    public String shell(String command) throws IOException {
        Stream s = openService("shell:" + command);
        try {
            byte[] out = s.readAll();
            return new String(out, StandardCharsets.UTF_8);
        } finally {
            s.close();
        }
    }
}