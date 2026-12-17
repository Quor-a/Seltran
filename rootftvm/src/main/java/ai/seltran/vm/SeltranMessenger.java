package ai.seltran.vm;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Looper;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public class SeltranMessenger {
    public static final String TAG = "SeltranMessenger";

    public static final String SWITCH_HOST = "SWITCH_HOST";

    public static final String PING = "PING";

    private static final String SOCK_NAME = "SELTRAN_SOCK";

    private volatile OutputStreamWriter mWriter;
    private final ReentrantReadWriteLock mLock;
    private static SeltranMessenger INSTANCE;
    private LocalSocket socket;

    private static final Executor EXECUTOR = Executors.newCachedThreadPool();

    private SeltranMessenger() {
        this.socket = null;
        this.mLock = new ReentrantReadWriteLock();
    }

    public SeltranMessenger connect() {
        if (this.socket != null) {
            return this;
        }

        String[] names = {SOCK_NAME, SeltranSocketServer.GUEST_SOCK_NAME};
        for (String name : names) {
            try {
                LocalSocket s = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
                s.connect(new LocalSocketAddress(name));
                InputStream is = s.getInputStream();
                OutputStream os = s.getOutputStream();
                this.socket = s;
                this.mWriter = new OutputStreamWriter(os);
                return this;
            } catch (IOException e) {

            }
        }
        Log.w(TAG, "connect failed");
        return this;
    }

    public static synchronized SeltranMessenger getInstance() {
        if (SeltranMessenger.INSTANCE == null) {
            SeltranMessenger.INSTANCE = new SeltranMessenger();
        }

        return SeltranMessenger.INSTANCE;
    }

    public void send(String msg) {

        if (Looper.getMainLooper() == Looper.myLooper()) {
            EXECUTOR.execute(new Runnable() {
                @Override
                public void run() {
                    write(msg);
                }
            });
        } else {
            this.write(msg);
        }
    }

    private void write(String msg) {
        synchronized (this) {
            if (mWriter == null) {
                connect();
            }
        }

        try {
            this.mLock.writeLock().lock();
            this.mWriter.write(msg);
            this.mWriter.flush();
        } catch (Throwable ignored) {
        } finally {
            this.mLock.writeLock().unlock();
        }
    }
}

