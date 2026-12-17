package ai.seltran.vm;

import android.content.Context;
import android.content.Intent;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.SystemClock;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import ai.seltran.vm.utils.SeltranFileOps;

public class SeltranSocketServer {

    private static final String TAG = "SeltranSocketServer";

    private static SeltranSocketServer INSTANCE;

    private static final String SOCK_NAME = "SELTRAN_SOCK";

    public static final String GUEST_SOCK_NAME = "SELTRAN_VM";

    private static final String SWITCH_HOST = "SWITCH_HOST";
    private static final String BOOT_COMPLETED = "BOOT_COMPLETED";

    private static final String JUMP_HOST_SETTINGS= "SETTINGS";

    private static ExecutorService EXECUTOR = Executors.newCachedThreadPool();

    private final AtomicBoolean mStarted = new AtomicBoolean(false);
    private final Context mContext;

    private SeltranSocketServer(Context context) {
        mContext = context;
    }

    public static SeltranSocketServer getInstance(Context context) {
        if (INSTANCE == null) {
            INSTANCE = new SeltranSocketServer(context);
        }

        return INSTANCE;
    }

    public void start() {
        if (mStarted.compareAndSet(false, true)) {
            EXECUTOR.submit(() -> listen(SOCK_NAME));
            EXECUTOR.submit(() -> listen(GUEST_SOCK_NAME));

            EXECUTOR.submit(()-> {

                SystemClock.sleep(3000);

                SeltranMessenger.getInstance().send(SeltranMessenger.PING);
            });
        }
    }

    private void listen(String name) {
        Thread currentThread = Thread.currentThread();
        while (!currentThread.isInterrupted()) {
            LocalSocket socket = null;
            try {
                socket = new LocalSocket(LocalSocket.SOCKET_SEQPACKET);
                socket.bind(new LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT));
                LocalServerSocket localServerSocket = new LocalServerSocket(socket.getFileDescriptor());
                Log.i(TAG, "listening on @" + name);

                while (!currentThread.isInterrupted()) {
                    LocalSocket localSocket = localServerSocket.accept();
                    handleSocket(localSocket);
                }
            } catch (IOException e) {
                Log.e(TAG, "socket @" + name + " failed, retry", e);
                SeltranFileOps.closeSilently(socket);
                SystemClock.sleep(1000);
            }
        }
    }

    private void handleSocket(LocalSocket socket) {
        EXECUTOR.submit(() -> handleSocket0(socket));
    }

    private void handleSocket0(LocalSocket socket) {
        try {
            InputStream inputStream = socket.getInputStream();
            Thread currentThread = Thread.currentThread();

            while (!currentThread.isInterrupted()) {
                byte[] data = new byte[1024];
                int read = inputStream.read(data);
                handleData(new String(data, 0, read, StandardCharsets.US_ASCII));
            }

        } catch (IOException ignored) {
        }
    }

    private void handleData(String msg) {
        if (msg.startsWith(SWITCH_HOST)) {

            SeltranStatusManager.getInstance().switchOs(mContext);
        } else if (msg.startsWith(BOOT_COMPLETED)) {

            SeltranStatusManager.getInstance().markStarted();
        } else if (msg.startsWith(JUMP_HOST_SETTINGS)) {
            // The standalone Settings page was removed; guest shortcut now
            // returns to the SeltranVM manager panel.
            try {
                Intent intent = new Intent(mContext, Render2Activity.class);
                intent.putExtra(Render2Activity.EXTRA_SHOW_MANAGER, true);
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                mContext.startActivity(intent);
            } catch (Throwable ignored) {
            }
        }
    }
}
