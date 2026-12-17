package ai.seltran.vm;

import android.view.MotionEvent;
import android.view.Surface;

public class Renderer {

    static {
        System.loadLibrary("seltran");
    }

    public static native void init(Surface surface, String loader, float xdpi, float ydpi, int fps);

    public static native void resetWindow(Surface surface, int top, int left, int width, int height, int fbWidth, int fbHeight);

    public static native void removeWindow(Surface surface);

    public static native void handleTouch(int action, int pointerId, float x, float y, float pressure);

    public static native void sendKeycode(int keycode);
}
