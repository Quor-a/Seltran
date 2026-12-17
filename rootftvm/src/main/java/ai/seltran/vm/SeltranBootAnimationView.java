package ai.seltran.vm;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.IOException;
import java.io.InputStream;

public class SeltranBootAnimationView extends View {

    private static final long SWEEP_DURATION_MS = 2600;

    private final Paint mPaint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
    private final Paint mXferPaint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);

    private Bitmap mMaskSource;
    private Bitmap mShineSource;
    private Bitmap mLogo;
    private Bitmap mShine;
    private Bitmap mLayer;
    private final Canvas mLayerCanvas = new Canvas();

    private float mLogoLeft;
    private float mLogoTop;
    private boolean mRunning;
    private long mStartTime;

    private final Runnable mFrame = new Runnable() {
        @Override
        public void run() {
            if (!mRunning) return;
            invalidate();
            postInvalidateOnAnimation();
        }
    };

    public SeltranBootAnimationView(Context context) {
        this(context, null);
    }

    public SeltranBootAnimationView(Context context, @Nullable AttributeSet attrs) {
        super(context, attrs);
        mXferPaint.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.SRC_IN));
        mMaskSource = loadAsset(context, "boot/seltran_logo.png");
        mShineSource = loadAsset(context, "boot/seltran_shine.png");
        mPaint.setColor(Color.WHITE);
    }

    private static Bitmap loadAsset(Context context, String name) {
        try (InputStream in = context.getAssets().open(name)) {
            return BitmapFactory.decodeStream(in);
        } catch (IOException e) {
            return null;
        }
    }

    public void startAnimation() {
        mRunning = true;
        mStartTime = SystemClock.uptimeMillis();
        removeCallbacks(mFrame);
        post(mFrame);
    }

    public void stopAnimation() {
        mRunning = false;
        removeCallbacks(mFrame);
    }

    @Override
    protected void onDetachedFromWindow() {
        stopAnimation();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w <= 0 || h <= 0 || mMaskSource == null || mShineSource == null) return;

        int logoW = Math.max(1, Math.round(w * 0.78f));
        int logoH = Math.max(1, Math.round((float) logoW * mMaskSource.getHeight() / mMaskSource.getWidth()));
        mLogo = Bitmap.createScaledBitmap(mMaskSource, logoW, logoH, true);
        int shineW = logoW * 4;
        mShine = Bitmap.createScaledBitmap(mShineSource, shineW, logoH, true);
        mLayer = Bitmap.createBitmap(logoW, logoH, Bitmap.Config.ARGB_8888);
        mLayerCanvas.setBitmap(mLayer);

        mLogoLeft = (w - logoW) / 2f;
        mLogoTop = (h - logoH) / 2f;
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        canvas.drawColor(Color.BLACK);
        if (mLogo == null || mShine == null || mLayer == null) return;

        long elapsed = mRunning ? (SystemClock.uptimeMillis() - mStartTime) % SWEEP_DURATION_MS : SWEEP_DURATION_MS;
        float phase = (float) elapsed / SWEEP_DURATION_MS;
        float dx;
        if (phase < 0.72f) {
            dx = -mShine.getWidth() + (mLogo.getWidth() + mShine.getWidth()) * (phase / 0.72f);
        } else {
            dx = mLogo.getWidth() + mLogo.getWidth();
        }

        canvas.drawBitmap(mLogo, mLogoLeft, mLogoTop, mPaint);

        mLayer.eraseColor(Color.TRANSPARENT);
        mLayerCanvas.drawBitmap(mLogo, 0, 0, mPaint);
        mLayerCanvas.drawBitmap(mShine, dx, 0, mXferPaint);
        mPaint.setAlpha(210);
        canvas.drawBitmap(mLayer, mLogoLeft, mLogoTop, mPaint);
        mPaint.setAlpha(255);
    }
}
