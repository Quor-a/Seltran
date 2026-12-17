package ai.seltran.vm.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Rect;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

import androidx.annotation.Nullable;

/**
 * White manager page backdrop with a rounded transparent window cut-out.
 * The guest SurfaceView sits behind the window content, so the cut-out is
 * where the virtual screen shows through.
 */
public class ManagerWindowMaskView extends View {

    private final Paint mFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path mPath = new Path();
    private final RectF mHole = new RectF();
    private final float mRadius;

    public ManagerWindowMaskView(Context context) {
        this(context, null);
    }

    public ManagerWindowMaskView(Context context, @Nullable AttributeSet attrs) {
        super(context, attrs);
        mRadius = 22f * context.getResources().getDisplayMetrics().density;
        mFillPaint.setColor(Color.WHITE);
        mFillPaint.setStyle(Paint.Style.FILL);
        mStrokePaint.setColor(Color.parseColor("#E4EBE6"));
        mStrokePaint.setStyle(Paint.Style.STROKE);
        mStrokePaint.setStrokeWidth(Math.max(1f, 1.2f * context.getResources().getDisplayMetrics().density));
        setWillNotDraw(false);
        setClickable(false);
        setFocusable(false);
    }

    public void setHole(Rect rect) {
        if (rect == null) {
            mHole.setEmpty();
        } else {
            mHole.set(rect);
        }
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) {
            return;
        }
        if (mHole.isEmpty()) {
            canvas.drawRect(0, 0, w, h, mFillPaint);
            return;
        }
        mPath.reset();
        mPath.setFillType(Path.FillType.EVEN_ODD);
        mPath.addRect(0, 0, w, h, Path.Direction.CW);
        mPath.addRoundRect(mHole, mRadius, mRadius, Path.Direction.CCW);
        canvas.drawPath(mPath, mFillPaint);
        canvas.drawRoundRect(mHole, mRadius, mRadius, mStrokePaint);
    }
}
