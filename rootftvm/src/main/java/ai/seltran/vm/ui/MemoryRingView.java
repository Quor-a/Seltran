package ai.seltran.vm.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;

public class MemoryRingView extends View {

    private final Paint mTrackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mProgressPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mPercentPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mLabelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF mOval = new RectF();
    private int mPercent = 0;

    public MemoryRingView(Context context) {
        this(context, null);
    }

    public MemoryRingView(Context context, AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public MemoryRingView(Context context, AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        float density = context.getResources().getDisplayMetrics().density;
        float stroke = dp(density, 9f);

        mTrackPaint.setStyle(Paint.Style.STROKE);
        mTrackPaint.setStrokeWidth(stroke);
        mTrackPaint.setStrokeCap(Paint.Cap.ROUND);
        mTrackPaint.setColor(Color.parseColor("#DDE9DF"));

        mProgressPaint.setStyle(Paint.Style.STROKE);
        mProgressPaint.setStrokeWidth(stroke);
        mProgressPaint.setStrokeCap(Paint.Cap.ROUND);
        mProgressPaint.setColor(Color.parseColor("#0AA64A"));

        mPercentPaint.setColor(Color.parseColor("#16291D"));
        mPercentPaint.setTextAlign(Paint.Align.CENTER);
        mPercentPaint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
        mPercentPaint.setTextSize(sp(density, 23f));

        mLabelPaint.setColor(Color.parseColor("#6E7F73"));
        mLabelPaint.setTextAlign(Paint.Align.CENTER);
        mLabelPaint.setTextSize(sp(density, 10f));
    }

    private static float dp(float density, float value) {
        return value * density;
    }

    private static float sp(float density, float value) {
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, value,
                android.content.res.Resources.getSystem().getDisplayMetrics());
    }

    public void setPercent(int percent) {
        mPercent = Math.max(0, Math.min(100, percent));
        invalidate();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int defaultSize = (int) dp(getResources().getDisplayMetrics().density, 104f);
        int width = resolveSize(defaultSize, widthMeasureSpec);
        int height = resolveSize(defaultSize, heightMeasureSpec);
        int size = Math.min(width, height);
        setMeasuredDimension(size, size);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float density = getResources().getDisplayMetrics().density;
        float width = getWidth();
        float height = getHeight();
        float size = Math.min(width, height);
        float cx = width / 2f;
        float cy = height / 2f;
        float stroke = dp(density, 9f);
        float inset = stroke / 2f + dp(density, 3f);
        mOval.set(cx - size / 2f + inset, cy - size / 2f + inset,
                cx + size / 2f - inset, cy + size / 2f - inset);

        canvas.drawArc(mOval, -90f, 360f, false, mTrackPaint);
        if (mPercent > 0) {
            canvas.drawArc(mOval, -90f, 360f * mPercent / 100f, false, mProgressPaint);
        }

        String percentText = mPercent + "%";
        Paint.FontMetrics metrics = mPercentPaint.getFontMetrics();
        float percentBaseline = cy - dp(density, 1f) - (metrics.ascent + metrics.descent) / 2f;
        canvas.drawText(percentText, cx, percentBaseline, mPercentPaint);

        Paint.FontMetrics labelMetrics = mLabelPaint.getFontMetrics();
        float labelBaseline = cy + dp(density, 18f) - (labelMetrics.ascent + labelMetrics.descent) / 2f;
        canvas.drawText("MEM", cx, labelBaseline, mLabelPaint);
    }
}
