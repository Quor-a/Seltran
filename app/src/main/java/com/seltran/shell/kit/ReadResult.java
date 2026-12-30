package com.seltran.shell.kit;

/**
 * 统一读取结果：强制区分「读到真值」与「读取失败 / 权限不足 / 未设置」。
 *
 * <p>背景（真机 Android 16 release 包实测）：
 * 隐藏 API 限制生效时，{@code HiddenApi.bypass()} 失败，反射调用拿不到
 * {@code ITelephony} / {@code SystemProperties}。旧实现把这种「读取失败」
 * 静默成 {@code false} / {@code -1} / {@code ""}，导致 sysinfo 把「射频已开启、
 * 移动数据已开启、网络类型 NR_SA/LTE」误报成「射频 false、移动数据 false、
 * 网络类型 -1」，以及把「当前身份不可读的 ro.secure / ro.debuggable」误报成
 * 「(未设置)」。这类误报会直接误导后续自动化判断。
 *
 * <p>三态语义：
 * <ul>
 *   <li>{@link Status#OK} —— 真的读到了值（true / false / 具体字符串 / 具体数字）
 *   <li>{@link Status#NOT_SET} —— 通道正常，但该键确实未设置 / 返回空
 *   <li>{@link Status#FAILED} —— 读取失败或权限不足，附带原因；绝不可当成 false
 * </ul>
 */
public final class ReadResult<T> {

    public enum Status { OK, NOT_SET, FAILED }

    private static final ReadResult<?> NOT_SET = new ReadResult<>(Status.NOT_SET, null, null);

    private final Status status;
    private final T value;
    private final String reason;

    private ReadResult(Status status, T value, String reason) {
        this.status = status;
        this.value = value;
        this.reason = reason;
    }

    public static <T> ReadResult<T> ok(T value) {
        return new ReadResult<>(Status.OK, value, null);
    }

    @SuppressWarnings("unchecked")
    public static <T> ReadResult<T> notSet() {
        return (ReadResult<T>) NOT_SET;
    }

    public static <T> ReadResult<T> failed(String reason) {
        return new ReadResult<>(Status.FAILED, null, reason);
    }

    public Status status() { return status; }
    public boolean isOk() { return status == Status.OK; }
    public boolean isFailed() { return status == Status.FAILED; }
    public T valueOrNull() { return value; }
    public String reason() { return reason; }

    /** 布尔快照文案：TRUE（已开启）/ FALSE（已关闭）/ UNKNOWN（读取失败：原因） */
    public String boolDisplay() {
        if (status == Status.OK && value instanceof Boolean) {
            return (Boolean) value ? "TRUE（已开启）" : "FALSE（已关闭）";
        }
        return unknownDisplay();
    }

    /** 通用快照文案：真值 / (未设置) / UNKNOWN（读取失败：原因） */
    public String display() {
        if (status == Status.OK) return String.valueOf(value);
        return unknownDisplay();
    }

    /** UNKNOWN 文案：区分「未设置」与「读取失败或权限不足（附原因）」 */
    public String unknownText() {
        if (status == Status.NOT_SET) return "(未设置)";
        return reason == null || reason.isEmpty()
                ? "UNKNOWN（读取失败或权限不足）"
                : "UNKNOWN（读取失败：" + reason + "）";
    }

    private String unknownDisplay() {
        return unknownText();
    }

    @Override
    public String toString() {
        return display();
    }
}
