package com.seltran.shell.kit;

import android.content.Context;
import android.os.IBinder;
import android.os.Parcel;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

/**
 * 电话与移动网络控制：只读走 ITelephony 纯 Binder 字节流，写操作走反射代理。
 *
 * ┌──────────────────────────────────────────────────────────────────────┐
 * │ 源码依据                                                              │
 * └──────────────────────────────────────────────────────────────────────┘
 * platform/frameworks/base @ android16-release
 * telephony/java/com/android/internal/telephony/ITelephony.aidl（146149 字节）
 *
 * 真实方法签名（行号对应官方源码）：
 *   128: boolean isRadioOn(String callingPackage)             code=3,  arg=1
 *   237: void toggleRadioOnOff()                              code=?
 *   249: boolean setRadio(boolean turnOn)
 *   327: boolean enableDataConnectivity(String callingPackage)
 *   348: String getNetworkCountryIsoForPhone(int phoneId)     code=32, arg=1
 *   356: int getCallState()                                   code=34, arg=0
 *   563: int getNetworkTypeForSubscriber(int subId,
 *          String callingPackage, String featureId)           code=64, arg=3
 *  1014: boolean getDataEnabled(int subId)                    code=111, arg=1
 *  1020: boolean isUserDataEnabled(int subId)                 code=110, arg=1
 *  1028: boolean isDataEnabled(int subId)
 *  1038: void setDataEnabledForReason(int, int, boolean, String)
 *  1307: boolean isImsRegistered(int subId)                   code=142, arg=1
 *
 * ★ 重要变更：Android 16 的 ITelephony 已经没有 endCall() / answerRingingCall()
 *   了，这两个方法历史上存在过，现在的通话控制走 TelecomManager。
 *   同理 setDataEnabled(boolean) 已替换为 setDataEnabledForReason(4 参)。
 *   网上大量旧教程还在用老签名，照抄会直接 NoSuchMethodException。
 *
 * ┌──────────────────────────────────────────────────────────────────────┐
 * │ 权限与三态语义（2026-12-31 真机回归修复）                              │
 * └──────────────────────────────────────────────────────────────────────┘
 * 绝大多数写方法需要 MODIFY_PHONE_STATE（signature|privileged）或
 * carrier privileges；读取类部分只需 READ_PHONE_STATE。
 *
 * 真机 Android 16 release 包上 HiddenApi.bypass() 常失败，此时反射拿不到
 * ITelephony$Stub。旧实现把所有失败静默成 false / -1 / null，导致 sysinfo
 * 把「蜂窝已连接、移动数据已开、NR_SA/LTE」误报成「射频 false、移动数据
 * false、网络类型 -1」。
 *
 * 现在所有只读接口返回 {@link ReadResult} 三态（TRUE / FALSE / UNKNOWN），
 * 并优先走 {@link SysServices#transact} 手写 Parcel —— 纯 Binder 字节流，
 * 不经过反射、不受隐藏 API 限制。只有真的从服务端读到 boolean/int/string
 * 才报 TRUE/FALSE 或具体值；拿不到一律报 UNKNOWN 并附原因。
 */
public final class TelephonyControl {

    private static final String DESC = "com.android.internal.telephony.ITelephony";
    private final Context mCtx;
    private final String mPkg;

    public TelephonyControl(Context context) {
        mCtx = context.getApplicationContext();
        mPkg = mCtx.getPackageName();
        HiddenApi.bypass();
    }

    /** 反射代理（仅写操作用；读操作全部走下面的纯 Binder transact） */
    private Object itelephony() {
        IBinder b = SysServices.getService(SysServices.Name.TELEPHONY);
        if (b == null) return null;
        return HiddenApi.asInterface(DESC, b);
    }

    // ==================================================================
    //  纯 Binder 读通道（不依赖 HiddenApi.bypass）
    // ==================================================================

    private IBinder phoneBinder() {
        return SysServices.getService(SysServices.Name.TELEPHONY);
    }

    private ReadResult<Boolean> transactBool(int code, SysServices.ParcelWriter writer) {
        IBinder b = phoneBinder();
        if (b == null) return ReadResult.failed("拿不到 phone 服务 Binder");
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESC);
            if (writer != null) writer.write(data);
            if (!b.transact(code, data, reply, 0)) {
                return ReadResult.failed("ITelephony transact(" + code + ") 返回 false");
            }
            reply.readException();
            return ReadResult.ok(reply.readInt() != 0);
        } catch (SecurityException se) {
            return ReadResult.failed("权限不足(" + se.getMessage() + ")");
        } catch (Throwable t) {
            return ReadResult.failed("transact(" + code + "): " + t.getClass().getSimpleName());
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private ReadResult<Integer> transactInt(int code, SysServices.ParcelWriter writer) {
        IBinder b = phoneBinder();
        if (b == null) return ReadResult.failed("拿不到 phone 服务 Binder");
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESC);
            if (writer != null) writer.write(data);
            if (!b.transact(code, data, reply, 0)) {
                return ReadResult.failed("ITelephony transact(" + code + ") 返回 false");
            }
            reply.readException();
            return ReadResult.ok(reply.readInt());
        } catch (SecurityException se) {
            return ReadResult.failed("权限不足(" + se.getMessage() + ")");
        } catch (Throwable t) {
            return ReadResult.failed("transact(" + code + "): " + t.getClass().getSimpleName());
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private ReadResult<String> transactString(int code, SysServices.ParcelWriter writer) {
        IBinder b = phoneBinder();
        if (b == null) return ReadResult.failed("拿不到 phone 服务 Binder");
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(DESC);
            if (writer != null) writer.write(data);
            if (!b.transact(code, data, reply, 0)) {
                return ReadResult.failed("ITelephony transact(" + code + ") 返回 false");
            }
            reply.readException();
            String v = reply.readString();
            return v == null || v.isEmpty() ? ReadResult.notSet() : ReadResult.ok(v);
        } catch (SecurityException se) {
            return ReadResult.failed("权限不足(" + se.getMessage() + ")");
        } catch (Throwable t) {
            return ReadResult.failed("transact(" + code + "): " + t.getClass().getSimpleName());
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    /** 默认数据卡 subId 三态读取；public SDK API，不依赖隐藏 API */
    public ReadResult<Integer> defaultDataSubIdRead() {
        try {
            Object subMgr = mCtx.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE);
            if (subMgr == null) return ReadResult.failed("拿不到 SubscriptionManager");
            int id = SubscriptionManager.getDefaultDataSubscriptionId();
            if (id == SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                return ReadResult.failed("默认数据卡 subId 无效(-1)");
            }
            return ReadResult.ok(id);
        } catch (SecurityException se) {
            return ReadResult.failed("权限不足(" + se.getMessage() + ")");
        } catch (Throwable t) {
            return ReadResult.failed("getDefaultDataSubscriptionId: " + t.getClass().getSimpleName());
        }
    }

    /** 默认数据卡 subId，取不到回退 1（仅供写操作拼参数；读汇总请用 defaultDataSubIdRead） */
    public int getDefaultDataSubId() {
        ReadResult<Integer> r = defaultDataSubIdRead();
        return r.isOk() ? r.valueOrNull() : 1;
    }

    private int reasonUser() {
        try {
            return (int) TelephonyManager.class
                    .getDeclaredField("DATA_ENABLED_REASON_USER").get(null);
        } catch (Throwable t) {
            return 0;
        }
    }

    // ==================================================================
    //  只读三态接口（sysinfo / tel status 的统一事实源）
    // ==================================================================

    /** 射频是否开启（isRadioOn(String) code=3） */
    public ReadResult<Boolean> isRadioOnRead() {
        return transactBool(3, d -> d.writeString(mPkg));
    }

    /** 移动数据实际生效开关（isDataEnabled(int subId) code=111） */
    public ReadResult<Boolean> isMobileDataEnabledRead() {
        ReadResult<Integer> sub = defaultDataSubIdRead();
        if (!sub.isOk()) return ReadResult.failed("subId 未知：" + sub.reason());
        return transactBool(111, d -> d.writeInt(sub.valueOrNull()));
    }

    /** 用户层面数据开关（isUserDataEnabled(int subId) code=110） */
    public ReadResult<Boolean> isUserDataEnabledRead() {
        ReadResult<Integer> sub = defaultDataSubIdRead();
        if (!sub.isOk()) return ReadResult.failed("subId 未知：" + sub.reason());
        return transactBool(110, d -> d.writeInt(sub.valueOrNull()));
    }

    /** 通话状态（getCallState() code=34，0=IDLE 1=RINGING 2=OFFHOOK） */
    public ReadResult<Integer> getCallStateRead() {
        return transactInt(34, null);
    }

    /** IMS 是否注册（isImsRegistered(int subId) code=142） */
    public ReadResult<Boolean> isImsRegisteredRead() {
        ReadResult<Integer> sub = defaultDataSubIdRead();
        if (!sub.isOk()) return ReadResult.failed("subId 未知：" + sub.reason());
        return transactBool(142, d -> d.writeInt(sub.valueOrNull()));
    }

    /** 当前网络类型（getNetworkTypeForSubscriber code=64，NETWORK_TYPE_* 常量） */
    public ReadResult<Integer> getNetworkTypeRead() {
        ReadResult<Integer> sub = defaultDataSubIdRead();
        if (!sub.isOk()) return ReadResult.failed("subId 未知：" + sub.reason());
        final int subId = sub.valueOrNull();
        return transactInt(64, d -> {
            d.writeInt(subId);
            d.writeString(mPkg);
            d.writeString(null);
        });
    }

    /** 网络所属国家码（getNetworkCountryIsoForPhone code=32） */
    public ReadResult<String> getNetworkCountryIsoRead() {
        return transactString(32, d -> d.writeInt(0));
    }

    // ==================================================================
    //  兼容旧 boolean/int 签名（委托三态；仅写逻辑/旧脚本用，汇总禁止用）
    // ==================================================================

    /** @deprecated 读取失败会返回 false；汇总/判断请用 {@link #isMobileDataEnabledRead()} */
    public boolean isMobileDataEnabled() {
        return Boolean.TRUE.equals(isMobileDataEnabledRead().valueOrNull());
    }

    /** @deprecated 读取失败会返回 false；汇总/判断请用 {@link #isUserDataEnabledRead()} */
    public boolean isUserDataEnabled() {
        return Boolean.TRUE.equals(isUserDataEnabledRead().valueOrNull());
    }

    /** @deprecated 读取失败会返回 false；汇总/判断请用 {@link #isRadioOnRead()} */
    public boolean isRadioOn() {
        return Boolean.TRUE.equals(isRadioOnRead().valueOrNull());
    }

    /** @deprecated 读取失败会返回 -1；汇总/判断请用 {@link #getNetworkTypeRead()} */
    public int getNetworkType() {
        Integer v = getNetworkTypeRead().valueOrNull();
        return v == null ? -1 : v;
    }

    /** @deprecated 读取失败会返回 -1；汇总/判断请用 {@link #getCallStateRead()} */
    public int getCallState() {
        Integer v = getCallStateRead().valueOrNull();
        return v == null ? -1 : v;
    }

    public String getCallStateText() {
        ReadResult<Integer> r = getCallStateRead();
        if (!r.isOk()) return r.unknownText();
        switch (r.valueOrNull()) {
            case 0: return "IDLE（空闲）";
            case 1: return "RINGING（来电）";
            case 2: return "OFFHOOK（通话中）";
            default: return "未知(" + r.valueOrNull() + ")";
        }
    }

    /** @deprecated 读取失败会返回 false；汇总/判断请用 {@link #isImsRegisteredRead()} */
    public boolean isImsRegistered() {
        return Boolean.TRUE.equals(isImsRegisteredRead().valueOrNull());
    }

    /** @deprecated 读取失败会返回 null；汇总/判断请用 {@link #getNetworkCountryIsoRead()} */
    public String getNetworkCountryIso() {
        return getNetworkCountryIsoRead().valueOrNull();
    }

    // ==================================================================
    //  写操作（反射代理，服务端权限拒绝时 Result.error 如实上报）
    // ==================================================================

    /**
     * [signature: MODIFY_PHONE_STATE] 开关移动数据。
     * 真实签名：setDataEnabledForReason(int subId, int reason, boolean enable, String callingPackage)
     */
    public Result setMobileData(boolean enable) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "setDataEnabledForReason", 4,
                    getDefaultDataSubId(), reasonUser(), enable, mPkg);
            return Result.ok("移动数据 → " + (enable ? "开" : "关"));
        } catch (Throwable t) {
            return Result.error("setDataEnabledForReason", t);
        }
    }

    /** [signature: MODIFY_PHONE_STATE] 开关数据漫游 */
    public Result setDataRoaming(boolean enable) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "setDataRoamingEnabled", 2, getDefaultDataSubId(), enable);
            return Result.ok("数据漫游 → " + (enable ? "开" : "关"));
        } catch (Throwable t) {
            return Result.error("setDataRoamingEnabled", t);
        }
    }

    /** [signature: MODIFY_PHONE_STATE] 开关射频（相当于关掉蜂窝） */
    public Result setRadio(boolean on) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "setRadio", 1, on);
            return Result.ok("射频 → " + (on ? "开" : "关"));
        } catch (Throwable t) {
            return Result.error("setRadio", t);
        }
    }

    /** [signature: MODIFY_PHONE_STATE] 射频开关翻转 */
    public Result toggleRadio() {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "toggleRadioOnOff", 0);
            return Result.ok("射频已翻转");
        } catch (Throwable t) {
            return Result.error("toggleRadioOnOff", t);
        }
    }

    /** [signature: MODIFY_PHONE_STATE] 恢复自动选网 */
    public Result setNetworkAuto() {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "setNetworkSelectionModeAutomatic", 1, getDefaultDataSubId());
            return Result.ok("已恢复自动选网");
        } catch (Throwable t) {
            return Result.error("setNetworkSelectionModeAutomatic", t);
        }
    }

    /**
     * [signature: MODIFY_PHONE_STATE] 限制允许的网络类型。
     * allowedNetworkTypes 为 TelephonyManager#ALLOWED_NETWORK_TYPES_* 位掩码。
     */
    public Result setAllowedNetworkTypes(long allowedNetworkTypes) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "setAllowedNetworkTypesForReason", 3,
                    getDefaultDataSubId(), reasonUser(), allowedNetworkTypes);
            return Result.ok("网络类型掩码 → 0x" + Long.toHexString(allowedNetworkTypes));
        } catch (Throwable t) {
            return Result.error("setAllowedNetworkTypesForReason", t);
        }
    }

    /**
     * [signature: CALL_PHONE] 拨号。走 ITelephony.call(callingPackage, number)。
     * 更推荐直接用 Intent.ACTION_CALL，权限模型更清晰。
     */
    public Result dial(String number) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "call", 2, mPkg, number);
            return Result.ok("拨号 → " + number);
        } catch (Throwable t) {
            return Result.error("call", t);
        }
    }

    /** 发送特殊拨号码，如 "*#06#" 查 IMEI、"*#*#4636#*#*" 进工程模式 */
    public Result sendDialerSpecialCode(String code) {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "sendDialerSpecialCode", 2, mPkg, code);
            return Result.ok("已发送特殊码 " + code);
        } catch (Throwable t) {
            return Result.error("sendDialerSpecialCode", t);
        }
    }

    /** [signature: READ_PHONE_STATE / READ_PRIVILEGED_PHONE_STATE] 读设备 ID */
    public String getDeviceId() {
        try {
            Object it = itelephony();
            if (it == null) return null;
            return (String) HiddenApi.invoke(it, "getDeviceId", 1, mPkg);
        } catch (Throwable t) {
            return null;
        }
    }

    /** 强制刷新服务位置 */
    public Result updateServiceLocation() {
        try {
            Object it = itelephony();
            if (it == null) return Result.fail("拿不到 ITelephony 接口");
            HiddenApi.invoke(it, "updateServiceLocation", 0);
            return Result.ok("已刷新服务位置");
        } catch (Throwable t) {
            return Result.error("updateServiceLocation", t);
        }
    }

    // ==================================================================
    //  汇总：全部三态输出，UNKNOWN 绝不当成 false
    // ==================================================================

    public String dumpSnapshot() {
        StringBuilder sb = new StringBuilder();
        int unknown = 0;
        unknown += row(sb, "subId(数据卡)", defaultDataSubIdRead(), false);
        unknown += row(sb, "射频", isRadioOnRead(), true);
        unknown += row(sb, "移动数据", isMobileDataEnabledRead(), true);
        unknown += row(sb, "用户数据开关", isUserDataEnabledRead(), true);
        unknown += row(sb, "通话状态", getCallStateRead(), false);
        unknown += row(sb, "IMS 注册", isImsRegisteredRead(), true);
        unknown += row(sb, "网络类型", getNetworkTypeRead(), false);
        unknown += row(sb, "国家码", getNetworkCountryIsoRead(), false);
        if (unknown > 0) {
            sb.append("\n  注：").append(unknown)
              .append(" 项读为 UNKNOWN（读取失败或权限不足），不等于“关闭/未设置”；")
              .append("进程内纯 Binder 读通道已启用，必要时用 Shizuku 交叉验证。\n");
        }
        return sb.toString();
    }

    private static int row(StringBuilder sb, String label, ReadResult<?> r, boolean boolText) {
        sb.append(String.format("%-16s = %s%n", label,
                r.isOk() ? (boolText ? r.boolDisplay() : r.display()) : r.unknownText()));
        return r.isOk() ? 0 : 1;
    }
}
