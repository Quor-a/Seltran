/* uk_android17.inc — 第七阶段切片 C 服务面 + 第八阶段切片 B boot 接线。
 * 由 ukernel.c 在 uk_f_slice.inc 之后 #include (同一翻译单元)。
 * boot 序列 (uk_a17_boot, opt-in, 默认不自动启动):
 *   属性种子/启动链 -> servicemanager/hwservicemanager/
 *   vndservicemanager (三域 ctx mgr) -> zygote -> system_server
 *   48 服务按 phase (bootstrap->core->other) 注册 -> HAL 子集 (uk_hal.inc 真方法)
 *   (scripted 时) -> boot_completed + 终端就绪标记。
 * guest 入口: 私有号 1069 UK_A17_BOOT / 1070 UK_A17_STATUS /
 * 1071 UK_A17_SERVICE (ukernel.c 分派, 1069 需控制面授权);
 * 宿主入口: CLI --android17[=scripted|absent] (可与 --terminal
 * 组合, boot 完成才进终端会话)。阶段推进经
 * sys.ukernel.a17_stage 属性与 1070 状态快照可观察; 中途失败
 * boot_completed 保持 0、阶段停在最后完成处, 重试可续 (已注册
 * 内核节点复用)。
 *
 * 定位: 用户态内核内的 system_server 服务面替身, 非虚拟机、非真机
 * Android 17、非真 system_server 进程。服务经 guest 真路径可达:
 * openat /dev/binder|hwbinder|vndbinder + ioctl(BINDER_WRITE_READ)
 * handle0 getService/listServices + BC_TRANSACTION 到服务 handle;
 * property 经 UK_SET_PROP/UK_GET_PROP 真存储。分派协议为 ukernel
 * 登记的桩协议 (code 1=INFO, 2..=kind 专属, 见下), 不是 AIDL 事务码
 * 对账; 服务名/接口描述符/注册序为模型子集 (未逐行对账 AOSP
 * SystemServer.java), 如实标注。absent 面 (传感器/指纹/振动/NFC/
 * 音频设备/包) 返回空集/present=0, 不编造硬件与包。
 * SELinux 只放行不拒绝: 本文件不做任何策略拒绝; binder:call 等
 * AVC 登记仍由 uk_bc_transaction 既有钩子完成 (allow-only)。
 * 第十一阶段切片 D 真路径扩大: 原 22 个 GEN (仅 INFO) 全部转
 * 专属 kind (guest 经 binder 真路径可查可调/入参校验/满额与
 * absent 显式 FAILED); 每服务 tier 逐项标注 (见表): 2=TRUE
 * (内核表/属性/脚本设备态真源) 1=MODEL (a17 状态机/注册表,
 * 部分经真 property 存储联动可交叉核对) 0=GAP (absent/空集
 * 如实, 不编造硬件/包/账号); INFO 扩展 vals[6]=tier
 * vals[7]=methods_mask (bit=事务码)。通用码 8=GET_TIER
 * {tier,mask,perm_checks,allow_only=1}, 9=GET_LAST_ERROR
 * {errno,svc_idx,code,svc_errors} (FAILED 本身仍 BR_FAILED_REPLY,
 * errno 形登记供 guest 查询: 22 EINVAL 入参/28 ENOSPC 满额/
 * 95 EOPNOTSUPP 未知码或 absent 启用)。权限只放行登记:
 * code>=2 每事务 perm_checks++ (binder:call AVC 仍既有钩子),
 * permission/appops/status 通用码可查, 永不因权限拒绝。
 * boot_completed 后联动: statusbar 反映 boot/terminal/stage,
 * 宿主进终端经 uk_a17_terminal_enter 登记会话数+属性 (接线
 * 在 ukernel.c --terminal 前, 仅 --android17 已 boot 时)。
 * 不加 LICENSE; 不做漏洞利用/root。
 * 第十二阶段切片 A GAP12 推进: 12 GAP 中 7 个转 MODEL 专属状态机
 * (package 包名哈希注册表/account 账号哈希注册表/backup 备份任务
 * 注册表/launcherapps 启动项哈希注册表/device_policy 管理员注册表/
 * sensorservice 订阅注册表/vibrator 振动队列; 注册表均为 guest
 * 显式登记的模型状态, 不编造真 APK/账号/硬件, sensor/vibrator
 * present 仍如实 0), tier 更新为 15 TRUE/28 MODEL/5 GAP; 剩余
 * GAP 5 = bluetooth_manager/fingerprint/nfc/phone/wifi (absent
 * 硬件, 启用/CALL 仍显式 FAILED EOPNOTSUPP, wifi code2 保留缺口)。
 * 旧码形兼容: 新方法用追加码 (package/launcher/policy 4/5,
 * account/backup/sensor/vibrator 3/4), 旧码在空注册表时回值不变;
 * 入参非法 EINVAL/满额 ENOSPC 经 GET_LAST_ERROR 登记。status
 * 扩展形 version 11->12 (tier 计数随表自动更新)。
 * 第十三阶段切片 A GAP5 清理: 剩余 5 GAP (bluetooth_manager/
 * fingerprint/nfc/phone/wifi) 全转 MODEL 模型画像, tier 更新为
 * 15 TRUE/33 MODEL/0 GAP。absent 语义保留可切换: 每服务默认
 * mode=0 absent (旧行为不变: present/enabled=0, 启用/CALL/模型
 * 注册操作显式 FAILED EOPNOTSUPP), guest 经追加码 7
 * SET_MODEL_MODE{0|1} 切到 mode=1 模型画像后注册表/状态机/队列
 * 真路径可用 (bluetooth 配对哈希注册表+扫描状态/fingerprint
 * 登记集+模型认证计数/nfc 标签集+事件队列/phone 模型呼叫队列/
 * wifi 已存网络哈希注册表, wifi code2 缺口填为 GET_NET_COUNT);
 * 切回 absent 清空模型状态恢复旧语义。模型模式下 present/enabled
 * 仍如实 0、SET_ENABLED{1} 仍 FAILED EOPNOTSUPP: 无真射频/生物
 * 识别/电话硬件, 不冒充真机功能。status 扩展形 version 12->13。
 *
 * 第十四阶段切片 A MODEL 转 TRUE 推进: 9 服务转 TRUE 真路径,
 * tier 更新为 24 TRUE/24 MODEL/0 GAP, status version 13->14。
 * 转 TRUE 判据与既有 TRUE 同口径 (内核表/属性/脚本设备态真源,
 * guest 经另一真路径可交叉核对, 非模型画像冒充): package/
 * clipboard/dropbox 落 memfs 真文件 (/data/app/ukernel-pkg-<hash>.apk
 * 内容为包名载荷、/data/system/ukernel-clipboard.txt 原文、
 * /data/system/ukernel-dropbox.log 追加行; guest open/read/write/
 * unlink 改文件后服务回值随之变, 反之亦然); mount 落 k->mounts
 * 真挂载表 (REGISTER 建 /mnt/ukernel-vol-<id> tmpfs 项, guest
 * mount/umount2 与 /proc/mounts 交叉核对); accessibility/uimode/
 * wallpaper 以真 property 存储为唯一真源 (GET 解析属性值, guest
 * UK_SET_PROP 改属性后 GET 随之变, 不再读 a17 单值状态);
 * user 读 k->procs/uid/gid/cur_pid 真进程表; search 查询真索引
 * (binder 节点名+属性名+memfs 文件路径+挂载点子串命中计数,
 * guest 新建属性/文件后可被搜到, 无命中如实 0)。旧事务码与
 * 回值前缀形不变 (追加字段在后); 入参非法 EINVAL/满额 ENOSPC
 * (package 16 项、mount 表 8 项、dropbox 文件容量) 经
 * GET_LAST_ERROR 登记。桩 TU (无 UK_NFILE/UK_NMOUNT/UK_NPROC
 * 内核表) 编译期回退旧模型登记行为, 出厂二进制走真表路径。
 * 剩余 24 MODEL 为 a17 状态机/注册表与 absent 硬件模型画像
 * (bluetooth/fingerprint/nfc/phone/wifi/sensor/vibrator 等
 * present 如实 0), 不冒充真机功能。
 *
 * 第十五阶段切片 D MODEL 转 TRUE 继续: 再转 12 服务, tier 更新
 * 为 36 TRUE/12 MODEL/0 GAP, status version 14->15。判据同
 * 第十四阶段 (memfs 真文件真源, guest open/read/write/unlink
 * 改文件后服务回值随之变, 反之亦然): activity 启动日志
 * /data/system/ukernel-activity.log 逐行计数; alarm 每闹钟一
 * 文件 ukernel-alarm-<id>.txt 内容为 trigger 十进制 (NEXT 解析
 * 真文件取最小, 上限仍 8); notification/job_scheduler/
 * device_policy/content/media_session/netpolicy/shortcut/backup
 * 每 id 一文件 (ukernel-notification-/job-/admin-/observer-/
 * media-session-/netpolicy-/shortcut-/backup-<id>.txt, 内容为
 * id 十进制); account/launcherapps 每名一文件 (ukernel-account-/
 * launcher-<hash>.txt, 内容为原文名, 同 package 口径)。各注册表
 * 上限仍 16 (alarm 8), 满额/文件表满 ENOSPC 经 GET_LAST_ERROR
 * 登记; 旧事务码与回值形不变。桩 TU 回退旧模型登记。剩余 12
 * MODEL: sensorservice/appops/deviceidle/permission/print/
 * telecom/vibrator 状态机与 bluetooth/fingerprint/nfc/phone/
 * wifi absent 硬件模型画像 (present 如实 0), 不冒充真机功能;
 * appops/permission 只放行登记口径不变。
 *
 * 第十六阶段切片 B MODEL 转 TRUE 收官: 剩余 12 服务全转, tier
 * 更新为 48 TRUE/0 MODEL/0 GAP, status version 15->16。判据同
 * 第十四/十五阶段 (memfs 真文件/真 property 为唯一真源, guest
 * open/read/write/unlink/SET_PROP 改真源后服务回值随之变, 反之
 * 亦然): sensorservice/deviceidle/print/telecom 每 id 一文件
 * (ukernel-sensor-sub-/deviceidle-/print-job-/telecom-call-<id>.txt);
 * bluetooth/wifi 每名一文件 (ukernel-bluetooth-bond-/wifi-net-
 * <hash>.txt 内容原文名)、fingerprint/nfc 标签每 id 一文件
 * (ukernel-fingerprint-/nfc-tag-<id>.txt)、phone 每呼叫一文件
 * (ukernel-phone-call-<id>.txt 内容号码原文); nfc 事件队列与
 * vibrator 振动队列为序号文件 (ukernel-nfc-event-/vibrator-
 * <seq>.txt 内容 id/ms 十进制, POLL 取最小序号 FIFO、vibrator
 * total 为文件内容求和); appops/permission 只放行登记落追加
 * 日志真文件 (ukernel-appops.log/ukernel-permission.log 逐行
 * 计数, 仍只放行不拒绝、permission 未知仍回 0xffffffff 不假
 * 授予); GAP5 mode 与 bt_scan/fp_auths/phone_next_id/phone_total
 * 以真 property 为唯一真源 (sys.ukernel.a17_mode_<svc> 等,
 * boot 种子置 0, guest SET_PROP 可交叉核对)。TRUE 指注册表/
 * 队列/计数真路径, 非硬件存在: sensor/vibrator/print/telecom/
 * bluetooth/fingerprint/nfc/phone/wifi present/enabled 仍如实
 * 0、SET_ENABLED{1}/absent 模型操作仍 FAILED EOPNOTSUPP、模型
 * 值 (MODE_ALLOWED/认证匹配/呼叫队列) 如实标注不冒充真机功能。
 * 各注册表/队列上限仍 16, 满额/文件表满/日志满 ENOSPC 经
 * GET_LAST_ERROR 登记; 旧事务码与回值形不变。桩 TU 回退旧
 * 模型登记 (mode/标量仍走真 property)。剩余 MODEL: 无。
 *
 * 集成前置 (fail-closed): 服务节点 48 + zygote + 三域 ctx mgr +
 * HAL 子集 9 = 61 节点, 超出出厂 UK_NBNODE=32; 属性种子约 24
 * 项。集成者须先把 UK_NBNODE 提到 >=64、UK_NPROP 提到 >=96,
 * 否则本文件编译期报错, 不静默截断服务表。
 */
#ifndef UK_ANDROID17_INC
#define UK_ANDROID17_INC

#if !defined(UK_NBNODE) || UK_NBNODE < 64
#error "uk_android17: raise UK_NBNODE to >=64 before including (48 services + zygote + 3 ctx mgr + 9 HAL)"
#endif
#if !defined(UK_NPROP) || UK_NPROP < 96
#error "uk_android17: raise UK_NPROP to >=96 before including (API37 property seed)"
#endif

/* 内核属主节点哨兵: owner_fd=-2 的节点不随 guest fd 关闭/exec 消亡
 * (system_server 不随 app exec 消亡); uk_binder_fd_close 只匹配
 * 真实 fd+gen, 天然不误杀; uk_dev_exec_reset 须跳过哨兵 (接线文档)。 */
#define UK_A17_UNUSED __attribute__((unused))
#define UK_A17_OWNER_FD (-2)
#define UK_A17_API 37
/* 桩事务码 (ukernel 登记, 非 AIDL): 1=INFO 通用; 2..4 kind 专属;
 * 未知码回 BR_FAILED_REPLY 显式失败, 不假成功。PING/IFACE 由既有
 * uk_bc_transaction 通用处理 (回服务名), 不进本分派。 */
#define UK_A17_TXN_INFO 1u
#define UK_A17_TXN_TIER 8u      /* 通用: {tier,mask,perm_checks,1} */
#define UK_A17_TXN_LASTERR 9u   /* 通用: {errno,svc_idx,code,errors} */
#define UK_A17_TIER_GAP 0u      /* absent/空集如实 */
#define UK_A17_TIER_MODEL 1u    /* a17 状态机/注册表 */
#define UK_A17_TIER_TRUE 2u     /* 内核表/属性/脚本设备态真源 */
#ifndef UK_EINVAL
#define UK_EINVAL 22
#endif
#ifndef UK_EOPNOTSUPP
#define UK_EOPNOTSUPP 95
#endif
/* HAL 三态入参: 0=absent 不注册 HAL 节点, 1=scripted 注册 HAL
 * 节点且数值来自宿主脚本态, 2=present 注册并播种模型画像默认值
 * (第九阶段切片 B, 真方法见 uk_hal.inc; 无真 HAL 进程)。 */
#define UK_A17_HAL_ABSENT 0
#define UK_A17_HAL_SCRIPTED 1
#define UK_A17_HAL_PRESENT 2
#ifndef UK_EBUSY
#define UK_EBUSY 16
#endif
/* boot 阶段 (状态快照第 9 个 u32 / sys.ukernel.a17_stage 属性):
 * 0 idle 1 props 2 ctxmgr 3 zygote 4 services 5 hal 6 complete
 * (complete = boot_completed=1 且终端可进)。 */
#define UK_A17_STAGE_IDLE 0u
#define UK_A17_STAGE_PROPS 1u
#define UK_A17_STAGE_CTXMGR 2u
#define UK_A17_STAGE_ZYGOTE 3u
#define UK_A17_STAGE_SERVICES 4u
#define UK_A17_STAGE_HAL 5u
#define UK_A17_STAGE_COMPLETE 6u

enum uk_a17_kind {
    UK_A17_K_GEN = 0,     /* 仅 INFO */
    UK_A17_K_ACTIVITY,    /* 2=START 计数 3=GET_STARTED */
    UK_A17_K_PACKAGE,     /* 2=IS_INSTALLED(name) 3=COUNT 4=REGISTER(name) 5=UNREGISTER(name) 哈希注册表 */
    UK_A17_K_WINDOW,      /* 2=GET_DENSITY {present,dpi模型值} */
    UK_A17_K_POWER,       /* 2=GET_STATE 3=SET_WAKEFULNESS(0..2) */
    UK_A17_K_ALARM,       /* 2=SET{id,trigger} 3=NEXT 4=CANCEL{id} */
    UK_A17_K_NOTIF,       /* 2=POST{id} 3=CANCEL{id} -> {active} */
    UK_A17_K_INPUT,       /* 2=GET_COUNT {1,grabbed} (event0 节点真存在) */
    UK_A17_K_DISPLAY,     /* 2=GET_INFO {present,w,h,hz,frame} */
    UK_A17_K_PROVIDERS,   /* 2=GET_PROVIDERS {periph_providers} */
    UK_A17_K_SENSOR,      /* 2=GET{present=0,count=0,subs} 3=SUBSCRIBE{id} 4=UNSUBSCRIBE{id} */
    UK_A17_K_APPOPS,      /* 2=CHECK_OP {mode=0 allowed,checks} 只放行口径 */
    UK_A17_K_JOB,         /* 2=SCHEDULE{id} 3=CANCEL{id} -> {count} */
    UK_A17_K_BATTERY,     /* 2=GET {present,batt或MIN_VALUE} */
    UK_A17_K_AUDIO,       /* 2=GET_DEVICES {periph_audio_devs} */
    UK_A17_K_CAMERA,      /* 2=GET_DEVICES {periph_cameras} */
    UK_A17_K_CLIPBOARD,   /* 2=SET_TEXT(payload) 3=GET_LEN {len,hash} */
    UK_A17_K_USER,        /* 2=GET_CURRENT {0} 3=GET_COUNT {1} */
    UK_A17_K_PERMISSION,  /* 2=CHECK -> {0xffffffff 未知} 不假授予 */
    UK_A17_K_USB,         /* 2=GET_STATE {config_none} 读 sys.usb.config */
    UK_A17_K_ABSENT_HAS,  /* 2=HAS {0} (第十三阶段后无服务使用, 枚举值保留稳定) */
    UK_A17_K_COUNT0,      /* 2=COUNT {0} 账号等空集 */
    /* 第十一阶段 D: 原 GEN 22 服务专属 kind (追加, 旧值不变) */
    UK_A17_K_USAGE,       /* usagestats 2=GET{total,started,appops,perm} 3=CALLS{idx} */
    UK_A17_K_POLICY,      /* device_policy 2=GET{admins,checks} 3=IS_ADMIN{id} 4=ADD_ADMIN{id} 5=REMOVE_ADMIN{id} */
    UK_A17_K_ACCESS,      /* accessibility 2=GET{enabled} 3=SET{0|1}+prop */
    UK_A17_K_BT,          /* bluetooth 2=GET{0,0,bonded,mode,scan} 3=SET_EN{1->FAILED} 4=BOND(name) 5=UNBOND 6=SCAN{0|1} 7=SET_MODEL_MODE */
    UK_A17_K_CONTENT,     /* content 2=GET{observers,bnodes,sysnodes} 3=REG{id} 4=UNREG{id} */
    UK_A17_K_IDLE,        /* deviceidle 2=GET{whitelist,idle} 3=ADD{id} 4=REMOVE{id} */
    UK_A17_K_DISK,        /* diskstats 2=GET{props,bnodes,sysnodes,total} 内核表真计数 */
    UK_A17_K_DROPBOX,     /* dropbox 2=ADD(payload)->{count,hash} 3=GET 4=CLEAR */
    UK_A17_K_LAUNCHER,    /* launcherapps 2=GET{registered,queries} 3=QUERY(name) 4=REGISTER(name) 5=UNREGISTER(name) */
    UK_A17_K_MEDIA,       /* media_session 2=GET{sessions} 3=CREATE{id} 4=RELEASE{id} */
    UK_A17_K_MOUNT,       /* mount 2=GET{volumes} 3=REGISTER{id} 4=UNREGISTER{id} */
    UK_A17_K_NETPOLICY,   /* netpolicy 2=GET{rules} 3=ADD{id} 4=REMOVE{id} */
    UK_A17_K_NETMGMT,     /* network_management 2=GET{usb_none,providers} 真属性/脚本态 */
    UK_A17_K_PHONE,       /* phone 2=GET{0,0,queued,mode,total} 3=CALL(payload) 4=END{id} 5=GET_QUEUE 6=CLEAR 7=SET_MODEL_MODE */
    UK_A17_K_PRINT,       /* print 2=GET{present=0,jobs} 3=SUBMIT{id} 4=CANCEL{id} */
    UK_A17_K_SEARCH,      /* search 2=QUERY(name)->{0,queries} 3=GET{queries,0} */
    UK_A17_K_SHORTCUT,    /* shortcut 2=GET{count} 3=ADD{id} 4=REMOVE{id} */
    UK_A17_K_STATUSBAR,   /* statusbar 2=GET{boot,term_ready,term_sessions,stage,total} 3=GET{errors,perm} */
    UK_A17_K_TELECOM,     /* telecom 2=GET{present=0,calls} 3=PLACE{id} 4=END{id} */
    UK_A17_K_UIMODE,      /* uimode 2=GET{mode} 3=SET{0..2}+prop */
    UK_A17_K_WALLPAPER,   /* wallpaper 2=GET{id} 3=SET{id}+prop */
    UK_A17_K_WIFI,        /* wifi 2=GET_NET{count,mode} 3=GET{0,0,0,count,mode} 4=SET_EN{1->FAILED} 5=ADD_NET(name) 6=REMOVE_NET 7=SET_MODEL_MODE */
    /* 第十二阶段 A: GAP 转 MODEL 专属 kind (追加, 旧值不变) */
    UK_A17_K_ACCOUNT,     /* account 2=COUNT 3=ADD(name) 4=REMOVE(name) 哈希注册表 */
    UK_A17_K_BACKUP,      /* backup 2=COUNT 3=SCHEDULE{id} 4=CANCEL{id} */
    UK_A17_K_VIBRATOR,    /* vibrator 2=HAS{present=0,pending,total_ms} 3=VIBRATE{ms} 4=CANCEL */
    /* 第十三阶段 A: GAP5 转 MODEL 专属 kind (追加, 旧值不变) */
    UK_A17_K_FINGERPRINT, /* fingerprint 2=HAS{0,enrolled,mode,auths} 3=ENROLL{id} 4=REMOVE{id} 5=AUTH{id} 6=CLEAR 7=SET_MODEL_MODE */
    UK_A17_K_NFC          /* nfc 2=HAS{0,tags,mode,qlen} 3=ADD_TAG{id} 4=REMOVE_TAG{id} 5=INJECT{id} 6=POLL 7=SET_MODEL_MODE */
};

/* 第十六阶段 B: GAP5 mode/标量真 property 名 (唯一真源, boot
 * 种子置 0; guest SET_PROP/GET_PROP 可交叉核对)。 */
static const char *uk_a17_gap_mode_prop(uint8_t kind) {
    switch (kind) {
    case UK_A17_K_BT: return "sys.ukernel.a17_mode_bluetooth";
    case UK_A17_K_FINGERPRINT: return "sys.ukernel.a17_mode_fingerprint";
    case UK_A17_K_NFC: return "sys.ukernel.a17_mode_nfc";
    case UK_A17_K_PHONE: return "sys.ukernel.a17_mode_phone";
    case UK_A17_K_WIFI: return "sys.ukernel.a17_mode_wifi";
    default: return NULL;
    }
}
#define UK_A17_PROP_BT_SCAN "sys.ukernel.a17_bt_scan"
#define UK_A17_PROP_FP_AUTHS "sys.ukernel.a17_fp_auths"
#define UK_A17_PROP_PHONE_NEXT "sys.ukernel.a17_phone_next_id"
#define UK_A17_PROP_PHONE_TOTAL "sys.ukernel.a17_phone_total"

/* phase: 0=bootstrap 1=core 2=other (SystemServer 分阶段模型序,
 * 非 AOSP 逐行对账)。iface 为模型描述符, 非 AIDL 核实值。 */
typedef struct {
    const char *name;
    const char *iface;
    uint8_t phase;
    uint8_t kind;
    uint8_t tier;   /* UK_A17_TIER_* 逐项标注 (第十一阶段 D) */
} uk_a17_service;

/* 48 服务: 前 15 为第六阶段模型表 (序不变), 后 33 为本阶段扩充。 */
static const uk_a17_service uk_a17_services[] = {
    { "activity",           "android.app.IActivityManager",              0, UK_A17_K_ACTIVITY, UK_A17_TIER_TRUE },
    { "package",            "android.content.pm.IPackageManager",        0, UK_A17_K_PACKAGE, UK_A17_TIER_TRUE },
    { "window",             "android.view.IWindowManager",               1, UK_A17_K_WINDOW, UK_A17_TIER_TRUE },
    { "power",              "android.os.IPowerManager",                  0, UK_A17_K_POWER, UK_A17_TIER_TRUE },
    { "alarm",              "android.app.IAlarmManager",                 1, UK_A17_K_ALARM, UK_A17_TIER_TRUE },
    { "notification",       "android.app.INotificationManager",          2, UK_A17_K_NOTIF, UK_A17_TIER_TRUE },
    { "input",              "android.hardware.input.IInputManager",      1, UK_A17_K_INPUT, UK_A17_TIER_TRUE },
    { "display",            "android.hardware.display.IDisplayManager",  0, UK_A17_K_DISPLAY, UK_A17_TIER_TRUE },
    { "connectivity",       "android.net.IConnectivityManager",          2, UK_A17_K_PROVIDERS, UK_A17_TIER_TRUE },
    { "location",           "android.location.ILocationManager",         2, UK_A17_K_PROVIDERS, UK_A17_TIER_TRUE },
    { "sensorservice",      "android.gui.ISensorServer",                 0, UK_A17_K_SENSOR, UK_A17_TIER_TRUE },
    { "appops",             "com.android.internal.app.IAppOpsService",   1, UK_A17_K_APPOPS, UK_A17_TIER_TRUE },
    { "usagestats",         "android.app.usage.IUsageStatsManager",      2, UK_A17_K_USAGE, UK_A17_TIER_TRUE },
    { "job_scheduler",      "android.app.job.IJobScheduler",             2, UK_A17_K_JOB, UK_A17_TIER_TRUE },
    { "device_policy",      "android.app.admin.IDevicePolicyManager",    2, UK_A17_K_POLICY, UK_A17_TIER_TRUE },
    { "accessibility",      "android.view.accessibility.IAccessibilityManager", 2, UK_A17_K_ACCESS, UK_A17_TIER_TRUE },
    { "account",            "android.accounts.IAccountManager",          2, UK_A17_K_ACCOUNT, UK_A17_TIER_TRUE },
    { "audio",              "android.media.IAudioService",               2, UK_A17_K_AUDIO, UK_A17_TIER_TRUE },
    { "backup",             "android.app.backup.IBackupManager",         2, UK_A17_K_BACKUP, UK_A17_TIER_TRUE },
    { "batteryproperties",  "android.os.IBatteryPropertiesRegistrar",     0, UK_A17_K_BATTERY, UK_A17_TIER_TRUE },
    { "batterystats",       "com.android.internal.app.IBatteryStats",    0, UK_A17_K_BATTERY, UK_A17_TIER_TRUE },
    { "bluetooth_manager",  "android.bluetooth.IBluetoothManager",       2, UK_A17_K_BT, UK_A17_TIER_TRUE },
    { "clipboard",          "android.content.IClipboard",                2, UK_A17_K_CLIPBOARD, UK_A17_TIER_TRUE },
    { "content",            "android.content.IContentService",           2, UK_A17_K_CONTENT, UK_A17_TIER_TRUE },
    { "deviceidle",         "android.os.IDeviceIdleController",          2, UK_A17_K_IDLE, UK_A17_TIER_TRUE },
    { "diskstats",          "android.os.IDiskStats",                     2, UK_A17_K_DISK, UK_A17_TIER_TRUE },
    { "dropbox",            "com.android.internal.os.IDropBoxManagerService", 1, UK_A17_K_DROPBOX, UK_A17_TIER_TRUE },
    { "fingerprint",        "android.hardware.fingerprint.IFingerprintService", 2, UK_A17_K_FINGERPRINT, UK_A17_TIER_TRUE },
    { "gui",                "android.view.IGui",                         1, UK_A17_K_DISPLAY, UK_A17_TIER_TRUE },
    { "launcherapps",       "android.content.pm.ILauncherApps",          2, UK_A17_K_LAUNCHER, UK_A17_TIER_TRUE },
    { "media_session",      "android.media.session.ISessionManager",     2, UK_A17_K_MEDIA, UK_A17_TIER_TRUE },
    { "mount",              "android.os.storage.IStorageManager",        1, UK_A17_K_MOUNT, UK_A17_TIER_TRUE },
    { "netpolicy",          "android.net.INetworkPolicyManager",         2, UK_A17_K_NETPOLICY, UK_A17_TIER_TRUE },
    { "network_management", "android.os.INetworkManagementService",      1, UK_A17_K_NETMGMT, UK_A17_TIER_TRUE },
    { "nfc",                "android.nfc.INfcAdapter",                   2, UK_A17_K_NFC, UK_A17_TIER_TRUE },
    { "permission",         "android.content.pm.IPermissionManager",     1, UK_A17_K_PERMISSION, UK_A17_TIER_TRUE },
    { "phone",              "com.android.internal.telephony.ITelephony", 2, UK_A17_K_PHONE, UK_A17_TIER_TRUE },
    { "print",              "android.print.IPrintManager",               2, UK_A17_K_PRINT, UK_A17_TIER_TRUE },
    { "search",             "android.app.ISearchManager",                2, UK_A17_K_SEARCH, UK_A17_TIER_TRUE },
    { "shortcut",           "android.content.pm.IShortcutService",       2, UK_A17_K_SHORTCUT, UK_A17_TIER_TRUE },
    { "statusbar",          "com.android.internal.statusbar.IStatusBarService", 2, UK_A17_K_STATUSBAR, UK_A17_TIER_TRUE },
    { "telecom",            "android.telecom.ITelecomService",           2, UK_A17_K_TELECOM, UK_A17_TIER_TRUE },
    { "uimode",             "android.app.IUiModeManager",                2, UK_A17_K_UIMODE, UK_A17_TIER_TRUE },
    { "usb",                "android.hardware.usb.IUsbManager",          2, UK_A17_K_USB, UK_A17_TIER_TRUE },
    { "user",               "android.os.IUserManager",                   0, UK_A17_K_USER, UK_A17_TIER_TRUE },
    { "vibrator",           "android.os.IVibratorService",               2, UK_A17_K_VIBRATOR, UK_A17_TIER_TRUE },
    { "wallpaper",          "android.app.IWallpaperManager",             2, UK_A17_K_WALLPAPER, UK_A17_TIER_TRUE },
    { "wifi",               "android.net.wifi.IWifiManager",             2, UK_A17_K_WIFI, UK_A17_TIER_TRUE }
};
#define UK_A17_NSVC ((uint32_t)(sizeof(uk_a17_services) / sizeof(uk_a17_services[0])))

/* HAL 登记子集 (hwbinder 域, fqName/default 形; 无真 HAL 进程)。
 * 前 6 与第六阶段 hwsm 模型 HAL_SCRIPTED 同表同序 (句柄不变),
 * 后 3 为第九阶段切片 B 追加 lights/thermal/power; 真方法分派
 * 在 uk_hal.inc (表须与 uk_hal_names 同序)。 */
static const char *const uk_a17_hal_services[] = {
    "android.hardware.graphics.allocator/default",
    "android.hardware.graphics.composer/default",
    "android.hardware.audio/default",
    "android.hardware.camera.provider/default",
    "android.hardware.sensors/default",
    "android.hardware.keymaster/default",
    "android.hardware.light/default",
    "android.hardware.thermal/default",
    "android.hardware.power/default"
};
#define UK_A17_NHAL ((uint32_t)(sizeof(uk_a17_hal_services) / sizeof(uk_a17_hal_services[0])))

/* 单实例静态状态 (与 ukernel 既有单实例模型一致; 多 kernel 实例
 * 并发不在此载体范围, 登记)。boot 时清零计数, 节点表在 k 内。 */
static struct {
    uk_kernel *owner;              /* 状态所属 kernel (单实例模型:
                                    * 换实例 boot 重新注册, 不误报已启动) */
    int booted;
    int hal_mode;
    uint32_t stage;                /* UK_A17_STAGE_* 最后完成阶段 */
    uint32_t terminal_ready;       /* complete 后=1, 终端可进标记 */
    uint32_t svc_registered;       /* 已注册 system_server 服务数 (<=48) */
    uint32_t hal_registered;       /* 已注册 HAL 节点数 (<=9) */
    uint32_t boot_count;
    uint32_t total_calls;
    uint32_t calls[64];            /* 下标=服务序, 上限 64>=48 */
    uint32_t wakefulness;          /* 0=sleep 1=awake 2=dreaming (模型) */
    uint32_t started_activities;
    uint32_t appops_checks;
    uint32_t clipboard_len;
    uint32_t clipboard_hash;
    struct { uint32_t id, trigger; int used; } alarms[8];
    uint32_t notif_ids[16]; uint32_t nnotif;
    uint32_t job_ids[16];   uint32_t njob;
    /* 第十一阶段 D */
    uint32_t perm_checks;      /* code>=2 只放行登记计数 */
    uint32_t svc_errors;       /* FAILED 事务计数 */
    uint32_t last_error;       /* errno 形 (22/28/95), 0=无 */
    uint32_t last_error_svc;   /* 服务序 */
    uint32_t last_error_code;  /* 事务码 */
    uint32_t terminal_sessions;/* boot 后宿主终端会话登记数 */
    uint32_t svc_val[64];      /* 单值状态: enabled/mode/id/queries 等 */
    uint32_t dropbox_hash;
    /* id/哈希注册表: 0 content 1 idle 2 media 3 mount 4 netpolicy
     * 5 print 6 shortcut 7 telecom 8 package 9 account 10 backup
     * 11 launcherapps 12 device_policy 13 sensorservice
     * 14 bluetooth 15 fingerprint 16 nfc 17 phone 18 wifi
     * (各 16, 满额 ENOSPC 形 FAILED; 哈希集只存 FNV 哈希不存原文) */
    uint32_t sets[24][16]; uint32_t nset[24];
    /* 第十三阶段 A GAP5 模型画像: mode 0=absent(默认旧语义)
     * 1=model (槽序 bt/fingerprint/nfc/phone/wifi) */
    uint32_t gap_mode[5];
    uint32_t bt_scan;                  /* 模型扫描状态 0|1 */
    uint32_t fp_auths;                 /* 模型认证尝试计数 */
    uint32_t nfc_queue[16]; uint32_t nfc_qlen;   /* 模型标签事件队列 */
    uint32_t phone_next_id; uint32_t phone_total; /* 模型呼叫队列 */

    uint32_t search_last_hits; /* 第十四阶段 A: search 最近命中数 */
    uint32_t vib_ms[16]; uint32_t nvib; uint32_t vib_total_ms;
} uk_a17_state;

/* 第九阶段切片 B: HAL 真方法 (状态/回调/错误码, 见该文件头)。 */
#include "uk_hal.inc"

static UK_A17_UNUSED uint32_t uk_a17_service_count(void) { return UK_A17_NSVC; }
static UK_A17_UNUSED const char *uk_a17_service_name(uint32_t idx) {
    return idx < UK_A17_NSVC ? uk_a17_services[idx].name : NULL;
}
static UK_A17_UNUSED int uk_a17_service_index(const char *name) {
    uint32_t i;
    if (!name) return -1;
    for (i = 0; i < UK_A17_NSVC; i++)
        if (!strcmp(uk_a17_services[i].name, name)) return (int)i;
    return -1;
}


/* 第十一阶段 D: tier 计数 (表逐项标注的汇总, boot 属性/status 形) */
static UK_A17_UNUSED uint32_t uk_a17_tier_count(uint32_t tier) {
    uint32_t i, n = 0;
    for (i = 0; i < UK_A17_NSVC; i++)
        if (uk_a17_services[i].tier == tier) n++;
    return n;
}
/* methods_mask: bit c = 事务码 c 已实现 (含通用 1/8/9)。 */
static uint32_t uk_a17_methods_mask(uint8_t kind) {
    uint32_t m = (1u << UK_A17_TXN_INFO) | (1u << UK_A17_TXN_TIER) |
                 (1u << UK_A17_TXN_LASTERR);
    switch (kind) {
    case UK_A17_K_GEN: break;
    case UK_A17_K_PACKAGE: case UK_A17_K_LAUNCHER:
    case UK_A17_K_POLICY:   /* 第十二阶段 A: 码 2..5 */
        m |= (1u << 2) | (1u << 3) | (1u << 4) | (1u << 5); break;
    case UK_A17_K_ALARM: case UK_A17_K_CONTENT: case UK_A17_K_IDLE:
    case UK_A17_K_DROPBOX: case UK_A17_K_MEDIA: case UK_A17_K_MOUNT:
    case UK_A17_K_NETPOLICY: case UK_A17_K_PRINT:
    case UK_A17_K_SHORTCUT: case UK_A17_K_TELECOM:
    case UK_A17_K_SENSOR: case UK_A17_K_ACCOUNT:
    case UK_A17_K_BACKUP: case UK_A17_K_VIBRATOR:
        m |= (1u << 2) | (1u << 3) | (1u << 4); break;
    case UK_A17_K_BT: case UK_A17_K_WIFI: case UK_A17_K_PHONE:
    case UK_A17_K_FINGERPRINT: case UK_A17_K_NFC:  /* 第十三阶段 A 码 2..7 */
        m |= (1u << 2) | (1u << 3) | (1u << 4) | (1u << 5) |
             (1u << 6) | (1u << 7); break;
    case UK_A17_K_WINDOW: case UK_A17_K_INPUT: case UK_A17_K_DISPLAY:
    case UK_A17_K_PROVIDERS:
    case UK_A17_K_BATTERY: case UK_A17_K_AUDIO: case UK_A17_K_CAMERA:
    case UK_A17_K_USB: case UK_A17_K_ABSENT_HAS: case UK_A17_K_COUNT0:
    case UK_A17_K_DISK: case UK_A17_K_NETMGMT:
        m |= (1u << 2); break;
    default: m |= (1u << 2) | (1u << 3); break;
    }
    return m;
}
static uint32_t uk_a17_gen_count(void) {
    uint32_t i, n = 0;
    for (i = 0; i < UK_A17_NSVC; i++)
        if (uk_a17_services[i].kind == UK_A17_K_GEN) n++;
    return n;
}
/* boot_completed 后终端联动 (宿主接线: --android17 已 boot 且
 * --terminal 进会话前调用): 登记会话数并写真属性供 guest/宿主
 * 核对; 未 boot/异实例返回 0 不登记不冒充。返回值=会话总数。 */
static UK_A17_UNUSED uint32_t uk_a17_terminal_enter(uk_kernel *k) {
    char buf[16];
    if (!uk_a17_state.booted || uk_a17_state.owner != k) return 0;
    uk_a17_state.terminal_sessions++;
    snprintf(buf, sizeof(buf), "%u", uk_a17_state.terminal_sessions);
    uk_prop_store(k, "sys.ukernel.a17_terminal_sessions", buf);
    uk_prop_store(k, "sys.ukernel.a17_terminal", "1");
    return uk_a17_state.terminal_sessions;
}

/* 注册内核属主节点; 同域同名内核属主存活节点已存在则复用其
 * handle (幂等/失败重试续跑, 不杀旧节点冒充重启)。同名存活节点
 * 若为 guest 属主 (boot 前抢注 activity/zygote 等系统名) 显式
 * -EBUSY: 不把 guest 节点冒充系统服务, 事务不得被导向 guest。
 * 返回 handle 或负 errno。 */
static int32_t uk_a17_register_node(uk_kernel *k, uint8_t dom,
                                    const char *name) {
    int i;
    uk_bnode *nd = NULL;
    for (i = 0; i < UK_NBNODE; i++)
        if (k->bnodes[i].used && !k->bnodes[i].dead &&
            k->bnodes[i].domain == dom &&
            !strcmp(k->bnodes[i].name, name)) {
            if (k->bnodes[i].owner_fd != UK_A17_OWNER_FD)
                return -UK_EBUSY;
            return (int32_t)k->bnodes[i].handle;
        }
    for (i = 0; i < UK_NBNODE; i++)
        if (!k->bnodes[i].used) { nd = &k->bnodes[i]; break; }
    if (!nd) return -UK_ENOSPC;
    memset(nd, 0, sizeof(*nd));
    nd->used = 1; nd->domain = dom;
    nd->handle = k->bnext_handle[dom]++;
    nd->owner_fd = UK_A17_OWNER_FD; nd->owner_gen = 0;
    nd->ctx = k->curctx;
    snprintf(nd->name, sizeof(nd->name), "%s", name);
    {   /* android-binder-aidl phase1: 接口描述符入节点,
         * INTERFACE_TRANSACTION 回真 AIDL 描述符而非服务名。 */
        int idx = uk_a17_service_index(name);
        if (idx >= 0)
            snprintf(nd->iface, sizeof(nd->iface), "%s",
                     uk_a17_services[idx].iface);
        else {
            const char *slash = strchr(name, '/');
            if (slash && slash != name)
                snprintf(nd->iface, sizeof(nd->iface), "%.*s",
                         (int)(slash - name), name);
            else
                snprintf(nd->iface, sizeof(nd->iface), "%s", name);
        }
    }
    return (int32_t)nd->handle;
}

/* 三域 ctx mgr (handle 0): guest 已设置则保留 guest 的, 不抢占。 */
static int uk_a17_ensure_ctxmgr(uk_kernel *k, uint8_t dom) {
    static const char *const names[3] = {
        "servicemanager", "hwservicemanager", "vndservicemanager"
    };
    int i;
    uk_bnode *nd = NULL;
    if (dom > 2) return -UK_EINVAL;
    if (k->bctxmgr[dom] >= 0) return 0;
    for (i = 0; i < UK_NBNODE; i++)
        if (!k->bnodes[i].used) { nd = &k->bnodes[i]; break; }
    if (!nd) return -UK_ENOSPC;
    memset(nd, 0, sizeof(*nd));
    nd->used = 1; nd->domain = dom; nd->handle = 0;
    nd->owner_fd = UK_A17_OWNER_FD; nd->owner_gen = 0;
    nd->ctx = k->curctx;
    snprintf(nd->name, sizeof(nd->name), "%s", names[dom]);
    if (dom == 0)
        snprintf(nd->iface, sizeof(nd->iface), "%s",
                 "android.os.IServiceManager");
    k->bctxmgr[dom] = (int32_t)(nd - k->bnodes);
    return 0;
}

static void uk_a17_prop_if_absent(uk_kernel *k, const char *name,
                                  const char *value) {
    if (!uk_prop_find(k, name)) uk_prop_store(k, name, value);
}

/* API37 属性种子 (build.prop 形画像注入, 非真机 build.prop;
 * ro.* 先到先得: 已存在不覆盖)。init.svc.* 按启动链分阶段置位:
 * 种子期仅 ueventd=running, 其余 stopped, 各阶段完成时由
 * uk_a17_boot 置 running (失败中途不谎报服务已起)。 */
static void uk_a17_seed_props(uk_kernel *k) {
    static const char *const init_svc[] = {
        "init.svc.servicemanager", "init.svc.hwservicemanager",
        "init.svc.vndservicemanager", "init.svc.surfaceflinger",
        "init.svc.audioserver", "init.svc.cameraserver",
        "init.svc.zygote"
    };
    char buf[16];
    uint32_t i;
    uk_prop_seed(k);
    uk_a17_prop_if_absent(k, "ro.build.version.security_patch", "2026-04-05");
    uk_a17_prop_if_absent(k, "ro.product.cpu.abi", "arm64-v8a");
    uk_a17_prop_if_absent(k, "ro.product.cpu.abilist", "arm64-v8a");
    uk_a17_prop_if_absent(k, "ro.build.type", "userdebug");
    uk_a17_prop_if_absent(k, "ro.build.fingerprint",
        "ukernel/android17/ukernel:17/API37/ukernel:userdebug/test-keys");
    uk_a17_prop_if_absent(k, "ro.hardware", "ukernel");
    uk_a17_prop_if_absent(k, "sys.usb.config", "none");
    uk_a17_prop_if_absent(k, "sys.usb.state", "none");
    uk_a17_prop_if_absent(k, "persist.sys.timezone", "UTC");
    /* boot 序列自有面: 覆盖 guest 预置值, 完成前如实为 0/stopped */
    uk_prop_store(k, "dev.bootcomplete", "0");
    uk_prop_store(k, "sys.boot_completed", "0");
    uk_prop_store(k, "init.svc.ueventd", "running");
    for (i = 0; i < sizeof(init_svc) / sizeof(init_svc[0]); i++)
        uk_prop_store(k, init_svc[i], "stopped");
    snprintf(buf, sizeof(buf), "%u", UK_A17_NSVC);
    uk_prop_store(k, "sys.ukernel.a17_services", buf);
    uk_prop_store(k, "sys.ukernel.a17_stage", "props");
    uk_prop_store(k, "sys.ukernel.a17_terminal", "0");
    /* 第十六阶段 B: mode/标量真源种子 (覆盖 guest 预置, absent
     * 默认; 重试 boot 亦重置, 与状态清零一致) */
    uk_prop_store(k, uk_a17_gap_mode_prop(UK_A17_K_BT), "0");
    uk_prop_store(k, uk_a17_gap_mode_prop(UK_A17_K_FINGERPRINT), "0");
    uk_prop_store(k, uk_a17_gap_mode_prop(UK_A17_K_NFC), "0");
    uk_prop_store(k, uk_a17_gap_mode_prop(UK_A17_K_PHONE), "0");
    uk_prop_store(k, uk_a17_gap_mode_prop(UK_A17_K_WIFI), "0");
    uk_prop_store(k, UK_A17_PROP_BT_SCAN, "0");
    uk_prop_store(k, UK_A17_PROP_FP_AUTHS, "0");
    uk_prop_store(k, UK_A17_PROP_PHONE_NEXT, "0");
    uk_prop_store(k, UK_A17_PROP_PHONE_TOTAL, "0");
}

static void uk_a17_stage_done(uk_kernel *k, uint32_t stage,
                              const char *name) {
    uk_a17_state.stage = stage;
    uk_prop_store(k, "sys.ukernel.a17_stage", name);
}
static int uk_a17_register_hal(uk_kernel *k, int hal_mode) {
    uint32_t i;
    int32_t h;
    uk_a17_state.hal_registered = 0;
    for (i = 0; i < UK_A17_NHAL; i++) {
        h = uk_a17_register_node(k, 1, uk_a17_hal_services[i]);
        if (h < 0) return (int)h;
        uk_a17_state.hal_registered++;
    }
    uk_hal_activate(k, hal_mode);   /* 状态激活/present 播种 */
    uk_prop_store(k, "init.svc.audioserver", "running");
    uk_prop_store(k, "init.svc.cameraserver", "running");
    return 0;
}

/* 启动 API37 环境 (第八阶段切片 B 接线): 属性种子/启动链 ->
 * servicemanager/hwservicemanager/vndservicemanager -> zygote ->
 * system_server 48 服务 (phase bootstrap->core->other, 阶段内表序)
 * -> HAL 子集 (scripted 时) -> boot_completed + 终端就绪。
 * opt-in 调用 (1069 UK_A17_BOOT 或宿主 --android17), 默认不自动
 * 跑: 既有门禁的 boot_stage 0 起点与 handle 分配不变。
 * 返回 0=本次完成 (含 absent->scripted HAL 升级), 1=已启动幂等
 * (不重注册/不重置计数; scripted->absent 降级亦为无操作 1,
 * 不杀已注册 HAL 冒充 absent), 负 errno=失败 (阶段停在最后完成
 * 处, boot_completed=0, 排除抢注/容量后重试可续)。
 * api!=37 或 hal_mode 非法显式 -EINVAL 不冒充。 */
static UK_A17_UNUSED int uk_a17_boot(uk_kernel *k, int hal_mode) {
    uint32_t i, phase;
    int e;
    int32_t h;
    if (k->prof && k->prof->api != UK_A17_API) return -UK_EINVAL;
    if (hal_mode != UK_A17_HAL_ABSENT && hal_mode != UK_A17_HAL_SCRIPTED &&
        hal_mode != UK_A17_HAL_PRESENT)
        return -UK_EINVAL;
    if (uk_a17_state.booted && uk_a17_state.owner == k) {
        if (hal_mode > uk_a17_state.hal_mode) {
            /* 升级: absent->scripted/present 补注册,
             * scripted->present 只播种保留状态; 失败可重试。 */
            if (uk_a17_state.hal_mode == UK_A17_HAL_ABSENT) {
                e = uk_a17_register_hal(k, hal_mode);
                if (e) return e;
            } else {
                uk_hal_activate(k, hal_mode);
            }
            uk_a17_state.hal_mode = hal_mode;
            return 0;
        }
        return 1;   /* 幂等/降级无操作, 不杀 HAL 冒充 absent */
    }
    memset(&uk_a17_state, 0, sizeof(uk_a17_state));
    uk_hal_reset(k);   /* HAL 状态随新 boot 清零 (重试亦然) */
    uk_a17_state.owner = k;
    uk_a17_state.wakefulness = 1;
    uk_a17_seed_props(k);
    uk_a17_stage_done(k, UK_A17_STAGE_PROPS, "props");
    for (i = 0; i < 3; i++) {
        e = uk_a17_ensure_ctxmgr(k, (uint8_t)i);
        if (e) return e;
    }
    uk_prop_store(k, "init.svc.servicemanager", "running");
    uk_prop_store(k, "init.svc.hwservicemanager", "running");
    uk_prop_store(k, "init.svc.vndservicemanager", "running");
    uk_a17_stage_done(k, UK_A17_STAGE_CTXMGR, "ctxmgr");
    h = uk_a17_register_node(k, 0, "zygote");
    if (h < 0) return (int)h;
    uk_prop_store(k, "init.svc.zygote", "running");
    uk_a17_stage_done(k, UK_A17_STAGE_ZYGOTE, "zygote");
    for (phase = 0; phase <= 2; phase++)
        for (i = 0; i < UK_A17_NSVC; i++) {
            if (uk_a17_services[i].phase != phase) continue;
            h = uk_a17_register_node(k, 0, uk_a17_services[i].name);
            if (h < 0) return (int)h;
            uk_a17_state.svc_registered++;
        }
    uk_prop_store(k, "init.svc.surfaceflinger", "running");
    uk_a17_stage_done(k, UK_A17_STAGE_SERVICES, "services");
    if (hal_mode != UK_A17_HAL_ABSENT) {
        e = uk_a17_register_hal(k, hal_mode);
        if (e) return e;
    }
    uk_a17_stage_done(k, UK_A17_STAGE_HAL, "hal");
    uk_prop_store(k, "dev.bootcomplete", "1");
    uk_prop_store(k, "sys.boot_completed", "1");
    uk_prop_store(k, "sys.ukernel.a17_terminal", "1");
    {   /* 第十一阶段 D: tier 汇总真属性 (guest 可查交叉核对) */
        char tb[16];
        snprintf(tb, sizeof(tb), "%u", uk_a17_tier_count(UK_A17_TIER_TRUE));
        uk_prop_store(k, "sys.ukernel.a17_true", tb);
        snprintf(tb, sizeof(tb), "%u", uk_a17_tier_count(UK_A17_TIER_MODEL));
        uk_prop_store(k, "sys.ukernel.a17_model", tb);
        snprintf(tb, sizeof(tb), "%u", uk_a17_tier_count(UK_A17_TIER_GAP));
        uk_prop_store(k, "sys.ukernel.a17_gap", tb);
        uk_prop_store(k, "sys.ukernel.a17_terminal_sessions", "0");
    }
    uk_a17_state.hal_mode = hal_mode;
    uk_a17_state.terminal_ready = 1;
    uk_a17_state.booted = 1;
    uk_a17_state.boot_count = 1;
    uk_a17_stage_done(k, UK_A17_STAGE_COMPLETE, "complete");
    return 0;
}
static UK_A17_UNUSED int uk_a17_booted(void) {
    return uk_a17_state.booted ? 1 : 0;
}
static UK_A17_UNUSED uint32_t uk_a17_stage(void) {
    return uk_a17_state.stage;
}

/* exec 重置钩子: 系统节点/计数/终端就绪态跨 app exec 保留
 * (uk_dev_exec_reset 跳过 owner_fd==UK_A17_OWNER_FD 节点并调用
 * 本函数); guest 自有节点仍按既有语义死亡。本钩子无动作不是
 * 遗漏: 状态全在 uk_a17_state 与内核节点表, 不随 exec 清理。 */
static UK_A17_UNUSED void uk_a17_on_exec_reset(uk_kernel *k) {
    uk_hal_on_exec_reset(k);   /* HAL 状态同跨 exec 保留 */
}

/* 第十五阶段 D 真源计数前置声明 (定义在真源辅助段) */
static uint32_t uk_a17_activity_count(uk_kernel *k);
static uint32_t uk_a17_alarm_count(uk_kernel *k);
static uint32_t uk_a17_reg_count(uk_kernel *k, uint8_t kind);
static int uk_a17_reg_kind(uint8_t kind);
/* 第十六阶段 B 真源计数前置声明 (定义在真源辅助段) */
static uint32_t uk_a17_appops_count(uk_kernel *k);
static uint32_t uk_a17_perm_count(uk_kernel *k);
static uint32_t uk_a17_queue_count(uk_kernel *k, uint8_t kind);

/* 状态快照供 1070 UK_A17_STATUS: cap>=48 回 12 x u32
 * {booted,nsvc,hal_mode,boot_count,total_calls,wakefulness,
 * started_activities,appops_checks,stage,terminal_ready,
 * svc_registered,hal_registered}; cap 32..47 回前 8 个 (第七阶段
 * 形, 向后兼容); cap<32 -ERANGE。第十一阶段 D: cap>=96 回
 * 24 x u32, 追加 {perm_checks,svc_errors,terminal_sessions,
 * tier_true,tier_model,tier_gap,last_error,last_error_svc,
 * last_error_code,gen_count,methods_services,version=16 (第十六阶段 B)}
 * (cap 48..95 仍回 48 旧形)。 */
static UK_A17_UNUSED int uk_a17_status(uk_kernel *k, uint32_t buf, uint32_t cap) {
    uint8_t v[96];
    uint32_t n;
    if (cap < 32) return -UK_ERANGE;
    n = cap >= sizeof(v) ? (uint32_t)sizeof(v) : cap >= 48 ? 48u : 32u;
    memset(v, 0, sizeof(v));
    if (uk_a17_state.owner && uk_a17_state.owner != k) {
        uk_put32(v, 4, UK_A17_NSVC);   /* 本实例未启动, 不借他实例状态 */
        uk_put32(v, 60, uk_a17_tier_count(UK_A17_TIER_TRUE));
        uk_put32(v, 64, uk_a17_tier_count(UK_A17_TIER_MODEL));
        uk_put32(v, 68, uk_a17_tier_count(UK_A17_TIER_GAP));
        uk_put32(v, 84, uk_a17_gen_count());
        uk_put32(v, 88, UK_A17_NSVC - uk_a17_gen_count());
        uk_put32(v, 92, 16u);
        return vm_write(k, buf, v, n) ? -UK_EFAULT : (int)n;
    }
    uk_put32(v, 0, uk_a17_state.booted ? 1u : 0u);
    uk_put32(v, 4, UK_A17_NSVC);
    uk_put32(v, 8, (uint32_t)uk_a17_state.hal_mode);
    uk_put32(v, 12, uk_a17_state.boot_count);
    uk_put32(v, 16, uk_a17_state.total_calls);
    uk_put32(v, 20, uk_a17_state.wakefulness);
    uk_put32(v, 24, uk_a17_activity_count(k));  /* 第十五阶段 D 真日志计数 */
    uk_put32(v, 28, uk_a17_appops_count(k));  /* 第十六阶段 B 真日志计数 */
    uk_put32(v, 32, uk_a17_state.stage);
    uk_put32(v, 36, uk_a17_state.terminal_ready);
    uk_put32(v, 40, uk_a17_state.svc_registered);
    uk_put32(v, 44, uk_a17_state.hal_registered);
    uk_put32(v, 48, uk_a17_state.perm_checks);
    uk_put32(v, 52, uk_a17_state.svc_errors);
    uk_put32(v, 56, uk_a17_state.terminal_sessions);
    uk_put32(v, 60, uk_a17_tier_count(UK_A17_TIER_TRUE));
    uk_put32(v, 64, uk_a17_tier_count(UK_A17_TIER_MODEL));
    uk_put32(v, 68, uk_a17_tier_count(UK_A17_TIER_GAP));
    uk_put32(v, 72, uk_a17_state.last_error);
    uk_put32(v, 76, uk_a17_state.last_error_svc);
    uk_put32(v, 80, uk_a17_state.last_error_code);
    uk_put32(v, 84, uk_a17_gen_count());
    uk_put32(v, 88, UK_A17_NSVC - uk_a17_gen_count());
    uk_put32(v, 92, 16u);
    return vm_write(k, buf, v, n) ? -UK_EFAULT : (int)n;
}

static uint32_t uk_a17_arg(const uint8_t *data, uint32_t dsz, uint32_t idx) {
    uint32_t v = 0;
    if (data && dsz >= (idx + 1) * 4) memcpy(&v, data + idx * 4, 4);
    return v;
}
static void uk_a17_reply(uk_kernel *k, uk_brw *w, uint32_t code,
                         const uint32_t *vals, uint32_t n) {
    uint8_t buf[64];
    uint32_t i;
    if (n > 16) n = 16;
    for (i = 0; i < n; i++) uk_put32(buf, i * 4, vals[i]);
    uk_br_txn(k, w, UK_BR_REPLY, NULL, buf, n * 4, code);
}
/* 内核表真计数 (diskstats/content 真源): 属性表/binder 节点表
 * 现用项与系统属主节点数, guest 可与 listServices 交叉核对。 */
static void uk_a17_kernel_counts(uk_kernel *k, uint32_t *props,
                                 uint32_t *bnodes, uint32_t *sysnodes) {
    int i;
    *props = *bnodes = *sysnodes = 0;
    for (i = 0; i < UK_NPROP; i++) if (k->props[i].used) (*props)++;
    for (i = 0; i < UK_NBNODE; i++) if (k->bnodes[i].used) {
        (*bnodes)++;
        if (k->bnodes[i].owner_fd == UK_A17_OWNER_FD) (*sysnodes)++;
    }
}
static int uk_a17_set_index(uint8_t kind) {
    switch (kind) {
    case UK_A17_K_CONTENT: return 0;
    case UK_A17_K_IDLE: return 1;
    case UK_A17_K_MEDIA: return 2;
    case UK_A17_K_MOUNT: return 3;
    case UK_A17_K_NETPOLICY: return 4;
    case UK_A17_K_PRINT: return 5;
    case UK_A17_K_SHORTCUT: return 6;
    case UK_A17_K_TELECOM: return 7;
    case UK_A17_K_PACKAGE: return 8;
    case UK_A17_K_ACCOUNT: return 9;
    case UK_A17_K_BACKUP: return 10;
    case UK_A17_K_LAUNCHER: return 11;
    case UK_A17_K_POLICY: return 12;
    case UK_A17_K_SENSOR: return 13;
    case UK_A17_K_BT: return 14;
    case UK_A17_K_FINGERPRINT: return 15;
    case UK_A17_K_NFC: return 16;
    case UK_A17_K_PHONE: return 17;
    case UK_A17_K_WIFI: return 18;
    case UK_A17_K_NOTIF: return 19;   /* 第十五阶段 D 桩回退槽 */
    case UK_A17_K_JOB: return 20;
    default: return -1;
    }
}

/* ---- 第十四阶段 A: MODEL 转 TRUE 真源辅助 ----
 * 真表守卫: 出厂 TU (ukernel.c) 在 include 前已定义
 * UK_NFILE/UK_NMOUNT/UK_NPROC 且 uk_kernel 含 files/mounts/procs
 * 表与 uk_file_new/uk_memfs_path 等辅助; 桩 TU 无此三宏, 回退
 * 旧模型登记 (tier TRUE 指称出厂二进制真路径)。 */
#if defined(UK_NFILE) && defined(UK_NMOUNT) && defined(UK_NPROC)
#define UK_A17_HAVE_TABLES 1
#else
#define UK_A17_HAVE_TABLES 0
#endif
#define UK_A17_CLIP_PATH "/data/system/ukernel-clipboard.txt"
#define UK_A17_DROP_PATH "/data/system/ukernel-dropbox.log"
#define UK_A17_PKG_PREFIX "/data/app/ukernel-pkg-"
/* 单值服务真属性名 (accessibility/uimode/wallpaper 唯一真源) */
static const char *uk_a17_scalar_prop(uint8_t kind) {
    return kind == UK_A17_K_ACCESS ? "sys.ukernel.accessibility_enabled"
         : kind == UK_A17_K_UIMODE ? "persist.sys.uimode"
                                   : "sys.ukernel.wallpaper_id";
}
/* 属性值十进制解析 (真源读回; 缺失/非数字如实 0) */
static uint32_t uk_a17_prop_u32(uk_kernel *k, const char *name) {
    uk_prop *pr = uk_prop_find(k, name);
    uint32_t v = 0;
    const char *p;
    if (!pr) return 0;
    for (p = pr->value; *p >= '0' && *p <= '9'; p++)
        v = v * 10u + (uint32_t)(*p - '0');
    return p == pr->value ? 0 : v;
}
#if UK_A17_HAVE_TABLES
/* memfs 真文件查找/创建 (guest 路径经 uk_memfs_path 同 openat
 * 映射, guest open/read/write/unlink 与服务面同源) */
static int32_t uk_a17_file(uk_kernel *k, const char *guest, int create) {
    char mpath[192];
    int32_t fi;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0 && create)
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest)
                                : k->curctx);
    return fi;
}
static void uk_a17_file_write(uk_kernel *k, int32_t fi,
                              const uint8_t *data, uint32_t dsz) {
    if (dsz > UK_FILESZ) dsz = UK_FILESZ;
    memcpy(k->files[fi].data, data, dsz);
    k->files[fi].len = dsz;
    uk_file_touch(k, fi, 6);
}
static uint32_t uk_a17_fnv(const uint8_t *data, uint32_t dsz) {
    uint32_t i, h = 2166136261u;
    for (i = 0; i < dsz; i++) { h ^= data[i]; h *= 16777619u; }
    return h;
}
static void uk_a17_pkg_path(uint32_t hash, char *buf, size_t cap) {
    snprintf(buf, cap, "%s%08x.apk", UK_A17_PKG_PREFIX, hash);
}
static uint32_t uk_a17_pkg_count(uk_kernel *k) {
    uint32_t i, n = 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            strstr(k->files[i].path, UK_A17_PKG_PREFIX))
            n++;
    return n;
}
static void uk_a17_vol_path(uint32_t id, char *buf, size_t cap) {
    snprintf(buf, cap, "/mnt/ukernel-vol-%u", id);
}
static void uk_a17_mount_counts(uk_kernel *k, uint32_t *total,
                                uint32_t *vols, uint32_t *tmpfs) {
    int i;
    *total = *vols = *tmpfs = 0;
    for (i = 0; i < UK_NMOUNT; i++) if (k->mounts[i].used) {
        (*total)++;
        if (!strncmp(k->mounts[i].guest, "/mnt/ukernel-vol-", 17))
            (*vols)++;
        if (k->mounts[i].is_tmpfs) (*tmpfs)++;
    }
}
static uint32_t uk_a17_dropbox_lines(uk_kernel *k, int32_t fi) {
    uint32_t i, n = 0;
    if (fi < 0) return 0;
    for (i = 0; i < k->files[fi].len; i++)
        if (k->files[fi].data[i] == '\n') n++;
    return n;
}
static void uk_a17_proc_counts(uk_kernel *k, uint32_t *procs,
                               uint32_t *uids) {
    int i, j;
    *procs = *uids = 0;
    for (i = 0; i < UK_NPROC; i++) if (k->procs[i].used) {
        int seen = 0;
        (*procs)++;
        for (j = 0; j < i; j++)
            if (k->procs[j].used && k->procs[j].uid == k->procs[i].uid)
                seen = 1;
        if (!seen) (*uids)++;
    }
}
#endif /* UK_A17_HAVE_TABLES */
/* search 真索引: binder 节点名 + 属性名 (+真表时 memfs 文件
 * 路径与挂载点) 子串命中计数; indexed=索引项总数。 */
static int uk_a17_substr_hit(const char *name, const uint8_t *q,
                             uint32_t qlen) {
    uint32_t nl = (uint32_t)strlen(name), i;
    if (!qlen || qlen > nl) return 0;
    for (i = 0; i + qlen <= nl; i++)
        if (!memcmp(name + i, q, qlen)) return 1;
    return 0;
}
static uint32_t uk_a17_search_hits(uk_kernel *k, const uint8_t *q,
                                   uint32_t qlen, uint32_t *indexed) {
    uint32_t hits = 0, idx = 0;
    int i;
    for (i = 0; i < UK_NBNODE; i++)
        if (k->bnodes[i].used && !k->bnodes[i].dead) {
            idx++;
            hits += (uint32_t)uk_a17_substr_hit(k->bnodes[i].name, q, qlen);
        }
    for (i = 0; i < UK_NPROP; i++)
        if (k->props[i].used) {
            idx++;
            hits += (uint32_t)uk_a17_substr_hit(k->props[i].name, q, qlen);
        }
#if UK_A17_HAVE_TABLES
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used) {
            idx++;
            hits += (uint32_t)uk_a17_substr_hit(k->files[i].path, q, qlen);
        }
    for (i = 0; i < UK_NMOUNT; i++)
        if (k->mounts[i].used) {
            idx++;
            hits += (uint32_t)uk_a17_substr_hit(k->mounts[i].guest, q, qlen);
        }
#endif
    if (indexed) *indexed = idx;
    return hits;
}

static uint32_t uk_a17_state0(uk_kernel *k, const uk_a17_service *s,
                              uint32_t idx) {
    int si = uk_a17_set_index(s->kind);
#if UK_A17_HAVE_TABLES
    /* 第十四阶段 A: INFO state0 亦读真源, 不读模型登记 */
    if (s->kind == UK_A17_K_PACKAGE) return uk_a17_pkg_count(k);
    if (s->kind == UK_A17_K_MOUNT) {
        uint32_t t, v, tf;
        uk_a17_mount_counts(k, &t, &v, &tf);
        return t;
    }
    if (s->kind == UK_A17_K_CLIPBOARD) {
        int32_t fi = uk_a17_file(k, UK_A17_CLIP_PATH, 0);
        return fi >= 0 ? k->files[fi].len : 0;
    }
    if (s->kind == UK_A17_K_DROPBOX)
        return uk_a17_dropbox_lines(k, uk_a17_file(k, UK_A17_DROP_PATH, 0));
#endif
    if (s->kind == UK_A17_K_ACCESS || s->kind == UK_A17_K_UIMODE ||
        s->kind == UK_A17_K_WALLPAPER)
        return uk_a17_prop_u32(k, uk_a17_scalar_prop(s->kind));
    if (uk_a17_reg_kind(s->kind))   /* 第十五阶段 D 真文件计数 */
        return uk_a17_reg_count(k, s->kind);
    if (si >= 0) return uk_a17_state.nset[si];
    switch (s->kind) {
    case UK_A17_K_POWER: return uk_a17_state.wakefulness;
    case UK_A17_K_ALARM: return uk_a17_alarm_count(k);
    case UK_A17_K_NOTIF: return uk_a17_reg_count(k, s->kind);
    case UK_A17_K_JOB: return uk_a17_reg_count(k, s->kind);
    case UK_A17_K_DISPLAY: return k->disp_present ? 1u : 0u;
    case UK_A17_K_ACTIVITY: return uk_a17_activity_count(k);
    case UK_A17_K_APPOPS: return uk_a17_appops_count(k);
    case UK_A17_K_CLIPBOARD: return uk_a17_state.clipboard_len;
    case UK_A17_K_BATTERY: return k->periph_present ? 1u : 0u;
    case UK_A17_K_AUDIO: return k->periph_audio_devs;
    case UK_A17_K_CAMERA: return k->periph_cameras;
    case UK_A17_K_PROVIDERS: return k->periph_providers;
    case UK_A17_K_INPUT: return 1;
    case UK_A17_K_USAGE: return uk_a17_state.total_calls;
    case UK_A17_K_SEARCH: case UK_A17_K_DROPBOX:
        return uk_a17_state.svc_val[idx];  /* dropbox 桩 TU 回退计数 */
    case UK_A17_K_VIBRATOR: return uk_a17_queue_count(k, s->kind);
    case UK_A17_K_PERMISSION: return uk_a17_perm_count(k);
    case UK_A17_K_STATUSBAR: return uk_a17_state.terminal_sessions;
    default: return 0;
    }
}
/* 名称载荷 FNV-1a 哈希 (注册表只存哈希不存原文, 与 clipboard/
 * dropbox 同口径); 空载荷由调用方 EINVAL, 本函数不判。 */
static uint32_t uk_a17_hash(const uint8_t *data, uint32_t dsz) {
    uint32_t i, h = 2166136261u;
    for (i = 0; i < dsz; i++) { h ^= data[i]; h *= 16777619u; }
    return h;
}
static UK_A17_UNUSED int uk_a17_id_set_contains(const uint32_t *ids, uint32_t n,
                                  uint32_t id) {
    uint32_t i;
    for (i = 0; i < n; i++) if (ids[i] == id) return 1;
    return 0;
}
static int uk_a17_id_set_add(uint32_t *ids, uint32_t *n, uint32_t cap,
                             uint32_t id) {
    uint32_t i;
    for (i = 0; i < *n; i++) if (ids[i] == id) return 0;   /* 幂等 */
    if (*n >= cap) return -1;
    ids[(*n)++] = id;
    return 0;
}
static int uk_a17_id_set_remove(uint32_t *ids, uint32_t *n, uint32_t id) {
    uint32_t i;
    for (i = 0; i < *n; i++) if (ids[i] == id) {
        ids[i] = ids[--(*n)];
        return 1;
    }
    return 0;
}


/* ---- 第十五阶段 D: MODEL 转 TRUE 注册表真文件辅助 ----
 * 每登记项一 memfs 真文件 <prefix><key 8hex>.txt (account/
 * launcher 内容为原文名, 其余内容为 id/trigger 十进制文本);
 * guest unlink/自建同名文件后服务计数/查询随之变 (同 package
 * 口径)。桩 TU 无真表时回退 sets[] 模型登记。 */
static const char *uk_a17_reg_prefix(uint8_t kind) {
    switch (kind) {
    case UK_A17_K_NOTIF: return "/data/system/ukernel-notification-";
    case UK_A17_K_JOB: return "/data/system/ukernel-job-";
    case UK_A17_K_POLICY: return "/data/system/ukernel-admin-";
    case UK_A17_K_CONTENT: return "/data/system/ukernel-observer-";
    case UK_A17_K_MEDIA: return "/data/system/ukernel-media-session-";
    case UK_A17_K_NETPOLICY: return "/data/system/ukernel-netpolicy-";
    case UK_A17_K_SHORTCUT: return "/data/system/ukernel-shortcut-";
    case UK_A17_K_BACKUP: return "/data/backup/ukernel-backup-";
    case UK_A17_K_ACCOUNT: return "/data/system/ukernel-account-";
    case UK_A17_K_LAUNCHER: return "/data/system/ukernel-launcher-";
    case UK_A17_K_ALARM: return "/data/system/ukernel-alarm-";
    /* 第十六阶段 B: 剩余 12 服务注册表真文件前缀 */
    case UK_A17_K_SENSOR: return "/data/system/ukernel-sensor-sub-";
    case UK_A17_K_IDLE: return "/data/system/ukernel-deviceidle-";
    case UK_A17_K_PRINT: return "/data/system/ukernel-print-job-";
    case UK_A17_K_TELECOM: return "/data/system/ukernel-telecom-call-";
    case UK_A17_K_BT: return "/data/system/ukernel-bluetooth-bond-";
    case UK_A17_K_WIFI: return "/data/system/ukernel-wifi-net-";
    case UK_A17_K_FINGERPRINT: return "/data/system/ukernel-fingerprint-";
    case UK_A17_K_NFC: return "/data/system/ukernel-nfc-tag-";
    case UK_A17_K_PHONE: return "/data/system/ukernel-phone-call-";
    default: return NULL;
    }
}
static int uk_a17_reg_kind(uint8_t kind) {
    return kind != UK_A17_K_ALARM && uk_a17_reg_prefix(kind) != NULL;
}
#if UK_A17_HAVE_TABLES
static void uk_a17_reg_path(uint8_t kind, uint32_t key, char *buf,
                            size_t cap) {
    snprintf(buf, cap, "%s%08x.txt", uk_a17_reg_prefix(kind), key);
}
static uint32_t uk_a17_prefix_count(uk_kernel *k, const char *prefix) {
    uint32_t i, n = 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix)) n++;
    return n;
}
#endif
static uint32_t uk_a17_reg_count(uk_kernel *k, uint8_t kind) {
#if UK_A17_HAVE_TABLES
    if (uk_a17_reg_prefix(kind))
        return uk_a17_prefix_count(k, uk_a17_reg_prefix(kind));
#else
    (void)k;
#endif
    {
        int si = uk_a17_set_index(kind);
        return si >= 0 ? uk_a17_state.nset[si] : 0;
    }
}
static int uk_a17_reg_contains(uk_kernel *k, uint8_t kind, uint32_t key) {
#if UK_A17_HAVE_TABLES
    char path[96];
    uk_a17_reg_path(kind, key, path, sizeof(path));
    return uk_a17_file(k, path, 0) >= 0;
#else
    int si = uk_a17_set_index(kind);
    (void)k;
    return si >= 0 && uk_a17_id_set_contains(uk_a17_state.sets[si],
                                             uk_a17_state.nset[si], key);
#endif
}
/* 登记一项: 0=成 (幂等, 已有不覆盖内容), -1=满额 ENOSPC。
 * payload 非空写原文 (account/launcher 名), 空写 key 十进制。 */
static int uk_a17_reg_add(uk_kernel *k, uint8_t kind, uint32_t key,
                          const uint8_t *payload, uint32_t dsz,
                          uint32_t cap) {
#if UK_A17_HAVE_TABLES
    char path[96], text[16];
    int32_t fi;
    uk_a17_reg_path(kind, key, path, sizeof(path));
    if (uk_a17_file(k, path, 0) >= 0) return 0;      /* 幂等 */
    if (uk_a17_reg_count(k, kind) >= cap) return -1;
    fi = uk_a17_file(k, path, 1);
    if (fi < 0) return -1;                           /* 文件表满 */
    if (payload && dsz) uk_a17_file_write(k, fi, payload, dsz);
    else {
        snprintf(text, sizeof(text), "%u", key);
        uk_a17_file_write(k, fi, (const uint8_t *)text,
                          (uint32_t)strlen(text));
    }
    return 0;
#else
    int si = uk_a17_set_index(kind);
    (void)k; (void)payload; (void)dsz;
    if (si < 0) return -1;
    return uk_a17_id_set_add(uk_a17_state.sets[si],
                             &uk_a17_state.nset[si], cap, key);
#endif
}
static int uk_a17_reg_remove(uk_kernel *k, uint8_t kind, uint32_t key) {
#if UK_A17_HAVE_TABLES
    char path[96];
    int32_t fi;
    uk_a17_reg_path(kind, key, path, sizeof(path));
    fi = uk_a17_file(k, path, 0);
    if (fi < 0) return 0;
    k->files[fi].used = 0;
    return 1;
#else
    int si = uk_a17_set_index(kind);
    (void)k;
    return si >= 0 ? uk_a17_id_set_remove(uk_a17_state.sets[si],
                                          &uk_a17_state.nset[si], key)
                   : 0;
#endif
}
/* activity 真日志: START 追加一行, 计数=行数 (guest 可读/截断) */
#define UK_A17_ACTIVITY_PATH "/data/system/ukernel-activity.log"
static uint32_t uk_a17_activity_count(uk_kernel *k) {
#if UK_A17_HAVE_TABLES
    int32_t fi = uk_a17_file(k, UK_A17_ACTIVITY_PATH, 0);
    uint32_t i, n = 0;
    if (fi < 0) return 0;
    for (i = 0; i < k->files[fi].len; i++)
        if (k->files[fi].data[i] == '\n') n++;
    return n;
#else
    (void)k;
    return uk_a17_state.started_activities;
#endif
}
static int uk_a17_activity_start(uk_kernel *k) {
#if UK_A17_HAVE_TABLES
    int32_t fi = uk_a17_file(k, UK_A17_ACTIVITY_PATH, 1);
    if (fi < 0 || k->files[fi].len + 2 > UK_FILESZ) return -1;
    memcpy(k->files[fi].data + k->files[fi].len, "1\n", 2);
    k->files[fi].len += 2;
    uk_file_touch(k, fi, 6);
    uk_a17_state.started_activities = uk_a17_activity_count(k);
    return 0;
#else
    (void)k;
    uk_a17_state.started_activities++;
    return 0;
#endif
}
/* alarm 真文件: 内容 trigger 十进制; SET 覆盖同 id, NEXT 解析
 * 全部真文件取最小 trigger (guest 改文件内容随之变)。 */
static uint32_t uk_a17_alarm_count(uk_kernel *k) {
#if UK_A17_HAVE_TABLES
    return uk_a17_reg_count(k, UK_A17_K_ALARM);
#else
    uint32_t i, n = 0;
    (void)k;
    for (i = 0; i < 8; i++) if (uk_a17_state.alarms[i].used) n++;
    return n;
#endif
}
static int uk_a17_alarm_set(uk_kernel *k, uint32_t id, uint32_t trig) {
#if UK_A17_HAVE_TABLES
    char path[96], text[16];
    int32_t fi;
    uk_a17_reg_path(UK_A17_K_ALARM, id, path, sizeof(path));
    fi = uk_a17_file(k, path, 0);
    if (fi < 0) {
        if (uk_a17_alarm_count(k) >= 8) return -1;   /* 上限仍 8 */
        fi = uk_a17_file(k, path, 1);
        if (fi < 0) return -1;
    }
    snprintf(text, sizeof(text), "%u", trig);
    uk_a17_file_write(k, fi, (const uint8_t *)text,
                      (uint32_t)strlen(text));
    return 0;
#else
    uint32_t i, slot = 8;
    (void)k;
    for (i = 0; i < 8; i++) {
        if (uk_a17_state.alarms[i].used &&
            uk_a17_state.alarms[i].id == id) slot = i;
        else if (!uk_a17_state.alarms[i].used && slot == 8) slot = i;
    }
    if (slot == 8) return -1;
    uk_a17_state.alarms[slot].id = id;
    uk_a17_state.alarms[slot].trigger = trig;
    uk_a17_state.alarms[slot].used = 1;
    return 0;
#endif
}
static uint32_t uk_a17_alarm_next(uk_kernel *k) {
    uint32_t best = 0xffffffffu;
#if UK_A17_HAVE_TABLES
    uint32_t i, j;
    for (i = 0; i < UK_NFILE; i++) {
        uint32_t v = 0;
        int any = 0;
        if (!k->files[i].used ||
            !strstr(k->files[i].path,
                    uk_a17_reg_prefix(UK_A17_K_ALARM)))
            continue;
        for (j = 0; j < k->files[i].len &&
                    k->files[i].data[j] >= '0' &&
                    k->files[i].data[j] <= '9'; j++) {
            v = v * 10u + (uint32_t)(k->files[i].data[j] - '0');
            any = 1;
        }
        if (any && v < best) best = v;
    }
#else
    uint32_t i;
    (void)k;
    for (i = 0; i < 8; i++)
        if (uk_a17_state.alarms[i].used &&
            uk_a17_state.alarms[i].trigger < best)
            best = uk_a17_state.alarms[i].trigger;
#endif
    return best;
}
static int uk_a17_alarm_cancel(uk_kernel *k, uint32_t id) {
#if UK_A17_HAVE_TABLES
    return uk_a17_reg_remove(k, UK_A17_K_ALARM, id);
#else
    uint32_t i, removed = 0;
    (void)k;
    for (i = 0; i < 8; i++)
        if (uk_a17_state.alarms[i].used &&
            uk_a17_state.alarms[i].id == id) {
            uk_a17_state.alarms[i].used = 0; removed = 1;
        }
    return (int)removed;
#endif
}

/* 第十三阶段 A GAP5 槽序与模型状态清理: 切回 absent (mode=0)
 * 清空该服务注册表/队列/状态机, 恢复旧 absent 语义。 */
static int uk_a17_gap_slot(uint8_t kind) {
    switch (kind) {
    case UK_A17_K_BT: return 0;
    case UK_A17_K_FINGERPRINT: return 1;
    case UK_A17_K_NFC: return 2;
    case UK_A17_K_PHONE: return 3;
    case UK_A17_K_WIFI: return 4;
    default: return -1;
    }
}

/* ---- 第十六阶段 B: MODEL 转 TRUE 队列/日志/标量真源辅助 ----
 * appops/permission 只放行登记落追加日志真文件逐行计数 (guest
 * 可读/追加/截断交叉核对); nfc 事件/vibrator 振动队列为序号
 * 真文件 (内容十进制, guest unlink/自建随之变); GAP5 mode 与
 * bt_scan/fp_auths/phone 计数以真 property 为唯一真源。桩 TU
 * 无真表时日志/队列回退旧模型登记, 标量仍走真 property。 */
#define UK_A17_APPOPS_PATH "/data/system/ukernel-appops.log"
#define UK_A17_PERM_PATH "/data/system/ukernel-permission.log"
static uint32_t uk_a17_check_count(uk_kernel *k, uint8_t kind,
                                   uint32_t idx) {
#if UK_A17_HAVE_TABLES
    int32_t fi;
    uint32_t i, n = 0;
    (void)idx;
    fi = uk_a17_file(k, kind == UK_A17_K_APPOPS ? UK_A17_APPOPS_PATH
                                                : UK_A17_PERM_PATH, 0);
    if (fi < 0) return 0;
    for (i = 0; i < k->files[fi].len; i++)
        if (k->files[fi].data[i] == '\n') n++;
    return n;
#else
    (void)k;
    return kind == UK_A17_K_APPOPS ? uk_a17_state.appops_checks
                                   : uk_a17_state.svc_val[idx];
#endif
}
static uint32_t uk_a17_appops_count(uk_kernel *k) {
    return uk_a17_check_count(k, UK_A17_K_APPOPS, 0);
}
static uint32_t uk_a17_perm_count(uk_kernel *k) {
    int i = uk_a17_service_index("permission");
    return uk_a17_check_count(k, UK_A17_K_PERMISSION,
                              i < 0 ? 0u : (uint32_t)i);
}
/* 登记一次只放行检查: 0=成, -1=日志/文件表满 ENOSPC (不假登记) */
static int uk_a17_check_append(uk_kernel *k, uint8_t kind, uint32_t idx) {
#if UK_A17_HAVE_TABLES
    int32_t fi = uk_a17_file(k, kind == UK_A17_K_APPOPS
        ? UK_A17_APPOPS_PATH : UK_A17_PERM_PATH, 1);
    if (fi < 0 || k->files[fi].len + 2 > UK_FILESZ) return -1;
    memcpy(k->files[fi].data + k->files[fi].len, "1\n", 2);
    k->files[fi].len += 2;
    uk_file_touch(k, fi, 6);
    if (kind == UK_A17_K_APPOPS)
        uk_a17_state.appops_checks = uk_a17_appops_count(k);
    else
        uk_a17_state.svc_val[idx] = uk_a17_perm_count(k);
    return 0;
#else
    (void)k;
    if (kind == UK_A17_K_APPOPS) uk_a17_state.appops_checks++;
    else uk_a17_state.svc_val[idx]++;
    return 0;
#endif
}
static UK_A17_UNUSED const char *uk_a17_queue_prefix(uint8_t kind) {
    return kind == UK_A17_K_NFC ? "/data/system/ukernel-nfc-event-"
                                : "/data/system/ukernel-vibrator-";
}
#if UK_A17_HAVE_TABLES
/* 序号文件键解析: 前缀后十六进制 (服务写 %08x; guest 自建同形
 * 文件同口径, 无十六进制位者键记 0 仍计入队列计数) */
static uint32_t uk_a17_prefix_key(const char *path, const char *prefix) {
    const char *p = strstr(path, prefix);
    uint32_t v = 0;
    if (!p) return 0;
    for (p += strlen(prefix); ; p++) {
        uint32_t d;
        if (*p >= '0' && *p <= '9') d = (uint32_t)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (uint32_t)(*p - 'a') + 10u;
        else if (*p >= 'A' && *p <= 'F') d = (uint32_t)(*p - 'A') + 10u;
        else break;
        v = v * 16u + d;
    }
    return v;
}
static uint32_t uk_a17_file_u32(uk_kernel *k, uint32_t fi) {
    uint32_t j, v = 0;
    for (j = 0; j < k->files[fi].len &&
                k->files[fi].data[j] >= '0' &&
                k->files[fi].data[j] <= '9'; j++)
        v = v * 10u + (uint32_t)(k->files[fi].data[j] - '0');
    return v;
}
#endif
static uint32_t uk_a17_queue_count(uk_kernel *k, uint8_t kind) {
#if UK_A17_HAVE_TABLES
    return uk_a17_prefix_count(k, uk_a17_queue_prefix(kind));
#else
    (void)k;
    return kind == UK_A17_K_NFC ? uk_a17_state.nfc_qlen
                                : uk_a17_state.nvib;
#endif
}
static uint32_t uk_a17_queue_sum(uk_kernel *k, uint8_t kind) {
#if UK_A17_HAVE_TABLES
    const char *prefix = uk_a17_queue_prefix(kind);
    uint32_t i, sum = 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix))
            sum += uk_a17_file_u32(k, i);
    return sum;
#else
    uint32_t i, sum = 0;
    (void)k;
    if (kind != UK_A17_K_NFC) return uk_a17_state.vib_total_ms;
    for (i = 0; i < uk_a17_state.nfc_qlen; i++)
        sum += uk_a17_state.nfc_queue[i];
    return sum;
#endif
}
/* 入队一项: 序号=max 键+1 (guest 删中间项不复用序号, FIFO 序
 * 不乱); 0=成, -1=满额/文件表满 ENOSPC */
static int uk_a17_queue_push(uk_kernel *k, uint8_t kind, uint32_t value,
                             uint32_t cap) {
#if UK_A17_HAVE_TABLES
    const char *prefix = uk_a17_queue_prefix(kind);
    char path[96], text[16];
    uint32_t i, key = 0;
    int32_t fi;
    if (uk_a17_queue_count(k, kind) >= cap) return -1;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix)) {
            uint32_t key_i = uk_a17_prefix_key(k->files[i].path, prefix);
            if (key_i >= key) key = key_i + 1u;
        }
    snprintf(path, sizeof(path), "%s%08x.txt", prefix, key);
    fi = uk_a17_file(k, path, 1);
    if (fi < 0) return -1;
    snprintf(text, sizeof(text), "%u", value);
    uk_a17_file_write(k, fi, (const uint8_t *)text,
                      (uint32_t)strlen(text));
    return 0;
#else
    (void)k;
    if (kind == UK_A17_K_NFC) {
        if (uk_a17_state.nfc_qlen >= cap) return -1;
        uk_a17_state.nfc_queue[uk_a17_state.nfc_qlen++] = value;
    } else {
        if (uk_a17_state.nvib >= cap) return -1;
        uk_a17_state.vib_ms[uk_a17_state.nvib++] = value;
        uk_a17_state.vib_total_ms += value;
    }
    return 0;
#endif
}
/* 出队最小序号项 (FIFO): 1=取到 *value, 0=空队列 */
static int uk_a17_queue_pop(uk_kernel *k, uint8_t kind, uint32_t *value) {
#if UK_A17_HAVE_TABLES
    const char *prefix = uk_a17_queue_prefix(kind);
    uint32_t i, best_key = 0xffffffffu;
    int32_t best = -1;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix)) {
            uint32_t key_i = uk_a17_prefix_key(k->files[i].path, prefix);
            if (best < 0 || key_i < best_key) {
                best = (int32_t)i; best_key = key_i;
            }
        }
    if (best < 0) return 0;
    *value = uk_a17_file_u32(k, (uint32_t)best);
    k->files[best].used = 0;
    return 1;
#else
    uint32_t i;
    (void)k;
    if (kind == UK_A17_K_NFC) {
        if (!uk_a17_state.nfc_qlen) return 0;
        *value = uk_a17_state.nfc_queue[0];
        for (i = 1; i < uk_a17_state.nfc_qlen; i++)
            uk_a17_state.nfc_queue[i - 1] = uk_a17_state.nfc_queue[i];
        uk_a17_state.nfc_qlen--;
    } else {
        if (!uk_a17_state.nvib) return 0;
        *value = uk_a17_state.vib_ms[0];
        uk_a17_state.vib_total_ms -= *value;
        for (i = 1; i < uk_a17_state.nvib; i++)
            uk_a17_state.vib_ms[i - 1] = uk_a17_state.vib_ms[i];
        uk_a17_state.nvib--;
    }
    return 1;
#endif
}
static uint32_t uk_a17_queue_clear(uk_kernel *k, uint8_t kind) {
#if UK_A17_HAVE_TABLES
    const char *prefix = uk_a17_queue_prefix(kind);
    uint32_t i, n = 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix)) {
            k->files[i].used = 0; n++;
        }
    return n;
#else
    uint32_t n;
    (void)k;
    if (kind == UK_A17_K_NFC) {
        n = uk_a17_state.nfc_qlen; uk_a17_state.nfc_qlen = 0;
    } else {
        n = uk_a17_state.nvib;
        uk_a17_state.nvib = 0; uk_a17_state.vib_total_ms = 0;
    }
    return n;
#endif
}
/* 清空注册表真文件 (CLEAR/切回 absent): 回清除项数 */
static uint32_t uk_a17_reg_clear(uk_kernel *k, uint8_t kind) {
#if UK_A17_HAVE_TABLES
    const char *prefix = uk_a17_reg_prefix(kind);
    uint32_t i, n = 0;
    if (!prefix) return 0;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && strstr(k->files[i].path, prefix)) {
            k->files[i].used = 0; n++;
        }
    return n;
#else
    int si = uk_a17_set_index(kind);
    uint32_t n;
    (void)k;
    if (si < 0) return 0;
    n = uk_a17_state.nset[si];
    uk_a17_state.nset[si] = 0;
    return n;
#endif
}
/* 标量真 property 读/写 (唯一真源; 写失败回 -1 供 ENOSPC 登记) */
static uint32_t uk_a17_scalar16_get(uk_kernel *k, const char *prop) {
    return uk_a17_prop_u32(k, prop);
}
static int uk_a17_scalar16_set(uk_kernel *k, const char *prop,
                               uint32_t v) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%u", v);
    return uk_prop_store(k, prop, buf) < 0 ? -1 : 0;
}
static uint32_t uk_a17_gap_mode(uk_kernel *k, uint8_t kind) {
    int slot = uk_a17_gap_slot(kind);
    uint32_t v = uk_a17_scalar16_get(k, uk_a17_gap_mode_prop(kind))
                 ? 1u : 0u;
    if (slot >= 0) uk_a17_state.gap_mode[slot] = v;   /* 镜像, 非真源 */
    return v;
}
static int uk_a17_gap_mode_set(uk_kernel *k, uint8_t kind, uint32_t v) {
    int slot = uk_a17_gap_slot(kind);
    if (uk_a17_scalar16_set(k, uk_a17_gap_mode_prop(kind), v)) return -1;
    if (slot >= 0) uk_a17_state.gap_mode[slot] = v;
    return 0;
}

/* 切回 absent 清空: 注册表/队列真文件删除 + 标量真属性归零
 * (第十六阶段 B; 旧 absent 语义不变) */
static void uk_a17_gap_clear(uk_kernel *k, uint8_t kind) {
    uk_a17_reg_clear(k, kind);
    switch (kind) {
    case UK_A17_K_BT:
        uk_a17_state.bt_scan = 0;
        uk_a17_scalar16_set(k, UK_A17_PROP_BT_SCAN, 0);
        break;
    case UK_A17_K_FINGERPRINT:
        uk_a17_state.fp_auths = 0;
        uk_a17_scalar16_set(k, UK_A17_PROP_FP_AUTHS, 0);
        break;
    case UK_A17_K_NFC: uk_a17_queue_clear(k, kind); break;
    case UK_A17_K_PHONE:
        uk_a17_state.phone_next_id = 0; uk_a17_state.phone_total = 0;
        uk_a17_scalar16_set(k, UK_A17_PROP_PHONE_NEXT, 0);
        uk_a17_scalar16_set(k, UK_A17_PROP_PHONE_TOTAL, 0);
        break;
    default: break;
    }
}

/* 服务分派: uk_bc_transaction 在 ping/iface 之后、入队之前调用。
 * 返回 1=已处理 (同步已排 BR_REPLY/FAILED; oneway 已排 COMPLETE
 * 且状态已生效), 0=非系统节点, 调用方走既有队列投递。
 * HAL 节点 (hwbinder 域) 转 uk_hal_try_dispatch 真方法分派
 * (第九阶段切片 B: INFO/GET_STATE/订阅回调/服务专属方法)。 */
static UK_A17_UNUSED int uk_a17_try_dispatch(uk_kernel *k, uint32_t fd, uint8_t dom,
                               uk_bnode *nd, uint32_t code, uint32_t flags,
                               const uint8_t *data, uint32_t dsz,
                               uk_brw *w) {
    int idx;
    const uk_a17_service *s;
    uint32_t vals[8];
    uint32_t n = 0;
    int failed = 0;
    uint32_t err = UK_EOPNOTSUPP;   /* FAILED 登记 errno 形 */
    (void)fd;
    if (!uk_a17_state.booted || uk_a17_state.owner != k || !nd ||
        nd->owner_fd != UK_A17_OWNER_FD)
        return 0;
    if (dom == 1) {                     /* HAL 节点: 真方法分派 */
        uk_a17_state.total_calls++;
        if (uk_hal_try_dispatch(k, fd, nd, code, flags, data, dsz, w,
                                uk_a17_state.total_calls))
            return 1;
        uk_a17_state.total_calls--;     /* 非 HAL 节点不计数 */
        return 0;
    }
    if (dom != 0) return 0;
    idx = uk_a17_service_index(nd->name);
    if (idx < 0) return 0;              /* zygote 等非服务节点走队列 */
    s = &uk_a17_services[idx];
    uk_a17_state.total_calls++;
    uk_a17_state.calls[idx]++;
    if (code >= 2) uk_a17_state.perm_checks++;  /* 只放行登记, 不拒绝 */
    if (code == UK_A17_TXN_INFO) {
        vals[0] = UK_A17_API; vals[1] = (uint32_t)idx;
        vals[2] = s->phase; vals[3] = s->kind;
        vals[4] = uk_a17_state.calls[idx];
        vals[5] = uk_a17_state0(k, s, (uint32_t)idx);
        vals[6] = s->tier;                     /* 第十一阶段 D */
        vals[7] = uk_a17_methods_mask(s->kind);
        n = 8;
        goto out;
    }
    if (code == UK_A17_TXN_TIER) {
        if (dsz) { failed = 1; err = UK_EINVAL; }
        else {
            vals[0] = s->tier; vals[1] = uk_a17_methods_mask(s->kind);
            vals[2] = uk_a17_state.perm_checks; vals[3] = 1; /* allow-only */
            n = 4;
        }
        goto out;
    }
    if (code == UK_A17_TXN_LASTERR) {
        if (dsz) { failed = 1; err = UK_EINVAL; }
        else {
            vals[0] = uk_a17_state.last_error;
            vals[1] = uk_a17_state.last_error_svc;
            vals[2] = uk_a17_state.last_error_code;
            vals[3] = uk_a17_state.svc_errors; n = 4;
        }
        goto out;
    }
    if (code == 7 && uk_a17_gap_slot(s->kind) >= 0) {
        /* SET_MODEL_MODE{0|1}: absent<->模型画像可切换 (第十三阶段 A);
         * 切回 absent 清空模型状态; present/enabled 不因此变真。 */
        uint32_t v = uk_a17_arg(data, dsz, 0);
        if (dsz < 4 || v > 1) { failed = 1; err = UK_EINVAL; }
        else {
            if (!v) uk_a17_gap_clear(k, s->kind);
            /* 第十六阶段 B: mode 落真 property (唯一真源) */
            if (uk_a17_gap_mode_set(k, s->kind, v)) {
                failed = 1; err = UK_ENOSPC;
            } else {
                vals[0] = v; vals[1] = 0;   /* mode, present 如实 0 */
                n = 2;
            }
        }
        goto out;
    }
    switch (s->kind) {
    case UK_A17_K_ACTIVITY:             /* 第十五阶段 D TRUE: 启动
                                         * 日志真文件逐行计数 */
        if (code == 2) {                /* START 追加真日志行 */
            if (uk_a17_activity_start(k)) {
                failed = 1; err = UK_ENOSPC;
            } else {
                vals[0] = 0;
                vals[1] = uk_a17_activity_count(k); n = 2;
            }
        } else if (code == 3) {
            vals[0] = uk_a17_activity_count(k); n = 1;
        } else failed = 1;
        break;
    case UK_A17_K_PACKAGE: {            /* 第十四阶段 A TRUE: 包注册表
                                         * 落 memfs 真文件 (见文件头);
                                         * 桩 TU 回退哈希注册表 */
        int si = uk_a17_set_index(s->kind);
        (void)si;  /* 真表路径不用模型注册表槽 */
        if (code == 2) {                /* IS_INSTALLED(name) */
            if (!dsz) { failed = 1; err = UK_EINVAL; }
            else {
#if UK_A17_HAVE_TABLES
                char path[64];
                uk_a17_pkg_path(uk_a17_hash(data, dsz), path, sizeof(path));
                vals[0] = uk_a17_file(k, path, 0) >= 0 ? 1u : 0u;
#else
                vals[0] = (uint32_t)uk_a17_id_set_contains(
                    uk_a17_state.sets[si], uk_a17_state.nset[si],
                    uk_a17_hash(data, dsz));
#endif
                n = 1;
            }
        } else if (code == 3) {
#if UK_A17_HAVE_TABLES
            vals[0] = uk_a17_pkg_count(k);
#else
            vals[0] = uk_a17_state.nset[si];
#endif
            n = 1;
        } else if (code == 4 || code == 5) {  /* REGISTER/UNREGISTER(name) */
            uint32_t h;
            if (!dsz) { failed = 1; err = UK_EINVAL; break; }
            h = uk_a17_hash(data, dsz);
#if UK_A17_HAVE_TABLES
            {
                char path[64];
                int32_t fi;
                uk_a17_pkg_path(h, path, sizeof(path));
                fi = uk_a17_file(k, path, 0);
                if (code == 4) {
                    if (fi < 0) {
                        if (uk_a17_pkg_count(k) >= 16) {
                            failed = 1; err = UK_ENOSPC; break;
                        }
                        fi = uk_a17_file(k, path, 1);
                        if (fi < 0) { failed = 1; err = UK_ENOSPC; break; }
                        uk_a17_file_write(k, fi, data, dsz);
                    }
                    vals[0] = uk_a17_pkg_count(k); vals[1] = h; n = 2;
                } else {
                    vals[0] = fi >= 0 ? 1u : 0u;
                    if (fi >= 0) k->files[fi].used = 0;
                    vals[1] = uk_a17_pkg_count(k); n = 2;
                }
            }
#else
            if (code == 4) {
                if (uk_a17_id_set_add(uk_a17_state.sets[si],
                        &uk_a17_state.nset[si], 16, h)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_state.nset[si]; vals[1] = h; n = 2; }
            } else {
                vals[0] = (uint32_t)uk_a17_id_set_remove(
                    uk_a17_state.sets[si], &uk_a17_state.nset[si], h);
                vals[1] = uk_a17_state.nset[si]; n = 2;
            }
#endif
        } else failed = 1;
        break;
    }
    case UK_A17_K_WINDOW:
        if (code == 2) {                /* dpi 为模型值, absent 时 0 */
            vals[0] = k->disp_present ? 1u : 0u;
            vals[1] = k->disp_present ? 420u : 0u; n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_POWER:
        if (code == 2) {
            vals[0] = k->periph_present ? 1u : 0u;
            vals[1] = k->periph_present
                ? (uint32_t)k->periph_batt : 0x80000000u;
            vals[2] = (uint32_t)k->periph_thermal_mc;
            vals[3] = (uint32_t)k->periph_thermal_status;
            vals[4] = uk_a17_state.wakefulness; n = 5;
        } else if (code == 3) {
            uint32_t wf = uk_a17_arg(data, dsz, 0);
            if (dsz < 4 || wf > 2) { failed = 1; err = UK_EINVAL; }
            else {
                uk_a17_state.wakefulness = wf;
                vals[0] = wf; n = 1;
            }
        } else failed = 1;
        break;
    case UK_A17_K_ALARM:                /* 第十五阶段 D TRUE: 每闹钟
                                         * 一真文件, 内容 trigger */
        if (code == 2) {                /* SET{id,trigger} */
            uint32_t id, trig;
            if (dsz < 8) { failed = 1; err = UK_EINVAL; break; }
            id = uk_a17_arg(data, dsz, 0);
            trig = uk_a17_arg(data, dsz, 1);
            if (uk_a17_alarm_set(k, id, trig)) {
                failed = 1; err = UK_ENOSPC;  /* 满 8: 不挤旧闹钟 */
            } else {
                vals[0] = uk_a17_alarm_count(k); n = 1;
            }
        } else if (code == 3) {         /* NEXT {count,min_trigger} */
            vals[0] = uk_a17_alarm_count(k);
            vals[1] = uk_a17_alarm_next(k); n = 2;
        } else if (code == 4) {         /* CANCEL{id} -> {removed,count} */
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; break; }
            vals[0] = (uint32_t)uk_a17_alarm_cancel(k, id);
            vals[1] = uk_a17_alarm_count(k); n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_NOTIF: {                 /* 第十五阶段 D TRUE: 每 id
                                         * 一真文件注册表 */
        if (code == 2 || code == 3) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 2) {
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_JOB: {                 /* 第十五阶段 D TRUE: 每 id
                                         * 一真文件注册表 */
        if (code == 2 || code == 3) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 2) {
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_INPUT:
        if (code == 2) {
            vals[0] = 1;
            vals[1] = k->input_grabbed ? 1u : 0u; n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_DISPLAY:
        if (code == 2) {
            vals[0] = k->disp_present ? 1u : 0u;
            vals[1] = k->disp_w; vals[2] = k->disp_h;
            vals[3] = k->disp_hz; vals[4] = k->disp_frame; n = 5;
        } else failed = 1;
        break;
    case UK_A17_K_PROVIDERS:
        if (code == 2) { vals[0] = k->periph_providers; n = 1; }
        else failed = 1;
        break;
    case UK_A17_K_SENSOR: {             /* 第十六阶段 B TRUE: 无传感器
                                         * 硬件 present/count 如实 0;
                                         * 订阅每 id 一真文件 */
        if (code == 2) {
            vals[0] = 0; vals[1] = 0;
            vals[2] = uk_a17_reg_count(k, s->kind); n = 3;
        } else if (code == 3 || code == 4) {  /* SUBSCRIBE/UNSUBSCRIBE{id} */
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_APPOPS:               /* 第十六阶段 B TRUE: 只放行
                                         * 登记落追加日志真文件逐行
                                         * 计数 (仍永不拒绝) */
        if (code == 3) {                /* GET_CHECKS 只放行登记 */
            vals[0] = uk_a17_appops_count(k);
            vals[1] = uk_a17_state.perm_checks; vals[2] = 1; n = 3;
        } else if (code == 2) {         /* CHECK_OP: 只放行口径 */
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (uk_a17_check_append(k, s->kind, (uint32_t)idx)) {
                failed = 1; err = UK_ENOSPC;    /* 日志满不假登记 */
            } else {
                vals[0] = 0;            /* MODE_ALLOWED (模型值) */
                vals[1] = uk_a17_appops_count(k); n = 2;
            }
        } else failed = 1;
        break;
    case UK_A17_K_BATTERY:
        if (code == 2) {
            vals[0] = k->periph_present ? 1u : 0u;
            vals[1] = k->periph_present
                ? (uint32_t)k->periph_batt : 0x80000000u;
            n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_AUDIO:
        if (code == 2) { vals[0] = k->periph_audio_devs; n = 1; }
        else failed = 1;
        break;
    case UK_A17_K_CAMERA:
        if (code == 2) { vals[0] = k->periph_cameras; n = 1; }
        else failed = 1;
        break;
    case UK_A17_K_CLIPBOARD:            /* 第十四阶段 A TRUE: 原文落
                                         * memfs 真文件, guest 可读写 */
        if (code == 2) {                /* SET_TEXT(payload) */
            if (!dsz) { failed = 1; err = UK_EINVAL; break; }
#if UK_A17_HAVE_TABLES
            {
                int32_t fi = uk_a17_file(k, UK_A17_CLIP_PATH, 1);
                if (fi < 0) { failed = 1; err = UK_ENOSPC; break; }
                uk_a17_file_write(k, fi, data, dsz);
                uk_a17_state.clipboard_len = k->files[fi].len;
                uk_a17_state.clipboard_hash =
                    uk_a17_fnv(k->files[fi].data, k->files[fi].len);
                vals[0] = k->files[fi].len; n = 1;
            }
#else
            {
                uint32_t i, h = 2166136261u;
                for (i = 0; i < dsz; i++) { h ^= data[i]; h *= 16777619u; }
                uk_a17_state.clipboard_len = dsz;
                uk_a17_state.clipboard_hash = h;
                vals[0] = dsz; n = 1;
            }
#endif
        } else if (code == 3) {         /* GET_LEN {len,hash} 真文件读回 */
#if UK_A17_HAVE_TABLES
            int32_t fi = uk_a17_file(k, UK_A17_CLIP_PATH, 0);
            vals[0] = fi >= 0 ? k->files[fi].len : 0;
            vals[1] = fi >= 0 && k->files[fi].len
                ? uk_a17_fnv(k->files[fi].data, k->files[fi].len) : 0;
#else
            vals[0] = uk_a17_state.clipboard_len;
            vals[1] = uk_a17_state.clipboard_hash;
#endif
            n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_USER:                 /* 第十四阶段 A TRUE: 真进程表
                                         * uid/gid/cur_pid/进程数 */
        if (code == 2) {                /* GET_CURRENT {0,uid,gid,pid,procs} */
            vals[0] = 0; vals[1] = k->uid;
#if UK_A17_HAVE_TABLES
            {
                uint32_t procs, uids;
                uk_a17_proc_counts(k, &procs, &uids);
                vals[2] = k->gid; vals[3] = k->cur_pid;
                vals[4] = procs; n = 5;
            }
#else
            vals[2] = 0; vals[3] = k->pid; vals[4] = 1; n = 5;
#endif
        } else if (code == 3) {         /* GET_COUNT {distinct_uids,procs} */
#if UK_A17_HAVE_TABLES
            uint32_t procs, uids;
            uk_a17_proc_counts(k, &procs, &uids);
            vals[0] = uids ? uids : 1; vals[1] = procs; n = 2;
#else
            vals[0] = 1; vals[1] = 1; n = 2;
#endif
        } else failed = 1;
        break;
    case UK_A17_K_PERMISSION:           /* 第十六阶段 B TRUE: 只放行
                                         * 登记落追加日志真文件逐行
                                         * 计数 (仍永不拒绝) */
        if (code == 2) {                /* 未知不假授予; 登记计数 */
            if (uk_a17_check_append(k, s->kind, (uint32_t)idx)) {
                failed = 1; err = UK_ENOSPC;    /* 日志满不假登记 */
            } else {
                vals[0] = 0xffffffffu; vals[1] = uk_a17_perm_count(k);
                n = 2;
            }
        } else if (code == 3) {         /* GET_CHECKS 只放行登记 */
            vals[0] = uk_a17_perm_count(k);
            vals[1] = uk_a17_state.perm_checks; vals[2] = 1; n = 3;
        } else failed = 1;
        break;
    case UK_A17_K_USB:
        if (code == 2) {
            uk_prop *pr = uk_prop_find(k, "sys.usb.config");
            vals[0] = (pr && !strcmp(pr->value, "none")) ? 1u : 0u;
            n = 1;
        } else failed = 1;
        break;
    case UK_A17_K_ABSENT_HAS:
        if (code == 2) { vals[0] = 0; n = 1; }
        else failed = 1;
        break;
    case UK_A17_K_COUNT0:
        if (code == 2) { vals[0] = 0; n = 1; }
        else failed = 1;
        break;
    /* ---- 第十一阶段 D: 原 GEN 22 服务真路径 ---- */
    case UK_A17_K_USAGE:                /* 真计数: 本服务面全部事务 */
        if (code == 2) {
            if (dsz) { failed = 1; err = UK_EINVAL; }
            else {
                vals[0] = uk_a17_state.total_calls;
                vals[1] = uk_a17_activity_count(k);
                vals[2] = uk_a17_appops_count(k);
                vals[3] = uk_a17_state.perm_checks; n = 4;
            }
        } else if (code == 3) {         /* CALLS{svc_idx} */
            uint32_t q = uk_a17_arg(data, dsz, 0);
            if (dsz < 4 || q >= UK_A17_NSVC) {
                failed = 1; err = UK_EINVAL;
            } else { vals[0] = uk_a17_state.calls[q]; vals[1] = q; n = 2; }
        } else failed = 1;
        break;
    case UK_A17_K_POLICY: {             /* 第十五阶段 D TRUE: 管理员
                                         * 每 id 一真文件 (空表
                                         * IS_ADMIN 如实否) */
        if (code == 2) {
            vals[0] = uk_a17_reg_count(k, s->kind);
            vals[1] = uk_a17_state.svc_val[idx]; n = 2;
        } else if (code >= 3 && code <= 5) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {       /* IS_ADMIN{id} */
                uk_a17_state.svc_val[idx]++;
                vals[0] = (uint32_t)uk_a17_reg_contains(k, s->kind, id);
                vals[1] = uk_a17_state.svc_val[idx]; n = 2;
            } else if (code == 4) {     /* ADD_ADMIN{id} */
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {                    /* REMOVE_ADMIN{id} */
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_ACCESS:
    case UK_A17_K_UIMODE:
    case UK_A17_K_WALLPAPER: {          /* 第十四阶段 A TRUE: 真 property
                                         * 存储为唯一真源 (GET 解析属性,
                                         * guest SET_PROP 可改; SET 只写
                                         * 属性, 属性满不改状态) */
        const char *pn = uk_a17_scalar_prop(s->kind);
        uint32_t vmax = s->kind == UK_A17_K_ACCESS ? 1u
                      : s->kind == UK_A17_K_UIMODE ? 2u : 0xffffffffu;
        if (code == 2) { vals[0] = uk_a17_prop_u32(k, pn); n = 1; }
        else if (code == 3) {
            uint32_t v = uk_a17_arg(data, dsz, 0);
            char buf[16];
            if (dsz < 4 || v > vmax) { failed = 1; err = UK_EINVAL; }
            else {
                snprintf(buf, sizeof(buf), "%u", v);
                if (uk_prop_store(k, pn, buf) < 0) {
                    failed = 1; err = UK_ENOSPC;
                } else {
                    uk_a17_state.svc_val[idx] = v;  /* 镜像, 非真源 */
                    vals[0] = v; n = 1;
                }
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_BT:
    case UK_A17_K_WIFI: {   /* 第十六阶段 B TRUE: 无射频硬件
                             * present/enabled 如实 0; 配对/已存
                             * 网络每名一真文件 (内容原文名),
                             * mode/bt_scan 真 property 真源 */
        uint32_t mode = uk_a17_gap_mode(k, s->kind);
        uint32_t cnt = uk_a17_reg_count(k, s->kind);
        uint32_t getc = s->kind == UK_A17_K_BT ? 2u : 3u;
        if (s->kind == UK_A17_K_WIFI && code == 2) {
            vals[0] = cnt; vals[1] = mode; n = 2;
        } else if (code == getc) {
            vals[0] = 0; vals[1] = 0;   /* present/enabled */
            if (s->kind == UK_A17_K_WIFI) {
                vals[2] = 0; vals[3] = cnt;
                vals[4] = mode; n = 5;
            } else {
                vals[2] = cnt; vals[3] = mode;
                vals[4] = uk_a17_scalar16_get(k, UK_A17_PROP_BT_SCAN)
                          ? 1u : 0u;
                n = 5;
            }
        } else if (code == getc + 1) {  /* SET_ENABLED{0|1}: 模型模式
                                         * 亦不冒充射频, 启用恒失败 */
            uint32_t v = uk_a17_arg(data, dsz, 0);
            if (dsz < 4 || v > 1) { failed = 1; err = UK_EINVAL; }
            else if (v) failed = 1;     /* err=EOPNOTSUPP absent */
            else { vals[0] = 0; n = 1; }
        } else if (code == 4 || code == 5 || code == 6) {
            /* bt 4=BOND 5=UNBOND(name) 6=SCAN{0|1};
             * wifi 5=ADD_NET 6=REMOVE_NET(name) (code4 已为 SET_EN) */
            int is_add = (s->kind == UK_A17_K_BT && code == 4) ||
                         (s->kind == UK_A17_K_WIFI && code == 5);
            int is_scan = (s->kind == UK_A17_K_BT && code == 6);
            if (!mode) failed = 1;      /* absent 语义: EOPNOTSUPP */
            else if (is_scan) {
                uint32_t v = uk_a17_arg(data, dsz, 0);
                if (dsz < 4 || v > 1) { failed = 1; err = UK_EINVAL; }
                else if (uk_a17_scalar16_set(k, UK_A17_PROP_BT_SCAN, v)) {
                    failed = 1; err = UK_ENOSPC;
                } else {
                    uk_a17_state.bt_scan = v;   /* 镜像, 非真源 */
                    vals[0] = v; vals[1] = cnt; n = 2;
                }
            } else if (!dsz) { failed = 1; err = UK_EINVAL; }
            else if (is_add) {
                if (uk_a17_reg_add(k, s->kind, uk_a17_hash(data, dsz),
                                   data, dsz, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(
                    k, s->kind, uk_a17_hash(data, dsz));
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_FINGERPRINT: {  /* 第十六阶段 B TRUE: 无生物识别
                                   * 硬件 present 如实 0; 登记每 id
                                   * 一真文件, auths 真 property */
        uint32_t mode = uk_a17_gap_mode(k, s->kind);
        if (code == 2) {                /* HAS{0,enrolled,mode,auths} */
            vals[0] = 0; vals[1] = uk_a17_reg_count(k, s->kind);
            vals[2] = mode;
            vals[3] = uk_a17_scalar16_get(k, UK_A17_PROP_FP_AUTHS);
            n = 4;
        } else if (code >= 3 && code <= 6) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (!mode) failed = 1;      /* absent 语义: EOPNOTSUPP */
            else if (code == 6) {       /* CLEAR 登记真文件 */
                vals[0] = uk_a17_reg_clear(k, s->kind);
                vals[1] = 0; n = 2;
            } else if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {       /* ENROLL{id} */
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else if (code == 4) {     /* REMOVE{id} */
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            } else {                    /* AUTH{id}: 登记文件匹配
                                         * (模型值), 非真生物识别 */
                uint32_t auths =
                    uk_a17_scalar16_get(k, UK_A17_PROP_FP_AUTHS) + 1u;
                if (uk_a17_scalar16_set(k, UK_A17_PROP_FP_AUTHS, auths)) {
                    failed = 1; err = UK_ENOSPC;
                } else {
                    uk_a17_state.fp_auths = auths;  /* 镜像, 非真源 */
                    vals[0] = (uint32_t)uk_a17_reg_contains(k, s->kind, id);
                    vals[1] = auths; n = 2;
                }
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_NFC: {        /* 第十六阶段 B TRUE: 无 NFC 硬件
                                 * present 如实 0; 标签每 id 一真
                                 * 文件 + 事件序号文件 FIFO 队列 */
        uint32_t mode = uk_a17_gap_mode(k, s->kind);
        if (code == 2) {                /* HAS{0,tags,mode,qlen} */
            vals[0] = 0; vals[1] = uk_a17_reg_count(k, s->kind);
            vals[2] = mode;
            vals[3] = uk_a17_queue_count(k, s->kind); n = 4;
        } else if (code >= 3 && code <= 6) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (!mode) failed = 1;      /* absent 语义: EOPNOTSUPP */
            else if (code == 6) {       /* POLL 事件真文件队列 */
                uint32_t ev = 0;
                if (!uk_a17_queue_pop(k, s->kind, &ev)) {
                    vals[0] = 0; vals[1] = 0; vals[2] = 0; n = 3;
                } else {
                    vals[0] = 1; vals[1] = ev;
                    vals[2] = uk_a17_queue_count(k, s->kind); n = 3;
                }
            } else if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {       /* ADD_TAG{id} */
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else if (code == 4) {     /* REMOVE_TAG{id} */
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            } else if (uk_a17_queue_push(k, s->kind, id, 16)) {
                failed = 1; err = UK_ENOSPC;    /* INJECT 队列满 */
            } else {                    /* INJECT{id} 标签事件入队 */
                vals[0] = uk_a17_queue_count(k, s->kind); n = 1;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_MOUNT: {              /* 第十四阶段 A TRUE: k->mounts
                                         * 真挂载表 (guest mount/umount2
                                         * 与 /proc/mounts 同源);
                                         * 桩 TU 回退 id 注册表 */
        int si = uk_a17_set_index(s->kind);
        (void)si;  /* 真表路径不用模型注册表槽 */
        if (code == 2) {                /* GET {total,vols,tmpfs} */
#if UK_A17_HAVE_TABLES
            uk_a17_mount_counts(k, &vals[0], &vals[1], &vals[2]);
            n = 3;
#else
            vals[0] = uk_a17_state.nset[si]; vals[1] = vals[0];
            vals[2] = vals[0]; n = 3;
#endif
        } else if (code == 3 || code == 4) {  /* REGISTER/UNREGISTER{id} */
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
#if UK_A17_HAVE_TABLES
            else {
                char path[64];
                int i, slot = -1;
                uint32_t total, vols, tmpfs;
                uk_a17_vol_path(id, path, sizeof(path));
                for (i = 0; i < UK_NMOUNT; i++)
                    if (k->mounts[i].used &&
                        !strcmp(k->mounts[i].guest, path))
                        slot = i;
                if (code == 3) {
                    if (slot < 0) {
                        for (i = 0; i < UK_NMOUNT; i++)
                            if (!k->mounts[i].used) { slot = i; break; }
                        if (slot < 0) { failed = 1; err = UK_ENOSPC; }
                        else {
                            memset(&k->mounts[slot], 0,
                                   sizeof(k->mounts[slot]));
                            k->mounts[slot].used = 1;
                            k->mounts[slot].seq =
                                ++k->mount_gen_ctr; /* guest18 */
                            k->mounts[slot].is_tmpfs = 1;
                            snprintf(k->mounts[slot].guest,
                                     sizeof(k->mounts[slot].guest),
                                     "%s", path);
                            /* linux_kernel phase35: 创建时
                             * abs 快照 (chroot 内注册卷 abs
                             * 身份非视图形, 空回落致根外
                             * NO_XDEV 误认/漏认)。 */
                            uk_abs_from_view(
                                k, path,
                                k->mounts[slot].guest_abs,
                                sizeof(k->mounts[slot].guest_abs));
                            snprintf(k->mounts[slot].fstype,
                                     sizeof(k->mounts[slot].fstype),
                                     "tmpfs");
                            ++k->mount_gen_ctr; /* VENV phase12 创建发布 */
                        }
                    }
                    if (!failed) {
                        uk_a17_mount_counts(k, &total, &vols, &tmpfs);
                        vals[0] = total; n = 1;
                    }
                } else {
                    vals[0] = slot >= 0 ? 1u : 0u;
                    if (slot >= 0) { k->mounts[slot].used = 0;
                        ++k->mount_gen_ctr; } /* VENV phase12 卷摘除失效 */
                    uk_a17_mount_counts(k, &total, &vols, &tmpfs);
                    vals[1] = total; n = 2;
                }
            }
#else
            else if (code == 3) {
                if (uk_a17_id_set_add(uk_a17_state.sets[si],
                        &uk_a17_state.nset[si], 16, id)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_state.nset[si]; n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_id_set_remove(
                    uk_a17_state.sets[si], &uk_a17_state.nset[si], id);
                vals[1] = uk_a17_state.nset[si]; n = 2;
            }
#endif
        } else failed = 1;
        break;
    }
    case UK_A17_K_CONTENT:
    case UK_A17_K_IDLE:
    case UK_A17_K_MEDIA:
    case UK_A17_K_NETPOLICY:
    case UK_A17_K_PRINT:
    case UK_A17_K_SHORTCUT:
    case UK_A17_K_TELECOM: {            /* id 注册表 (满额 ENOSPC);
                                         * 第十五阶段 D content/media/
                                         * netpolicy/shortcut + 第十六
                                         * 阶段 B idle/print/telecom
                                         * 全转真文件 (present 如实 0) */
        int si = uk_a17_set_index(s->kind);
        int reg = uk_a17_reg_kind(s->kind);  /* 第十六阶段 B: idle/
                                         * print/telecom 亦真文件 */
        uint32_t cnt = reg ? uk_a17_reg_count(k, s->kind)
                           : uk_a17_state.nset[si];
        if (code == 2) {
            if (s->kind == UK_A17_K_CONTENT) {
                uint32_t pr, bn, sn;
                uk_a17_kernel_counts(k, &pr, &bn, &sn);
                vals[0] = cnt;
                vals[1] = bn; vals[2] = sn; n = 3;
            } else if (s->kind == UK_A17_K_IDLE) {
                vals[0] = cnt;
                vals[1] = uk_a17_state.wakefulness == 0 ? 1u : 0u; n = 2;
            } else if (s->kind == UK_A17_K_PRINT ||
                       s->kind == UK_A17_K_TELECOM) {
                vals[0] = 0;            /* present=0 如实 */
                vals[1] = cnt; n = 2;
            } else { vals[0] = cnt; n = 1; }
        } else if (code == 3 || code == 4) {
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {
                int rc = reg ? uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)
                             : uk_a17_id_set_add(uk_a17_state.sets[si],
                                   &uk_a17_state.nset[si], 16, id);
                if (rc) { failed = 1; err = UK_ENOSPC; }
                else {
                    vals[0] = reg ? uk_a17_reg_count(k, s->kind)
                                  : uk_a17_state.nset[si];
                    n = 1;
                }
            } else {
                vals[0] = (uint32_t)(reg
                    ? uk_a17_reg_remove(k, s->kind, id)
                    : uk_a17_id_set_remove(uk_a17_state.sets[si],
                                           &uk_a17_state.nset[si], id));
                vals[1] = reg ? uk_a17_reg_count(k, s->kind)
                              : uk_a17_state.nset[si];
                n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_DISK:                 /* 内核表真计数 (非磁盘 IO) */
        if (code == 2) {
            uint32_t pr, bn, sn;
            uk_a17_kernel_counts(k, &pr, &bn, &sn);
            vals[0] = pr; vals[1] = bn; vals[2] = sn;
            vals[3] = uk_a17_state.total_calls; n = 4;
        } else failed = 1;
        break;
    case UK_A17_K_DROPBOX:              /* 第十四阶段 A TRUE: 追加行落
                                         * memfs 真日志文件, guest 可读/
                                         * 追加; 桩 TU 回退计数+哈希 */
        if (code == 2) {                /* ADD(payload) -> {count,hash} */
            if (!dsz) { failed = 1; err = UK_EINVAL; break; }
#if UK_A17_HAVE_TABLES
            {
                int32_t fi = uk_a17_file(k, UK_A17_DROP_PATH, 1);
                if (fi < 0) { failed = 1; err = UK_ENOSPC; break; }
                if (k->files[fi].len + dsz + 1 > UK_FILESZ) {
                    failed = 1; err = UK_ENOSPC; break;
                }
                memcpy(k->files[fi].data + k->files[fi].len, data, dsz);
                k->files[fi].data[k->files[fi].len + dsz] = '\n';
                k->files[fi].len += dsz + 1;
                uk_file_touch(k, fi, 6);
                uk_a17_state.svc_val[idx] = uk_a17_dropbox_lines(k, fi);
                uk_a17_state.dropbox_hash =
                    uk_a17_fnv(k->files[fi].data, k->files[fi].len);
                vals[0] = uk_a17_state.svc_val[idx];
                vals[1] = uk_a17_state.dropbox_hash; n = 2;
            }
#else
            {
                uint32_t i, h = 2166136261u;
                for (i = 0; i < dsz; i++) { h ^= data[i]; h *= 16777619u; }
                uk_a17_state.svc_val[idx]++;
                uk_a17_state.dropbox_hash = h;
                vals[0] = uk_a17_state.svc_val[idx]; vals[1] = h; n = 2;
            }
#endif
        } else if (code == 3) {         /* GET {count,hash} 真文件读回 */
#if UK_A17_HAVE_TABLES
            int32_t fi = uk_a17_file(k, UK_A17_DROP_PATH, 0);
            vals[0] = uk_a17_dropbox_lines(k, fi);
            vals[1] = fi >= 0 && k->files[fi].len
                ? uk_a17_fnv(k->files[fi].data, k->files[fi].len) : 0;
#else
            vals[0] = uk_a17_state.svc_val[idx];
            vals[1] = uk_a17_state.dropbox_hash;
#endif
            n = 2;
        } else if (code == 4) {         /* CLEAR 截断真文件 */
#if UK_A17_HAVE_TABLES
            int32_t fi = uk_a17_file(k, UK_A17_DROP_PATH, 0);
            if (fi >= 0) { k->files[fi].len = 0; uk_file_touch(k, fi, 6); }
#endif
            uk_a17_state.svc_val[idx] = 0; uk_a17_state.dropbox_hash = 0;
            vals[0] = 0; n = 1;
        } else failed = 1;
        break;
    case UK_A17_K_LAUNCHER: {           /* 第十五阶段 D TRUE: 启动项
                                         * 每名一真文件 (内容原文名;
                                         * QUERY 只查已登记者) */
        if (code == 2) {
            vals[0] = uk_a17_reg_count(k, s->kind);
            vals[1] = uk_a17_state.svc_val[idx]; n = 2;
        } else if (code >= 3 && code <= 5) {
            uint32_t h;
            if (!dsz) { failed = 1; err = UK_EINVAL; break; }
            h = uk_a17_hash(data, dsz);
            if (code == 3) {            /* QUERY(name) */
                uk_a17_state.svc_val[idx]++;
                vals[0] = (uint32_t)uk_a17_reg_contains(k, s->kind, h);
                vals[1] = uk_a17_state.svc_val[idx]; n = 2;
            } else if (code == 4) {     /* REGISTER(name) */
                if (uk_a17_reg_add(k, s->kind, h, data, dsz, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {                    /* UNREGISTER(name) */
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, h);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_SEARCH: {             /* 第十四阶段 A TRUE: 查询真索引
                                         * (binder 节点/属性/文件/挂载点
                                         * 子串命中, 无命中如实 0) */
        if (code == 2) {                /* QUERY(q) -> {hits,queries,indexed} */
            if (!dsz) { failed = 1; err = UK_EINVAL; }
            else {
                uint32_t indexed = 0;
                uk_a17_state.svc_val[idx]++;
                uk_a17_state.search_last_hits =
                    uk_a17_search_hits(k, data, dsz, &indexed);
                vals[0] = uk_a17_state.search_last_hits;
                vals[1] = uk_a17_state.svc_val[idx];
                vals[2] = indexed; n = 3;
            }
        } else if (code == 3) {         /* GET {queries,last_hits,indexed} */
            uint32_t indexed = 0;
            uk_a17_search_hits(k, (const uint8_t *)"", 0, &indexed);
            vals[0] = uk_a17_state.svc_val[idx];
            vals[1] = uk_a17_state.search_last_hits;
            vals[2] = indexed; n = 3;
        } else failed = 1;
        break;
    }
    case UK_A17_K_ACCOUNT: {            /* 第十五阶段 D TRUE: 账号
                                         * 每名一真文件 (内容原文名,
                                         * 非真账号体系) */
        if (code == 2) { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
        else if (code == 3 || code == 4) {  /* ADD/REMOVE(name) */
            uint32_t h;
            if (!dsz) { failed = 1; err = UK_EINVAL; break; }
            h = uk_a17_hash(data, dsz);
            if (code == 3) {
                if (uk_a17_reg_add(k, s->kind, h, data, dsz, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, h);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_BACKUP: {             /* 第十五阶段 D TRUE: 备份
                                         * 任务每 id 一真文件登记
                                         * (不做真备份 IO) */
        if (code == 2) { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
        else if (code == 3 || code == 4) {  /* SCHEDULE/CANCEL{id} */
            uint32_t id = uk_a17_arg(data, dsz, 0);
            if (dsz < 4) { failed = 1; err = UK_EINVAL; }
            else if (code == 3) {
                if (uk_a17_reg_add(k, s->kind, id, NULL, 0, 16)) {
                    failed = 1; err = UK_ENOSPC;
                } else { vals[0] = uk_a17_reg_count(k, s->kind); n = 1; }
            } else {
                vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_VIBRATOR:             /* 第十六阶段 B TRUE: 无振动
                                         * 硬件 present=0 如实; 振动
                                         * 队列序号真文件, total 为
                                         * 文件内容求和 */
        if (code == 2) {
            vals[0] = 0; vals[1] = uk_a17_queue_count(k, s->kind);
            vals[2] = uk_a17_queue_sum(k, s->kind); n = 3;
        } else if (code == 3) {         /* VIBRATE{ms 1..10000} */
            uint32_t ms = uk_a17_arg(data, dsz, 0);
            if (dsz < 4 || ms == 0 || ms > 10000) {
                failed = 1; err = UK_EINVAL;
            } else if (uk_a17_queue_push(k, s->kind, ms, 16)) {
                failed = 1; err = UK_ENOSPC;
            } else {
                vals[0] = uk_a17_queue_count(k, s->kind);
                vals[1] = uk_a17_queue_sum(k, s->kind); n = 2;
            }
        } else if (code == 4) {         /* CANCEL: 清队列真文件 */
            vals[0] = uk_a17_queue_clear(k, s->kind);
            vals[1] = 0; n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_NETMGMT:              /* 真属性 + 脚本 provider 态 */
        if (code == 2) {
            uk_prop *pr = uk_prop_find(k, "sys.usb.config");
            vals[0] = (pr && !strcmp(pr->value, "none")) ? 1u : 0u;
            vals[1] = k->periph_providers; n = 2;
        } else failed = 1;
        break;
    case UK_A17_K_PHONE: {      /* 第十六阶段 B TRUE: 无电话硬件
                                 * present/state 如实 0; 每呼叫一
                                 * 真文件 (内容号码原文), next_id/
                                 * total 真 property (非真通话) */
        uint32_t mode = uk_a17_gap_mode(k, s->kind);
        uint32_t queued = uk_a17_reg_count(k, s->kind);
        uint32_t total = uk_a17_scalar16_get(k, UK_A17_PROP_PHONE_TOTAL);
        uint32_t next = uk_a17_scalar16_get(k, UK_A17_PROP_PHONE_NEXT);
        if (code == 2) {
            vals[0] = 0; vals[1] = 0; vals[2] = queued;
            vals[3] = mode; vals[4] = total; n = 5;
        } else if (code == 5) {         /* GET_QUEUE 只读 */
            vals[0] = queued; vals[1] = total;
            vals[2] = next; vals[3] = mode; n = 4;
        } else if (code == 3 || code == 4 || code == 6) {
            if (!mode) failed = 1;      /* CALL absent: EOPNOTSUPP */
            else if (code == 6) {       /* CLEAR 呼叫真文件 (total/
                                         * next 保留, 旧语义) */
                vals[0] = uk_a17_reg_clear(k, s->kind);
                vals[1] = 0; n = 2;
            } else if (code == 3) {     /* CALL(number payload) 入队 */
                uint32_t id = next + 1u;
                if (!dsz) { failed = 1; err = UK_EINVAL; }
                else if (queued >= 16) {
                    failed = 1; err = UK_ENOSPC;    /* 满额不耗 id */
                } else if (uk_a17_reg_add(k, s->kind, id, data, dsz,
                                          16)) {
                    failed = 1; err = UK_ENOSPC;    /* 文件表满不耗 id */
                } else if (uk_a17_scalar16_set(k, UK_A17_PROP_PHONE_NEXT,
                                               id) ||
                           uk_a17_scalar16_set(k, UK_A17_PROP_PHONE_TOTAL,
                                               total + 1u)) {
                    uk_a17_reg_remove(k, s->kind, id);  /* 回滚不假登记 */
                    failed = 1; err = UK_ENOSPC;
                } else {
                    uk_a17_state.phone_next_id = id;    /* 镜像 */
                    uk_a17_state.phone_total = total + 1u;
                    vals[0] = id;
                    vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
                }
            } else {                    /* END{id} */
                uint32_t id = uk_a17_arg(data, dsz, 0);
                if (dsz < 4) { failed = 1; err = UK_EINVAL; }
                else {
                    vals[0] = (uint32_t)uk_a17_reg_remove(k, s->kind, id);
                    vals[1] = uk_a17_reg_count(k, s->kind); n = 2;
                }
            }
        } else failed = 1;
        break;
    }
    case UK_A17_K_STATUSBAR:            /* boot/终端联动真源 */
        if (code == 2) {
            uk_prop *pr = uk_prop_find(k, "sys.boot_completed");
            vals[0] = (pr && !strcmp(pr->value, "1")) ? 1u : 0u;
            vals[1] = uk_a17_state.terminal_ready;
            vals[2] = uk_a17_state.terminal_sessions;
            vals[3] = uk_a17_state.stage;
            vals[4] = uk_a17_state.total_calls; n = 5;
        } else if (code == 3) {
            vals[0] = uk_a17_state.svc_errors;
            vals[1] = uk_a17_state.perm_checks; n = 2;
        } else failed = 1;
        break;
    default:                            /* GEN: 仅 INFO, 其余显式失败 */
        failed = 1;
        break;
    }
out:
    if (failed) {                       /* 错误登记 (oneway 亦记) */
        uk_a17_state.svc_errors++;
        uk_a17_state.last_error = err;
        uk_a17_state.last_error_svc = (uint32_t)idx;
        uk_a17_state.last_error_code = code;
    }
    if (flags & UK_TF_ONE_WAY) {
        /* oneway: 状态已生效, 只回 COMPLETE 不回 REPLY (真 binder 形) */
        uk_br_cmd(k, w, UK_BR_TXN_COMPLETE);
    } else if (failed) {
        uk_br_cmd(k, w, UK_BR_FAILED_REPLY);
    } else {
        uk_a17_reply(k, w, code, vals, n);
    }
    return 1;
}

#endif /* UK_ANDROID17_INC */
