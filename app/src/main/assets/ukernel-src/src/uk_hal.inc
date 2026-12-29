/* uk_hal.inc — 第九阶段切片 B HAL 真方法 + 第十阶段切片 C
 * present 深化 + 第十一阶段切片 B HAL 模型值推进 (PROFILE2 与
 * profiles.json api37 更深对账/MODEL_INFO 模型值机读标注/九服务
 * 新真方法/事件时序/三态差分扩大; 全部模型值, 非真机枚举)
 * + 第十二阶段切片 D HAL 推进 (九服务再加状态化真方法: lights
 * 亮度 fade 步进/thermal mC 阈值迟滞重装+阈值清除/power 低电量
 * 阈值懒检测事件+功耗统计聚合/sensors 上报延迟+采样统计/
 * audio 每设备增益与有效音量派生/camera 对焦/allocator 图形
 * 尺寸分配+对齐浪费统计+缓冲枚举/composer 显示电源模式门控
 * PRESENT+vsync 统计/keymaster 密钥诚实面查询+FINISH ENOSYS;
 * MODEL_INFO phase/flags 保持 11/3 兼容 phase11 门禁, 不冒充
 * 新阶段机读值已升级)
 * + 第十三阶段切片 D HAL 推进 (九服务再加真方法/状态机深化:
 * lights 环境光自动亮度曲线+手动覆盖退出自动/thermal 冷却等级
 * 与峰值·跨越统计/power 充电上限懒检测+wakelock 枚举/sensors
 * 每传感器校准偏移进采样管线/audio 声道平衡左右有效音量派生/
 * camera 曝光补偿+连拍/allocator 缓冲引用计数+图形尺寸回读/
 * composer 每图层可见·透明度/keymaster 密钥年龄·算法聚合+
 * ABORT ENOSYS; 新状态默认惰性, 未启用不改旧事件序;
 * 全部模型画像诚实标注非真机, keymaster 密码学 ENOSYS)
 * + 第十四阶段切片 D HAL 推进 (九服务再加状态化真方法/事件
 * 时序/错误码真路径: lights 亮度上限钳制+环境光 EMA 滤波/
 * thermal 自动冷却控制器 (手动冷却 EBUSY 门控)/power
 * wakelock 续期+电量趋势采样/sensors 每传感器采样计数+
 * 水位阈值事件/audio ducking 衰减进有效音量派生/camera
 * 闪光模式+触发计数/allocator usage 改写+引用聚合枚举/
 * composer 图层 z 序置换/keymaster 密钥用途标签登记+
 * ROTATE ENOSYS; 新状态默认惰性 (上限 255/滤波 1000/
 * ducking 1000/自动冷却关/水位 0/闪光关), 未启用不改旧
 * 事件序与旧回复值; MODEL_INFO phase/flags 保持 11/3)
 * + 第十五阶段切片 D HAL 推进 (九服务再加状态化真方法/门控/
 * 事件: lights 亮度下限钳制/thermal 采样统计+峰值告警懒检测/
 * power 满电阈值懒检测/sensors x 通道钳制/audio limiter 上限
 * 进有效音量/camera 会话捕获预算门控/allocator 总量配额门控/
 * composer 可见图层预算门控/keymaster 密钥登记过期+清理
 * (密码学仍 ENOSYS); 新状态默认惰性 (下限 0/告警未设/满电
 * 未设/钳制关/limiter 关/预算 0 不限/配额 0 不限/过期 0 永
 * 不过期), 未启用不改旧事件序与旧回复值; MODEL_INFO
 * phase/flags 保持 11/3)。
 * 由 uk_android17.inc 在 uk_a17_state 定义后
 * #include (同一翻译单元; phase7/8 独立 harness 桩 TU 亦经此路径
 * 编译, 故本文件只用桩已提供的类型/字段: uk_kernel 的
 * periph/disp 字段、uk_bnode、uk_brw、uk_br_cmd/uk_br_txn、
 * uk_put32; errno/BR 常量缺失时自带同值兜底定义)。
 *
 * 服务面 (hwbinder 域, fqName/default 形; 前 6 为第六/八阶段既有
 * 登记子集句柄序不变, 后 3 为本阶段追加 lights/thermal/power):
 *   0 allocator  android.hardware.graphics.allocator/default
 *   1 composer   android.hardware.graphics.composer/default
 *   2 audio      android.hardware.audio/default
 *   3 camera     android.hardware.camera.provider/default
 *   4 sensors    android.hardware.sensors/default
 *   5 keymaster  android.hardware.keymaster/default
 *   6 lights     android.hardware.light/default
 *   7 thermal    android.hardware.thermal/default
 *   8 power      android.hardware.power/default
 * 点名六服务 lights/thermal/power/sensors/audio/camera 均有可模拟
 * 真方法; allocator/composer/keymaster 给状态化子集 (keymaster 只
 * 做密钥句柄登记, SIGN/ENCRYPT/VERIFY/ATTEST/EXPORT 显式
 * -ENOSYS, 不冒充密码学)。
 * 第十阶段追加 (不加第 10 节点, 句柄序/9 节点计数不变, 不冒充
 * android.hardware.vibrator/default 节点): lights backlight
 * permille<->brightness 双向同步 + LED 原始色/亮度/有效色;
 * power 面 vibrator 执行器状态 (VIBRATE/CANCEL/GET + TICK 模型
 * 时钟推进 vibrator 完成与 wakelock 超时到期); 各服务状态补全
 * 读法 (sensor/audio/camera/thermal/composer/allocator)。
 * PROFILE (code 6): Android17/API37 profile 常量与 profiles.json
 * api=37 条目及 uk_profiles.h 同值 (policyvers=33、
 * sepolicy=202604、kernel=6.18、gki), prof_api 取 k->prof->api
 * 实值, consistent 仅 prof_api==37 时为 1, 不一致如实报 0。
 * 事件时序: 逻辑 tick 每 HAL 分派 +1 并给事件打戳 (非墙钟);
 * EVENT_STATE (code 7) 暴露 pending/seq/dropped/订阅/tick/
 * 最旧事件 age; 回调仍回复后同批至多 4 条, 突发余量留队列下
 * 一事务续投, seq 单调不重排, 队列满 32 丢最旧并计 dropped;
 * 退订不丢队列, 重订阅换 fd/cb_handle 后旧 fd 不再收到。
 *
 * 三态 (hal_mode, uk_a17_boot 入参):
 *   0 Absent   不注册 HAL 节点, getService 回 -1, 不编造硬件。
 *   1 Scripted 注册 9 节点; 枚举/数值来自宿主脚本态
 *              (UK_PERIPH_SET 1063 的 periph_* / UK_INJECT_DISPLAY
 *              的 disp_*), 未脚本声明的面计数 0/present=0, 方法
 *              对缺席设备回 -ENODEV/-ENOENT, 不假成功。
 *   2 Present  注册 9 节点并播种声明的模型画像默认值 (audio 2
 *              设备/camera 1/sensors 4/lights 2/thermal 1 区
 *              25000mC/power 电量 100/composer 1080x2400@60;
 *              均为 ukernel 模型画像, 非真机枚举)。脚本态已有
 *              更大计数/数值时以脚本为准 (取大/脚本优先)。
 * 升级 absent->scripted/present、scripted->present 补注册/播种且
 * 保留已存状态; 降级为无操作 (不杀节点冒充 absent)。
 *
 * 桩事务协议 (ukernel 登记, 非 AIDL 事务码对账):
 *   1 INFO {37,0x8000|idx,mode,idx,total_calls,state0}
 *   2 GET_STATE {0,mode,present,state0,calls,errors}
 *   3 SUBSCRIBE{cb_handle} -> {0,1,pending}
 *   4 POLL_EVENT -> {0,svc,type,seq,value} / 无事件 {-EAGAIN,..}
 *   5 UNSUBSCRIBE -> {0,was_subscribed}
 *   6 PROFILE -> {0,37,prof_api,consistent,33,202604,
 *                 (6<<16)|18,mode|present<<8|seeded<<16}
 *   7 EVENT_STATE -> {0,pending,seq,dropped,subscribed,tick,
 *                     oldest_age,ev_len_total}
 *   8 PROFILE2 -> {0,nclasses=10,nfeatures=14,flags,page=4096,
 *                  seccomp_common=248,seccomp_app=227,
 *                  mode|present<<8|seeded<<16|consistent<<24}
 *                  (常量源 profiles.json api=37 条目 +
 *                  uk_profiles.h api37 行; flags: bit0
 *                  experimental,bit1 gki,bit2 memfd_class,
 *                  bit3 ion_removed,bit4 16kb_gki,
 *                  bit5 compat_202604; consistent 仅
 *                  prof_api==37 为 1, 否则如实 0)
 *   9 MODEL_INFO -> {0,phase=11,mode,present,seeded,svc,state0,
 *                    flags=3} (flags bit0=模型值非真机,
 *                    bit1=SELinux 只放行不拒绝; 机读诚实标注)
 * 第十一阶段服务方法 (各服务下一空码起, 旧码形不变):
 *   lights 18 BLINK_TICK{ms} LED 闪烁相位模型推进;
 *   thermal 15 GET_THERMAL2 / 16 SET_THRESHOLD_MC{mc};
 *   power 20 GET_BATTERY2 / 21 WAKELOCK_QUERY{id} /
 *         22 VIBRATE_PATTERN{on,off,repeats} / 23 GET_PATTERN
 *         (pattern 由 TICK 推进相位, 事件逐相位投递);
 *   sensors 16 BATCH{id,count} 聚合采样 / 17 FLUSH{id};
 *   audio 16 GET_DEVICE{id} / 17 SET_STREAM{rate,ch} /
 *         18 GET_STREAM2 (duration_ms 模型派生);
 *   camera 16 GET_CAMERA{id} / 17 SET_ZOOM{id,permille} /
 *          18 GET_ZOOM;
 *   allocator 14 ALLOC2{bytes,usage} 4096 对齐记账 /
 *             15 GET_BUFFER2{id};
 *   composer 14 SET_REFRESH{hz} (脚本显示面权威时 -EBUSY) /
 *            15 GET_FRAME_STATS;
 *   keymaster 19 GET_KEY{id} / 20 LIST_KEYS{offset} /
 *             21 IMPORT_KEY / 22 BEGIN_OPERATION (后二 -ENOSYS,
 *             无密钥材料/密码学不冒充)。
 * 第十二阶段服务方法 (各服务下一空码起, 旧码形不变):
 *   lights 19 FADE_TO{target,steps} / 20 FADE_TICK / 21 GET_FADE
 *          (步进插值同步 brightness<->permille, 手动设亮度取消);
 *   thermal 17 SET_HYSTERESIS_MC{mc} (mC 阈值回落重装迟滞) /
 *           18 CLEAR_THRESHOLDS{mask 1=status 2=mC};
 *   power 24 SET_BATTERY_LOW{pct,0=清除} / 25 GET_BATTERY_LOW
 *         (脚本改电量不进本面, 下一次 power 事务懒检测跨越入队
 *          THRESHOLD 事件, 回升重装) / 26 GET_POWER_STATS;
 *   sensors 18 SET_REPORT_LATENCY{id,us} / 19 GET_SENSOR2{id} /
 *           20 GET_SAMPLE_STATS;
 *   audio 19 SET_DEVICE_GAIN{id,permille} / 20 GET_DEVICE_GAIN{id}
 *         (有效音量=muted?0:volume*10*gain/1000 模型派生);
 *   camera 19 SET_FOCUS{id,permille} / 20 GET_FOCUS /
 *          21 GET_CAMERA2{id} (重开对焦复位 500);
 *   allocator 16 ALLOC_DIM{w,h,format} (1=RGBA8888 2=RGB565
 *             3=YUV420 1.5B/px 须偶像素, 4096 对齐同 ALLOC2) /
 *             17 GET_ALLOC_STATS2 (含对齐浪费) /
 *             18 LIST_BUFFERS{offset};
 *   composer 16 SET_POWER_MODE{0=off 1=on 2=doze} (off 时
 *            PRESENT -EAGAIN 帧不推进; 脚本显示面权威 EBUSY) /
 *            17 GET_POWER_MODE / 18 GET_VSYNC_STATS;
 *   keymaster 23 GET_KEY2{id} (crypto_supported/material 恒 0) /
 *             24 FINISH_OPERATION (-ENOSYS) /
 *             25 GET_CRYPTO_CAPS (六项密码学能力恒 0 诚实面)。
 * 第十三阶段服务方法 (各服务下一空码起, 旧码形不变):
 *   lights 22 SET_AMBIENT_LUX{lux} / 23 SET_AUTO_BRIGHTNESS{0/1}
 *          (曲线 target=16+lux*239/10000 封顶 255, 模型画像;
 *           手动 SET_BRIGHTNESS/SET_BACKLIGHT/FADE_TO 退出自动) /
 *          24 GET_AUTO_BRIGHTNESS;
 *   thermal 19 SET_COOLING{0..5} / 20 GET_COOLING (有效 headroom
 *           =min(1000,base+level*50) 模型派生) /
 *           21 GET_THERMAL_STATS (峰值 mC/跨越计数/冷却同源);
 *   power 27 SET_CHARGE_LIMIT{pct 50..100,0=清除} /
 *         28 GET_CHARGE_STATE (charging 且电量>=上限懒检测入队
 *            THRESHOLD, 回落/停充重装; 未设上限恒不发) /
 *         29 LIST_WAKELOCKS{offset};
 *   sensors 21 SET_CALIBRATION{id,offset_milli} (进 POLL_SAMPLE/
 *           BATCH 的 x 通道) / 22 GET_CALIBRATION{id} /
 *           23 GET_SENSOR_STATS2;
 *   audio 21 SET_BALANCE{permille -1000..1000} /
 *         22 GET_BALANCE (左右有效音量由路由设备增益派生) /
 *         23 GET_AUDIO_STATS;
 *   camera 22 SET_EXPOSURE{id,permille -2000..2000} (重开复位) /
 *          23 GET_CAMERA3{id} / 24 CAPTURE_BURST{id,count 1..16}
 *          (帧推进 count, 一条合并 FRAME 事件);
 *   allocator 19 RETAIN_BUFFER{id} / 20 RELEASE_BUFFER{id}
 *             (引用计数归零才释放; 旧 FREE 仍强制释放) /
 *             21 GET_BUFFER3{id} (含 ALLOC_DIM 宽高格式回读);
 *   composer 19 SET_LAYER{idx,visible,alpha_permille} /
 *            20 GET_LAYER{idx} / 21 GET_COMPOSER_STATS
 *            (可见图层计数同源派生);
 *   keymaster 26 GET_KEY3{id} (登记年龄 tick+诚实面恒 0) /
 *             27 GET_KEY_STATS (按算法聚合, crypto 恒 0) /
 *             28 ABORT_OPERATION (-ENOSYS 不冒充)。
 * 第十四阶段服务方法 (各服务下一空码起, 旧码形不变):
 *   lights 25 SET_BRIGHTNESS_LIMIT{16..255,0=清除} (上限钳制
 *          手动/backlight/fade/自动曲线, 超限回复报实际值) /
 *          26 SET_AMBIENT_FILTER{alpha_permille 0..1000}
 *          (环境光 EMA: ambient=(old*(1000-a)+lux*a)/1000,
 *           a=1000 默认直通, a=0 冻结读数) /
 *          27 GET_LIGHTS2 (上限/滤波/自动同源聚合);
 *   thermal 22 SET_COOLING_AUTO{0/1,target_mc} (自动冷却:
 *           mc>=target 时 level=min(5,1+(mc-target)/5000),
 *           mc<target-2000 回 0, 中间带保持迟滞, 懒检测同
 *           thermal_check, level 变化才发 STATE; 自动开时
 *           手动 SET_COOLING -EBUSY 不改状态) /
 *           23 GET_COOLING_AUTO / 24 GET_THERMAL_STATS2;
 *   power 30 RENEW_WAKELOCK{id,timeout_ms} (只续已登记锁,
 *         缺席 -ENOENT 不新建, ref 不变, deadline 重算) /
 *         31 GET_BATTERY_TREND (每 power 事务采样电量:
 *            min/max/上次 delta/样本数, 缺席 MIN_VALUE) /
 *         32 GET_POWER_STATS2 (充电上限/低电量同源聚合);
 *   sensors 24 SET_WATERMARK{id,level 0=关} (每传感器采样
 *           计数达水位发一条 THRESHOLD, FRAME 在前; 设时
 *           已达水位当场发) / 25 GET_SENSOR3{id} /
 *           26 GET_SENSOR_STATS3 (采样/水位/校准掩码聚合);
 *   audio 24 SET_DUCKING{permille 0..1000} (ducking 衰减
 *         进 GET_DEVICE_GAIN/GET_BALANCE 有效音量派生,
 *         1000 默认直通) / 25 GET_DUCKING (左右派生) /
 *         26 GET_AUDIO_STATS2;
 *   camera 25 SET_FLASH_MODE{id,0关1开2自动} (须已打开,
 *          重开复位关; 捕获/连拍时开或自动且曝光<0 计
 *          一次触发) / 26 GET_CAMERA4{id} /
 *          27 GET_CAMERA_STATS;
 *   allocator 22 SET_BUFFER_USAGE{id,usage} (已知位掩码
 *             0xf 改写, 未知位 EINVAL) /
 *             23 GET_ALLOC_STATS3 (引用总量/峰值/图形缓冲数) /
 *             24 LIST_BUFFERS2{offset} (含 refs/宽高枚举);
 *   composer 22 SET_LAYER_ORDER{idx,z} (z 序置换: 图层移到
 *            位置 z 其余顺移, 置换恒等不变量) /
 *            23 GET_LAYER2{idx} (含 z 位置) /
 *            24 GET_COMPOSER_STATS2 (含顶层图层 id);
 *   keymaster 29 SET_KEY_TAGS{id,purpose_mask} (用途标签
 *             登记, 已知位 0xf, 不冒充密钥用途强制) /
 *             30 GET_KEY4{id} (含标签/年龄, crypto 恒 0) /
 *             31 ROTATE_KEY (-ENOSYS 不冒充)。
 * 第十五阶段服务方法 (各服务下一空码起, 旧码形不变):
 *   lights 28 SET_BRIGHTNESS_FLOOR{0..limit,0=清除} (下限钳制
 *          手动/backlight/fade/自动, 设下限高于当前亮度当场抬升;
 *          上限不得低于已设下限) / 29 GET_BRIGHTNESS_RANGE /
 *          30 GET_LIGHTS3 (LED 有效色/fade/自动聚合);
 *   thermal 25 GET_THERMAL_SAMPLES (每 thermal 事务采样:
 *          count/min/avg/peak/last, 缺席 MIN_VALUE) /
 *          26 RESET_THERMAL_STATS (清采样/峰值/跨越, 本事务
 *          入口样本亦清) / 27 SET_PEAK_ALARM_MC{mc,INT32_MIN=
 *          清除} (懒检测跨越入队 THRESHOLD, 回落重装);
 *   power 33 SET_BATT_FULL{pct 80..100,0=清除} (charging 且
 *          电量>=阈值懒检测入队 THRESHOLD, 回落/停充重装) /
 *          34 GET_CHARGE_STATS2 / 35 GET_VIB_STATS;
 *   sensors 27 SET_CLAMP{id,max_abs_milli 0=关} (x 通道校准后
 *          钳制进 POLL_SAMPLE/BATCH) / 28 GET_SENSOR4{id} /
 *          29 GET_SENSOR_STATS4 (钳制掩码聚合);
 *   audio 27 SET_LIMITER{cap 1..2000,0=清除} (有效音量基数
 *          上限, 进增益/平衡/ducking 派生) / 28 GET_LIMITER /
 *          29 GET_AUDIO_STATS3;
 *   camera 28 SET_CAPTURE_BUDGET{id,frames 0=不限} (会话预算:
 *          自 OPEN 起捕获帧数达预算后 CAPTURE/BURST -ENOSPC
 *          帧不推进, 重开复位) / 29 GET_CAMERA5{id} /
 *          30 GET_CAMERA_STATS2;
 *   allocator 25 SET_ALLOC_QUOTA{bytes 0=不限} (alloc_bytes
 *          总量配额, ALLOC/ALLOC2/ALLOC_DIM 超配额 -ENOSPC
 *          不登记) / 26 GET_ALLOC_QUOTA / 27 GET_ALLOC_STATS4;
 *   composer 25 SET_VISIBLE_BUDGET{n 0=不限} (可见图层数预算,
 *          SET_LAYER 置可见超预算 -EBUSY 不改状态; 设预算
 *          低于当前可见数不追溯隐藏) / 26 GET_LAYER3{idx} /
 *          27 GET_COMPOSER_STATS3;
 *   keymaster 32 SET_KEY_EXPIRY{id,age_ticks 0=永不过期} /
 *          33 GET_KEY5{id} (含过期判定, crypto/material 恒 0) /
 *          34 PURGE_EXPIRED_KEYS (清理已过期登记, 未过期不动;
 *          密码学仍 ENOSYS 不冒充)。
 *   10.. 服务专属方法 (见各 case 注释)。
 * 回复约定: 方法级失败回 BR_REPLY 且 vals[0]=-errno (错误码可
 * 区分 ENODEV/ENOENT/EINVAL/EBUSY/ENOSPC/ERANGE/ENOSYS/EEXIST);
 * 未知事务码/入参过短回 BR_FAILED_REPLY (协议级失败); oneway
 * 状态生效后只回 BR_TXN_COMPLETE, 非法 oneway 不改状态并计
 * errors (binder oneway 无回复面, 经 GET_STATE 可观察)。
 * 事件回调: SUBSCRIBE 登记 {fd,cb_handle}; 状态变化事件入环形
 * 队列 (seq 单调), 在订阅者 fd 的下一次本服务事务回复之后以
 * BR_TRANSACTION (code=UK_HAL_CB_CODE, payload
 * {cb_handle,svc,type,seq,value}) 同批投递; 亦可 POLL_EVENT
 * 主动取。跨 fd 订阅不向他人缓冲投递 (队列保留待订阅者取)。
 *
 * 定位: 用户态内核/执行环境内的 HAL 服务面替身, 非虚拟机、非
 * 真 HAL 进程、非真机硬件; 采样/帧/温度等数值是模型/脚本值。
 * SELinux 只放行不拒绝: 本文件不做策略拒绝 (binder:call AVC
 * 登记仍由 uk_bc_transaction 既有钩子完成, allow-only)。
 * 双通道: guest 经 binder 事务到达本面, 与解释模拟/机器码直调
 * 通道正交 (直调 guest 发 ioctl/binder syscall 同样陷回此处)。
 * 不加 LICENSE; 不做漏洞利用/root。
 */
#ifndef UK_HAL_INC
#define UK_HAL_INC

#ifndef UK_EPERM
#define UK_EPERM 1
#endif
#ifndef UK_ENOENT
#define UK_ENOENT 2
#endif
#ifndef UK_EAGAIN
#define UK_EAGAIN 11
#endif
#ifndef UK_ENOMEM
#define UK_ENOMEM 12
#endif
#ifndef UK_EBUSY
#define UK_EBUSY 16
#endif
#ifndef UK_EEXIST
#define UK_EEXIST 17
#endif
#ifndef UK_ENODEV
#define UK_ENODEV 19
#endif
#ifndef UK_EINVAL
#define UK_EINVAL 22
#endif
#ifndef UK_ENOSPC
#define UK_ENOSPC 28
#endif
#ifndef UK_ERANGE
#define UK_ERANGE 34
#endif
#ifndef UK_ENOSYS
#define UK_ENOSYS 38
#endif
#ifndef UK_BR_REPLY
#define UK_BR_REPLY 0x80406303u
#endif
#ifndef UK_BR_TRANSACTION
#define UK_BR_TRANSACTION 0x80406302u
#endif
#ifndef UK_BR_FAILED_REPLY
#define UK_BR_FAILED_REPLY 0x6311u
#endif
#ifndef UK_BR_TXN_COMPLETE
#define UK_BR_TXN_COMPLETE 0x6306u
#endif
#ifndef UK_TF_ONE_WAY
#define UK_TF_ONE_WAY 1u
#endif

#define UK_HAL_UNUSED __attribute__((unused))
#define UK_HAL_NSVCS 9u
#define UK_HAL_CB_CODE 0x48414c45u   /* 'HALE' 事件回调事务码 */
#define UK_HAL_EV_STATE 1u           /* 状态变化 */
#define UK_HAL_EV_THRESHOLD 2u       /* 阈值跨越 (thermal/battery) */
#define UK_HAL_EV_FRAME 3u           /* 帧/采样推进 */
#define UK_HAL_MODE_ABSENT 0
#define UK_HAL_MODE_SCRIPTED 1
#define UK_HAL_MODE_PRESENT 2

enum uk_hal_svc {
    UK_HAL_ALLOCATOR = 0, UK_HAL_COMPOSER, UK_HAL_AUDIO, UK_HAL_CAMERA,
    UK_HAL_SENSORS, UK_HAL_KEYMASTER, UK_HAL_LIGHTS, UK_HAL_THERMAL,
    UK_HAL_POWER
};

static const char *const uk_hal_names[UK_HAL_NSVCS] = {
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

/* 单实例静态状态 (与 uk_a17_state 同模型; owner 守卫防借他实例)。 */
static struct {
    uk_kernel *owner;
    int mode;                    /* UK_HAL_MODE_* */
    int seeded;                  /* present 画像已播种 */
    uint32_t calls[UK_HAL_NSVCS];
    uint32_t errors[UK_HAL_NSVCS];
    /* 事件环 + 订阅 (tick=逻辑分派时钟, 非墙钟) */
    struct { uint32_t svc, type, seq, value, tick; } evq[32];
    uint32_t ev_head, ev_len, ev_seq, ev_dropped, tick;
    struct { int active; uint32_t fd, cb_handle; } sub[UK_HAL_NSVCS];
    /* lights: brightness 与 backlight_permille 双向同步;
     * notif_color 为 LED 有效色 (原始色按 led_brightness 缩放) */
    uint32_t brightness;         /* 0..255 模型默认 128 */
    uint32_t backlight_permille; /* 0..1000, 与 brightness 同步 */
    uint32_t notif_color, notif_on_ms, notif_off_ms;
    uint32_t led_color, led_brightness;  /* 原始色 / 0..255 */
    uint32_t led_phase_on, led_phase_elapsed_ms;  /* 闪烁相位模型 */
    uint32_t fade_active, fade_from, fade_target;
    uint32_t fade_steps, fade_done;  /* 亮度 fade 步进模型 */
    uint32_t auto_brightness, ambient_lux;  /* 自动亮度模型默认关 */
    uint32_t brightness_limit;   /* 亮度上限模型默认 255 惰性 */
    uint32_t ambient_filter_permille;  /* 环境光 EMA alpha 默认 1000 */
    uint32_t brightness_floor;   /* 亮度下限模型默认 0 惰性 */
    /* thermal */
    uint32_t thermal_threshold;  /* 0xffffffff=未设 */
    int thermal_notified;
    int32_t thermal_threshold_mc;  /* INT32_MIN=未设 (mC 阈值) */
    int thermal_mc_notified;
    uint32_t thermal_hysteresis_mc;  /* mC 重装迟滞, 默认 0 同旧义 */
    uint32_t cooling_level, thermal_mc_crossings;  /* 冷却/跨越统计 */
    int32_t thermal_peak_mc;     /* 观测峰值 mC, INT32_MIN=未观测 */
    uint32_t cooling_auto;       /* 自动冷却控制器默认关 */
    int32_t cooling_auto_target_mc;  /* 自动冷却目标 mC */
    uint32_t thermal_sample_count;  /* 采样统计 (thermal 事务驱动) */
    int32_t thermal_min_mc;      /* 采样最小 mC, INT32_MAX=未采样 */
    int64_t thermal_sum_mc;      /* 采样和 (avg 派生) */
    int32_t thermal_peak_alarm_mc;  /* 峰值告警阈值, INT32_MIN=未设 */
    int thermal_peak_notified;
    /* power (+ vibrator 执行器模型 + TICK 模型时钟 model_ms) */
    uint32_t charging, power_save, model_ms;
    struct { uint32_t id, ref, timeout_ms, deadline_ms; int used; }
        wakelocks[8];
    uint32_t wl_acquires, wl_releases;
    uint32_t vib_active, vib_remaining_ms, vib_amplitude;
    uint32_t vib_count, vib_total_ms;
    uint32_t vib_pat_active, vib_pat_phase_on, vib_pat_on_ms;
    uint32_t vib_pat_off_ms, vib_pat_repeats_left;  /* pattern 模型 */
    uint32_t batt_low_threshold; /* 255=未设, 否则 1..100 低电量阈值 */
    int batt_low_notified;
    uint32_t charge_limit;       /* 255=未设, 否则 50..100 充电上限 */
    int charge_limit_notified;
    uint32_t batt_trend_samples; /* 电量趋势采样数 (power 事务驱动) */
    int32_t batt_trend_prev, batt_trend_min, batt_trend_max;
    int32_t batt_trend_delta;    /* 上次采样电量变化 */
    uint32_t batt_full_threshold;  /* 255=未设, 否则 80..100 满电阈值 */
    int batt_full_notified;
    /* sensors */
    uint32_t sensor_enabled_mask, sensor_rate[8], sample_seq;
    uint32_t sensor_latency_us[8];  /* 上报延迟模型值 (us) */
    int32_t sensor_calib_milli[8];  /* 校准偏移模型值, 默认 0 惰性 */
    uint32_t sensor_samples[8];  /* 每传感器采样计数 */
    uint32_t sensor_watermark[8];  /* 水位阈值, 0=关默认惰性 */
    uint32_t sensor_wm_notified_mask;  /* 水位已通知掩码 */
    uint32_t sensor_clamp_milli[8];  /* x 通道钳制, 0=关默认惰性 */
    /* audio */
    uint32_t volume, muted, route, audio_frames;
    uint32_t audio_rate, audio_channels;  /* 流参数模型默认 48k/2 */
    uint32_t audio_gain_permille[8];  /* 每设备增益模型默认 1000 */
    int32_t audio_balance_permille;  /* 声道平衡 -1000..1000 默认 0 */
    uint32_t audio_duck_permille;  /* ducking 衰减默认 1000 直通 */
    uint32_t audio_limiter;      /* 有效音量上限, 0=不限默认惰性 */
    /* camera */
    int32_t camera_open;         /* -1=无 */
    uint32_t torch, camera_frames, camera_zoom_permille;
    uint32_t camera_focus_permille;  /* 对焦模型默认 500 */
    int32_t camera_exposure_permille;  /* 曝光补偿模型默认 0 */
    uint32_t camera_flash_mode;  /* 闪光模式 0关1开2自动默认关 */
    uint32_t camera_flash_fires; /* 闪光触发累计 (模型计数) */
    uint32_t camera_capture_budget;  /* 会话捕获预算, 0=不限 */
    uint32_t camera_frames_at_open;  /* OPEN 时帧计数快照 */
    /* allocator */
    struct { uint32_t id, bytes, alloc_bytes, usage; int used;
             uint32_t w, h, fmt, refs; }  /* 图形尺寸/引用计数 */
        buffers[16];
    uint32_t buf_next_id, buf_allocs, buf_frees;
    uint32_t alloc_quota_bytes;  /* alloc_bytes 总量配额, 0=不限 */
    /* composer */
    uint32_t composer_frame, layer_count, composer_hz;  /* 模型刷新率 */
    uint32_t composer_power_mode;  /* 0=off 1=on(默认) 2=doze 模型 */
    uint32_t layer_alpha_permille[64];  /* 每图层透明度默认 1000 */
    uint64_t layer_visible_mask;     /* 每图层可见位默认全 1 */
    uint32_t layer_zorder[64];   /* z 序置换, 默认恒等序 */
    uint32_t layer_visible_budget;  /* 可见图层预算, 0=不限 */
    /* keymaster (句柄登记, 无密钥材料) */
    struct { uint32_t id, alg; int used; uint32_t created_tick;
             uint32_t purpose_mask;   /* 用途标签登记, 无材料 */
             uint32_t expiry_age; }   /* 登记过期 tick 数, 0=永不过期 */
        keys[16];
    uint32_t key_count;
} uk_hal_state;

static UK_HAL_UNUSED void uk_hal_reset(uk_kernel *k) {
    uint32_t i;
    memset(&uk_hal_state, 0, sizeof(uk_hal_state));
    uk_hal_state.owner = k;
    uk_hal_state.mode = UK_HAL_MODE_ABSENT;
    uk_hal_state.brightness = 128;
    uk_hal_state.backlight_permille = 502;  /* (128*1000+127)/255 */
    uk_hal_state.led_brightness = 255;
    uk_hal_state.volume = 50;
    uk_hal_state.camera_open = -1;
    uk_hal_state.buf_next_id = 1;
    uk_hal_state.thermal_threshold = 0xffffffffu;
    uk_hal_state.thermal_threshold_mc = (int32_t)0x80000000u;
    uk_hal_state.layer_count = 1;
    uk_hal_state.led_phase_on = 1;
    uk_hal_state.audio_rate = 48000;
    uk_hal_state.audio_channels = 2;
    uk_hal_state.camera_zoom_permille = 1000;
    uk_hal_state.composer_hz = 60;
    uk_hal_state.batt_low_threshold = 255;  /* 未设哨兵 */
    uk_hal_state.camera_focus_permille = 500;
    uk_hal_state.composer_power_mode = 1;
    uk_hal_state.thermal_peak_mc = (int32_t)0x80000000u;
    uk_hal_state.charge_limit = 255;  /* 未设哨兵, 懒检测恒不发 */
    uk_hal_state.layer_visible_mask = ~(uint64_t)0;
    uk_hal_state.brightness_limit = 255;  /* 上限惰性 */
    uk_hal_state.ambient_filter_permille = 1000;  /* EMA 直通 */
    uk_hal_state.audio_duck_permille = 1000;  /* ducking 直通 */
    uk_hal_state.thermal_min_mc = 0x7fffffff;  /* 未采样哨兵 */
    uk_hal_state.thermal_peak_alarm_mc = (int32_t)0x80000000u;
    uk_hal_state.batt_full_threshold = 255;  /* 未设哨兵, 恒不发 */
    for (i = 0; i < 64; i++) {
        uk_hal_state.layer_alpha_permille[i] = 1000;
        uk_hal_state.layer_zorder[i] = i;
    }
    for (i = 0; i < 8; i++) uk_hal_state.audio_gain_permille[i] = 1000;
}

/* 注册/升级时激活: 换实例先清零; present 播种模型画像 (只置
 * seeded 标记, 计数/数值在读取时与脚本态合并, 不改 periph_*)。 */
static UK_HAL_UNUSED void uk_hal_activate(uk_kernel *k, int mode) {
    if (uk_hal_state.owner != k) uk_hal_reset(k);
    uk_hal_state.mode = mode;
    if (mode == UK_HAL_MODE_PRESENT) uk_hal_state.seeded = 1;
}

/* exec 重置钩子: HAL 状态跨 app exec 保留 (同 system_server 面)。 */
static UK_HAL_UNUSED void uk_hal_on_exec_reset(uk_kernel *k) { (void)k; }

/* ---- 枚举/数值合并 (脚本优先, present 画像兜底) ---- */
static uint32_t uk_hal_audio_count(uk_kernel *k) {
    uint32_t seeded = uk_hal_state.seeded ? 2u : 0u;
    return k->periph_audio_devs > seeded ? k->periph_audio_devs : seeded;
}
static uint32_t uk_hal_camera_count(uk_kernel *k) {
    uint32_t seeded = uk_hal_state.seeded ? 1u : 0u;
    return k->periph_cameras > seeded ? k->periph_cameras : seeded;
}
static uint32_t uk_hal_sensor_count(uk_kernel *k) {
    (void)k;
    return uk_hal_state.seeded ? 4u : 0u;  /* 脚本面无传感器声明通道 */
}
static uint32_t uk_hal_lights_count(uk_kernel *k) {
    if (uk_hal_state.seeded) return 2;
    return k->disp_present ? 1u : 0u;      /* 脚本: 仅背光随显示面 */
}
static int uk_hal_thermal_present(uk_kernel *k) {
    return k->periph_present || uk_hal_state.seeded;
}
static int uk_hal_power_present(uk_kernel *k) {
    return k->periph_present || uk_hal_state.seeded;
}
static uint32_t uk_hal_present(uk_kernel *k, uint32_t svc) {
    switch (svc) {
    case UK_HAL_AUDIO: return uk_hal_audio_count(k) ? 1u : 0u;
    case UK_HAL_CAMERA: return uk_hal_camera_count(k) ? 1u : 0u;
    case UK_HAL_SENSORS: return uk_hal_sensor_count(k) ? 1u : 0u;
    case UK_HAL_LIGHTS: return uk_hal_lights_count(k) ? 1u : 0u;
    case UK_HAL_THERMAL: return uk_hal_thermal_present(k) ? 1u : 0u;
    case UK_HAL_POWER: return uk_hal_power_present(k) ? 1u : 0u;
    case UK_HAL_COMPOSER:
        return (k->disp_present || uk_hal_state.seeded) ? 1u : 0u;
    default: return 1;   /* allocator/keymaster: 节点在即面在 */
    }
}
static uint32_t uk_hal_state0(uk_kernel *k, uint32_t svc) {
    uint32_t i, n = 0;
    switch (svc) {
    case UK_HAL_AUDIO: return uk_hal_audio_count(k);
    case UK_HAL_CAMERA: return uk_hal_camera_count(k);
    case UK_HAL_SENSORS: return uk_hal_sensor_count(k);
    case UK_HAL_LIGHTS: return uk_hal_lights_count(k);
    case UK_HAL_THERMAL: return uk_hal_thermal_present(k) ? 1u : 0u;
    case UK_HAL_POWER:
        for (i = 0; i < 8; i++) if (uk_hal_state.wakelocks[i].used) n++;
        return n;
    case UK_HAL_ALLOCATOR:
        for (i = 0; i < 16; i++) if (uk_hal_state.buffers[i].used) n++;
        return n;
    case UK_HAL_COMPOSER:
        return k->disp_present ? k->disp_frame : uk_hal_state.composer_frame;
    case UK_HAL_KEYMASTER: return uk_hal_state.key_count;
    default: return 0;
    }
}

/* backlight/LED 同步助手 (四舍五入, 双向回读一致)。 */
static void uk_hal_set_brightness(uint32_t v) {
    if (v > uk_hal_state.brightness_limit)
        v = uk_hal_state.brightness_limit;  /* 上限钳制 (默认 255) */
    if (v < uk_hal_state.brightness_floor)
        v = uk_hal_state.brightness_floor;  /* 下限钳制 (默认 0) */
    uk_hal_state.brightness = v;
    uk_hal_state.backlight_permille = (v * 1000u + 127u) / 255u;
}
static uint32_t uk_hal_led_effective(void) {
    uint32_t c = uk_hal_state.led_color, b = uk_hal_state.led_brightness;
    uint32_t r = ((c >> 16) & 0xffu) * b / 255u;
    uint32_t g = ((c >> 8) & 0xffu) * b / 255u;
    uint32_t bl = (c & 0xffu) * b / 255u;
    return (c & 0xff000000u) | (r << 16) | (g << 8) | bl;
}

/* 自动亮度曲线 (模型画像, 非真机光感标定): 0 lux->16,
 * >=10000 lux->255 线性插值封顶。 */
static uint32_t uk_hal_auto_target(void) {
    uint32_t t = 16u + uk_hal_state.ambient_lux * 239u / 10000u;
    if (t > 255u) t = 255u;
    return t > uk_hal_state.brightness_limit
        ? uk_hal_state.brightness_limit : t;  /* 曲线受上限钳制 */
}
/* 自动模式下把亮度推到曲线目标 (取消 fade); 返回是否变化。 */
static int uk_hal_apply_auto(void) {
    uint32_t t = uk_hal_auto_target();
    if (t == uk_hal_state.brightness) return 0;
    uk_hal_state.fade_active = 0;
    uk_hal_set_brightness(t);
    return 1;
}

/* ---- 事件队列/回调 ---- */
static void uk_hal_emit(uint32_t svc, uint32_t type, uint32_t value) {
    uint32_t tail;
    uk_hal_state.ev_seq++;
    if (uk_hal_state.ev_len == 32) {          /* 满: 丢最旧并计数 */
        uk_hal_state.ev_head = (uk_hal_state.ev_head + 1) % 32;
        uk_hal_state.ev_len--;
        uk_hal_state.ev_dropped++;
    }
    tail = (uk_hal_state.ev_head + uk_hal_state.ev_len) % 32;
    uk_hal_state.evq[tail].svc = svc;
    uk_hal_state.evq[tail].type = type;
    uk_hal_state.evq[tail].seq = uk_hal_state.ev_seq;
    uk_hal_state.evq[tail].value = value;
    uk_hal_state.evq[tail].tick = uk_hal_state.tick;
    uk_hal_state.ev_len++;
}
static uint32_t uk_hal_pending(uint32_t svc) {
    uint32_t i, n = 0;
    for (i = 0; i < uk_hal_state.ev_len; i++)
        if (uk_hal_state.evq[(uk_hal_state.ev_head + i) % 32].svc == svc)
            n++;
    return n;
}
/* 取出本服务最旧事件; 无返回 0。 */
static int uk_hal_pop_event(uint32_t svc, uint32_t out[4]) {
    uint32_t i, j;
    for (i = 0; i < uk_hal_state.ev_len; i++) {
        uint32_t at = (uk_hal_state.ev_head + i) % 32;
        if (uk_hal_state.evq[at].svc != svc) continue;
        out[0] = svc; out[1] = uk_hal_state.evq[at].type;
        out[2] = uk_hal_state.evq[at].seq;
        out[3] = uk_hal_state.evq[at].value;
        for (j = i; j + 1 < uk_hal_state.ev_len; j++)
            uk_hal_state.evq[(uk_hal_state.ev_head + j) % 32] =
                uk_hal_state.evq[(uk_hal_state.ev_head + j + 1) % 32];
        uk_hal_state.ev_len--;
        return 1;
    }
    return 0;
}
/* 回复之后向订阅者同批投递回调 (至多 4 条, 其余留队列)。 */
static void uk_hal_flush_callbacks(uk_kernel *k, uint32_t fd,
                                   uint32_t svc, uk_brw *w) {
    uint32_t ev[4], vals[5], i, n;
    if (!uk_hal_state.sub[svc].active ||
        uk_hal_state.sub[svc].fd != fd)
        return;
    for (n = 0; n < 4 && uk_hal_pop_event(svc, ev); n++) {
        uint8_t buf[20];
        vals[0] = uk_hal_state.sub[svc].cb_handle;
        vals[1] = ev[0]; vals[2] = ev[1]; vals[3] = ev[2];
        vals[4] = ev[3];
        for (i = 0; i < 5; i++) uk_put32(buf, i * 4, vals[i]);
        uk_br_txn(k, w, UK_BR_TRANSACTION, NULL, buf, sizeof(buf),
                  UK_HAL_CB_CODE);
    }
}

/* thermal 阈值懒检测: 脚本经 1063 改状态不进本面, 下一次
 * thermal 事务时判定跨越并入队 (登记偏离, 不假装异步中断)。 */
/* 温度模型值同源: 脚本 periph 值优先, present 种子 25000mC,
 * 缺席 INT32_MIN 不喂 0 (与 GET_TEMPERATURES 同口径)。 */
static int32_t uk_hal_thermal_mc(uk_kernel *k) {
    if (!uk_hal_thermal_present(k)) return (int32_t)0x80000000u;
    return k->periph_present ? k->periph_thermal_mc : 25000;
}
static void uk_hal_thermal_check(uk_kernel *k) {
    uint32_t st = (uint32_t)k->periph_thermal_status;
    int32_t mc = uk_hal_thermal_mc(k);
    if (mc != (int32_t)0x80000000u &&
        mc > uk_hal_state.thermal_peak_mc)
        uk_hal_state.thermal_peak_mc = mc;  /* 峰值观测, 不发事件 */
    if (mc != (int32_t)0x80000000u) {
        /* 采样统计 (第十五阶段 D): 每 thermal 事务一次, 同懒
         * 检测口径; 只记账不发事件, 旧事件序不受影响。 */
        uk_hal_state.thermal_sample_count++;
        uk_hal_state.thermal_sum_mc += mc;
        if (mc < uk_hal_state.thermal_min_mc)
            uk_hal_state.thermal_min_mc = mc;
        if (uk_hal_state.thermal_peak_alarm_mc !=
                (int32_t)0x80000000u) {
            if (mc >= uk_hal_state.thermal_peak_alarm_mc) {
                if (!uk_hal_state.thermal_peak_notified) {
                    uk_hal_state.thermal_peak_notified = 1;
                    uk_hal_emit(UK_HAL_THERMAL,
                                UK_HAL_EV_THRESHOLD, (uint32_t)mc);
                }
            } else {
                uk_hal_state.thermal_peak_notified = 0;  /* 回落重装 */
            }
        }
    }
    if (uk_hal_state.cooling_auto &&
        mc != (int32_t)0x80000000u) {
        /* 自动冷却控制器 (模型): 达目标按超温分档升冷却,
         * 回落越过 target-2000 才降回 0 (迟滞带内保持);
         * level 变化才发 STATE, 默认关时整段惰性。 */
        uint32_t lvl = uk_hal_state.cooling_level;
        if (mc >= uk_hal_state.cooling_auto_target_mc) {
            lvl = 1u + (uint32_t)(mc -
                  uk_hal_state.cooling_auto_target_mc) / 5000u;
            if (lvl > 5u) lvl = 5u;
        } else if (mc < uk_hal_state.cooling_auto_target_mc - 2000) {
            lvl = 0;
        }
        if (lvl != uk_hal_state.cooling_level) {
            uk_hal_state.cooling_level = lvl;
            uk_hal_emit(UK_HAL_THERMAL, UK_HAL_EV_STATE, lvl);
        }
    }
    if (uk_hal_state.thermal_threshold != 0xffffffffu) {
        if (st >= uk_hal_state.thermal_threshold) {
            if (!uk_hal_state.thermal_notified) {
                uk_hal_state.thermal_notified = 1;
                uk_hal_emit(UK_HAL_THERMAL, UK_HAL_EV_THRESHOLD, st);
            }
        } else {
            uk_hal_state.thermal_notified = 0;
        }
    }
    if (uk_hal_state.thermal_threshold_mc != (int32_t)0x80000000u &&
        mc != (int32_t)0x80000000u) {
        if (mc >= uk_hal_state.thermal_threshold_mc) {
            if (!uk_hal_state.thermal_mc_notified) {
                uk_hal_state.thermal_mc_notified = 1;
                uk_hal_state.thermal_mc_crossings++;
                uk_hal_emit(UK_HAL_THERMAL, UK_HAL_EV_THRESHOLD,
                            (uint32_t)mc);
            }
        } else if (mc < uk_hal_state.thermal_threshold_mc -
                        (int32_t)uk_hal_state.thermal_hysteresis_mc) {
            /* 迟滞: 回落须越过 threshold-hysteresis 才重装
             * (hysteresis=0 时与旧义 mc<threshold 完全一致) */
            uk_hal_state.thermal_mc_notified = 0;
        }
    }
}

/* 电量模型值同源: 脚本 periph 值优先, present 种子 100,
 * 缺席 INT32_MIN 不喂 0 (与 GET_BATTERY 同口径)。 */
static int32_t uk_hal_batt_level(uk_kernel *k) {
    if (!uk_hal_power_present(k)) return (int32_t)0x80000000u;
    return k->periph_present ? k->periph_batt : 100;
}
/* 低电量阈值懒检测: 脚本经 1063 改电量不进本面, 下一次
 * power 事务时判定跨越并入队 (同 thermal 登记偏离);
 * 未设阈值 (255) 恒不发事件, 旧事件序不受影响。 */
static void uk_hal_batt_low_check(uk_kernel *k) {
    int32_t level;
    if (uk_hal_state.batt_low_threshold > 100) return;
    level = uk_hal_batt_level(k);
    if (level == (int32_t)0x80000000u) return;
    if (level <= (int32_t)uk_hal_state.batt_low_threshold) {
        if (!uk_hal_state.batt_low_notified) {
            uk_hal_state.batt_low_notified = 1;
            uk_hal_emit(UK_HAL_POWER, UK_HAL_EV_THRESHOLD,
                        (uint32_t)level);
        }
    } else {
        uk_hal_state.batt_low_notified = 0;  /* 回升重装 */
    }
}

/* 充电上限懒检测: 同低电量口径, 脚本改电量下一次 power 事务
 * 判定; 未设上限 (255) 恒不发, 旧事件序不受影响。charging 且
 * 电量>=上限入队一次 THRESHOLD, 回落/停充/清除重装。 */
static void uk_hal_charge_check(uk_kernel *k) {
    int32_t level;
    if (uk_hal_state.charge_limit > 100 || !uk_hal_state.charging) {
        uk_hal_state.charge_limit_notified = 0;
        return;
    }
    level = uk_hal_batt_level(k);
    if (level == (int32_t)0x80000000u) return;
    if (level >= (int32_t)uk_hal_state.charge_limit) {
        if (!uk_hal_state.charge_limit_notified) {
            uk_hal_state.charge_limit_notified = 1;
            uk_hal_emit(UK_HAL_POWER, UK_HAL_EV_THRESHOLD,
                        (uint32_t)level);
        }
    } else {
        uk_hal_state.charge_limit_notified = 0;  /* 回落重装 */
    }
}
static uint32_t uk_hal_charge_state(uk_kernel *k) {
    int32_t level = uk_hal_batt_level(k);
    if (!uk_hal_state.charging) return 0;        /* 未充电 */
    if (uk_hal_state.charge_limit <= 100 &&
        level != (int32_t)0x80000000u &&
        level >= (int32_t)uk_hal_state.charge_limit)
        return 2;                                /* 已达上限 */
    return 1;                                    /* 充电中 */
}

/* 满电阈值懒检测: 同充电上限口径; 未设 (255) 恒不发。 */
static void uk_hal_batt_full_check(uk_kernel *k) {
    int32_t level;
    if (uk_hal_state.batt_full_threshold > 100 ||
        !uk_hal_state.charging) {
        uk_hal_state.batt_full_notified = 0;
        return;
    }
    level = uk_hal_batt_level(k);
    if (level == (int32_t)0x80000000u) return;
    if (level >= (int32_t)uk_hal_state.batt_full_threshold) {
        if (!uk_hal_state.batt_full_notified) {
            uk_hal_state.batt_full_notified = 1;
            uk_hal_emit(UK_HAL_POWER, UK_HAL_EV_THRESHOLD,
                        (uint32_t)level);
        }
    } else {
        uk_hal_state.batt_full_notified = 0;  /* 回落重装 */
    }
}

/* 电量趋势采样: 每 power 事务一次 (脚本改电量下一次 power
 * 事务才被观测, 同懒检测口径); 缺席不采样不喂 0。 */
static void uk_hal_batt_trend_sample(uk_kernel *k) {
    int32_t level = uk_hal_batt_level(k);
    if (level == (int32_t)0x80000000u) return;
    if (!uk_hal_state.batt_trend_samples) {
        uk_hal_state.batt_trend_min = level;
        uk_hal_state.batt_trend_max = level;
        uk_hal_state.batt_trend_delta = 0;
    } else {
        uk_hal_state.batt_trend_delta =
            level - uk_hal_state.batt_trend_prev;
        if (level < uk_hal_state.batt_trend_min)
            uk_hal_state.batt_trend_min = level;
        if (level > uk_hal_state.batt_trend_max)
            uk_hal_state.batt_trend_max = level;
    }
    uk_hal_state.batt_trend_prev = level;
    uk_hal_state.batt_trend_samples++;
}

/* 有效音量基数派生: muted?0:volume*10*路由增益/1000 再乘
 * ducking/1000 (ducking 默认 1000 与旧派生逐值一致)。 */
static uint32_t uk_hal_audio_base(void) {
    uint32_t gain = uk_hal_state.route < 8
        ? uk_hal_state.audio_gain_permille[uk_hal_state.route]
        : 1000u;
    if (uk_hal_state.muted) return 0;
    {
        uint32_t base = uk_hal_state.volume * 10u * gain / 1000u *
                        uk_hal_state.audio_duck_permille / 1000u;
        if (uk_hal_state.audio_limiter &&
            base > uk_hal_state.audio_limiter)
            base = uk_hal_state.audio_limiter;  /* limiter 上限 */
        return base;
    }
}

/* x 通道钳制 (第十五阶段 D): 校准后按 max_abs 钳, 0=关直通。 */
static int32_t uk_hal_sensor_clamp(uint32_t id, int32_t x) {
    uint32_t c = id < 8 ? uk_hal_state.sensor_clamp_milli[id] : 0;
    if (!c) return x;
    if (x > (int32_t)c) return (int32_t)c;
    if (x < -(int32_t)c) return -(int32_t)c;
    return x;
}
static uint32_t uk_hal_alloc_total(void) {
    uint32_t i, total = 0;
    for (i = 0; i < 16; i++)
        if (uk_hal_state.buffers[i].used)
            total += uk_hal_state.buffers[i].alloc_bytes;
    return total;
}
static int uk_hal_alloc_quota_ok(uint32_t new_alloc) {
    return !uk_hal_state.alloc_quota_bytes ||
           uk_hal_alloc_total() + new_alloc <=
               uk_hal_state.alloc_quota_bytes;
}
static uint32_t uk_hal_visible_count(void) {
    uint32_t j, n = 0;
    for (j = 0; j < uk_hal_state.layer_count && j < 64; j++)
        if ((uk_hal_state.layer_visible_mask >> j) & 1u) n++;
    return n;
}
static int uk_hal_key_expired(uint32_t slot) {
    return uk_hal_state.keys[slot].expiry_age &&
           uk_hal_state.tick - uk_hal_state.keys[slot].created_tick >=
               uk_hal_state.keys[slot].expiry_age;
}

static uint32_t uk_hal_arg(const uint8_t *data, uint32_t dsz, uint32_t idx) {
    uint32_t v = 0;
    if (data && dsz >= (idx + 1) * 4) memcpy(&v, data + idx * 4, 4);
    return v;
}

/* HAL 分派: uk_a17_try_dispatch 的 hwbinder 分支调用。
 * 返回 1=已处理, 0=非 HAL 节点 (调用方走既有队列)。
 * total_calls 为 uk_a17 全局计数 (INFO vals[4] 旧形保持)。 */
static UK_HAL_UNUSED int uk_hal_try_dispatch(uk_kernel *k, uint32_t fd,
                               uk_bnode *nd, uint32_t code, uint32_t flags,
                               const uint8_t *data, uint32_t dsz,
                               uk_brw *w, uint32_t total_calls) {
    uint32_t svc, vals[8], n = 0, i;
    int failed = 0;               /* 协议级失败 -> FAILED_REPLY */
    int32_t err = 0;              /* 方法级失败 -> vals[0]=-errno */
    if (!nd || uk_hal_state.owner != k || uk_hal_state.mode == 0)
        return 0;
    for (svc = 0; svc < UK_HAL_NSVCS; svc++)
        if (!strcmp(nd->name, uk_hal_names[svc])) break;
    if (svc == UK_HAL_NSVCS) return 0;
    uk_hal_state.calls[svc]++;
    uk_hal_state.tick++;          /* 逻辑时钟: 每 HAL 分派 +1 */
    memset(vals, 0, sizeof(vals));
    if (svc == UK_HAL_THERMAL) uk_hal_thermal_check(k);
    if (svc == UK_HAL_POWER) {
        uk_hal_batt_trend_sample(k);
        uk_hal_batt_low_check(k);
        uk_hal_charge_check(k);
        uk_hal_batt_full_check(k);
    }

    if (code == 1) {              /* INFO (旧形兼容 + mode/state0) */
        vals[0] = 37; vals[1] = 0x8000u | svc;
        vals[2] = (uint32_t)uk_hal_state.mode; vals[3] = svc;
        vals[4] = total_calls; vals[5] = uk_hal_state0(k, svc);
        n = 6;
        goto out;
    }
    if (code == 2) {              /* GET_STATE */
        vals[1] = (uint32_t)uk_hal_state.mode;
        vals[2] = uk_hal_present(k, svc);
        vals[3] = uk_hal_state0(k, svc);
        vals[4] = uk_hal_state.calls[svc];
        vals[5] = uk_hal_state.errors[svc];
        n = 6;
        goto out;
    }
    if (code == 3) {              /* SUBSCRIBE{cb_handle} */
        if (dsz < 4) { failed = 1; goto out; }
        uk_hal_state.sub[svc].active = 1;
        uk_hal_state.sub[svc].fd = fd;
        uk_hal_state.sub[svc].cb_handle = uk_hal_arg(data, dsz, 0);
        vals[1] = 1; vals[2] = uk_hal_pending(svc); n = 3;
        goto out;
    }
    if (code == 4) {              /* POLL_EVENT */
        uint32_t ev[4];
        if (!uk_hal_state.sub[svc].active) err = -UK_EINVAL;
        else if (!uk_hal_pop_event(svc, ev)) err = -UK_EAGAIN;
        else {
            vals[1] = ev[0]; vals[2] = ev[1];
            vals[3] = ev[2]; vals[4] = ev[3];
        }
        n = 5;
        goto out;
    }
    if (code == 5) {              /* UNSUBSCRIBE (队列保留不丢) */
        vals[1] = uk_hal_state.sub[svc].active ? 1u : 0u;
        uk_hal_state.sub[svc].active = 0;
        n = 2;
        goto out;
    }
    if (code == 6) {              /* PROFILE: Android17/API37 对账 */
        uint32_t prof_api = k->prof ? (uint32_t)k->prof->api : 0u;
        vals[1] = 37;             /* UK_A17_API / profiles.json api */
        vals[2] = prof_api;
        vals[3] = prof_api == 37u ? 1u : 0u;
        vals[4] = 33;             /* policyvers (profiles.json) */
        vals[5] = 202604;         /* sepolicy (profiles.json) */
        vals[6] = (6u << 16) | 18u;  /* kernel 6.18 */
        vals[7] = (uint32_t)uk_hal_state.mode |
                  (uk_hal_present(k, svc) << 8) |
                  ((uint32_t)uk_hal_state.seeded << 16);
        n = 8;
        goto out;
    }
    if (code == 7) {              /* EVENT_STATE 时序可观察面 */
        uint32_t age = 0;
        for (i = 0; i < uk_hal_state.ev_len; i++) {
            uint32_t at = (uk_hal_state.ev_head + i) % 32;
            if (uk_hal_state.evq[at].svc == svc) {
                age = uk_hal_state.tick - uk_hal_state.evq[at].tick;
                break;
            }
        }
        vals[1] = uk_hal_pending(svc);
        vals[2] = uk_hal_state.ev_seq;
        vals[3] = uk_hal_state.ev_dropped;
        vals[4] = uk_hal_state.sub[svc].active ? 1u : 0u;
        vals[5] = uk_hal_state.tick;
        vals[6] = age;
        vals[7] = uk_hal_state.ev_len;
        n = 8;
        goto out;
    }

    if (code == 8) {              /* PROFILE2: api37 更深对账 */
        uint32_t prof_api = k->prof ? (uint32_t)k->prof->api : 0u;
        vals[1] = 10;             /* classes 数 (含 memfd_file) */
        vals[2] = 14;             /* features 数 */
        vals[3] = 0x3fu;          /* exp|gki|memfd|ion_rm|16kb|compat */
        vals[4] = 4096;           /* page_size.default (非 16K 推导) */
        vals[5] = 248;            /* seccomp common_allow_count */
        vals[6] = 227;            /* seccomp app_allow_count */
        vals[7] = (uint32_t)uk_hal_state.mode |
                  (uk_hal_present(k, svc) << 8) |
                  ((uint32_t)uk_hal_state.seeded << 16) |
                  ((prof_api == 37u ? 1u : 0u) << 24);
        n = 8;
        goto out;
    }
    if (code == 9) {              /* MODEL_INFO 模型值机读标注 */
        vals[1] = 11;             /* 阶段号 */
        vals[2] = (uint32_t)uk_hal_state.mode;
        vals[3] = uk_hal_present(k, svc);
        vals[4] = (uint32_t)uk_hal_state.seeded;
        vals[5] = svc;
        vals[6] = uk_hal_state0(k, svc);
        vals[7] = 3;              /* bit0 模型非真机 bit1 只放行 */
        n = 8;
        goto out;
    }

    switch (svc) {
    case UK_HAL_LIGHTS:
        if (code == 10) {         /* GET_LIGHTS */
            vals[1] = uk_hal_lights_count(k);
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_state.notif_color;
            vals[4] = uk_hal_state.brightness ? 1u : 0u;
            vals[5] = uk_hal_state.notif_color ? 1u : 0u;
            n = 6;
        } else if (code == 11) {  /* SET_BRIGHTNESS{0..255} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (v > 255) err = -UK_EINVAL;
            else {
                uk_hal_state.fade_active = 0;  /* 手动覆盖取消 fade */
                uk_hal_state.auto_brightness = 0;  /* 手动退出自动 */
                uk_hal_set_brightness(v);
                uk_hal_emit(svc, UK_HAL_EV_STATE,
                            uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.brightness;
            vals[2] = uk_hal_state.ev_seq; n = 3;
        } else if (code == 12) {  /* SET_NOTIFICATION{color,on,off} */
            uint32_t color, on, off;
            if (dsz < 12) { failed = 1; break; }
            color = uk_hal_arg(data, dsz, 0);
            on = uk_hal_arg(data, dsz, 1);
            off = uk_hal_arg(data, dsz, 2);
            if (uk_hal_lights_count(k) < 2) err = -UK_ENODEV;
            else if (on > 60000 || off > 60000) err = -UK_EINVAL;
            else {
                uk_hal_state.led_color = color;
                uk_hal_state.led_brightness = 255;
                uk_hal_state.notif_color = color;
                uk_hal_state.notif_on_ms = on;
                uk_hal_state.notif_off_ms = off;
                uk_hal_state.led_phase_on = 1;
                uk_hal_state.led_phase_elapsed_ms = 0;
                uk_hal_emit(svc, UK_HAL_EV_STATE, color);
            }
            vals[1] = uk_hal_state.notif_color;
            vals[2] = uk_hal_state.notif_on_ms;
            vals[3] = uk_hal_state.notif_off_ms; n = 4;
        } else if (code == 13) {  /* GET_LIGHT{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_lights_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id; vals[2] = id;  /* type: 0背光 1通知 */
                vals[3] = id == 0 ? uk_hal_state.brightness
                                  : uk_hal_state.notif_color;
            }
            n = 4;
        } else if (code == 14) {  /* SET_BACKLIGHT{permille 0..1000} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (v > 1000) err = -UK_EINVAL;
            else {
                uk_hal_state.fade_active = 0;  /* 手动覆盖取消 fade */
                uk_hal_state.auto_brightness = 0;  /* 手动退出自动 */
                uk_hal_state.backlight_permille = v;
                uk_hal_state.brightness = (v * 255u + 500u) / 1000u;
                if (uk_hal_state.brightness >
                        uk_hal_state.brightness_limit)
                    uk_hal_set_brightness(
                        uk_hal_state.brightness_limit);
                else if (uk_hal_state.brightness <
                         uk_hal_state.brightness_floor)
                    uk_hal_set_brightness(
                        uk_hal_state.brightness_floor);
                uk_hal_emit(svc, UK_HAL_EV_STATE,
                            uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.backlight_permille;
            vals[2] = uk_hal_state.brightness; n = 3;
        } else if (code == 15) {  /* GET_BACKLIGHT */
            vals[1] = uk_hal_lights_count(k);
            vals[2] = uk_hal_state.backlight_permille;
            vals[3] = uk_hal_state.brightness;
            vals[4] = uk_hal_state.brightness ? 1u : 0u;
            n = 5;
        } else if (code == 16) {  /* SET_LED{color,brightness0..255} */
            uint32_t color, b;
            if (dsz < 8) { failed = 1; break; }
            color = uk_hal_arg(data, dsz, 0);
            b = uk_hal_arg(data, dsz, 1);
            if (uk_hal_lights_count(k) < 2) err = -UK_ENODEV;
            else if (b > 255) err = -UK_EINVAL;
            else {
                uk_hal_state.led_color = color;
                uk_hal_state.led_brightness = b;
                uk_hal_state.led_phase_on = 1;
                uk_hal_state.led_phase_elapsed_ms = 0;
                uk_hal_state.notif_color = uk_hal_led_effective();
                uk_hal_emit(svc, UK_HAL_EV_STATE,
                            uk_hal_state.notif_color);
            }
            vals[1] = uk_hal_state.notif_color;
            vals[2] = uk_hal_state.led_brightness; n = 3;
        } else if (code == 17) {  /* GET_LED */
            vals[1] = uk_hal_lights_count(k) >= 2 ? 1u : 0u;
            vals[2] = uk_hal_state.led_color;
            vals[3] = uk_hal_state.led_brightness;
            vals[4] = uk_hal_state.notif_color;
            vals[5] = uk_hal_state.notif_on_ms;
            vals[6] = uk_hal_state.notif_off_ms;
            n = 7;
        } else if (code == 18) {  /* BLINK_TICK{ms} 闪烁相位推进:
                                   * on/off 周期模型时钟 (非硬件
                                   * PWM), 相位翻转才发事件;
                                   * 未设 on/off 时相位恒 on */
            uint32_t ms = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (uk_hal_lights_count(k) < 2) err = -UK_ENODEV;
            else if (!ms || ms > 60000) err = -UK_EINVAL;
            else if (uk_hal_state.notif_on_ms &&
                     uk_hal_state.notif_off_ms) {
                uint32_t left = ms;
                while (left) {
                    uint32_t span = uk_hal_state.led_phase_on
                        ? uk_hal_state.notif_on_ms
                        : uk_hal_state.notif_off_ms;
                    uint32_t remain = span -
                        uk_hal_state.led_phase_elapsed_ms;
                    if (left < remain) {
                        uk_hal_state.led_phase_elapsed_ms += left;
                        left = 0;
                    } else {
                        left -= remain;
                        uk_hal_state.led_phase_on ^= 1u;
                        uk_hal_state.led_phase_elapsed_ms = 0;
                        uk_hal_emit(svc, UK_HAL_EV_STATE,
                                    uk_hal_state.led_phase_on
                                    ? uk_hal_led_effective() : 0u);
                    }
                }
            }
            vals[1] = uk_hal_state.led_phase_on;
            vals[2] = uk_hal_state.led_phase_on
                ? uk_hal_led_effective() : 0u;
            vals[3] = uk_hal_state.led_phase_elapsed_ms;
            vals[4] = uk_hal_state.notif_on_ms;
            vals[5] = uk_hal_state.notif_off_ms;
            n = 6;
        } else if (code == 19) {  /* FADE_TO{target,steps} 亮度
                                   * fade 计划模型 (非硬件 PWM
                                   * 斜坡); 步进由 FADE_TICK 推进,
                                   * 计划本身不发事件 */
            uint32_t target, steps;
            if (dsz < 8) { failed = 1; break; }
            target = uk_hal_arg(data, dsz, 0);
            steps = uk_hal_arg(data, dsz, 1);
            if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (target > 255 || !steps || steps > 100)
                err = -UK_EINVAL;
            else {
                uk_hal_state.auto_brightness = 0;  /* 手动退出自动 */
                uk_hal_state.fade_active = 1;
                uk_hal_state.fade_from = uk_hal_state.brightness;
                uk_hal_state.fade_target = target;
                uk_hal_state.fade_steps = steps;
                uk_hal_state.fade_done = 0;
            }
            vals[1] = uk_hal_state.fade_from;
            vals[2] = uk_hal_state.fade_target;
            vals[3] = uk_hal_state.fade_steps;
            vals[4] = uk_hal_state.fade_active;
            n = 5;
        } else if (code == 20) {  /* FADE_TICK 步进一步: 线性插值
                                   * (终点精确落 target), 同步
                                   * permille, 每步一 STATE 事件 */
            if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (!uk_hal_state.fade_active) err = -UK_EAGAIN;
            else {
                int32_t from = (int32_t)uk_hal_state.fade_from;
                int32_t delta = (int32_t)uk_hal_state.fade_target -
                                from;
                uk_hal_state.fade_done++;
                if (uk_hal_state.fade_done >=
                        uk_hal_state.fade_steps) {
                    uk_hal_state.fade_done = uk_hal_state.fade_steps;
                    uk_hal_state.fade_active = 0;
                    uk_hal_set_brightness(uk_hal_state.fade_target);
                } else {
                    uk_hal_set_brightness((uint32_t)(from +
                        delta * (int32_t)uk_hal_state.fade_done /
                        (int32_t)uk_hal_state.fade_steps));
                }
                uk_hal_emit(svc, UK_HAL_EV_STATE,
                            uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.brightness;
            vals[2] = uk_hal_state.backlight_permille;
            vals[3] = uk_hal_state.fade_done;
            vals[4] = uk_hal_state.fade_steps -
                      uk_hal_state.fade_done;
            vals[5] = uk_hal_state.fade_active;
            n = 6;
        } else if (code == 21) {  /* GET_FADE */
            vals[1] = uk_hal_state.fade_active;
            vals[2] = uk_hal_state.fade_from;
            vals[3] = uk_hal_state.fade_target;
            vals[4] = uk_hal_state.fade_steps;
            vals[5] = uk_hal_state.fade_done;
            vals[6] = uk_hal_state.brightness;
            vals[7] = uk_hal_lights_count(k);
            n = 8;
        } else if (code == 22) {  /* SET_AMBIENT_LUX{lux} 环境光
                                   * 模型读数 (非真机光感); 自动
                                   * 开时按曲线推亮度, 变化才发
                                   * STATE 事件, 关时只存读数 */
            uint32_t lux = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (lux > 100000) err = -UK_ERANGE;
            else {
                uint32_t a = uk_hal_state.ambient_filter_permille;
                uk_hal_state.ambient_lux =
                    (uk_hal_state.ambient_lux * (1000u - a) +
                     lux * a) / 1000u;  /* EMA, a=1000 直通 */
                if (uk_hal_state.auto_brightness &&
                    uk_hal_apply_auto())
                    uk_hal_emit(svc, UK_HAL_EV_STATE,
                                uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.ambient_lux;
            vals[2] = uk_hal_state.auto_brightness;
            vals[3] = uk_hal_state.brightness;
            vals[4] = uk_hal_auto_target();
            n = 5;
        } else if (code == 23) {  /* SET_AUTO_BRIGHTNESS{0/1}:
                                   * 开启立即按当前环境光落曲线;
                                   * 关闭保持当前亮度转手动 */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (v > 1) err = -UK_EINVAL;
            else {
                uk_hal_state.auto_brightness = v;
                if (v) uk_hal_apply_auto();
                uk_hal_emit(svc, UK_HAL_EV_STATE,
                            uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.auto_brightness;
            vals[2] = uk_hal_state.ambient_lux;
            vals[3] = uk_hal_state.brightness;
            vals[4] = uk_hal_auto_target();
            n = 5;
        } else if (code == 24) {  /* GET_AUTO_BRIGHTNESS 全量读法 */
            vals[1] = uk_hal_state.auto_brightness;
            vals[2] = uk_hal_state.ambient_lux;
            vals[3] = uk_hal_state.brightness;
            vals[4] = uk_hal_auto_target();
            vals[5] = uk_hal_lights_count(k);
            vals[6] = uk_hal_state.fade_active;
            vals[7] = uk_hal_state.backlight_permille;
            n = 8;
        } else if (code == 25) {  /* SET_BRIGHTNESS_LIMIT{v}
                                   * 亮度上限模型 (16..255,
                                   * 0=清除回 255): 当前亮度超限
                                   * 当场钳制并发 STATE; 自动开
                                   * 且上限抬高时按曲线回升 */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (v && (v < 16 || v > 255)) err = -UK_ERANGE;
            else if (v && v < uk_hal_state.brightness_floor)
                err = -UK_ERANGE;  /* 上限不得低于已设下限 */
            else {
                uint32_t before = uk_hal_state.brightness;
                uk_hal_state.brightness_limit = v ? v : 255u;
                if (uk_hal_state.brightness >
                        uk_hal_state.brightness_limit)
                    uk_hal_set_brightness(
                        uk_hal_state.brightness_limit);
                else if (uk_hal_state.auto_brightness)
                    uk_hal_apply_auto();
                if (uk_hal_state.brightness != before)
                    uk_hal_emit(svc, UK_HAL_EV_STATE,
                                uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.brightness_limit;
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_auto_target();
            vals[4] = uk_hal_state.auto_brightness;
            vals[5] = uk_hal_lights_count(k);
            n = 6;
        } else if (code == 26) {  /* SET_AMBIENT_FILTER{alpha}
                                   * 环境光 EMA 滤波系数模型
                                   * (0..1000 permille; 1000 直
                                   * 通默认, 0 冻结读数); 改系数
                                   * 本身不重算已有读数 */
            uint32_t a = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (a > 1000) err = -UK_ERANGE;
            else {
                uk_hal_state.ambient_filter_permille = a;
                uk_hal_emit(svc, UK_HAL_EV_STATE, a);
            }
            vals[1] = uk_hal_state.ambient_filter_permille;
            vals[2] = uk_hal_state.ambient_lux;
            vals[3] = uk_hal_state.brightness;
            vals[4] = uk_hal_auto_target();
            n = 5;
        } else if (code == 27) {  /* GET_LIGHTS2 聚合对账:
                                   * 上限/滤波/自动/环境光同源 */
            vals[1] = uk_hal_lights_count(k);
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_state.backlight_permille;
            vals[4] = uk_hal_state.brightness_limit;
            vals[5] = uk_hal_state.ambient_filter_permille;
            vals[6] = uk_hal_state.ambient_lux;
            vals[7] = uk_hal_state.auto_brightness;
            n = 8;
        } else if (code == 28) {  /* SET_BRIGHTNESS_FLOOR{v}
                                   * 亮度下限模型 (0=清除,
                                   * 1..limit): 下限高于当前
                                   * 亮度当场抬升并发 STATE;
                                   * 手动设低被钳到下限 */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_lights_count(k)) err = -UK_ENODEV;
            else if (v > uk_hal_state.brightness_limit)
                err = -UK_ERANGE;
            else {
                uint32_t before = uk_hal_state.brightness;
                uk_hal_state.brightness_floor = v;
                if (uk_hal_state.brightness < v)
                    uk_hal_set_brightness(v);
                if (uk_hal_state.brightness != before)
                    uk_hal_emit(svc, UK_HAL_EV_STATE,
                                uk_hal_state.brightness);
            }
            vals[1] = uk_hal_state.brightness_floor;
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_state.brightness_limit;
            vals[4] = uk_hal_state.backlight_permille;
            n = 5;
        } else if (code == 29) {  /* GET_BRIGHTNESS_RANGE */
            vals[1] = uk_hal_lights_count(k);
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_state.brightness_floor;
            vals[4] = uk_hal_state.brightness_limit;
            vals[5] = uk_hal_state.backlight_permille;
            vals[6] = uk_hal_auto_target();
            vals[7] = uk_hal_state.auto_brightness;
            n = 8;
        } else if (code == 30) {  /* GET_LIGHTS3 聚合对账 */
            vals[1] = uk_hal_lights_count(k);
            vals[2] = uk_hal_state.brightness;
            vals[3] = uk_hal_led_effective();
            vals[4] = uk_hal_state.led_brightness;
            vals[5] = uk_hal_state.fade_active;
            vals[6] = uk_hal_state.brightness_floor |
                      (uk_hal_state.brightness_limit << 8);
            vals[7] = uk_hal_state.ambient_lux;
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_THERMAL:
        if (code == 10) {         /* GET_TEMPERATURES */
            int present = uk_hal_thermal_present(k);
            uint32_t st = (uint32_t)k->periph_thermal_status;
            vals[1] = present ? 1u : 0u;
            vals[2] = present
                ? (uint32_t)(k->periph_present ? k->periph_thermal_mc
                                               : 25000)
                : 0x80000000u;    /* absent 不喂 0 冒充温度 */
            vals[3] = st;
            vals[4] = present
                ? (st >= 7 ? 0u : 1000u - st * 150u)  /* 模型 headroom */
                : 0x80000000u;
            n = 5;
        } else if (code == 11) {  /* GET_STATUS */
            vals[1] = (uint32_t)k->periph_thermal_status;
            vals[2] = uk_hal_thermal_present(k) ? 1u : 0u;
            vals[3] = vals[2]
                ? (uint32_t)(k->periph_present ? k->periph_thermal_mc
                                               : 25000)
                : 0x80000000u;
            n = 4;
        } else if (code == 12) {  /* SET_THRESHOLD{status 0..6} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (v > 6) err = -UK_EINVAL;
            else {
                uk_hal_state.thermal_threshold = v;
                uk_hal_state.thermal_notified = 0;
                uk_hal_thermal_check(k);
            }
            vals[1] = uk_hal_state.thermal_threshold; n = 2;
        } else if (code == 13) {  /* GET_ZONE{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k) || id != 0)
                err = -UK_ENOENT;
            else {
                vals[1] = 0;
                vals[2] = (uint32_t)(k->periph_present
                    ? k->periph_thermal_mc : 25000);
                vals[3] = (uint32_t)k->periph_thermal_status;
            }
            n = 4;
        } else if (code == 14) {  /* GET_THRESHOLD_STATE */
            vals[1] = uk_hal_state.thermal_threshold;
            vals[2] = uk_hal_state.thermal_notified ? 1u : 0u;
            vals[3] = (uint32_t)k->periph_thermal_status;
            vals[4] = uk_hal_thermal_present(k) ? 1u : 0u;
            n = 5;
        } else if (code == 15) {  /* GET_THERMAL2 全量模型读法 */
            int32_t mc = uk_hal_thermal_mc(k);
            uint32_t st = (uint32_t)k->periph_thermal_status;
            vals[1] = uk_hal_thermal_present(k) ? 1u : 0u;
            vals[2] = (uint32_t)mc;
            vals[3] = st;
            vals[4] = vals[1]
                ? (st >= 7 ? 0u : 1000u - st * 150u)
                : 0x80000000u;
            vals[5] = (uint32_t)uk_hal_state.thermal_threshold_mc;
            vals[6] = uk_hal_state.thermal_mc_notified ? 1u : 0u;
            vals[7] = uk_hal_state.thermal_threshold;
            n = 8;
        } else if (code == 16) {  /* SET_THRESHOLD_MC{mc} 温度阈值:
                                   * 与 status 阈值独立, 懒检测同
                                   * uk_hal_thermal_check, 回落重装 */
            int32_t mc = (int32_t)uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (mc < -40000 || mc > 125000) err = -UK_ERANGE;
            else {
                uk_hal_state.thermal_threshold_mc = mc;
                uk_hal_state.thermal_mc_notified = 0;
                uk_hal_thermal_check(k);
            }
            vals[1] = (uint32_t)uk_hal_state.thermal_threshold_mc;
            vals[2] = uk_hal_state.thermal_mc_notified ? 1u : 0u;
            vals[3] = (uint32_t)uk_hal_thermal_mc(k);
            n = 4;
        } else if (code == 17) {  /* SET_HYSTERESIS_MC{mc} mC 阈值
                                   * 重装迟滞: 回落须 < threshold-
                                   * hysteresis 才重装, 防阈值附近
                                   * 抖动重复事件 (模型语义) */
            int32_t hyst = (int32_t)uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (hyst < 0 || hyst > 20000) err = -UK_ERANGE;
            else {
                uk_hal_state.thermal_hysteresis_mc = (uint32_t)hyst;
                uk_hal_thermal_check(k);
            }
            vals[1] = uk_hal_state.thermal_hysteresis_mc;
            vals[2] = (uint32_t)uk_hal_state.thermal_threshold_mc;
            vals[3] = uk_hal_state.thermal_mc_notified ? 1u : 0u;
            vals[4] = (uint32_t)uk_hal_thermal_mc(k);
            n = 5;
        } else if (code == 18) {  /* CLEAR_THRESHOLDS{mask} 1=status
                                   * 阈值 2=mC 阈值 3=两者; 清后
                                   * notified 复位, 不再发跨越事件 */
            uint32_t mask = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (!mask || mask > 3) err = -UK_EINVAL;
            else {
                if (mask & 1u) {
                    uk_hal_state.thermal_threshold = 0xffffffffu;
                    uk_hal_state.thermal_notified = 0;
                }
                if (mask & 2u) {
                    uk_hal_state.thermal_threshold_mc =
                        (int32_t)0x80000000u;
                    uk_hal_state.thermal_mc_notified = 0;
                }
            }
            vals[1] = uk_hal_state.thermal_threshold;
            vals[2] = (uint32_t)uk_hal_state.thermal_threshold_mc;
            vals[3] = uk_hal_state.thermal_hysteresis_mc;
            n = 4;
        } else if (code == 19) {  /* SET_COOLING{0..5} 冷却等级
                                   * 模型 (非真机 cooling device);
                                   * 有效 headroom 随等级派生 */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            uint32_t st = (uint32_t)k->periph_thermal_status;
            uint32_t base = st >= 7 ? 0u : 1000u - st * 150u;
            uint32_t eff = base + uk_hal_state.cooling_level * 50u;
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (v > 5) err = -UK_ERANGE;
            else if (uk_hal_state.cooling_auto) err = -UK_EBUSY;
            else {
                uk_hal_state.cooling_level = v;
                eff = base + v * 50u;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            if (eff > 1000) eff = 1000;
            vals[1] = uk_hal_state.cooling_level;
            vals[2] = eff;
            vals[3] = (uint32_t)uk_hal_thermal_mc(k);
            n = 4;
        } else if (code == 20) {  /* GET_COOLING */
            uint32_t st = (uint32_t)k->periph_thermal_status;
            int present = uk_hal_thermal_present(k);
            uint32_t base = st >= 7 ? 0u : 1000u - st * 150u;
            uint32_t eff = base + uk_hal_state.cooling_level * 50u;
            if (eff > 1000) eff = 1000;
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state.cooling_level;
            vals[3] = 5;          /* 模型最大冷却等级 */
            vals[4] = present ? eff : 0x80000000u;
            vals[5] = present ? base : 0x80000000u;
            vals[6] = (uint32_t)uk_hal_thermal_mc(k);
            vals[7] = st;
            n = 8;
        } else if (code == 21) {  /* GET_THERMAL_STATS 聚合对账:
                                   * 峰值/跨越/冷却/阈值同源汇总 */
            vals[1] = uk_hal_thermal_present(k) ? 1u : 0u;
            vals[2] = (uint32_t)uk_hal_state.thermal_peak_mc;
            vals[3] = (uint32_t)uk_hal_thermal_mc(k);
            vals[4] = uk_hal_state.thermal_mc_crossings;
            vals[5] = uk_hal_state.cooling_level;
            vals[6] = (uint32_t)uk_hal_state.thermal_threshold_mc;
            vals[7] = uk_hal_state.thermal_hysteresis_mc;
            n = 8;
        } else if (code == 22) {  /* SET_COOLING_AUTO{en,target}
                                   * 自动冷却控制器开关/目标:
                                   * 开启当场按当前温度评估
                                   * (level 变化发 STATE); 关闭
                                   * 保持当前 level 转手动 */
            uint32_t en;
            int32_t target;
            if (dsz < 8) { failed = 1; break; }
            en = uk_hal_arg(data, dsz, 0);
            target = (int32_t)uk_hal_arg(data, dsz, 1);
            if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (en > 1) err = -UK_EINVAL;
            else if (target < -40000 || target > 125000)
                err = -UK_ERANGE;
            else {
                uk_hal_state.cooling_auto = en;
                uk_hal_state.cooling_auto_target_mc = target;
                if (en) uk_hal_thermal_check(k);
            }
            vals[1] = uk_hal_state.cooling_auto;
            vals[2] = (uint32_t)uk_hal_state.cooling_auto_target_mc;
            vals[3] = uk_hal_state.cooling_level;
            vals[4] = (uint32_t)uk_hal_thermal_mc(k);
            n = 5;
        } else if (code == 23) {  /* GET_COOLING_AUTO */
            uint32_t st = (uint32_t)k->periph_thermal_status;
            int present = uk_hal_thermal_present(k);
            uint32_t base = st >= 7 ? 0u : 1000u - st * 150u;
            uint32_t eff = base + uk_hal_state.cooling_level * 50u;
            if (eff > 1000) eff = 1000;
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state.cooling_auto;
            vals[3] = (uint32_t)uk_hal_state.cooling_auto_target_mc;
            vals[4] = uk_hal_state.cooling_level;
            vals[5] = (uint32_t)uk_hal_thermal_mc(k);
            vals[6] = present ? eff : 0x80000000u;
            vals[7] = st;
            n = 8;
        } else if (code == 24) {  /* GET_THERMAL_STATS2 聚合:
                                   * 峰值/跨越/冷却/自动同源 */
            vals[1] = uk_hal_thermal_present(k) ? 1u : 0u;
            vals[2] = (uint32_t)uk_hal_state.thermal_peak_mc;
            vals[3] = (uint32_t)uk_hal_thermal_mc(k);
            vals[4] = uk_hal_state.thermal_mc_crossings;
            vals[5] = uk_hal_state.cooling_level;
            vals[6] = uk_hal_state.cooling_auto;
            vals[7] = (uint32_t)uk_hal_state.cooling_auto_target_mc;
            n = 8;
        } else if (code == 25) {  /* GET_THERMAL_SAMPLES 采样
                                   * 统计 (含本事务入口样本;
                                   * 缺席 MIN_VALUE 不喂 0) */
            int present = uk_hal_thermal_present(k);
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state.thermal_sample_count;
            vals[3] = present && uk_hal_state.thermal_sample_count
                ? (uint32_t)uk_hal_state.thermal_min_mc
                : 0x80000000u;
            vals[4] = present && uk_hal_state.thermal_sample_count
                ? (uint32_t)(uk_hal_state.thermal_sum_mc /
                             uk_hal_state.thermal_sample_count)
                : 0x80000000u;
            vals[5] = (uint32_t)uk_hal_state.thermal_peak_mc;
            vals[6] = (uint32_t)uk_hal_thermal_mc(k);
            vals[7] = uk_hal_state.thermal_mc_crossings;
            n = 8;
        } else if (code == 26) {  /* RESET_THERMAL_STATS 清
                                   * 采样/峰值/跨越 (本事务
                                   * 入口样本一并清, 下一事务
                                   * 重新采样) */
            if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else {
                uk_hal_state.thermal_sample_count = 0;
                uk_hal_state.thermal_sum_mc = 0;
                uk_hal_state.thermal_min_mc = 0x7fffffff;
                uk_hal_state.thermal_peak_mc = (int32_t)0x80000000u;
                uk_hal_state.thermal_mc_crossings = 0;
                uk_hal_emit(svc, UK_HAL_EV_STATE, 0);
            }
            vals[1] = uk_hal_thermal_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state.thermal_sample_count;
            vals[3] = (uint32_t)uk_hal_thermal_mc(k);
            n = 4;
        } else if (code == 27) {  /* SET_PEAK_ALARM_MC{mc}
                                   * 峰值告警阈值模型
                                   * (INT32_MIN=清除): 懒检测
                                   * 跨越入队 THRESHOLD */
            int32_t mc = (int32_t)uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_thermal_present(k)) err = -UK_ENODEV;
            else if (mc != (int32_t)0x80000000u &&
                     (mc < -40000 || mc > 125000))
                err = -UK_ERANGE;
            else {
                uk_hal_state.thermal_peak_alarm_mc = mc;
                uk_hal_state.thermal_peak_notified = 0;
                uk_hal_thermal_check(k);  /* 当场评估当前温度 */
            }
            vals[1] = (uint32_t)uk_hal_state.thermal_peak_alarm_mc;
            vals[2] = (uint32_t)uk_hal_thermal_mc(k);
            vals[3] = uk_hal_state.thermal_peak_notified ? 1u : 0u;
            n = 4;
        } else failed = 1;
        break;

    case UK_HAL_POWER:
        if (code == 10) {         /* GET_BATTERY */
            int present = uk_hal_power_present(k);
            vals[1] = present ? 1u : 0u;
            vals[2] = present
                ? (uint32_t)(k->periph_present ? k->periph_batt : 100)
                : 0x80000000u;    /* MIN_VALUE 形态, 不返回 0 */
            vals[3] = uk_hal_state.charging;
            vals[4] = (uint32_t)k->periph_thermal_status;
            vals[5] = uk_hal_state.power_save;
            n = 6;
        } else if (code == 11) {  /* SET_CHARGING{0/1} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (v > 1) err = -UK_EINVAL;
            else {
                uk_hal_state.charging = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
                uk_hal_charge_check(k);  /* 未设上限时惰性 */
            }
            vals[1] = uk_hal_state.charging; n = 2;
        } else if (code == 12) {  /* ACQUIRE_WAKELOCK{id,timeout} */
            uint32_t id, slot = 8;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            for (i = 0; i < 8; i++) {
                if (uk_hal_state.wakelocks[i].used &&
                    uk_hal_state.wakelocks[i].id == id) slot = i;
                else if (!uk_hal_state.wakelocks[i].used && slot == 8)
                    slot = i;
            }
            if (slot == 8) err = -UK_ENOSPC;
            else {
                if (!uk_hal_state.wakelocks[slot].used) {
                    uk_hal_state.wakelocks[slot].used = 1;
                    uk_hal_state.wakelocks[slot].id = id;
                    uk_hal_state.wakelocks[slot].ref = 0;
                }
                uk_hal_state.wakelocks[slot].ref++;
                uk_hal_state.wakelocks[slot].timeout_ms =
                    uk_hal_arg(data, dsz, 1);
                uk_hal_state.wakelocks[slot].deadline_ms =
                    uk_hal_state.wakelocks[slot].timeout_ms
                    ? uk_hal_state.model_ms +
                      uk_hal_state.wakelocks[slot].timeout_ms
                    : 0;
                uk_hal_state.wl_acquires++;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = uk_hal_state0(k, svc); vals[2] = id; n = 3;
        } else if (code == 13) {  /* RELEASE_WAKELOCK{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            for (i = 0; i < 8; i++)
                if (uk_hal_state.wakelocks[i].used &&
                    uk_hal_state.wakelocks[i].id == id) {
                    found = 1;
                    if (--uk_hal_state.wakelocks[i].ref == 0)
                        uk_hal_state.wakelocks[i].used = 0;
                }
            if (!found) err = -UK_ENOENT;   /* 下溢显式错误 */
            else {
                uk_hal_state.wl_releases++;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = uk_hal_state0(k, svc); vals[2] = id; n = 3;
        } else if (code == 14) {  /* GET_WAKELOCKS */
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = uk_hal_state.wl_acquires;
            vals[3] = uk_hal_state.wl_releases;
            n = 4;
        } else if (code == 15) {  /* SET_POWER_SAVE{0/1} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (v > 1) err = -UK_EINVAL;
            else {
                uk_hal_state.power_save = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.power_save; n = 2;
        } else if (code == 16) {  /* VIBRATE{ms,amplitude} 执行器模型
                                   * (power 面, 非 vibrator HAL 节点;
                                   * 活跃中再震=替换, 同 VibratorService) */
            uint32_t ms, amp;
            if (dsz < 8) { failed = 1; break; }
            ms = uk_hal_arg(data, dsz, 0);
            amp = uk_hal_arg(data, dsz, 1);
            if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (!ms || ms > 10000 || !amp || amp > 255)
                err = -UK_EINVAL;
            else {
                uk_hal_state.vib_pat_active = 0;  /* 单发替换 pattern */
                uk_hal_state.vib_active = 1;
                uk_hal_state.vib_remaining_ms = ms;
                uk_hal_state.vib_amplitude = amp;
                uk_hal_state.vib_count++;
                uk_hal_state.vib_total_ms += ms;
                uk_hal_emit(svc, UK_HAL_EV_STATE, ms);
            }
            vals[1] = uk_hal_state.vib_remaining_ms;
            vals[2] = uk_hal_state.vib_amplitude;
            vals[3] = uk_hal_state.vib_count; n = 4;
        } else if (code == 17) {  /* VIBRATOR_CANCEL -> {0,was} */
            if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else {
                vals[1] = (uk_hal_state.vib_active ||
                           uk_hal_state.vib_pat_active) ? 1u : 0u;
                if (vals[1]) {
                    uk_hal_state.vib_active = 0;
                    uk_hal_state.vib_pat_active = 0;
                    uk_hal_state.vib_remaining_ms = 0;
                    uk_hal_emit(svc, UK_HAL_EV_STATE, 0);
                }
            }
            n = 2;
        } else if (code == 18) {  /* GET_VIBRATOR */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state.vib_active;
            vals[3] = uk_hal_state.vib_remaining_ms;
            vals[4] = uk_hal_state.vib_amplitude;
            vals[5] = uk_hal_state.vib_count;
            vals[6] = uk_hal_state.vib_total_ms;
            n = 7;
        } else if (code == 19) {  /* TICK{ms} 模型时钟推进: vibrator
                                   * 完成 + wakelock 超时到期 (逻辑
                                   * 时钟非硬件, 三态均可推进) */
            uint32_t ms = uk_hal_arg(data, dsz, 0), expired = 0;
            if (dsz < 4) failed = 1;
            else if (!ms || ms > 60000) err = -UK_EINVAL;
            else {
                uk_hal_state.model_ms += ms;
                if (uk_hal_state.vib_pat_active) {
                    uint32_t left = ms;
                    while (left && uk_hal_state.vib_pat_active) {
                        if (left < uk_hal_state.vib_remaining_ms) {
                            uk_hal_state.vib_remaining_ms -= left;
                            left = 0;
                        } else {
                            left -= uk_hal_state.vib_remaining_ms;
                            if (uk_hal_state.vib_pat_phase_on) {
                                if (uk_hal_state.vib_pat_repeats_left
                                        <= 1) {
                                    uk_hal_state.vib_pat_active = 0;
                                    uk_hal_state.vib_active = 0;
                                    uk_hal_state.vib_remaining_ms = 0;
                                    uk_hal_state.vib_pat_repeats_left
                                        = 0;
                                    uk_hal_emit(svc, UK_HAL_EV_STATE,
                                                0);
                                } else {
                                    uk_hal_state.vib_pat_repeats_left--;
                                    uk_hal_state.vib_pat_phase_on = 0;
                                    uk_hal_state.vib_active = 0;
                                    uk_hal_state.vib_remaining_ms =
                                        uk_hal_state.vib_pat_off_ms;
                                    uk_hal_emit(svc, UK_HAL_EV_STATE,
                                                0);
                                }
                            } else {
                                uk_hal_state.vib_pat_phase_on = 1;
                                uk_hal_state.vib_active = 1;
                                uk_hal_state.vib_remaining_ms =
                                    uk_hal_state.vib_pat_on_ms;
                                uk_hal_emit(svc, UK_HAL_EV_STATE,
                                            uk_hal_state.vib_pat_on_ms);
                            }
                        }
                    }
                } else if (uk_hal_state.vib_active) {
                    if (ms >= uk_hal_state.vib_remaining_ms) {
                        uk_hal_state.vib_active = 0;
                        uk_hal_state.vib_remaining_ms = 0;
                        uk_hal_emit(svc, UK_HAL_EV_STATE, 0);
                    } else {
                        uk_hal_state.vib_remaining_ms -= ms;
                    }
                }
                for (i = 0; i < 8; i++)
                    if (uk_hal_state.wakelocks[i].used &&
                        uk_hal_state.wakelocks[i].deadline_ms &&
                        uk_hal_state.model_ms >=
                            uk_hal_state.wakelocks[i].deadline_ms) {
                        uint32_t id = uk_hal_state.wakelocks[i].id;
                        uk_hal_state.wakelocks[i].used = 0;
                        uk_hal_state.wakelocks[i].ref = 0;
                        uk_hal_state.wakelocks[i].deadline_ms = 0;
                        expired++;
                        uk_hal_emit(svc, UK_HAL_EV_THRESHOLD, id);
                    }
            }
            vals[1] = uk_hal_state.model_ms;
            vals[2] = expired;
            vals[3] = uk_hal_state.vib_active;
            vals[4] = uk_hal_state.vib_remaining_ms;
            n = 5;
        } else if (code == 20) {  /* GET_BATTERY2 派生模型值:
                                   * voltage/health 为模型派生,
                                   * 非真机采样; 缺席全 MIN_VALUE */
            int present = uk_hal_power_present(k);
            int32_t level = present
                ? (k->periph_present ? k->periph_batt : 100)
                : (int32_t)0x80000000u;
            uint32_t st = (uint32_t)k->periph_thermal_status;
            vals[1] = present ? 1u : 0u;
            vals[2] = (uint32_t)level;
            vals[3] = present
                ? (uint32_t)(3300 + level * 9) : 0x80000000u;
            vals[4] = present ? (st >= 5 ? 3u : 1u) : 0x80000000u;
            vals[5] = (uint32_t)uk_hal_thermal_mc(k);
            vals[6] = uk_hal_state.charging;
            vals[7] = uk_hal_state.power_save;
            n = 8;
        } else if (code == 21) {  /* WAKELOCK_QUERY{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 8; i++)
                if (uk_hal_state.wakelocks[i].used &&
                    uk_hal_state.wakelocks[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.wakelocks[i].ref;
                    vals[3] = uk_hal_state.wakelocks[i].timeout_ms;
                    vals[4] = uk_hal_state.wakelocks[i].deadline_ms
                        ? (uk_hal_state.wakelocks[i].deadline_ms >
                           uk_hal_state.model_ms
                           ? uk_hal_state.wakelocks[i].deadline_ms -
                             uk_hal_state.model_ms : 0u)
                        : 0xffffffffu;  /* 无超时哨兵 */
                }
            if (!found) err = -UK_ENOENT;
            vals[5] = uk_hal_state.model_ms;
            n = 6;
        } else if (code == 22) {  /* VIBRATE_PATTERN{on,off,repeats}
                                   * 执行器 pattern 模型 (power 面,
                                   * 非 vibrator HAL 节点); TICK
                                   * 推进相位, 每相位一事件 */
            uint32_t on, off, reps;
            if (dsz < 12) { failed = 1; break; }
            on = uk_hal_arg(data, dsz, 0);
            off = uk_hal_arg(data, dsz, 1);
            reps = uk_hal_arg(data, dsz, 2);
            if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (!on || on > 10000 || !off || off > 10000 ||
                     !reps || reps > 100)
                err = -UK_EINVAL;
            else {
                uk_hal_state.vib_pat_active = 1;
                uk_hal_state.vib_pat_phase_on = 1;
                uk_hal_state.vib_pat_on_ms = on;
                uk_hal_state.vib_pat_off_ms = off;
                uk_hal_state.vib_pat_repeats_left = reps;
                uk_hal_state.vib_active = 1;
                uk_hal_state.vib_remaining_ms = on;
                uk_hal_state.vib_amplitude = 255;
                uk_hal_state.vib_count++;
                uk_hal_state.vib_total_ms += on * reps;
                uk_hal_emit(svc, UK_HAL_EV_STATE, on);
            }
            vals[1] = uk_hal_state.vib_pat_active;
            vals[2] = uk_hal_state.vib_pat_repeats_left;
            vals[3] = uk_hal_state.vib_remaining_ms;
            n = 4;
        } else if (code == 23) {  /* GET_PATTERN */
            vals[1] = uk_hal_state.vib_pat_active;
            vals[2] = uk_hal_state.vib_pat_phase_on;
            vals[3] = uk_hal_state.vib_remaining_ms;
            vals[4] = uk_hal_state.vib_pat_repeats_left;
            vals[5] = uk_hal_state.vib_pat_on_ms;
            vals[6] = uk_hal_state.vib_pat_off_ms;
            vals[7] = uk_hal_state.vib_amplitude;
            n = 8;
        } else if (code == 24) {  /* SET_BATTERY_LOW{pct} 0=清除
                                   * (阈值回 255 哨兵); 设后立即
                                   * 懒检测一次, 已低电量当场入队
                                   * THRESHOLD 事件 (模型值) */
            uint32_t pct = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (pct > 100) err = -UK_EINVAL;
            else {
                uk_hal_state.batt_low_threshold = pct ? pct : 255u;
                uk_hal_state.batt_low_notified = 0;
                uk_hal_batt_low_check(k);
            }
            vals[1] = uk_hal_state.batt_low_threshold;
            vals[2] = (uint32_t)uk_hal_batt_level(k);
            vals[3] = uk_hal_state.batt_low_notified ? 1u : 0u;
            n = 4;
        } else if (code == 25) {  /* GET_BATTERY_LOW */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state.batt_low_threshold;
            vals[3] = (uint32_t)uk_hal_batt_level(k);
            vals[4] = uk_hal_state.batt_low_notified ? 1u : 0u;
            vals[5] = uk_hal_state.charging;
            vals[6] = uk_hal_state.model_ms;
            n = 7;
        } else if (code == 26) {  /* GET_POWER_STATS 聚合对账面:
                                   * wakelock/vibrator/模型时钟/
                                   * charging/power_save 同源汇总 */
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = uk_hal_state.wl_acquires;
            vals[3] = uk_hal_state.wl_releases;
            vals[4] = uk_hal_state.vib_count;
            vals[5] = uk_hal_state.vib_total_ms;
            vals[6] = uk_hal_state.model_ms;
            vals[7] = uk_hal_state.charging |
                      (uk_hal_state.power_save << 8) |
                      (uk_hal_state.vib_active << 16) |
                      ((uk_hal_power_present(k) ? 1u : 0u) << 24);
            n = 8;
        } else if (code == 27) {  /* SET_CHARGE_LIMIT{pct} 50..100,
                                   * 0=清除 (回 255 哨兵); 设后立即
                                   * 懒检测, 已达上限当场入队
                                   * THRESHOLD (模型值非真机充电) */
            uint32_t pct = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (pct && (pct < 50 || pct > 100))
                err = -UK_ERANGE;
            else {
                uk_hal_state.charge_limit = pct ? pct : 255u;
                uk_hal_state.charge_limit_notified = 0;
                uk_hal_charge_check(k);
            }
            vals[1] = uk_hal_state.charge_limit;
            vals[2] = (uint32_t)uk_hal_batt_level(k);
            vals[3] = uk_hal_charge_state(k);
            vals[4] = uk_hal_state.charge_limit_notified ? 1u : 0u;
            n = 5;
        } else if (code == 28) {  /* GET_CHARGE_STATE */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state.charge_limit;
            vals[3] = (uint32_t)uk_hal_batt_level(k);
            vals[4] = uk_hal_state.charging;
            vals[5] = uk_hal_charge_state(k);
            vals[6] = uk_hal_state.charge_limit_notified ? 1u : 0u;
            vals[7] = uk_hal_state.power_save;
            n = 8;
        } else if (code == 29) {  /* LIST_WAKELOCKS{offset} 登记序
                                   * 枚举 (同 LIST_BUFFERS 口径) */
            uint32_t off = uk_hal_arg(data, dsz, 0), seen = 0;
            if (dsz < 4) { failed = 1; break; }
            if (off >= 8) err = -UK_EINVAL;
            else {
                vals[2] = 0xffffffffu;  /* 该位无 wakelock 哨兵 */
                for (i = 0; i < 8; i++)
                    if (uk_hal_state.wakelocks[i].used) {
                        if (seen == off) {
                            vals[2] = uk_hal_state.wakelocks[i].id;
                            vals[3] = uk_hal_state.wakelocks[i].ref;
                            vals[4] =
                                uk_hal_state.wakelocks[i].timeout_ms;
                            vals[5] =
                                uk_hal_state.wakelocks[i].deadline_ms
                                ? (uk_hal_state.wakelocks[i]
                                       .deadline_ms >
                                   uk_hal_state.model_ms
                                   ? uk_hal_state.wakelocks[i]
                                         .deadline_ms -
                                     uk_hal_state.model_ms : 0u)
                                : 0xffffffffu;
                        }
                        seen++;
                    }
            }
            vals[1] = uk_hal_state0(k, svc);
            vals[6] = off;
            vals[7] = uk_hal_state.model_ms;
            n = 8;
        } else if (code == 30) {  /* RENEW_WAKELOCK{id,timeout}
                                   * 只续已登记锁 (缺席 ENOENT
                                   * 不新建, 与 ACQUIRE 区分);
                                   * ref 不变, deadline 按模型
                                   * 时钟重算, 0=无超时 */
            uint32_t id, timeout;
            int found = 0;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            timeout = uk_hal_arg(data, dsz, 1);
            vals[2] = id;
            if (timeout > 3600000u) err = -UK_ERANGE;
            else {
                for (i = 0; i < 8; i++)
                    if (uk_hal_state.wakelocks[i].used &&
                        uk_hal_state.wakelocks[i].id == id) {
                        found = 1;
                        uk_hal_state.wakelocks[i].timeout_ms =
                            timeout;
                        uk_hal_state.wakelocks[i].deadline_ms =
                            timeout ? uk_hal_state.model_ms + timeout
                                    : 0;
                        vals[3] = uk_hal_state.wakelocks[i].ref;
                        vals[4] = timeout;
                        vals[5] = timeout ? timeout : 0xffffffffu;
                    }
                if (!found) err = -UK_ENOENT;
                else uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = uk_hal_state0(k, svc);
            n = 6;
        } else if (code == 31) {  /* GET_BATTERY_TREND 电量趋势:
                                   * 采样在分派入口完成, 本读法
                                   * 含本次样本; 缺席 MIN_VALUE
                                   * 不喂 0 (同 GET_BATTERY 口径) */
            int present = uk_hal_power_present(k);
            vals[1] = present ? 1u : 0u;
            vals[2] = (uint32_t)uk_hal_batt_level(k);
            vals[3] = present
                ? (uint32_t)uk_hal_state.batt_trend_min
                : 0x80000000u;
            vals[4] = present
                ? (uint32_t)uk_hal_state.batt_trend_max
                : 0x80000000u;
            vals[5] = (uint32_t)uk_hal_state.batt_trend_delta;
            vals[6] = uk_hal_state.batt_trend_samples;
            vals[7] = uk_hal_state.charging;
            n = 8;
        } else if (code == 32) {  /* GET_POWER_STATS2 聚合对账:
                                   * wakelock/充电上限/低电量/
                                   * 充电·省电同源汇总 */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = uk_hal_state.wl_acquires;
            vals[4] = uk_hal_state.wl_releases;
            vals[5] = uk_hal_state.charge_limit;
            vals[6] = uk_hal_charge_state(k);
            vals[7] = uk_hal_state.batt_low_threshold |
                      ((uk_hal_state.batt_low_notified ? 1u : 0u)
                       << 8) |
                      (uk_hal_state.charging << 16) |
                      (uk_hal_state.power_save << 24);
            n = 8;
        } else if (code == 33) {  /* SET_BATT_FULL{pct}
                                   * 满电阈值模型 (80..100,
                                   * 0=清除): charging 且电量
                                   * 达阈值懒检测入队 */
            uint32_t pct = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_power_present(k)) err = -UK_ENODEV;
            else if (pct && (pct < 80 || pct > 100))
                err = -UK_ERANGE;
            else {
                uk_hal_state.batt_full_threshold = pct ? pct : 255u;
                uk_hal_state.batt_full_notified = 0;
                uk_hal_batt_full_check(k);
            }
            vals[1] = uk_hal_state.batt_full_threshold;
            vals[2] = (uint32_t)uk_hal_batt_level(k);
            vals[3] = uk_hal_state.charging;
            vals[4] = uk_hal_state.batt_full_notified ? 1u : 0u;
            n = 5;
        } else if (code == 34) {  /* GET_CHARGE_STATS2 聚合 */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = (uint32_t)uk_hal_batt_level(k);
            vals[3] = uk_hal_state.batt_full_threshold;
            vals[4] = uk_hal_charge_state(k);
            vals[5] = uk_hal_state.charge_limit;
            vals[6] = uk_hal_state.charging;
            vals[7] = (uk_hal_state.batt_full_notified ? 1u : 0u) |
                      ((uk_hal_state.charge_limit_notified
                            ? 1u : 0u) << 8);
            n = 8;
        } else if (code == 35) {  /* GET_VIB_STATS 执行器聚合 */
            vals[1] = uk_hal_power_present(k) ? 1u : 0u;
            vals[2] = uk_hal_state.vib_active;
            vals[3] = uk_hal_state.vib_remaining_ms;
            vals[4] = uk_hal_state.vib_amplitude;
            vals[5] = uk_hal_state.vib_count;
            vals[6] = uk_hal_state.vib_total_ms;
            vals[7] = uk_hal_state.vib_pat_active |
                      (uk_hal_state.model_ms << 8);
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_SENSORS: {
        /* 模型传感器表 {type,range_milli,resolution_milli}:
         * 0 accel(1) 1 gyro(4) 2 light(5) 3 proximity(8) */
        static const uint32_t sensor_tab[4][3] = {
            { 1, 157000, 100 }, { 4, 35000, 10 },
            { 5, 1000000, 1000 }, { 8, 5000, 1000 }
        };
        if (code == 10) {         /* GET_SENSORS */
            vals[1] = uk_hal_sensor_count(k);
            vals[2] = uk_hal_state.sensor_enabled_mask;
            vals[3] = uk_hal_sensor_count(k) ? 1u : 0u;
            n = 4;
        } else if (code == 11) {  /* GET_SENSOR{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id; vals[2] = sensor_tab[id][0];
                vals[3] = sensor_tab[id][1];
                vals[4] = sensor_tab[id][2];
            }
            n = 5;
        } else if (code == 12) {  /* ENABLE{id,rate_hz} */
            uint32_t id, rate;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            rate = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (!rate || rate > 1000) err = -UK_EINVAL;
            else {
                uk_hal_state.sensor_enabled_mask |= 1u << id;
                uk_hal_state.sensor_rate[id] = rate;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id;
            vals[2] = id < 8 ? uk_hal_state.sensor_rate[id] : 0;
            vals[3] = uk_hal_state.sensor_enabled_mask; n = 4;
        } else if (code == 13) {  /* DISABLE{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (!(uk_hal_state.sensor_enabled_mask & (1u << id)))
                err = -UK_EINVAL;   /* 未启用显式失败, 不假成功 */
            else {
                uk_hal_state.sensor_enabled_mask &= ~(1u << id);
                uk_hal_state.sensor_rate[id] = 0;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id;
            vals[2] = uk_hal_state.sensor_enabled_mask; n = 3;
        } else if (code == 14) {  /* POLL_SAMPLE{id} 模型采样 */
            uint32_t id = uk_hal_arg(data, dsz, 0), seq;
            if (dsz < 4) { failed = 1; break; }
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (!(uk_hal_state.sensor_enabled_mask & (1u << id)))
                err = -UK_EAGAIN;
            else {
                seq = ++uk_hal_state.sample_seq;
                vals[1] = id;
                /* 校准偏移进 x 通道 (默认 0 与旧采样逐值一致) */
                if (id == 0) {        /* accel milli-m/s2 */
                    vals[2] = (uint32_t)((int32_t)(seq % 5) - 2);
                    vals[3] = 0; vals[4] = 9810;
                } else if (id == 1) { /* gyro milli-rad/s */
                    vals[2] = 0; vals[3] = 0;
                    vals[4] = seq % 10;
                } else if (id == 2) { /* light milli-lux */
                    vals[2] = 300000; vals[3] = 0; vals[4] = 0;
                } else {              /* proximity milli-cm */
                    vals[2] = 5000; vals[3] = 0; vals[4] = 0;
                }
                vals[2] = (uint32_t)uk_hal_sensor_clamp(id,
                    (int32_t)vals[2] +
                    uk_hal_state.sensor_calib_milli[id]);
                vals[5] = seq;
                uk_hal_emit(svc, UK_HAL_EV_FRAME, seq);
                uk_hal_state.sensor_samples[id]++;
                if (uk_hal_state.sensor_watermark[id] &&
                    uk_hal_state.sensor_samples[id] >=
                        uk_hal_state.sensor_watermark[id] &&
                    !(uk_hal_state.sensor_wm_notified_mask &
                      (1u << id))) {
                    uk_hal_state.sensor_wm_notified_mask |= 1u << id;
                    uk_hal_emit(svc, UK_HAL_EV_THRESHOLD, id);
                }
            }
            n = 6;
        } else if (code == 15) {  /* GET_SENSOR_STATE{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = (uk_hal_state.sensor_enabled_mask >> id) & 1u;
                vals[3] = uk_hal_state.sensor_rate[id];
                vals[4] = uk_hal_sensor_count(k);
                vals[5] = uk_hal_state.sample_seq;
            }
            n = 6;
        } else if (code == 16) {  /* BATCH{id,count} 聚合模型采样:
                                   * seq 推进 count, 只发一条合并
                                   * FRAME 事件 (批处理语义登记) */
            uint32_t id, count, j, xsum = 0;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            count = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (!count || count > 64) err = -UK_EINVAL;
            else if (!(uk_hal_state.sensor_enabled_mask & (1u << id)))
                err = -UK_EAGAIN;
            else {
                for (j = 0; j < count; j++) {
                    uint32_t seq = ++uk_hal_state.sample_seq;
                    xsum += (uint32_t)uk_hal_sensor_clamp(id,
                        (int32_t)(id == 0
                        ? (uint32_t)((int32_t)(seq % 5) - 2)
                        : id == 1 ? seq % 10
                        : id == 2 ? 300000u : 5000u) +
                        uk_hal_state.sensor_calib_milli[id]);
                }
                vals[1] = id; vals[2] = count;
                vals[3] = uk_hal_state.sample_seq;
                vals[4] = xsum;
                uk_hal_emit(svc, UK_HAL_EV_FRAME,
                            uk_hal_state.sample_seq);
                uk_hal_state.sensor_samples[id] += count;
                if (uk_hal_state.sensor_watermark[id] &&
                    uk_hal_state.sensor_samples[id] >=
                        uk_hal_state.sensor_watermark[id] &&
                    !(uk_hal_state.sensor_wm_notified_mask &
                      (1u << id))) {
                    uk_hal_state.sensor_wm_notified_mask |= 1u << id;
                    uk_hal_emit(svc, UK_HAL_EV_THRESHOLD, id);
                }
            }
            n = 5;
        } else if (code == 17) {  /* FLUSH{id} 批处理冲刷标记 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (!(uk_hal_state.sensor_enabled_mask & (1u << id)))
                err = -UK_EAGAIN;
            else {
                vals[1] = id;
                vals[2] = uk_hal_state.sample_seq;
                uk_hal_emit(svc, UK_HAL_EV_FRAME,
                            uk_hal_state.sample_seq);
            }
            n = 3;
        } else if (code == 18) {  /* SET_REPORT_LATENCY{id,us}
                                   * 上报延迟模型值 (批处理窗口
                                   * 语义登记, 非硬件 FIFO 时延) */
            uint32_t id, us;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            us = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (us > 10000000u) err = -UK_ERANGE;
            else {
                uk_hal_state.sensor_latency_us[id] = us;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id;
            vals[2] = id < 8 ? uk_hal_state.sensor_latency_us[id]
                             : 0u;
            vals[3] = id < 8
                ? (uk_hal_state.sensor_enabled_mask >> id) & 1u : 0u;
            n = 4;
        } else if (code == 19) {  /* GET_SENSOR2{id} 全量模型读法 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id; vals[2] = sensor_tab[id][0];
                vals[3] = (uk_hal_state.sensor_enabled_mask >> id)
                          & 1u;
                vals[4] = uk_hal_state.sensor_rate[id];
                vals[5] = uk_hal_state.sensor_latency_us[id];
                vals[6] = uk_hal_state.sample_seq;
                vals[7] = uk_hal_sensor_count(k);
            }
            n = 8;
        } else if (code == 20) {  /* GET_SAMPLE_STATS 聚合对账:
                                   * 启用面速率和/最大上报延迟 */
            uint32_t rate_sum = 0, lat_max = 0, j;
            for (j = 0; j < uk_hal_sensor_count(k) && j < 8; j++)
                if (uk_hal_state.sensor_enabled_mask & (1u << j)) {
                    rate_sum += uk_hal_state.sensor_rate[j];
                    if (uk_hal_state.sensor_latency_us[j] > lat_max)
                        lat_max = uk_hal_state.sensor_latency_us[j];
                }
            vals[1] = uk_hal_sensor_count(k);
            vals[2] = uk_hal_state.sensor_enabled_mask;
            vals[3] = uk_hal_state.sample_seq;
            vals[4] = rate_sum;
            vals[5] = lat_max;
            n = 6;
        } else if (code == 21) {  /* SET_CALIBRATION{id,offset}
                                   * 校准偏移模型 (milli 单位,
                                   * 进 POLL_SAMPLE/BATCH x 通道;
                                   * 非真机传感器标定) */
            uint32_t id;
            int32_t off;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            off = (int32_t)uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (off < -100000 || off > 100000)
                err = -UK_ERANGE;
            else {
                uk_hal_state.sensor_calib_milli[id] = off;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id;
            vals[2] = id < 8
                ? (uint32_t)uk_hal_state.sensor_calib_milli[id] : 0u;
            n = 3;
        } else if (code == 22) {  /* GET_CALIBRATION{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = (uint32_t)
                    uk_hal_state.sensor_calib_milli[id];
                vals[3] = (uk_hal_state.sensor_enabled_mask >> id)
                          & 1u;
                vals[4] = uk_hal_state.sensor_rate[id];
                vals[5] = uk_hal_state.sensor_latency_us[id];
                vals[6] = sensor_tab[id][0];
                vals[7] = uk_hal_sensor_count(k);
            }
            n = 8;
        } else if (code == 23) {  /* GET_SENSOR_STATS2 聚合对账:
                                   * 启用/校准掩码同源派生 */
            uint32_t rate_sum = 0, lat_max = 0, calib_mask = 0;
            uint32_t enabled_n = 0, j;
            for (j = 0; j < uk_hal_sensor_count(k) && j < 8; j++) {
                if (uk_hal_state.sensor_calib_milli[j])
                    calib_mask |= 1u << j;
                if (uk_hal_state.sensor_enabled_mask & (1u << j)) {
                    enabled_n++;
                    rate_sum += uk_hal_state.sensor_rate[j];
                    if (uk_hal_state.sensor_latency_us[j] > lat_max)
                        lat_max = uk_hal_state.sensor_latency_us[j];
                }
            }
            vals[1] = uk_hal_sensor_count(k);
            vals[2] = uk_hal_state.sensor_enabled_mask;
            vals[3] = uk_hal_state.sample_seq;
            vals[4] = rate_sum;
            vals[5] = lat_max;
            vals[6] = calib_mask;
            vals[7] = enabled_n;
            n = 8;
        } else if (code == 24) {  /* SET_WATERMARK{id,level}
                                   * 每传感器采样水位模型
                                   * (0=关, 1..10000): 计数达
                                   * 水位发一条 THRESHOLD;
                                   * 设时已达当场发, 重设重装 */
            uint32_t id, level;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            level = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (level > 10000) err = -UK_ERANGE;
            else {
                uk_hal_state.sensor_watermark[id] = level;
                uk_hal_state.sensor_wm_notified_mask &= ~(1u << id);
                if (level &&
                    uk_hal_state.sensor_samples[id] >= level) {
                    uk_hal_state.sensor_wm_notified_mask |= 1u << id;
                    uk_hal_emit(svc, UK_HAL_EV_THRESHOLD, id);
                }
            }
            vals[1] = id;
            vals[2] = id < 8 ? uk_hal_state.sensor_watermark[id]
                             : 0u;
            vals[3] = id < 8 ? uk_hal_state.sensor_samples[id] : 0u;
            vals[4] = id < 8
                ? (uk_hal_state.sensor_wm_notified_mask >> id) & 1u
                : 0u;
            n = 5;
        } else if (code == 25) {  /* GET_SENSOR3{id} 采样/水位/
                                   * 校准同源全量读法 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = (uk_hal_state.sensor_enabled_mask >> id)
                          & 1u;
                vals[3] = uk_hal_state.sensor_rate[id];
                vals[4] = uk_hal_state.sensor_samples[id];
                vals[5] = uk_hal_state.sensor_watermark[id];
                vals[6] = (uk_hal_state.sensor_wm_notified_mask
                           >> id) & 1u;
                vals[7] = (uint32_t)
                    uk_hal_state.sensor_calib_milli[id];
            }
            n = 8;
        } else if (code == 26) {  /* GET_SENSOR_STATS3 聚合:
                                   * 总采样/水位·通知·校准掩码 */
            uint32_t total = 0, wm_mask = 0, calib_mask = 0, j;
            for (j = 0; j < uk_hal_sensor_count(k) && j < 8; j++) {
                total += uk_hal_state.sensor_samples[j];
                if (uk_hal_state.sensor_watermark[j])
                    wm_mask |= 1u << j;
                if (uk_hal_state.sensor_calib_milli[j])
                    calib_mask |= 1u << j;
            }
            vals[1] = uk_hal_sensor_count(k);
            vals[2] = uk_hal_state.sensor_enabled_mask;
            vals[3] = uk_hal_state.sample_seq;
            vals[4] = total;
            vals[5] = wm_mask;
            vals[6] = uk_hal_state.sensor_wm_notified_mask;
            vals[7] = calib_mask;
            n = 8;
        } else if (code == 27) {  /* SET_CLAMP{id,max_abs}
                                   * x 通道钳制模型 (0=关,
                                   * 1..1000000 milli): 校准
                                   * 后钳制进采样管线 */
            uint32_t id, cl;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            cl = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else if (cl > 1000000u) err = -UK_ERANGE;
            else {
                uk_hal_state.sensor_clamp_milli[id] = cl;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id;
            vals[2] = id < 8 ? uk_hal_state.sensor_clamp_milli[id]
                             : 0u;
            n = 3;
        } else if (code == 28) {  /* GET_SENSOR4{id} 全量读法 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_sensor_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = sensor_tab[id][0];
                vals[3] = (uk_hal_state.sensor_enabled_mask >> id)
                          & 1u;
                vals[4] = uk_hal_state.sensor_rate[id];
                vals[5] = uk_hal_state.sensor_samples[id];
                vals[6] = uk_hal_state.sensor_clamp_milli[id];
                vals[7] = (uint32_t)
                    uk_hal_state.sensor_calib_milli[id];
            }
            n = 8;
        } else if (code == 29) {  /* GET_SENSOR_STATS4 聚合 */
            uint32_t total = 0, clamp_mask = 0, j;
            for (j = 0; j < uk_hal_sensor_count(k) && j < 8; j++) {
                total += uk_hal_state.sensor_samples[j];
                if (uk_hal_state.sensor_clamp_milli[j])
                    clamp_mask |= 1u << j;
            }
            vals[1] = uk_hal_sensor_count(k);
            vals[2] = uk_hal_state.sensor_enabled_mask;
            vals[3] = uk_hal_state.sample_seq;
            vals[4] = total;
            vals[5] = clamp_mask;
            vals[6] = uk_hal_state.sensor_wm_notified_mask;
            n = 7;
        } else failed = 1;
        break; }

    case UK_HAL_AUDIO:
        if (code == 10) {         /* GET_DEVICES */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_audio_count(k) ? 1u : 0u;
            vals[3] = uk_hal_state.volume;
            vals[4] = uk_hal_state.muted;
            vals[5] = uk_hal_state.route;
            n = 6;
        } else if (code == 11) {  /* SET_VOLUME{pct} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (v > 100) err = -UK_EINVAL;
            else {
                uk_hal_state.volume = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.volume; n = 2;
        } else if (code == 12) {  /* SET_MUTE{0/1} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (v > 1) err = -UK_EINVAL;
            else {
                uk_hal_state.muted = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.muted;
            vals[2] = uk_hal_state.volume; n = 3;
        } else if (code == 13) {  /* SET_ROUTE{route<count} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (v >= uk_hal_audio_count(k)) err = -UK_ENOENT;
            else {
                uk_hal_state.route = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.route; n = 2;
        } else if (code == 14) {  /* WRITE_FRAMES{frames} 虚拟 sink */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (!v) err = -UK_EINVAL;
            else if (v > 48000) err = -UK_ERANGE;
            else {
                uk_hal_state.audio_frames += v;
                vals[1] = v;
                uk_hal_emit(svc, UK_HAL_EV_FRAME,
                            uk_hal_state.audio_frames);
            }
            vals[2] = uk_hal_state.audio_frames;
            vals[3] = 0;          /* underruns: 虚拟 sink 无消费模型 */
            n = 4;
        } else if (code == 15) {  /* GET_STREAM 状态补全读法 */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_frames;
            vals[3] = uk_hal_state.volume;
            vals[4] = uk_hal_state.muted;
            vals[5] = uk_hal_state.route;
            n = 6;
        } else if (code == 16) {  /* GET_DEVICE{id} 模型设备表:
                                   * type 0=扬声器 1=麦克风 (模型
                                   * 画像序, 非真机枚举) */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_audio_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = id == 0 ? 0u : 1u;
                vals[3] = uk_hal_state.route == id ? 1u : 0u;
                vals[4] = uk_hal_audio_count(k);
            }
            n = 5;
        } else if (code == 17) {  /* SET_STREAM{rate_hz,channels} */
            uint32_t rate, ch;
            if (dsz < 8) { failed = 1; break; }
            rate = uk_hal_arg(data, dsz, 0);
            ch = uk_hal_arg(data, dsz, 1);
            if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (rate < 8000 || rate > 192000 || !ch || ch > 8)
                err = -UK_EINVAL;
            else {
                uk_hal_state.audio_rate = rate;
                uk_hal_state.audio_channels = ch;
                uk_hal_emit(svc, UK_HAL_EV_STATE, rate);
            }
            vals[1] = uk_hal_state.audio_rate;
            vals[2] = uk_hal_state.audio_channels;
            n = 3;
        } else if (code == 18) {  /* GET_STREAM2 duration 模型派生 */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_rate;
            vals[3] = uk_hal_state.audio_channels;
            vals[4] = uk_hal_state.audio_frames;
            vals[5] = uk_hal_state.audio_rate
                ? uk_hal_state.audio_frames * 1000u /
                  uk_hal_state.audio_rate : 0u;
            vals[6] = uk_hal_state.volume;
            vals[7] = uk_hal_state.muted;
            n = 8;
        } else if (code == 19) {  /* SET_DEVICE_GAIN{id,permille}
                                   * 每设备增益模型 (0..2000,
                                   * 1000= unity, 非真机 mixer) */
            uint32_t id, gain;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            gain = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_audio_count(k)) err = -UK_ENOENT;
            else if (id >= 8 || gain > 2000) err = -UK_ERANGE;
            else {
                uk_hal_state.audio_gain_permille[id] = gain;
                uk_hal_emit(svc, UK_HAL_EV_STATE, gain);
            }
            vals[1] = id;
            vals[2] = id < 8 ? uk_hal_state.audio_gain_permille[id]
                             : 0u;
            n = 3;
        } else if (code == 20) {  /* GET_DEVICE_GAIN{id} 有效音量
                                   * 派生: muted?0:volume*10*gain
                                   * /1000 (permille 满量程模型) */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_audio_count(k)) err = -UK_ENOENT;
            else if (id >= 8) err = -UK_ERANGE;
            else {
                vals[1] = id;
                vals[2] = uk_hal_state.audio_gain_permille[id];
                vals[3] = uk_hal_state.volume;
                vals[4] = uk_hal_state.muted;
                vals[5] = uk_hal_state.muted ? 0u
                    : uk_hal_state.volume * 10u *
                      uk_hal_state.audio_gain_permille[id] / 1000u *
                      uk_hal_state.audio_duck_permille / 1000u;
                vals[6] = uk_hal_state.route == id ? 1u : 0u;
                vals[7] = uk_hal_audio_count(k);
            }
            n = 8;
        } else if (code == 21) {  /* SET_BALANCE{permille} 声道
                                   * 平衡模型 (-1000 全左..1000
                                   * 全右, 非真机 mixer) */
            int32_t bal = (int32_t)uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (bal < -1000 || bal > 1000) err = -UK_ERANGE;
            else {
                uk_hal_state.audio_balance_permille = bal;
                uk_hal_emit(svc, UK_HAL_EV_STATE, (uint32_t)bal);
            }
            vals[1] = (uint32_t)uk_hal_state.audio_balance_permille;
            vals[2] = uk_hal_audio_count(k);
            n = 3;
        } else if (code == 22) {  /* GET_BALANCE 左右有效音量派生:
                                   * base=muted?0:volume*10*路由
                                   * 设备增益/1000; 偏向侧=base,
                                   * 另一侧按 |balance| 线性衰减 */
            uint32_t base = uk_hal_audio_base();
            int32_t bal = uk_hal_state.audio_balance_permille;
            uint32_t att = (uint32_t)(bal < 0 ? -bal : bal);
            vals[1] = uk_hal_audio_count(k);
            vals[2] = (uint32_t)bal;
            vals[3] = bal > 0 ? base * (1000u - att) / 1000u : base;
            vals[4] = bal < 0 ? base * (1000u - att) / 1000u : base;
            vals[5] = uk_hal_state.volume;
            vals[6] = uk_hal_state.muted;
            vals[7] = uk_hal_state.route;
            n = 8;
        } else if (code == 23) {  /* GET_AUDIO_STATS 聚合对账 */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_frames;
            vals[3] = uk_hal_state.audio_rate
                ? uk_hal_state.audio_frames * 1000u /
                  uk_hal_state.audio_rate : 0u;
            vals[4] = uk_hal_state.volume |
                      (uk_hal_state.muted << 8) |
                      (uk_hal_state.route << 16);
            vals[5] = uk_hal_state.audio_rate;
            vals[6] = uk_hal_state.audio_channels;
            vals[7] = (uint32_t)uk_hal_state.audio_balance_permille;
            n = 8;
        } else if (code == 24) {  /* SET_DUCKING{permille}
                                   * ducking 衰减模型 (0..1000,
                                   * 1000 直通默认): 进有效音量
                                   * 派生, 非真机 audio focus */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (v > 1000) err = -UK_ERANGE;
            else {
                uk_hal_state.audio_duck_permille = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.audio_duck_permille;
            vals[2] = uk_hal_audio_count(k);
            vals[3] = uk_hal_audio_base();
            n = 4;
        } else if (code == 25) {  /* GET_DUCKING 左右有效音量
                                   * 派生 (ducking+平衡同源) */
            uint32_t base = uk_hal_audio_base();
            int32_t bal = uk_hal_state.audio_balance_permille;
            uint32_t att = (uint32_t)(bal < 0 ? -bal : bal);
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_duck_permille;
            vals[3] = bal > 0 ? base * (1000u - att) / 1000u : base;
            vals[4] = bal < 0 ? base * (1000u - att) / 1000u : base;
            vals[5] = uk_hal_state.volume;
            vals[6] = uk_hal_state.muted;
            vals[7] = uk_hal_state.route;
            n = 8;
        } else if (code == 26) {  /* GET_AUDIO_STATS2 聚合对账:
                                   * 帧/时长/ducking/平衡/增益 */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_frames;
            vals[3] = uk_hal_state.audio_rate
                ? uk_hal_state.audio_frames * 1000u /
                  uk_hal_state.audio_rate : 0u;
            vals[4] = uk_hal_state.audio_duck_permille;
            vals[5] = (uint32_t)uk_hal_state.audio_balance_permille;
            vals[6] = uk_hal_state.route < 8
                ? uk_hal_state.audio_gain_permille[
                      uk_hal_state.route] : 1000u;
            vals[7] = uk_hal_state.audio_channels |
                      (uk_hal_state.audio_rate << 8);
            n = 8;
        } else if (code == 27) {  /* SET_LIMITER{cap}
                                   * 有效音量上限模型
                                   * (1..2000, 0=清除): 进
                                   * 增益/平衡/ducking 派生 */
            uint32_t cap = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!uk_hal_audio_count(k)) err = -UK_ENODEV;
            else if (cap > 2000) err = -UK_ERANGE;
            else {
                uk_hal_state.audio_limiter = cap;
                uk_hal_emit(svc, UK_HAL_EV_STATE, cap);
            }
            vals[1] = uk_hal_state.audio_limiter;
            vals[2] = uk_hal_audio_count(k);
            vals[3] = uk_hal_audio_base();
            n = 4;
        } else if (code == 28) {  /* GET_LIMITER 左右派生 */
            uint32_t base = uk_hal_audio_base();
            int32_t bal = uk_hal_state.audio_balance_permille;
            uint32_t att = (uint32_t)(bal < 0 ? -bal : bal);
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_limiter;
            vals[3] = bal > 0 ? base * (1000u - att) / 1000u : base;
            vals[4] = bal < 0 ? base * (1000u - att) / 1000u : base;
            vals[5] = uk_hal_state.volume;
            vals[6] = uk_hal_state.audio_duck_permille;
            n = 7;
        } else if (code == 29) {  /* GET_AUDIO_STATS3 聚合 */
            vals[1] = uk_hal_audio_count(k);
            vals[2] = uk_hal_state.audio_frames;
            vals[3] = uk_hal_audio_base();
            vals[4] = uk_hal_state.audio_limiter;
            vals[5] = uk_hal_state.audio_duck_permille;
            vals[6] = (uint32_t)uk_hal_state.audio_balance_permille;
            vals[7] = uk_hal_state.route |
                      (uk_hal_state.muted << 8) |
                      (uk_hal_state.volume << 16);
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_CAMERA:
        if (code == 10) {         /* GET_CAMERAS */
            vals[1] = uk_hal_camera_count(k);
            vals[2] = uk_hal_camera_count(k) ? 1u : 0u;
            vals[3] = (uint32_t)uk_hal_state.camera_open;
            vals[4] = uk_hal_state.torch;
            n = 5;
        } else if (code == 11) {  /* OPEN{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open >= 0) err = -UK_EBUSY;
            else {
                uk_hal_state.camera_open = (int32_t)id;
                uk_hal_state.camera_zoom_permille = 1000;
                uk_hal_state.camera_focus_permille = 500;
                uk_hal_state.camera_exposure_permille = 0;
                uk_hal_state.camera_flash_mode = 0;  /* 重开复位 */
                uk_hal_state.camera_capture_budget = 0;
                uk_hal_state.camera_frames_at_open =
                    uk_hal_state.camera_frames;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id; n = 2;
        } else if (code == 12) {  /* CLOSE{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else {
                uk_hal_state.camera_open = -1;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id; n = 2;
        } else if (code == 13) {  /* SET_TORCH{id,on} 与打开互斥 */
            uint32_t id, on;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            on = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (on > 1) err = -UK_EINVAL;
            else if (uk_hal_state.camera_open == (int32_t)id)
                err = -UK_EBUSY;
            else {
                uk_hal_state.torch = on;
                uk_hal_emit(svc, UK_HAL_EV_STATE, on);
            }
            vals[1] = id; vals[2] = uk_hal_state.torch; n = 3;
        } else if (code == 14) {  /* CAPTURE{id} 模型帧 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (uk_hal_state.camera_capture_budget &&
                     uk_hal_state.camera_frames -
                         uk_hal_state.camera_frames_at_open + 1 >
                         uk_hal_state.camera_capture_budget)
                err = -UK_ENOSPC;  /* 会话预算耗尽, 帧不推进 */
            else {
                vals[1] = id;
                vals[2] = ++uk_hal_state.camera_frames;
                if (uk_hal_state.camera_flash_mode == 1 ||
                    (uk_hal_state.camera_flash_mode == 2 &&
                     uk_hal_state.camera_exposure_permille < 0))
                    uk_hal_state.camera_flash_fires++;
                vals[3] = 1920; vals[4] = 1080;  /* 模型分辨率 */
                uk_hal_emit(svc, UK_HAL_EV_FRAME, vals[2]);
            }
            n = 5;
        } else if (code == 15) {  /* GET_CAPTURE_STATE */
            vals[1] = uk_hal_camera_count(k);
            vals[2] = (uint32_t)uk_hal_state.camera_open;
            vals[3] = uk_hal_state.torch;
            vals[4] = uk_hal_state.camera_frames;
            n = 5;
        } else if (code == 16) {  /* GET_CAMERA{id} 模型画像:
                                   * facing 1=后 0=前 (AOSP 枚举值
                                   * 形), orientation 90 模型值 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else {
                vals[1] = id;
                vals[2] = id == 0 ? 1u : 0u;
                vals[3] = 90;
                vals[4] = uk_hal_camera_count(k);
                vals[5] = uk_hal_state.camera_open == (int32_t)id
                    ? 1u : 0u;
            }
            n = 6;
        } else if (code == 17) {  /* SET_ZOOM{id,permille 1000..8000} */
            uint32_t id, zoom;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            zoom = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (zoom < 1000 || zoom > 8000) err = -UK_ERANGE;
            else {
                uk_hal_state.camera_zoom_permille = zoom;
                uk_hal_emit(svc, UK_HAL_EV_STATE, zoom);
            }
            vals[1] = id;
            vals[2] = uk_hal_state.camera_zoom_permille;
            n = 3;
        } else if (code == 18) {  /* GET_ZOOM */
            vals[1] = (uint32_t)uk_hal_state.camera_open;
            vals[2] = uk_hal_state.camera_zoom_permille;
            vals[3] = uk_hal_camera_count(k);
            n = 4;
        } else if (code == 19) {  /* SET_FOCUS{id,permille} 对焦
                                   * 模型 (0=近 1000=远, 非真机
                                   * AF 马达/镜头标定) */
            uint32_t id, focus;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            focus = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (focus > 1000) err = -UK_ERANGE;
            else {
                uk_hal_state.camera_focus_permille = focus;
                uk_hal_emit(svc, UK_HAL_EV_STATE, focus);
            }
            vals[1] = id;
            vals[2] = uk_hal_state.camera_focus_permille;
            n = 3;
        } else if (code == 20) {  /* GET_FOCUS */
            vals[1] = (uint32_t)uk_hal_state.camera_open;
            vals[2] = uk_hal_state.camera_focus_permille;
            vals[3] = uk_hal_camera_count(k);
            vals[4] = uk_hal_state.camera_zoom_permille;
            vals[5] = uk_hal_state.camera_frames;
            n = 6;
        } else if (code == 21) {  /* GET_CAMERA2{id} 全量模型读法:
                                   * 未打开时 zoom/focus 报复位值
                                   * 不冒充该相机已配置 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else {
                int open = uk_hal_state.camera_open == (int32_t)id;
                vals[1] = id;
                vals[2] = id == 0 ? 1u : 0u;
                vals[3] = 90;
                vals[4] = uk_hal_camera_count(k);
                vals[5] = open ? 1u : 0u;
                vals[6] = open ? uk_hal_state.camera_zoom_permille
                               : 1000u;
                vals[7] = open ? uk_hal_state.camera_focus_permille
                               : 500u;
            }
            n = 8;
        } else if (code == 22) {  /* SET_EXPOSURE{id,permille}
                                   * 曝光补偿模型 (-2000..2000,
                                   * 非真机 AE; 重开复位 0) */
            uint32_t id;
            int32_t ev;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            ev = (int32_t)uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (ev < -2000 || ev > 2000) err = -UK_ERANGE;
            else {
                uk_hal_state.camera_exposure_permille = ev;
                uk_hal_emit(svc, UK_HAL_EV_STATE, (uint32_t)ev);
            }
            vals[1] = id;
            vals[2] = (uint32_t)
                uk_hal_state.camera_exposure_permille;
            n = 3;
        } else if (code == 23) {  /* GET_CAMERA3{id} 全量模型读法:
                                   * 未打开报复位值不冒充已配置;
                                   * vals[3]=open|torch<<8 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else {
                int open = uk_hal_state.camera_open == (int32_t)id;
                vals[1] = id;
                vals[2] = id == 0 ? 1u : 0u;
                vals[3] = (open ? 1u : 0u) |
                          (uk_hal_state.torch << 8);
                vals[4] = open ? uk_hal_state.camera_zoom_permille
                               : 1000u;
                vals[5] = open ? uk_hal_state.camera_focus_permille
                               : 500u;
                vals[6] = open
                    ? (uint32_t)uk_hal_state.camera_exposure_permille
                    : 0u;
                vals[7] = uk_hal_state.camera_frames;
            }
            n = 8;
        } else if (code == 24) {  /* CAPTURE_BURST{id,count} 连拍
                                   * 模型: 帧推进 count, 一条合并
                                   * FRAME 事件 (同 BATCH 口径) */
            uint32_t id, count;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            count = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (!count || count > 16) err = -UK_ERANGE;
            else if (uk_hal_state.camera_capture_budget &&
                     uk_hal_state.camera_frames -
                         uk_hal_state.camera_frames_at_open + count >
                         uk_hal_state.camera_capture_budget)
                err = -UK_ENOSPC;  /* 连拍超会话预算整批拒绝 */
            else {
                vals[2] = uk_hal_state.camera_frames + 1;
                uk_hal_state.camera_frames += count;
                if (uk_hal_state.camera_flash_mode == 1 ||
                    (uk_hal_state.camera_flash_mode == 2 &&
                     uk_hal_state.camera_exposure_permille < 0))
                    uk_hal_state.camera_flash_fires++;  /* 每连拍一次 */
                vals[3] = uk_hal_state.camera_frames;
                uk_hal_emit(svc, UK_HAL_EV_FRAME,
                            uk_hal_state.camera_frames);
            }
            vals[1] = id;
            vals[4] = count;
            vals[5] = 1920; vals[6] = 1080;  /* 模型分辨率 */
            n = 7;
        } else if (code == 25) {  /* SET_FLASH_MODE{id,mode}
                                   * 闪光模式模型 (0关1开2自动,
                                   * 须已打开, 重开复位关; 非
                                   * 真机闪光灯, 触发只计数) */
            uint32_t id, mode;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            mode = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (mode > 2) err = -UK_ERANGE;
            else {
                uk_hal_state.camera_flash_mode = mode;
                uk_hal_emit(svc, UK_HAL_EV_STATE, mode);
            }
            vals[1] = id;
            vals[2] = uk_hal_state.camera_flash_mode;
            vals[3] = uk_hal_state.camera_flash_fires;
            n = 4;
        } else if (code == 26) {  /* GET_CAMERA4{id} 全量读法:
                                   * vals[3]=open|torch<<8|
                                   * flash<<16 (未打开 flash 报
                                   * 0 不冒充已配置) */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else {
                int open = uk_hal_state.camera_open == (int32_t)id;
                vals[1] = id;
                vals[2] = id == 0 ? 1u : 0u;
                vals[3] = (open ? 1u : 0u) |
                          (uk_hal_state.torch << 8) |
                          ((open ? uk_hal_state.camera_flash_mode
                                 : 0u) << 16);
                vals[4] = open ? uk_hal_state.camera_zoom_permille
                               : 1000u;
                vals[5] = open ? uk_hal_state.camera_focus_permille
                               : 500u;
                vals[6] = open
                    ? (uint32_t)uk_hal_state.camera_exposure_permille
                    : 0u;
                vals[7] = uk_hal_state.camera_flash_fires;
            }
            n = 8;
        } else if (code == 27) {  /* GET_CAMERA_STATS 聚合对账 */
            vals[1] = uk_hal_camera_count(k);
            vals[2] = (uint32_t)uk_hal_state.camera_open;
            vals[3] = uk_hal_state.camera_frames;
            vals[4] = uk_hal_state.torch;
            vals[5] = uk_hal_state.camera_flash_mode;
            vals[6] = uk_hal_state.camera_flash_fires;
            vals[7] = uk_hal_state.camera_zoom_permille;
            n = 8;
        } else if (code == 28) {  /* SET_CAPTURE_BUDGET{id,n}
                                   * 会话捕获预算模型 (0=不限,
                                   * 须已打开, 重开复位):
                                   * 达预算捕获 -ENOSPC */
            uint32_t id, budget;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            budget = uk_hal_arg(data, dsz, 1);
            if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else if (uk_hal_state.camera_open != (int32_t)id)
                err = -UK_EINVAL;
            else if (budget > 100000u) err = -UK_ERANGE;
            else {
                uk_hal_state.camera_capture_budget = budget;
                uk_hal_emit(svc, UK_HAL_EV_STATE, budget);
            }
            vals[1] = id;
            vals[2] = uk_hal_state.camera_capture_budget;
            vals[3] = uk_hal_state.camera_frames -
                      uk_hal_state.camera_frames_at_open;
            n = 4;
        } else if (code == 29) {  /* GET_CAMERA5{id} 预算读法 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (id >= uk_hal_camera_count(k)) err = -UK_ENOENT;
            else {
                int open = uk_hal_state.camera_open == (int32_t)id;
                uint32_t used = open ? uk_hal_state.camera_frames -
                    uk_hal_state.camera_frames_at_open : 0u;
                vals[1] = id;
                vals[2] = open ? 1u : 0u;
                vals[3] = open ? uk_hal_state.camera_capture_budget
                               : 0u;
                vals[4] = used;
                vals[5] = open && uk_hal_state.camera_capture_budget
                    ? (uk_hal_state.camera_capture_budget > used
                           ? uk_hal_state.camera_capture_budget - used
                           : 0u)
                    : 0xffffffffu;  /* 不限/未打开哨兵 */
                vals[6] = uk_hal_state.camera_frames;
                vals[7] = uk_hal_state.camera_flash_fires;
            }
            n = 8;
        } else if (code == 30) {  /* GET_CAMERA_STATS2 聚合 */
            vals[1] = uk_hal_camera_count(k);
            vals[2] = (uint32_t)uk_hal_state.camera_open;
            vals[3] = uk_hal_state.camera_frames;
            vals[4] = uk_hal_state.camera_capture_budget;
            vals[5] = uk_hal_state.camera_open >= 0
                ? uk_hal_state.camera_frames -
                      uk_hal_state.camera_frames_at_open : 0u;
            vals[6] = uk_hal_state.torch;
            vals[7] = uk_hal_state.camera_flash_mode |
                      (uk_hal_state.camera_flash_fires << 8);
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_ALLOCATOR:
        if (code == 10) {         /* ALLOC{bytes} 记账形缓冲 */
            uint32_t bytes = uk_hal_arg(data, dsz, 0), slot = 16;
            if (dsz < 4) { failed = 1; break; }
            for (i = 0; i < 16; i++)
                if (!uk_hal_state.buffers[i].used) { slot = i; break; }
            if (!bytes) err = -UK_EINVAL;
            else if (bytes > (128u << 20)) err = -UK_ENOMEM; /* 内存线: HAL 单缓冲 16->128MiB */
            else if (slot == 16) err = -UK_ENOSPC;
            else if (!uk_hal_alloc_quota_ok((bytes + 4095u) & ~4095u))
                err = -UK_ENOSPC;  /* 总量配额超限不登记 */
            else {
                uk_hal_state.buffers[slot].used = 1;
                uk_hal_state.buffers[slot].id =
                    uk_hal_state.buf_next_id++;
                uk_hal_state.buffers[slot].bytes = bytes;
                uk_hal_state.buffers[slot].alloc_bytes =
                    (bytes + 4095u) & ~4095u;
                uk_hal_state.buffers[slot].usage = 0;
                uk_hal_state.buffers[slot].w = 0;
                uk_hal_state.buffers[slot].h = 0;
                uk_hal_state.buffers[slot].fmt = 0;
                uk_hal_state.buffers[slot].refs = 1;
                uk_hal_state.buf_allocs++;
                vals[1] = uk_hal_state.buffers[slot].id;
                uk_hal_emit(svc, UK_HAL_EV_STATE, vals[1]);
            }
            vals[2] = bytes;
            vals[3] = uk_hal_state0(k, svc);
            n = 4;
        } else if (code == 11) {  /* FREE{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    uk_hal_state.buffers[i].used = 0;
                }
            if (!found) err = -UK_ENOENT;
            else {
                uk_hal_state.buf_frees++;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id; vals[2] = uk_hal_state0(k, svc); n = 3;
        } else if (code == 12) {  /* GET_STATS */
            uint32_t bytes = 0;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used)
                    bytes += uk_hal_state.buffers[i].bytes;
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = bytes;
            vals[3] = uk_hal_state.buf_allocs;
            vals[4] = uk_hal_state.buf_frees;
            n = 5;
        } else if (code == 13) {  /* GET_BUFFER{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.buffers[i].bytes;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state0(k, svc);
            n = 4;
        } else if (code == 14) {  /* ALLOC2{bytes,usage} 记账形:
                                   * alloc 按 api37 page 4096 对齐,
                                   * usage 只认已知位 (1读2写4纹理
                                   * 8帧缓冲 模型掩码), 未知位
                                   * EINVAL 不假装支持 */
            uint32_t bytes, usage, slot = 16;
            if (dsz < 8) { failed = 1; break; }
            bytes = uk_hal_arg(data, dsz, 0);
            usage = uk_hal_arg(data, dsz, 1);
            for (i = 0; i < 16; i++)
                if (!uk_hal_state.buffers[i].used) { slot = i; break; }
            if (!bytes) err = -UK_EINVAL;
            else if (usage & ~0xfu) err = -UK_EINVAL;
            else if (bytes > (128u << 20)) err = -UK_ENOMEM; /* 内存线: HAL 单缓冲 16->128MiB */
            else if (slot == 16) err = -UK_ENOSPC;
            else if (!uk_hal_alloc_quota_ok((bytes + 4095u) & ~4095u))
                err = -UK_ENOSPC;  /* 总量配额超限不登记 */
            else {
                uk_hal_state.buffers[slot].used = 1;
                uk_hal_state.buffers[slot].id =
                    uk_hal_state.buf_next_id++;
                uk_hal_state.buffers[slot].bytes = bytes;
                uk_hal_state.buffers[slot].alloc_bytes =
                    (bytes + 4095u) & ~4095u;
                uk_hal_state.buffers[slot].usage = usage;
                uk_hal_state.buffers[slot].w = 0;
                uk_hal_state.buffers[slot].h = 0;
                uk_hal_state.buffers[slot].fmt = 0;
                uk_hal_state.buffers[slot].refs = 1;
                uk_hal_state.buf_allocs++;
                vals[1] = uk_hal_state.buffers[slot].id;
                vals[3] = uk_hal_state.buffers[slot].alloc_bytes;
                uk_hal_emit(svc, UK_HAL_EV_STATE, vals[1]);
            }
            vals[2] = bytes;
            vals[4] = usage;
            vals[5] = uk_hal_state0(k, svc);
            n = 6;
        } else if (code == 15) {  /* GET_BUFFER2{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.buffers[i].bytes;
                    vals[3] = uk_hal_state.buffers[i].alloc_bytes;
                    vals[4] = uk_hal_state.buffers[i].usage;
                }
            if (!found) err = -UK_ENOENT;
            vals[5] = uk_hal_state0(k, svc);
            n = 6;
        } else if (code == 16) {  /* ALLOC_DIM{w,h,format} 图形缓冲
                                   * 记账: 1=RGBA8888(4B/px)
                                   * 2=RGB565(2B/px) 3=YUV420
                                   * (1.5B/px, 像素数须偶); 4096
                                   * 对齐同 ALLOC2, usage 记纹理|
                                   * 帧缓冲模型位 0xc; 非真 gralloc */
            uint32_t wdt, hgt, fmt, slot = 16;
            uint32_t bytes = 0;
            if (dsz < 12) { failed = 1; break; }
            wdt = uk_hal_arg(data, dsz, 0);
            hgt = uk_hal_arg(data, dsz, 1);
            fmt = uk_hal_arg(data, dsz, 2);
            for (i = 0; i < 16; i++)
                if (!uk_hal_state.buffers[i].used) { slot = i; break; }
            if (!wdt || !hgt || wdt > 8192 || hgt > 8192 ||
                fmt < 1 || fmt > 3)
                err = -UK_EINVAL;
            else if (fmt == 3 && ((wdt * hgt) & 1u))
                err = -UK_EINVAL;   /* YUV420 半字节像素不整除 */
            else {
                bytes = fmt == 1 ? wdt * hgt * 4u
                        : fmt == 2 ? wdt * hgt * 2u
                                   : wdt * hgt * 3u / 2u;
                if (bytes > (128u << 20)) err = -UK_ENOMEM; /* 内存线: HAL 单缓冲 16->128MiB */
                else if (slot == 16) err = -UK_ENOSPC;
                else if (!uk_hal_alloc_quota_ok(
                             (bytes + 4095u) & ~4095u))
                    err = -UK_ENOSPC;  /* 总量配额超限不登记 */
                else {
                    uk_hal_state.buffers[slot].used = 1;
                    uk_hal_state.buffers[slot].id =
                        uk_hal_state.buf_next_id++;
                    uk_hal_state.buffers[slot].bytes = bytes;
                    uk_hal_state.buffers[slot].alloc_bytes =
                        (bytes + 4095u) & ~4095u;
                    uk_hal_state.buffers[slot].usage = 0xcu;
                    uk_hal_state.buffers[slot].w = wdt;
                    uk_hal_state.buffers[slot].h = hgt;
                    uk_hal_state.buffers[slot].fmt = fmt;
                    uk_hal_state.buffers[slot].refs = 1;
                    uk_hal_state.buf_allocs++;
                    vals[1] = uk_hal_state.buffers[slot].id;
                    vals[3] = uk_hal_state.buffers[slot].alloc_bytes;
                    uk_hal_emit(svc, UK_HAL_EV_STATE, vals[1]);
                }
            }
            vals[2] = bytes;
            vals[4] = 0xcu;
            vals[5] = uk_hal_state0(k, svc);
            vals[6] = fmt;
            n = 7;
        } else if (code == 17) {  /* GET_ALLOC_STATS2 含对齐浪费
                                   * 对账: waste=alloc-req 恒等 */
            uint32_t req = 0, alloc = 0;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used) {
                    req += uk_hal_state.buffers[i].bytes;
                    alloc += uk_hal_state.buffers[i].alloc_bytes;
                }
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = req;
            vals[3] = alloc;
            vals[4] = alloc - req;
            vals[5] = uk_hal_state.buf_allocs;
            vals[6] = uk_hal_state.buf_frees;
            vals[7] = 4096;       /* 对齐页 (profiles api37) */
            n = 8;
        } else if (code == 18) {  /* LIST_BUFFERS{offset} 登记序
                                   * 枚举 (同 LIST_KEYS 口径) */
            uint32_t off = uk_hal_arg(data, dsz, 0), seen = 0;
            if (dsz < 4) { failed = 1; break; }
            if (off >= 16) err = -UK_EINVAL;
            else {
                vals[2] = 0xffffffffu;  /* 该位无缓冲哨兵 */
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.buffers[i].used) {
                        if (seen == off) {
                            vals[2] = uk_hal_state.buffers[i].id;
                            vals[3] = uk_hal_state.buffers[i].bytes;
                            vals[4] =
                                uk_hal_state.buffers[i].alloc_bytes;
                            vals[5] = uk_hal_state.buffers[i].usage;
                        }
                        seen++;
                    }
            }
            vals[1] = uk_hal_state0(k, svc);
            vals[6] = off;
            n = 7;
        } else if (code == 19) {  /* RETAIN_BUFFER{id} 引用计数
                                   * +1 (上限 255); 非真 gralloc
                                   * 句柄, 记账形状态机 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    if (uk_hal_state.buffers[i].refs >= 255)
                        err = -UK_ERANGE;
                    else {
                        uk_hal_state.buffers[i].refs++;
                        uk_hal_emit(svc, UK_HAL_EV_STATE, id);
                    }
                    vals[2] = uk_hal_state.buffers[i].refs;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state0(k, svc);
            n = 4;
        } else if (code == 20) {  /* RELEASE_BUFFER{id} 引用计数
                                   * -1, 归零才真正释放并计 frees;
                                   * 旧 FREE 仍强制释放 (登记) */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0, freed = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    if (--uk_hal_state.buffers[i].refs == 0) {
                        uk_hal_state.buffers[i].used = 0;
                        uk_hal_state.buf_frees++;
                        freed = 1;
                    }
                    vals[2] = uk_hal_state.buffers[i].refs;
                    uk_hal_emit(svc, UK_HAL_EV_STATE, id);
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state0(k, svc);
            vals[4] = freed ? 1u : 0u;
            n = 5;
        } else if (code == 21) {  /* GET_BUFFER3{id} 全量读法:
                                   * vals[7]=refs|fmt<<16, 图形
                                   * 缓冲回读 ALLOC_DIM 宽高 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used &&
                    uk_hal_state.buffers[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.buffers[i].bytes;
                    vals[3] = uk_hal_state.buffers[i].alloc_bytes;
                    vals[4] = uk_hal_state.buffers[i].usage;
                    vals[5] = uk_hal_state.buffers[i].w;
                    vals[6] = uk_hal_state.buffers[i].h;
                    vals[7] = uk_hal_state.buffers[i].refs |
                        (uk_hal_state.buffers[i].fmt << 16);
                }
            if (!found) err = -UK_ENOENT;
            n = 8;
        } else if (code == 22) {  /* SET_BUFFER_USAGE{id,usage}
                                   * usage 掩码改写 (已知位
                                   * 0xf 同 ALLOC2, 未知位
                                   * EINVAL 不假装支持) */
            uint32_t id, usage;
            int found = 0;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            usage = uk_hal_arg(data, dsz, 1);
            vals[1] = id;
            if (usage & ~0xfu) err = -UK_EINVAL;
            else {
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.buffers[i].used &&
                        uk_hal_state.buffers[i].id == id) {
                        found = 1;
                        uk_hal_state.buffers[i].usage = usage;
                        vals[2] = usage;
                        vals[4] = uk_hal_state.buffers[i].bytes;
                    }
                if (!found) err = -UK_ENOENT;
                else uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            if (err) {
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.buffers[i].used &&
                        uk_hal_state.buffers[i].id == id) {
                        vals[2] = uk_hal_state.buffers[i].usage;
                        vals[4] = uk_hal_state.buffers[i].bytes;
                    }
            }
            vals[3] = uk_hal_state0(k, svc);
            n = 5;
        } else if (code == 23) {  /* GET_ALLOC_STATS3 聚合对账:
                                   * 引用总量/峰值/图形缓冲数
                                   * 与对齐浪费同源派生 */
            uint32_t req = 0, alloc = 0, refs = 0, max_refs = 0;
            uint32_t dim_n = 0;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used) {
                    req += uk_hal_state.buffers[i].bytes;
                    alloc += uk_hal_state.buffers[i].alloc_bytes;
                    refs += uk_hal_state.buffers[i].refs;
                    if (uk_hal_state.buffers[i].refs > max_refs)
                        max_refs = uk_hal_state.buffers[i].refs;
                    if (uk_hal_state.buffers[i].fmt) dim_n++;
                }
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = req;
            vals[3] = alloc;
            vals[4] = alloc - req;
            vals[5] = refs;
            vals[6] = max_refs;
            vals[7] = dim_n;
            n = 8;
        } else if (code == 24) {  /* LIST_BUFFERS2{offset} 登记
                                   * 序枚举含 refs/宽高 (同
                                   * LIST_BUFFERS 口径) */
            uint32_t off = uk_hal_arg(data, dsz, 0), seen = 0;
            if (dsz < 4) { failed = 1; break; }
            if (off >= 16) err = -UK_EINVAL;
            else {
                vals[2] = 0xffffffffu;  /* 该位无缓冲哨兵 */
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.buffers[i].used) {
                        if (seen == off) {
                            vals[2] = uk_hal_state.buffers[i].id;
                            vals[3] = uk_hal_state.buffers[i].bytes;
                            vals[4] = uk_hal_state.buffers[i].refs |
                                (uk_hal_state.buffers[i].fmt << 16);
                            vals[5] = uk_hal_state.buffers[i].w;
                            vals[6] = uk_hal_state.buffers[i].h;
                        }
                        seen++;
                    }
            }
            vals[1] = uk_hal_state0(k, svc);
            vals[7] = off;
            n = 8;
        } else if (code == 25) {  /* SET_ALLOC_QUOTA{bytes}
                                   * alloc_bytes 总量配额模型
                                   * (0=不限): 设配额低于当前
                                   * 总量不追溯释放, 新分配
                                   * 超配额 -ENOSPC */
            uint32_t quota = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (quota > (1024u << 20)) err = -UK_ERANGE; /* 内存线: HAL 配额上限 256MiB->1GiB */
            else {
                uk_hal_state.alloc_quota_bytes = quota;
                uk_hal_emit(svc, UK_HAL_EV_STATE, quota);
            }
            vals[1] = uk_hal_state.alloc_quota_bytes;
            vals[2] = uk_hal_alloc_total();
            vals[3] = uk_hal_state0(k, svc);
            n = 4;
        } else if (code == 26) {  /* GET_ALLOC_QUOTA */
            uint32_t total = uk_hal_alloc_total();
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = uk_hal_state.alloc_quota_bytes;
            vals[3] = total;
            vals[4] = uk_hal_state.alloc_quota_bytes
                ? (uk_hal_state.alloc_quota_bytes > total
                       ? uk_hal_state.alloc_quota_bytes - total : 0u)
                : 0xffffffffu;  /* 不限哨兵 */
            n = 5;
        } else if (code == 27) {  /* GET_ALLOC_STATS4 聚合 */
            uint32_t req = 0;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.buffers[i].used)
                    req += uk_hal_state.buffers[i].bytes;
            vals[1] = uk_hal_state0(k, svc);
            vals[2] = req;
            vals[3] = uk_hal_alloc_total();
            vals[4] = uk_hal_state.alloc_quota_bytes;
            vals[5] = uk_hal_state.buf_allocs;
            vals[6] = uk_hal_state.buf_frees;
            vals[7] = uk_hal_state.buf_next_id;
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_COMPOSER:
        if (code == 10) {         /* GET_DISPLAY */
            int present = k->disp_present || uk_hal_state.seeded;
            vals[1] = present ? 1u : 0u;
            vals[2] = k->disp_present ? k->disp_w
                      : (present ? 1080u : 0u);
            vals[3] = k->disp_present ? k->disp_h
                      : (present ? 2400u : 0u);
            vals[4] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            vals[5] = uk_hal_state0(k, svc);
            n = 6;
        } else if (code == 11) {  /* PRESENT 帧计数真推进 */
            if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (!k->disp_present &&
                     uk_hal_state.composer_power_mode == 0)
                err = -UK_EAGAIN;  /* 显示 off: 帧不推进不假成功;
                                    * 脚本显示面不受模型模式门控 */
            else {
                if (k->disp_present) k->disp_frame++;
                uk_hal_state.composer_frame =
                    k->disp_present ? k->disp_frame
                                    : uk_hal_state.composer_frame + 1;
                uk_hal_emit(svc, UK_HAL_EV_FRAME,
                            uk_hal_state.composer_frame);
            }
            vals[1] = uk_hal_state0(k, svc); n = 2;
        } else if (code == 12) {  /* SET_LAYER_COUNT{n} */
            uint32_t v = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (!v || v > 64) err = -UK_EINVAL;
            else {
                uk_hal_state.layer_count = v;
                uk_hal_emit(svc, UK_HAL_EV_STATE, v);
            }
            vals[1] = uk_hal_state.layer_count; n = 2;
        } else if (code == 13) {  /* GET_DISPLAY2 + 宽高比派生一致性 */
            int present = k->disp_present || uk_hal_state.seeded;
            vals[1] = present ? 1u : 0u;
            vals[2] = k->disp_present ? k->disp_w
                      : (present ? 1080u : 0u);
            vals[3] = k->disp_present ? k->disp_h
                      : (present ? 2400u : 0u);
            vals[4] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            vals[5] = uk_hal_state0(k, svc);
            vals[6] = uk_hal_state.layer_count;
            vals[7] = vals[3] ? vals[2] * 1000u / vals[3] : 0u;
            n = 8;
        } else if (code == 14) {  /* SET_REFRESH{hz} 模型刷新率:
                                   * 脚本显示面权威 -> EBUSY 不覆盖
                                   * 注入值; present 种子面可调 */
            uint32_t hz = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (k->disp_present) err = -UK_EBUSY;
            else if (hz < 24 || hz > 240) err = -UK_EINVAL;
            else {
                uk_hal_state.composer_hz = hz;
                uk_hal_emit(svc, UK_HAL_EV_STATE, hz);
            }
            vals[1] = k->disp_present ? k->disp_hz
                      : uk_hal_state.composer_hz;
            n = 2;
        } else if (code == 15) {  /* GET_FRAME_STATS */
            int present = k->disp_present || uk_hal_state.seeded;
            uint32_t hz = k->disp_present ? k->disp_hz
                          : (present ? uk_hal_state.composer_hz : 0u);
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = uk_hal_state.layer_count;
            vals[4] = hz;
            vals[5] = hz ? 1000000u / hz : 0u;  /* 帧间隔 us 派生 */
            vals[6] = k->disp_present ? 1u : 0u; /* 1=脚本 0=模型 */
            n = 7;
        } else if (code == 16) {  /* SET_POWER_MODE{0off 1on 2doze}
                                   * 显示电源模型; 脚本显示面权威
                                   * EBUSY 不覆盖注入面 (同刷新率) */
            uint32_t mode = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (k->disp_present) err = -UK_EBUSY;
            else if (mode > 2) err = -UK_EINVAL;
            else {
                uk_hal_state.composer_power_mode = mode;
                uk_hal_emit(svc, UK_HAL_EV_STATE, mode);
            }
            vals[1] = k->disp_present ? 1u
                      : uk_hal_state.composer_power_mode;
            vals[2] = uk_hal_state0(k, svc);
            n = 3;
        } else if (code == 17) {  /* GET_POWER_MODE */
            int present = k->disp_present || uk_hal_state.seeded;
            vals[1] = present ? 1u : 0u;
            vals[2] = k->disp_present ? 1u
                      : uk_hal_state.composer_power_mode;
            vals[3] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            vals[4] = uk_hal_state0(k, svc);
            vals[5] = k->disp_present ? 1u : 0u; /* 1=脚本 0=模型 */
            n = 6;
        } else if (code == 18) {  /* GET_VSYNC_STATS 聚合对账面 */
            int present = k->disp_present || uk_hal_state.seeded;
            uint32_t hz = k->disp_present ? k->disp_hz
                          : (present ? uk_hal_state.composer_hz : 0u);
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = hz;
            vals[4] = hz ? 1000000u / hz : 0u;
            vals[5] = uk_hal_state.layer_count;
            vals[6] = k->disp_present ? 1u
                      : uk_hal_state.composer_power_mode;
            vals[7] = k->disp_present ? 1u : 0u;
            n = 8;
        } else if (code == 19) {  /* SET_LAYER{idx,visible,alpha}
                                   * 每图层模型状态 (非真 HWC 图层
                                   * 合成); idx 须 < layer_count */
            uint32_t idx, vis, alpha;
            if (dsz < 12) { failed = 1; break; }
            idx = uk_hal_arg(data, dsz, 0);
            vis = uk_hal_arg(data, dsz, 1);
            alpha = uk_hal_arg(data, dsz, 2);
            if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (idx >= uk_hal_state.layer_count)
                err = -UK_ENOENT;
            else if (vis > 1) err = -UK_EINVAL;
            else if (alpha > 1000) err = -UK_ERANGE;
            else if (vis && uk_hal_state.layer_visible_budget &&
                     !((uk_hal_state.layer_visible_mask >> idx) & 1u) &&
                     uk_hal_visible_count() >=
                         uk_hal_state.layer_visible_budget)
                err = -UK_EBUSY;  /* 可见预算满, 不改状态 */
            else {
                if (vis)
                    uk_hal_state.layer_visible_mask |=
                        (uint64_t)1 << idx;
                else
                    uk_hal_state.layer_visible_mask &=
                        ~((uint64_t)1 << idx);
                uk_hal_state.layer_alpha_permille[idx] = alpha;
                uk_hal_emit(svc, UK_HAL_EV_STATE, idx);
            }
            vals[1] = idx;
            vals[2] = idx < 64
                ? (uint32_t)((uk_hal_state.layer_visible_mask >> idx)
                             & 1u) : 0u;
            vals[3] = idx < 64
                ? uk_hal_state.layer_alpha_permille[idx] : 0u;
            vals[4] = uk_hal_state.layer_count;
            n = 5;
        } else if (code == 20) {  /* GET_LAYER{idx} */
            uint32_t idx = uk_hal_arg(data, dsz, 0);
            int present = k->disp_present || uk_hal_state.seeded;
            if (dsz < 4) failed = 1;
            else if (!present) err = -UK_ENODEV;
            else if (idx >= uk_hal_state.layer_count)
                err = -UK_ENOENT;
            else {
                vals[1] = idx;
                vals[2] = (uint32_t)
                    ((uk_hal_state.layer_visible_mask >> idx) & 1u);
                vals[3] = uk_hal_state.layer_alpha_permille[idx];
                vals[4] = uk_hal_state.layer_count;
                vals[5] = uk_hal_state0(k, svc);
                vals[6] = k->disp_present ? 1u : 0u;
            }
            n = 7;
        } else if (code == 21) {  /* GET_COMPOSER_STATS 聚合对账:
                                   * 可见图层计数同源派生 */
            int present = k->disp_present || uk_hal_state.seeded;
            uint32_t vis_n = 0, j;
            for (j = 0; j < uk_hal_state.layer_count && j < 64; j++)
                if ((uk_hal_state.layer_visible_mask >> j) & 1u)
                    vis_n++;
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = uk_hal_state.layer_count;
            vals[4] = vis_n;
            vals[5] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            vals[6] = k->disp_present ? 1u
                      : uk_hal_state.composer_power_mode;
            vals[7] = k->disp_present ? 1u : 0u;
            n = 8;
        } else if (code == 22) {  /* SET_LAYER_ORDER{idx,z}
                                   * z 序置换模型 (非真 HWC 合
                                   * 成序): 图层移到位置 z,
                                   * 其余顺移, 64 槽置换恒等 */
            uint32_t idx, z, pos = 64, j;
            if (dsz < 8) { failed = 1; break; }
            idx = uk_hal_arg(data, dsz, 0);
            z = uk_hal_arg(data, dsz, 1);
            if (!k->disp_present && !uk_hal_state.seeded)
                err = -UK_ENODEV;
            else if (idx >= uk_hal_state.layer_count ||
                     z >= uk_hal_state.layer_count)
                err = -UK_ENOENT;
            else {
                for (j = 0; j < 64; j++)
                    if (uk_hal_state.layer_zorder[j] == idx) pos = j;
                if (pos < z) {
                    for (j = pos; j < z; j++)
                        uk_hal_state.layer_zorder[j] =
                            uk_hal_state.layer_zorder[j + 1];
                } else if (pos > z) {
                    for (j = pos; j > z; j--)
                        uk_hal_state.layer_zorder[j] =
                            uk_hal_state.layer_zorder[j - 1];
                }
                uk_hal_state.layer_zorder[z] = idx;
                uk_hal_emit(svc, UK_HAL_EV_STATE, idx);
            }
            vals[1] = idx;
            vals[2] = z;
            vals[3] = uk_hal_state.layer_count;
            vals[4] = uk_hal_state.layer_count
                ? uk_hal_state.layer_zorder[
                      uk_hal_state.layer_count - 1] : 0xffffffffu;
            n = 5;
        } else if (code == 23) {  /* GET_LAYER2{idx} 含 z 位置 */
            uint32_t idx = uk_hal_arg(data, dsz, 0), j;
            int present = k->disp_present || uk_hal_state.seeded;
            if (dsz < 4) failed = 1;
            else if (!present) err = -UK_ENODEV;
            else if (idx >= uk_hal_state.layer_count)
                err = -UK_ENOENT;
            else {
                vals[1] = idx;
                vals[2] = (uint32_t)
                    ((uk_hal_state.layer_visible_mask >> idx) & 1u);
                vals[3] = uk_hal_state.layer_alpha_permille[idx];
                vals[4] = 0xffffffffu;
                for (j = 0; j < 64; j++)
                    if (uk_hal_state.layer_zorder[j] == idx)
                        vals[4] = j;
                vals[5] = uk_hal_state.layer_count;
                vals[6] = uk_hal_state0(k, svc);
                vals[7] = k->disp_present ? 1u : 0u;
            }
            n = 8;
        } else if (code == 24) {  /* GET_COMPOSER_STATS2 聚合:
                                   * 可见计数/顶层图层同源 */
            int present = k->disp_present || uk_hal_state.seeded;
            uint32_t vis_n = 0, j;
            for (j = 0; j < uk_hal_state.layer_count && j < 64; j++)
                if ((uk_hal_state.layer_visible_mask >> j) & 1u)
                    vis_n++;
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = uk_hal_state.layer_count;
            vals[4] = vis_n;
            vals[5] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            vals[6] = k->disp_present ? 1u
                      : uk_hal_state.composer_power_mode;
            vals[7] = present && uk_hal_state.layer_count
                ? uk_hal_state.layer_zorder[
                      uk_hal_state.layer_count - 1]
                : 0xffffffffu;  /* 缺席顶层哨兵不编造 */
            n = 8;
        } else if (code == 25) {  /* SET_VISIBLE_BUDGET{n}
                                   * 可见图层预算模型 (0=不限,
                                   * 1..64): 设预算低于当前
                                   * 可见数不追溯隐藏 */
            uint32_t budget = uk_hal_arg(data, dsz, 0);
            int present = k->disp_present || uk_hal_state.seeded;
            if (dsz < 4) failed = 1;
            else if (!present) err = -UK_ENODEV;
            else if (budget > 64) err = -UK_ERANGE;
            else {
                uk_hal_state.layer_visible_budget = budget;
                uk_hal_emit(svc, UK_HAL_EV_STATE, budget);
            }
            vals[1] = uk_hal_state.layer_visible_budget;
            vals[2] = uk_hal_visible_count();
            vals[3] = uk_hal_state.layer_count;
            n = 4;
        } else if (code == 26) {  /* GET_LAYER3{idx} 预算读法 */
            uint32_t idx = uk_hal_arg(data, dsz, 0), j;
            int present = k->disp_present || uk_hal_state.seeded;
            if (dsz < 4) failed = 1;
            else if (!present) err = -UK_ENODEV;
            else if (idx >= uk_hal_state.layer_count)
                err = -UK_ENOENT;
            else {
                vals[1] = idx;
                vals[2] = (uint32_t)
                    ((uk_hal_state.layer_visible_mask >> idx) & 1u);
                vals[3] = uk_hal_state.layer_alpha_permille[idx];
                vals[4] = 0xffffffffu;
                for (j = 0; j < 64; j++)
                    if (uk_hal_state.layer_zorder[j] == idx)
                        vals[4] = j;
                vals[5] = uk_hal_state.layer_visible_budget;
                vals[6] = uk_hal_visible_count();
                vals[7] = uk_hal_state0(k, svc);
            }
            n = 8;
        } else if (code == 27) {  /* GET_COMPOSER_STATS3 聚合 */
            int present = k->disp_present || uk_hal_state.seeded;
            vals[1] = present ? 1u : 0u;
            vals[2] = uk_hal_state0(k, svc);
            vals[3] = uk_hal_state.layer_count;
            vals[4] = uk_hal_visible_count();
            vals[5] = uk_hal_state.layer_visible_budget;
            vals[6] = present && uk_hal_state.layer_count
                ? uk_hal_state.layer_zorder[
                      uk_hal_state.layer_count - 1]
                : 0xffffffffu;
            vals[7] = k->disp_present ? k->disp_hz
                      : (present ? uk_hal_state.composer_hz : 0u);
            n = 8;
        } else failed = 1;
        break;

    case UK_HAL_KEYMASTER:
        if (code == 10) {         /* GET_CAPABILITIES */
            vals[1] = 1;
            vals[2] = 0xfu;       /* 算法掩码模型值 (4 类登记) */
            vals[3] = uk_hal_state.key_count;
            n = 4;
        } else if (code == 11) {  /* GENERATE_KEY{id,alg} 句柄登记 */
            uint32_t id, alg, slot = 16;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            alg = uk_hal_arg(data, dsz, 1);
            for (i = 0; i < 16; i++) {
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) slot = 17;
                else if (!uk_hal_state.keys[i].used && slot == 16)
                    slot = i;
            }
            if (alg > 3) err = -UK_EINVAL;
            else if (slot == 17) err = -UK_EEXIST;
            else if (slot == 16) err = -UK_ENOSPC;
            else {
                uk_hal_state.keys[slot].used = 1;
                uk_hal_state.keys[slot].id = id;
                uk_hal_state.keys[slot].alg = alg;
                uk_hal_state.keys[slot].created_tick =
                    uk_hal_state.tick;
                uk_hal_state.keys[slot].purpose_mask = 0;
                uk_hal_state.keys[slot].expiry_age = 0;
                uk_hal_state.key_count++;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id; vals[2] = uk_hal_state.key_count; n = 3;
        } else if (code == 12) {  /* DELETE_KEY{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    uk_hal_state.keys[i].used = 0;
                }
            if (!found) err = -UK_ENOENT;
            else {
                uk_hal_state.key_count--;
                uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            vals[1] = id; vals[2] = uk_hal_state.key_count; n = 3;
        } else if (code == 13) {  /* KEY_EXISTS{id} */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            if (dsz < 4) failed = 1;
            else {
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.keys[i].used &&
                        uk_hal_state.keys[i].id == id)
                        vals[1] = 1;
            }
            n = 2;
        } else if (code >= 14 && code <= 18) {
            /* SIGN/ENCRYPT/VERIFY/ATTEST/EXPORT: 无密码学/证明
             * 实现, 一律显式 -ENOSYS, 不冒充 keymaster 能力。 */
            err = -UK_ENOSYS;
            n = 1;
        } else if (code == 19) {  /* GET_KEY{id} 句柄登记查询 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.keys[i].alg;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state.key_count;
            n = 4;
        } else if (code == 20) {  /* LIST_KEYS{offset} 登记序枚举 */
            uint32_t off = uk_hal_arg(data, dsz, 0), seen = 0;
            if (dsz < 4) { failed = 1; break; }
            if (off >= 16) err = -UK_EINVAL;
            else {
                vals[2] = 0xffffffffu;  /* 该位无键哨兵 */
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.keys[i].used) {
                        if (seen == off) {
                            vals[2] = uk_hal_state.keys[i].id;
                            vals[3] = uk_hal_state.keys[i].alg;
                        }
                        seen++;
                    }
            }
            vals[1] = uk_hal_state.key_count;
            vals[4] = off;
            n = 5;
        } else if (code == 21 || code == 22) {
            /* IMPORT_KEY/BEGIN_OPERATION: 无密钥材料与密码学
             * 实现, 显式 -ENOSYS 不冒充。 */
            err = -UK_ENOSYS;
            n = 1;
        } else if (code == 23) {  /* GET_KEY2{id} 句柄登记+诚实面:
                                   * crypto_supported/material 恒
                                   * 0, 登记不冒充密钥存在 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.keys[i].alg;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state.key_count;
            vals[4] = 0;          /* crypto_supported */
            vals[5] = 0;          /* material_present */
            n = 6;
        } else if (code == 24) {  /* FINISH_OPERATION: 无操作会话/
                                   * 密码学实现, -ENOSYS 不冒充 */
            err = -UK_ENOSYS;
            n = 1;
        } else if (code == 25) {  /* GET_CRYPTO_CAPS 六项恒 0:
                                   * sign/encrypt/verify/attest/
                                   * export/import 均未实现 */
            vals[1] = uk_hal_state.key_count;
            vals[2] = 0; vals[3] = 0; vals[4] = 0;
            vals[5] = 0; vals[6] = 0; vals[7] = 0;
            n = 8;
        } else if (code == 26) {  /* GET_KEY3{id} 登记年龄+诚实面:
                                   * age=逻辑 tick 差 (非墙钟);
                                   * crypto/material 恒 0 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.keys[i].alg;
                    vals[6] = uk_hal_state.tick -
                              uk_hal_state.keys[i].created_tick;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state.key_count;
            vals[4] = 0;          /* crypto_supported */
            vals[5] = 0;          /* material_present */
            vals[7] = 16;         /* 登记容量 */
            n = 8;
        } else if (code == 27) {  /* GET_KEY_STATS 按算法聚合:
                                   * vals[2..5]=alg0..3 计数,
                                   * crypto_supported 恒 0 */
            uint32_t by_alg[4] = { 0, 0, 0, 0 };
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].alg < 4)
                    by_alg[uk_hal_state.keys[i].alg]++;
            vals[1] = uk_hal_state.key_count;
            vals[2] = by_alg[0]; vals[3] = by_alg[1];
            vals[4] = by_alg[2]; vals[5] = by_alg[3];
            vals[6] = 0;          /* crypto_supported */
            vals[7] = 16;         /* 登记容量 */
            n = 8;
        } else if (code == 28) {  /* ABORT_OPERATION: 无操作会话/
                                   * 密码学实现, -ENOSYS 不冒充 */
            err = -UK_ENOSYS;
            n = 1;
        } else if (code == 29) {  /* SET_KEY_TAGS{id,purpose}
                                   * 用途标签登记 (已知位 0xf
                                   * 模型掩码; 只是登记元数据,
                                   * 不冒充用途强制/密码学) */
            uint32_t id, purpose;
            int found = 0;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            purpose = uk_hal_arg(data, dsz, 1);
            vals[1] = id;
            if (purpose & ~0xfu) err = -UK_EINVAL;
            else {
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.keys[i].used &&
                        uk_hal_state.keys[i].id == id) {
                        found = 1;
                        uk_hal_state.keys[i].purpose_mask = purpose;
                        vals[2] = purpose;
                    }
                if (!found) err = -UK_ENOENT;
                else uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            }
            if (err) {
                for (i = 0; i < 16; i++)
                    if (uk_hal_state.keys[i].used &&
                        uk_hal_state.keys[i].id == id)
                        vals[2] = uk_hal_state.keys[i].purpose_mask;
            }
            vals[3] = uk_hal_state.key_count;
            vals[4] = 0;          /* crypto_supported */
            n = 5;
        } else if (code == 30) {  /* GET_KEY4{id} 标签+年龄+
                                   * 诚实面 (crypto/material
                                   * 恒 0, 登记不冒充密钥) */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.keys[i].alg;
                    vals[6] = uk_hal_state.tick -
                              uk_hal_state.keys[i].created_tick;
                    vals[7] = uk_hal_state.keys[i].purpose_mask;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = uk_hal_state.key_count;
            vals[4] = 0;          /* crypto_supported */
            vals[5] = 0;          /* material_present */
            n = 8;
        } else if (code == 31) {  /* ROTATE_KEY: 无密钥材料/
                                   * 密码学实现, -ENOSYS 不冒充 */
            err = -UK_ENOSYS;
            n = 1;
        } else if (code == 32) {  /* SET_KEY_EXPIRY{id,age}
                                   * 登记过期模型 (tick 数,
                                   * 0=永不过期): 只登记不
                                   * 冒充密钥有效期强制 */
            uint32_t id, age;
            int found = 0;
            if (dsz < 8) { failed = 1; break; }
            id = uk_hal_arg(data, dsz, 0);
            age = uk_hal_arg(data, dsz, 1);
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    if (age <= 1000000u)
                        uk_hal_state.keys[i].expiry_age = age;
                    vals[2] = uk_hal_state.keys[i].expiry_age;
                }
            if (!found) err = -UK_ENOENT;
            else if (age > 1000000u) err = -UK_ERANGE;
            else uk_hal_emit(svc, UK_HAL_EV_STATE, id);
            vals[1] = id;
            vals[3] = uk_hal_state.key_count;
            vals[4] = 0;          /* crypto_supported */
            n = 5;
        } else if (code == 33) {  /* GET_KEY5{id} 过期读法:
                                   * crypto/material 恒 0 */
            uint32_t id = uk_hal_arg(data, dsz, 0);
            int found = 0;
            if (dsz < 4) { failed = 1; break; }
            vals[1] = id;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_state.keys[i].id == id) {
                    found = 1;
                    vals[2] = uk_hal_state.keys[i].alg;
                    vals[5] = uk_hal_state.tick -
                              uk_hal_state.keys[i].created_tick;
                    vals[6] = uk_hal_state.keys[i].expiry_age;
                    vals[7] = uk_hal_key_expired(i) ? 1u : 0u;
                }
            if (!found) err = -UK_ENOENT;
            vals[3] = 0;          /* crypto_supported */
            vals[4] = 0;          /* material_present */
            n = 8;
        } else if (code == 34) {  /* PURGE_EXPIRED_KEYS 清理
                                   * 已过期登记 (未过期不动;
                                   * 密码学仍 ENOSYS) */
            uint32_t purged = 0;
            for (i = 0; i < 16; i++)
                if (uk_hal_state.keys[i].used &&
                    uk_hal_key_expired(i)) {
                    uk_hal_state.keys[i].used = 0;
                    purged++;
                }
            uk_hal_state.key_count -= purged;
            if (purged) uk_hal_emit(svc, UK_HAL_EV_STATE, purged);
            vals[1] = purged;
            vals[2] = uk_hal_state.key_count;
            vals[3] = 0;          /* crypto_supported */
            n = 4;
        } else failed = 1;
        break;

    default:
        failed = 1;
        break;
    }

out:
    if (failed || err) uk_hal_state.errors[svc]++;
    if (flags & UK_TF_ONE_WAY) {
        uk_br_cmd(k, w, UK_BR_TXN_COMPLETE);
    } else if (failed) {
        uk_br_cmd(k, w, UK_BR_FAILED_REPLY);
    } else {
        uint8_t buf[32];
        if (n > 8) n = 8;
        vals[0] = code == 1 ? 37u : (uint32_t)err;
        for (i = 0; i < n; i++) uk_put32(buf, i * 4, vals[i]);
        uk_br_txn(k, w, UK_BR_REPLY, NULL, buf, n * 4, code);
    }
    uk_hal_flush_callbacks(k, fd, svc, w);
    return 1;
}

#endif /* UK_HAL_INC */
