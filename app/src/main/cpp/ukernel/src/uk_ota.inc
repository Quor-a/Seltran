/* uk_ota.inc - OTA A/B 更新面 (完整安卓对齐 phase5, P0)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * clean-room 按公开 A/B OTA 架构: update_engine 流式写非活动槽,
 * 开始先 markBootSuccessful 当前槽并 setSlotAsUnbootable 目标槽,
 * 分区逐个 hash 校验, 全过才 setActiveBootSlot, 新槽首启成功
 * markBootSuccessful, 失败耗尽 tries 回退旧槽。资料分离
 * research/android-completeness/ota-ab*.html 只读。
 * 本面为脚本模型 (--ota-update SCRIPT): device/current/slot/
 * begin/write/finish/boot/cancel 行驱动槽状态机与 payload 元数据
 * 对账 (pre-device/降级/分区清单), 非真 update_engine/payload.bin
 * 真刷写。phase21 差分/postinstall: begin delta=1 须
 * source_timestamp 与当前槽对账, source 行声明源分区 hash,
 * write op=replace/source-copy/source-bsdiff/zero/discard
 * (源 op 校验声明 hash, 不符 abort; 全量包拒源 op; zero/discard
 * 须零 hash), postinstall= 清单在 finish 前逐个跑, 必选失败
 * abort 不激活/可选失败计数继续。phase22 Virtual A/B:
 * minor_version=0 全量/>0 差分与 delta 对账不符拒; cow=1
 * finish 建 snapshot, boot 成功启动 merge (snapuserd 形),
 * merge 进度单调/失败 retry/完成删 COW, merge 未完拒新 OTA,
 * pending-boot cancel 取消 snapshot 回退旧槽。phase23 COW
 * compression (none/gz/lz4/zstd 声明校验, 无 cow 拒) 与
 * snapshot 状态持久化 (persist 写带校验和状态文件, 跨进程
 * restore 续 merge/boot, 损坏/缺失拒不改状态, merge 完成
 * 删 COW 与状态文件)。phase24 COW 大小/压缩率账
 * (cow_size 未压缩字节 + cow_compression_factor 百分比,
 * 压缩后大小向上取整/节省/merge 字节进度, persist 保留)
 * 与 payload 签名头对账 (CrAU 魔数/版本 2/manifest 与
 * metadata 签名大小/metadata hash, 不符拒不进 writing)。
 * phase25 payload manifest 分区对账 (manifest_parts=
 * 名:大小:sha256 清单须与 partitions 集合全等, write 须带
 * size 且大小/hash 与 manifest 同源, 不符拒/abort) 与 COW
 * merge 失败字节账 (fail/retry 输出已合并/剩余字节, retry
 * 续账不回退, persist/restore 保留 manifest 与字节账)。
 * phase26 manifest 分区 extents 覆盖对账 (manifest_extents=
 * 分区:偏移+长度+... 须无间隙/无重叠恰覆盖 manifest 大小,
 * 集合与 partitions 全等) 与 COW merge 失败/重试次数 +
 * 指数退避账 (1000ms 起翻倍封顶 60000ms, persist/restore
 * 保留, 状态不一致 corrupt 拒, 旧状态文件无键兼容)。
 * phase27 差分 source 分区对账 (begin source_parts=
 * 名:大小:sha256 仅 delta, 集合与 partitions 全等,
 * source_extents= 恰覆盖 source 大小; source 行/write 源 op
 * 与声明 hash/大小同源) 与 COW merge 失败原因分类账
 * (merge fail reason=io/corrupt/timeout/unknown 分计 +
 * 末次原因, merge retry waited_ms 须 >= 退避否则拒不计数,
 * 累计等待账, persist/restore 保留, 旧状态文件兼容)。
 * phase28 write 源 op 读范围对账 (source_read=off+len+...
 * 须落在声明 source_extents 单个 extent 内, 跨界/越界/重叠/
 * 形坏拒不写, 非源 op/无声明 extents 拒, 读字节/extent 总账
 * persist/restore 保留) 与 merge 失败原因驱动退避/上限
 * (timeout 末次原因退避双倍封顶 60000ms, corrupt 达 3 次
 * 重试上限拒, merge cancel 取消 snapshot 删状态逃逸) 与
 * begin merge_max_retries=0..100 重试上限账 (须 cow, 超限
 * retry 拒不计数, persist/restore 保留, 旧状态文件兼容)。
 * phase29 write dst 写范围对账 (dst_write=off+len+... 须落在
 * 声明 manifest_extents 单个 extent 内, replace/zero/discard/
 * 源 op 同口径, 跨界/越界/重叠/形坏拒不写, 无声明 extents
 * 拒, 写字节/extent 总账 persist/restore 保留) 与 merge
 * 取消扩面 (snapshotted/merging/merge-failed 均可 cancel:
 * snapshotted 取消槽回退旧槽, merging 取消已合并字节保留/
 * 未合并字节记 discarded 账, 取消后可 begin 新 OTA,
 * cancelled_from/discarded persist/restore 保留)。phase30
 * dst_write 与 source_read 字节对应对账 (源 op 双声明时
 * source-copy 读/写字节须全等不符拒不写, source-bsdiff
 * 双声明记配对账 paired_ops/src/dst 总账 persist/restore
 * 保留, 单声明旧口径不变) 与 merge cancel COW 块级明细账
 * (4096B 块: total=ceil(cow_size/4096), retained 按进度
 * 块数, discarded=total-retained, boot-fail/cancel 形同源,
 * persist/restore 复核篡改 corrupt, 旧状态兼容推导)。phase31
 * bsdiff 读/写比与 dst 覆盖完整性账 (bsdiff 双声明 ops/src/dst/
 * expansion/ratio_permille 总账; dst_write 跨 write 区间并集
 * covered/gap/coverage_permille/overlap 账, 区间明细 persist/
 * restore 同源复核, 旧状态兼容) 与 COW 部分块字节级保留明细
 * (merged 尾部部分块 retained/discarded 字节分账 + 整块数,
 * cancel/summary/restore 同源, persist 篡改 corrupt)。phase32
 * dst 覆盖区间表扩 4096 段 + 分片 persist (dst_coverage_N,
 * restore 连续分片/全局重叠复核) + 溢出明细账 (超表段/未表示
 * 字节/detail_complete, restore 精确复核) 与 COW merge 进行中
 * 部分块实时账 (merging/merge-failed 非 cancel partial 面与
 * cancel 同源推导, persist/restore 保留, 旧状态兼容)。phase33
 * dst 覆盖溢出重计防护 (超表段入影子表精确记 overlap 不重计
 * covered, protected/unprotected 分账 + 影子分片 persist/
 * restore 复核, 影子亦满 unprotected 响亮登记) 与 COW merge
 * completed 部分块账 (full/partial retained/discarded 终面与
 * merging 同源推导, persist/restore 保留, 旧状态兼容)。phase34
 * COW snapshotted 待合并账 (pending 字节/整块/尾部部分块与
 * merging/merge-failed 同源对账: retained 整块+partial retained/
 * discarded+pending 整块/尾部 = cow_size, snapshot/detail/
 * persist/restore 同源, 篡改 corrupt, 旧状态兼容推导) 与 dst
 * 覆盖 unprotected 响亮拒写 (主表+影子表合计 8192 段后新段
 * 无精确表示时整 write 预检模拟拒绝无副作用, 不再产生
 * unprotected 重计面; 已表示段重写/桥接仍放行)。phase35
 * COW merge-failed/retry/completed partial+pending 面同源
 * (fail 行/retry 续行/completed 行与 merging/detail/persist/
 * restore 全等, retry 后再 fail 面随进度更新不回退) 与 dst
 * 覆盖拒写后桥接恢复账 (拒写计数/桥接释放段/恢复写计数,
 * detail/拒写行/persist/restore 同源, 篡改 corrupt, 旧状态
 * 无键兼容归零; 桥接合并释放段位后分段重试放行)。phase36
 * COW cancel-from-failed/merging/snapshotted pending-before 与
 * discarded 对账 (cancel 行 partial+pending 归零面/取消前
 * pending 三面/discarded 全等标记, persist discarded 篡改
 * corrupt, restore/summary 同源) 与 dst 覆盖恢复账跨 begin
 * 重置显式面 (begin 行 prev 三计数+reset 标记, 拒 begin 不
 * 重置; restore 行恢复账显式, restore 后 begin 以恢复账为
 * prev 重置不续计旧账)。phase37 COW prev begin 对账面
 * (成功 begin 同行显上一轮 COW 终账 merged/discarded/
 * pending/reconciled, 多轮只承上一轮不串 prev-of-prev,
 * 拒 begin 不消费 prev)。phase38 prev 面 persist/restore
 * 跨进程承接 (persist 显式 cow_prev_* 终账键与 merge 账
 * 同源, restore 精确复核篡改 corrupt, 旧状态无键兼容
 * 推导并标 source=derived) 与 snapshotted/merging/
 * merge-failed 拒 begin prev 面显式登记 consumed=0
 * (snapshotted pending-boot 亦响亮 reject 不再脚本 invalid)。
 * phase39 dst_cov prev 三计数显式键组 persist/restore 跨进程
 * 同行对账 (dst_cov_prev_* 三键与恢复账同源, 篡改 corrupt,
 * 旧状态无键推导/父账缺失孤儿归零) 与 completed/cancelled
 * restore 后全部拒 begin prev 双面登记 consumed=0 不消费。
 * phase40 prev 双面 summary/detail 同行显式面 (begin 入口/
 * persist/restore 同点捕获 prev 快照, 成功 begin 标
 * consumed=1 不串新账, 拒 begin consumed=0) 与 stage1/2
 * 等脚本 invalid 形 prev 登记 (ota_invalid 同行 prev 快照,
 * stage1 二次 begin 不覆盖已消费 prev)。phase41 prev 快照
 * 显式键组 persist/restore 跨进程同行; phase42 成功 begin
 * 后 stage1/merge none persist 写 consumed/valid=0 快照;
 * phase43 staging cancel/write abort 后 stage4/merge none
 * persist 同形 (cancel 行 prev 双面登记, consumed 快照跨
 * cancel 原样保留, restore stage4 须显式快照键组且
 * active=current/target 不可启动, merge none 有效快照须
 * consumed=1, 再 begin 不串账; 初始 stage0 仍拒)。phase44
 * 无 COW stage2 pending-boot / stage3 done merge none
 * persist 同形 (快照原样 consumed/valid=0, restore 须显式
 * 快照键组+cow=0+槽面 stage2 active=target 可启动/
 * stage3 current=active=target, 跨进程续 boot/begin)。phase45
 * boot failure 回滚后 stage 面 persist: aborted/fallbacks
 * 计数入 persist 键组跨进程 restore 不丢 (双键同行, 单键
 * 缺失/负数 corrupt, 旧文件双缺兼容推导 0); stage4 target
 * successful 恒 corrupt, merge none stage4 target tries
 * 须 0 (回滚/cancel 终态, COW cancel tries 保留不误判)。phase46
 * rejected/postinstall 计数 persist: rejected/postinstall_ok/
 * postinstall_optional_failures 累计计数与 declared/optional/
 * done 三面入 persist 六键组跨进程 restore 不丢 (六键同行,
 * 单缺/负数/超界/面非子集/stage2-3 declared 未全 done
 * corrupt, 旧文件六缺兼容推导 0/空; 再 begin 计数承接三面
 * 重置)。phase47 AIDL parcel 对账: parcel 行驱动
 * update_engine 事务面 (interface token/事务码/data_size
 * 上限 1040384/oneway 半量/flat 对象偏移 4 对齐单调不
 * 重叠在界/类型与偏移数全等/fd 上限 1024, 口径同 binder
 * 模型 validate_parcel), 接受/拒绝账本 parcel_ok/
 * parcel_rejected (拒绝同计总 rejected)/parcel_bytes/
 * parcel_objects/parcel_fds/parcel_last_code 入 persist
 * 六键组跨进程 restore 不丢 (六键同行, 单缺/负数/账本
 * 不一致 corrupt, 旧文件六缺兼容推导 0/none)。phase48
 * parcel 载荷逐字段对账: applyPayload/
 * verifyPayloadApplicable/allocateSpaceForPayload 的
 * payload_url/payload_offset/payload_size/headers 可选但
 * 须完整成组 (非载荷事务码带字段拒), header 必备
 * FILE_HASH/FILE_SIZE/METADATA_HASH/METADATA_SIZE +
 * POWERWASH/SWITCH_SLOT_ON_REBOOT/RUN_POST_INSTALL
 * 布尔面逐项校验 (未知/重复/缺失/坏哈希/坏布尔拒),
 * FILE_SIZE 与 payload_size 同源, METADATA_SIZE 与已声明
 * payload 头 manifest+sig 同源 (begin 头与既有载荷账
 * 亦同源), 账本 parcel_payload_ok/bytes/last_offset/
 * last_size/parcel_metadata_size 入 persist 五键组
 * (五键同行, 单缺/负数/账本不一致 corrupt, 五缺旧兼容)。
 * phase49 FILE_HASH/METADATA_HASH 真字节对哈希:
 * payload_file= 显式声明本地真文件且 payload_url 须
 * file:// 同路径绑定, 按 offset/size 切片流式 SHA-256
 * 核 FILE_HASH, 切片前 METADATA_SIZE 字节核
 * METADATA_HASH (不可读/文件短/metadata 超载荷/双哈希
 * 不符/url 不绑定响亮拒); 无 payload_file 旧形只核
 * 形状不冒充已验; 账本 parcel_hash_verified/
 * parcel_file_hash/parcel_metadata_hash 入 persist
 * 三键组 (三键同行, 单缺/verified 超 parcel_payload_ok/
 * 坏哈希/zero-verified 带哈希 corrupt, 三缺旧兼容)。
 * phase50 IUpdateEngineCallback 回调身份逐字段对账:
 * bind/unbind parcel 可带 callback_token/id/pid/uid 完整
 * 字段组 (token 须 IUpdateEngineCallback, id 形状与
 * pid/uid 界逐项校验, 须带 binder flat 对象; 已绑异
 * 身份 bind/unbind 身份不符/未绑解绑/非 bind-unbind 码
 * 带字段/部分成组响亮拒, 同身份重绑幂等计数); 账本
 * parcel_callback_bound/id/pid/uid/binds/unbinds 入
 * persist 六键组 (六键同行, 单缺/bound 与身份面不一
 * 致/unbinds 超 binds corrupt, 六缺旧兼容)。phase51
 * 回调方法面/死亡通知事件账: onStatusUpdate/
 * onPayloadApplicationComplete/callbackDeath 为反向
 * parcel 码 (token 须 IUpdateEngineCallback), status
 * 0..9 + progress_permille 0..1000 成组 (同 status 进度
 * 回退拒, 换 status 可重置), error_code 0..9999, 事件
 * 字段错码/未绑/死亡后事件响亮拒, death 清绑定计
 * deaths 不计 unbinds; 账本 status_events/
 * complete_events/deaths/last_status/
 * last_progress_permille/last_error_code 入 persist
 * 六键组 (六键同行, 单缺/deaths 超 binds/last 与计数
 * 不一致/事件超 parcel_ok corrupt, 六缺旧兼容)。phase52
 * 回调枚举逐值具名对拍: UpdateStatusConstants 0..9 十名
 * 与 ErrorCodeConstants 十五名 (0/1/4..12/51/52/60/61)
 * 按公开 AOSP frameworks/base UpdateEngine.java 常量表
 * clean-room 对拍; status_name/error_name 可选字段须与
 * 数值同源 (错名/未知名/错码带名响亮拒), 框架表外数值
 * error_code 保留数值账 last_error_name=unknown 不冒充
 * 具名; 账本 last_status_name/last_error_name 入 persist
 * 双键组与数值同源 (单缺/异面 corrupt, 双缺旧兼容推导)。
 * phase53 已绑异身份替换语义: bind 完整回调组可带
 * callback_replace=1 显式替换已绑异身份 (模型口径, 非真
 * binder linkToDeath/unlink 时序; 无 replace 异身份仍
 * already-bound 响亮拒, replace 未绑/同身份/非 bind 码/
 * 无回调组/坏值响亮拒); 替换计 replacements 不计
 * unbinds/deaths, 账本 replacements/last_replaced_id 入
 * persist 双键组 (单缺/账本不一致 corrupt, 双缺旧兼容)。
 * phase54 float progress 精度面: onStatusUpdate 可带
 * progress_float 十进制 0..1 (至多六位小数, 微单位
 * 0..1000000, 指数/nan/inf/尾点/负数/超界响亮拒),
 * 须与 progress_permille 同源 (permille=micro/1000
 * 截断, 不同源响亮拒), 同 status 微回退即使 permille
 * 同值亦拒; permille 单独事件微账推导 permille*1000;
 * 账本 last_progress_micro/progress_float_events 入
 * persist 双键组 (单缺/微与 permille 不同源/计数超
 * status_events corrupt, 双缺旧兼容推导)。模型口径,
 * 非真 binder float32 位模式投递。phase55 native
 * error_code 特殊标志位面: update_engine ErrorCode
 * kSpecialFlags (devmode 1<<31/resumed 1<<30/
 * test_image 1<<29/test_omaha_url 1<<28) OR 入
 * error_code, 有符号 int32 与无符号形同账规范化,
 * base=code&~mask 须 0..9999 杂散位响亮拒;
 * error_name 与 base 同源, 可选 error_flags 须与
 * 分解逐字一致 (未知/重复/不符拒, 错码带拒);
 * 账本 last_error_base_code/last_error_flags/
 * error_flag_events 入 persist 三键组 (单缺/分解
 * 不一致/计数超 complete_events corrupt, 三缺旧
 * 兼容由 last_error_code 推导)。框架十五名表外
 * base 仍 unknown 不冒充具名。phase56 native error_code
 * HTTP response base 分解面: update_engine ErrorCode
 * kOmahaRequestHTTPResponseBase=2000 + HTTP response
 * code (公开 AOSP common/error_code.h clean-room 对拍),
 * base 2100..2599 分解 last_error_http_status=base-2000
 * (状态 100..599), 具名 OMAHA_ERROR_IN_HTTP_RESPONSE
 * 与 UMA 聚合码 kOmahaErrorInHTTPResponse=37 同源;
 * 可选 error_http_status 须与分解逐字一致 (none=无,
 * 不符/坏值/错码带响亮拒); 2000 本体/2600 起保留数值
 * 账 unknown 不冒充; 账本 last_error_http_status/
 * error_http_events 入 persist 双键组 (单缺/分解不一致/
 * 计数超 complete_events/末事件 http 零计数 corrupt,
 * 双缺旧兼容由 last_error_code 推导)。phase57 native
 * error_code 全枚举具名扩表 Omaha/download 段: 公开
 * AOSP common/error_code.h ErrorCode 常量 clean-room
 * 对拍二十值 (2/3/13/14/15/23/27/28/29/30/31/32/33/
 * 34/35/38/40/50/53/54) 入具名单源, error_name 须与
 * base 同源 (错名/unknown 冒充拒), 未核数值仍 unknown
 * 保留数值账不冒充; 长名缓冲扩 48; 旧 persist 文件
 * last_error_name=unknown 与新具名同码兼容推导规范化,
 * 错具名仍 corrupt。phase61 error_code 分类账:
 * 公开 AOSP common/error_code.h 枚举尾 clean-room
 * 对拍 (63 后 kUmaReportedMax=64 计数哨兵非错误码/
 * kOmahaRequestHTTPResponseBase=2000/kSpecialFlags
 * 四标志位本体), last_error_kind 单源分类
 * none/named/http_aggregate(37)/uma_sentinel(64)/
 * http_base(2000)/http(2100..2599)/flag_only
 * (base0 仅标志)/unknown(余数值保留账不冒充);
 * 可选 error_kind 须与分类逐字一致 (不符/错码带
 * 响亮拒), 账本入 persist 单键 (在场须同源
 * corrupt, 缺席旧兼容推导)。phase62 error_code
 * 分类计数账: 七类 (named/http_aggregate/
 * uma_sentinel/http_base/http/flag_only/unknown,
 * none 哨兵不计) 逐 complete 事件计数, 被拒不计;
 * 账本入 persist 七键组 (单缺/和超 complete_events/
 * 末事件类零计数/http 与 flag_only 超 phase56/55
 * 计数 corrupt, 七缺旧兼容仅末事件类推导 1 不冒充
 * 全量分布)。phase63 complete 成功/失败结果账:
 * base=0 为 success (含 flag_only 标志形, SUCCESS
 * 具名同源), base 非零为 failure (含 named/http/
 * 哨兵/unknown 不冒充成功); 可选 complete_result
 * 须与分解逐字一致 (错果/坏词/错码带响亮拒不计数);
 * success/failure 计数与 last_complete_result 入
 * persist 三键组 (单缺/和超 complete_events/末事件
 * 结果计数零/last_result 与 last_error_code 不同源/
 * success 超 kind named+flag_only 同源计数 corrupt,
 * 三缺旧兼容仅末事件结果推导 1 不冒充全量分布)。
 * phase64 status 逐值分布计数账: UpdateStatusConstants
 * 0..9 十值逐 onStatusUpdate 事件计数, 被拒不计; 十计数
 * 入 persist 十键组 (单缺/和超 status_events/末事件
 * status 计数零 corrupt, 十缺旧兼容仅末事件 status
 * 推导 1 不冒充全量分布)。phase65 status x complete
 * 联动账: 每 onPayloadApplicationComplete 按当时
 * last_status 分桶计数 (无 status 先行入 none 桶,
 * 0..9 十值各一桶, 被拒不计); 十一计数入 persist
 * 十一键组 (单缺/和超 complete_events/零 complete
 * 非零/无 status 事件却入 status 桶/status 逐值全量
 * 分布时零计数 status 桶非零 corrupt, 十一缺旧兼容
 * 全零下界不冒充全量分布, 末 complete 当时 status
 * 无从推导不编造)。
 * phase66 complete 结果 x status 桶交叉账: 每
 * complete 按结果 success/failure 与当时 status
 * 桶 (none+0..9) 交叉计数, 被拒不计; 二十二
 * 计数入 persist 二十二键组 (单缺/每格超
 * complete_events/总和超 complete_events/零
 * complete 非零/无 status 事件却入 status 格/
 * status 逐值全量分布时零计数 status 格非零/
 * at-status 为全量分布 (和=complete_events) 时
 * 每桶交叉和超该桶/结果为全量分布 (success+
 * failure=complete_events) 时交叉和超对应结果
 * 计数 corrupt, 二十二缺旧兼容全零下界不冒充
 * 全量分布; at/result 旧下界账重 persist 后
 * 与交叉全量账并存不互斥)。
 * phase67 complete error kind x status 桶交叉账:
 * 每 complete 按 error kind 七类与当时 status 桶
 * (none+0..9) 交叉计数, 被拒不计; 七十七计数入
 * persist 七十七键组 (单缺/每格超 complete_events/
 * 总和超 complete_events/零 complete 非零/无
 * status 事件却入 status 格/status 逐值全量分布时
 * 零计数 status 格非零/at-status 全量分布时每桶
 * 列和超该桶/kind 计数全量分布时每类行和超该类/
 * 结果 x 桶交叉全量分布时 flag_only 格超 success
 * 格或失败类列和超 failure 格 corrupt, 七十七缺
 * 旧兼容全零下界不冒充全量分布; 旧下界账重
 * persist 后与交叉全量账并存不互斥)。
 * SELinux 可执行口径同步:
 * apply 执行经门只放行
 * granted=1, would-deny 记 FINDING 不拒绝; root 为 guest uid0
 * 非宿主真 root; 只读对账不削弱写入/读取/删除。
 * 退出码 0 完成/2 格式/4 缺失。 */
#ifndef UK_OTA_INC
#define UK_OTA_INC
#define UK_OTA_MAX_PART 32
#define UK_OTA_COV_MAX 4096 /* phase32 覆盖区间表上限 */
#define UK_OTA_COV_OVF_MAX 4096 /* phase33 溢出影子表上限 */
typedef struct { int bootable, successful, tries; } uk_ota_slot;
typedef struct {
    char device[64]; int current; /* 0=a 1=b */ int active;
    uk_ota_slot slot[2];
    long cur_timestamp; char cur_spl[16];
    int stage; /* 0 idle 1 writing 2 pending-boot 3 done 4 aborted */
    int target; long new_timestamp; int allow_downgrade, boot_tries;
    char parts[UK_OTA_MAX_PART][48]; int n_parts, written[UK_OTA_MAX_PART];
    int applied, rejected, aborted, fallbacks;
    int delta; long source_timestamp; /* phase21 差分面 */
    char src_parts[UK_OTA_MAX_PART][48];
    char src_sha[UK_OTA_MAX_PART][80]; int n_src;
    int post_declared[UK_OTA_MAX_PART], post_optional[UK_OTA_MAX_PART];
    int post_done[UK_OTA_MAX_PART], post_ok, post_opt_fail;
    int parcel_ok, parcel_rejected; /* phase47 AIDL parcel 账 */
    long parcel_bytes; int parcel_objects, parcel_fds;
    char parcel_last_code[32];
    int parcel_payload_ok; /* phase48 parcel 载荷账 */
    long parcel_payload_bytes, parcel_payload_last_offset;
    long parcel_payload_last_size, parcel_metadata_size;
    int parcel_hash_verified; /* phase49 真字节哈希账 */
    char parcel_file_hash[65], parcel_metadata_hash[65];
    int parcel_callback_bound; /* phase50 回调身份账 */
    char parcel_callback_id[65];
    int parcel_callback_pid, parcel_callback_uid;
    int parcel_callback_binds, parcel_callback_unbinds;
    int parcel_callback_status_events; /* phase51 回调事件账 */
    int parcel_callback_complete_events, parcel_callback_deaths;
    int parcel_callback_last_status;
    int parcel_callback_last_progress_permille;
    int parcel_callback_last_error_code;
    char parcel_callback_last_status_name[32]; /* phase52 */
    char parcel_callback_last_error_name[48]; /* phase57 长名 */
    int parcel_callback_replacements; /* phase53 替换账 */
    char parcel_callback_last_replaced_id[65];
    int parcel_callback_last_progress_micro; /* phase54 */
    int parcel_callback_progress_float_events;
    int parcel_callback_last_error_base_code; /* phase55 */
    char parcel_callback_last_error_flags[56];
    int parcel_callback_error_flag_events;
    int parcel_callback_last_error_http_status; /* phase56 */
    int parcel_callback_error_http_events;
    int parcel_callback_error_kind_events[7]; /* phase62 */
    int parcel_callback_complete_success_events; /* phase63 */
    int parcel_callback_complete_failure_events; /* phase63 */
    int parcel_callback_status_value_events[10]; /* phase64 */
    int parcel_callback_complete_at_status_events[11]; /* phase65 none+0..9 */
    int parcel_callback_complete_result_at_status_events[2][11]; /* phase66 [0]success [1]failure x none+0..9 */
    int parcel_callback_complete_kind_at_status_events[7][11]; /* phase67 kind x none+0..9 */
    int cow, minor_version; /* phase22 Virtual A/B 面 */
    int merge_status; /* 0 none 1 snapshotted 2 merging
                         3 merge-completed 4 merge-failed 5 cancelled */
    int merge_progress;
    char cow_compression[8]; /* phase23 none/gz/lz4/zstd */
    char persist_path[256];
    long cow_size; int cow_factor; /* phase24 COW 账: 字节/百分比 */
    int payload_version, payload_sig_size; /* phase24 payload 头 */
    long payload_manifest_size;
    long part_size[UK_OTA_MAX_PART]; /* phase25 manifest 分区账 */
    char part_sha[UK_OTA_MAX_PART][80];
    int n_manifest; long manifest_total;
    char extents_raw[8192]; int n_extents; /* phase26 extents 账 */
    int merge_failures, merge_retries; /* phase26 失败/退避账 */
    long src_size[UK_OTA_MAX_PART]; /* phase27 source 分区账 */
    char src_part_sha[UK_OTA_MAX_PART][80];
    int n_src_parts; long src_total;
    char src_extents_raw[8192]; int n_src_extents;
    int fail_io, fail_corrupt, fail_timeout, fail_unknown;
    char fail_last[16]; long merge_waited_ms; /* phase27 原因/等待账 */
    int merge_max_retries; /* phase28 重试上限, -1 不限 */
    long src_read_bytes; int src_read_extents; /* phase28 源读总账 */
    long dst_write_bytes; int dst_write_extents; /* phase29 dst 写总账 */
    int merge_cancelled_from; /* phase29 取消来源状态, 0 未取消 */
    long merge_discarded_bytes; /* phase29 取消丢弃未合并字节 */
    int paired_ops; long paired_src_bytes, paired_dst_bytes;
    /* phase30 双声明配对账 */
    long cow_retained_blocks, cow_discarded_blocks;
    /* phase30 cancel COW 块级账, 4096B/块 */
    int bsdiff_ops; long bsdiff_src_bytes, bsdiff_dst_bytes;
    long bsdiff_expansion_bytes, bsdiff_shrink_bytes; /* phase31 expansion-shrink=dst-src */
    long dst_covered_bytes, dst_overlap_bytes;
    /* phase31 dst 覆盖并集/重叠账; 区间明细 (分区下标/偏移/长度) */
    int dst_cov_part[UK_OTA_COV_MAX];
    long dst_cov_off[UK_OTA_COV_MAX], dst_cov_len[UK_OTA_COV_MAX];
    int n_dst_cov;
    int dst_cov_overflow_segments; long dst_cov_overflow_bytes;
    /* phase32 超表溢出账: 历史丢弃段数/当前未表示覆盖字节 */
    int dst_cov_ovf_part[UK_OTA_COV_OVF_MAX];
    long dst_cov_ovf_off[UK_OTA_COV_OVF_MAX];
    long dst_cov_ovf_len[UK_OTA_COV_OVF_MAX];
    int n_dst_cov_ovf;
    int dst_cov_overflow_unprotected_segments;
    /* phase33 溢出影子表 (精确 overlap 防重计) + 影子亦满
     * 未防护历史段数; unprotected 字节 = overflow - 影子表示 */
    long cow_partial_retained_bytes, cow_partial_discarded_bytes;
    /* phase31 COW 部分块字节分账 */
    int dst_cov_rejected_writes; /* phase35 unprotected 拒写计数 */
    long dst_cov_bridge_freed_segments; /* phase35 桥接释放段位 */
    int dst_cov_recovery_writes; /* phase35 拒写后恢复写计数 */
    int cow_prev_persisted; /* phase38 prev 终账键来自 persist 文件 */
    int dst_cov_prev_persisted; /* phase39 dst prev 键来自 persist */
    /* phase40 prev 双面快照: begin 入口/persist/restore 同点
     * 捕获上一账, summary/detail/invalid 同行显式, 成功
     * begin 后 consumed=1 快照不随新账漂移 */
    int prev_snap_valid, prev_snap_consumed;
    int prev_snap_persisted; /* phase41 快照来自 persist 键组 */
    int prev_snap_status, prev_snap_progress, prev_snap_reconciled;
    long prev_snap_cow_size, prev_snap_merged;
    long prev_snap_discarded, prev_snap_pending;
    int prev_snap_dst_rej, prev_snap_dst_rec;
    long prev_snap_dst_bridge;
    /* phase42 persist 快照写账暂存 (选账后供 snprintf) */
    int snap_w_valid, snap_w_consumed, snap_w_status;
    int snap_w_progress, snap_w_reconciled;
    long snap_w_cow_size, snap_w_merged;
    long snap_w_discarded, snap_w_pending;
    int snap_w_dst_rej, snap_w_dst_rec;
    long snap_w_dst_bridge;
} uk_ota_state;
static const char *uk_ota_merge_name(int st) {
    static const char *n[] = { "none", "snapshotted", "merging",
        "merge-completed", "merge-failed", "cancelled" };
    return n[st < 0 || st > 5 ? 0 : st];
}
static long uk_ota_cow_compressed(const uk_ota_state *s) {
    if (!s->cow_size) return 0;
    return (s->cow_size * s->cow_factor + 99) / 100;
}
static long uk_ota_cow_merged(const uk_ota_state *s) {
    return s->cow_size * s->merge_progress / 100;
}
/* phase30 COW 块级账: 4096B 块 (Android COW block 口径),
 * total=ceil(cow_size/4096), retained=total*progress/100
 * 向下取整 (整块已合并), discarded=total-retained。 */
static long uk_ota_cow_total_blocks(const uk_ota_state *s) {
    return (s->cow_size + 4095) / 4096;
}
static long uk_ota_cow_retained_blocks(const uk_ota_state *s) {
    return uk_ota_cow_total_blocks(s) * s->merge_progress / 100;
}
static void uk_ota_cancel_blocks(uk_ota_state *s) {
    long merged = uk_ota_cow_merged(s);
    s->cow_retained_blocks = uk_ota_cow_retained_blocks(s);
    s->cow_discarded_blocks =
        uk_ota_cow_total_blocks(s) - s->cow_retained_blocks;
    /* phase31 部分块: merged 尾部不满一块的 retained 字节, 与
     * 同块未合并 discarded 字节 (末块以 cow_size 为界) */
    s->cow_partial_retained_bytes = merged % 4096;
    s->cow_partial_discarded_bytes =
        s->cow_partial_retained_bytes && merged < s->cow_size ?
        (4096 - s->cow_partial_retained_bytes <
         s->cow_size - merged ?
         4096 - s->cow_partial_retained_bytes :
         s->cow_size - merged) : 0;
}
/* phase32/33/34 COW 部分块实时面: snapshotted(1, merged=0
 * retained 面全零)/merging(2)/merge-completed(3)/
 * merge-failed(4)/cancelled(5) 同源按 merged 推导 (completed
 * merged=cow_size, partial 为末块 retained/discarded=0),
 * 其余状态清零口径不变 */
static void uk_ota_cow_partial_live(const uk_ota_state *s,
                                    long *full, long *ret,
                                    long *disc) {
    long merged;
    *full = *ret = *disc = 0;
    if (s->merge_status != 1 && s->merge_status != 2 &&
        s->merge_status != 3 && s->merge_status != 4 &&
        s->merge_status != 5) return;
    merged = uk_ota_cow_merged(s);
    *full = merged / 4096;
    *ret = merged % 4096;
    *disc = *ret && merged < s->cow_size ?
        (4096 - *ret < s->cow_size - merged ?
         4096 - *ret : s->cow_size - merged) : 0;
}
/* phase34 COW 待合并账: snapshotted/merging/merge-failed
 * pending=cow_size-merged; 当前部分块未合并余面 (partial
 * discarded) 之外, pending 整块 + 尾部部分块字节与 retained
 * 面对账全等 cow_size。completed/cancelled/none pending=0
 * (cancelled 未合并面走 discarded 账不重复计)。 */
static void uk_ota_cow_pending(const uk_ota_state *s,
                               long *full, long *partial,
                               long *bytes) {
    long f, ret, disc, rest;
    *full = *partial = *bytes = 0;
    if (s->merge_status != 1 && s->merge_status != 2 &&
        s->merge_status != 4) return;
    *bytes = s->cow_size - uk_ota_cow_merged(s);
    if (*bytes < 0) *bytes = 0;
    uk_ota_cow_partial_live(s, &f, &ret, &disc);
    rest = *bytes - disc;
    if (rest < 0) rest = 0;
    *full = rest / 4096;
    *partial = rest % 4096;
}
/* phase35 COW partial+pending 六字段同源面: merging/
 * merge-failed/retry/completed 行共用, 与 detail 全等 */
static void uk_ota_cow_faces(const uk_ota_state *s, char *out,
                             size_t cap) {
    long f, ret, disc, pf, pp, pb;
    uk_ota_cow_partial_live(s, &f, &ret, &disc);
    uk_ota_cow_pending(s, &pf, &pp, &pb);
    snprintf(out, cap, "cow_full_retained_blocks=%ld "
             "cow_partial_retained_bytes=%ld "
             "cow_partial_discarded_bytes=%ld "
             "cow_pending_bytes=%ld cow_pending_full_blocks=%ld "
             "cow_pending_partial_bytes=%ld", f, ret, disc,
             pb, pf, pp);
}
/* phase36 cancel 对账面: 取消后 partial+pending 归零面与
 * 取消前 pending 三面同行, discarded 须全等取消前 pending
 * 且 merged+discarded=cow_size 才 reconciled=1 */
static void uk_ota_cancel_faces(const uk_ota_state *s, long pf,
                                long pp, long pb, char *out,
                                size_t cap) {
    char cf[320];
    uk_ota_cow_faces(s, cf, sizeof(cf));
    snprintf(out, cap, "%s cow_pending_before_cancel_bytes=%ld "
             "cow_pending_before_cancel_full_blocks=%ld "
             "cow_pending_before_cancel_partial_bytes=%ld "
             "cow_discarded_reconciled=%d", cf, pb, pf, pp,
             s->merge_discarded_bytes == pb &&
             uk_ota_cow_merged(s) + s->merge_discarded_bytes ==
                 s->cow_size);
}
/* phase37 begin prev COW 对账面: 成功 begin 重置新 OTA 账
 * 前, 上一 OTA/restore 的 COW 终账同行显式面 (completed
 * discarded 归零、cancelled discarded 全等未合并面),
 * 不再静默丢账; reconciled 口径 merged+discarded+pending
 * 全等 prev cow_size (none 须三面皆零), 多轮 begin prev
 * 只承上一轮不串 prev-of-prev */
static int uk_ota_prev_reconciled(const uk_ota_state *s) {
    long pf, pp, pb, merged = uk_ota_cow_merged(s);
    uk_ota_cow_pending(s, &pf, &pp, &pb);
    return s->merge_status == 0 ?
        (merged == 0 && s->merge_discarded_bytes == 0 && pb == 0) :
        (merged + s->merge_discarded_bytes + pb == s->cow_size);
}
/* phase38 prev 核心面 (persist/restore/reject 共用, 不带
 * begin 新账 cow_discarded_bytes=0 后缀) */
static void uk_ota_prev_cow_core(const uk_ota_state *s, char *out,
                                 size_t cap) {
    long pf, pp, pb, merged = uk_ota_cow_merged(s);
    uk_ota_cow_pending(s, &pf, &pp, &pb);
    snprintf(out, cap, "cow_prev_merge_status=%s "
             "cow_prev_merge_progress=%d cow_prev_cow_size=%ld "
             "cow_prev_merged_bytes=%ld "
             "cow_prev_discarded_bytes=%ld "
             "cow_prev_pending_bytes=%ld cow_prev_reconciled=%d",
             uk_ota_merge_name(s->merge_status), s->merge_progress,
             s->cow_size, merged, s->merge_discarded_bytes, pb,
             uk_ota_prev_reconciled(s));
}
static void uk_ota_prev_cow_faces(const uk_ota_state *s, char *out,
                                  size_t cap) {
    char core[320];
    uk_ota_prev_cow_core(s, core, sizeof(core));
    snprintf(out, cap, "%s cow_discarded_bytes=0", core);
}
/* phase39 dst_cov prev 三计数面: 与恢复账当前三计数同源
 * (persist 显式键/restore 复核/拒 begin 登记共用) */
static void uk_ota_prev_dstcov_faces(const uk_ota_state *s, char *out,
                                     size_t cap) {
    snprintf(out, cap, "dst_cov_prev_rejected_writes=%d "
             "dst_cov_prev_bridge_freed_segments=%ld "
             "dst_cov_prev_recovery_writes=%d",
             s->dst_cov_rejected_writes,
             s->dst_cov_bridge_freed_segments,
             s->dst_cov_recovery_writes);
}
/* phase39 拒 begin prev 双面登记: COW prev + dst prev 同行,
 * consumed=0 不消费, 随后成功 begin 才重置 */
static void uk_ota_prev_reject_faces(const uk_ota_state *s, char *out,
                                     size_t cap) {
    char cow[320], dst[192];
    uk_ota_prev_cow_core(s, cow, sizeof(cow));
    uk_ota_prev_dstcov_faces(s, dst, sizeof(dst));
    snprintf(out, cap, "%s %s cow_prev_consumed=0", cow, dst);
}
/* phase40 prev 快照捕获/显式面: 捕获点为 begin 入口 (stage1
 * 二次 begin invalid 除外, 不覆盖已消费 prev)、persist、
 * restore 成功; 未捕获时显式面以当前账推导并标
 * prev_snapshot=0 不冒充快照 */
static void uk_ota_prev_snapshot(uk_ota_state *s) {
    long pf, pp, pb;
    /* phase42 merge none 且已有有效 prev (staging cancel 后
     * 再 begin) 保留已消费快照不被 none 账覆盖; 无 prev
     * 首 begin 显式 valid=0 零账不冒充上一 OTA */
    if (s->merge_status == 0 && s->prev_snap_valid) return;
    uk_ota_cow_pending(s, &pf, &pp, &pb);
    s->prev_snap_valid = s->merge_status != 0;
    s->prev_snap_consumed = 0;
    s->prev_snap_persisted = 0; /* phase41 */
    s->prev_snap_status = s->merge_status;
    s->prev_snap_progress = s->merge_progress;
    s->prev_snap_cow_size = s->cow_size;
    s->prev_snap_merged = uk_ota_cow_merged(s);
    s->prev_snap_discarded = s->merge_discarded_bytes;
    s->prev_snap_pending = pb;
    s->prev_snap_reconciled = uk_ota_prev_reconciled(s);
    s->prev_snap_dst_rej = s->dst_cov_rejected_writes;
    s->prev_snap_dst_bridge = s->dst_cov_bridge_freed_segments;
    s->prev_snap_dst_rec = s->dst_cov_recovery_writes;
    if (!s->prev_snap_valid) { /* phase42 valid=0 全零账 */
        s->prev_snap_status = 0; s->prev_snap_progress = 0;
        s->prev_snap_cow_size = 0; s->prev_snap_merged = 0;
        s->prev_snap_discarded = 0; s->prev_snap_pending = 0;
        s->prev_snap_reconciled = 1;
        s->prev_snap_dst_rej = 0; s->prev_snap_dst_bridge = 0;
        s->prev_snap_dst_rec = 0;
    }
}
static void uk_ota_prev_snapshot_faces(const uk_ota_state *s,
                                       char *out, size_t cap) {
    if (!s->prev_snap_valid) {
        /* phase42 valid=0 显式零账, persist 键组来源标
         * persisted 不以当前新账推导冒充 prev */
        snprintf(out, cap, "cow_prev_merge_status=none "
                 "cow_prev_merge_progress=0 cow_prev_cow_size=0 "
                 "cow_prev_merged_bytes=0 "
                 "cow_prev_discarded_bytes=0 "
                 "cow_prev_pending_bytes=0 cow_prev_reconciled=1 "
                 "dst_cov_prev_rejected_writes=0 "
                 "dst_cov_prev_bridge_freed_segments=0 "
                 "dst_cov_prev_recovery_writes=0 "
                 "cow_prev_consumed=0 prev_snapshot=0 "
                 "prev_snapshot_source=%s",
                 s->prev_snap_persisted ? "persisted" : "derived");
        return;
    }
    snprintf(out, cap, "cow_prev_merge_status=%s "
             "cow_prev_merge_progress=%d cow_prev_cow_size=%ld "
             "cow_prev_merged_bytes=%ld "
             "cow_prev_discarded_bytes=%ld "
             "cow_prev_pending_bytes=%ld cow_prev_reconciled=%d "
             "dst_cov_prev_rejected_writes=%d "
             "dst_cov_prev_bridge_freed_segments=%ld "
             "dst_cov_prev_recovery_writes=%d "
             "cow_prev_consumed=%d prev_snapshot=1 "
             "prev_snapshot_source=%s",
             uk_ota_merge_name(s->prev_snap_status),
             s->prev_snap_progress, s->prev_snap_cow_size,
             s->prev_snap_merged, s->prev_snap_discarded,
             s->prev_snap_pending, s->prev_snap_reconciled,
             s->prev_snap_dst_rej, s->prev_snap_dst_bridge,
             s->prev_snap_dst_rec, s->prev_snap_consumed,
             s->prev_snap_persisted ? "persisted" : "derived");
}
static int uk_ota_cov_represented_segments(const uk_ota_state *s) {
    return s->n_dst_cov + s->n_dst_cov_ovf;
}
static int uk_ota_cov_free_segments(const uk_ota_state *s) {
    int f = UK_OTA_COV_MAX + UK_OTA_COV_OVF_MAX -
            uk_ota_cov_represented_segments(s);
    return f > 0 ? f : 0;
}
static long uk_ota_cow_represented_bytes(const uk_ota_state *s) {
    long sum = 0; int i;
    for (i = 0; i < s->n_dst_cov; i++) sum += s->dst_cov_len[i];
    return sum;
}
static long uk_ota_cov_ovf_bytes(const uk_ota_state *s) {
    long sum = 0; int i;
    for (i = 0; i < s->n_dst_cov_ovf; i++) sum += s->dst_cov_ovf_len[i];
    return sum;
}
static long uk_ota_cov_unprotected_bytes(const uk_ota_state *s) {
    long v = s->dst_cov_overflow_bytes - uk_ota_cov_ovf_bytes(s);
    return v > 0 ? v : 0;
}
static long uk_ota_dst_gap_bytes(const uk_ota_state *s) {
    if (!s->n_extents || s->manifest_total <= s->dst_covered_bytes)
        return 0;
    return s->manifest_total - s->dst_covered_bytes;
}
static long uk_ota_dst_coverage_permille(const uk_ota_state *s) {
    if (!s->n_extents || !s->manifest_total) return 0;
    return s->dst_covered_bytes * 1000 / s->manifest_total;
}
static long uk_ota_bsdiff_ratio_permille(const uk_ota_state *s) {
    if (!s->bsdiff_src_bytes) return 0;
    return s->bsdiff_dst_bytes * 1000 / s->bsdiff_src_bytes;
}
static void uk_ota_detail_line(const uk_ota_state *s) {
    long full, ret, disc, pfull, ppartial, pbytes;
    char prev[640]; /* phase40 prev 双面 detail 同行 */
    uk_ota_prev_snapshot_faces(s, prev, sizeof(prev));
    uk_ota_cow_partial_live(s, &full, &ret, &disc);
    uk_ota_cow_pending(s, &pfull, &ppartial, &pbytes);
    printf("ota_detail bsdiff_ops=%d bsdiff_src_bytes=%ld "
           "bsdiff_dst_bytes=%ld bsdiff_expansion_bytes=%ld "
           "bsdiff_shrink_bytes=%ld "
           "bsdiff_ratio_permille=%ld dst_covered_bytes=%ld "
           "dst_gap_bytes=%ld dst_coverage_permille=%ld "
           "dst_overlap_bytes=%ld cow_full_retained_blocks=%ld "
           "cow_partial_retained_bytes=%ld "
           "cow_partial_discarded_bytes=%ld "
           "cow_pending_bytes=%ld cow_pending_full_blocks=%ld "
           "cow_pending_partial_bytes=%ld "
           "dst_cov_segments=%d dst_cov_overflow_segments=%d "
           "dst_cov_overflow_bytes=%ld "
           "dst_cov_overflow_protected_segments=%d "
           "dst_cov_overflow_protected_bytes=%ld "
           "dst_cov_overflow_unprotected_segments=%d "
           "dst_cov_overflow_unprotected_bytes=%ld "
           "dst_cov_recount_protected=%d "
           "dst_cov_detail_complete=%d "
           "dst_cov_capacity_segments=%d "
           "dst_cov_free_segments=%d "
           "dst_cov_rejected_writes=%d "
           "dst_cov_bridge_freed_segments=%ld "
           "dst_cov_recovery_writes=%d %s\n",
           s->bsdiff_ops, s->bsdiff_src_bytes, s->bsdiff_dst_bytes,
           s->bsdiff_expansion_bytes, s->bsdiff_shrink_bytes,
           uk_ota_bsdiff_ratio_permille(s), s->dst_covered_bytes,
           uk_ota_dst_gap_bytes(s),
           uk_ota_dst_coverage_permille(s), s->dst_overlap_bytes,
           full, ret, disc, pbytes, pfull, ppartial, s->n_dst_cov,
           s->dst_cov_overflow_segments,
           s->dst_cov_overflow_bytes, s->n_dst_cov_ovf,
           uk_ota_cov_ovf_bytes(s),
           s->dst_cov_overflow_unprotected_segments,
           uk_ota_cov_unprotected_bytes(s),
           uk_ota_cov_unprotected_bytes(s) == 0,
           uk_ota_cow_represented_bytes(s) ==
               s->dst_covered_bytes,
           UK_OTA_COV_MAX + UK_OTA_COV_OVF_MAX,
           uk_ota_cov_free_segments(s),
           s->dst_cov_rejected_writes,
           s->dst_cov_bridge_freed_segments,
           s->dst_cov_recovery_writes, prev);
}
/* phase31/32/33 dst 覆盖区间插入: 与同分区既有区间合并
 * (重叠/相邻), 返回与既有覆盖重叠的字节数。主表满时段入
 * 影子表 (phase33): 后续重写影子段 overlap 精确记账, covered
 * 不重计; 影子亦满才登记 unprotected (重计风险响亮面)。
 * 桥接合并可把影子段吸回主表 (主表腾位时)。 */
static long uk_ota_cov_overlap(const int *part, const long *off,
                               const long *len, int n, int p,
                               long o, long e) {
    long ov = 0; int i;
    for (i = 0; i < n; i++) {
        long a = off[i], b = a + len[i];
        if (part[i] == p && a < e && o < b) {
            long lo = a > o ? a : o, hi = b < e ? b : e;
            ov += hi - lo;
        }
    }
    return ov;
}
static int uk_ota_cov_absorb(int *part, long *off, long *len,
                             int *n, int p, long *noff, long *nend) {
    int i, w = 0, changed = 0;
    for (i = 0; i < *n; i++) {
        long a = off[i], b = a + len[i];
        if (part[i] == p && a <= *nend && *noff <= b) {
            if (a < *noff) *noff = a;
            if (b > *nend) *nend = b;
            changed = 1;
        } else {
            part[w] = part[i]; off[w] = off[i]; len[w] = len[i]; w++;
        }
    }
    *n = w;
    return changed;
}
static long uk_ota_dst_cov_add(uk_ota_state *s, int part,
                               long off, long len) {
    long end = off + len, noff = off, nend = end;
    long overlap = uk_ota_cov_overlap(s->dst_cov_part,
            s->dst_cov_off, s->dst_cov_len, s->n_dst_cov,
            part, off, end) +
        uk_ota_cov_overlap(s->dst_cov_ovf_part, s->dst_cov_ovf_off,
            s->dst_cov_ovf_len, s->n_dst_cov_ovf, part, off, end);
    int changed, absorbed = 0;
    do {
        changed = uk_ota_cov_absorb(s->dst_cov_part, s->dst_cov_off,
                s->dst_cov_len, &s->n_dst_cov, part, &noff, &nend);
        changed |= uk_ota_cov_absorb(s->dst_cov_ovf_part,
                s->dst_cov_ovf_off, s->dst_cov_ovf_len,
                &s->n_dst_cov_ovf, part, &noff, &nend);
        absorbed |= changed;
    } while (changed);
    if (s->n_dst_cov < UK_OTA_COV_MAX) {
        int w = s->n_dst_cov++;
        s->dst_cov_part[w] = part; s->dst_cov_off[w] = noff;
        s->dst_cov_len[w] = nend - noff;
    } else if (s->n_dst_cov_ovf < UK_OTA_COV_OVF_MAX) {
        int w = s->n_dst_cov_ovf++;
        s->dst_cov_ovf_part[w] = part; s->dst_cov_ovf_off[w] = noff;
        s->dst_cov_ovf_len[w] = nend - noff;
        if (!absorbed) s->dst_cov_overflow_segments++;
    } else {
        if (!absorbed) s->dst_cov_overflow_segments++;
        s->dst_cov_overflow_unprotected_segments++;
    }
    /* phase32 未表示字节 = 投影 covered - 主表明细表示字节 */
    s->dst_cov_overflow_bytes =
        s->dst_covered_bytes + len - overlap -
        uk_ota_cow_represented_bytes(s);
    if (s->dst_cov_overflow_bytes < 0)
        s->dst_cov_overflow_bytes = 0;
    return overlap;
}
/* phase34 unprotected 响亮拒写预检: 在状态副本上模拟整 write
 * 全部 dst 段, 任一段将落入无精确表示的 unprotected 面
 * (主表+影子表满且非桥接吸收), 或既有 unprotected 面下段
 * 未被已表示区间全覆盖 (overlap 不可精确判定), 返回 1 整
 * write 拒绝无副作用; 已表示段重写/桥接合并精确放行。 */
static int uk_ota_cov_write_unprotected(uk_ota_state *s, int part,
                                        const long *off,
                                        const long *len, int n) {
    uk_ota_state *t = malloc(sizeof(*t));
    int k, base_seg; long base_bytes;
    if (!t) return 1;
    *t = *s;
    base_seg = t->dst_cov_overflow_unprotected_segments;
    base_bytes = uk_ota_cov_unprotected_bytes(t);
    for (k = 0; k < n; k++) {
        long ov;
        if (base_bytes > 0) {
            long represented =
                uk_ota_cov_overlap(t->dst_cov_part, t->dst_cov_off,
                    t->dst_cov_len, t->n_dst_cov, part, off[k],
                    off[k] + len[k]) +
                uk_ota_cov_overlap(t->dst_cov_ovf_part,
                    t->dst_cov_ovf_off, t->dst_cov_ovf_len,
                    t->n_dst_cov_ovf, part, off[k], off[k] + len[k]);
            if (represented < len[k]) { free(t); return 1; }
        }
        ov = uk_ota_dst_cov_add(t, part, off[k], len[k]);
        t->dst_overlap_bytes += ov;
        t->dst_covered_bytes += len[k] - ov;
        if (t->dst_cov_overflow_unprotected_segments > base_seg ||
            uk_ota_cov_unprotected_bytes(t) > base_bytes) {
            free(t); return 1;
        }
    }
    free(t); return 0;
}
/* phase28 原因驱动退避倍率: timeout 末次原因双倍 (拥塞退避),
 * 其余原因 x1 维持 phase26/27 口径。 */
static int uk_ota_backoff_mult(const uk_ota_state *s) {
    return !strcmp(s->fail_last, "timeout") ? 2 : 1;
}
static int uk_ota_merge_backoff(const uk_ota_state *s) {
    long base;
    if (s->merge_failures <= 0) return 0;
    base = s->merge_failures >= 7 ? 60000 :
           1000L << (s->merge_failures - 1);
    base *= uk_ota_backoff_mult(s);
    return base > 60000 ? 60000 : (int)base;
}
static int uk_ota_retries_left(const uk_ota_state *s) {
    if (s->merge_max_retries < 0) return -1;
    return s->merge_max_retries > s->merge_retries ?
           s->merge_max_retries - s->merge_retries : 0;
}
/* phase27 失败原因分类: 0 io 1 corrupt 2 timeout 3 unknown, -1 坏形 */
static int uk_ota_fail_reason(const char *r) {
    if (!strcmp(r, "io")) return 0;
    if (!strcmp(r, "corrupt")) return 1;
    if (!strcmp(r, "timeout")) return 2;
    if (!strcmp(r, "unknown")) return 3;
    return -1;
}
static void uk_ota_fail_fields(const uk_ota_state *s, char *out,
                               size_t cap) {
    snprintf(out, cap, "merge_fail_io=%d merge_fail_corrupt=%d "
             "merge_fail_timeout=%d merge_fail_unknown=%d "
             "merge_last_reason=%s merge_waited_ms=%ld "
             "merge_backoff_multiplier=%d merge_max_retries=%d "
             "merge_retries_left=%d",
             s->fail_io, s->fail_corrupt, s->fail_timeout,
             s->fail_unknown, s->fail_last[0] ? s->fail_last : "none",
             s->merge_waited_ms, uk_ota_backoff_mult(s),
             s->merge_max_retries, uk_ota_retries_left(s));
}
/* phase26 extents 对账: 分区:偏移+长度[+偏移+长度...] 逗号分隔,
 * 每分区恰一次, extents 无间隙/无重叠恰覆盖 [0, manifest 大小)。
 * 0 合 / 1 集合不符 (未知/缺失/重复) / 2 形或覆盖不符。 */
static int uk_ota_extents_check(char parts[][48], long *sizes,
                                int n_parts, const char *str,
                                int *out_count) {
    char buf[8192], *tok, *sv = NULL; int seen[UK_OTA_MAX_PART];
    int total = 0, n_seen = 0;
    if (!str || !str[0] || strlen(str) >= sizeof(buf)) return 2;
    snprintf(buf, sizeof(buf), "%s", str);
    memset(seen, 0, sizeof(seen));
    for (tok = strtok_r(buf, ",", &sv); tok;
         tok = strtok_r(NULL, ",", &sv)) {
        char *colon = strchr(tok, ':'), *q; long cum = 0; int idx = -1, i;
        if (!colon || colon == tok) return 2;
        *colon = 0;
        for (i = 0; i < n_parts; i++)
            if (!strcmp(parts[i], tok)) idx = i;
        if (idx < 0 || seen[idx]) return 1;
        seen[idx] = 1; n_seen++;
        q = colon + 1;
        for (;;) {
            char *end; long off, len;
            if (!(*q >= '0' && *q <= '9')) return 2;
            off = strtol(q, &end, 10);
            if (*end != '+') return 2;
            q = end + 1;
            if (!(*q >= '0' && *q <= '9')) return 2;
            len = strtol(q, &end, 10);
            if (off != cum || len <= 0 || len > sizes[idx] - cum)
                return 2;
            cum += len; total++;
            if (total > 4096) return 2;
            if (!*end) break;
            if (*end != '+') return 2;
            q = end + 1;
        }
        if (cum != sizes[idx]) return 2;
    }
    if (n_seen != n_parts) return 1;
    *out_count = total;
    return 0;
}
/* phase28 write 源 op 读范围对账: source_read=off+len[+off+len...]
 * 每段须落在声明 source_extents 该分区的单个 extent 内 (不跨界),
 * 段序非重叠。0 合 / 1 跨界或越界 / 2 形坏或重叠。 */
static int uk_ota_src_read_check(const char *raw, const char *part,
                                 long part_size, const char *str,
                                 int *out_n, long *out_bytes,
                                 long *seg_off, long *seg_len) {
    char buf[8192]; const char *q = str; long prev_end = 0;
    int n = 0; long bytes = 0;
    *out_n = 0; *out_bytes = 0;
    if (!str || !str[0] || strlen(str) >= sizeof(buf)) return 2;
    for (;;) {
        char *end; long off, len; int inside = 0;
        char dbuf[8192], *tok, *sv = NULL;
        if (!(*q >= '0' && *q <= '9')) return 2;
        off = strtol(q, &end, 10);
        if (*end != '+') return 2;
        q = end + 1;
        if (!(*q >= '0' && *q <= '9')) return 2;
        len = strtol(q, &end, 10);
        if (len <= 0) return 2;
        if (off < prev_end) return 2; /* 重叠/乱序 */
        if (off > part_size || len > part_size - off) return 1;
        /* 声明 extents 中找含 [off, off+len) 的单个 extent */
        snprintf(dbuf, sizeof(dbuf), "%s", raw);
        for (tok = strtok_r(dbuf, ",", &sv); tok && !inside;
             tok = strtok_r(NULL, ",", &sv)) {
            char *colon = strchr(tok, ':'), *r;
            if (!colon) continue;
            *colon = 0;
            if (strcmp(tok, part)) continue;
            r = colon + 1;
            for (;;) {
                char *e2; long eo, el;
                eo = strtol(r, &e2, 10);
                if (*e2 != '+') break;
                r = e2 + 1; el = strtol(r, &e2, 10);
                if (eo <= off && len <= el - (off - eo)) inside = 1;
                if (!*e2) break;
                if (*e2 != '+') break;
                r = e2 + 1;
            }
        }
        if (!inside) return 1;
        prev_end = off + len; bytes += len;
        if (seg_off && n < 1024) { seg_off[n] = off; seg_len[n] = len; }
        if (++n > 1024) return 2;
        if (!*end) break;
        if (*end != '+') return 2;
        q = end + 1;
    }
    *out_n = n; *out_bytes = bytes;
    return 0;
}
static int uk_ota_comp_ok(const char *c) {
    return !strcmp(c, "none") || !strcmp(c, "gz") ||
           !strcmp(c, "lz4") || !strcmp(c, "zstd");
}
static unsigned uk_ota_fnv(const char *buf, size_t n) {
    unsigned h = 2166136261u; size_t i;
    for (i = 0; i < n; i++) { h ^= (unsigned char)buf[i]; h *= 16777619u; }
    return h;
}
static const char *uk_ota_sname(int i) { return i ? "b" : "a"; }
static int uk_ota_sidx(const char *s) {
    return !strcmp(s, "a") ? 0 : !strcmp(s, "b") ? 1 : -1;
}
static void uk_ota_gate(const char *op, const char *req) {
    printf("selinux_gate op=%s identity=u:r:update_engine:s0 "
           "request=%s granted=1 mode=allow-only\n", op, req);
}

static int uk_ota_hex64(const char *s);
/* phase23 snapshot 状态持久化: key=value 行 + FNV 校验和尾行 */
/* phase32/33 覆盖明细分片: 每片 <=6000B, <prefix>= /
 * <prefix>_2= ... 连续编号, 空表写 <prefix>=- */
static int uk_ota_cov_shards(const uk_ota_state *s, const int *part,
                             const long *off, const long *len, int n,
                             const char *prefix, char *out,
                             size_t outsz) {
    char cur[8192] = ""; int shard = 1, i;
    out[0] = 0;
    for (i = 0; i < s->n_parts; i++) {
        int part_open = 0; long last_off = -1;
        for (;;) {
            char ent[96]; int j = -1, m;
            /* phase33 规范序: 同分区按 off 升序发射 (重写段
             * 在表内移尾, persist 明细仍有序可 restore) */
            for (m = 0; m < n; m++)
                if (part[m] == i && off[m] > last_off &&
                    (j < 0 || off[m] < off[j])) j = m;
            if (j < 0) break;
            last_off = off[j];
            if (part_open)
                snprintf(ent, sizeof(ent), "+%ld+%ld", off[j], len[j]);
            else
                snprintf(ent, sizeof(ent), "%s%s:%ld+%ld",
                         cur[0] ? "," : "", s->parts[i], off[j], len[j]);
            if (strlen(cur) + strlen(ent) > 6000 && cur[0]) {
                char ln[8256];
                if (shard == 1)
                    snprintf(ln, sizeof(ln), "%s=%s\n", prefix, cur);
                else
                    snprintf(ln, sizeof(ln), "%s_%d=%s\n",
                             prefix, shard, cur);
                if (strlen(out) + strlen(ln) >= outsz) return -1;
                strcat(out, ln);
                shard++; cur[0] = 0; part_open = 0;
                snprintf(ent, sizeof(ent), "%s:%ld+%ld",
                         s->parts[i], off[j], len[j]);
            }
            strcat(cur, ent); part_open = 1;
        }
    }
    {
        char ln[8256];
        if (shard == 1)
            snprintf(ln, sizeof(ln), "%s=%s\n", prefix,
                     cur[0] ? cur : "-");
        else
            snprintf(ln, sizeof(ln), "%s_%d=%s\n", prefix, shard, cur);
        if (strlen(out) + strlen(ln) >= outsz) return -1;
        strcat(out, ln);
    }
    return 0;
}
/* phase46 postinstall 三面序列化/解析 (parts 序, 空面 "-") */
static void uk_ota_post_face(uk_ota_state *s, const int *face,
                             char *out, size_t cap) {
    int i; out[0] = 0;
    for (i = 0; i < s->n_parts; i++) if (face[i]) {
        if (out[0]) strncat(out, ",", cap - strlen(out) - 1);
        strncat(out, s->parts[i], cap - strlen(out) - 1);
    }
    if (!out[0]) snprintf(out, cap, "-");
}
static int uk_ota_post_parse(uk_ota_state *t, const char *raw,
                             int *face) {
    char tmp[UK_OTA_MAX_PART * 49], *tok, *sv = NULL;
    memset(face, 0, sizeof(int) * UK_OTA_MAX_PART);
    if (!strcmp(raw, "-")) return 0;
    if (!raw[0] || strlen(raw) >= sizeof(tmp)) return -1;
    snprintf(tmp, sizeof(tmp), "%s", raw);
    for (tok = strtok_r(tmp, ",", &sv); tok;
         tok = strtok_r(NULL, ",", &sv)) {
        int i, idx = -1;
        for (i = 0; i < t->n_parts; i++)
            if (!strcmp(t->parts[i], tok)) idx = i;
        if (idx < 0 || face[idx]) return -1; /* phase46 未知/重复 */
        face[idx] = 1;
    }
    return 0;
}
/* phase47 update_engine AIDL 事务码面 (模型名, clean-room
 * 按公开 IUpdateEngine 接口形状; 非真 binder 事务) */
static const char *const uk_ota_parcel_codes[] = {
    "bind", "unbind", "applyPayload", "suspend", "resume",
    "cancel", "resetStatus", "verifyPayloadApplicable",
    "allocateSpaceForPayload", "getPayloadMetadata",
    /* phase51 IUpdateEngineCallback 反向事件码 */
    "onStatusUpdate", "onPayloadApplicationComplete",
    "callbackDeath", NULL
};
/* phase51 回调事件码面: token 方向与 IUpdateEngine 相反 */
static int uk_ota_parcel_callback_event_code(const char *code) {
    return !strcmp(code, "onStatusUpdate") ||
           !strcmp(code, "onPayloadApplicationComplete") ||
           !strcmp(code, "callbackDeath");
}
/* phase52 回调枚举逐值具名表: 公开 AOSP frameworks/base
 * UpdateEngine.UpdateStatusConstants / ErrorCodeConstants
 * 常量名与值 clean-room 对拍 (非真 binder 投递) */
static const char *const uk_ota_callback_status_names[] = {
    "IDLE", "CHECKING_FOR_UPDATE", "UPDATE_AVAILABLE",
    "DOWNLOADING", "VERIFYING", "FINALIZING",
    "UPDATED_NEED_REBOOT", "REPORTING_ERROR_EVENT",
    "ATTEMPTING_ROLLBACK", "DISABLED"
};
static const struct { int value; const char *name; }
uk_ota_callback_error_names[] = {
    { 0, "SUCCESS" }, { 1, "ERROR" },
    { 4, "FILESYSTEM_COPIER_ERROR" },
    { 5, "POST_INSTALL_RUNNER_ERROR" },
    { 6, "PAYLOAD_MISMATCHED_TYPE_ERROR" },
    { 7, "INSTALL_DEVICE_OPEN_ERROR" },
    { 8, "KERNEL_DEVICE_OPEN_ERROR" },
    { 9, "DOWNLOAD_TRANSFER_ERROR" },
    { 10, "PAYLOAD_HASH_MISMATCH_ERROR" },
    { 11, "PAYLOAD_SIZE_MISMATCH_ERROR" },
    { 12, "DOWNLOAD_PAYLOAD_VERIFICATION_ERROR" },
    { 51, "PAYLOAD_TIMESTAMP_ERROR" },
    { 52, "UPDATED_BUT_NOT_ACTIVE" },
    { 60, "NOT_ENOUGH_SPACE" }, { 61, "DEVICE_CORRUPTED" },
    /* phase57 native 全枚举具名扩表 Omaha/download 段:
     * 公开 AOSP system/update_engine common/error_code.h
     * ErrorCode 常量 clean-room 对拍 (框架十五名表外);
     * 未核数值不入表, 仍 unknown 保留数值账不冒充 */
    { 2, "OMAHA_REQUEST_ERROR" },
    { 3, "OMAHA_RESPONSE_HANDLER_ERROR" },
    { 13, "DOWNLOAD_NEW_PARTITION_INFO_ERROR" },
    { 14, "DOWNLOAD_WRITE_ERROR" },
    { 15, "NEW_ROOTFS_VERIFICATION_ERROR" },
    { 23, "DOWNLOAD_MANIFEST_PARSE_ERROR" },
    { 27, "DOWNLOAD_OPERATION_HASH_VERIFICATION_ERROR" },
    { 28, "DOWNLOAD_OPERATION_EXECUTION_ERROR" },
    { 29, "DOWNLOAD_OPERATION_HASH_MISMATCH" },
    { 30, "OMAHA_REQUEST_EMPTY_RESPONSE_ERROR" },
    { 31, "OMAHA_REQUEST_XML_PARSE_ERROR" },
    { 32, "DOWNLOAD_INVALID_METADATA_SIZE" },
    { 33, "DOWNLOAD_INVALID_METADATA_SIGNATURE" },
    { 34, "OMAHA_RESPONSE_INVALID" },
    { 35, "OMAHA_UPDATE_IGNORED_PER_POLICY" },
    { 38, "DOWNLOAD_OPERATION_HASH_MISSING_ERROR" },
    { 40, "OMAHA_UPDATE_DEFERRED_FOR_BACKOFF" },
    { 50, "OMAHA_UPDATE_IGNORED_OVER_CELLULAR" },
    { 53, "NO_UPDATE" }, { 54, "ROLLBACK_NOT_POSSIBLE" },
    /* phase58 native 余值逐值核实扩表: 公开 AOSP
     * system/update_engine common/error_code.h ErrorCode
     * 常量 clean-room 对拍 16..22/24..26/36/39/41..49
     * 二十一值, 至此 0..54 全具名 (37 HTTP 聚合单源);
     * 55 起数值未逐值核实不入表, 仍 unknown 不冒充 */
    { 16, "NEW_KERNEL_VERIFICATION_ERROR" },
    { 17, "SIGNED_DELTA_PAYLOAD_EXPECTED_ERROR" },
    { 18, "DOWNLOAD_PAYLOAD_PUB_KEY_VERIFICATION_ERROR" },
    { 19, "POSTINSTALL_BOOTED_FROM_FIRMWARE_B" },
    { 20, "DOWNLOAD_STATE_INITIALIZATION_ERROR" },
    { 21, "DOWNLOAD_INVALID_METADATA_MAGIC_STRING" },
    { 22, "DOWNLOAD_SIGNATURE_MISSING_IN_MANIFEST" },
    { 24, "DOWNLOAD_METADATA_SIGNATURE_ERROR" },
    { 25, "DOWNLOAD_METADATA_SIGNATURE_VERIFICATION_ERROR" },
    { 26, "DOWNLOAD_METADATA_SIGNATURE_MISMATCH" },
    { 36, "OMAHA_UPDATE_DEFERRED_PER_POLICY" },
    { 39, "DOWNLOAD_METADATA_SIGNATURE_MISSING_ERROR" },
    { 41, "POSTINSTALL_POWERWASH_ERROR" },
    { 42, "UPDATE_CANCELED_BY_CHANNEL_CHANGE" },
    { 43, "POSTINSTALL_FIRMWARE_RO_NOT_UPDATABLE" },
    { 44, "UNSUPPORTED_MAJOR_PAYLOAD_VERSION" },
    { 45, "UNSUPPORTED_MINOR_PAYLOAD_VERSION" },
    { 46, "OMAHA_REQUEST_XML_HAS_ENTITY_DECL" },
    { 47, "FILESYSTEM_VERIFIER_ERROR" },
    { 48, "USER_CANCELED" },
    { 49, "NON_CRITICAL_UPDATE_IN_OOBE" },
    /* phase59 native 55 起逐值核实扩表: 公开 AOSP
     * system/update_engine common/error_code.h ErrorCode
     * 常量 clean-room 对拍 (54 ROLLBACK_NOT_POSSIBLE /
     * 60 NOT_ENOUGH_SPACE / 61 DEVICE_CORRUPTED 锚点 +
     * 枚举序) 55..59/62 六值 (56..59 顺序 phase60
     * 纠正, 见下) */
    { 55, "FIRST_ACTIVE_OMAHA_PING_SENT_PERSISTENCE_ERROR" },
    /* phase60 纠正 phase59 56..59 顺序 (现行 AOSP
     * error_code.h 逐值对拍) 并扩 63, 至此 0..63
     * 全具名; 64 kUmaReportedMax 计数哨兵非错误码
     * 不具名, 仍 unknown 不冒充 */
    { 56, "VERITY_CALCULATION_ERROR" },
    { 57, "INTERNAL_LIB_CURL_ERROR" },
    { 58, "UNRESOLVED_HOST_ERROR" },
    { 59, "UNRESOLVED_HOST_RECOVERED" },
    { 62, "PACKAGE_EXCLUDED_FROM_UPDATE" },
    { 63, "POST_INSTALL_MOUNT_ERROR" }
};
/* phase52 数值 -> 具名单源: 无事件哨兵 none, 框架表外
 * error 数值 unknown (保留数值账不冒充具名) */
static const char *uk_ota_callback_status_name(int v) {
    if (v < 0 || v > 9) return "none";
    return uk_ota_callback_status_names[v];
}
/* phase55 native 特殊标志位单源: 公开 AOSP
 * system/update_engine common/error_code.h
 * ErrorCode kSpecialFlags clean-room 对拍 */
#define UK_OTA_ERROR_SPECIAL_MASK 0xf0000000u
static int uk_ota_error_base_code(int v) { /* phase55 */
    if (v == -1) return -1;
    return (int)((unsigned)v & ~UK_OTA_ERROR_SPECIAL_MASK);
}
static const char *uk_ota_error_flags_str(int v, char *buf,
                                          size_t n) {
    unsigned u = (unsigned)v; /* phase55 分解规范序 */
    if (v == -1 || !(u & UK_OTA_ERROR_SPECIAL_MASK)) {
        snprintf(buf, n, "none"); return buf;
    }
    snprintf(buf, n, "%s%s%s%s%s%s%s",
             (u & 0x80000000u) ? "devmode" : "",
             (u & 0x80000000u) && (u & 0x70000000u) ? "," : "",
             (u & 0x40000000u) ? "resumed" : "",
             (u & 0x40000000u) && (u & 0x30000000u) ? "," : "",
             (u & 0x20000000u) ? "test_image" : "",
             (u & 0x20000000u) && (u & 0x10000000u) ? "," : "",
             (u & 0x10000000u) ? "test_omaha_url" : "");
    return buf;
}
/* phase56 HTTP response base 分解单源: 公开 AOSP
 * system/update_engine common/error_code.h ErrorCode
 * kOmahaRequestHTTPResponseBase=2000 (+ HTTP response
 * code), UMA 聚合 kOmahaErrorInHTTPResponse=37
 * clean-room 对拍; 模型口径状态 100..599 才分解,
 * 2000 本体/2600 起回 0 保留数值账不冒充 */
static int uk_ota_error_http_status(int v) { /* phase56 */
    int b;
    if (v == -1) return 0;
    b = uk_ota_error_base_code(v);
    return (b >= 2100 && b <= 2599) ? b - 2000 : 0;
}
static const char *uk_ota_callback_error_name(int v) {
    size_t i;
    if (v == -1) return "none"; /* phase55 哨兵 */
    if (uk_ota_error_http_status(v)) /* phase56 http 分解具名 */
        return "OMAHA_ERROR_IN_HTTP_RESPONSE";
    v = uk_ota_error_base_code(v); /* phase55 具名看 base */
    if (v == 37) /* phase56 聚合码同名 */
        return "OMAHA_ERROR_IN_HTTP_RESPONSE";
    for (i = 0; i < sizeof(uk_ota_callback_error_names) /
             sizeof(uk_ota_callback_error_names[0]); i++)
        if (uk_ota_callback_error_names[i].value == v)
            return uk_ota_callback_error_names[i].name;
    return "unknown";
}
/* phase61 error_code 分类单源: 枚举尾哨兵/HTTP 基/
 * 标志本体/未知数值分开记账, 不冒充具名错误 */
static const char *uk_ota_error_kind(int v) {
    int b;
    if (v == -1) return "none";
    b = uk_ota_error_base_code(v);
    if (b == 0 && ((unsigned)v & UK_OTA_ERROR_SPECIAL_MASK))
        return "flag_only";
    if (b == 37) return "http_aggregate";
    if (b >= 0 && b <= 63) return "named";
    if (b == 64) return "uma_sentinel";
    if (b == 2000) return "http_base";
    if (b >= 2100 && b <= 2599) return "http";
    return "unknown";
}
/* phase62 分类计数序: 与 persist 七键同序, none 回 -1 */
static const char *const uk_ota_error_kind_names[7] = {
    "named", "http_aggregate", "uma_sentinel", "http_base",
    "http", "flag_only", "unknown" };
static int uk_ota_error_kind_index(int v) {
    const char *k = uk_ota_error_kind(v); int i;
    for (i = 0; i < 7; i++)
        if (!strcmp(k, uk_ota_error_kind_names[i])) return i;
    return -1;
}
/* phase63 complete 结果单源: 无事件 none, base=0
 * success (含 flag_only), 余 failure */
static const char *uk_ota_complete_result(int v) {
    if (v == -1) return "none";
    return uk_ota_error_base_code(v) == 0 ? "success" :
                                            "failure";
}
/* phase54 progress_float 十进制解析: 0..1 至多六位小数
 * -> 微单位 0..1000000; 指数/nan/inf/符号/尾点/前导点/
 * 七位小数/超界回 -1 (模型口径, 非 float32 位模式) */
static long uk_ota_progress_float_micro(const char *v) {
    const char *p = v; long whole = 0, frac = 0; int ndig = 0;
    if (!(*p >= '0' && *p <= '9')) return -1;
    while (*p >= '0' && *p <= '9') {
        whole = whole * 10 + (*p++ - '0');
        if (whole > 1) return -1;
    }
    if (*p == '.') {
        p++;
        if (!(*p >= '0' && *p <= '9')) return -1;
        while (*p >= '0' && *p <= '9') {
            if (++ndig > 6) return -1;
            frac = frac * 10 + (*p++ - '0');
        }
        while (ndig++ < 6) frac *= 10;
    }
    if (*p) return -1;
    if (whole == 1 && frac) return -1;
    return whole * 1000000L + frac;
}
static int uk_ota_parcel_code_known(const char *code) {
    int i;
    for (i = 0; uk_ota_parcel_codes[i]; i++)
        if (!strcmp(code, uk_ota_parcel_codes[i])) return 1;
    return 0;
}
static int uk_ota_hex64(const char *s); /* phase48 前置 */
/* phase48 载荷事务码面: 只有这三码可带 payload 字段组 */
static int uk_ota_parcel_payload_code(const char *code) {
    return !strcmp(code, "applyPayload") ||
           !strcmp(code, "verifyPayloadApplicable") ||
           !strcmp(code, "allocateSpaceForPayload");
}
/* phase48 headers 逐项对账: KEY:value 逗号列, 必备四键 +
 * 三布尔键, 未知/重复/缺失/坏值响亮 reason; 成功回
 * file_size/metadata_size 供与 payload_size/头同源核对 */
/* phase50 回调 id 形状: 1..64 位 [A-Za-z0-9._-] */
static int uk_ota_callback_id_ok(const char *id) {
    size_t i, n = strlen(id);
    if (!n || n > 64) return 0;
    for (i = 0; i < n; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-'))
            return 0;
    }
    return 1;
}
static const char *uk_ota_parcel_headers(const char *raw,
        long *file_size, long *metadata_size,
        char *file_hash, char *metadata_hash) { /* phase49 */
    static const char *const keys[] = {
        "FILE_HASH", "FILE_SIZE", "METADATA_HASH",
        "METADATA_SIZE", "POWERWASH", "SWITCH_SLOT_ON_REBOOT",
        "RUN_POST_INSTALL", NULL
    };
    char buf[2048], *tok, *sv = NULL; int seen = 0;
    *file_size = -1; *metadata_size = -1;
    file_hash[0] = 0; metadata_hash[0] = 0; /* phase49 */
    if (!raw[0] || strlen(raw) >= sizeof(buf))
        return "parcel-header-incomplete";
    snprintf(buf, sizeof(buf), "%s", raw);
    for (tok = strtok_r(buf, ",", &sv); tok;
         tok = strtok_r(NULL, ",", &sv)) {
        char *colon = strchr(tok, ':'); int i, idx = -1;
        if (!colon || colon == tok || !colon[1])
            return "parcel-header-value-invalid";
        *colon = 0;
        for (i = 0; keys[i]; i++)
            if (!strcmp(tok, keys[i])) idx = i;
        if (idx < 0) return "parcel-header-unknown";
        if (seen & (1 << idx)) return "parcel-header-duplicate";
        seen |= 1 << idx;
        if (idx == 0 || idx == 2) {
            if (!uk_ota_hex64(colon + 1))
                return "parcel-header-hash-invalid";
            strcpy(idx == 0 ? file_hash : metadata_hash,
                   colon + 1); /* phase49 */
        } else if (idx == 1 || idx == 3) {
            char *end; long v = strtol(colon + 1, &end, 10);
            if (*end || v <= 0 || v > (1L << 40))
                return "parcel-header-value-invalid";
            if (idx == 1) *file_size = v; else *metadata_size = v;
        } else if (strcmp(colon + 1, "0") &&
                   strcmp(colon + 1, "1"))
            return "parcel-header-value-invalid";
    }
    if ((seen & 15) != 15) return "parcel-header-incomplete";
    return NULL;
}
/* phase49 真字节对哈希: 切片 [off, off+size) 流式 SHA-256
 * 核 FILE_HASH, 切片前 meta 字节核 METADATA_HASH */
static const char *uk_ota_parcel_hash_verify(const char *path,
        long off, long size, long meta,
        const char *file_hash, const char *metadata_hash) {
    FILE *f; long fsz, remain, meta_remain;
    uk_sha256_ctx cf, cm; uint8_t dig[32], chunk[65536];
    char hex[65]; int i;
    if (meta > size) return "parcel-metadata-exceeds-payload";
    f = fopen(path, "rb");
    if (!f) return "parcel-payload-file-unreadable";
    if (fseek(f, 0, SEEK_END) || (fsz = ftell(f)) < 0 ||
        fseek(f, off, SEEK_SET)) {
        fclose(f); return "parcel-payload-file-unreadable";
    }
    if (fsz < off + size) {
        fclose(f); return "parcel-payload-file-short";
    }
    uk_sha256_init(&cf); uk_sha256_init(&cm);
    remain = size; meta_remain = meta;
    while (remain > 0) {
        size_t want = remain > (long)sizeof(chunk) ?
                      sizeof(chunk) : (size_t)remain;
        size_t got = fread(chunk, 1, want, f);
        if (got != want) {
            fclose(f); return "parcel-payload-file-short";
        }
        uk_sha256_update(&cf, chunk, got);
        if (meta_remain > 0) {
            size_t m = meta_remain > (long)got ?
                       got : (size_t)meta_remain;
            uk_sha256_update(&cm, chunk, m);
            meta_remain -= (long)m;
        }
        remain -= (long)got;
    }
    fclose(f);
    uk_sha256_final(&cf, dig);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dig[i]);
    if (strcmp(hex, file_hash))
        return "parcel-file-hash-mismatch";
    uk_sha256_final(&cm, dig);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dig[i]);
    if (strcmp(hex, metadata_hash))
        return "parcel-metadata-hash-mismatch";
    return NULL;
}
static int uk_ota_persist(uk_ota_state *s, const char *path) {
    char body[524288], parts[UK_OTA_MAX_PART * 49];
    char covshards[262144], ovfshards[262144];
    long live_full, live_ret, live_disc;
    long pend_full, pend_partial, pend_bytes;
    char mani[UK_OTA_MAX_PART * 140];
    char sparts[UK_OTA_MAX_PART * 140]; int i, n;
    char pdecl[UK_OTA_MAX_PART * 49], popt[UK_OTA_MAX_PART * 49];
    char pdone[UK_OTA_MAX_PART * 49]; /* phase46 */
    FILE *f;
    parts[0] = 0;
    for (i = 0; i < s->n_parts; i++) {
        if (i) strcat(parts, ",");
        strcat(parts, s->parts[i]);
    }
    mani[0] = 0;
    for (i = 0; i < s->n_parts && s->n_manifest; i++) {
        char ent[160];
        snprintf(ent, sizeof(ent), "%s%s:%ld:%s", i ? "," : "",
                 s->parts[i], s->part_size[i], s->part_sha[i]);
        strcat(mani, ent);
    }
    sparts[0] = 0;
    for (i = 0; i < s->n_parts && s->n_src_parts; i++) {
        char ent[160];
        snprintf(ent, sizeof(ent), "%s%s:%ld:%s", i ? "," : "",
                 s->parts[i], s->src_size[i], s->src_part_sha[i]);
        strcat(sparts, ent);
    }
    if (uk_ota_cov_shards(s, s->dst_cov_part, s->dst_cov_off,
            s->dst_cov_len, s->n_dst_cov, "dst_coverage",
            covshards, sizeof(covshards)) ||
        uk_ota_cov_shards(s, s->dst_cov_ovf_part, s->dst_cov_ovf_off,
            s->dst_cov_ovf_len, s->n_dst_cov_ovf, "dst_coverage_ovf",
            ovfshards, sizeof(ovfshards)))
        return -1;
    uk_ota_post_face(s, s->post_declared, pdecl, sizeof(pdecl));
    uk_ota_post_face(s, s->post_optional, popt, sizeof(popt));
    uk_ota_post_face(s, s->post_done, pdone, sizeof(pdone));
    uk_ota_cow_partial_live(s, &live_full, &live_ret, &live_disc);
    (void)live_full;
    uk_ota_cow_pending(s, &pend_full, &pend_partial, &pend_bytes);
    /* phase42 快照键组选账: merge 账在场 persist 账为快照
     * consumed=0 (phase41); 成功 begin 后 merge none/stage1
     * 快照原样 (valid=0 零账或 consumed=1 prev) 不重捕获
     * none 新账覆盖 */
    {
        int sv = s->merge_status != 0 ? 1 : s->prev_snap_valid;
        int sc = s->merge_status != 0 ? 0 : s->prev_snap_consumed;
        int sst = s->merge_status != 0 ? s->merge_status :
                  s->prev_snap_status;
        int spr = s->merge_status != 0 ? s->merge_progress :
                  s->prev_snap_progress;
        long scow = s->merge_status != 0 ? s->cow_size :
                    s->prev_snap_cow_size;
        long smer = s->merge_status != 0 ? uk_ota_cow_merged(s) :
                    s->prev_snap_merged;
        long sdis = s->merge_status != 0 ?
                    s->merge_discarded_bytes :
                    s->prev_snap_discarded;
        long spen = s->merge_status != 0 ? pend_bytes :
                    s->prev_snap_pending;
        int srec = s->merge_status != 0 ?
                   uk_ota_prev_reconciled(s) :
                   s->prev_snap_reconciled;
        int srej = s->merge_status != 0 ?
                   s->dst_cov_rejected_writes : s->prev_snap_dst_rej;
        long sbri = s->merge_status != 0 ?
                    s->dst_cov_bridge_freed_segments :
                    s->prev_snap_dst_bridge;
        int srecw = s->merge_status != 0 ?
                    s->dst_cov_recovery_writes : s->prev_snap_dst_rec;
        if (!sv) { sc = 0; sst = 0; spr = 0; scow = 0; smer = 0;
                   sdis = 0; spen = 0; srec = 1; srej = 0;
                   sbri = 0; srecw = 0; }
        s->snap_w_valid = sv; s->snap_w_consumed = sc;
        s->snap_w_status = sst; s->snap_w_progress = spr;
        s->snap_w_cow_size = scow; s->snap_w_merged = smer;
        s->snap_w_discarded = sdis; s->snap_w_pending = spen;
        s->snap_w_reconciled = srec; s->snap_w_dst_rej = srej;
        s->snap_w_dst_bridge = sbri; s->snap_w_dst_rec = srecw;
    }
    n = snprintf(body, sizeof(body),
        "magic=uk-ota-snapshot-v1\ndevice=%s\ncurrent=%d\nactive=%d\n"
        "target=%d\nstage=%d\ncur_timestamp=%ld\nnew_timestamp=%ld\n"
        "cow=%d\nminor_version=%d\ndelta=%d\nmerge_status=%s\n"
        "merge_progress=%d\ncow_compression=%s\nparts=%s\n"
        "slot0=%d,%d,%d\nslot1=%d,%d,%d\napplied=%d\n"
        /* phase45 boot failure 回滚/abort 计数同行持久化 */
        "aborted=%d\nfallbacks=%d\n"
        /* phase46 rejected/postinstall 计数与三面同行 */
        "rejected=%d\npostinstall_ok=%d\n"
        "postinstall_optional_failures=%d\n"
        "postinstall_declared=%s\npostinstall_optional=%s\n"
        "postinstall_done=%s\n"
        /* phase47 AIDL parcel 账本同行 */
        "parcel_ok=%d\nparcel_rejected=%d\nparcel_bytes=%ld\n"
        "parcel_objects=%d\nparcel_fds=%d\n"
        "parcel_last_code=%s\n"
        /* phase48 parcel 载荷账本同行 */
        "parcel_payload_ok=%d\nparcel_payload_bytes=%ld\n"
        "parcel_payload_last_offset=%ld\n"
        "parcel_payload_last_size=%ld\n"
        "parcel_metadata_size=%ld\n"
        /* phase49 真字节哈希账本同行 */
        "parcel_hash_verified=%d\nparcel_file_hash=%s\n"
        "parcel_metadata_hash=%s\n"
        /* phase50 回调身份账本同行 */
        "parcel_callback_bound=%d\nparcel_callback_id=%s\n"
        "parcel_callback_pid=%d\nparcel_callback_uid=%d\n"
        "parcel_callback_binds=%d\n"
        "parcel_callback_unbinds=%d\n"
        /* phase51 回调事件账本同行 */
        "parcel_callback_status_events=%d\n"
        "parcel_callback_complete_events=%d\n"
        "parcel_callback_deaths=%d\n"
        "parcel_callback_last_status=%d\n"
        "parcel_callback_last_progress_permille=%d\n"
        "parcel_callback_last_error_code=%d\n"
        /* phase52 回调枚举具名账本同行 */
        "parcel_callback_last_status_name=%s\n"
        "parcel_callback_last_error_name=%s\n"
        /* phase53 回调替换账本同行 */
        "parcel_callback_replacements=%d\n"
        "parcel_callback_last_replaced_id=%s\n"
        /* phase54 float progress 微账同行 */
        "parcel_callback_last_progress_micro=%d\n"
        "parcel_callback_progress_float_events=%d\n"
        /* phase55 error 标志分解账同行 */
        "parcel_callback_last_error_base_code=%d\n"
        "parcel_callback_last_error_flags=%s\n"
        "parcel_callback_error_flag_events=%d\n"
        /* phase56 error http 分解账同行 */
        "parcel_callback_last_error_http_status=%d\n"
        "parcel_callback_error_http_events=%d\n"
        /* phase61 error 分类账同行 */
        "parcel_callback_last_error_kind=%s\n"
        /* phase62 error 分类计数账同行 */
        "parcel_callback_error_kind_named_events=%d\n"
        "parcel_callback_error_kind_http_aggregate_events=%d\n"
        "parcel_callback_error_kind_uma_sentinel_events=%d\n"
        "parcel_callback_error_kind_http_base_events=%d\n"
        "parcel_callback_error_kind_http_events=%d\n"
        "parcel_callback_error_kind_flag_only_events=%d\n"
        "parcel_callback_error_kind_unknown_events=%d\n"
        /* phase63 complete 结果账同行 */
        "parcel_callback_complete_success_events=%d\n"
        "parcel_callback_complete_failure_events=%d\n"
        "parcel_callback_last_complete_result=%s\n"
        /* phase64 status 逐值计数账同行 */
        "parcel_callback_status_idle_events=%d\n"
        "parcel_callback_status_checking_for_update_events=%d\n"
        "parcel_callback_status_update_available_events=%d\n"
        "parcel_callback_status_downloading_events=%d\n"
        "parcel_callback_status_verifying_events=%d\n"
        "parcel_callback_status_finalizing_events=%d\n"
        "parcel_callback_status_updated_need_reboot_events=%d\n"
        "parcel_callback_status_reporting_error_event_events=%d\n"
        "parcel_callback_status_attempting_rollback_events=%d\n"
        "parcel_callback_status_disabled_events=%d\n"
        /* phase65 status x complete 联动账同行 */
        "parcel_callback_complete_at_none_events=%d\n"
        "parcel_callback_complete_at_idle_events=%d\n"
        "parcel_callback_complete_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_at_update_available_events=%d\n"
        "parcel_callback_complete_at_downloading_events=%d\n"
        "parcel_callback_complete_at_verifying_events=%d\n"
        "parcel_callback_complete_at_finalizing_events=%d\n"
        "parcel_callback_complete_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_at_disabled_events=%d\n"
        /* phase66 结果 x status 桶交叉账同行 */
        "parcel_callback_complete_success_at_none_events=%d\n"
        "parcel_callback_complete_success_at_idle_events=%d\n"
        "parcel_callback_complete_success_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_success_at_update_available_events=%d\n"
        "parcel_callback_complete_success_at_downloading_events=%d\n"
        "parcel_callback_complete_success_at_verifying_events=%d\n"
        "parcel_callback_complete_success_at_finalizing_events=%d\n"
        "parcel_callback_complete_success_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_success_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_success_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_success_at_disabled_events=%d\n"
        "parcel_callback_complete_failure_at_none_events=%d\n"
        "parcel_callback_complete_failure_at_idle_events=%d\n"
        "parcel_callback_complete_failure_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_failure_at_update_available_events=%d\n"
        "parcel_callback_complete_failure_at_downloading_events=%d\n"
        "parcel_callback_complete_failure_at_verifying_events=%d\n"
        "parcel_callback_complete_failure_at_finalizing_events=%d\n"
        "parcel_callback_complete_failure_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_failure_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_failure_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_failure_at_disabled_events=%d\n"
        /* phase67 kind x status 桶交叉账同行 */
        "parcel_callback_complete_kind_named_at_none_events=%d\n"
        "parcel_callback_complete_kind_named_at_idle_events=%d\n"
        "parcel_callback_complete_kind_named_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_named_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_named_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_named_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_named_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_named_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_named_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_named_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_named_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_none_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_idle_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_http_aggregate_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_none_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_idle_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_uma_sentinel_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_none_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_idle_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_http_base_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_http_at_none_events=%d\n"
        "parcel_callback_complete_kind_http_at_idle_events=%d\n"
        "parcel_callback_complete_kind_http_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_http_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_http_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_http_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_http_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_http_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_http_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_http_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_http_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_none_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_idle_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_flag_only_at_disabled_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_none_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_idle_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_checking_for_update_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_update_available_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_downloading_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_verifying_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_finalizing_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_updated_need_reboot_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_reporting_error_event_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_attempting_rollback_events=%d\n"
        "parcel_callback_complete_kind_unknown_at_disabled_events=%d\n"
        "cow_size=%ld\ncow_compression_factor=%d\n"
        "payload_version=%d\npayload_manifest_size=%ld\n"
        "payload_metadata_sig_size=%d\nmanifest_parts=%s\n"
        "manifest_extents=%s\nmerge_failures=%d\nmerge_retries=%d\n"
        "source_parts=%s\nsource_extents=%s\n"
        "merge_fail_io=%d\nmerge_fail_corrupt=%d\n"
        "merge_fail_timeout=%d\nmerge_fail_unknown=%d\n"
        "merge_last_reason=%s\nmerge_waited_ms=%ld\n"
        "merge_max_retries=%d\nsource_read_bytes=%ld\n"
        "source_read_extents=%d\ndst_write_bytes=%ld\n"
        "dst_write_extents=%d\nmerge_cancelled_from=%d\n"
        "merge_discarded_bytes=%ld\npaired_ops=%d\n"
        "paired_src_bytes=%ld\npaired_dst_bytes=%ld\n"
        "cow_retained_blocks=%ld\ncow_discarded_blocks=%ld\n"
        "bsdiff_ops=%d\nbsdiff_src_bytes=%ld\n"
        "bsdiff_dst_bytes=%ld\nbsdiff_expansion_bytes=%ld\n"
        "bsdiff_shrink_bytes=%ld\n"
        "dst_covered_bytes=%ld\ndst_overlap_bytes=%ld\n"
        "dst_cov_segments=%d\ndst_cov_overflow_segments=%d\n"
        "dst_cov_overflow_bytes=%ld\n"
        "dst_cov_overflow_protected_segments=%d\n"
        "dst_cov_overflow_unprotected_segments=%d\n"
        "dst_cov_overflow_unprotected_bytes=%ld\n"
        "%s%s"
        "cow_partial_retained_bytes=%ld\n"
        "cow_partial_discarded_bytes=%ld\n"
        "cow_pending_bytes=%ld\n"
        "cow_pending_full_blocks=%ld\n"
        "cow_pending_partial_bytes=%ld\n"
        "dst_cov_rejected_writes=%d\n"
        "dst_cov_bridge_freed_segments=%ld\n"
        "dst_cov_recovery_writes=%d\n"
        /* phase38 prev 终账显式键, 与 merge 账同源单点推导 */
        "cow_prev_merge_status=%s\n"
        "cow_prev_merge_progress=%d\n"
        "cow_prev_cow_size=%ld\n"
        "cow_prev_merged_bytes=%ld\n"
        "cow_prev_discarded_bytes=%ld\n"
        "cow_prev_pending_bytes=%ld\n"
        "cow_prev_reconciled=%d\n"
        /* phase39 dst prev 三计数显式键, 与恢复账同源 */
        "dst_cov_prev_rejected_writes=%d\n"
        "dst_cov_prev_bridge_freed_segments=%ld\n"
        "dst_cov_prev_recovery_writes=%d\n"
        /* phase41 prev 快照显式键组: persist 账为快照
         * consumed=0, 跨进程 restore 不重捕获 */

        "prev_snapshot_valid=%d\n"
        "prev_snapshot_consumed=%d\n"
        "prev_snapshot_status=%s\n"
        "prev_snapshot_progress=%d\n"
        "prev_snapshot_cow_size=%ld\n"
        "prev_snapshot_merged_bytes=%ld\n"
        "prev_snapshot_discarded_bytes=%ld\n"
        "prev_snapshot_pending_bytes=%ld\n"
        "prev_snapshot_reconciled=%d\n"
        "prev_snapshot_dst_rejected_writes=%d\n"
        "prev_snapshot_dst_bridge_freed_segments=%ld\n"
        "prev_snapshot_dst_recovery_writes=%d\n",
        s->device, s->current, s->active, s->target, s->stage,
        s->cur_timestamp, s->new_timestamp, s->cow, s->minor_version,
        s->delta, uk_ota_merge_name(s->merge_status), s->merge_progress,
        s->cow_compression[0] ? s->cow_compression : "none", parts,
        s->slot[0].bootable, s->slot[0].successful, s->slot[0].tries,
        s->slot[1].bootable, s->slot[1].successful, s->slot[1].tries,
        s->applied, s->aborted, s->fallbacks, /* phase45 */
        s->rejected, s->post_ok, s->post_opt_fail, /* phase46 */
        pdecl, popt, pdone,
        s->parcel_ok, s->parcel_rejected, s->parcel_bytes,
        s->parcel_objects, s->parcel_fds, /* phase47 */
        s->parcel_last_code[0] ? s->parcel_last_code : "none",
        s->parcel_payload_ok, s->parcel_payload_bytes, /* phase48 */
        s->parcel_payload_last_offset,
        s->parcel_payload_last_size, s->parcel_metadata_size,
        s->parcel_hash_verified, /* phase49 */
        s->parcel_file_hash[0] ? s->parcel_file_hash : "none",
        s->parcel_metadata_hash[0] ? s->parcel_metadata_hash :
                                      "none",
        s->parcel_callback_bound, /* phase50 */
        s->parcel_callback_id[0] ? s->parcel_callback_id : "none",
        s->parcel_callback_pid, s->parcel_callback_uid,
        s->parcel_callback_binds, s->parcel_callback_unbinds,
        s->parcel_callback_status_events, /* phase51 */
        s->parcel_callback_complete_events,
        s->parcel_callback_deaths,
        s->parcel_callback_last_status,
        s->parcel_callback_last_progress_permille,
        s->parcel_callback_last_error_code,
        uk_ota_callback_status_name( /* phase52 同源推导 */
            s->parcel_callback_last_status),
        uk_ota_callback_error_name(
            s->parcel_callback_last_error_code),
        s->parcel_callback_replacements, /* phase53 */
        s->parcel_callback_last_replaced_id[0] ?
            s->parcel_callback_last_replaced_id : "none",
        s->parcel_callback_last_progress_micro, /* phase54 */
        s->parcel_callback_progress_float_events,
        s->parcel_callback_last_error_base_code, /* phase55 */
        s->parcel_callback_last_error_flags[0] ?
            s->parcel_callback_last_error_flags : "none",
        s->parcel_callback_error_flag_events,
        s->parcel_callback_last_error_http_status, /* phase56 */
        s->parcel_callback_error_http_events,
        uk_ota_error_kind( /* phase61 同源推导 */
            s->parcel_callback_last_error_code),
        s->parcel_callback_error_kind_events[0], /* phase62 */
        s->parcel_callback_error_kind_events[1], /* phase62 */
        s->parcel_callback_error_kind_events[2], /* phase62 */
        s->parcel_callback_error_kind_events[3], /* phase62 */
        s->parcel_callback_error_kind_events[4], /* phase62 */
        s->parcel_callback_error_kind_events[5], /* phase62 */
        s->parcel_callback_error_kind_events[6], /* phase62 */
        s->parcel_callback_complete_success_events, /* phase63 */
        s->parcel_callback_complete_failure_events, /* phase63 */
        uk_ota_complete_result( /* phase63 同源推导 */
            s->parcel_callback_last_error_code),
        s->parcel_callback_status_value_events[0], /* phase64 */
        s->parcel_callback_status_value_events[1], /* phase64 */
        s->parcel_callback_status_value_events[2], /* phase64 */
        s->parcel_callback_status_value_events[3], /* phase64 */
        s->parcel_callback_status_value_events[4], /* phase64 */
        s->parcel_callback_status_value_events[5], /* phase64 */
        s->parcel_callback_status_value_events[6], /* phase64 */
        s->parcel_callback_status_value_events[7], /* phase64 */
        s->parcel_callback_status_value_events[8], /* phase64 */
        s->parcel_callback_status_value_events[9], /* phase64 */
        s->parcel_callback_complete_at_status_events[0], /* phase65 */
        s->parcel_callback_complete_at_status_events[1], /* phase65 */
        s->parcel_callback_complete_at_status_events[2], /* phase65 */
        s->parcel_callback_complete_at_status_events[3], /* phase65 */
        s->parcel_callback_complete_at_status_events[4], /* phase65 */
        s->parcel_callback_complete_at_status_events[5], /* phase65 */
        s->parcel_callback_complete_at_status_events[6], /* phase65 */
        s->parcel_callback_complete_at_status_events[7], /* phase65 */
        s->parcel_callback_complete_at_status_events[8], /* phase65 */
        s->parcel_callback_complete_at_status_events[9], /* phase65 */
        s->parcel_callback_complete_at_status_events[10], /* phase65 */
        s->parcel_callback_complete_result_at_status_events[0][0], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][1], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][2], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][3], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][4], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][5], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][6], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][7], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][8], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][9], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[0][10], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][0], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][1], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][2], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][3], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][4], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][5], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][6], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][7], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][8], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][9], /* phase66 */
        s->parcel_callback_complete_result_at_status_events[1][10], /* phase66 */
        s->parcel_callback_complete_kind_at_status_events[0][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[0][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[1][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[2][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[3][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[4][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[5][10], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][0], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][1], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][2], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][3], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][4], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][5], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][6], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][7], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][8], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][9], /* phase67 */
        s->parcel_callback_complete_kind_at_status_events[6][10], /* phase67 */
        s->cow_size, s->cow_factor, s->payload_version,
        s->payload_manifest_size, s->payload_sig_size,
        mani[0] ? mani : "-",
        s->extents_raw[0] ? s->extents_raw : "-",
        s->merge_failures, s->merge_retries,
        sparts[0] ? sparts : "-",
        s->src_extents_raw[0] ? s->src_extents_raw : "-",
        s->fail_io, s->fail_corrupt, s->fail_timeout, s->fail_unknown,
        s->fail_last[0] ? s->fail_last : "none", s->merge_waited_ms,
        s->merge_max_retries, s->src_read_bytes, s->src_read_extents,
        s->dst_write_bytes, s->dst_write_extents,
        s->merge_cancelled_from, s->merge_discarded_bytes,
        s->paired_ops, s->paired_src_bytes, s->paired_dst_bytes,
        s->cow_retained_blocks, s->cow_discarded_blocks,
        s->bsdiff_ops, s->bsdiff_src_bytes, s->bsdiff_dst_bytes,
        s->bsdiff_expansion_bytes, s->bsdiff_shrink_bytes,
        s->dst_covered_bytes, s->dst_overlap_bytes,
        s->n_dst_cov, s->dst_cov_overflow_segments,
        s->dst_cov_overflow_bytes, s->n_dst_cov_ovf,
        s->dst_cov_overflow_unprotected_segments,
        uk_ota_cov_unprotected_bytes(s), covshards, ovfshards,
        live_ret, live_disc, pend_bytes, pend_full, pend_partial,
        s->dst_cov_rejected_writes,
        s->dst_cov_bridge_freed_segments,
        s->dst_cov_recovery_writes,
        uk_ota_merge_name(s->merge_status), s->merge_progress,
        s->cow_size, uk_ota_cow_merged(s),
        s->merge_discarded_bytes, pend_bytes,
        uk_ota_prev_reconciled(s),
        s->dst_cov_rejected_writes,
        s->dst_cov_bridge_freed_segments,
        s->dst_cov_recovery_writes,
        s->snap_w_valid, s->snap_w_consumed,
        uk_ota_merge_name(s->snap_w_status), s->snap_w_progress,
        s->snap_w_cow_size, s->snap_w_merged,
        s->snap_w_discarded, s->snap_w_pending,
        s->snap_w_reconciled,
        s->snap_w_dst_rej, s->snap_w_dst_bridge,
        s->snap_w_dst_rec);
    if (n < 0 || n >= (int)sizeof(body)) return -1;
    f = fopen(path, "wb"); if (!f) return -1;
    if (fwrite(body, 1, (size_t)n, f) != (size_t)n ||
        fprintf(f, "checksum=%08x\n", uk_ota_fnv(body, (size_t)n)) < 0) {
        fclose(f); return -1;
    }
    if (fclose(f)) return -1;
    snprintf(s->persist_path, sizeof(s->persist_path), "%s", path);
    s->cow_prev_persisted = 1; /* phase38 */
    s->dst_cov_prev_persisted = 1; /* phase39 */
    /* phase41 merge 账 persist 捕获为快照; phase42 merge
     * none/stage1 快照原样保留只标 persisted */
    if (s->merge_status != 0) uk_ota_prev_snapshot(s);
    s->prev_snap_persisted = 1;
    return 0;
}
static int uk_ota_restore(uk_ota_state *s, const char *path) {
    FILE *f = fopen(path, "rb"); char *buf, *ck, *save = NULL, *line;
    long sz; uk_ota_state t; int have_magic = 0, have_merge = 0;
    int have_fail = 0, have_retry = 0, have_reasons = 0;
    int have_maxret = 0, have_read = 0, have_dst = 0, have_cancel = 0;
    int have_paired = 0, have_blocks = 0;
    int have_bsdiff = 0, have_cov = 0, have_partial = 0;
    int have_pending = 0, have_recovery = 0;
    int have_counts = 0; /* phase45 aborted/fallbacks 双键 */
    int have_rejpost = 0; /* phase46 rejected/postinstall 六键 */
    int have_parcel = 0; /* phase47 parcel 账本六键 */
    int have_ppayload = 0; /* phase48 parcel 载荷账本五键 */
    int have_phash = 0; /* phase49 真字节哈希账本三键 */
    int have_pcallback = 0; /* phase50 回调身份账本六键 */
    int have_pcbevent = 0; /* phase51 回调事件账本六键 */
    int have_pcbenum = 0; /* phase52 回调枚举具名双键 */
    int have_pcbreplace = 0; /* phase53 回调替换双键 */
    int have_pcbfloat = 0; /* phase54 float 微账双键 */
    int have_pcberrflags = 0; /* phase55 error 标志三键 */
    int have_pcbhttp = 0; /* phase56 error http 双键 */
    char pcb_err_kind[24] = ""; int have_pcberrkind = 0; /* phase61 */
    int have_pcbkindcounts = 0; /* phase62 分类计数七键 */
    int have_pcbresult = 0; /* phase63 结果三键 */
    char pcb_last_result[16] = ""; /* phase63 */
    int have_pcbstatuscounts = 0; /* phase64 逐值计数十键 */
    int have_pcbcompleteat = 0; /* phase65 联动计数十一键 */
    int have_pcbresultat = 0; /* phase66 交叉计数二十二键 */
    unsigned long long have_pcbkindat_lo = 0; /* phase67 交叉七十七键低六十四 */
    int have_pcbkindat_hi = 0; /* phase67 交叉七十七键高十三 */
    char post_decl_raw[UK_OTA_MAX_PART * 49] = "";
    char post_opt_raw[UK_OTA_MAX_PART * 49] = "";
    char post_done_raw[UK_OTA_MAX_PART * 49] = "";
    int have_prev = 0, prev_progress = 0, prev_reconciled = 0;
    char prev_status[24] = "";
    long prev_cow_size = 0, prev_merged = 0;
    long prev_discarded = 0, prev_pending = 0;
    int have_dstprev = 0, dstprev_rej = 0, dstprev_rec = 0;
    long dstprev_bridge = 0; /* phase39 */
    int have_snap = 0, snap_valid = 0, snap_consumed = 0;
    int snap_progress = 0, snap_reconciled = 0;
    int snap_dst_rej = 0, snap_dst_rec = 0;
    char snap_status[24] = "";
    long snap_cow_size = 0, snap_merged = 0;
    long snap_discarded = 0, snap_pending = 0;
    long snap_dst_bridge = 0; /* phase41 */
    long pend_bytes = 0, pend_full = 0, pend_partial = 0;
    int have_covacct = 0, cov_shard_max = 0, cov_shard_cnt = 0;
    int cov_want_segs = -1;
    long cov_shard_mask = 0; char cov_raw[262144] = "";
    int have_ovfacct = 0, ovf_shard_max = 0, ovf_shard_cnt = 0;
    int ovf_want_segs = -1; long ovf_unprot_bytes = -1;
    long ovf_shard_mask = 0; char ovf_raw[262144] = "";
    if (!f) return 1;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 1048576) { fclose(f); return 2; }
    buf = malloc((size_t)sz + 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); free(buf); return 2;
    }
    fclose(f); buf[sz] = 0;
    ck = strstr(buf, "\nchecksum=");
    if (!ck || (unsigned)strtoul(ck + 10, NULL, 16) !=
               uk_ota_fnv(buf, (size_t)(ck - buf) + 1)) {
        free(buf); return 2;
    }
    *ck = 0; t = *s;
    t.cow_size = 0; t.cow_factor = 100; t.payload_version = 0;
    t.payload_manifest_size = 0; t.payload_sig_size = 0;
    t.n_manifest = 0; t.manifest_total = 0;
    t.extents_raw[0] = 0; t.n_extents = 0;
    t.merge_failures = 0; t.merge_retries = 0;
    t.n_src_parts = 0; t.src_total = 0;
    t.src_extents_raw[0] = 0; t.n_src_extents = 0;
    t.fail_io = t.fail_corrupt = t.fail_timeout = t.fail_unknown = 0;
    t.fail_last[0] = 0; t.merge_waited_ms = 0;
    t.merge_max_retries = -1; t.src_read_bytes = 0;
    t.src_read_extents = 0; t.dst_write_bytes = 0;
    t.dst_write_extents = 0; t.merge_cancelled_from = 0;
    t.merge_discarded_bytes = 0;
    t.paired_ops = 0; t.paired_src_bytes = 0; t.paired_dst_bytes = 0;
    t.cow_retained_blocks = 0; t.cow_discarded_blocks = 0;
    t.bsdiff_ops = 0; t.bsdiff_src_bytes = 0; t.bsdiff_dst_bytes = 0;
    t.bsdiff_expansion_bytes = 0; t.bsdiff_shrink_bytes = 0;
    t.dst_covered_bytes = 0; t.dst_overlap_bytes = 0; t.n_dst_cov = 0;
    t.dst_cov_overflow_segments = 0; t.dst_cov_overflow_bytes = 0;
    t.n_dst_cov_ovf = 0;
    t.dst_cov_overflow_unprotected_segments = 0;
    t.cow_partial_retained_bytes = 0;
    t.cow_partial_discarded_bytes = 0;
    t.dst_cov_rejected_writes = 0;
    t.dst_cov_bridge_freed_segments = 0;
    t.dst_cov_recovery_writes = 0;
    t.aborted = 0; t.fallbacks = 0; /* phase45 旧文件推导 0 */
    t.rejected = 0; t.post_ok = 0; t.post_opt_fail = 0;
    memset(t.post_declared, 0, sizeof(t.post_declared));
    memset(t.post_optional, 0, sizeof(t.post_optional));
    memset(t.post_done, 0, sizeof(t.post_done)); /* phase46 */
    t.parcel_ok = 0; t.parcel_rejected = 0; t.parcel_bytes = 0;
    t.parcel_objects = 0; t.parcel_fds = 0;
    t.parcel_last_code[0] = 0; /* phase47 旧文件推导 0/none */
    t.parcel_payload_ok = 0; t.parcel_payload_bytes = 0;
    t.parcel_payload_last_offset = 0;
    t.parcel_payload_last_size = 0;
    t.parcel_metadata_size = 0; /* phase48 旧文件推导 0 */
    t.parcel_hash_verified = 0; /* phase49 旧文件推导 0/none */
    t.parcel_file_hash[0] = 0; t.parcel_metadata_hash[0] = 0;
    t.parcel_callback_bound = 0; /* phase50 旧文件推导 0/none */
    t.parcel_callback_id[0] = 0;
    t.parcel_callback_pid = 0; t.parcel_callback_uid = 0;
    t.parcel_callback_binds = 0; t.parcel_callback_unbinds = 0;
    t.parcel_callback_status_events = 0; /* phase51 旧推导 */
    t.parcel_callback_complete_events = 0;
    t.parcel_callback_deaths = 0;
    t.parcel_callback_last_status = -1;
    t.parcel_callback_last_progress_permille = -1;
    t.parcel_callback_last_error_code = -1;
    t.parcel_callback_last_status_name[0] = 0; /* phase52 */
    t.parcel_callback_last_error_name[0] = 0;
    t.parcel_callback_replacements = 0; /* phase53 旧推导 */
    t.parcel_callback_last_replaced_id[0] = 0;
    t.parcel_callback_last_progress_micro = -2; /* phase54 */
    t.parcel_callback_progress_float_events = 0;
    t.parcel_callback_last_error_base_code = -2; /* phase55 */
    t.parcel_callback_last_error_flags[0] = 0;
    t.parcel_callback_error_flag_events = 0;
    t.parcel_callback_last_error_http_status = -2; /* phase56 */
    t.parcel_callback_error_http_events = 0;
    memset(t.parcel_callback_error_kind_events, 0,
           sizeof(t.parcel_callback_error_kind_events)); /* phase62 */
    t.parcel_callback_complete_success_events = 0; /* phase63 */
    t.parcel_callback_complete_failure_events = 0; /* phase63 */
    memset(t.parcel_callback_status_value_events, 0,
           sizeof(t.parcel_callback_status_value_events)); /* phase64 */
    memset(t.parcel_callback_complete_at_status_events, 0,
           sizeof(t.parcel_callback_complete_at_status_events)); /* phase65 */
    memset(t.parcel_callback_complete_result_at_status_events, 0,
           sizeof(t.parcel_callback_complete_result_at_status_events)); /* phase66 */
    memset(t.parcel_callback_complete_kind_at_status_events, 0,
           sizeof(t.parcel_callback_complete_kind_at_status_events)); /* phase67 */
    t.cow_prev_persisted = 0; /* phase38 */
    t.dst_cov_prev_persisted = 0; /* phase39 */
    t.prev_snap_valid = 0; t.prev_snap_consumed = 0;
    t.prev_snap_persisted = 0; /* phase41 */
    memset(t.src_size, 0, sizeof(t.src_size));
    memset(t.src_part_sha, 0, sizeof(t.src_part_sha));
    memset(t.part_size, 0, sizeof(t.part_size));
    memset(t.part_sha, 0, sizeof(t.part_sha));
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '='); const char *k, *v;
        if (!eq) { free(buf); return 2; }
        *eq = 0; k = line; v = eq + 1;
        if (!strcmp(k, "magic")) have_magic = !strcmp(v, "uk-ota-snapshot-v1");
        else if (!strcmp(k, "device"))
            snprintf(t.device, sizeof(t.device), "%s", v);
        else if (!strcmp(k, "current")) t.current = atoi(v);
        else if (!strcmp(k, "active")) t.active = atoi(v);
        else if (!strcmp(k, "target")) t.target = atoi(v);
        else if (!strcmp(k, "stage")) t.stage = atoi(v);
        else if (!strcmp(k, "cur_timestamp")) t.cur_timestamp = atol(v);
        else if (!strcmp(k, "new_timestamp")) t.new_timestamp = atol(v);
        else if (!strcmp(k, "cow")) t.cow = atoi(v) != 0;
        else if (!strcmp(k, "minor_version")) t.minor_version = atoi(v);
        else if (!strcmp(k, "delta")) t.delta = atoi(v) != 0;
        else if (!strcmp(k, "merge_status")) {
            int i; t.merge_status = -1;
            /* phase42 stage1 persist 文件 merge_status=none */
            for (i = 0; i <= 5; i++)
                if (!strcmp(v, uk_ota_merge_name(i))) t.merge_status = i;
            have_merge = t.merge_status >= 0;
        }
        else if (!strcmp(k, "merge_progress")) t.merge_progress = atoi(v);
        else if (!strcmp(k, "cow_compression"))
            snprintf(t.cow_compression, sizeof(t.cow_compression), "%s", v);
        else if (!strcmp(k, "parts")) {
            char tmp[UK_OTA_MAX_PART * 49], *tok, *sv = NULL;
            snprintf(tmp, sizeof(tmp), "%s", v); t.n_parts = 0;
            memset(t.written, 0, sizeof(t.written));
            for (tok = strtok_r(tmp, ",", &sv); tok;
                 tok = strtok_r(NULL, ",", &sv)) {
                if (t.n_parts >= UK_OTA_MAX_PART || strlen(tok) >= 48) {
                    free(buf); return 2;
                }
                strcpy(t.parts[t.n_parts], tok);
                t.written[t.n_parts++] = 1;
            }
        }
        else if (!strcmp(k, "slot0") || !strcmp(k, "slot1")) {
            int i = k[4] - '0';
            if (sscanf(v, "%d,%d,%d", &t.slot[i].bootable,
                       &t.slot[i].successful, &t.slot[i].tries) != 3) {
                free(buf); return 2;
            }
        }
        else if (!strcmp(k, "applied")) t.applied = atoi(v);
        else if (!strcmp(k, "aborted")) {
            t.aborted = atoi(v); have_counts |= 1; /* phase45 */ }
        else if (!strcmp(k, "fallbacks")) {
            t.fallbacks = atoi(v); have_counts |= 2; /* phase45 */ }
        else if (!strcmp(k, "rejected")) {
            t.rejected = atoi(v); have_rejpost |= 1; /* phase46 */ }
        else if (!strcmp(k, "postinstall_ok")) {
            t.post_ok = atoi(v); have_rejpost |= 2; }
        else if (!strcmp(k, "postinstall_optional_failures")) {
            t.post_opt_fail = atoi(v); have_rejpost |= 4; }
        else if (!strcmp(k, "postinstall_declared")) {
            snprintf(post_decl_raw, sizeof(post_decl_raw), "%s", v);
            have_rejpost |= 8; }
        else if (!strcmp(k, "postinstall_optional")) {
            snprintf(post_opt_raw, sizeof(post_opt_raw), "%s", v);
            have_rejpost |= 16; }
        else if (!strcmp(k, "postinstall_done")) {
            snprintf(post_done_raw, sizeof(post_done_raw), "%s", v);
            have_rejpost |= 32; }
        else if (!strcmp(k, "parcel_ok")) {
            t.parcel_ok = atoi(v); have_parcel |= 1; /* phase47 */ }
        else if (!strcmp(k, "parcel_rejected")) {
            t.parcel_rejected = atoi(v); have_parcel |= 2; }
        else if (!strcmp(k, "parcel_bytes")) {
            t.parcel_bytes = atol(v); have_parcel |= 4; }
        else if (!strcmp(k, "parcel_objects")) {
            t.parcel_objects = atoi(v); have_parcel |= 8; }
        else if (!strcmp(k, "parcel_fds")) {
            t.parcel_fds = atoi(v); have_parcel |= 16; }
        else if (!strcmp(k, "parcel_last_code")) {
            if (strcmp(v, "none"))
                snprintf(t.parcel_last_code,
                         sizeof(t.parcel_last_code), "%s", v);
            have_parcel |= 32; }
        else if (!strcmp(k, "parcel_payload_ok")) {
            t.parcel_payload_ok = atoi(v); have_ppayload |= 1; }
        else if (!strcmp(k, "parcel_payload_bytes")) {
            t.parcel_payload_bytes = atol(v); have_ppayload |= 2; }
        else if (!strcmp(k, "parcel_payload_last_offset")) {
            t.parcel_payload_last_offset = atol(v);
            have_ppayload |= 4; }
        else if (!strcmp(k, "parcel_payload_last_size")) {
            t.parcel_payload_last_size = atol(v);
            have_ppayload |= 8; }
        else if (!strcmp(k, "parcel_metadata_size")) {
            t.parcel_metadata_size = atol(v);
            have_ppayload |= 16; } /* phase48 */
        else if (!strcmp(k, "parcel_hash_verified")) {
            t.parcel_hash_verified = atoi(v); have_phash |= 1; }
        else if (!strcmp(k, "parcel_file_hash")) {
            if (strcmp(v, "none"))
                snprintf(t.parcel_file_hash,
                         sizeof(t.parcel_file_hash), "%s", v);
            have_phash |= 2; }
        else if (!strcmp(k, "parcel_metadata_hash")) {
            if (strcmp(v, "none"))
                snprintf(t.parcel_metadata_hash,
                         sizeof(t.parcel_metadata_hash), "%s", v);
            have_phash |= 4; } /* phase49 */
        else if (!strcmp(k, "parcel_callback_bound")) {
            t.parcel_callback_bound = atoi(v);
            have_pcallback |= 1; }
        else if (!strcmp(k, "parcel_callback_id")) {
            if (strcmp(v, "none"))
                snprintf(t.parcel_callback_id,
                         sizeof(t.parcel_callback_id), "%s", v);
            have_pcallback |= 2; }
        else if (!strcmp(k, "parcel_callback_pid")) {
            t.parcel_callback_pid = atoi(v);
            have_pcallback |= 4; }
        else if (!strcmp(k, "parcel_callback_uid")) {
            t.parcel_callback_uid = atoi(v);
            have_pcallback |= 8; }
        else if (!strcmp(k, "parcel_callback_binds")) {
            t.parcel_callback_binds = atoi(v);
            have_pcallback |= 16; }
        else if (!strcmp(k, "parcel_callback_unbinds")) {
            t.parcel_callback_unbinds = atoi(v);
            have_pcallback |= 32; } /* phase50 */
        else if (!strcmp(k, "parcel_callback_status_events")) {
            t.parcel_callback_status_events = atoi(v);
            have_pcbevent |= 1; } /* phase51 */
        else if (!strcmp(k, "parcel_callback_complete_events")) {
            t.parcel_callback_complete_events = atoi(v);
            have_pcbevent |= 2; }
        else if (!strcmp(k, "parcel_callback_deaths")) {
            t.parcel_callback_deaths = atoi(v);
            have_pcbevent |= 4; }
        else if (!strcmp(k, "parcel_callback_last_status")) {
            t.parcel_callback_last_status = atoi(v);
            have_pcbevent |= 8; }
        else if (!strcmp(k,
                "parcel_callback_last_progress_permille")) {
            t.parcel_callback_last_progress_permille = atoi(v);
            have_pcbevent |= 16; }
        else if (!strcmp(k, "parcel_callback_last_error_code")) {
            t.parcel_callback_last_error_code = atoi(v);
            have_pcbevent |= 32; }
        else if (!strcmp(k,
                "parcel_callback_last_status_name")) {
            snprintf(t.parcel_callback_last_status_name,
                     sizeof(t.parcel_callback_last_status_name),
                     "%s", v);
            have_pcbenum |= 1; } /* phase52 */
        else if (!strcmp(k,
                "parcel_callback_last_error_name")) {
            snprintf(t.parcel_callback_last_error_name,
                     sizeof(t.parcel_callback_last_error_name),
                     "%s", v);
            have_pcbenum |= 2; }
        else if (!strcmp(k,
                "parcel_callback_replacements")) {
            t.parcel_callback_replacements = atoi(v);
            have_pcbreplace |= 1; } /* phase53 */
        else if (!strcmp(k,
                "parcel_callback_last_replaced_id")) {
            if (strcmp(v, "none"))
                snprintf(t.parcel_callback_last_replaced_id,
                         sizeof(
                           t.parcel_callback_last_replaced_id),
                         "%s", v);
            have_pcbreplace |= 2; }
        else if (!strcmp(k,
                "parcel_callback_last_progress_micro")) {
            t.parcel_callback_last_progress_micro = atoi(v);
            have_pcbfloat |= 1; } /* phase54 */
        else if (!strcmp(k,
                "parcel_callback_progress_float_events")) {
            t.parcel_callback_progress_float_events = atoi(v);
            have_pcbfloat |= 2; }
        else if (!strcmp(k,
                "parcel_callback_last_error_base_code")) {
            t.parcel_callback_last_error_base_code = atoi(v);
            have_pcberrflags |= 1; } /* phase55 */
        else if (!strcmp(k,
                "parcel_callback_last_error_flags")) {
            snprintf(t.parcel_callback_last_error_flags,
                     sizeof(t.parcel_callback_last_error_flags),
                     "%s", v);
            have_pcberrflags |= 2; }
        else if (!strcmp(k,
                "parcel_callback_error_flag_events")) {
            t.parcel_callback_error_flag_events = atoi(v);
            have_pcberrflags |= 4; }
        else if (!strcmp(k,
                "parcel_callback_last_error_http_status")) {
            t.parcel_callback_last_error_http_status = atoi(v);
            have_pcbhttp |= 1; } /* phase56 */
        else if (!strcmp(k,
                "parcel_callback_error_http_events")) {
            t.parcel_callback_error_http_events = atoi(v);
            have_pcbhttp |= 2; }
        else if (!strcmp(k,
                "parcel_callback_last_error_kind")) {
            snprintf(pcb_err_kind, sizeof(pcb_err_kind),
                     "%s", v);
            have_pcberrkind = 1; } /* phase61 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_named_events")) {
            t.parcel_callback_error_kind_events[0] =
                atoi(v);
            have_pcbkindcounts |= 1; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_http_aggregate_events")) {
            t.parcel_callback_error_kind_events[1] =
                atoi(v);
            have_pcbkindcounts |= 2; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_uma_sentinel_events")) {
            t.parcel_callback_error_kind_events[2] =
                atoi(v);
            have_pcbkindcounts |= 4; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_http_base_events")) {
            t.parcel_callback_error_kind_events[3] =
                atoi(v);
            have_pcbkindcounts |= 8; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_http_events")) {
            t.parcel_callback_error_kind_events[4] =
                atoi(v);
            have_pcbkindcounts |= 16; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_flag_only_events")) {
            t.parcel_callback_error_kind_events[5] =
                atoi(v);
            have_pcbkindcounts |= 32; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_error_kind_unknown_events")) {
            t.parcel_callback_error_kind_events[6] =
                atoi(v);
            have_pcbkindcounts |= 64; } /* phase62 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_events")) {
            t.parcel_callback_complete_success_events =
                atoi(v);
            have_pcbresult |= 1; } /* phase63 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_events")) {
            t.parcel_callback_complete_failure_events =
                atoi(v);
            have_pcbresult |= 2; } /* phase63 */
        else if (!strcmp(k,
                "parcel_callback_last_complete_result")) {
            snprintf(pcb_last_result,
                     sizeof(pcb_last_result), "%s", v);
            have_pcbresult |= 4; } /* phase63 */
        else if (!strcmp(k,
                "parcel_callback_status_idle_events")) {
            t.parcel_callback_status_value_events[0] =
                atoi(v);
            have_pcbstatuscounts |= 1; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_checking_for_update_events")) {
            t.parcel_callback_status_value_events[1] =
                atoi(v);
            have_pcbstatuscounts |= 2; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_update_available_events")) {
            t.parcel_callback_status_value_events[2] =
                atoi(v);
            have_pcbstatuscounts |= 4; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_downloading_events")) {
            t.parcel_callback_status_value_events[3] =
                atoi(v);
            have_pcbstatuscounts |= 8; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_verifying_events")) {
            t.parcel_callback_status_value_events[4] =
                atoi(v);
            have_pcbstatuscounts |= 16; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_finalizing_events")) {
            t.parcel_callback_status_value_events[5] =
                atoi(v);
            have_pcbstatuscounts |= 32; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_updated_need_reboot_events")) {
            t.parcel_callback_status_value_events[6] =
                atoi(v);
            have_pcbstatuscounts |= 64; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_reporting_error_event_events")) {
            t.parcel_callback_status_value_events[7] =
                atoi(v);
            have_pcbstatuscounts |= 128; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_attempting_rollback_events")) {
            t.parcel_callback_status_value_events[8] =
                atoi(v);
            have_pcbstatuscounts |= 256; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_status_disabled_events")) {
            t.parcel_callback_status_value_events[9] =
                atoi(v);
            have_pcbstatuscounts |= 512; } /* phase64 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_none_events")) {
            t.parcel_callback_complete_at_status_events[0] =
                atoi(v);
            have_pcbcompleteat |= 1; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_idle_events")) {
            t.parcel_callback_complete_at_status_events[1] =
                atoi(v);
            have_pcbcompleteat |= 2; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_checking_for_update_events")) {
            t.parcel_callback_complete_at_status_events[2] =
                atoi(v);
            have_pcbcompleteat |= 4; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_update_available_events")) {
            t.parcel_callback_complete_at_status_events[3] =
                atoi(v);
            have_pcbcompleteat |= 8; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_downloading_events")) {
            t.parcel_callback_complete_at_status_events[4] =
                atoi(v);
            have_pcbcompleteat |= 16; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_verifying_events")) {
            t.parcel_callback_complete_at_status_events[5] =
                atoi(v);
            have_pcbcompleteat |= 32; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_finalizing_events")) {
            t.parcel_callback_complete_at_status_events[6] =
                atoi(v);
            have_pcbcompleteat |= 64; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_at_status_events[7] =
                atoi(v);
            have_pcbcompleteat |= 128; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_reporting_error_event_events")) {
            t.parcel_callback_complete_at_status_events[8] =
                atoi(v);
            have_pcbcompleteat |= 256; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_attempting_rollback_events")) {
            t.parcel_callback_complete_at_status_events[9] =
                atoi(v);
            have_pcbcompleteat |= 512; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_at_disabled_events")) {
            t.parcel_callback_complete_at_status_events[10] =
                atoi(v);
            have_pcbcompleteat |= 1024; } /* phase65 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_none_events")) {
            t.parcel_callback_complete_result_at_status_events[0][0] =
                atoi(v);
            have_pcbresultat |= 1; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_idle_events")) {
            t.parcel_callback_complete_result_at_status_events[0][1] =
                atoi(v);
            have_pcbresultat |= 2; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_checking_for_update_events")) {
            t.parcel_callback_complete_result_at_status_events[0][2] =
                atoi(v);
            have_pcbresultat |= 4; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_update_available_events")) {
            t.parcel_callback_complete_result_at_status_events[0][3] =
                atoi(v);
            have_pcbresultat |= 8; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_downloading_events")) {
            t.parcel_callback_complete_result_at_status_events[0][4] =
                atoi(v);
            have_pcbresultat |= 16; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_verifying_events")) {
            t.parcel_callback_complete_result_at_status_events[0][5] =
                atoi(v);
            have_pcbresultat |= 32; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_finalizing_events")) {
            t.parcel_callback_complete_result_at_status_events[0][6] =
                atoi(v);
            have_pcbresultat |= 64; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_result_at_status_events[0][7] =
                atoi(v);
            have_pcbresultat |= 128; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_reporting_error_event_events")) {
            t.parcel_callback_complete_result_at_status_events[0][8] =
                atoi(v);
            have_pcbresultat |= 256; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_attempting_rollback_events")) {
            t.parcel_callback_complete_result_at_status_events[0][9] =
                atoi(v);
            have_pcbresultat |= 512; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_success_at_disabled_events")) {
            t.parcel_callback_complete_result_at_status_events[0][10] =
                atoi(v);
            have_pcbresultat |= 1024; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_none_events")) {
            t.parcel_callback_complete_result_at_status_events[1][0] =
                atoi(v);
            have_pcbresultat |= 2048; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_idle_events")) {
            t.parcel_callback_complete_result_at_status_events[1][1] =
                atoi(v);
            have_pcbresultat |= 4096; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_checking_for_update_events")) {
            t.parcel_callback_complete_result_at_status_events[1][2] =
                atoi(v);
            have_pcbresultat |= 8192; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_update_available_events")) {
            t.parcel_callback_complete_result_at_status_events[1][3] =
                atoi(v);
            have_pcbresultat |= 16384; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_downloading_events")) {
            t.parcel_callback_complete_result_at_status_events[1][4] =
                atoi(v);
            have_pcbresultat |= 32768; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_verifying_events")) {
            t.parcel_callback_complete_result_at_status_events[1][5] =
                atoi(v);
            have_pcbresultat |= 65536; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_finalizing_events")) {
            t.parcel_callback_complete_result_at_status_events[1][6] =
                atoi(v);
            have_pcbresultat |= 131072; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_result_at_status_events[1][7] =
                atoi(v);
            have_pcbresultat |= 262144; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_reporting_error_event_events")) {
            t.parcel_callback_complete_result_at_status_events[1][8] =
                atoi(v);
            have_pcbresultat |= 524288; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_attempting_rollback_events")) {
            t.parcel_callback_complete_result_at_status_events[1][9] =
                atoi(v);
            have_pcbresultat |= 1048576; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_failure_at_disabled_events")) {
            t.parcel_callback_complete_result_at_status_events[1][10] =
                atoi(v);
            have_pcbresultat |= 2097152; } /* phase66 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 0; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 1; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 2; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 3; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 4; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 5; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 6; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 7; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 8; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][9] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 9; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_named_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[0][10] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 10; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 11; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 12; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 13; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 14; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 15; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 16; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 17; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 18; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 19; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][9] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 20; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_aggregate_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[1][10] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 21; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 22; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 23; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 24; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 25; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 26; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 27; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 28; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 29; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 30; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][9] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 31; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_uma_sentinel_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[2][10] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 32; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 33; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 34; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 35; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 36; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 37; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 38; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 39; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 40; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 41; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][9] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 42; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_base_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[3][10] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 43; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 44; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 45; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 46; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 47; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 48; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 49; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 50; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 51; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 52; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][9] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 53; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_http_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[4][10] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 54; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][0] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 55; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][1] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 56; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][2] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 57; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][3] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 58; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][4] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 59; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][5] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 60; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][6] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 61; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][7] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 62; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][8] =
                atoi(v);
            have_pcbkindat_lo |= 1ULL << 63; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][9] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 0; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_flag_only_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[5][10] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 1; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_none_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][0] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 2; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_idle_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][1] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 3; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_checking_for_update_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][2] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 4; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_update_available_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][3] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 5; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_downloading_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][4] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 6; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_verifying_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][5] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 7; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_finalizing_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][6] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 8; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_updated_need_reboot_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][7] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 9; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_reporting_error_event_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][8] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 10; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_attempting_rollback_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][9] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 11; } /* phase67 */
        else if (!strcmp(k,
                "parcel_callback_complete_kind_unknown_at_disabled_events")) {
            t.parcel_callback_complete_kind_at_status_events[6][10] =
                atoi(v);
            have_pcbkindat_hi |= 1 << 12; } /* phase67 */
        else if (!strcmp(k, "cow_size")) t.cow_size = atol(v);
        else if (!strcmp(k, "cow_compression_factor"))
            t.cow_factor = atoi(v);
        else if (!strcmp(k, "payload_version"))
            t.payload_version = atoi(v);
        else if (!strcmp(k, "payload_manifest_size"))
            t.payload_manifest_size = atol(v);
        else if (!strcmp(k, "payload_metadata_sig_size"))
            t.payload_sig_size = atoi(v);
        else if (!strcmp(k, "manifest_parts") && !strcmp(v, "-")) { }
        else if (!strcmp(k, "manifest_parts")) {
            char tmp[UK_OTA_MAX_PART * 140], *tok, *sv2 = NULL;
            snprintf(tmp, sizeof(tmp), "%s", v);
            for (tok = strtok_r(tmp, ",", &sv2); tok;
                 tok = strtok_r(NULL, ",", &sv2)) {
                char *c1 = strchr(tok, ':'), *c2, *end; long psz;
                int idx = -1, j;
                if (!c1 || !(c2 = strchr(c1 + 1, ':'))) {
                    free(buf); return 2; }
                *c1 = 0; *c2 = 0;
                psz = strtol(c1 + 1, &end, 10);
                for (j = 0; j < t.n_parts; j++)
                    if (!strcmp(t.parts[j], tok)) idx = j;
                if (idx < 0 || t.part_size[idx] || *end || psz <= 0 ||
                    psz > (1L << 40) || !uk_ota_hex64(c2 + 1)) {
                    free(buf); return 2; }
                t.part_size[idx] = psz;
                strcpy(t.part_sha[idx], c2 + 1);
                t.n_manifest++; t.manifest_total += psz;
            }
        }
        else if (!strcmp(k, "manifest_extents")) {
            if (strcmp(v, "-"))
                snprintf(t.extents_raw, sizeof(t.extents_raw), "%s", v);
        }
        else if (!strcmp(k, "merge_failures")) {
            t.merge_failures = atoi(v); have_fail = 1;
        }
        else if (!strcmp(k, "merge_retries")) {
            t.merge_retries = atoi(v); have_retry = 1;
        }
        else if (!strcmp(k, "source_parts") && !strcmp(v, "-")) { }
        else if (!strcmp(k, "source_parts")) {
            char tmp[UK_OTA_MAX_PART * 140], *tok, *sv2 = NULL;
            snprintf(tmp, sizeof(tmp), "%s", v);
            for (tok = strtok_r(tmp, ",", &sv2); tok;
                 tok = strtok_r(NULL, ",", &sv2)) {
                char *c1 = strchr(tok, ':'), *c2, *end; long psz;
                int idx = -1, j;
                if (!c1 || !(c2 = strchr(c1 + 1, ':'))) {
                    free(buf); return 2; }
                *c1 = 0; *c2 = 0;
                psz = strtol(c1 + 1, &end, 10);
                for (j = 0; j < t.n_parts; j++)
                    if (!strcmp(t.parts[j], tok)) idx = j;
                if (idx < 0 || t.src_size[idx] || *end || psz <= 0 ||
                    psz > (1L << 40) || !uk_ota_hex64(c2 + 1)) {
                    free(buf); return 2; }
                t.src_size[idx] = psz;
                strcpy(t.src_part_sha[idx], c2 + 1);
                t.n_src_parts++; t.src_total += psz;
            }
        }
        else if (!strcmp(k, "source_extents")) {
            if (strcmp(v, "-"))
                snprintf(t.src_extents_raw,
                         sizeof(t.src_extents_raw), "%s", v);
        }
        else if (!strcmp(k, "merge_fail_io")) {
            t.fail_io = atoi(v); have_reasons |= 1;
        }
        else if (!strcmp(k, "merge_fail_corrupt")) {
            t.fail_corrupt = atoi(v); have_reasons |= 2;
        }
        else if (!strcmp(k, "merge_fail_timeout")) {
            t.fail_timeout = atoi(v); have_reasons |= 4;
        }
        else if (!strcmp(k, "merge_fail_unknown")) {
            t.fail_unknown = atoi(v); have_reasons |= 8;
        }
        else if (!strcmp(k, "merge_last_reason")) {
            if (strcmp(v, "none"))
                snprintf(t.fail_last, sizeof(t.fail_last), "%s", v);
            have_reasons |= 16;
        }
        else if (!strcmp(k, "merge_waited_ms")) {
            t.merge_waited_ms = atol(v); have_reasons |= 32;
        }
        else if (!strcmp(k, "merge_max_retries")) {
            t.merge_max_retries = atoi(v); have_maxret = 1;
        }
        else if (!strcmp(k, "source_read_bytes")) {
            t.src_read_bytes = atol(v); have_read |= 1;
        }
        else if (!strcmp(k, "source_read_extents")) {
            t.src_read_extents = atoi(v); have_read |= 2;
        }
        else if (!strcmp(k, "dst_write_bytes")) {
            t.dst_write_bytes = atol(v); have_dst |= 1;
        }
        else if (!strcmp(k, "dst_write_extents")) {
            t.dst_write_extents = atoi(v); have_dst |= 2;
        }
        else if (!strcmp(k, "merge_cancelled_from")) {
            t.merge_cancelled_from = atoi(v); have_cancel |= 1;
        }
        else if (!strcmp(k, "merge_discarded_bytes")) {
            t.merge_discarded_bytes = atol(v); have_cancel |= 2;
        }
        else if (!strcmp(k, "paired_ops")) {
            t.paired_ops = atoi(v); have_paired |= 1;
        }
        else if (!strcmp(k, "paired_src_bytes")) {
            t.paired_src_bytes = atol(v); have_paired |= 2;
        }
        else if (!strcmp(k, "paired_dst_bytes")) {
            t.paired_dst_bytes = atol(v); have_paired |= 4;
        }
        else if (!strcmp(k, "cow_retained_blocks")) {
            t.cow_retained_blocks = atol(v); have_blocks |= 1;
        }
        else if (!strcmp(k, "cow_discarded_blocks")) {
            t.cow_discarded_blocks = atol(v); have_blocks |= 2;
        }
        else if (!strcmp(k, "bsdiff_ops")) {
            t.bsdiff_ops = atoi(v); have_bsdiff |= 1;
        }
        else if (!strcmp(k, "bsdiff_src_bytes")) {
            t.bsdiff_src_bytes = atol(v); have_bsdiff |= 2;
        }
        else if (!strcmp(k, "bsdiff_dst_bytes")) {
            t.bsdiff_dst_bytes = atol(v); have_bsdiff |= 4;
        }
        else if (!strcmp(k, "bsdiff_expansion_bytes")) {
            t.bsdiff_expansion_bytes = atol(v); have_bsdiff |= 8;
        }
        else if (!strcmp(k, "bsdiff_shrink_bytes")) {
            t.bsdiff_shrink_bytes = atol(v); have_bsdiff |= 16;
        }
        else if (!strcmp(k, "dst_covered_bytes")) {
            t.dst_covered_bytes = atol(v); have_cov |= 1;
        }
        else if (!strcmp(k, "dst_overlap_bytes")) {
            t.dst_overlap_bytes = atol(v); have_cov |= 2;
        }
        else if (!strcmp(k, "dst_cov_segments")) {
            if (atoi(v) < 0) { free(buf); return 2; }
            have_covacct |= 1; cov_want_segs = atoi(v);
        }
        else if (!strcmp(k, "dst_cov_overflow_segments")) {
            t.dst_cov_overflow_segments = atoi(v);
            have_covacct |= 2;
        }
        else if (!strcmp(k, "dst_cov_overflow_bytes")) {
            t.dst_cov_overflow_bytes = atol(v); have_covacct |= 4;
        }
        else if (!strcmp(k, "dst_cov_overflow_protected_segments")) {
            if (atoi(v) < 0) { free(buf); return 2; }
            have_ovfacct |= 1; ovf_want_segs = atoi(v);
        }
        else if (!strcmp(k, "dst_cov_overflow_unprotected_segments")) {
            t.dst_cov_overflow_unprotected_segments = atoi(v);
            have_ovfacct |= 2;
        }
        else if (!strcmp(k, "dst_cov_overflow_unprotected_bytes")) {
            ovf_unprot_bytes = atol(v); have_ovfacct |= 4;
        }
        else if (!strcmp(k, "dst_coverage_ovf") ||
                 !strncmp(k, "dst_coverage_ovf_", 17)) {
            int shard = 1;
            if (k[16]) {
                char *end; long sv = strtol(k + 17, &end, 10);
                if (*end || sv < 2 || sv > 40) {
                    free(buf); return 2;
                }
                shard = (int)sv;
            }
            if (ovf_shard_mask & (1L << shard)) {
                free(buf); return 2;
            }
            ovf_shard_mask |= 1L << shard; ovf_shard_cnt++;
            if (shard > ovf_shard_max) ovf_shard_max = shard;
            if (strcmp(v, "-")) {
                if (ovf_raw[0]) strcat(ovf_raw, ",");
                if (strlen(ovf_raw) + strlen(v) >=
                    sizeof(ovf_raw)) { free(buf); return 2; }
                strcat(ovf_raw, v);
            } else if (shard != 1) { free(buf); return 2; }
        }
        else if (!strcmp(k, "dst_coverage") ||
                 !strncmp(k, "dst_coverage_", 13)) {
            int shard = 1;
            if (k[12]) {
                char *end; long sv = strtol(k + 13, &end, 10);
                if (*end || sv < 2 || sv > 40) {
                    free(buf); return 2;
                }
                shard = (int)sv;
            }
            if (cov_shard_mask & (1L << shard)) {
                free(buf); return 2;
            }
            cov_shard_mask |= 1L << shard; cov_shard_cnt++;
            if (shard > cov_shard_max) cov_shard_max = shard;
            if (strcmp(v, "-")) {
                if (cov_raw[0]) strcat(cov_raw, ",");
                if (strlen(cov_raw) + strlen(v) >=
                    sizeof(cov_raw)) { free(buf); return 2; }
                strcat(cov_raw, v);
            } else if (shard != 1) { free(buf); return 2; }
            have_cov |= 4;
        }
        else if (!strcmp(k, "cow_partial_retained_bytes")) {
            t.cow_partial_retained_bytes = atol(v); have_partial |= 1;
        }
        else if (!strcmp(k, "cow_partial_discarded_bytes")) {
            t.cow_partial_discarded_bytes = atol(v); have_partial |= 2;
        }
        else if (!strcmp(k, "cow_pending_bytes")) {
            pend_bytes = atol(v); have_pending |= 1;
        }
        else if (!strcmp(k, "cow_pending_full_blocks")) {
            pend_full = atol(v); have_pending |= 2;
        }
        else if (!strcmp(k, "cow_pending_partial_bytes")) {
            pend_partial = atol(v); have_pending |= 4;
        }
        else if (!strcmp(k, "dst_cov_rejected_writes")) {
            t.dst_cov_rejected_writes = atoi(v); have_recovery |= 1;
        }
        else if (!strcmp(k, "dst_cov_bridge_freed_segments")) {
            t.dst_cov_bridge_freed_segments = atol(v);
            have_recovery |= 2;
        }
        else if (!strcmp(k, "dst_cov_recovery_writes")) {
            t.dst_cov_recovery_writes = atoi(v); have_recovery |= 4;
        }
        /* phase38 prev 终账键组 */
        else if (!strcmp(k, "cow_prev_merge_status")) {
            snprintf(prev_status, sizeof(prev_status), "%s", v);
            have_prev |= 1;
        }
        else if (!strcmp(k, "cow_prev_merge_progress")) {
            prev_progress = atoi(v); have_prev |= 2;
        }
        else if (!strcmp(k, "cow_prev_cow_size")) {
            prev_cow_size = atol(v); have_prev |= 4;
        }
        else if (!strcmp(k, "cow_prev_merged_bytes")) {
            prev_merged = atol(v); have_prev |= 8;
        }
        else if (!strcmp(k, "cow_prev_discarded_bytes")) {
            prev_discarded = atol(v); have_prev |= 16;
        }
        else if (!strcmp(k, "cow_prev_pending_bytes")) {
            prev_pending = atol(v); have_prev |= 32;
        }
        else if (!strcmp(k, "cow_prev_reconciled")) {
            prev_reconciled = atoi(v); have_prev |= 64;
        }
        /* phase39 dst prev 三计数键组 */
        else if (!strcmp(k, "dst_cov_prev_rejected_writes")) {
            dstprev_rej = atoi(v); have_dstprev |= 1;
        }
        else if (!strcmp(k, "dst_cov_prev_bridge_freed_segments")) {
            dstprev_bridge = atol(v); have_dstprev |= 2;
        }
        else if (!strcmp(k, "dst_cov_prev_recovery_writes")) {
            dstprev_rec = atoi(v); have_dstprev |= 4;
        }
        /* phase41 prev 快照键组 */
        else if (!strcmp(k, "prev_snapshot_valid")) {
            snap_valid = atoi(v); have_snap |= 1;
        }
        else if (!strcmp(k, "prev_snapshot_consumed")) {
            snap_consumed = atoi(v); have_snap |= 2;
        }
        else if (!strcmp(k, "prev_snapshot_status")) {
            snprintf(snap_status, sizeof(snap_status), "%s", v);
            have_snap |= 4;
        }
        else if (!strcmp(k, "prev_snapshot_progress")) {
            snap_progress = atoi(v); have_snap |= 8;
        }
        else if (!strcmp(k, "prev_snapshot_cow_size")) {
            snap_cow_size = atol(v); have_snap |= 16;
        }
        else if (!strcmp(k, "prev_snapshot_merged_bytes")) {
            snap_merged = atol(v); have_snap |= 32;
        }
        else if (!strcmp(k, "prev_snapshot_discarded_bytes")) {
            snap_discarded = atol(v); have_snap |= 64;
        }
        else if (!strcmp(k, "prev_snapshot_pending_bytes")) {
            snap_pending = atol(v); have_snap |= 128;
        }
        else if (!strcmp(k, "prev_snapshot_reconciled")) {
            snap_reconciled = atoi(v); have_snap |= 256;
        }
        else if (!strcmp(k, "prev_snapshot_dst_rejected_writes")) {
            snap_dst_rej = atoi(v); have_snap |= 512;
        }
        else if (!strcmp(k, "prev_snapshot_dst_bridge_freed_segments")) {
            snap_dst_bridge = atol(v); have_snap |= 1024;
        }
        else if (!strcmp(k, "prev_snapshot_dst_recovery_writes")) {
            snap_dst_rec = atoi(v); have_snap |= 2048;
        }
        else { free(buf); return 2; }
    }
    free(buf);
    /* phase46 六键同行 (单缺 corrupt, 六缺旧兼容推导 0/空);
     * optional/done 须 declared 子集, stage2/3 已 finish
     * declared 须全 done (计数累计跨周期不与 done 数绑) */
    if (have_rejpost) {
        int i;
        if (have_rejpost != 63 ||
            t.rejected < 0 || t.rejected > 1000000 ||
            t.post_ok < 0 || t.post_ok > 1000000 ||
            t.post_opt_fail < 0 || t.post_opt_fail > 1000000 ||
            uk_ota_post_parse(&t, post_decl_raw, t.post_declared) ||
            uk_ota_post_parse(&t, post_opt_raw, t.post_optional) ||
            uk_ota_post_parse(&t, post_done_raw, t.post_done))
            return 2;
        for (i = 0; i < t.n_parts; i++)
            if ((t.post_optional[i] && !t.post_declared[i]) ||
                (t.post_done[i] && !t.post_declared[i]) ||
                ((t.stage == 2 || t.stage == 3) &&
                 t.post_declared[i] && !t.post_done[i]))
                return 2;
    }
    /* phase47 parcel 六键同行 (单缺 corrupt, 六缺旧兼容);
     * 账本一致: bytes/objects/fds 须有 ok 支撑, fds 不超
     * objects, last_code 须已知事务码 (ok=0 须 none),
     * parcel_rejected 不超总 rejected (总键在场时) */
    if (have_parcel) {
        if (have_parcel != 63 ||
            t.parcel_ok < 0 || t.parcel_ok > 1000000 ||
            t.parcel_rejected < 0 || t.parcel_rejected > 1000000 ||
            t.parcel_bytes < 0 ||
            t.parcel_bytes > (long)t.parcel_ok * 1040384L ||
            t.parcel_objects < 0 ||
            t.parcel_objects > t.parcel_ok * 65024 ||
            t.parcel_fds < 0 || t.parcel_fds > t.parcel_objects ||
            (t.parcel_ok == 0 && (t.parcel_bytes ||
             t.parcel_objects || t.parcel_last_code[0])) ||
            (t.parcel_ok > 0 &&
             !uk_ota_parcel_code_known(t.parcel_last_code)) ||
            (have_rejpost && t.parcel_rejected > t.rejected))
            return 2;
    }
    /* phase48 parcel 载荷五键同行 (单缺 corrupt, 五缺旧
     * 兼容); 账本一致: ok 不超 parcel_ok, bytes 须有 ok
     * 支撑且不小于 last_size, metadata 与已声明 payload
     * 头 manifest+sig 同源 */
    if (have_ppayload) {
        if (have_ppayload != 31 ||
            t.parcel_payload_ok < 0 ||
            t.parcel_payload_ok > t.parcel_ok ||
            t.parcel_payload_bytes < 0 ||
            t.parcel_payload_bytes >
                (long)t.parcel_payload_ok * (1L << 40) ||
            t.parcel_payload_last_offset < 0 ||
            t.parcel_payload_last_offset > (1L << 40) ||
            t.parcel_payload_last_size < 0 ||
            t.parcel_payload_last_size > (1L << 40) ||
            t.parcel_metadata_size < 0 ||
            t.parcel_metadata_size > (65L << 20) ||
            (t.parcel_payload_ok == 0 &&
             (t.parcel_payload_bytes ||
              t.parcel_payload_last_offset ||
              t.parcel_payload_last_size ||
              t.parcel_metadata_size)) ||
            (t.parcel_payload_ok > 0 &&
             (!t.parcel_payload_last_size ||
              !t.parcel_metadata_size ||
              t.parcel_payload_bytes <
                  t.parcel_payload_last_size)) ||
            (t.parcel_payload_ok > 0 && t.payload_version &&
             t.parcel_metadata_size !=
                 t.payload_manifest_size + t.payload_sig_size))
            return 2;
    }
    /* phase49 真字节哈希三键同行 (单缺 corrupt, 三缺旧
     * 兼容); verified 不超 parcel_payload_ok, verified>0
     * 双哈希须 hex64, verified=0 双哈希须 none */
    if (have_phash) {
        if (have_phash != 7 ||
            t.parcel_hash_verified < 0 ||
            t.parcel_hash_verified > t.parcel_payload_ok ||
            (t.parcel_hash_verified == 0 &&
             (t.parcel_file_hash[0] ||
              t.parcel_metadata_hash[0])) ||
            (t.parcel_hash_verified > 0 &&
             (!uk_ota_hex64(t.parcel_file_hash) ||
              !uk_ota_hex64(t.parcel_metadata_hash))))
            return 2;
    }
    /* phase50 回调身份六键同行 (单缺 corrupt, 六缺旧
     * 兼容); bound=1 须 id 形状/pid/uid/binds 支撑,
     * bound=0 身份面须 none/0/0, unbinds 不超 binds,
     * binds 不超 parcel_ok */
    if (have_pcallback) {
        if (have_pcallback != 63 ||
            (t.parcel_callback_bound != 0 &&
             t.parcel_callback_bound != 1) ||
            t.parcel_callback_binds < 0 ||
            t.parcel_callback_binds > 1000000 ||
            t.parcel_callback_binds > t.parcel_ok ||
            t.parcel_callback_unbinds < 0 ||
            t.parcel_callback_unbinds >
                t.parcel_callback_binds ||
            (t.parcel_callback_bound &&
             (!uk_ota_callback_id_ok(t.parcel_callback_id) ||
              t.parcel_callback_pid < 1 ||
              t.parcel_callback_pid > 4194304 ||
              t.parcel_callback_uid < 0 ||
              !t.parcel_callback_binds)) ||
            (!t.parcel_callback_bound &&
             (t.parcel_callback_id[0] ||
              t.parcel_callback_pid ||
              t.parcel_callback_uid)))
            return 2;
    }
    /* phase51 回调事件六键同行 (单缺 corrupt, 六缺旧
     * 兼容); 事件总数不超 parcel_ok, deaths 与 unbinds
     * 合计不超 binds, 任一事件须 binds 支撑, bound=1
     * 须 binds > unbinds+deaths, last 面与计数同源
     * (零计数哨兵 -1, 正计数界内) */
    if (have_pcbevent) {
        if (have_pcbevent != 63 ||
            t.parcel_callback_status_events < 0 ||
            t.parcel_callback_status_events > 1000000 ||
            t.parcel_callback_complete_events < 0 ||
            t.parcel_callback_complete_events > 1000000 ||
            t.parcel_callback_deaths < 0 ||
            t.parcel_callback_deaths > 1000000 ||
            t.parcel_callback_status_events +
                t.parcel_callback_complete_events +
                t.parcel_callback_deaths > t.parcel_ok ||
            t.parcel_callback_unbinds +
                t.parcel_callback_deaths >
                t.parcel_callback_binds ||
            ((t.parcel_callback_status_events ||
              t.parcel_callback_complete_events ||
              t.parcel_callback_deaths) &&
             !t.parcel_callback_binds) ||
            (t.parcel_callback_bound &&
             t.parcel_callback_binds <=
                 t.parcel_callback_unbinds +
                     t.parcel_callback_deaths) ||
            (t.parcel_callback_status_events == 0 &&
             (t.parcel_callback_last_status != -1 ||
              t.parcel_callback_last_progress_permille != -1)) ||
            (t.parcel_callback_status_events > 0 &&
             (t.parcel_callback_last_status < 0 ||
              t.parcel_callback_last_status > 9 ||
              t.parcel_callback_last_progress_permille < 0 ||
              t.parcel_callback_last_progress_permille > 1000)) ||
            (t.parcel_callback_complete_events == 0 &&
             t.parcel_callback_last_error_code != -1) ||
            (t.parcel_callback_complete_events > 0 &&
             uk_ota_error_base_code(
                 t.parcel_callback_last_error_code) > 9999))
            return 2;
    }
    /* phase52 具名双键同行 (单缺 corrupt, 双缺旧兼容
     * 推导); 在场须与数值 last 同源逐字一致 */
    if (have_pcbenum) {
        if (have_pcbenum != 3 ||
            strcmp(t.parcel_callback_last_status_name,
                   uk_ota_callback_status_name(
                       t.parcel_callback_last_status)) ||
            /* phase57 旧文件 unknown 与新具名同码兼容,
             * 错具名仍 corrupt; 下方规范化推导 */
            (strcmp(t.parcel_callback_last_error_name,
                    uk_ota_callback_error_name(
                        t.parcel_callback_last_error_code)) &&
             strcmp(t.parcel_callback_last_error_name,
                    "unknown")))
            return 2;
        snprintf(t.parcel_callback_last_error_name,
                 sizeof(t.parcel_callback_last_error_name),
                 "%s", uk_ota_callback_error_name(
                     t.parcel_callback_last_error_code));
    }
    /* phase53 替换双键同行 (单缺 corrupt, 双缺旧兼容);
     * replacements 须 binds 支撑且小于 binds (首绑非替换),
     * 正计数 last_replaced_id 形状合法, 零计数须 none */
    if (have_pcbreplace) {
        if (have_pcbreplace != 3 ||
            t.parcel_callback_replacements < 0 ||
            t.parcel_callback_replacements > 1000000 ||
            t.parcel_callback_replacements >=
                t.parcel_callback_binds + 1 ||
            (t.parcel_callback_replacements > 0 &&
             (!t.parcel_callback_binds ||
              t.parcel_callback_replacements >=
                  t.parcel_callback_binds ||
              !uk_ota_callback_id_ok(
                  t.parcel_callback_last_replaced_id))) ||
            (t.parcel_callback_replacements == 0 &&
             t.parcel_callback_last_replaced_id[0]))
            return 2;
    }
    /* phase54 float 微账双键同行 (单缺 corrupt, 双缺旧
     * 兼容推导 micro=permille*1000/float_events=0);
     * 在场微须与 permille 同源, float_events 不超
     * status_events, 零 status 微哨兵 -1 */
    if (have_pcbfloat) {
        if (have_pcbfloat != 3 ||
            t.parcel_callback_progress_float_events < 0 ||
            t.parcel_callback_progress_float_events >
                t.parcel_callback_status_events ||
            (t.parcel_callback_status_events == 0 &&
             t.parcel_callback_last_progress_micro != -1) ||
            (t.parcel_callback_status_events > 0 &&
             (t.parcel_callback_last_progress_micro < 0 ||
              t.parcel_callback_last_progress_micro > 1000000 ||
              t.parcel_callback_last_progress_micro / 1000 !=
                  t.parcel_callback_last_progress_permille)))
            return 2;
    } else {
        t.parcel_callback_last_progress_micro =
            t.parcel_callback_status_events > 0 ?
                t.parcel_callback_last_progress_permille * 1000 :
                -1; /* phase54 旧文件推导 */
        t.parcel_callback_progress_float_events = 0;
    }
    /* phase55 error 标志三键同行 (单缺 corrupt, 三缺旧
     * 兼容由 last_error_code 推导); 在场 base/flags 须
     * 与 last_error_code 分解逐字一致, flag_events 不超
     * complete_events, 末事件带标志须正计数, 零 complete
     * base 哨兵 -1/flags none/计数 0 */
    if (have_pcberrflags) {
        char fl[56];
        if (have_pcberrflags != 7 ||
            t.parcel_callback_error_flag_events < 0 ||
            t.parcel_callback_error_flag_events >
                t.parcel_callback_complete_events ||
            t.parcel_callback_last_error_base_code !=
                uk_ota_error_base_code(
                    t.parcel_callback_last_error_code) ||
            strcmp(t.parcel_callback_last_error_flags,
                   uk_ota_error_flags_str(
                       t.parcel_callback_last_error_code,
                       fl, sizeof(fl))) ||
            (strcmp(t.parcel_callback_last_error_flags,
                    "none") &&
             !t.parcel_callback_error_flag_events))
            return 2;
    } else {
        t.parcel_callback_last_error_base_code =
            uk_ota_error_base_code(
                t.parcel_callback_last_error_code);
        uk_ota_error_flags_str(
            t.parcel_callback_last_error_code,
            t.parcel_callback_last_error_flags,
            sizeof(t.parcel_callback_last_error_flags));
        t.parcel_callback_error_flag_events =
            strcmp(t.parcel_callback_last_error_flags,
                   "none") ? 1 : 0; /* phase55 旧推导 */
    }
    /* phase56 error http 双键同行 (单缺 corrupt, 双缺旧
     * 兼容由 last_error_code 推导); 在场 http 须与分解
     * 一致, http_events 不超 complete_events, 末事件
     * http 须正计数, 零 complete http 0/计数 0 */
    if (have_pcbhttp) {
        if (have_pcbhttp != 3 ||
            t.parcel_callback_error_http_events < 0 ||
            t.parcel_callback_error_http_events >
                t.parcel_callback_complete_events ||
            t.parcel_callback_last_error_http_status !=
                uk_ota_error_http_status(
                    t.parcel_callback_last_error_code) ||
            (t.parcel_callback_last_error_http_status &&
             !t.parcel_callback_error_http_events))
            return 2;
    } else {
        t.parcel_callback_last_error_http_status =
            uk_ota_error_http_status(
                t.parcel_callback_last_error_code);
        t.parcel_callback_error_http_events =
            t.parcel_callback_last_error_http_status ?
                1 : 0; /* phase56 旧推导 */
    }
    /* phase61 error 分类单键: 在场须与 last_error_code
     * 分类逐字一致, 缺席旧文件兼容推导不 corrupt */
    if (have_pcberrkind &&
        strcmp(pcb_err_kind, uk_ota_error_kind(
                   t.parcel_callback_last_error_code)))
        return 2;
    /* phase62 分类计数七键同行 (单缺 corrupt, 七缺旧
     * 兼容仅末事件类推导 1); 和不超 complete_events,
     * 末事件类须正计数, http/flag_only 不超 phase56/55
     * 同源计数 (对应键组在场时) */
    if (have_pcbkindcounts) {
        int i, sum = 0, li = uk_ota_error_kind_index(
            t.parcel_callback_last_error_code);
        if (have_pcbkindcounts != 127) return 2;
        for (i = 0; i < 7; i++) {
            if (t.parcel_callback_error_kind_events[i] < 0 ||
                t.parcel_callback_error_kind_events[i] >
                    t.parcel_callback_complete_events)
                return 2;
            sum += t.parcel_callback_error_kind_events[i];
        }
        if (sum > t.parcel_callback_complete_events ||
            (t.parcel_callback_complete_events > 0 &&
             (li < 0 ||
              !t.parcel_callback_error_kind_events[li])) ||
            (t.parcel_callback_complete_events == 0 && sum) ||
            (have_pcbhttp &&
             t.parcel_callback_error_kind_events[4] >
                 t.parcel_callback_error_http_events) ||
            (have_pcberrflags &&
             t.parcel_callback_error_kind_events[5] >
                 t.parcel_callback_error_flag_events))
            return 2;
    } else if (t.parcel_callback_complete_events > 0) {
        int li = uk_ota_error_kind_index(
            t.parcel_callback_last_error_code);
        if (li >= 0)
            t.parcel_callback_error_kind_events[li] = 1;
    } /* phase62 旧文件推导 */
    /* phase63 结果三键同行 (单缺 corrupt, 三缺旧兼容
     * 仅末事件结果推导 1); 和不超 complete_events,
     * 末事件结果计数须正, last_result 与 last_error_code
     * 同源, success 不超 kind named+flag_only (七键
     * 在场时同源核对) */
    if (have_pcbresult) {
        int succ = t.parcel_callback_complete_success_events;
        int failn = t.parcel_callback_complete_failure_events;
        const char *want = uk_ota_complete_result(
            t.parcel_callback_last_error_code);
        if (have_pcbresult != 7 || succ < 0 || failn < 0 ||
            succ > t.parcel_callback_complete_events ||
            failn > t.parcel_callback_complete_events ||
            succ + failn > t.parcel_callback_complete_events ||
            (t.parcel_callback_complete_events == 0 &&
             (succ || failn)) ||
            strcmp(pcb_last_result, want) ||
            (t.parcel_callback_complete_events > 0 &&
             ((!strcmp(want, "success") && !succ) ||
              (!strcmp(want, "failure") && !failn))) ||
            (have_pcbkindcounts == 127 &&
             /* phase63 kind 和满 complete 才全量分布,
              * 旧推导下界不与 result 全量计数互斥 */
             t.parcel_callback_error_kind_events[0] +
             t.parcel_callback_error_kind_events[1] +
             t.parcel_callback_error_kind_events[2] +
             t.parcel_callback_error_kind_events[3] +
             t.parcel_callback_error_kind_events[4] +
             t.parcel_callback_error_kind_events[5] +
             t.parcel_callback_error_kind_events[6] ==
                 t.parcel_callback_complete_events &&
             succ > t.parcel_callback_error_kind_events[0] +
                        t.parcel_callback_error_kind_events[5]))
            return 2;
    } else if (t.parcel_callback_complete_events > 0) {
        if (!strcmp(uk_ota_complete_result(
                t.parcel_callback_last_error_code), "success"))
            t.parcel_callback_complete_success_events = 1;
        else
            t.parcel_callback_complete_failure_events = 1;
    } /* phase63 旧文件推导 */
    /* phase64 status 逐值计数十键同行 (单缺 corrupt,
     * 十缺旧兼容仅末事件 status 推导 1); 和不超
     * status_events, 末事件 status 须正计数, 零
     * status 全零 */
    if (have_pcbstatuscounts) {
        int i, sum = 0;
        if (have_pcbstatuscounts != 1023) return 2;
        for (i = 0; i < 10; i++) {
            if (t.parcel_callback_status_value_events[i] < 0 ||
                t.parcel_callback_status_value_events[i] >
                    t.parcel_callback_status_events)
                return 2;
            sum += t.parcel_callback_status_value_events[i];
        }
        if (sum > t.parcel_callback_status_events ||
            (t.parcel_callback_status_events > 0 &&
             (t.parcel_callback_last_status < 0 ||
              t.parcel_callback_last_status > 9 ||
              !t.parcel_callback_status_value_events[
                  t.parcel_callback_last_status])) ||
            (t.parcel_callback_status_events == 0 && sum))
            return 2;
    } else if (t.parcel_callback_status_events > 0 &&
               t.parcel_callback_last_status >= 0 &&
               t.parcel_callback_last_status <= 9) {
        t.parcel_callback_status_value_events[
            t.parcel_callback_last_status] = 1;
    } /* phase64 旧文件推导 */
    /* phase65 status x complete 联动十一键同行 (单缺
     * corrupt, 十一缺旧兼容全零下界); 和不超
     * complete_events, 零 complete 全零, 无 status
     * 事件时 status 桶全零, status 逐值计数为全量
     * 分布 (和=status_events) 时零计数 status 的
     * complete 桶须零 (complete 当时 status 必先有
     * 该 status 事件) */
    if (have_pcbcompleteat) {
        int i, sum = 0, ssum = 0;
        if (have_pcbcompleteat != 2047) return 2;
        for (i = 0; i < 11; i++) {
            if (t.parcel_callback_complete_at_status_events[i] < 0 ||
                t.parcel_callback_complete_at_status_events[i] >
                    t.parcel_callback_complete_events)
                return 2;
            sum += t.parcel_callback_complete_at_status_events[i];
        }
        for (i = 0; i < 10; i++)
            ssum += t.parcel_callback_status_value_events[i];
        if (sum > t.parcel_callback_complete_events ||
            (t.parcel_callback_complete_events == 0 && sum) ||
            (t.parcel_callback_status_events == 0 &&
             sum != t.parcel_callback_complete_at_status_events[0]))
            return 2;
        if (have_pcbstatuscounts == 1023 &&
            ssum == t.parcel_callback_status_events)
            for (i = 0; i < 10; i++)
                if (!t.parcel_callback_status_value_events[i] &&
                    t.parcel_callback_complete_at_status_events[i + 1])
                    return 2;
    } /* phase65 十一缺旧文件全零下界, 不推导编造 */
    /* phase66 结果 x status 桶交叉二十二键同行 (单缺
     * corrupt, 二十二缺旧兼容全零下界); 每格
     * 0..complete_events, 总和不超 complete_events,
     * 零 complete 全零, 无 status 事件时 status 格
     * 全零, status 逐值全量分布时零计数 status 格
     * 须零; at-status 全量分布 (和=complete_events)
     * 时每桶交叉和不超该桶, 结果全量分布 (success+
     * failure=complete_events) 时交叉和各不超对应
     * 结果计数 (旧下界账重 persist 后与交叉全量账
     * 并存不互斥, 同 phase63 kind 口径) */
    if (have_pcbresultat) {
        int i, r, sum = 0, rsum[2] = {0, 0}, ssum = 0;
        if (have_pcbresultat != 4194303) return 2;
        for (r = 0; r < 2; r++)
            for (i = 0; i < 11; i++) {
                int v = t.parcel_callback_complete_result_at_status_events[r][i];
                if (v < 0 || v > t.parcel_callback_complete_events)
                    return 2;
                sum += v; rsum[r] += v;
            }
        if (sum > t.parcel_callback_complete_events ||
            (t.parcel_callback_complete_events == 0 && sum) ||
            (t.parcel_callback_status_events == 0 &&
             sum != t.parcel_callback_complete_result_at_status_events[0][0] +
                    t.parcel_callback_complete_result_at_status_events[1][0]))
            return 2;
        { int atsum = 0;
          for (i = 0; i < 11; i++)
              atsum += t.parcel_callback_complete_at_status_events[i];
          if (have_pcbcompleteat == 2047 &&
              atsum == t.parcel_callback_complete_events)
            for (i = 0; i < 11; i++)
                if (t.parcel_callback_complete_result_at_status_events[0][i] +
                    t.parcel_callback_complete_result_at_status_events[1][i] >
                    t.parcel_callback_complete_at_status_events[i])
                    return 2; }
        if (have_pcbresult == 7 &&
            t.parcel_callback_complete_success_events +
            t.parcel_callback_complete_failure_events ==
                t.parcel_callback_complete_events &&
            (rsum[0] > t.parcel_callback_complete_success_events ||
             rsum[1] > t.parcel_callback_complete_failure_events))
            return 2;
        for (i = 0; i < 10; i++)
            ssum += t.parcel_callback_status_value_events[i];
        if (have_pcbstatuscounts == 1023 &&
            ssum == t.parcel_callback_status_events)
            for (i = 0; i < 10; i++)
                if (!t.parcel_callback_status_value_events[i] &&
                    (t.parcel_callback_complete_result_at_status_events[0][i + 1] ||
                     t.parcel_callback_complete_result_at_status_events[1][i + 1]))
                    return 2;
    } /* phase66 二十二缺旧文件全零下界, 不推导编造 */
    /* phase67 kind x status 桶交叉七十七键同行 (单缺
     * corrupt, 七十七缺旧兼容全零下界); 每格
     * 0..complete_events, 总和不超 complete_events,
     * 零 complete 全零, 无 status 事件时 status 格
     * 全零, status 逐值全量分布时零计数 status 格
     * 须零; at-status 全量分布时每桶列和不超该桶,
     * kind 计数全量分布 (和=complete_events) 时每类
     * 行和不超该类计数, 结果 x 桶交叉全量分布时
     * flag_only 格不超 success 格且失败类 (除 named/
     * flag_only) 列和不超 failure 格 (named 含
     * success 与 failure 不单判; 旧下界账重 persist
     * 后与交叉全量账并存不互斥) */
    if (have_pcbkindat_lo || have_pcbkindat_hi) {
        int i, ki, sum = 0, row[7] = {0}, col[11] = {0};
        if (have_pcbkindat_lo != ~0ULL ||
            have_pcbkindat_hi != 8191) return 2;
        for (ki = 0; ki < 7; ki++)
            for (i = 0; i < 11; i++) {
                int v = t.parcel_callback_complete_kind_at_status_events[ki][i]; /* phase67 */
                if (v < 0 || v > t.parcel_callback_complete_events)
                    return 2;
                sum += v; row[ki] += v; col[i] += v;
            }
        if (sum > t.parcel_callback_complete_events ||
            (t.parcel_callback_complete_events == 0 && sum) ||
            (t.parcel_callback_status_events == 0 &&
             sum != col[0]))
            return 2;
        { int atsum = 0, ksum = 0, rsum = 0, ssum = 0;
          for (i = 0; i < 11; i++) {
              atsum += t.parcel_callback_complete_at_status_events[i];
              rsum += t.parcel_callback_complete_result_at_status_events[0][i] +
                      t.parcel_callback_complete_result_at_status_events[1][i];
          }
          for (ki = 0; ki < 7; ki++)
              ksum += t.parcel_callback_error_kind_events[ki];
          for (i = 0; i < 10; i++)
              ssum += t.parcel_callback_status_value_events[i];
          if (have_pcbcompleteat == 2047 &&
              atsum == t.parcel_callback_complete_events)
            for (i = 0; i < 11; i++)
                if (col[i] >
                    t.parcel_callback_complete_at_status_events[i])
                    return 2;
          if (have_pcbkindcounts == 127 &&
              ksum == t.parcel_callback_complete_events)
            for (ki = 0; ki < 7; ki++)
                if (row[ki] >
                    t.parcel_callback_error_kind_events[ki])
                    return 2;
          if (have_pcbresultat == 4194303 &&
              rsum == t.parcel_callback_complete_events)
            for (i = 0; i < 11; i++) {
                int fcol = 0;
                for (ki = 1; ki < 7; ki++)
                    if (ki != 5)
                        fcol += t.parcel_callback_complete_kind_at_status_events[ki][i]; /* phase67 */
                if (t.parcel_callback_complete_kind_at_status_events[5][i] > /* phase67 */
                        t.parcel_callback_complete_result_at_status_events[0][i] ||
                    fcol >
                        t.parcel_callback_complete_result_at_status_events[1][i])
                    return 2;
            }
          if (have_pcbstatuscounts == 1023 &&
              ssum == t.parcel_callback_status_events)
            for (i = 0; i < 10; i++)
                if (!t.parcel_callback_status_value_events[i] &&
                    col[i + 1])
                    return 2; }
    } /* phase67 七十七缺旧文件全零下界, 不推导编造 */
    if (have_fail != have_retry) return 2;
    if (!have_fail && t.merge_status == 4) t.merge_failures = 1;
    if (t.extents_raw[0] &&
        (!t.n_manifest ||
         uk_ota_extents_check(t.parts, t.part_size, t.n_parts,
                              t.extents_raw, &t.n_extents)))
        return 2;
    if (t.src_extents_raw[0] &&
        (!t.n_src_parts ||
         uk_ota_extents_check(t.parts, t.src_size, t.n_parts,
                              t.src_extents_raw, &t.n_src_extents)))
        return 2;
    if ((have_dst && have_dst != 3) ||
        t.dst_write_bytes < 0 || t.dst_write_extents < 0 ||
        ((t.dst_write_bytes > 0) != (t.dst_write_extents > 0)) ||
        (t.dst_write_extents && !t.extents_raw[0]) ||
        (have_cancel && have_cancel != 3) ||
        t.merge_discarded_bytes < 0 ||
        t.merge_discarded_bytes > t.cow_size ||
        (t.merge_cancelled_from != 0 &&
         t.merge_cancelled_from != 1 && t.merge_cancelled_from != 2 &&
         t.merge_cancelled_from != 4) ||
        (t.merge_cancelled_from && t.merge_status != 5) ||
        (!t.merge_cancelled_from && t.merge_discarded_bytes) ||
        (t.merge_cancelled_from &&
         t.merge_discarded_bytes !=
             t.cow_size - uk_ota_cow_merged(&t)) ||
        (t.merge_cancelled_from == 1 && t.stage != 4) ||
        ((t.merge_cancelled_from == 2 ||
          t.merge_cancelled_from == 4) && t.stage != 3) ||
        (have_paired && have_paired != 7) ||
        t.paired_ops < 0 || t.paired_src_bytes < 0 ||
        t.paired_dst_bytes < 0 ||
        ((t.paired_ops > 0) != (t.paired_src_bytes > 0)) ||
        ((t.paired_ops > 0) != (t.paired_dst_bytes > 0)) ||
        (t.paired_ops && (!t.src_extents_raw[0] ||
                          !t.extents_raw[0])) ||
        t.paired_src_bytes > t.src_read_bytes ||
        t.paired_dst_bytes > t.dst_write_bytes ||
        (have_blocks && have_blocks != 3) ||
        t.cow_retained_blocks < 0 || t.cow_discarded_blocks < 0 ||
        (have_blocks && t.merge_status == 5 &&
         (t.cow_retained_blocks !=
              uk_ota_cow_retained_blocks(&t) ||
          t.cow_discarded_blocks !=
              uk_ota_cow_total_blocks(&t) -
                  uk_ota_cow_retained_blocks(&t))) ||
        (have_blocks && t.merge_status != 5 &&
         (t.cow_retained_blocks || t.cow_discarded_blocks)) ||
        (have_read && have_read != 3) ||
        t.src_read_bytes < 0 || t.src_read_extents < 0 ||
        ((t.src_read_bytes > 0) != (t.src_read_extents > 0)) ||
        (t.src_read_extents && !t.src_extents_raw[0]) ||
        (have_maxret && (t.merge_max_retries < -1 ||
                         t.merge_max_retries > 100 ||
                         (t.merge_max_retries >= 0 &&
                          t.merge_retries > t.merge_max_retries))) ||
        (t.n_src_parts && (t.n_src_parts != t.n_parts || !t.delta)) ||
        (have_reasons && have_reasons != 63) ||
        t.fail_io < 0 || t.fail_corrupt < 0 || t.fail_timeout < 0 ||
        t.fail_unknown < 0 || t.merge_waited_ms < 0 ||
        (have_reasons &&
         t.fail_io + t.fail_corrupt + t.fail_timeout +
             t.fail_unknown != t.merge_failures) ||
        (have_reasons && t.merge_failures &&
         uk_ota_fail_reason(t.fail_last) < 0) ||
        (have_reasons && !t.merge_failures && t.fail_last[0]))
        return 2;
    /* phase31 旧状态兼容: 父账键组缺失 (旧版状态文件) 时子账
     * (bsdiff/覆盖/配对) 归零不误判 corrupt; 父账在场时子账
     * 篡改仍 corrupt (下方复核)。 */
    if (!have_dst) {
        t.dst_covered_bytes = 0; t.dst_overlap_bytes = 0;
        t.n_dst_cov = 0; cov_raw[0] = 0; have_cov = 0;
        t.dst_cov_overflow_segments = 0;
        t.dst_cov_overflow_bytes = 0; have_covacct = 0;
        cov_shard_max = cov_shard_cnt = 0; cov_shard_mask = 0;
        t.n_dst_cov_ovf = 0; ovf_raw[0] = 0; have_ovfacct = 0;
        t.dst_cov_overflow_unprotected_segments = 0;
        ovf_shard_max = ovf_shard_cnt = 0; ovf_shard_mask = 0;
        t.paired_ops = 0; t.paired_src_bytes = 0;
        t.paired_dst_bytes = 0; have_paired = 0;
    }
    if (!have_paired) {
        t.bsdiff_ops = 0; t.bsdiff_src_bytes = 0;
        t.bsdiff_dst_bytes = 0; t.bsdiff_expansion_bytes = 0;
        t.bsdiff_shrink_bytes = 0; have_bsdiff = 0;
    }
    /* phase31 覆盖明细解析: 分区:off+len[+off+len...] 逗号分隔,
     * 区间须在分区大小内/同分区不重叠, 并集字节须与账面全等 */
    {
        int want_segs = cov_want_segs;
        t.n_dst_cov = 0;
        if (cov_shard_cnt != cov_shard_max) return 2;
        if (cov_raw[0]) {
        char *tok, *sv3 = NULL; long cov_sum = 0;
        if (!t.extents_raw[0]) return 2;
        for (tok = strtok_r(cov_raw, ",", &sv3); tok;
             tok = strtok_r(NULL, ",", &sv3)) {
            char *colon = strchr(tok, ':'), *q; int idx = -1, j;
            long prev_end = -1;
            if (!colon || colon == tok) return 2;
            *colon = 0;
            for (j = 0; j < t.n_parts; j++)
                if (!strcmp(t.parts[j], tok)) idx = j;
            if (idx < 0) return 2;
            q = colon + 1;
            for (;;) {
                char *end; long off, len;
                if (!(*q >= '0' && *q <= '9')) return 2;
                off = strtol(q, &end, 10);
                if (*end != '+') return 2;
                q = end + 1;
                if (!(*q >= '0' && *q <= '9')) return 2;
                len = strtol(q, &end, 10);
                if (len <= 0 || off < prev_end ||
                    off > t.part_size[idx] ||
                    len > t.part_size[idx] - off ||
                    t.n_dst_cov >= UK_OTA_COV_MAX) return 2;
                { int m;
                  for (m = 0; m < t.n_dst_cov; m++)
                      if (t.dst_cov_part[m] == idx &&
                          t.dst_cov_off[m] < off + len &&
                          off < t.dst_cov_off[m] +
                                t.dst_cov_len[m])
                          return 2; }
                prev_end = off + len; cov_sum += len;
                t.dst_cov_part[t.n_dst_cov] = idx;
                t.dst_cov_off[t.n_dst_cov] = off;
                t.dst_cov_len[t.n_dst_cov] = len; t.n_dst_cov++;
                if (!*end) break;
                if (*end != '+') return 2;
                q = end + 1;
            }
        }
        /* phase32 溢出账精确复核: 未表示 = covered - 明细并集;
         * 无溢出键旧状态按此推导, 有键篡改 corrupt */
        if (have_covacct) {
            if (have_covacct != 7 || want_segs != t.n_dst_cov ||
                t.dst_cov_overflow_segments < 0 ||
                t.dst_cov_overflow_bytes !=
                    t.dst_covered_bytes - cov_sum ||
                t.dst_cov_overflow_bytes < 0 ||
                (t.dst_cov_overflow_bytes > 0 &&
                 !t.dst_cov_overflow_segments))
                return 2;
        } else {
            t.dst_cov_overflow_bytes =
                t.dst_covered_bytes - cov_sum;
            if (t.dst_cov_overflow_bytes < 0) return 2;
            t.dst_cov_overflow_segments =
                t.dst_cov_overflow_bytes > 0 ? 1 : 0;
        }
        } else if (have_covacct && (have_cov & 4)) {
            if (have_covacct != 7 || want_segs != 0 ||
                t.dst_cov_overflow_segments ||
                t.dst_cov_overflow_bytes) return 2;
        } else if (have_covacct) {
            /* phase32 旧状态兼容: 无 dst_coverage 明细键时
             * 溢出账孤儿键归零不误判 corrupt */
            t.dst_cov_overflow_segments = 0;
            t.dst_cov_overflow_bytes = 0;
        }
    }
    /* phase33 影子表明细解析/复核: 与主表同形, 跨表不重叠;
     * unprotected 字节 = overflow - 影子表示, 有账键篡改
     * corrupt, 无账键旧状态 (phase32 形) 推导 unprotected */
    {
        long ovf_sum = 0;
        t.n_dst_cov_ovf = 0;
        if (ovf_shard_cnt != ovf_shard_max) return 2;
        if (ovf_raw[0]) {
            char *tok, *sv4 = NULL;
            if (!t.extents_raw[0]) return 2;
            for (tok = strtok_r(ovf_raw, ",", &sv4); tok;
                 tok = strtok_r(NULL, ",", &sv4)) {
                char *colon = strchr(tok, ':'), *q; int idx = -1, j;
                long prev_end = -1;
                if (!colon || colon == tok) return 2;
                *colon = 0;
                for (j = 0; j < t.n_parts; j++)
                    if (!strcmp(t.parts[j], tok)) idx = j;
                if (idx < 0) return 2;
                q = colon + 1;
                for (;;) {
                    char *end; long off, len; int m;
                    if (!(*q >= '0' && *q <= '9')) return 2;
                    off = strtol(q, &end, 10);
                    if (*end != '+') return 2;
                    q = end + 1;
                    if (!(*q >= '0' && *q <= '9')) return 2;
                    len = strtol(q, &end, 10);
                    if (len <= 0 || off < prev_end ||
                        off > t.part_size[idx] ||
                        len > t.part_size[idx] - off ||
                        t.n_dst_cov_ovf >= UK_OTA_COV_OVF_MAX)
                        return 2;
                    for (m = 0; m < t.n_dst_cov; m++)
                        if (t.dst_cov_part[m] == idx &&
                            t.dst_cov_off[m] < off + len &&
                            off < t.dst_cov_off[m] +
                                  t.dst_cov_len[m])
                            return 2;
                    for (m = 0; m < t.n_dst_cov_ovf; m++)
                        if (t.dst_cov_ovf_part[m] == idx &&
                            t.dst_cov_ovf_off[m] < off + len &&
                            off < t.dst_cov_ovf_off[m] +
                                  t.dst_cov_ovf_len[m])
                            return 2;
                    prev_end = off + len; ovf_sum += len;
                    t.dst_cov_ovf_part[t.n_dst_cov_ovf] = idx;
                    t.dst_cov_ovf_off[t.n_dst_cov_ovf] = off;
                    t.dst_cov_ovf_len[t.n_dst_cov_ovf] = len;
                    t.n_dst_cov_ovf++;
                    if (!*end) break;
                    if (*end != '+') return 2;
                    q = end + 1;
                }
            }
        }
        if (have_ovfacct) {
            if (have_ovfacct != 7 || ovf_want_segs != t.n_dst_cov_ovf ||
                t.dst_cov_overflow_unprotected_segments < 0 ||
                ovf_unprot_bytes !=
                    t.dst_cov_overflow_bytes - ovf_sum ||
                ovf_unprot_bytes < 0 ||
                (ovf_unprot_bytes > 0 &&
                 !t.dst_cov_overflow_unprotected_segments) ||
                (ovf_sum > 0 && !t.dst_cov_overflow_segments))
                return 2;
        } else {
            if (ovf_sum > t.dst_cov_overflow_bytes) return 2;
            t.dst_cov_overflow_unprotected_segments =
                t.dst_cov_overflow_bytes - ovf_sum > 0 ?
                (t.dst_cov_overflow_segments ?
                 t.dst_cov_overflow_segments : 1) : 0;
        }
    }
    if ((have_bsdiff && have_bsdiff != 31) ||
        t.bsdiff_ops < 0 || t.bsdiff_src_bytes < 0 ||
        t.bsdiff_dst_bytes < 0 || t.bsdiff_expansion_bytes < 0 ||
        ((t.bsdiff_ops > 0) != (t.bsdiff_src_bytes > 0)) ||
        ((t.bsdiff_ops > 0) != (t.bsdiff_dst_bytes > 0)) ||
        t.bsdiff_ops > t.paired_ops ||
        t.bsdiff_src_bytes > t.paired_src_bytes ||
        t.bsdiff_dst_bytes > t.paired_dst_bytes ||
        t.bsdiff_expansion_bytes > t.bsdiff_dst_bytes ||
        t.bsdiff_shrink_bytes < 0 ||
        t.bsdiff_shrink_bytes > t.bsdiff_src_bytes ||
        t.bsdiff_expansion_bytes - t.bsdiff_shrink_bytes !=
            t.bsdiff_dst_bytes - t.bsdiff_src_bytes ||
        (have_cov && have_cov != 7) ||
        t.dst_covered_bytes < 0 || t.dst_overlap_bytes < 0 ||
        ((t.dst_covered_bytes > 0) != (cov_raw[0] != 0)) ||
        (t.dst_covered_bytes && !t.extents_raw[0]) ||
        t.dst_covered_bytes > t.manifest_total ||
        t.dst_overlap_bytes > t.dst_write_bytes ||
        t.dst_covered_bytes + t.dst_overlap_bytes !=
            t.dst_write_bytes + (have_cov ? 0 :
                t.dst_covered_bytes + t.dst_overlap_bytes -
                t.dst_write_bytes) ||
        (have_partial && have_partial != 3) ||
        t.cow_partial_retained_bytes < 0 ||
        t.cow_partial_retained_bytes >= 4096 ||
        t.cow_partial_discarded_bytes < 0 ||
        t.cow_partial_discarded_bytes >= 4096 ||
        /* phase32/33 partial 实时复核: merging/completed/
         * failed/cancelled 与推导全等 (旧状态零值兼容推导),
         * 其余零 */
        (have_partial &&
         (t.merge_status == 2 || t.merge_status == 3 ||
          t.merge_status == 4 || t.merge_status == 5) &&
         (t.cow_partial_retained_bytes ||
          t.cow_partial_discarded_bytes ||
          t.merge_status == 5) &&
         (t.cow_partial_retained_bytes !=
              uk_ota_cow_merged(&t) % 4096 ||
          t.cow_partial_discarded_bytes !=
              (uk_ota_cow_merged(&t) % 4096 &&
               uk_ota_cow_merged(&t) < t.cow_size ?
               (4096 - uk_ota_cow_merged(&t) % 4096 <
                t.cow_size - uk_ota_cow_merged(&t) ?
                4096 - uk_ota_cow_merged(&t) % 4096 :
                t.cow_size - uk_ota_cow_merged(&t)) : 0))) ||
        (have_partial && t.merge_status != 2 &&
         t.merge_status != 3 && t.merge_status != 4 &&
         t.merge_status != 5 &&
         (t.cow_partial_retained_bytes ||
          t.cow_partial_discarded_bytes)))
        return 2;
    /* phase34 pending 账精确复核: 有键须三键齐全且与
     * snapshotted/merging/failed 推导全等, 无键旧状态推导 */
    if (have_pending) {
        long df, dp, db;
        uk_ota_cow_pending(&t, &df, &dp, &db);
        if (have_pending != 7 || pend_bytes != db ||
            pend_full != df || pend_partial != dp)
            return 2;
    }
    /* phase35 桥接恢复账复核: 有键须三键齐全非负, 恢复写
     * 须有拒写在先; 无键旧状态兼容归零 */
    if ((have_recovery && have_recovery != 7) ||
        t.dst_cov_rejected_writes < 0 ||
        t.dst_cov_bridge_freed_segments < 0 ||
        t.dst_cov_recovery_writes < 0 ||
        (t.dst_cov_recovery_writes > 0 &&
         t.dst_cov_rejected_writes == 0))
        return 2;
    /* phase38 prev 终账精确复核: 有键须七键齐全且与 merge
     * 账推导全等, 篡改 corrupt; 无键旧状态兼容推导;
     * 父账 cancel 键组缺失 (更旧状态形) 时 prev 孤儿键
     * 归零推导不误判 corrupt (同 phase31/32 口径) */
    if (have_prev && !have_cancel) have_prev = 0;
    if (have_prev) {
        long df, dp, db;
        uk_ota_cow_pending(&t, &df, &dp, &db);
        if (have_prev != 127 ||
            strcmp(prev_status, uk_ota_merge_name(t.merge_status)) ||
            prev_progress != t.merge_progress ||
            prev_cow_size != t.cow_size ||
            prev_merged != uk_ota_cow_merged(&t) ||
            prev_discarded != t.merge_discarded_bytes ||
            prev_pending != db ||
            prev_reconciled != uk_ota_prev_reconciled(&t))
            return 2;
        t.cow_prev_persisted = 1;
    }
    /* phase39 dst prev 精确复核: 有键须三键齐全且与恢复账
     * 当前三计数全等, 篡改 corrupt; 无键旧状态兼容推导;
     * 父账恢复键组缺失时孤儿键归零推导不误判 corrupt */
    if (have_dstprev && !have_recovery) have_dstprev = 0;
    if (have_dstprev) {
        if (have_dstprev != 7 ||
            dstprev_rej != t.dst_cov_rejected_writes ||
            dstprev_bridge != t.dst_cov_bridge_freed_segments ||
            dstprev_rec != t.dst_cov_recovery_writes)
            return 2;
        t.dst_cov_prev_persisted = 1;
    }
    /* phase41 prev 快照精确复核: 有键须十二键齐全且自洽
     * (merged= cow_size*progress/100, reconciled 与三面
     * 对账全等), 篡改/缺键 corrupt; 无键旧状态推导兼容;
     * 父账 cow_prev 键组缺失时孤儿键推导不误判 corrupt */
    if (have_snap && !have_prev) have_snap = 0;
    if (have_snap) {
        int i, snap_st = -1, want_recon;
        for (i = 0; i <= 5; i++)
            if (!strcmp(snap_status, uk_ota_merge_name(i)))
                snap_st = i;
        want_recon = snap_st == 0 ?
            (snap_merged == 0 && snap_discarded == 0 &&
             snap_pending == 0) :
            (snap_merged + snap_discarded + snap_pending ==
             snap_cow_size);
        if (have_snap != 4095 || snap_st < 0 ||
            (snap_valid != 0 && snap_valid != 1) ||
            (snap_consumed != 0 && snap_consumed != 1) ||
            snap_progress < 0 || snap_progress > 100 ||
            snap_cow_size < 0 || snap_cow_size > (1L << 40) ||
            snap_merged != snap_cow_size * snap_progress / 100 ||
            snap_discarded < 0 || snap_pending < 0 ||
            snap_reconciled != want_recon ||
            snap_dst_rej < 0 || snap_dst_bridge < 0 ||
            snap_dst_rec < 0 ||
            (snap_dst_rec > 0 && snap_dst_rej == 0) ||
            (!snap_valid && (snap_consumed || snap_st ||
             snap_progress || snap_cow_size || snap_merged ||
             snap_discarded || snap_pending || snap_dst_rej ||
             snap_dst_bridge || snap_dst_rec ||
             snap_reconciled != 1))) /* phase42 */
            return 2;
        t.prev_snap_valid = snap_valid;
        t.prev_snap_consumed = snap_consumed;
        t.prev_snap_status = snap_st;
        t.prev_snap_progress = snap_progress;
        t.prev_snap_cow_size = snap_cow_size;
        t.prev_snap_merged = snap_merged;
        t.prev_snap_discarded = snap_discarded;
        t.prev_snap_pending = snap_pending;
        t.prev_snap_reconciled = snap_reconciled;
        t.prev_snap_dst_rej = snap_dst_rej;
        t.prev_snap_dst_bridge = snap_dst_bridge;
        t.prev_snap_dst_rec = snap_dst_rec;
        t.prev_snap_persisted = 1; /* phase42 valid=0 亦显式 */
    }
    if (!have_blocks && t.merge_status == 5)
        uk_ota_cancel_blocks(&t);
    else if (!have_partial && t.merge_status == 5) {
        uk_ota_state tmp = t; uk_ota_cancel_blocks(&tmp);
        t.cow_partial_retained_bytes = tmp.cow_partial_retained_bytes;
        t.cow_partial_discarded_bytes =
            tmp.cow_partial_discarded_bytes;
    }
    if (!have_reasons && t.merge_failures) {
        t.fail_unknown = t.merge_failures;
        strcpy(t.fail_last, "unknown");
    }
    if (!have_magic || !have_merge || t.current < 0 || t.current > 1 ||
        t.active < 0 || t.active > 1 || t.target < 0 || t.target > 1 ||
        t.stage < 0 || t.stage > 4 || t.merge_progress < 0 ||
        t.merge_progress > 100 || !uk_ota_comp_ok(t.cow_compression) ||
        t.cow_size < 0 || t.cow_size > (1L << 40) ||
        t.cow_factor < 1 || t.cow_factor > 100 ||
        (!strcmp(t.cow_compression, "none") && t.cow_factor != 100) ||
        (t.payload_version &&
         (t.payload_version != 2 || t.payload_manifest_size <= 0 ||
          t.payload_sig_size <= 0)) ||
        (t.n_manifest && t.n_manifest != t.n_parts) ||
        t.merge_failures < 0 || t.merge_failures > 1000000 ||
        t.merge_retries < 0 || t.merge_retries > t.merge_failures ||
        (t.merge_status == 1 &&
         (t.merge_failures || t.merge_retries)) ||
        (t.merge_status == 4 &&
         t.merge_failures != t.merge_retries + 1) ||
        ((t.merge_status == 2 || t.merge_status == 3) &&
         t.merge_failures != t.merge_retries) ||
        (t.merge_status == 5 &&
         t.merge_failures != t.merge_retries &&
         t.merge_failures != t.merge_retries + 1) ||
        (t.merge_status == 1 && t.stage != 2) ||
        /* phase42 stage1 / phase43 stage4 (staging cancel/
         * write abort) merge none 形; stage4 无旧文件形须
         * 显式快照键组且槽面同 cancel 终态, merge none
         * 有效快照必已消费 (valid=0 零账 consumed=0) */
        (t.merge_status == 0 && t.stage != 1 && t.stage != 2 &&
         t.stage != 3 && t.stage != 4) ||
        (t.merge_status == 0 && t.stage == 4 &&
         (!have_snap || t.active != t.current ||
          t.slot[t.target].bootable)) ||
        /* phase44 无 COW stage2/3 merge none: 无旧文件形须
         * 显式快照键组, cow 账不得冒充 none, 槽面须同
         * pending-boot (active=target 可启动未成功) /
         * done (current=active=target 已成功) 终态 */ 
        (t.merge_status == 0 && (t.stage == 2 || t.stage == 3) &&
         (!have_snap || t.cow || t.cow_size ||
          (t.stage == 2 && (t.active != t.target ||
           t.current == t.target || !t.slot[t.target].bootable ||
           t.slot[t.target].successful || t.applied)) ||
          (t.stage == 3 && (t.current != t.target ||
           t.active != t.target || !t.slot[t.target].bootable ||
           !t.slot[t.target].successful || !t.applied)))) ||
        (t.merge_status == 0 && have_snap && snap_valid &&
         !snap_consumed) ||
        /* phase45 计数双键同行 (单缺 corrupt, 双缺旧兼容),
         * stage4 target 不得 successful; merge none stage4
         * target tries 须 0 (boot fail 回滚/cancel 终态) */
        (have_counts != 0 && have_counts != 3) ||
        t.aborted < 0 || t.aborted > 1000000 ||
        t.fallbacks < 0 || t.fallbacks > 1000000 ||
        (t.stage == 4 && t.slot[t.target].successful) ||
        (t.merge_status == 0 && t.stage == 4 &&
         t.slot[t.target].tries) ||
        ((t.merge_status == 2 || t.merge_status == 4) && t.stage != 3))
        return 2;
    if (s->device[0] && t.device[0] && strcmp(s->device, t.device))
        return 3;
    *s = t;
    snprintf(s->persist_path, sizeof(s->persist_path), "%s", path);
    return 0;
}
static int uk_ota_drop_persist(uk_ota_state *s) {
    int dropped = 0;
    if (s->persist_path[0]) {
        dropped = unlink(s->persist_path) == 0;
        s->persist_path[0] = 0;
    }
    return dropped;
}
static void uk_ota_slotline(uk_ota_state *s, int i) {
    printf("ota_slot slot=%s bootable=%d successful=%d tries=%d "
           "current=%d active=%d\n", uk_ota_sname(i), s->slot[i].bootable,
           s->slot[i].successful, s->slot[i].tries,
           s->current == i, s->active == i);
}
static int uk_ota_kv(char *line, const char *key, char *out, size_t cap) {
    char pat[64]; char *p; size_t n = 0;
    snprintf(pat, sizeof(pat), "%s=", key); p = line;
    for (;;) { p = strstr(p, pat); if (!p) return 0;
        if (p == line || p[-1] == ' ' || p[-1] == '\t') break; p++; }
    p += strlen(pat);
    while (p[n] && p[n] != ' ' && p[n] != '\t' && n + 1 < cap) {
        out[n] = p[n]; n++; }
    out[n] = 0; return n > 0;
}
static int uk_ota_hex64(const char *s) {
    int i; if (strlen(s) != 64) return 0;
    for (i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}
static int uk_ota_part_idx(uk_ota_state *s, const char *part) {
    int i; for (i = 0; i < s->n_parts; i++)
        if (!strcmp(s->parts[i], part)) return i;
    return -1;
}
static int uk_ota_cmd(const char *path) {
    FILE *f = fopen(path, "rb"); char *buf; long sz; char *save = NULL, *line;
    uk_ota_state s; int rc = 0;
    if (!f) { printf("ota_missing file=%s\n", path); return 4; }
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0 || sz > (1 << 20)) { fclose(f);
        printf("ota_invalid reason=size\n"); return 2; }
    buf = malloc((size_t)sz + 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); free(buf); printf("ota_invalid reason=read\n"); return 2; }
    fclose(f); buf[sz] = 0;
    memset(&s, 0, sizeof(s)); s.current = 0; s.active = 0; s.target = 1;
    strcpy(s.cow_compression, "none"); s.cow_factor = 100;
    s.merge_max_retries = -1;
    s.parcel_callback_last_status = -1; /* phase51 无事件哨兵 */
    s.parcel_callback_last_progress_permille = -1;
    s.parcel_callback_last_progress_micro = -1; /* phase54 */
    s.parcel_callback_last_error_code = -1;
    s.parcel_callback_last_error_base_code = -1; /* phase55 */
    strcpy(s.parcel_callback_last_error_flags, "none");
    s.parcel_callback_last_error_http_status = 0; /* phase56 */
    s.slot[0].bootable = 1; s.slot[0].successful = 1; s.slot[0].tries = 7;
    s.boot_tries = 7;
    printf("ota_model=ab-update-engine "
           "root_model=guest-uid0-android12-17 host_root=no\n");
    for (line = strtok_r(buf, "\n", &save); line && !rc;
         line = strtok_r(NULL, "\n", &save)) {
        char *hash = strchr(line, '#'); char cmd[32] = "";
        if (hash) *hash = 0;
        if (sscanf(line, "%31s", cmd) != 1) continue;
        if (!strcmp(cmd, "device")) {
            if (sscanf(line, "%*s %63s", s.device) != 1) rc = 2;
            else printf("ota_device name=%s\n", s.device);
        } else if (!strcmp(cmd, "current")) {
            char v[8], ts[32], spl[16];
            if (sscanf(line, "%*s %7s", v) != 1 ||
                (s.current = uk_ota_sidx(v)) < 0) { rc = 2; break; }
            s.active = s.current; s.target = 1 - s.current;
            s.slot[s.current].bootable = 1;
            s.slot[s.current].successful = 1;
            if (!s.slot[s.current].tries) s.slot[s.current].tries = 7;
            if (uk_ota_kv(line, "timestamp", ts, sizeof(ts)))
                s.cur_timestamp = atol(ts);
            if (uk_ota_kv(line, "spl", spl, sizeof(spl)))
                strcpy(s.cur_spl, spl);
            printf("ota_current slot=%s timestamp=%ld spl=%s\n",
                   v, s.cur_timestamp, s.cur_spl[0] ? s.cur_spl : "-");
        } else if (!strcmp(cmd, "slot")) {
            char v[8], kv[32]; int i;
            if (sscanf(line, "%*s %7s", v) != 1 ||
                (i = uk_ota_sidx(v)) < 0) { rc = 2; break; }
            if (uk_ota_kv(line, "bootable", kv, sizeof(kv)))
                s.slot[i].bootable = atoi(kv) != 0;
            if (uk_ota_kv(line, "successful", kv, sizeof(kv)))
                s.slot[i].successful = atoi(kv) != 0;
            if (uk_ota_kv(line, "tries", kv, sizeof(kv)))
                s.slot[i].tries = atoi(kv);
            uk_ota_slotline(&s, i);
        } else if (!strcmp(cmd, "begin")) {
            char pre[64] = "", ts[32] = "", spl[16] = "", pl[512] = "",
                 tr[16] = "", dl[8] = "", sts[32] = "", cw[8] = "",
                 mv[16] = "", cc[16] = "", csz[24] = "", cfa[16] = "",
                 pmg[16] = "", pvr[16] = "", pms[24] = "", pss[24] = "",
                 psha[80] = "", pexp[80] = "", mparts[8192] = "",
                 mext[8192] = "", sparts[8192] = "", sext[8192] = "",
                 post[512] = "", postopt[512] = "", mmr[16] = "",
                 *tok, *sv = NULL;
            long tmp_psize[UK_OTA_MAX_PART]; int tmp_nmani = 0;
            int tmp_next = 0, tmp_nsrc = 0, tmp_nsext = 0;
            char tmp_psha[UK_OTA_MAX_PART][80]; long tmp_mtotal = 0;
            long tmp_ssize[UK_OTA_MAX_PART]; long tmp_stotal = 0;
            char tmp_ssha[UK_OTA_MAX_PART][80];
            int new_delta, new_cow, new_minor; long new_src_ts = 0;
            long new_cow_size = 0, new_pms = 0;
            int new_factor = 100, new_pvr = 0, new_pss = 0, has_hdr;
            int new_maxret = -1;
            int prev_rej, prev_rec; long prev_bridge;
            char prev_cow[640]; /* phase37/39 prev 双面对账面 */
            /* phase39 拒 begin prev 双面同点捕获 (含 completed/
             * cancelled restore 后校验拒, consumed=0 不消费);
             * phase40 同点捕获 prev 快照供 summary/detail/
             * invalid 同行, stage1 二次 begin invalid 不覆盖
             * 已消费 prev 快照 */
            if (s.stage != 1) uk_ota_prev_snapshot(&s);
            uk_ota_prev_reject_faces(&s, prev_cow, sizeof(prev_cow));
            /* phase38 snapshotted/merging/merge-failed 拒 begin
             * prev 面显式登记 consumed=0 不消费 (snapshotted
             * pending-boot stage2 亦 reject 不再脚本 invalid) */
            if (s.merge_status == 1 || s.merge_status == 2) {
                printf("ota_reject reason=merge-in-progress "
                       "merge_status=%s progress=%d %s\n",
                       uk_ota_merge_name(s.merge_status),
                       s.merge_progress, prev_cow);
                s.rejected++; continue; }
            if (s.merge_status == 4) {
                char ff[256]; uk_ota_fail_fields(&s, ff, sizeof(ff));
                printf("ota_reject reason=merge-failed progress=%d "
                       "merge_failures=%d merge_retries=%d "
                       "merge_backoff_ms=%d %s %s\n", s.merge_progress,
                       s.merge_failures, s.merge_retries,
                       uk_ota_merge_backoff(&s), ff, prev_cow);
                s.rejected++; continue; }
            if (s.stage == 1 || s.stage == 2) { rc = 2; break; }
            uk_ota_kv(line, "pre_device", pre, sizeof(pre));
            uk_ota_kv(line, "timestamp", ts, sizeof(ts));
            uk_ota_kv(line, "spl", spl, sizeof(spl));
            uk_ota_kv(line, "partitions", pl, sizeof(pl));
            uk_ota_kv(line, "delta", dl, sizeof(dl));
            uk_ota_kv(line, "cow", cw, sizeof(cw));
            uk_ota_kv(line, "cow_compression", cc, sizeof(cc));
            uk_ota_kv(line, "cow_size", csz, sizeof(csz));
            uk_ota_kv(line, "cow_compression_factor", cfa, sizeof(cfa));
            uk_ota_kv(line, "payload_magic", pmg, sizeof(pmg));
            uk_ota_kv(line, "payload_version", pvr, sizeof(pvr));
            uk_ota_kv(line, "payload_manifest_size", pms, sizeof(pms));
            uk_ota_kv(line, "payload_metadata_sig_size", pss,
                      sizeof(pss));
            uk_ota_kv(line, "payload_metadata_sha256", psha,
                      sizeof(psha));
            uk_ota_kv(line, "payload_metadata_expect", pexp,
                      sizeof(pexp));
            uk_ota_kv(line, "minor_version", mv, sizeof(mv));
            uk_ota_kv(line, "source_timestamp", sts, sizeof(sts));
            uk_ota_kv(line, "manifest_parts", mparts, sizeof(mparts));
            uk_ota_kv(line, "manifest_extents", mext, sizeof(mext));
            uk_ota_kv(line, "source_parts", sparts, sizeof(sparts));
            uk_ota_kv(line, "source_extents", sext, sizeof(sext));
            uk_ota_kv(line, "postinstall", post, sizeof(post));
            uk_ota_kv(line, "postinstall_optional", postopt,
                      sizeof(postopt));
            uk_ota_kv(line, "merge_max_retries", mmr, sizeof(mmr));
            new_delta = dl[0] && atoi(dl) != 0;
            new_cow = cw[0] && atoi(cw) != 0;
            new_minor = mv[0] ? atoi(mv) : (new_delta ? 1 : 0);
            if (new_minor < 0) { rc = 2; break; }
            if (new_delta && !sts[0]) { rc = 2; break; }
            if (mmr[0] && !new_cow) {
                printf("ota_reject "
                       "reason=merge-max-retries-without-cow %s\n", prev_cow);
                s.rejected++; continue; }
            if (mmr[0]) {
                char *end; long mv2 = strtol(mmr, &end, 10);
                if (*end || mv2 < 0 || mv2 > 100) {
                    printf("ota_reject "
                           "reason=merge-max-retries-invalid "
                           "merge_max_retries=%s %s\n", mmr, prev_cow);
                    s.rejected++; continue; }
                new_maxret = (int)mv2;
            }
            if (cc[0] && !new_cow) {
                printf("ota_reject reason=cow-compression-without-cow "
                       "cow_compression=%s %s\n", cc, prev_cow);
                s.rejected++; continue; }
            if (cc[0] && !uk_ota_comp_ok(cc)) {
                printf("ota_reject reason=unknown-cow-compression "
                       "cow_compression=%s %s\n", cc, prev_cow);
                s.rejected++; continue; }
            if ((csz[0] || cfa[0]) && !new_cow) {
                printf("ota_reject reason=cow-size-without-cow %s\n", prev_cow);
                s.rejected++; continue; }
            if (csz[0]) {
                char *end; new_cow_size = strtol(csz, &end, 10);
                if (*end || new_cow_size <= 0 ||
                    new_cow_size > (1L << 40)) {
                    printf("ota_reject reason=cow-size-invalid "
                           "cow_size=%s %s\n", csz, prev_cow);
                    s.rejected++; continue; }
            }
            if (cfa[0]) {
                char *end; long fv = strtol(cfa, &end, 10);
                if (*end || fv < 1 || fv > 100) {
                    printf("ota_reject reason=cow-factor-invalid "
                           "cow_compression_factor=%s %s\n", cfa, prev_cow);
                    s.rejected++; continue; }
                new_factor = (int)fv;
                if (new_factor != 100 &&
                    (!cc[0] || !strcmp(cc, "none"))) {
                    printf("ota_reject "
                           "reason=cow-factor-without-compression "
                           "cow_compression_factor=%d %s\n", new_factor, prev_cow);
                    s.rejected++; continue; }
            }
            has_hdr = pmg[0] || pvr[0] || pms[0] || pss[0] ||
                      psha[0] || pexp[0];
            if (has_hdr && !(pmg[0] && pvr[0] && pms[0] && pss[0] &&
                             psha[0] && pexp[0])) {
                printf("ota_reject reason=payload-header-incomplete %s\n", prev_cow);
                s.rejected++; continue; }
            if (has_hdr && strcmp(pmg, "CrAU")) {
                printf("ota_reject reason=payload-magic-mismatch "
                       "payload_magic=%s %s\n", pmg, prev_cow);
                s.rejected++; continue; }
            if (has_hdr) {
                char *e1, *e2, *e3;
                long v = strtol(pvr, &e1, 10);
                new_pms = strtol(pms, &e2, 10);
                long sv2 = strtol(pss, &e3, 10);
                if (*e1 || *e2 || *e3 || new_pms <= 0 ||
                    new_pms > (64L << 20) || sv2 <= 0 ||
                    sv2 > (1L << 20) || !uk_ota_hex64(psha) ||
                    !uk_ota_hex64(pexp)) {
                    printf("ota_reject reason=payload-header-invalid %s\n", prev_cow);
                    s.rejected++; continue; }
                if (v != 2) {
                    printf("ota_reject "
                           "reason=payload-version-unsupported "
                           "payload_version=%ld %s\n", v, prev_cow);
                    s.rejected++; continue; }
                new_pvr = (int)v; new_pss = (int)sv2;
                if (strcmp(psha, pexp)) {
                    printf("ota_reject "
                           "reason=payload-metadata-hash-mismatch %s\n", prev_cow);
                    s.rejected++; continue; }
                /* phase48 begin 头与既有 parcel 载荷账同源 */
                if (s.parcel_payload_ok &&
                    s.parcel_metadata_size != new_pms + new_pss) {
                    printf("ota_reject "
                           "reason=parcel-metadata-size-mismatch %s\n",
                           prev_cow);
                    s.rejected++; continue;
                }
            }
            if (sparts[0] && !new_delta) {
                printf("ota_reject reason=source-parts-without-delta %s\n", prev_cow);
                s.rejected++; continue; }
            if (sext[0] && !sparts[0]) {
                printf("ota_reject "
                       "reason=source-extents-without-source-parts %s\n", prev_cow);
                s.rejected++; continue; }
            if (mext[0] && !mparts[0]) {
                printf("ota_reject "
                       "reason=manifest-extents-without-manifest %s\n", prev_cow);
                s.rejected++; continue; }
            if (mparts[0] && !has_hdr) {
                printf("ota_reject "
                       "reason=manifest-without-payload-header %s\n", prev_cow);
                s.rejected++; continue; }
            if ((new_minor == 0) == new_delta) {
                printf("ota_reject reason=minor-version-mismatch "
                       "minor_version=%d delta=%d %s\n",
                       new_minor, new_delta, prev_cow);
                s.rejected++; continue; }
            if (sts[0]) new_src_ts = atol(sts);
            if (uk_ota_kv(line, "tries", tr, sizeof(tr)))
                s.boot_tries = atoi(tr);
            s.allow_downgrade = strstr(line, "allow-downgrade") != NULL;
            s.new_timestamp = atol(ts);
            if (!pl[0] || !ts[0]) { rc = 2; break; }
            if (pre[0] && strcmp(pre, s.device)) {
                printf("ota_reject reason=pre-device want=%s device=%s %s\n",
                       pre, s.device, prev_cow); s.rejected++; continue; }
            if (s.new_timestamp < s.cur_timestamp && !s.allow_downgrade) {
                printf("ota_reject reason=downgrade new=%ld current=%ld %s\n",
                       s.new_timestamp, s.cur_timestamp, prev_cow);
                s.rejected++; continue; }
            if (new_delta && new_src_ts != s.cur_timestamp) {
                printf("ota_reject reason=delta-source-mismatch "
                       "source=%ld current=%ld %s\n",
                       new_src_ts, s.cur_timestamp, prev_cow);
                s.rejected++; continue; }
            s.n_parts = 0; memset(s.written, 0, sizeof(s.written));
            memset(s.post_declared, 0, sizeof(s.post_declared));
            memset(s.post_optional, 0, sizeof(s.post_optional));
            memset(s.post_done, 0, sizeof(s.post_done));
            for (tok = strtok_r(pl, ",", &sv); tok;
                 tok = strtok_r(NULL, ",", &sv)) {
                if (s.n_parts >= UK_OTA_MAX_PART || strlen(tok) >= 48) {
                    rc = 2; break; }
                strcpy(s.parts[s.n_parts++], tok);
            }
            if (rc || !s.n_parts) { rc = 2; break; }
            memset(tmp_psize, 0, sizeof(tmp_psize));
            memset(tmp_psha, 0, sizeof(tmp_psha));
            if (mparts[0]) {
                char *mtok, *msv = NULL; const char *mrej = NULL;
                for (mtok = strtok_r(mparts, ",", &msv); mtok && !mrej;
                     mtok = strtok_r(NULL, ",", &msv)) {
                    char *c1 = strchr(mtok, ':'), *c2, *end; long psz;
                    int idx;
                    if (!c1 || !(c2 = strchr(c1 + 1, ':'))) {
                        mrej = "manifest-partition-invalid"; break; }
                    *c1 = 0; *c2 = 0;
                    idx = uk_ota_part_idx(&s, mtok);
                    if (idx < 0) {
                        mrej = "manifest-partition-mismatch"; break; }
                    if (tmp_psize[idx]) {
                        mrej = "manifest-partition-duplicate"; break; }
                    psz = strtol(c1 + 1, &end, 10);
                    if (*end || psz <= 0 || psz > (1L << 40) ||
                        !uk_ota_hex64(c2 + 1)) {
                        mrej = "manifest-partition-invalid"; break; }
                    tmp_psize[idx] = psz;
                    strcpy(tmp_psha[idx], c2 + 1);
                    tmp_nmani++; tmp_mtotal += psz;
                }
                if (!mrej && tmp_nmani != s.n_parts)
                    mrej = "manifest-partition-mismatch";
                if (mrej) {
                    printf("ota_reject reason=%s manifest_partitions=%d "
                           "partitions=%d %s\n", mrej, tmp_nmani, s.n_parts, prev_cow);
                    s.rejected++; continue; }
            }
            if (mext[0]) {
                int erc = strlen(mext) >= sizeof(mext) - 1 ? 2 :
                    uk_ota_extents_check(s.parts, tmp_psize, s.n_parts,
                                         mext, &tmp_next);
                if (erc) {
                    printf("ota_reject reason=%s manifest_extents=%d "
                           "partitions=%d %s\n",
                           erc == 1 ? "manifest-extent-mismatch" :
                                      "manifest-extent-invalid",
                           tmp_next, s.n_parts, prev_cow);
                    s.rejected++; continue; }
            }
            memset(tmp_ssize, 0, sizeof(tmp_ssize));
            memset(tmp_ssha, 0, sizeof(tmp_ssha));
            if (sparts[0]) {
                char *stok, *ssv = NULL; const char *srej = NULL;
                for (stok = strtok_r(sparts, ",", &ssv); stok && !srej;
                     stok = strtok_r(NULL, ",", &ssv)) {
                    char *c1 = strchr(stok, ':'), *c2, *end; long psz;
                    int idx;
                    if (!c1 || !(c2 = strchr(c1 + 1, ':'))) {
                        srej = "source-partition-invalid"; break; }
                    *c1 = 0; *c2 = 0;
                    idx = uk_ota_part_idx(&s, stok);
                    if (idx < 0) {
                        srej = "source-partition-mismatch"; break; }
                    if (tmp_ssize[idx]) {
                        srej = "source-partition-duplicate"; break; }
                    psz = strtol(c1 + 1, &end, 10);
                    if (*end || psz <= 0 || psz > (1L << 40) ||
                        !uk_ota_hex64(c2 + 1)) {
                        srej = "source-partition-invalid"; break; }
                    tmp_ssize[idx] = psz;
                    strcpy(tmp_ssha[idx], c2 + 1);
                    tmp_nsrc++; tmp_stotal += psz;
                }
                if (!srej && tmp_nsrc != s.n_parts)
                    srej = "source-partition-mismatch";
                if (srej) {
                    printf("ota_reject reason=%s source_partitions=%d "
                           "partitions=%d %s\n", srej, tmp_nsrc, s.n_parts, prev_cow);
                    s.rejected++; continue; }
            }
            if (sext[0]) {
                int erc = strlen(sext) >= sizeof(sext) - 1 ? 2 :
                    uk_ota_extents_check(s.parts, tmp_ssize, s.n_parts,
                                         sext, &tmp_nsext);
                if (erc) {
                    printf("ota_reject reason=%s source_extents=%d "
                           "partitions=%d %s\n",
                           erc == 1 ? "source-extent-mismatch" :
                                      "source-extent-invalid",
                           tmp_nsext, s.n_parts, prev_cow);
                    s.rejected++; continue; }
            }
            for (tok = strtok_r(post, ",", &sv); tok && !rc;
                 tok = strtok_r(NULL, ",", &sv)) {
                int idx = uk_ota_part_idx(&s, tok);
                if (idx < 0) rc = 2; else s.post_declared[idx] = 1;
            }
            sv = NULL;
            for (tok = strtok_r(postopt, ",", &sv); tok && !rc;
                 tok = strtok_r(NULL, ",", &sv)) {
                int idx = uk_ota_part_idx(&s, tok);
                if (idx < 0 || !s.post_declared[idx]) rc = 2;
                else s.post_optional[idx] = 1;
            }
            if (rc) break;
            /* phase36 恢复账跨 begin 重置显式面: prev 为上一
             * OTA/restore 恢复账, 成功 begin 才重置 (拒 begin
             * 上方 continue 不触账) */
            prev_rej = s.dst_cov_rejected_writes;
            prev_bridge = s.dst_cov_bridge_freed_segments;
            prev_rec = s.dst_cov_recovery_writes;
            /* phase37 prev COW 终账同点捕获 (拒 begin 上方
             * continue 不消费 prev, 成功 begin 才重置) */
            uk_ota_prev_cow_faces(&s, prev_cow, sizeof(prev_cow));
            s.delta = new_delta; s.source_timestamp = new_src_ts;
            s.cow = new_cow; s.minor_version = new_minor;
            s.cow_size = new_cow_size; s.cow_factor = new_factor;
            s.payload_version = new_pvr;
            s.payload_manifest_size = new_pms;
            s.payload_sig_size = new_pss;
            memcpy(s.part_size, tmp_psize, sizeof(s.part_size));
            memcpy(s.part_sha, tmp_psha, sizeof(s.part_sha));
            s.n_manifest = tmp_nmani; s.manifest_total = tmp_mtotal;
            snprintf(s.extents_raw, sizeof(s.extents_raw), "%s", mext);
            s.n_extents = tmp_next;
            memcpy(s.src_size, tmp_ssize, sizeof(s.src_size));
            memcpy(s.src_part_sha, tmp_ssha, sizeof(s.src_part_sha));
            s.n_src_parts = tmp_nsrc; s.src_total = tmp_stotal;
            snprintf(s.src_extents_raw, sizeof(s.src_extents_raw),
                     "%s", sext);
            s.n_src_extents = tmp_nsext;
            s.merge_failures = 0; s.merge_retries = 0;
            s.fail_io = s.fail_corrupt = s.fail_timeout =
                s.fail_unknown = 0;
            s.fail_last[0] = 0; s.merge_waited_ms = 0;
            s.merge_max_retries = new_maxret;
            s.src_read_bytes = 0; s.src_read_extents = 0;
            s.dst_write_bytes = 0; s.dst_write_extents = 0;
            s.merge_cancelled_from = 0; s.merge_discarded_bytes = 0;
            s.paired_ops = 0; s.paired_src_bytes = 0;
            s.paired_dst_bytes = 0;
            s.cow_retained_blocks = 0; s.cow_discarded_blocks = 0;
            s.bsdiff_ops = 0; s.bsdiff_src_bytes = 0;
            s.bsdiff_dst_bytes = 0; s.bsdiff_expansion_bytes = 0;
            s.bsdiff_shrink_bytes = 0;
            s.dst_covered_bytes = 0; s.dst_overlap_bytes = 0;
            s.n_dst_cov = 0;
            s.dst_cov_overflow_segments = 0;
            s.dst_cov_overflow_bytes = 0;
            s.n_dst_cov_ovf = 0;
            s.dst_cov_overflow_unprotected_segments = 0;
            s.cow_partial_retained_bytes = 0;
            s.cow_partial_discarded_bytes = 0;
            s.dst_cov_rejected_writes = 0;
            s.dst_cov_bridge_freed_segments = 0;
            s.dst_cov_recovery_writes = 0;
            strcpy(s.cow_compression, cc[0] ? cc : "none");
            s.persist_path[0] = 0;
            s.cow_prev_persisted = 0; /* phase38 新账重置 */
            s.dst_cov_prev_persisted = 0; /* phase39 */
            /* phase40 prev 已消费; phase42 valid=0 无可消费 */
            s.prev_snap_consumed = s.prev_snap_valid ? 1 : 0;
            s.merge_status = 0; s.merge_progress = 0;
            s.target = 1 - s.current; s.stage = 1;
            s.slot[s.current].successful = 1;      /* markBootSuccessful */
            s.slot[s.target].bootable = 0;         /* setSlotAsUnbootable */
            s.slot[s.target].successful = 0; s.slot[s.target].tries = 0;
            uk_ota_gate("execute", "ota-apply");
            printf("ota_begin target=%s partitions=%d timestamp=%ld "
                   "spl=%s downgrade=%d delta=%d source_timestamp=%ld "
                   "cow=%d minor_version=%d cow_compression=%s "
                   "cow_size=%ld cow_compression_factor=%d "
                   "cow_compressed_size=%ld cow_saved=%ld "
                   "payload_version=%d payload_manifest_size=%ld "
                   "payload_metadata_sig_size=%d "
                   "manifest_partitions=%d manifest_total_size=%ld "
                   "manifest_extents=%d source_partitions=%d "
                   "source_total_size=%ld source_extents=%d "
                   "merge_max_retries=%d "
                   "dst_cov_prev_rejected_writes=%d "
                   "dst_cov_prev_bridge_freed_segments=%ld "
                   "dst_cov_prev_recovery_writes=%d "
                   "dst_cov_recovery_reset=1 "
                   "dst_cov_rejected_writes=0 "
                   "dst_cov_bridge_freed_segments=0 "
                   "dst_cov_recovery_writes=0 %s\n",
                   uk_ota_sname(s.target),
                   s.n_parts, s.new_timestamp, spl[0] ? spl : "-",
                   s.new_timestamp < s.cur_timestamp,
                   s.delta, s.source_timestamp, s.cow, s.minor_version,
                   s.cow_compression, s.cow_size, s.cow_factor,
                   uk_ota_cow_compressed(&s),
                   s.cow_size - uk_ota_cow_compressed(&s),
                   s.payload_version, s.payload_manifest_size,
                   s.payload_sig_size, s.n_manifest, s.manifest_total,
                   s.n_extents, s.n_src_parts, s.src_total,
                   s.n_src_extents, s.merge_max_retries,
                   prev_rej, prev_bridge, prev_rec, prev_cow);
            uk_ota_slotline(&s, s.current); uk_ota_slotline(&s, s.target);
        } else if (!strcmp(cmd, "source")) {
            char part[48], sha[80] = "", ssz[24] = "";
            int i, idx = -1, pidx;
            if (sscanf(line, "%*s %47s", part) != 1 ||
                !uk_ota_kv(line, "sha256", sha, sizeof(sha)) ||
                !uk_ota_hex64(sha)) { rc = 2; break; }
            uk_ota_kv(line, "size", ssz, sizeof(ssz));
            pidx = uk_ota_part_idx(&s, part);
            if (s.n_src_parts && (pidx < 0 ||
                    strcmp(sha, s.src_part_sha[pidx]) ||
                    (ssz[0] && atol(ssz) != s.src_size[pidx]))) {
                printf("ota_reject "
                       "reason=source-declaration-mismatch "
                       "partition=%s source_size=%ld\n", part,
                       pidx >= 0 ? s.src_size[pidx] : 0L);
                s.rejected++; continue; }
            for (i = 0; i < s.n_src; i++)
                if (!strcmp(s.src_parts[i], part)) idx = i;
            if (idx < 0) {
                if (s.n_src >= UK_OTA_MAX_PART) { rc = 2; break; }
                idx = s.n_src++; strcpy(s.src_parts[idx], part);
            }
            strcpy(s.src_sha[idx], sha);
            printf("ota_source partition=%s declared=1 "
                   "source_size=%ld\n", part,
                   s.n_src_parts && pidx >= 0 ? s.src_size[pidx] : 0L);
        } else if (!strcmp(cmd, "write")) {
            char part[48], sha[80] = "", exp[80] = "", op[24] = "",
                 ssha[80] = "", wsz[24] = "", ssz[24] = "",
                 sread[8192] = "", dwrite[8192] = "";
            int i, idx = -1, is_src_op, is_zero_op;
            int read_n = 0, dst_n = 0;
            long read_bytes = 0, dst_bytes = 0;
            long dst_seg_off[1024], dst_seg_len[1024];
            if (s.stage != 1 || sscanf(line, "%*s %47s", part) != 1) {
                rc = 2; break; }
            uk_ota_kv(line, "sha256", sha, sizeof(sha));
            uk_ota_kv(line, "expect", exp, sizeof(exp));
            uk_ota_kv(line, "op", op, sizeof(op));
            uk_ota_kv(line, "source_sha256", ssha, sizeof(ssha));
            uk_ota_kv(line, "size", wsz, sizeof(wsz));
            uk_ota_kv(line, "source_size", ssz, sizeof(ssz));
            uk_ota_kv(line, "source_read", sread, sizeof(sread));
            uk_ota_kv(line, "dst_write", dwrite, sizeof(dwrite));
            idx = uk_ota_part_idx(&s, part);
            if (idx < 0) {
                printf("ota_reject reason=partition-not-in-payload "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (!sha[0] || !exp[0]) { rc = 2; break; }
            if (s.delta && !op[0]) {
                printf("ota_reject reason=delta-op-required "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (!op[0]) strcpy(op, "replace");
            is_src_op = !strcmp(op, "source-copy") ||
                        !strcmp(op, "source-bsdiff");
            is_zero_op = !strcmp(op, "zero") || !strcmp(op, "discard");
            if (!is_src_op && !is_zero_op && strcmp(op, "replace")) {
                printf("ota_reject reason=unknown-op op=%s "
                       "partition=%s\n", op, part);
                s.rejected++; continue; }
            if (is_src_op && !s.delta) {
                printf("ota_reject reason=source-op-in-full-payload "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (sread[0] && !is_src_op) {
                printf("ota_reject "
                       "reason=source-read-without-source-op "
                       "partition=%s\n", part);
                s.rejected++; continue; }
            if (sread[0] && !s.n_src_extents) {
                printf("ota_reject "
                       "reason=source-read-without-source-extents "
                       "partition=%s\n", part);
                s.rejected++; continue; }
            if (sread[0]) {
                int rrc = strlen(sread) >= sizeof(sread) - 1 ? 2 :
                    uk_ota_src_read_check(s.src_extents_raw, part,
                                          s.src_size[idx], sread,
                                          &read_n, &read_bytes,
                                          NULL, NULL);
                if (rrc) {
                    printf("ota_reject reason=%s partition=%s\n",
                           rrc == 1 ?
                           "source-read-outside-extents" :
                           "source-read-extent-invalid", part);
                    s.rejected++; continue; }
            }
            if (dwrite[0] && !s.n_extents) {
                printf("ota_reject "
                       "reason=dst-write-without-manifest-extents "
                       "partition=%s\n", part);
                s.rejected++; continue; }
            if (dwrite[0]) {
                int drc = strlen(dwrite) >= sizeof(dwrite) - 1 ? 2 :
                    uk_ota_src_read_check(s.extents_raw, part,
                                          s.part_size[idx], dwrite,
                                          &dst_n, &dst_bytes,
                                          dst_seg_off, dst_seg_len);
                if (drc) {
                    printf("ota_reject reason=%s partition=%s\n",
                           drc == 1 ?
                           "dst-write-outside-extents" :
                           "dst-write-extent-invalid", part);
                    s.rejected++; continue; }
            }
            if (is_src_op && sread[0] && dwrite[0] &&
                !strcmp(op, "source-copy") &&
                read_bytes != dst_bytes) {
                printf("ota_reject "
                       "reason=src-dst-byte-mismatch "
                       "partition=%s source_read_bytes=%ld "
                       "dst_write_bytes=%ld\n", part,
                       read_bytes, dst_bytes);
                s.rejected++; continue; }
            if (is_zero_op && (!uk_ota_hex64(sha) ||
                    strspn(sha, "0") != 64 || strcmp(exp, sha))) {
                printf("ota_reject reason=zero-hash-required "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (is_src_op) {
                int sidx = -1; const char *decl_sha = NULL;
                for (i = 0; i < s.n_src; i++)
                    if (!strcmp(s.src_parts[i], part)) sidx = i;
                if (sidx >= 0) decl_sha = s.src_sha[sidx];
                else if (s.n_src_parts) decl_sha = s.src_part_sha[idx];
                if (!decl_sha) {
                    printf("ota_reject reason=source-not-declared "
                           "partition=%s\n", part);
                    s.rejected++; continue; }
                if (!ssha[0]) { rc = 2; break; }
                if (s.n_src_parts && ssz[0] &&
                    atol(ssz) != s.src_size[idx]) {
                    printf("ota_reject "
                           "reason=source-size-mismatch "
                           "partition=%s source_size=%ld\n", part,
                           s.src_size[idx]);
                    s.rejected++; continue; }
                if (strcmp(ssha, decl_sha)) {
                    s.stage = 4; s.aborted++;
                    printf("ota_abort reason=source-hash-mismatch "
                           "partition=%s target=%s active=%s\n", part,
                           uk_ota_sname(s.target),
                           uk_ota_sname(s.active));
                    uk_ota_slotline(&s, s.target); continue; }
            }
            if (s.n_manifest && !wsz[0]) {
                printf("ota_reject reason=manifest-size-required "
                       "partition=%s\n", part);
                s.rejected++; continue; }
            if (s.n_manifest) {
                char *end; long wv = strtol(wsz, &end, 10);
                if (*end || wv != s.part_size[idx]) {
                    printf("ota_reject reason=manifest-size-mismatch "
                           "partition=%s manifest_size=%ld\n",
                           part, s.part_size[idx]);
                    s.rejected++; continue; }
                if (strcmp(sha, s.part_sha[idx])) {
                    s.stage = 4; s.aborted++;
                    printf("ota_abort reason=manifest-hash-mismatch "
                           "partition=%s target=%s active=%s\n", part,
                           uk_ota_sname(s.target),
                           uk_ota_sname(s.active));
                    uk_ota_slotline(&s, s.target); continue; }
            }
            if (strcmp(sha, exp)) {
                s.stage = 4; s.aborted++;
                printf("ota_abort reason=hash-mismatch partition=%s "
                       "target=%s active=%s\n", part,
                       uk_ota_sname(s.target), uk_ota_sname(s.active));
                uk_ota_slotline(&s, s.target); continue; }
            /* phase34 unprotected 响亮拒写: 整 write 预检模拟,
             * 拒绝无副作用 (written/计数/覆盖账不变) */
            if (dwrite[0] && uk_ota_cov_write_unprotected(&s, idx,
                    dst_seg_off, dst_seg_len, dst_n)) {
                s.dst_cov_rejected_writes++;
                printf("ota_reject "
                       "reason=dst-coverage-unprotected "
                       "partition=%s dst_cov_segments=%d "
                       "dst_cov_overflow_protected_segments=%d "
                       "dst_cov_overflow_unprotected_bytes=%ld "
                       "dst_cov_recount_protected=%d "
                       "dst_covered_bytes=%ld "
                       "dst_cov_capacity_segments=%d "
                       "dst_cov_free_segments=%d "
                       "dst_cov_rejected_writes=%d\n", part,
                       s.n_dst_cov, s.n_dst_cov_ovf,
                       uk_ota_cov_unprotected_bytes(&s),
                       uk_ota_cov_unprotected_bytes(&s) == 0,
                       s.dst_covered_bytes,
                       UK_OTA_COV_MAX + UK_OTA_COV_OVF_MAX,
                       uk_ota_cov_free_segments(&s),
                       s.dst_cov_rejected_writes);
                s.rejected++; continue;
            }
            s.written[idx] = 1;
            s.src_read_bytes += read_bytes;
            s.src_read_extents += read_n;
            s.dst_write_bytes += dst_bytes;
            s.dst_write_extents += dst_n;
            if (is_src_op && sread[0] && dwrite[0]) {
                s.paired_ops++;
                s.paired_src_bytes += read_bytes;
                s.paired_dst_bytes += dst_bytes;
                if (!strcmp(op, "source-bsdiff")) {
                    s.bsdiff_ops++;
                    s.bsdiff_src_bytes += read_bytes;
                    s.bsdiff_dst_bytes += dst_bytes;
                    if (dst_bytes > read_bytes)
                        s.bsdiff_expansion_bytes +=
                            dst_bytes - read_bytes;
                    else
                        s.bsdiff_shrink_bytes +=
                            read_bytes - dst_bytes;
                }
            }
            if (dwrite[0]) {
                int k, seg_before =
                    uk_ota_cov_represented_segments(&s), seg_after;
                for (k = 0; k < dst_n; k++) {
                    long ov = uk_ota_dst_cov_add(&s, idx,
                        dst_seg_off[k], dst_seg_len[k]);
                    s.dst_overlap_bytes += ov;
                    s.dst_covered_bytes += dst_seg_len[k] - ov;
                }
                /* phase35 桥接恢复账: 桥接合并释放段位累计;
                 * 拒写后释放段位或占用空位新增段的写记恢复写 */
                seg_after = uk_ota_cov_represented_segments(&s);
                if (seg_after < seg_before)
                    s.dst_cov_bridge_freed_segments +=
                        seg_before - seg_after;
                if (s.dst_cov_rejected_writes > 0 &&
                    (seg_after < seg_before ||
                     (seg_after > seg_before &&
                      seg_before < UK_OTA_COV_MAX +
                          UK_OTA_COV_OVF_MAX)))
                    s.dst_cov_recovery_writes++;
            }
            printf("ota_write partition=%s slot=%s verified=1 op=%s "
                   "manifest_size=%ld source_read_extents=%d "
                   "source_read_bytes=%ld dst_write_extents=%d "
                   "dst_write_bytes=%ld paired=%d "
                   "dst_covered_bytes=%ld dst_gap_bytes=%ld "
                   "dst_coverage_permille=%ld "
                   "dst_overlap_bytes=%ld\n", part,
                   uk_ota_sname(s.target), op,
                   s.n_manifest ? s.part_size[idx] : 0L,
                   read_n, read_bytes, dst_n, dst_bytes,
                   is_src_op && sread[0] && dwrite[0],
                   s.dst_covered_bytes, uk_ota_dst_gap_bytes(&s),
                   uk_ota_dst_coverage_permille(&s),
                   s.dst_overlap_bytes);
        } else if (!strcmp(cmd, "postinstall")) {
            char part[48], res[16]; int idx;
            if (s.stage != 1 ||
                sscanf(line, "%*s %47s %15s", part, res) != 2 ||
                (strcmp(res, "ok") && strcmp(res, "fail"))) {
                rc = 2; break; }
            idx = uk_ota_part_idx(&s, part);
            if (idx < 0 || !s.post_declared[idx]) {
                printf("ota_reject reason=postinstall-not-declared "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (!s.written[idx]) {
                printf("ota_reject reason=postinstall-not-written "
                       "partition=%s\n", part); s.rejected++; continue; }
            if (s.post_done[idx]) {
                printf("ota_reject reason=postinstall-duplicate "
                       "partition=%s\n", part); s.rejected++; continue; }
            s.post_done[idx] = 1;
            uk_ota_gate("execute", "ota-postinstall");
            if (!strcmp(res, "ok")) {
                s.post_ok++;
                printf("ota_postinstall partition=%s result=ok "
                       "optional=%d\n", part, s.post_optional[idx]);
            } else if (s.post_optional[idx]) {
                s.post_opt_fail++;
                printf("ota_postinstall partition=%s result=fail "
                       "optional=1\n", part);
            } else {
                s.stage = 4; s.aborted++;
                s.slot[s.target].bootable = 0;
                printf("ota_abort reason=postinstall-failed "
                       "partition=%s target=%s active=%s\n", part,
                       uk_ota_sname(s.target), uk_ota_sname(s.active));
                uk_ota_slotline(&s, s.target);
            }
        } else if (!strcmp(cmd, "finish")) {
            int i, missing = 0;
            if (s.stage != 1) { rc = 2; break; }
            for (i = 0; i < s.n_parts; i++) if (!s.written[i]) missing++;
            if (missing) {
                printf("ota_reject reason=incomplete missing=%d\n", missing);
                s.rejected++; continue; }
            missing = 0;
            for (i = 0; i < s.n_parts; i++)
                if (s.post_declared[i] && !s.post_done[i]) missing++;
            if (missing) {
                printf("ota_reject reason=incomplete-postinstall "
                       "missing=%d\n", missing);
                s.rejected++; continue; }
            s.slot[s.target].bootable = 1;
            s.slot[s.target].successful = 0;
            s.slot[s.target].tries = s.boot_tries;
            s.active = s.target; s.stage = 2;    /* setActiveBootSlot */
            uk_ota_gate("write", "ota-set-active");
            printf("ota_activate slot=%s tries=%d\n",
                   uk_ota_sname(s.active), s.slot[s.active].tries);
            if (s.cow) {
                long pf, pp, pb;
                s.merge_status = 1; s.merge_progress = 0;
                uk_ota_gate("write", "ota-snapshot-create");
                uk_ota_cow_pending(&s, &pf, &pp, &pb);
                printf("ota_snapshot status=snapshotted partitions=%d "
                       "cow_compression=%s cow_size=%ld "
                       "cow_compressed_size=%ld cow_saved=%ld "
                       "cow_full_retained_blocks=0 "
                       "cow_partial_retained_bytes=0 "
                       "cow_partial_discarded_bytes=0 "
                       "cow_pending_bytes=%ld "
                       "cow_pending_full_blocks=%ld "
                       "cow_pending_partial_bytes=%ld\n",
                       s.n_parts, s.cow_compression, s.cow_size,
                       uk_ota_cow_compressed(&s),
                       s.cow_size - uk_ota_cow_compressed(&s),
                       pb, pf, pp);
            }
            uk_ota_slotline(&s, s.active);
        } else if (!strcmp(cmd, "boot")) {
            char v[16];
            if (s.stage != 2 || sscanf(line, "%*s %15s", v) != 1) {
                rc = 2; break; }
            if (!strcmp(v, "success")) {
                s.slot[s.active].successful = 1; s.current = s.active;
                s.cur_timestamp = s.new_timestamp; s.stage = 3; s.applied++;
                printf("ota_boot_success slot=%s marked_successful=1\n",
                       uk_ota_sname(s.active));
                if (s.merge_status == 1) {
                    s.merge_status = 2;
                    uk_ota_gate("execute", "ota-merge");
                    printf("ota_merge status=merging progress=0 "
                           "cow_merged_bytes=0 "
                           "cow_remaining_bytes=%ld\n", s.cow_size);
                }
            } else if (!strcmp(v, "fail")) {
                if (s.slot[s.active].tries > 0) s.slot[s.active].tries--;
                printf("ota_boot_fail slot=%s tries_left=%d\n",
                       uk_ota_sname(s.active), s.slot[s.active].tries);
                if (s.slot[s.active].tries <= 0) {
                    s.slot[s.active].bootable = 0;
                    s.active = s.current; s.stage = 4; s.fallbacks++;
                    printf("ota_fallback slot=%s reason=tries-exhausted\n",
                           uk_ota_sname(s.active));
                    if (s.merge_status == 1) {
                        long pf, pp, pb; char cf[512];
                        uk_ota_cow_pending(&s, &pf, &pp, &pb);
                        s.merge_status = 5;
                        s.merge_cancelled_from = 1;
                        s.merge_discarded_bytes = s.cow_size;
                        uk_ota_cancel_blocks(&s);
                        uk_ota_cancel_faces(&s, pf, pp, pb, cf,
                                            sizeof(cf));
                        uk_ota_gate("delete", "ota-snapshot-cancel");
                        printf("ota_snapshot status=cancelled "
                               "state_deleted=%d "
                               "merge_cancelled_from=snapshotted "
                               "cow_total_blocks=%ld "
                               "cow_retained_blocks=%ld "
                               "cow_discarded_blocks=%ld %s\n",
                               uk_ota_drop_persist(&s),
                               uk_ota_cow_total_blocks(&s),
                               s.cow_retained_blocks,
                               s.cow_discarded_blocks, cf);
                        uk_ota_detail_line(&s);
                    }
                }
            } else rc = 2;
            if (!rc) uk_ota_slotline(&s, s.active);
        } else if (!strcmp(cmd, "merge")) {
            char v[16]; int pct;
            if (sscanf(line, "%*s %15s", v) != 1) { rc = 2; break; }
            if (!strcmp(v, "cancel")) {
                char ff[256], cf[512]; int dropped;
                int from = s.merge_status;
                long pf, pp, pb;
                uk_ota_cow_pending(&s, &pf, &pp, &pb);
                if (from != 1 && from != 2 && from != 4) {
                    printf("ota_reject reason=merge-not-active "
                           "merge_status=%s\n",
                           uk_ota_merge_name(s.merge_status));
                    s.rejected++; continue; }
                s.merge_cancelled_from = from;
                s.merge_discarded_bytes =
                    s.cow_size - uk_ota_cow_merged(&s);
                uk_ota_cancel_blocks(&s);
                s.merge_status = 5;
                if (from == 1) { /* pending-boot 取消: 槽回退旧槽 */
                    s.slot[s.target].bootable = 0;
                    s.active = s.current; s.stage = 4; s.aborted++;
                }
                uk_ota_gate("delete", "ota-snapshot-cancel");
                dropped = uk_ota_drop_persist(&s);
                uk_ota_fail_fields(&s, ff, sizeof(ff));
                uk_ota_cancel_faces(&s, pf, pp, pb, cf, sizeof(cf));
                printf("ota_merge status=cancelled progress=%d "
                       "cow_deleted=1 state_deleted=%d "
                       "merge_failures=%d merge_retries=%d "
                       "merge_backoff_ms=%d %s "
                       "merge_cancelled_from=%s "
                       "cow_merged_bytes=%ld "
                       "cow_discarded_bytes=%ld current=%s "
                       "active=%s cow_total_blocks=%ld "
                       "cow_retained_blocks=%ld "
                       "cow_discarded_blocks=%ld %s\n",
                       s.merge_progress, dropped, s.merge_failures,
                       s.merge_retries, uk_ota_merge_backoff(&s), ff,
                       uk_ota_merge_name(from),
                       uk_ota_cow_merged(&s),
                       s.merge_discarded_bytes,
                       uk_ota_sname(s.current),
                       uk_ota_sname(s.active),
                       uk_ota_cow_total_blocks(&s),
                       s.cow_retained_blocks,
                       s.cow_discarded_blocks, cf);
                uk_ota_detail_line(&s);
            } else if (!strcmp(v, "fail")) {
                char rsn[16] = "unknown", ff[256]; int ri;
                if (s.merge_status != 2) {
                    printf("ota_reject reason=merge-not-active "
                           "merge_status=%s\n",
                           uk_ota_merge_name(s.merge_status));
                    s.rejected++; continue; }
                uk_ota_kv(line, "reason", rsn, sizeof(rsn));
                ri = uk_ota_fail_reason(rsn);
                if (ri < 0) {
                    printf("ota_reject "
                           "reason=merge-fail-reason-invalid "
                           "merge_reason=%s\n", rsn);
                    s.rejected++; continue; }
                s.merge_status = 4; s.merge_failures++;
                if (ri == 0) s.fail_io++;
                else if (ri == 1) s.fail_corrupt++;
                else if (ri == 2) s.fail_timeout++;
                else s.fail_unknown++;
                snprintf(s.fail_last, sizeof(s.fail_last), "%s", rsn);
                uk_ota_fail_fields(&s, ff, sizeof(ff));
                { char cf[320]; uk_ota_cow_faces(&s, cf, sizeof(cf));
                printf("ota_merge status=merge-failed progress=%d "
                       "cow_merged_bytes=%ld cow_remaining_bytes=%ld "
                       "%s merge_failures=%d merge_retries=%d "
                       "merge_backoff_ms=%d %s\n",
                       s.merge_progress, uk_ota_cow_merged(&s),
                       s.cow_size - uk_ota_cow_merged(&s), cf,
                       s.merge_failures, s.merge_retries,
                       uk_ota_merge_backoff(&s), ff); }
            } else if (!strcmp(v, "retry")) {
                char wms[24] = "", ff[256]; long waited;
                if (s.merge_status != 4) {
                    printf("ota_reject reason=merge-not-active "
                           "merge_status=%s\n",
                           uk_ota_merge_name(s.merge_status));
                    s.rejected++; continue; }
                if (s.fail_corrupt >= 3) {
                    printf("ota_reject "
                           "reason=merge-corrupt-retry-limit "
                           "merge_fail_corrupt=%d merge_failures=%d "
                           "merge_retries=%d\n", s.fail_corrupt,
                           s.merge_failures, s.merge_retries);
                    s.rejected++; continue; }
                if (s.merge_max_retries >= 0 &&
                    s.merge_retries >= s.merge_max_retries) {
                    printf("ota_reject "
                           "reason=merge-retry-limit-exceeded "
                           "merge_max_retries=%d merge_failures=%d "
                           "merge_retries=%d\n", s.merge_max_retries,
                           s.merge_failures, s.merge_retries);
                    s.rejected++; continue; }
                uk_ota_kv(line, "waited_ms", wms, sizeof(wms));
                waited = wms[0] ? atol(wms) :
                         uk_ota_merge_backoff(&s);
                if (waited < uk_ota_merge_backoff(&s)) {
                    printf("ota_reject "
                           "reason=merge-retry-backoff-not-waited "
                           "waited_ms=%ld merge_backoff_ms=%d "
                           "merge_failures=%d merge_retries=%d\n",
                           waited, uk_ota_merge_backoff(&s),
                           s.merge_failures, s.merge_retries);
                    s.rejected++; continue; }
                s.merge_status = 2; s.merge_retries++;
                s.merge_waited_ms += waited;
                uk_ota_gate("execute", "ota-merge");
                uk_ota_fail_fields(&s, ff, sizeof(ff));
                { char cf[320]; uk_ota_cow_faces(&s, cf, sizeof(cf));
                printf("ota_merge status=merging progress=%d "
                       "resumed_from_progress=%d cow_merged_bytes=%ld "
                       "cow_remaining_bytes=%ld %s merge_failures=%d "
                       "merge_retries=%d merge_backoff_ms=%d %s\n",
                       s.merge_progress,
                       s.merge_progress, uk_ota_cow_merged(&s),
                       s.cow_size - uk_ota_cow_merged(&s), cf,
                       s.merge_failures, s.merge_retries,
                       uk_ota_merge_backoff(&s), ff); }
            } else {
                char *end; long pv = strtol(v, &end, 10);
                if (*end || pv < 0 || pv > 100) { rc = 2; break; }
                pct = (int)pv;
                if (s.merge_status != 2) {
                    printf("ota_reject reason=merge-not-active "
                           "merge_status=%s\n",
                           uk_ota_merge_name(s.merge_status));
                    s.rejected++; continue; }
                if (pct < s.merge_progress) {
                    printf("ota_reject reason=merge-progress-regress "
                           "progress=%d want=%d\n",
                           s.merge_progress, pct);
                    s.rejected++; continue; }
                s.merge_progress = pct;
                if (pct == 100) {
                    int dropped; char ff[256], cf[320];
                    uk_ota_fail_fields(&s, ff, sizeof(ff));
                    s.merge_status = 3;
                    uk_ota_cow_faces(&s, cf, sizeof(cf));
                    uk_ota_gate("delete", "ota-cow-delete");
                    dropped = uk_ota_drop_persist(&s);
                    printf("ota_merge status=merge-completed "
                           "progress=100 cow_deleted=1 "
                           "cow_compression=%s state_deleted=%d "
                           "cow_size=%ld cow_compressed_size=%ld "
                           "cow_merged_bytes=%ld "
                           "cow_remaining_bytes=0 %s "
                           "merge_failures=%d "
                           "merge_retries=%d merge_backoff_ms=%d %s\n",
                           s.cow_compression, dropped, s.cow_size,
                           uk_ota_cow_compressed(&s),
                           uk_ota_cow_merged(&s), cf,
                           s.merge_failures,
                           s.merge_retries,
                           uk_ota_merge_backoff(&s), ff);
                } else {
                    long lf, lr, ld, pf, pp, pb;
                    uk_ota_cow_partial_live(&s, &lf, &lr, &ld);
                    uk_ota_cow_pending(&s, &pf, &pp, &pb);
                    printf("ota_merge status=merging progress=%d "
                           "cow_merged_bytes=%ld "
                           "cow_remaining_bytes=%ld "
                           "cow_full_retained_blocks=%ld "
                           "cow_partial_retained_bytes=%ld "
                           "cow_partial_discarded_bytes=%ld "
                           "cow_pending_bytes=%ld "
                           "cow_pending_full_blocks=%ld "
                           "cow_pending_partial_bytes=%ld\n",
                           pct, uk_ota_cow_merged(&s),
                           s.cow_size - uk_ota_cow_merged(&s),
                           lf, lr, ld, pb, pf, pp);
                }
            }
        } else if (!strcmp(cmd, "persist")) {
            char path[256];
            if (sscanf(line, "%*s %255s", path) != 1) { rc = 2; break; }
            /* phase42 成功 begin 后 stage1 / phase43 staging
             * cancel/write abort 后 stage4 / phase44 无 COW
             * stage2 pending-boot/stage3 done, merge none
             * persist 写 consumed/valid=0 快照; 初始仍拒 */
            if (s.merge_status == 0 && s.stage != 1 &&
                s.stage != 2 && s.stage != 3 && s.stage != 4) {
                printf("ota_reject reason=snapshot-state-none\n");
                s.rejected++; continue; }
            uk_ota_gate("write", "ota-snapshot-persist");
            if (uk_ota_persist(&s, path)) { rc = 2; break; }
            /* phase41 persist 内已捕获快照并标 persisted */
            { char ff[256], pc[320], pd[192];
            uk_ota_fail_fields(&s, ff, sizeof(ff));
            uk_ota_prev_cow_core(&s, pc, sizeof(pc));
            uk_ota_prev_dstcov_faces(&s, pd, sizeof(pd));
            printf("ota_persist path=%s merge_status=%s "
                   "merge_progress=%d cow_compression=%s "
                   "manifest_extents=%d merge_failures=%d "
                   "merge_retries=%d merge_backoff_ms=%d %s "
                   "source_partitions=%d source_extents=%d %s %s "
                   "cow_prev_persisted=1 "
                   "dst_cov_prev_persisted=1 "
                   "prev_snapshot_persisted=1 "
                   "prev_snapshot_valid=%d "
                   "prev_snapshot_consumed=%d\n", path,
                   uk_ota_merge_name(s.merge_status), s.merge_progress,
                   s.cow_compression, s.n_extents, s.merge_failures,
                   s.merge_retries, uk_ota_merge_backoff(&s), ff,
                   s.n_src_parts, s.n_src_extents, pc, pd,
                   s.prev_snap_valid, s.prev_snap_consumed); }
        } else if (!strcmp(cmd, "restore")) {
            char path[256]; int rr;
            if (sscanf(line, "%*s %255s", path) != 1) { rc = 2; break; }
            if (s.stage == 1 || s.merge_status == 1 ||
                s.merge_status == 2 || s.merge_status == 4) {
                printf("ota_reject reason=restore-while-active "
                       "merge_status=%s\n",
                       uk_ota_merge_name(s.merge_status));
                s.rejected++; continue; }
            rr = uk_ota_restore(&s, path);
            if (rr) {
                printf("ota_reject reason=snapshot-state-%s path=%s\n",
                       rr == 1 ? "missing" : rr == 3 ?
                       "device-mismatch" : "corrupt", path);
                s.rejected++; continue; }
            uk_ota_gate("read", "ota-snapshot-restore");
            /* phase41 有 persist 快照不重捕获, 无键旧文件
             * 才以 restore 账推导捕获 (phase40 口径) */
            if (!s.prev_snap_valid && !s.prev_snap_persisted)
                uk_ota_prev_snapshot(&s); /* phase42 */
            { char ff[256], cf[320], pc[320], pd[192];
            uk_ota_fail_fields(&s, ff, sizeof(ff));
            uk_ota_cow_faces(&s, cf, sizeof(cf));
            uk_ota_prev_cow_core(&s, pc, sizeof(pc));
            uk_ota_prev_dstcov_faces(&s, pd, sizeof(pd));
            printf("ota_restore path=%s merge_status=%s "
                   "merge_progress=%d cow_compression=%s current=%s "
                   "active=%s cow_size=%ld cow_compression_factor=%d "
                   "cow_compressed_size=%ld payload_version=%d "
                   "manifest_partitions=%d manifest_total_size=%ld "
                   "cow_merged_bytes=%ld cow_remaining_bytes=%ld "
                   "manifest_extents=%d merge_failures=%d "
                   "merge_retries=%d merge_backoff_ms=%d %s "
                   "source_partitions=%d source_total_size=%ld "
                   "source_extents=%d source_read_bytes=%ld "
                   "source_read_extents=%d dst_write_bytes=%ld "
                   "dst_write_extents=%d merge_cancelled_from=%s "
                   "cow_discarded_bytes=%ld paired_ops=%d "
                   "paired_src_bytes=%ld paired_dst_bytes=%ld "
                   "cow_total_blocks=%ld cow_retained_blocks=%ld "
                   "cow_discarded_blocks=%ld %s "
                   "cow_discarded_reconciled=%d "
                   "dst_cov_rejected_writes=%d "
                   "dst_cov_bridge_freed_segments=%ld "
                   "dst_cov_recovery_writes=%d "
                   "dst_cov_recovery_restored=1 %s %s "
                   "cow_prev_source=%s "
                   "dst_cov_prev_source=%s "
                   "prev_snapshot_source=%s\n",
                   path,
                   uk_ota_merge_name(s.merge_status), s.merge_progress,
                   s.cow_compression, uk_ota_sname(s.current),
                   uk_ota_sname(s.active), s.cow_size, s.cow_factor,
                   uk_ota_cow_compressed(&s), s.payload_version,
                   s.n_manifest, s.manifest_total,
                   uk_ota_cow_merged(&s),
                   s.cow_size - uk_ota_cow_merged(&s), s.n_extents,
                   s.merge_failures, s.merge_retries,
                   uk_ota_merge_backoff(&s), ff, s.n_src_parts,
                   s.src_total, s.n_src_extents, s.src_read_bytes,
                   s.src_read_extents, s.dst_write_bytes,
                   s.dst_write_extents,
                   uk_ota_merge_name(s.merge_cancelled_from),
                   s.merge_discarded_bytes, s.paired_ops,
                   s.paired_src_bytes, s.paired_dst_bytes,
                   uk_ota_cow_total_blocks(&s),
                   s.cow_retained_blocks,
                   s.cow_discarded_blocks, cf,
                   s.merge_cancelled_from &&
                   s.merge_discarded_bytes ==
                       s.cow_size - uk_ota_cow_merged(&s),
                   s.dst_cov_rejected_writes,
                   s.dst_cov_bridge_freed_segments,
                   s.dst_cov_recovery_writes, pc, pd,
                   s.cow_prev_persisted ? "persisted" : "derived",
                   s.dst_cov_prev_persisted ? "persisted" :
                                              "derived",
                   s.prev_snap_persisted ? "persisted" :
                                           "derived");
            uk_ota_detail_line(&s); }
        } else if (!strcmp(cmd, "parcel")) {
            /* phase47 AIDL parcel 对账: token/事务码/大小/
             * oneway 半量/flat 对象偏移与类型逐项校验,
             * 拒绝计 parcel_rejected 与总 rejected, 接受
             * 入账本 (bytes/objects/fds/last_code) */
            char code[32] = "", token[96] = "", dsz[24] = "";
            char offs[4096] = "", types[4096] = "", ow[8] = "";
            char purl[512] = "", poff[24] = "", psz[24] = "";
            char phdr[2048] = ""; /* phase48 载荷字段组 */
            char pfile[1024] = ""; /* phase49 真字节文件 */
            char cbtok[96] = "", cbid[80] = ""; /* phase50 回调 */
            char cbpid[24] = "", cbuid[24] = "";
            long cb_pid = -1, cb_uid = -1;
            int has_callback = 0, nbinder = 0;
            char evstatus[24] = "", evprog[24] = ""; /* phase51 */
            char everr[24] = "";
            char evsname[64] = "", evename[48] = ""; /* phase61 标志串临时面扩容 */
            long ev_status = -1, ev_progress = -1, ev_error = -1;
            char cbreplace[8] = ""; /* phase53 显式替换面 */
            char evfloat[24] = ""; /* phase54 float 面 */
            char evflags[64] = ""; /* phase55 error 标志面 */
            char evhttp[24] = ""; /* phase56 error http 面 */
            char evkind[24] = ""; /* phase61 error 分类面 */
            char evresult[16] = ""; /* phase63 结果面 */
            long ev_micro = -1;
            int cb_replace = 0, cb_replacing = 0;
            int has_event_fields = 0;
            char hdr_file_hash[65] = "", hdr_meta_hash[65] = "";
            long data_size = -1; int oneway = 0, nobj = 0, nfds = 0;
            long pay_off = -1, pay_size = -1;
            long hdr_file_size = -1, hdr_meta_size = -1;
            int has_payload = 0;
            const char *rej = NULL;
            uk_ota_kv(line, "code", code, sizeof(code));
            uk_ota_kv(line, "token", token, sizeof(token));
            if (uk_ota_kv(line, "data_size", dsz, sizeof(dsz))) {
                char *end; data_size = strtol(dsz, &end, 10);
                if (*end) data_size = -1;
            }
            if (uk_ota_kv(line, "oneway", ow, sizeof(ow)))
                oneway = atoi(ow) != 0;
            uk_ota_kv(line, "offsets", offs, sizeof(offs));
            uk_ota_kv(line, "types", types, sizeof(types));
            uk_ota_kv(line, "payload_url", purl, sizeof(purl));
            uk_ota_kv(line, "payload_offset", poff, sizeof(poff));
            uk_ota_kv(line, "payload_size", psz, sizeof(psz));
            uk_ota_kv(line, "headers", phdr, sizeof(phdr));
            uk_ota_kv(line, "payload_file", pfile, sizeof(pfile));
            uk_ota_kv(line, "callback_token", cbtok, sizeof(cbtok));
            uk_ota_kv(line, "callback_id", cbid, sizeof(cbid));
            uk_ota_kv(line, "callback_pid", cbpid, sizeof(cbpid));
            uk_ota_kv(line, "callback_uid", cbuid, sizeof(cbuid));
            has_callback = cbtok[0] || cbid[0] || cbpid[0] ||
                           cbuid[0]; /* phase50 */
            uk_ota_kv(line, "callback_replace", cbreplace,
                      sizeof(cbreplace)); /* phase53 */
            uk_ota_kv(line, "status", evstatus, sizeof(evstatus));
            uk_ota_kv(line, "progress_permille", evprog,
                      sizeof(evprog)); /* phase51 事件字段组 */
            uk_ota_kv(line, "error_code", everr, sizeof(everr));
            uk_ota_kv(line, "status_name", evsname,
                      sizeof(evsname)); /* phase52 具名字段 */
            uk_ota_kv(line, "error_name", evename,
                      sizeof(evename));
            uk_ota_kv(line, "progress_float", evfloat,
                      sizeof(evfloat)); /* phase54 */
            uk_ota_kv(line, "error_flags", evflags,
                      sizeof(evflags)); /* phase55 */
            uk_ota_kv(line, "error_http_status", evhttp,
                      sizeof(evhttp)); /* phase56 */
            uk_ota_kv(line, "error_kind", evkind,
                      sizeof(evkind)); /* phase61 */
            uk_ota_kv(line, "complete_result", evresult,
                      sizeof(evresult)); /* phase63 */
            has_event_fields = evstatus[0] || evprog[0] ||
                               everr[0] || evsname[0] ||
                               evename[0] || evfloat[0] ||
                               evflags[0] || evhttp[0] || evkind[0] ||
                               evresult[0]; /* phase63 */
            has_payload = purl[0] || poff[0] || psz[0] || phdr[0] ||
                          pfile[0]; /* phase49 */
            /* phase51 事件码 token 方向相反 */
            if (uk_ota_parcel_callback_event_code(code) &&
                strcmp(token, "android.os.IUpdateEngineCallback"))
                rej = "parcel-callback-token-mismatch";
            else if (!uk_ota_parcel_callback_event_code(code) &&
                     strcmp(token, "android.os.IUpdateEngine"))
                rej = "parcel-token-mismatch";
            else if (!uk_ota_parcel_code_known(code))
                rej = "parcel-unknown-code";
            else if (data_size < 0 || data_size > 1040384L)
                rej = "parcel-too-large";
            else if (oneway && data_size > 1040384L / 2)
                rej = "parcel-oneway-too-large";
            else {
                /* offsets/types 逐项对账 (flat 对象 16B) */
                char obuf[4096], tbuf[4096], *otok, *ttok;
                char *osv = NULL, *tsv = NULL; long prev_end = 0;
                snprintf(obuf, sizeof(obuf), "%s", offs);
                snprintf(tbuf, sizeof(tbuf), "%s", types);
                otok = offs[0] ? strtok_r(obuf, ",", &osv) : NULL;
                ttok = types[0] ? strtok_r(tbuf, ",", &tsv) : NULL;
                while (!rej && (otok || ttok)) {
                    char *end; long off;
                    if (!otok || !ttok) {
                        rej = "parcel-object-count-mismatch"; break;
                    }
                    off = strtol(otok, &end, 10);
                    if (*end || off < 0)
                        rej = "parcel-offset-out-of-bounds";
                    else if (off % 4)
                        rej = "parcel-offset-unaligned";
                    else if (off < prev_end)
                        rej = "parcel-offset-overlap";
                    else if (off + 16 > data_size)
                        rej = "parcel-offset-out-of-bounds";
                    else if (strcmp(ttok, "binder") &&
                             strcmp(ttok, "weak_binder") &&
                             strcmp(ttok, "handle") &&
                             strcmp(ttok, "weak_handle") &&
                             strcmp(ttok, "fd") &&
                             strcmp(ttok, "fda") &&
                             strcmp(ttok, "ptr"))
                        rej = "parcel-unknown-flat-type";
                    else {
                        prev_end = off + 16; nobj++;
                        if (!strcmp(ttok, "fd") ||
                            !strcmp(ttok, "fda")) nfds++;
                        if (!strcmp(ttok, "binder") ||
                            !strcmp(ttok, "weak_binder"))
                            nbinder++; /* phase50 */
                    }
                    otok = strtok_r(NULL, ",", &osv);
                    ttok = strtok_r(NULL, ",", &tsv);
                }
                if (!rej && nfds > 1024)
                    rej = "parcel-too-many-fds";
                /* phase48 载荷字段组逐字段对账 */
                if (!rej && has_payload) {
                    char *e1, *e2;
                    if (!uk_ota_parcel_payload_code(code))
                        rej = "parcel-payload-fields-unexpected";
                    else if (!purl[0] || !poff[0] || !psz[0] ||
                             !phdr[0])
                        rej = "parcel-payload-incomplete";
                    else if (strncmp(purl, "file://", 7) &&
                             strncmp(purl, "https://", 8))
                        rej = "parcel-payload-url-invalid";
                    else {
                        pay_off = strtol(poff, &e1, 10);
                        pay_size = strtol(psz, &e2, 10);
                        if (*e1 || *e2 || pay_off < 0 ||
                            pay_size <= 0 ||
                            pay_off > (1L << 40) ||
                            pay_size > (1L << 40) ||
                            pay_off + pay_size < pay_off)
                            rej = "parcel-payload-range-invalid";
                        else if ((rej = uk_ota_parcel_headers(
                                phdr, &hdr_file_size,
                                &hdr_meta_size, hdr_file_hash,
                                hdr_meta_hash)) != NULL)
                            ;
                        else if (hdr_file_size != pay_size)
                            rej = "parcel-file-size-mismatch";
                        else if (s.payload_version &&
                                 hdr_meta_size !=
                                     s.payload_manifest_size +
                                     s.payload_sig_size)
                            rej = "parcel-metadata-size-mismatch";
                        /* phase49 payload_file 真字节对哈希:
                         * url 须 file:// 同路径绑定 */
                        else if (pfile[0] &&
                                 (strncmp(purl, "file://", 7) ||
                                  strcmp(purl + 7, pfile)))
                            rej = "parcel-payload-file-url-mismatch";
                        else if (pfile[0])
                            rej = uk_ota_parcel_hash_verify(
                                pfile, pay_off, pay_size,
                                hdr_meta_size, hdr_file_hash,
                                hdr_meta_hash);
                    }
                }
                /* phase50 回调身份逐字段对账 */
                if (!rej && cbreplace[0] &&
                    strcmp(cbreplace, "0") &&
                    strcmp(cbreplace, "1"))
                    rej = "parcel-callback-replace-invalid";
                else if (!rej && !strcmp(cbreplace, "1") &&
                         (!has_callback ||
                          strcmp(code, "bind")))
                    rej = "parcel-callback-replace-unexpected";
                if (!rej && has_callback) {
                    char *e1, *e2;
                    cb_replace = !strcmp(cbreplace, "1");
                    if (strcmp(code, "bind") &&
                        strcmp(code, "unbind"))
                        rej = "parcel-callback-fields-unexpected";
                    else if (!cbtok[0] || !cbid[0] ||
                             !cbpid[0] || !cbuid[0])
                        rej = "parcel-callback-incomplete";
                    else if (strcmp(cbtok,
                             "android.os.IUpdateEngineCallback"))
                        rej = "parcel-callback-token-mismatch";
                    else {
                        cb_pid = strtol(cbpid, &e1, 10);
                        cb_uid = strtol(cbuid, &e2, 10);
                        if (*e1 || *e2 ||
                            !uk_ota_callback_id_ok(cbid) ||
                            cb_pid < 1 || cb_pid > 4194304 ||
                            cb_uid < 0 || cb_uid > 2147483647L)
                            rej = "parcel-callback-identity-invalid";
                        else if (!nbinder)
                            rej = "parcel-callback-object-missing";
                        else if (!strcmp(code, "bind") &&
                                 cb_replace &&
                                 !s.parcel_callback_bound)
                            rej =
                              "parcel-callback-replace-not-bound";
                        else if (!strcmp(code, "bind") &&
                                 cb_replace &&
                                 s.parcel_callback_bound &&
                                 !strcmp(s.parcel_callback_id,
                                         cbid) &&
                                 s.parcel_callback_pid == cb_pid &&
                                 s.parcel_callback_uid == cb_uid)
                            rej =
                              "parcel-callback-replace-same-identity";
                        else if (!strcmp(code, "bind") &&
                                 s.parcel_callback_bound &&
                                 (strcmp(s.parcel_callback_id,
                                         cbid) ||
                                  s.parcel_callback_pid != cb_pid ||
                                  s.parcel_callback_uid != cb_uid) &&
                                 !cb_replace)
                            rej = "parcel-callback-already-bound";
                        else if (!strcmp(code, "unbind") &&
                                 !s.parcel_callback_bound)
                            rej = "parcel-callback-not-bound";
                        else if (!strcmp(code, "unbind") &&
                                 (strcmp(s.parcel_callback_id,
                                         cbid) ||
                                  s.parcel_callback_pid != cb_pid ||
                                  s.parcel_callback_uid != cb_uid))
                            rej = "parcel-callback-identity-mismatch";
                    }
                }
                /* phase51 回调事件字段组逐字段对账 */
                if (!rej && (has_event_fields ||
                        uk_ota_parcel_callback_event_code(code))) {
                    char *e1, *e2;
                    if (!uk_ota_parcel_callback_event_code(code))
                        rej =
                          "parcel-callback-event-fields-unexpected";
                    else if (!strcmp(code, "onStatusUpdate")) {
                        if (everr[0] || evename[0] ||
                            evflags[0] || evhttp[0] ||
                            evkind[0] || evresult[0]) /* phase63 */
                            rej =
                              "parcel-callback-event-fields-unexpected";
                        else if (!evstatus[0] || !evprog[0])
                            rej = "parcel-callback-event-incomplete";
                        else {
                            ev_status = strtol(evstatus, &e1, 10);
                            ev_progress = strtol(evprog, &e2, 10);
                            if (*e1 || ev_status < 0 ||
                                ev_status > 9)
                                rej =
                                  "parcel-callback-status-invalid";
                            else if (*e2 || ev_progress < 0 ||
                                     ev_progress > 1000)
                                rej =
                                  "parcel-callback-progress-invalid";
                            else if (evfloat[0] && /* phase54 */
                                     (ev_micro =
                                       uk_ota_progress_float_micro(
                                           evfloat)) < 0)
                                rej =
                                  "parcel-callback-progress-"
                                  "float-invalid";
                            else if (evfloat[0] &&
                                     ev_micro / 1000 != ev_progress)
                                rej =
                                  "parcel-callback-progress-"
                                  "float-mismatch";
                            else if (evsname[0] && /* phase52 */
                                     strcmp(evsname,
                                       uk_ota_callback_status_name(
                                           (int)ev_status)))
                                rej =
                                  "parcel-callback-status-name-mismatch";
                            else if (!s.parcel_callback_bound)
                                rej =
                                  "parcel-callback-event-not-bound";
                            else if (s.parcel_callback_status_events &&
                                     ev_status ==
                                         s.parcel_callback_last_status &&
                                     (ev_progress <
                                         s.parcel_callback_last_progress_permille ||
                                      (evfloat[0] && /* phase54 */
                                       ev_micro <
                                         s.parcel_callback_last_progress_micro)))
                                rej =
                                  "parcel-callback-progress-regressed";
                        }
                    } else if (!strcmp(code,
                            "onPayloadApplicationComplete")) {
                        if (evstatus[0] || evprog[0] ||
                            evsname[0] || evfloat[0]) /* phase54 */
                            rej =
                              "parcel-callback-event-fields-unexpected";
                        else if (!everr[0])
                            rej = "parcel-callback-event-incomplete";
                        else {
                            /* phase55 有符号 int32 与无符号形
                             * 同账: 规范化为 int32, base 界内 */
                            long long ev_raw =
                                strtoll(everr, &e1, 10);
                            ev_error = (long)(int)(unsigned)ev_raw;
                            if (*e1 || ev_raw < -2147483648LL ||
                                ev_raw > 4294967295LL ||
                                uk_ota_error_base_code(
                                    (int)ev_error) > 9999 ||
                                (int)ev_error == -1)
                                rej =
                                  "parcel-callback-error-code-invalid";
                            else if (evflags[0] && /* phase55 */
                                     strcmp(evflags,
                                       uk_ota_error_flags_str(
                                           (int)ev_error,
                                           evsname,
                                           sizeof(evsname))))
                                rej =
                                  "parcel-callback-error-flags-"
                                  "mismatch";
                            else if (evhttp[0] && /* phase56 */
                                     (strcmp(evhttp, "none") ?
                                       (strtol(evhttp, &e2, 10) !=
                                          uk_ota_error_http_status(
                                              (int)ev_error) ||
                                        *e2) :
                                       uk_ota_error_http_status(
                                           (int)ev_error) != 0))
                                rej =
                                  "parcel-callback-error-http-"
                                  "status-mismatch";
                            else if (evename[0] && /* phase52 */
                                     (strcmp(evename,
                                       uk_ota_callback_error_name(
                                           (int)ev_error)) ||
                                      !strcmp(evename, "unknown")))
                                rej =
                                  "parcel-callback-error-name-mismatch";
                            else if (evkind[0] && /* phase61 */
                                     strcmp(evkind,
                                       uk_ota_error_kind(
                                           (int)ev_error)))
                                rej =
                                  "parcel-callback-error-kind-"
                                  "mismatch";
                            else if (evresult[0] && /* phase63 */
                                     strcmp(evresult,
                                       uk_ota_complete_result(
                                           (int)ev_error)))
                                rej =
                                  "parcel-callback-complete-"
                                  "result-mismatch";
                            else if (!s.parcel_callback_bound)
                                rej =
                                  "parcel-callback-event-not-bound";
                        }
                    } else { /* callbackDeath 无事件字段 */
                        if (has_event_fields)
                            rej =
                              "parcel-callback-event-fields-unexpected";
                        else if (!s.parcel_callback_bound)
                            rej = "parcel-callback-event-not-bound";
                    }
                }
            }
            if (rej) {
                s.parcel_rejected++; s.rejected++;
                printf("ota_reject reason=%s code=%s "
                       "parcel_rejected=%d rejected=%d\n",
                       rej, code[0] ? code : "-", s.parcel_rejected,
                       s.rejected);
                continue;
            }
            s.parcel_ok++; s.parcel_bytes += data_size;
            s.parcel_objects += nobj; s.parcel_fds += nfds;
            if (has_payload) { /* phase48 载荷账入账 */
                s.parcel_payload_ok++;
                s.parcel_payload_bytes += pay_size;
                s.parcel_payload_last_offset = pay_off;
                s.parcel_payload_last_size = pay_size;
                s.parcel_metadata_size = hdr_meta_size;
                if (pfile[0]) { /* phase49 真字节已验入账 */
                    s.parcel_hash_verified++;
                    strcpy(s.parcel_file_hash, hdr_file_hash);
                    strcpy(s.parcel_metadata_hash, hdr_meta_hash);
                }
            }
            if (has_callback && !strcmp(code, "bind")) {
                /* phase50 注册/同身份重绑入账; phase53
                 * 显式替换异身份计 replacements 不计
                 * unbinds/deaths, 旧身份入 last_replaced */
                cb_replacing = cb_replace &&
                    s.parcel_callback_bound;
                if (cb_replacing) {
                    snprintf(
                        s.parcel_callback_last_replaced_id,
                        sizeof(
                          s.parcel_callback_last_replaced_id),
                        "%s", s.parcel_callback_id);
                    s.parcel_callback_replacements++;
                }
                s.parcel_callback_bound = 1;
                snprintf(s.parcel_callback_id,
                         sizeof(s.parcel_callback_id), "%s", cbid);
                s.parcel_callback_pid = (int)cb_pid;
                s.parcel_callback_uid = (int)cb_uid;
                s.parcel_callback_binds++;
            } else if (has_callback &&
                       !strcmp(code, "unbind")) {
                s.parcel_callback_bound = 0;
                s.parcel_callback_id[0] = 0;
                s.parcel_callback_pid = 0;
                s.parcel_callback_uid = 0;
                s.parcel_callback_unbinds++;
            }
            if (!strcmp(code, "onStatusUpdate")) {
                /* phase51 状态事件入账 */
                s.parcel_callback_status_events++;
                if (ev_status >= 0 && ev_status <= 9) /* phase64 */
                    s.parcel_callback_status_value_events[
                        (int)ev_status]++;
                s.parcel_callback_last_status = (int)ev_status;
                s.parcel_callback_last_progress_permille =
                    (int)ev_progress;
                /* phase54 微账: float 在场记微值计 float
                 * 事件, 缺席推导 permille*1000 */
                s.parcel_callback_last_progress_micro =
                    evfloat[0] ? (int)ev_micro :
                                 (int)ev_progress * 1000;
                if (evfloat[0])
                    s.parcel_callback_progress_float_events++;
            } else if (!strcmp(code,
                       "onPayloadApplicationComplete")) {
                s.parcel_callback_complete_events++;
                s.parcel_callback_last_error_code = (int)ev_error;
                /* phase55 标志分解入账 */
                s.parcel_callback_last_error_base_code =
                    uk_ota_error_base_code((int)ev_error);
                uk_ota_error_flags_str(
                    (int)ev_error,
                    s.parcel_callback_last_error_flags,
                    sizeof(s.parcel_callback_last_error_flags));
                if ((unsigned)ev_error &
                    UK_OTA_ERROR_SPECIAL_MASK)
                    s.parcel_callback_error_flag_events++;
                /* phase56 http 分解入账 */
                s.parcel_callback_last_error_http_status =
                    uk_ota_error_http_status((int)ev_error);
                if (s.parcel_callback_last_error_http_status)
                    s.parcel_callback_error_http_events++;
                { int ki = uk_ota_error_kind_index( /* phase62 */
                      (int)ev_error);
                  if (ki >= 0)
                      s.parcel_callback_error_kind_events[ki]++; }
                { int succ = !strcmp(uk_ota_complete_result(
                      (int)ev_error), "success"); /* phase63 */
                  /* phase65 按当时 last_status 分桶 (none=0) */
                  int bi = s.parcel_callback_last_status >= 0 &&
                      s.parcel_callback_last_status <= 9 ?
                      s.parcel_callback_last_status + 1 : 0;
                  if (succ)
                      s.parcel_callback_complete_success_events++;
                  else
                      s.parcel_callback_complete_failure_events++;
                  s.parcel_callback_complete_at_status_events[bi]++;
                  /* phase66 结果 x status 桶交叉入账 */
                  s.parcel_callback_complete_result_at_status_events[
                      succ ? 0 : 1][bi]++;
                  { int ki = uk_ota_error_kind_index( /* phase67 */
                        (int)ev_error);
                    if (ki >= 0)
                        s.parcel_callback_complete_kind_at_status_events[ki][bi]++; } }
            } else if (!strcmp(code, "callbackDeath")) {
                /* phase51 死亡清绑定, 不计 unbinds */
                s.parcel_callback_bound = 0;
                s.parcel_callback_id[0] = 0;
                s.parcel_callback_pid = 0;
                s.parcel_callback_uid = 0;
                s.parcel_callback_deaths++;
            }
            snprintf(s.parcel_last_code,
                     sizeof(s.parcel_last_code), "%s", code);
            uk_ota_gate("execute", "ota-aidl-parcel");
            printf("ota_parcel code=%s data_size=%ld objects=%d "
                   "fds=%d oneway=%d parcel_ok=%d "
                   "parcel_bytes=%ld parcel_objects=%d "
                   "parcel_fds=%d parcel_payload_ok=%d "
                   "parcel_payload_bytes=%ld "
                   "parcel_metadata_size=%ld "
                   "parcel_hash_verified=%d "
                   "parcel_callback_bound=%d "
                   "parcel_callback_id=%s "
                   "parcel_callback_binds=%d "
                   "parcel_callback_unbinds=%d "
                   /* phase51 回调事件账本同行 */
                   "parcel_callback_status_events=%d "
                   "parcel_callback_complete_events=%d "
                   "parcel_callback_deaths=%d "
                   "parcel_callback_last_status=%d "
                   "parcel_callback_last_progress_permille=%d "
                   "parcel_callback_last_error_code=%d "
                   /* phase52 回调枚举具名同行 */
                   "parcel_callback_last_status_name=%s "
                   "parcel_callback_last_error_name=%s "
                   /* phase53 回调替换账本同行 */
                   "parcel_callback_replacements=%d "
                   "parcel_callback_last_replaced_id=%s "
                   /* phase54 float 微账同行 */
                   "parcel_callback_last_progress_micro=%d "
                   "parcel_callback_progress_float_events=%d "
                   /* phase55 error 标志分解同行 */
                   "parcel_callback_last_error_base_code=%d "
                   "parcel_callback_last_error_flags=%s "
                   "parcel_callback_error_flag_events=%d "
                   /* phase56 error http 分解同行 */
                   "parcel_callback_last_error_http_status=%d "
                   "parcel_callback_error_http_events=%d "
                   /* phase61 error 分类同行 */
                   "parcel_callback_last_error_kind=%s "
                   /* phase62 error 分类计数同行 */
                   "parcel_callback_error_kind_named_events=%d "
                   "parcel_callback_error_kind_http_aggregate_events=%d "
                   "parcel_callback_error_kind_uma_sentinel_events=%d "
                   "parcel_callback_error_kind_http_base_events=%d "
                   "parcel_callback_error_kind_http_events=%d "
                   "parcel_callback_error_kind_flag_only_events=%d "
                   "parcel_callback_error_kind_unknown_events=%d "
                   /* phase63 complete 结果同行 */
                   "parcel_callback_complete_success_events=%d "
                   "parcel_callback_complete_failure_events=%d "
                   "parcel_callback_last_complete_result=%s "
                   /* phase64 status 逐值计数同行 */
                   "parcel_callback_status_idle_events=%d "
                   "parcel_callback_status_checking_for_update_events=%d "
                   "parcel_callback_status_update_available_events=%d "
                   "parcel_callback_status_downloading_events=%d "
                   "parcel_callback_status_verifying_events=%d "
                   "parcel_callback_status_finalizing_events=%d "
                   "parcel_callback_status_updated_need_reboot_events=%d "
                   "parcel_callback_status_reporting_error_event_events=%d "
                   "parcel_callback_status_attempting_rollback_events=%d "
                   "parcel_callback_status_disabled_events=%d "
                   /* phase65 status x complete 联动同行 */
                   "parcel_callback_complete_at_none_events=%d "
                   "parcel_callback_complete_at_idle_events=%d "
                   "parcel_callback_complete_at_checking_for_update_events=%d "
                   "parcel_callback_complete_at_update_available_events=%d "
                   "parcel_callback_complete_at_downloading_events=%d "
                   "parcel_callback_complete_at_verifying_events=%d "
                   "parcel_callback_complete_at_finalizing_events=%d "
                   "parcel_callback_complete_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_at_disabled_events=%d "
                   /* phase66 结果 x status 桶交叉同行 */
                   "parcel_callback_complete_success_at_none_events=%d "
                   "parcel_callback_complete_success_at_idle_events=%d "
                   "parcel_callback_complete_success_at_checking_for_update_events=%d "
                   "parcel_callback_complete_success_at_update_available_events=%d "
                   "parcel_callback_complete_success_at_downloading_events=%d "
                   "parcel_callback_complete_success_at_verifying_events=%d "
                   "parcel_callback_complete_success_at_finalizing_events=%d "
                   "parcel_callback_complete_success_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_success_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_success_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_success_at_disabled_events=%d "
                   "parcel_callback_complete_failure_at_none_events=%d "
                   "parcel_callback_complete_failure_at_idle_events=%d "
                   "parcel_callback_complete_failure_at_checking_for_update_events=%d "
                   "parcel_callback_complete_failure_at_update_available_events=%d "
                   "parcel_callback_complete_failure_at_downloading_events=%d "
                   "parcel_callback_complete_failure_at_verifying_events=%d "
                   "parcel_callback_complete_failure_at_finalizing_events=%d "
                   "parcel_callback_complete_failure_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_failure_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_failure_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_failure_at_disabled_events=%d "
                   /* phase67 kind x status 桶交叉同行 */
                   "parcel_callback_complete_kind_named_at_none_events=%d "
                   "parcel_callback_complete_kind_named_at_idle_events=%d "
                   "parcel_callback_complete_kind_named_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_named_at_update_available_events=%d "
                   "parcel_callback_complete_kind_named_at_downloading_events=%d "
                   "parcel_callback_complete_kind_named_at_verifying_events=%d "
                   "parcel_callback_complete_kind_named_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_named_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_named_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_named_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_named_at_disabled_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_none_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_idle_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_update_available_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_downloading_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_verifying_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_http_aggregate_at_disabled_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_none_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_idle_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_update_available_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_downloading_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_verifying_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_uma_sentinel_at_disabled_events=%d "
                   "parcel_callback_complete_kind_http_base_at_none_events=%d "
                   "parcel_callback_complete_kind_http_base_at_idle_events=%d "
                   "parcel_callback_complete_kind_http_base_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_http_base_at_update_available_events=%d "
                   "parcel_callback_complete_kind_http_base_at_downloading_events=%d "
                   "parcel_callback_complete_kind_http_base_at_verifying_events=%d "
                   "parcel_callback_complete_kind_http_base_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_http_base_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_http_base_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_http_base_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_http_base_at_disabled_events=%d "
                   "parcel_callback_complete_kind_http_at_none_events=%d "
                   "parcel_callback_complete_kind_http_at_idle_events=%d "
                   "parcel_callback_complete_kind_http_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_http_at_update_available_events=%d "
                   "parcel_callback_complete_kind_http_at_downloading_events=%d "
                   "parcel_callback_complete_kind_http_at_verifying_events=%d "
                   "parcel_callback_complete_kind_http_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_http_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_http_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_http_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_http_at_disabled_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_none_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_idle_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_update_available_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_downloading_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_verifying_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_flag_only_at_disabled_events=%d "
                   "parcel_callback_complete_kind_unknown_at_none_events=%d "
                   "parcel_callback_complete_kind_unknown_at_idle_events=%d "
                   "parcel_callback_complete_kind_unknown_at_checking_for_update_events=%d "
                   "parcel_callback_complete_kind_unknown_at_update_available_events=%d "
                   "parcel_callback_complete_kind_unknown_at_downloading_events=%d "
                   "parcel_callback_complete_kind_unknown_at_verifying_events=%d "
                   "parcel_callback_complete_kind_unknown_at_finalizing_events=%d "
                   "parcel_callback_complete_kind_unknown_at_updated_need_reboot_events=%d "
                   "parcel_callback_complete_kind_unknown_at_reporting_error_event_events=%d "
                   "parcel_callback_complete_kind_unknown_at_attempting_rollback_events=%d "
                   "parcel_callback_complete_kind_unknown_at_disabled_events=%d\n",
                   code, data_size, nobj, nfds,
                   oneway, s.parcel_ok, s.parcel_bytes,
                   s.parcel_objects, s.parcel_fds,
                   s.parcel_payload_ok, s.parcel_payload_bytes,
                   s.parcel_metadata_size,
                   s.parcel_hash_verified, /* phase49 */
                   s.parcel_callback_bound, /* phase50 */
                   s.parcel_callback_id[0] ?
                       s.parcel_callback_id : "none",
                   s.parcel_callback_binds,
                   s.parcel_callback_unbinds,
                   s.parcel_callback_status_events, /* phase51 */
                   s.parcel_callback_complete_events,
                   s.parcel_callback_deaths,
                   s.parcel_callback_last_status,
                   s.parcel_callback_last_progress_permille,
                   s.parcel_callback_last_error_code,
                   uk_ota_callback_status_name( /* phase52 */
                       s.parcel_callback_last_status),
                   uk_ota_callback_error_name(
                       s.parcel_callback_last_error_code),
                   s.parcel_callback_replacements, /* phase53 */
                   s.parcel_callback_last_replaced_id[0] ?
                       s.parcel_callback_last_replaced_id :
                       "none",
                   s.parcel_callback_last_progress_micro,
                   s.parcel_callback_progress_float_events,
                   s.parcel_callback_last_error_base_code,
                   s.parcel_callback_last_error_flags[0] ?
                       s.parcel_callback_last_error_flags :
                       "none", /* phase55 */
                   s.parcel_callback_error_flag_events,
                   s.parcel_callback_last_error_http_status,
                   s.parcel_callback_error_http_events,
                   uk_ota_error_kind( /* phase61 */
                       s.parcel_callback_last_error_code),
                   s.parcel_callback_error_kind_events[0],
                   s.parcel_callback_error_kind_events[1],
                   s.parcel_callback_error_kind_events[2],
                   s.parcel_callback_error_kind_events[3],
                   s.parcel_callback_error_kind_events[4],
                   s.parcel_callback_error_kind_events[5],
                   s.parcel_callback_error_kind_events[6],
                   s.parcel_callback_complete_success_events,
                   s.parcel_callback_complete_failure_events,
                   uk_ota_complete_result( /* phase63 */
                       s.parcel_callback_last_error_code),
                   s.parcel_callback_status_value_events[0],
                   s.parcel_callback_status_value_events[1],
                   s.parcel_callback_status_value_events[2],
                   s.parcel_callback_status_value_events[3],
                   s.parcel_callback_status_value_events[4],
                   s.parcel_callback_status_value_events[5],
                   s.parcel_callback_status_value_events[6],
                   s.parcel_callback_status_value_events[7],
                   s.parcel_callback_status_value_events[8],
                   s.parcel_callback_status_value_events[9],
                   s.parcel_callback_complete_at_status_events[0],
                   s.parcel_callback_complete_at_status_events[1],
                   s.parcel_callback_complete_at_status_events[2],
                   s.parcel_callback_complete_at_status_events[3],
                   s.parcel_callback_complete_at_status_events[4],
                   s.parcel_callback_complete_at_status_events[5],
                   s.parcel_callback_complete_at_status_events[6],
                   s.parcel_callback_complete_at_status_events[7],
                   s.parcel_callback_complete_at_status_events[8],
                   s.parcel_callback_complete_at_status_events[9],
                   s.parcel_callback_complete_at_status_events[10],
                   s.parcel_callback_complete_result_at_status_events[0][0],
                   s.parcel_callback_complete_result_at_status_events[0][1],
                   s.parcel_callback_complete_result_at_status_events[0][2],
                   s.parcel_callback_complete_result_at_status_events[0][3],
                   s.parcel_callback_complete_result_at_status_events[0][4],
                   s.parcel_callback_complete_result_at_status_events[0][5],
                   s.parcel_callback_complete_result_at_status_events[0][6],
                   s.parcel_callback_complete_result_at_status_events[0][7],
                   s.parcel_callback_complete_result_at_status_events[0][8],
                   s.parcel_callback_complete_result_at_status_events[0][9],
                   s.parcel_callback_complete_result_at_status_events[0][10],
                   s.parcel_callback_complete_result_at_status_events[1][0],
                   s.parcel_callback_complete_result_at_status_events[1][1],
                   s.parcel_callback_complete_result_at_status_events[1][2],
                   s.parcel_callback_complete_result_at_status_events[1][3],
                   s.parcel_callback_complete_result_at_status_events[1][4],
                   s.parcel_callback_complete_result_at_status_events[1][5],
                   s.parcel_callback_complete_result_at_status_events[1][6],
                   s.parcel_callback_complete_result_at_status_events[1][7],
                   s.parcel_callback_complete_result_at_status_events[1][8],
                   s.parcel_callback_complete_result_at_status_events[1][9],
                   s.parcel_callback_complete_result_at_status_events[1][10],
                   s.parcel_callback_complete_kind_at_status_events[0][0],
                   s.parcel_callback_complete_kind_at_status_events[0][1],
                   s.parcel_callback_complete_kind_at_status_events[0][2],
                   s.parcel_callback_complete_kind_at_status_events[0][3],
                   s.parcel_callback_complete_kind_at_status_events[0][4],
                   s.parcel_callback_complete_kind_at_status_events[0][5],
                   s.parcel_callback_complete_kind_at_status_events[0][6],
                   s.parcel_callback_complete_kind_at_status_events[0][7],
                   s.parcel_callback_complete_kind_at_status_events[0][8],
                   s.parcel_callback_complete_kind_at_status_events[0][9],
                   s.parcel_callback_complete_kind_at_status_events[0][10],
                   s.parcel_callback_complete_kind_at_status_events[1][0],
                   s.parcel_callback_complete_kind_at_status_events[1][1],
                   s.parcel_callback_complete_kind_at_status_events[1][2],
                   s.parcel_callback_complete_kind_at_status_events[1][3],
                   s.parcel_callback_complete_kind_at_status_events[1][4],
                   s.parcel_callback_complete_kind_at_status_events[1][5],
                   s.parcel_callback_complete_kind_at_status_events[1][6],
                   s.parcel_callback_complete_kind_at_status_events[1][7],
                   s.parcel_callback_complete_kind_at_status_events[1][8],
                   s.parcel_callback_complete_kind_at_status_events[1][9],
                   s.parcel_callback_complete_kind_at_status_events[1][10],
                   s.parcel_callback_complete_kind_at_status_events[2][0],
                   s.parcel_callback_complete_kind_at_status_events[2][1],
                   s.parcel_callback_complete_kind_at_status_events[2][2],
                   s.parcel_callback_complete_kind_at_status_events[2][3],
                   s.parcel_callback_complete_kind_at_status_events[2][4],
                   s.parcel_callback_complete_kind_at_status_events[2][5],
                   s.parcel_callback_complete_kind_at_status_events[2][6],
                   s.parcel_callback_complete_kind_at_status_events[2][7],
                   s.parcel_callback_complete_kind_at_status_events[2][8],
                   s.parcel_callback_complete_kind_at_status_events[2][9],
                   s.parcel_callback_complete_kind_at_status_events[2][10],
                   s.parcel_callback_complete_kind_at_status_events[3][0],
                   s.parcel_callback_complete_kind_at_status_events[3][1],
                   s.parcel_callback_complete_kind_at_status_events[3][2],
                   s.parcel_callback_complete_kind_at_status_events[3][3],
                   s.parcel_callback_complete_kind_at_status_events[3][4],
                   s.parcel_callback_complete_kind_at_status_events[3][5],
                   s.parcel_callback_complete_kind_at_status_events[3][6],
                   s.parcel_callback_complete_kind_at_status_events[3][7],
                   s.parcel_callback_complete_kind_at_status_events[3][8],
                   s.parcel_callback_complete_kind_at_status_events[3][9],
                   s.parcel_callback_complete_kind_at_status_events[3][10],
                   s.parcel_callback_complete_kind_at_status_events[4][0],
                   s.parcel_callback_complete_kind_at_status_events[4][1],
                   s.parcel_callback_complete_kind_at_status_events[4][2],
                   s.parcel_callback_complete_kind_at_status_events[4][3],
                   s.parcel_callback_complete_kind_at_status_events[4][4],
                   s.parcel_callback_complete_kind_at_status_events[4][5],
                   s.parcel_callback_complete_kind_at_status_events[4][6],
                   s.parcel_callback_complete_kind_at_status_events[4][7],
                   s.parcel_callback_complete_kind_at_status_events[4][8],
                   s.parcel_callback_complete_kind_at_status_events[4][9],
                   s.parcel_callback_complete_kind_at_status_events[4][10],
                   s.parcel_callback_complete_kind_at_status_events[5][0],
                   s.parcel_callback_complete_kind_at_status_events[5][1],
                   s.parcel_callback_complete_kind_at_status_events[5][2],
                   s.parcel_callback_complete_kind_at_status_events[5][3],
                   s.parcel_callback_complete_kind_at_status_events[5][4],
                   s.parcel_callback_complete_kind_at_status_events[5][5],
                   s.parcel_callback_complete_kind_at_status_events[5][6],
                   s.parcel_callback_complete_kind_at_status_events[5][7],
                   s.parcel_callback_complete_kind_at_status_events[5][8],
                   s.parcel_callback_complete_kind_at_status_events[5][9],
                   s.parcel_callback_complete_kind_at_status_events[5][10],
                   s.parcel_callback_complete_kind_at_status_events[6][0],
                   s.parcel_callback_complete_kind_at_status_events[6][1],
                   s.parcel_callback_complete_kind_at_status_events[6][2],
                   s.parcel_callback_complete_kind_at_status_events[6][3],
                   s.parcel_callback_complete_kind_at_status_events[6][4],
                   s.parcel_callback_complete_kind_at_status_events[6][5],
                   s.parcel_callback_complete_kind_at_status_events[6][6],
                   s.parcel_callback_complete_kind_at_status_events[6][7],
                   s.parcel_callback_complete_kind_at_status_events[6][8],
                   s.parcel_callback_complete_kind_at_status_events[6][9],
                   s.parcel_callback_complete_kind_at_status_events[6][10]); /* phase67 */
        } else if (!strcmp(cmd, "cancel")) {
            if (s.stage == 2 && s.merge_status == 1) {
                long pf, pp, pb; char cf[512];
                uk_ota_cow_pending(&s, &pf, &pp, &pb);
                s.slot[s.target].bootable = 0;
                s.active = s.current; s.stage = 4; s.aborted++;
                s.merge_status = 5;
                s.merge_cancelled_from = 1;
                s.merge_discarded_bytes = s.cow_size;
                uk_ota_cancel_blocks(&s);
                uk_ota_cancel_faces(&s, pf, pp, pb, cf, sizeof(cf));
                uk_ota_gate("delete", "ota-snapshot-cancel");
                printf("ota_snapshot status=cancelled state_deleted=%d "
                       "merge_cancelled_from=snapshotted "
                       "cow_total_blocks=%ld cow_retained_blocks=%ld "
                       "cow_discarded_blocks=%ld %s\n",
                       uk_ota_drop_persist(&s),
                       uk_ota_cow_total_blocks(&s),
                       s.cow_retained_blocks,
                       s.cow_discarded_blocks, cf);
                uk_ota_detail_line(&s);
                printf("ota_cancel target=%s active=%s\n",
                       uk_ota_sname(s.target), uk_ota_sname(s.active));
                continue;
            }
            if (s.stage != 1) { rc = 2; break; }
            s.slot[s.target].bootable = 0; s.stage = 4; s.aborted++;
            uk_ota_gate("delete", "ota-cancel-staging");
            /* phase43 cancel 行 prev 双面登记: consumed 快照
             * 跨 cancel 原样保留不被 none 新账覆盖 */
            { char prev[640];
            uk_ota_prev_snapshot_faces(&s, prev, sizeof(prev));
            printf("ota_cancel target=%s active=%s %s\n",
                   uk_ota_sname(s.target), uk_ota_sname(s.active),
                   prev); }
        } else rc = 2;
    }
    if (rc) { /* phase40 invalid 形 prev 双面登记不静默丢账 */
        char prev[640];
        uk_ota_prev_snapshot_faces(&s, prev, sizeof(prev));
        printf("ota_invalid reason=script %s\n", prev);
    } else {
        char ff[256], cf[320], prev[640];
        uk_ota_prev_snapshot_faces(&s, prev, sizeof(prev));
        uk_ota_fail_fields(&s, ff, sizeof(ff));
        uk_ota_cow_faces(&s, cf, sizeof(cf));
        uk_ota_slotline(&s, 0); uk_ota_slotline(&s, 1);
        printf("ota_summary current=%s active=%s stage=%d applied=%d "
               "rejected=%d aborted=%d fallbacks=%d delta=%d "
               "postinstall_ok=%d postinstall_optional_failures=%d "
               "cow=%d minor_version=%d merge_status=%s "
               "merge_progress=%d cow_compression=%s cow_size=%ld "
               "cow_compressed_size=%ld cow_saved=%ld "
               "cow_merged_bytes=%ld cow_remaining_bytes=%ld "
               "payload_version=%d payload_manifest_size=%ld "
               "manifest_partitions=%d manifest_total_size=%ld "
               "manifest_extents=%d merge_failures=%d "
               "merge_retries=%d merge_backoff_ms=%d %s "
               "source_partitions=%d source_total_size=%ld "
               "source_extents=%d source_read_bytes=%ld "
               "source_read_extents=%d dst_write_bytes=%ld "
               "dst_write_extents=%d merge_cancelled_from=%s "
               "cow_discarded_bytes=%ld paired_ops=%d "
               "paired_src_bytes=%ld paired_dst_bytes=%ld "
               "cow_total_blocks=%ld cow_retained_blocks=%ld "
               "cow_discarded_blocks=%ld %s "
               "cow_discarded_reconciled=%d "
               /* phase47 parcel 账本 summary 同行 */
               "parcel_ok=%d parcel_rejected=%d parcel_bytes=%ld "
               "parcel_objects=%d parcel_fds=%d "
               "parcel_last_code=%s "
               /* phase48 parcel 载荷账本 summary 同行 */
               "parcel_payload_ok=%d parcel_payload_bytes=%ld "
               "parcel_payload_last_offset=%ld "
               "parcel_payload_last_size=%ld "
               "parcel_metadata_size=%ld "
               /* phase49 真字节哈希账本 summary 同行 */
               "parcel_hash_verified=%d parcel_file_hash=%s "
               "parcel_metadata_hash=%s "
               /* phase50 回调身份账本 summary 同行 */
               "parcel_callback_bound=%d parcel_callback_id=%s "
               "parcel_callback_pid=%d parcel_callback_uid=%d "
               "parcel_callback_binds=%d "
               "parcel_callback_unbinds=%d "
               /* phase51 回调事件账本 summary 同行 */
               "parcel_callback_status_events=%d "
               "parcel_callback_complete_events=%d "
               "parcel_callback_deaths=%d "
               "parcel_callback_last_status=%d "
               "parcel_callback_last_progress_permille=%d "
               "parcel_callback_last_error_code=%d "
               /* phase52 回调枚举具名 summary 同行 */
               "parcel_callback_last_status_name=%s "
               "parcel_callback_last_error_name=%s "
               /* phase53 回调替换 summary 同行 */
               "parcel_callback_replacements=%d "
               "parcel_callback_last_replaced_id=%s "
               /* phase54 float 微账 summary 同行 */
               "parcel_callback_last_progress_micro=%d "
               "parcel_callback_progress_float_events=%d "
               /* phase55 error 标志 summary 同行 */
               "parcel_callback_last_error_base_code=%d "
               "parcel_callback_last_error_flags=%s "
               "parcel_callback_error_flag_events=%d "
               /* phase56 error http summary 同行 */
               "parcel_callback_last_error_http_status=%d "
               "parcel_callback_error_http_events=%d "
               /* phase61 error 分类 summary 同行 */
               "parcel_callback_last_error_kind=%s "
               /* phase62 error 分类计数 summary 同行 */
               "parcel_callback_error_kind_named_events=%d "
               "parcel_callback_error_kind_http_aggregate_events=%d "
               "parcel_callback_error_kind_uma_sentinel_events=%d "
               "parcel_callback_error_kind_http_base_events=%d "
               "parcel_callback_error_kind_http_events=%d "
               "parcel_callback_error_kind_flag_only_events=%d "
               "parcel_callback_error_kind_unknown_events=%d "
               /* phase63 complete 结果 summary 同行 */
               "parcel_callback_complete_success_events=%d "
               "parcel_callback_complete_failure_events=%d "
               "parcel_callback_last_complete_result=%s "
               /* phase64 status 逐值计数 summary 同行 */
               "parcel_callback_status_idle_events=%d "
               "parcel_callback_status_checking_for_update_events=%d "
               "parcel_callback_status_update_available_events=%d "
               "parcel_callback_status_downloading_events=%d "
               "parcel_callback_status_verifying_events=%d "
               "parcel_callback_status_finalizing_events=%d "
               "parcel_callback_status_updated_need_reboot_events=%d "
               "parcel_callback_status_reporting_error_event_events=%d "
               "parcel_callback_status_attempting_rollback_events=%d "
               "parcel_callback_status_disabled_events=%d "
               /* phase65 status x complete 联动 summary 同行 */
               "parcel_callback_complete_at_none_events=%d "
               "parcel_callback_complete_at_idle_events=%d "
               "parcel_callback_complete_at_checking_for_update_events=%d "
               "parcel_callback_complete_at_update_available_events=%d "
               "parcel_callback_complete_at_downloading_events=%d "
               "parcel_callback_complete_at_verifying_events=%d "
               "parcel_callback_complete_at_finalizing_events=%d "
               "parcel_callback_complete_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_at_reporting_error_event_events=%d "
               "parcel_callback_complete_at_attempting_rollback_events=%d "
               "parcel_callback_complete_at_disabled_events=%d "
               /* phase66 结果 x status 桶交叉 summary 同行 */
               "parcel_callback_complete_success_at_none_events=%d "
               "parcel_callback_complete_success_at_idle_events=%d "
               "parcel_callback_complete_success_at_checking_for_update_events=%d "
               "parcel_callback_complete_success_at_update_available_events=%d "
               "parcel_callback_complete_success_at_downloading_events=%d "
               "parcel_callback_complete_success_at_verifying_events=%d "
               "parcel_callback_complete_success_at_finalizing_events=%d "
               "parcel_callback_complete_success_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_success_at_reporting_error_event_events=%d "
               "parcel_callback_complete_success_at_attempting_rollback_events=%d "
               "parcel_callback_complete_success_at_disabled_events=%d "
               "parcel_callback_complete_failure_at_none_events=%d "
               "parcel_callback_complete_failure_at_idle_events=%d "
               "parcel_callback_complete_failure_at_checking_for_update_events=%d "
               "parcel_callback_complete_failure_at_update_available_events=%d "
               "parcel_callback_complete_failure_at_downloading_events=%d "
               "parcel_callback_complete_failure_at_verifying_events=%d "
               "parcel_callback_complete_failure_at_finalizing_events=%d "
               "parcel_callback_complete_failure_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_failure_at_reporting_error_event_events=%d "
               "parcel_callback_complete_failure_at_attempting_rollback_events=%d "
               "parcel_callback_complete_failure_at_disabled_events=%d "
               /* phase67 kind x status 桶交叉 summary 同行 */
               "parcel_callback_complete_kind_named_at_none_events=%d "
               "parcel_callback_complete_kind_named_at_idle_events=%d "
               "parcel_callback_complete_kind_named_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_named_at_update_available_events=%d "
               "parcel_callback_complete_kind_named_at_downloading_events=%d "
               "parcel_callback_complete_kind_named_at_verifying_events=%d "
               "parcel_callback_complete_kind_named_at_finalizing_events=%d "
               "parcel_callback_complete_kind_named_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_named_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_named_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_named_at_disabled_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_none_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_idle_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_update_available_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_downloading_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_verifying_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_finalizing_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_http_aggregate_at_disabled_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_none_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_idle_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_update_available_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_downloading_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_verifying_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_finalizing_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_uma_sentinel_at_disabled_events=%d "
               "parcel_callback_complete_kind_http_base_at_none_events=%d "
               "parcel_callback_complete_kind_http_base_at_idle_events=%d "
               "parcel_callback_complete_kind_http_base_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_http_base_at_update_available_events=%d "
               "parcel_callback_complete_kind_http_base_at_downloading_events=%d "
               "parcel_callback_complete_kind_http_base_at_verifying_events=%d "
               "parcel_callback_complete_kind_http_base_at_finalizing_events=%d "
               "parcel_callback_complete_kind_http_base_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_http_base_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_http_base_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_http_base_at_disabled_events=%d "
               "parcel_callback_complete_kind_http_at_none_events=%d "
               "parcel_callback_complete_kind_http_at_idle_events=%d "
               "parcel_callback_complete_kind_http_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_http_at_update_available_events=%d "
               "parcel_callback_complete_kind_http_at_downloading_events=%d "
               "parcel_callback_complete_kind_http_at_verifying_events=%d "
               "parcel_callback_complete_kind_http_at_finalizing_events=%d "
               "parcel_callback_complete_kind_http_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_http_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_http_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_http_at_disabled_events=%d "
               "parcel_callback_complete_kind_flag_only_at_none_events=%d "
               "parcel_callback_complete_kind_flag_only_at_idle_events=%d "
               "parcel_callback_complete_kind_flag_only_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_flag_only_at_update_available_events=%d "
               "parcel_callback_complete_kind_flag_only_at_downloading_events=%d "
               "parcel_callback_complete_kind_flag_only_at_verifying_events=%d "
               "parcel_callback_complete_kind_flag_only_at_finalizing_events=%d "
               "parcel_callback_complete_kind_flag_only_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_flag_only_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_flag_only_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_flag_only_at_disabled_events=%d "
               "parcel_callback_complete_kind_unknown_at_none_events=%d "
               "parcel_callback_complete_kind_unknown_at_idle_events=%d "
               "parcel_callback_complete_kind_unknown_at_checking_for_update_events=%d "
               "parcel_callback_complete_kind_unknown_at_update_available_events=%d "
               "parcel_callback_complete_kind_unknown_at_downloading_events=%d "
               "parcel_callback_complete_kind_unknown_at_verifying_events=%d "
               "parcel_callback_complete_kind_unknown_at_finalizing_events=%d "
               "parcel_callback_complete_kind_unknown_at_updated_need_reboot_events=%d "
               "parcel_callback_complete_kind_unknown_at_reporting_error_event_events=%d "
               "parcel_callback_complete_kind_unknown_at_attempting_rollback_events=%d "
               "parcel_callback_complete_kind_unknown_at_disabled_events=%d "
               "%s\n",
               uk_ota_sname(s.current), uk_ota_sname(s.active), s.stage,
               s.applied, s.rejected, s.aborted, s.fallbacks, s.delta,
               s.post_ok, s.post_opt_fail, s.cow, s.minor_version,
               uk_ota_merge_name(s.merge_status), s.merge_progress,
               s.cow_compression, s.cow_size,
               uk_ota_cow_compressed(&s),
               s.cow_size - uk_ota_cow_compressed(&s),
               uk_ota_cow_merged(&s),
               s.cow_size - uk_ota_cow_merged(&s), s.payload_version,
               s.payload_manifest_size, s.n_manifest,
               s.manifest_total, s.n_extents, s.merge_failures,
               s.merge_retries, uk_ota_merge_backoff(&s), ff,
               s.n_src_parts, s.src_total, s.n_src_extents,
               s.src_read_bytes,
               s.src_read_extents, s.dst_write_bytes,
               s.dst_write_extents,
               uk_ota_merge_name(s.merge_cancelled_from),
               s.merge_discarded_bytes, s.paired_ops,
               s.paired_src_bytes, s.paired_dst_bytes,
               uk_ota_cow_total_blocks(&s),
               s.cow_retained_blocks, s.cow_discarded_blocks, cf,
               s.merge_cancelled_from &&
               s.merge_discarded_bytes ==
                   s.cow_size - uk_ota_cow_merged(&s),
               s.parcel_ok, s.parcel_rejected, s.parcel_bytes,
               s.parcel_objects, s.parcel_fds,
               s.parcel_last_code[0] ? s.parcel_last_code : "none",
               s.parcel_payload_ok, s.parcel_payload_bytes,
               s.parcel_payload_last_offset,
               s.parcel_payload_last_size, s.parcel_metadata_size,
               s.parcel_hash_verified, /* phase49 */
               s.parcel_file_hash[0] ? s.parcel_file_hash : "none",
               s.parcel_metadata_hash[0] ?
                   s.parcel_metadata_hash : "none",
               s.parcel_callback_bound, /* phase50 */
               s.parcel_callback_id[0] ?
                   s.parcel_callback_id : "none",
               s.parcel_callback_pid, s.parcel_callback_uid,
               s.parcel_callback_binds,
               s.parcel_callback_unbinds,
               s.parcel_callback_status_events, /* phase51 */
               s.parcel_callback_complete_events,
               s.parcel_callback_deaths,
               s.parcel_callback_last_status,
               s.parcel_callback_last_progress_permille,
               s.parcel_callback_last_error_code,
               uk_ota_callback_status_name( /* phase52 */
                   s.parcel_callback_last_status),
               uk_ota_callback_error_name(
                   s.parcel_callback_last_error_code),
               s.parcel_callback_replacements, /* phase53 */
               s.parcel_callback_last_replaced_id[0] ?
                   s.parcel_callback_last_replaced_id : "none",
               s.parcel_callback_last_progress_micro, /* phase54 */
               s.parcel_callback_progress_float_events,
               s.parcel_callback_last_error_base_code, /* phase55 */
               s.parcel_callback_last_error_flags[0] ?
                   s.parcel_callback_last_error_flags : "none",
               s.parcel_callback_error_flag_events,
               s.parcel_callback_last_error_http_status, /* phase56 */
               s.parcel_callback_error_http_events,
               uk_ota_error_kind( /* phase61 */
                   s.parcel_callback_last_error_code),
               s.parcel_callback_error_kind_events[0], /* phase62 */
               s.parcel_callback_error_kind_events[1], /* phase62 */
               s.parcel_callback_error_kind_events[2], /* phase62 */
               s.parcel_callback_error_kind_events[3], /* phase62 */
               s.parcel_callback_error_kind_events[4], /* phase62 */
               s.parcel_callback_error_kind_events[5], /* phase62 */
               s.parcel_callback_error_kind_events[6], /* phase62 */
               s.parcel_callback_complete_success_events,
               s.parcel_callback_complete_failure_events,
               uk_ota_complete_result( /* phase63 */
                   s.parcel_callback_last_error_code),
               s.parcel_callback_status_value_events[0], /* phase64 */
               s.parcel_callback_status_value_events[1], /* phase64 */
               s.parcel_callback_status_value_events[2], /* phase64 */
               s.parcel_callback_status_value_events[3], /* phase64 */
               s.parcel_callback_status_value_events[4], /* phase64 */
               s.parcel_callback_status_value_events[5], /* phase64 */
               s.parcel_callback_status_value_events[6], /* phase64 */
               s.parcel_callback_status_value_events[7], /* phase64 */
               s.parcel_callback_status_value_events[8], /* phase64 */
               s.parcel_callback_status_value_events[9], /* phase64 */
               s.parcel_callback_complete_at_status_events[0], /* phase65 */
               s.parcel_callback_complete_at_status_events[1], /* phase65 */
               s.parcel_callback_complete_at_status_events[2], /* phase65 */
               s.parcel_callback_complete_at_status_events[3], /* phase65 */
               s.parcel_callback_complete_at_status_events[4], /* phase65 */
               s.parcel_callback_complete_at_status_events[5], /* phase65 */
               s.parcel_callback_complete_at_status_events[6], /* phase65 */
               s.parcel_callback_complete_at_status_events[7], /* phase65 */
               s.parcel_callback_complete_at_status_events[8], /* phase65 */
               s.parcel_callback_complete_at_status_events[9], /* phase65 */
               s.parcel_callback_complete_at_status_events[10], /* phase65 */
               s.parcel_callback_complete_result_at_status_events[0][0], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][1], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][2], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][3], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][4], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][5], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][6], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][7], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][8], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][9], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[0][10], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][0], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][1], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][2], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][3], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][4], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][5], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][6], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][7], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][8], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][9], /* phase66 */
               s.parcel_callback_complete_result_at_status_events[1][10], /* phase66 */
               s.parcel_callback_complete_kind_at_status_events[0][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[0][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[1][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[2][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[3][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[4][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[5][10], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][0], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][1], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][2], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][3], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][4], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][5], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][6], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][7], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][8], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][9], /* phase67 */
               s.parcel_callback_complete_kind_at_status_events[6][10], /* phase67 */
               prev);
        uk_ota_detail_line(&s);
    }
    free(buf); return rc;
}
#endif
