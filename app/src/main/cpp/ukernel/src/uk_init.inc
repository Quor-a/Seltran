/* uk_init.inc — init/服务完整面 (第十九阶段, 岡田 2026-12-29)。
 *
 * 模拟 PID1: guest 进程树的根。主进程 (pid1000, 终端 shell) 的
 * getppid=1、/proc/1/* 生成面、孤儿收养 (父退出子进程过继 init,
 * adopted 标记) 与自动回收 (adopted 进程退出不留 zombie, 同真
 * init wait 循环; shell 对非亲子 waitpid 得 ECHILD 同真语义)。
 * PID1 本体不占进程槽: 既有 ppid!=0 判子进程的路径不变, init
 * 是内核侧状态机而非 guest 线程, 如实登记不冒充 guest init 二进制。
 *
 * 服务面: 注册表 + 状态机 (inactive/active/failed) + 日志。
 * systemctl/service/rc-service/rc-update/journalctl 经 execve
 * dispatcher 自答 (batch-035/046 口径: 包管理/init 命令面在模拟
 * 内 dispatcher 分类, 不借宿主 systemd)。unit 文件真读 guest
 * /etc/systemd/system、/lib/systemd/system、/usr/lib/systemd/
 * system 的 *.service (ExecStart/Type/Restart/RemainAfterExit/
 * Description) 与 /etc/init.d/* 脚本。start 真 spawn: 新进程槽
 * (ppid=1, 独立 session/pgid, adopted) + 宿主线程跑 /bin/sh -c
 * ExecStart, stdout/stderr 入 memfs /var/log/<name>.log; stop 发
 * SIGTERM (ExecStop 有则先跑), restart=stop+start, Restart=
 * on-failure/always 退出后自动拉起 (上限 5 次防风暴)。enable/
 * disable 落 memfs /run/uk-init/enabled/<name> 标记 (persist
 * overlay 开启时随上层持久)。phase21: ExecStartPost/
 * ExecStopPost/ExecReload 真执行, Conflicts 启动前停冲突单元,
 * Before 登记排序。phase22: ExecCondition (1..254 跳过非失败,
 * >=255 失败) 与 ExecStartPre 多行顺序真跑, OnFailure= 失败后
 * 拉起 (另起线程等锁), reset-failed/try-restart/
 * reload-or-restart 动词。phase23: OnSuccess= 成功退出后拉起,
 * ExecStartPost/ExecStop/ExecStopPost 多行顺序真跑 (Stop/
 * StopPost 失败也跑完余行), 多行/列表空赋值重置 (同 systemd),
 * FailureAction=/SuccessAction= 只登记明说不执行 (ukernel 内
 * 无宿主 reboot/poweroff, 不假成功)。phase24: ExecReload 多行
 * 顺序真跑 ('-' 逐行忽略, 失败即停), ExecStart 多行仅
 * Type=oneshot 顺序真跑 (逐行 '-' 忽略, 非 '-' 失败停余行),
 * 非 oneshot 多条 ExecStart 按 systemd 拒绝启动 (空赋值重置
 * 可清表覆盖)。phase25: 单行 ExecStart '-' 失败忽略 (判成功,
 * 不触发 on-failure 重启/OnFailure), SuccessExitStatus= 成功
 * 退出码表, Restart=on-success + RestartSec= 重启延迟 (默认
 * 100ms 同 systemd, 延迟中 stop 可取消), KillSignal= 停服信号
 * + TimeoutStopSec= 超时升级 SIGKILL (SendSIGKILL=no 不升级;
 * 未设 TimeoutStopSec 保持旧有界等待不升级, 如实登记),
 * KillSignal/时间/SuccessExitStatus 非法值拒绝启动不假成功。
 * phase26: StartLimitBurst=/StartLimitIntervalSec= 启动限流
 * (显式配置才生效, 窗口内启动次数达 burst 拒绝并 failed,
 * reset-failed 清窗口; systemd 默认 5/10s 未套用如实登记,
 * 旧重启上限 5 次保留), StartLimitAction= 只登记不执行,
 * RestartSteps=/RestartMaxDelaySec= 重启延迟指数退避封顶。
 * phase27: WatchdogSec= 看门狗 (监控线程超时 SIGABRT, 宽限后
 * SIGKILL 升级, Result=watchdog), systemd-notify 命令面
 * (READY=/WATCHDOG=/STATUS=/STOPPING=, 按调用进程祖先链归属
 * 服务, NotifyAccess=none 拒绝; NOTIFY_SOCKET socket 面 phase28
 * 如实登记), Type=notify 等 READY (TimeoutStartSec= 超时
 * 杀主进程 failed), Restart=on-watchdog/on-abnormal/on-abort
 * 分类 (信号死按 shell 128+sig 口径)。phase28: NOTIFY_SOCKET
 * socket 面 (/run/systemd/notify dgram 数据报同归属同应用,
 * RELOADING=1 清 ready) + 服务环境注入 NOTIFY_SOCKET/
 * WATCHDOG_USEC/WATCHDOG_PID。phase29: INVOCATION_ID
 * (每次主进程启动新 32hex, 环境注入 + show InvocationID=)
 * + EXTEND_TIMEOUT_USEC= 真延期 (启动等待与看门狗截止
 * 取 max(原截止, now+usec), 非法值 journal 不应用)。
 * phase30: EXTEND 延期扩到停止宽限 (TimeoutStopSec 截止
 * 取 max(原截止, extend_until_ms), 停止中再 EXTEND 亦
 * 生效, 看门狗 SIGKILL 宽限同口径) + NotifyAccess=
 * main/exec 区分 (main 拒 helper/Exec* 控制进程树通知,
 * exec/all 接受; all 的 cgroup 全员口径无 cgroup 载体,
 * 仍限主+helper 树登记)。phase31: INVOCATION_ID journal
 * 绑定 (日志行记录时刻 unit/invocation 快照, journalctl
 * _SYSTEMD_INVOCATION_ID=/_SYSTEMD_UNIT=/--invocation=
 * 字段匹配过滤, 未知字段无命中; invocation 生成前移
 * start 入口, ExecStartPre helper 同代同值)。phase32:
 * 服务 stdout 日志按代次绑定 (start 入口记录
 * /var/log/<name>.log 起始偏移 + 最近 8 代 invocation
 * 历史环, journalctl -u <unit> --invocation=<id|0|-1>
 * 只出该代 stdout 切片; --invocation 相对代次 0=最新
 * -1=上一代, 配 _SYSTEMD_UNIT= 按该 unit 历史解析,
 * 无 unit 按 journal 快照最近不同 invocation 解析;
 * 越界/非法/错 id -- No entries -- 不假装全量)。
 * phase33: MAINPID=/ERRNO= 真应用 (MAINPID 校验目标为
 * 本服务主/helper 树后代且非他服务主/helper, 换主后旧主
 * 退出不转状态, 新主退出由监控线程按同 Restart/Result
 * 口径转状态, stop/watchdog 随新主; ERRNO 存储并
 * status/show 展示, 新代清零; BUSERROR/FDSTORE 仍登记)。
 * phase34: BUSERROR= 真应用 (D-Bus error name 校验存储,
 * status/show BusError=, 新代清零, 非法 journal 不应用);
 * FDSTORE 真链: FileDescriptorStoreMax= 配置 (默认 0 拒存),
 * NOTIFY_SOCKET SCM_RIGHTS + FDSTORE=1/FDNAME= 存 fd
 * (上限 min(max,8) 槽, 超限/无配置拒绝释放不假存),
 * 下代主进程 fd 3.. 安装 + LISTEN_FDS/LISTEN_PID/
 * LISTEN_FDNAMES 环境, FDSTOREREMOVE=1+FDNAME= 按名移除,
 * systemctl stop 清 store (自动/手动 restart 保留),
 * 命令面 FDSTORE 无 ancillary 明确拒绝。phase35:
 * FileDescriptorStorePreserve= yes/no/restart 三态。
 * phase36: Type=forking + PIDFile= 真落地 (start 等父
 * 进程退出, 读 PIDFile 校验 daemon 为本代候选血统后
 * 换主 + mainmon 监控, 无 PIDFile 唯一存活候选猜主;
 * PIDFile 缺失/坏 pid/父失败 start 失败 failed 并清理
 * 候选 daemon 不留孤儿; PIDFile 相对路径 config_bad)。
 * phase37: KillMode= control-group (默认, KillSignal 发
 * 主进程+同组子进程, 组收集走 pgid/血统/fork 候选近似
 * cgroup) / process (只主进程) / mixed (KillSignal 只
 * 主进程, TimeoutStopSec 超时后 FinalKillSignal 发组内
 * 剩余) / none (只跑 ExecStop 不发信号, 单元 inactive
 * 进程存活); FinalKillSignal= 超时升级信号 (默认
 * SIGKILL, SendSIGKILL=no 不升级); 非法值 config_bad。
 * phase38: watchdog 宽限升级接 KillMode/FinalKillSignal/
 * SendSIGKILL (cg/mixed 发组内剩余, process 只主进程,
 * none 不发; SendSIGKILL=no 不升级)。phase39: 主进程
 * 退出后剩余进程清理接 KillMode (自然退出/watchdog
 * SIGABRT 即退/换主后新主退出同面, 非 stop 主动停、
 * 非 RemainAfterExit 成功时 cg/mixed 剩余收 KillSignal,
 * 宽限后 FinalKillSignal 升级, process/none 存活;
 * notify/forking 启动超时与 ExecStartPost 失败的启动
 * 清理同口径强制面)。phase40: RemainAfterExit 主退后
 * remain 快照 (旧主 pid/pgid) 载体, systemctl stop 组面
 * 可达剩余子进程并转 inactive (此前 main_pid 已清不可达)。
 * phase42: cgroup 成员标记载体 (uk_proc.svc_cg, spawn
 * 盖章/fork 继承/setsid 不清/代次编码), 组收集按标记达
 * setsid/双 fork 孤儿 (phase37 登记边界销账); 旧代标记
 * 不入新代组面。phase43: NotifyAccess=all cgroup 全员
 * 口径 (本代成员孤儿通知接受, exec/main 拒孤儿, 旧代
 * 标记拒, phase30 登记边界销账) + MAINPID= 目标为本代
 * cgroup 成员可换主。phase44: .timer 单元真落地
 * (OnActiveSec/OnBootSec 单调触发、Unit= 目标默认同名
 * service、RemainAfterElapse、list-timers, timer/service
 * 同名注册表分 kind 不串; OnCalendar/Persistent 仍登记)。
 * phase45: timer OnStartupSec/OnUnitActiveSec/
 * OnUnitInactiveSec 重复触发 + AccuracySec 解析展示。未知服务确定失败 (systemctl 5/
 * status 4), 不假成功。SELinux 只放行不变。
 * phase47: RandomizedDelaySec/FixedRandomDelay 真延迟
 * (名字哈希抽 [0,值], fixed 每轮同值) + AccuracySec
 * 合并窗口取末端 + OnCalendar ~月末倒数/@epoch/UTC
 * 后缀。命名时区/guest TZ 仍登记。
 * phase48: OnCalendar 命名时区真落地 (自有 TZif v1-v4
 * 解析, 转换表+DST 偏移, 别名+时区形, 未知区/穿越响亮
 * 拒; 区数据 $UK_TZDIR/$TZDIR//usr/share/zoneinfo,
 * Android 单文件 tzdata 与 guest TZ 仍登记)。
 * phase49: TZif POSIX 尾串末转后真求值 + 固定年份搜索
 * 基点跳转。
 * phase50: DST 空缺墙钟跳过不平移、重叠取首次出现
 * (systemd-analyze 实测口径), 本地时区同口径往返校验。
 * phase51: guest 本地时区真建模 (无时区后缀 OnCalendar
 * 按 guest /etc/localtime TZif 副本/符号链接目标, 次
 * /etc/timezone 区名求值; 坏文件回 UTC 不继承宿主;
 * 全无才回宿主 localtime。TZ 环境不影响 system timer,
 * 同 systemd; Android 单文件 tzdata 仍登记)。
 * phase52: guest 自带 zoneinfo 优先 + localtime 任意
 * guest TZif 链接跟随。
 * phase53: OnCalendar 命名区解析期校验同 guest 优先
 * (uk_cal_parse/uk_svc_parse 透传 kernel 上下文, guest
 * 独有区名不再因宿主无同名被拒; 坏/缺仍响亮拒)。
 * phase54: Android 单文件 tzdata 真解析 (guest
 * /system/usr/share/zoneinfo/tzdata、APEX etc/tz/tzdata、
 * /usr/share/zoneinfo/tzdata, 首个存在者权威坏/缺区
 * 响亮拒不回落宿主; 宿主 $UK_TZDATA 与同路径单文件面)。
 * phase55: /data 更新覆盖序 (current/直放更新优先于
 * 出厂面, 首个存在者权威, 删更新后低层恢复)。
 * phase56: tzdata 索引严格升序校验 + zonetab 文本真
 * 解析校验 (zone.tab 形行第三字段区名须在索引内,
 * 坏 zonetab/未排序索引整库响亮拒不回落)。
 * phase57: zonetab 国家码/坐标形 + 重复区校验
 * (第一字段恰 2 位大写、第二字段坐标形与范围、
 * 第三字段区名 zonetab 内不重复)。
 * phase58: zonetab 第四字段注释形校验 (数据行至多
 * 四字段, 第四字段在场须非空且首尾非空格)。
 * phase59: tzdata 索引区名 + zonetab 第三字段区名形
 * 校验 (同 uk_tz_name_ok: 无穿越/双斜杠/首尾斜杠/
 * 空格/反斜杠等不可达名, 任一坏整库响亮拒)。
 * phase60: tzdata 全索引区本体 TZif 校验 (每条索引
 * 本体同 uk_tz_parse_buf 解析, 非目标区本体坏亦整库
 * 响亮拒, 不因目标区本体完好放行)。
 * phase61: TZif 本体尾部/缩写面严格校验 (v1 恰 need
 * 结束, v2+ 恰 \n<POSIX footer>\n 结束无尾随垃圾,
 * ttinfo abbrind 在 charcnt 内、abbrev 末字节 NUL、
 * isdst 恰 0/1、头保留字节全零、第二头版本同首头;
 * 任一坏整库/整文件响亮拒)。
 * phase62: TZif leap 秒记录与 std/wall、UT 指示面
 * 严格校验 (RFC 8536/9636 公开格式面): isstd/isut
 * 计数恰 0 或 typcnt, 指示字节恰 0/1, UT 指示为 1
 * 须同型 std 指示为 1; leap occurrence 首条非负且
 * 严格升序, correction 首条恰 +-1 (v4 截断表除外),
 * 相邻恰差 +-1 (v4 末条同 correction 为表过期形
 * 除外)。宿主 zoneinfo 499 文件两遍实证指示面同形
 * (leap 面宿主无 right/ 文件, 按规范形合成门禁)。
 * 任一坏整库/整文件响亮拒。
 * phase63: leap occurrence 月末对齐校验——occurrence
 * 为 leap 计时面时刻: 正 leap occ=次月首 POSIX 时刻
 * +corr-1, 负 leap occ=次月首+corr (宿主 zic -L
 * leapseconds 实证: 78796800/1、94694401/2, 负形
 * 94694400/0); 反推次月首须恰 UTC 月首 00:00:00。
 * v4 截断表首条 delta 未知双候选任一对齐放行, v4
 * 末条同 correction 过期形 occurrence 为过期时刻
 * 豁免对齐。任一坏整库/整文件响亮拒。
 * phase64: tzdata 数据段条目几何与 raw 偏移对账——
 * 条目区间除完全相同 (别名共享同一本体) 外不得重叠
 * (部分重叠/包含/同起异长皆拒), 唯一区间并集须恰
 * 满数据段 (首/中/尾间隙皆拒); 每条 raw UTC 偏移
 * 须等于其本体某个 ttinfo 类型偏移 (旧面只验范围,
 * 与本体无关的 raw 仍整库放行)。任一坏整库响亮拒。
 * phase65: raw 偏移标准面 + 头段几何 exact——raw 为
 * 标准偏移 (不含 DST 调整), 本体有 isdst=0 类型时
 * raw 须等于某个标准型偏移 (Berlin raw=7200 纯 DST
 * 型旧面放行, 本轮整库拒; 历史标准型 3208 仍认,
 * 不冒充现行标准真值判定); 本体无标准型时维持
 * phase64 任一类型口径不误拒 (宿主 zoneinfo 499
 * 文件实证皆有标准型)。头版本串须 IANA 形
 * [0-9]{4}[a-z] (旧面任意可打印), 索引偏移须恰 24
 * (头与索引间填充间隙旧面放行)。任一坏整库响亮拒。
 * phase66: raw 现行标准真值 + zonetab 非空面——本体
 * 带 POSIX footer 时 raw 须恰等于 footer 标准偏移
 * (生成器 rawOffset 现行标准口径; Berlin 历史标准型
 * 3208 旧面放行本轮拒, 现行 3600 认; 宿主 499 文件
 * footer 标准偏移实证皆在标准型内); 无 footer 维持
 * phase65 口径。zonetab 须至少一行数据行且末字节
 * LF (空/纯注释/纯空行/无末 LF 旧面放行)。任一坏
 * 整库响亮拒。
 * phase67: POSIX footer 全文法 + DST/标准型对账——
 * footer 须全文法合法 (std [dst [offset],start,end],
 * 规则日/时刻/基准同求值面口径, 尾随垃圾/DST 无
 * 规则/坏规则旧面只看标准前缀全放行); footer 标准
 * 偏移须有 isdst=0 类型、DST 偏移 (显式或标准+1h
 * 隐式) 须有 isdst=1 类型 (宿主 zoneinfo 非链接
 * 447 文件实证全对上, 含 Dublin 负 DST 形)。任一
 * 坏整库响亮拒。
 * phase68: footer 缩写与类型 abbrev 三元组对账——
 * 标准缩写须有 (标准偏移,isdst=0,同缩写) 类型、
 * DST 缩写须有 (DST 偏移,isdst=1,同缩写) 类型
 * (<-03> 括号形去括号与本体 -03 对账; 宿主 447
 * 文件实证三元组全对上)。旧面只对账偏移+isdst,
 * XET-1CEST/CEST-1CEST/cet 小写等缩写冒充全放行。
 * 任一坏整库响亮拒。
 * phase69: footer 规则与转换表末段一致性——DST
 * footer 有效末转换 (末条 2147483647 哨兵取前条)
 * 须恰为 footer 规则生成的 start/end 事件且类型
 * 三元组对齐, std-only footer 末转换类型须为标准
 * 三元组 (宿主 447 文件实证 DST 125/125 精确、
 * std 290/290 末型标准)。旧面规则月/时漂移与
 * 规则互换全放行。任一坏整库响亮拒。
 * phase70: abbrev 串本身形制——两遍每型引用缩写
 * 须长 3..16 且字符集恰 [A-Za-z0-9+-] (宿主
 * zoneinfo 非链接 447 文件 5001 型实证长 3..5、
 * 字符集同此、无空串; <-03>/+1245/ChST 形皆在
 * 集内)。旧面只验 abbrind<charcnt 与段末 NUL,
 * 空串/1-2 字/超长/空格/控制/高位/斜杠缩写全
 * 放行。任一坏整库/整文件响亮拒。
 * Init phase71: abbrev 段覆盖——两遍段内每字节须
 * 被某型引用串 (abbrind..NUL) 覆盖 (宿主 447 文件
 * 894 段实证全覆盖、无双 NUL; 后缀共享 AHST/HDT
 * 与重复引用为真实合法形)。旧面未引用尾/前/中间
 * 串、控制字节、单字间隙、双 NUL 全放行。任一坏
 * 整库/整文件响亮拒。
 * Init phase72: abbrev 去重规范形——两型 abbrind
 * 不同而引用串全等 (同串两偏移各一份副本) 整库
 * 拒 (宿主 894 段实证零例; 排列序无规范: 型首现
 * 序非偏移序 18 段、偏移序非字母序 790 段、后缀
 * 串单独副本 LMT/PLMT 6 段、后缀共享 AHST/HST
 * 2 段皆合法不执法)。旧面副本串每字节都被引用,
 * 覆盖执法下全放行。任一坏整库/整文件响亮拒。
 * Init phase73: footer 缩写名形制——裸名须 >=3
 * 字母、括号形内串须 >=3 且字符集恰
 * [A-Za-z0-9+-] (宿主 447 文件 footer 实证裸名
 * 长 3..4、括号内长 3/5 同字符集; glibc TZ 求值
 * 实测裸 1-2 字/空名/括号内 1-2 字/空格下划线
 * 斜杠皆整串无效)。旧面 pname 任意长全接受,
 * tzdata 靠 phase68/70 间接挡, 独立 TZif 求值面
 * 短名/空名/坏字符集 footer 直接生效冒充。
 * Init phase74: 独立 TZif footer 对账求值——
 * phase67-69 全文法/三元组/末转换对账原只在
 * tzdata 路径执法, 独立 TZif (guest zoneinfo/
 * localtime 副本) 文法合法但与类型表不一致的
 * footer (偏移/缩写无对应型、隐式 DST 无 DST
 * 型、std-only 末型 DST、末转换漂移/互换) 旧面
 * 直接求值冒充。parse_buf 计算 posix_ok 同
 * tzdata 口径, 求值面仅对账通过才用 footer,
 * 不对账回落类型表 (同 phase73 坏名回落, 区不
 * 失效); tzdata 面仍见原串整库拒不被隐藏。
 * Init phase75: zonetab 第三字段长上限与索引 40B
 * 字段同口径 (恰 40 字符名索引无 NUL 可读可查,
 * AOSP ZoneInfoDB 读至 NUL 或满 40B; 旧面 zonetab
 * >=40 整库拒, 40 名被列出即整库坏与索引分叉;
 * 41+ 索引装不下仍整库拒)。
 * Init phase76: 整日跳过形 (Samoa 同形 -10 跳 +14)
 * 对拍揭真缺陷——pname 括号名长判 p-a>=5 差一,
 * 内串恰 3 字 (<+13>/<+14>/<ABC>/<-03>, 宿主
 * Apia/Etc/GMT-14 footer 实形) 全拒, tzdata 面
 * 整库坏、求值面 footer 失效; phase73 合法面回落
 * 偏移与期望同值掩盖。改 p-a>=4 (内串 >=3),
 * 内串 1-2 字仍拒。
 * Init phase77: zonetab 国家码 ISO 3166-1 alpha-2
 * 真实性——phase57 只查恰 2 位大写形, ZZ/XX/QQ
 * 等非 ISO 码旧面整库放行冒充; 改查官方 249 码
 * 表 (宿主 zone.tab 实证 247 码 + 无区 BV/HM),
 * 表外码整库响亮拒。UK/EU 等例外保留码不在表
 * 内同拒 (zone.tab 用 GB 不用 UK)。同轮修
 * systemctl 多 unit: 旧面只取首个 unit、余者
 * 静默忽略 (show a b c d 只出 a), 改逐 unit
 * 执行同 verb (真 systemd 语义), 未知 unit
 * 点名续跑余者。同轮修 init guest 读面
 * whiteout 不执法: 下层文件 guest rm 后
 * uk_init_read_guest_len2 仍直读宿主下层
 * (tzdata 删后仍权威、daemon-reload 不回落),
 * 改 memfs 未命中先查 whiteout 遮蔽回缺失。
 */
#define UK_NSVC 32
/* init-boot phase35: 单 .socket 各型监听合计上限
 * (stream/datagram/FIFO 同表, 旧上限 4 扩至 8) */
#define UK_SOCK_LISTEN_MAX 8
#define UK_INIT_LOG_LINES 128
/* phase46 OnCalendar 规格掩码: dow 0=Sun..6, mon 1..12,
 * dom 1..31, hour 0..23, min/sec 0..59; year 闭区间 */
typedef struct {
    uint32_t dow, dom, hour;
    uint16_t mon;
    uint64_t min, sec;
    int year_lo, year_hi;
    /* phase47: dom_end bit N = 月末倒数第 N 天 (~01=月末);
     * utc=1 按 UTC 求值; epoch>0 为 @epoch 绝对时刻形;
     * phase48: tz 非空为命名时区 (TZif 求值, 优先于 utc) */
    uint32_t dom_end;
    int utc;
    int64_t epoch;
    char tz[64];
} uk_cal_spec;
typedef struct {
    int used, state; /* 0 inactive 1 active 2 failed */
    int enabled, remain, stopping, restarts, starting;
    /* 多行命令 '-' 逐行判定; 单行 ExecStart '-' 存 start_ignore */
    int onfailure_fired, onsuccess_fired, start_ignore;
    int kill_signal, timeout_stop_ms, send_sigkill, restart_ms;
    /* phase37 KillMode/FinalKillSignal: kill_mode 默认
     * control-group, final_kill_signal 默认 SIGKILL(9) */
    char kill_mode[16];
    int final_kill_signal;
    int start_limit_burst, start_limit_interval_ms;
    int restart_steps, restart_max_delay_ms, start_hist_n;
    int64_t start_hist[16];
    int watchdog_ms, timeout_start_ms, notify_ready, watchdog_fired;
    int64_t last_watchdog_ms, extend_until_ms;
    char invocation_id[33];
    /* phase32 代次历史环 (最近 8 代): invocation id +
     * 该代 stdout 日志起始偏移; inv_hist_n 为总代数 */
    char inv_hist_id[8][33];
    uint32_t inv_hist_off[8];
    int inv_hist_n;
    char notify_access[16], notify_status[128], result[24];
    int notify_errno; /* phase33 ERRNO= 存储展示 */
    char notify_buserror[128]; /* phase34 BUSERROR= 存储展示 */
    /* phase34 FDSTORE: 存 fd 副本 (pass ref 所有权转入),
     * 下代主进程 fd 3.. 安装时另 +ref, store 本体保留至
     * FDSTOREREMOVE/stop; 槽上限 8 (SCM pass 面同宽) */
    int fdstore_max, fdstore_n;
    int fdstore_preserve; /* phase35: 0=restart(默认) 1=yes 2=no */
    uk_fd fdstore[8];
    char fdstore_name[8][64];
    /* phase33 MAINPID 换主后新主退出记账: adopted 自动回收
     * 同步清槽, uk_init_on_proc_exit 先记 ec, 监控线程转状态 */
    int main_exited, main_exit_ec;
    uint32_t main_exit_pid;
    /* phase36 Type=forking: PIDFile 路径 + 本代父 pid +
     * 候选 daemon 血统表 (父/中间进程退出时在
     * uk_init_on_proc_exit 记录其子进程, 双 fork 传递) */
    char pid_file[160];
    /* Init phase79: Type=dbus 的 BusName= well-known
     * 名 (空=未设; 无 BusName 的 dbus 服务拒启) */
    char bus_name[128];
    /* Init phase80: Type=exec execve 结局 (主 spawn 清零;
     * 服务线程 execve 返回后记 1=已运行 2=exec 失败
     * 未运行, start 等待面据此与主进程 execed 判成败) */
    int exec_wait_state;
    /* init-boot phase43: WorkingDirectory= (空=缺省 /;
     * '-' 前缀缺失忽略; ~ 家目录启动期解析) */
    char work_dir[160]; int work_dir_ignore;
    /* init-boot phase48: RootDirectory= (空=外层根;
     * 主/helper root_prefix 切新根) + RootImage=
     * (解析/show, 镜像挂载未建启动响亮拒绝) */
    char root_dir[160], root_image[160];
    /* init-boot phase51: BindPaths/BindReadOnlyPaths 表
     * (src 外层绝对 -> dst 新根内绝对, ro 只读,
     * ignore='-' 前缀源缺失忽略; 空赋值重置本类) */
    char bind_src[4][160], bind_dst[4][160];
    int bind_ro[4], bind_ignore[4], bind_from_ro[4];
    int bind_n;
    /* init-boot phase44: Environment= 累积表 (空赋值重置,
     * 同名后者胜于注入面) + EnvironmentFile= 文件表
     * ('-' 前缀缺失忽略, 空赋值重置) */
    char svc_env[16][160]; int svc_env_n;
    char env_files[4][160]; int env_file_ignore[4];
    int env_file_n;
    int forking_done;
    uint32_t fork_parent;
    uint32_t fork_cand[16];
    int fork_cand_n;
    char start_limit_action[32];
    char success_exit[128], config_invalid[96];
    uint32_t main_pid, helper_pid;
    /* phase40 RemainAfterExit 主退快照: stop 组面载体 */
    uint32_t remain_main_pid, remain_pgid;
    /* phase42 cgroup 成员代次 (start 入口递增, 编入
     * uk_proc.svc_cg 标记; 旧代孤儿不入新代组面) */
    uint32_t cg_gen;
    int exit_status, helper_exit, helper_done;
    char name[64], desc[128], exec_start[512], exec_stop[512];
    char exec_pre[512], wants[256], requires[256], after[256];
    char exec_post[512], exec_stop_post[512], exec_reload[512];
    char exec_cond[512], on_failure[256], on_success[256];
    char failure_action[32], success_action[32];
    char conflicts[256], before[256];
    char wanted_by[128]; /* init-boot phase1: [Install] WantedBy= */
    /* init-boot phase47: [Install] DefaultInstance= (模板
     * 默认实例) / Alias= 别名表 / Also= enable 联动表 */
    char default_instance[64], aliases[256], also[256];
    /* phase44 .timer: 与同名 .service 分 kind 注册;
     * deadline/last 为单调 ms, gen 取消在途等待线程 */
    int is_timer, timer_on_active_ms, timer_on_boot_ms;
    int timer_on_startup_ms, timer_on_unit_active_ms;
    int timer_on_unit_inactive_ms, timer_accuracy_ms;
    int timer_remain;
    /* phase46 OnCalendar (至多 4 条, 空赋值重置) + Persistent */
    int timer_persistent, timer_cal_n;
    /* phase47 RandomizedDelaySec/FixedRandomDelay:
     * random_delay_ms 为本轮已抽延迟 (show 展示),
     * elapse_n 为已到期次数 (非 fixed 每轮换抽) */
    int timer_randomized_ms, timer_fixed_random;
    int timer_random_delay_ms, timer_elapse_n;
    int64_t timer_raw_deadline_ms;
    uk_cal_spec timer_cal[4];
    char timer_cal_text[160];
    uint32_t timer_gen;
    int64_t timer_deadline_ms, timer_last_ms;
    char timer_unit[64];
    /* init-boot phase18 .socket: 与同名 .service/.timer
     * 分 kind 注册; ListenStream unix 路径/abstract 真监听
     * (guest AF_UNIX 对象 + memfs socket 文件), 连接到达
     * 触发 Service= 目标 (默认同名 service)。sock_obj 为
     * k->socks 索引 (-1 无), gen 取消 watcher 线程,
     * seen_pending 防未 accept 连接重复触发。 */
    /* phase20: 多 ListenStream (重复行追加,
     * 空赋值全清) + RemoveOnStop/SocketMode。
     * phase21: ListenDatagram 同表混排 (sock_type 1=stream
     * 2=datagram), 空赋值只清本型。
     * init-boot phase35: 各型合计上限 4 -> 8
     * (UK_SOCK_LISTEN_MAX 单源, 平行数组同宽)。 */
    int is_socket, sock_backlog, sock_nlisten;
    int sock_obj[UK_SOCK_LISTEN_MAX],
        sock_seen_pending[UK_SOCK_LISTEN_MAX],
        sock_type[UK_SOCK_LISTEN_MAX];
    /* init-boot phase32: ListenFIFO 同表 type=3, sock_obj
     * 为 k->pipes 索引, sock_file 为 FIFO 节点 memfs
     * 条目 (-1 无); 其余型 sock_file 恒 -1。 */
    int sock_file[UK_SOCK_LISTEN_MAX];
    /* phase25: inet 形 family 2/10 + port (unix 形 1/0) */
    int sock_family[UK_SOCK_LISTEN_MAX],
        sock_port[UK_SOCK_LISTEN_MAX];
    /* Init phase93: ListenNetlink 型 6 同表 (family 名
     * 规范化 "name group" 存 sock_listen, sock_family=16,
     * sock_port=netlink protocol, 本数组=组播 group);
     * guest 内核仅 NETLINK_ROUTE(0) 回答, 其余 family
     * 启动响亮失败不冒充。 */
    int sock_remove_on_stop, sock_mode; /* mode -1=缺省0666 */
    /* Init phase92: DirectoryMode= 父目录创建 mode
     * (-1=缺省 0755 同 systemd.socket(5), 已存在目录
     * 不改 mode); Symlinks= 绑定后指向监听路径的
     * 符号链接表 (空格分隔绝对路径, 上限 4, 空赋值
     * 清表), RemoveOnStop=yes 停时同删链接。 */
    unsigned sock_nl_group[UK_SOCK_LISTEN_MAX];
    /* Init phase94: ListenMessageQueue 型 7 同表
     * (/name 单分量存 sock_listen, sock_obj=mq 对象
     * 索引); MaxMessages/MessageSize 0=未设
     * (缺省 10/8192 同 systemd.socket(5))。 */
    int sock_mq_maxmsg, sock_mq_msgsize;
    int sock_dir_mode;
    char sock_symlinks[4][128];
    int sock_nsymlinks;
    /* phase26: BindIPv6Only 0=default 1=both 2=ipv6-only;
     * FreeBind/ReusePort 布尔 (缺省 no, systemd 口径) */
    int sock_bind_v6only, sock_free_bind, sock_reuse_port;
    /* phase27: Broadcast/KeepAlive/NoDelay 布尔 (缺省 no);
     * BindToDevice 设备名 (空=不限, IFNAMSIZ 内) */
    int sock_broadcast, sock_keep_alive, sock_no_delay;
    char sock_bind_device[16];
    /* phase28: SendBuffer/ReceiveBuffer 字节 (0=未设);
     * KeepAliveTimeSec 秒 (0=未设); IPTTL 1..255 (0=未设);
     * IPTOS 0..255 / Priority 0..15 (-1=未设) */
    int sock_send_buffer, sock_recv_buffer;
    int sock_keep_alive_time, sock_ip_ttl;
    int sock_ip_tos, sock_priority;
    /* phase29: KeepAliveIntervalSec 秒/KeepAliveProbes
     * 1..32767/DeferAcceptSec 秒 (0=未设); TCPCork/
     * Transparent 布尔; Mark 0..4294967295 (-1=未设) */
    int sock_keep_alive_interval, sock_keep_alive_probes;
    int sock_tcp_cork, sock_defer_accept;
    int sock_transparent;
    long long sock_mark;
    /* init-boot phase30: TCPCongestion 算法名 (空=未设);
     * PassCredentials/PassSecurity 布尔 (AF_UNIX 面);
     * Timestamping 0=off 1=us 2=ns; SocketProtocol
     * 0=default 1=udplite 2=sctp 3=mptcp 4=mptcp-auto */
    char sock_tcp_congestion[16];
    int sock_pass_credentials, sock_pass_security;
    int sock_timestamping, sock_protocol;
    /* init-boot phase31: PassPacketInfo/
     * SELinuxContextFromNet 布尔; SmackLabel/IPIn/IPOut
     * 标签 (空=未设); PipeSize 字节 (0=未设) */
    int sock_pass_packet_info, sock_selinux_from_net;
    char sock_smack_label[64], sock_smack_ip_in[64],
         sock_smack_ip_out[64];
    long long sock_pipe_size;
    /* phase22: SocketUser/SocketGroup (名字或数字, 空=缺省
     * root); sock_uid/gid 启动期解析值, -1=未解析 */
    char sock_user[32], sock_group[32];
    int sock_uid, sock_gid;
    /* phase23: [Service] User=/Group=/SupplementaryGroups=
     * 服务进程凭据 (名字或数字, 空=缺省 root); svc_uid/gid
     * 启动期解析值 (-1=未解析), Group 未设时取 passwd 主组;
     * supp_gids 解析后补充组 (上限 32 同 uk_proc.groups);
     * svc_home/svc_shell passwd 同源供 env HOME/SHELL。 */
    char user[32], group[32], supp_groups[256];
    /* phase24: DynamicUser= 动态凭据: dyn_id 为已分配
     * uid=gid (61184..65519, -1=未分配, 重启稳定);
     * svc_user_name 解析后有效用户名供 env/show 同源。 */
    int dynamic_user, dyn_id;
    char svc_user_name[32];
    int svc_uid, svc_gid, supp_n;
    int supp_gids[32];
    char svc_home[128], svc_shell[64];
    uint32_t sock_gen;
    /* init-boot phase37 Accept=yes: sock_accept 每 stream
     * 连接 spawn 同名模板实例, sock_accept_seq 实例序号,
     * sock_max_conn 同时实例上限 (缺省 64 同 systemd);
     * accept_conn_obj 为待传已接受连接对象 (watcher 持
     * pending 引用, spawn 安装 +ref 后 watcher 放引用),
     * accept_conn_name 为 FDNAMES 名, remote_* 为 inet
     * 对端 REMOTE_ADDR/REMOTE_PORT 注入面。 */
    int sock_accept, sock_accept_seq, sock_max_conn;
    /* Init phase95: AcceptFileDescriptors= (缺省 no 同
     * systemd.socket(5)): no 时已接受连接复制到实例
     * stdin/stdout/stderr 且不注入 LISTEN_FDS, yes 时
     * 经 LISTEN_FDS 协议 fd3 传递。sock_accept_fds 为
     * socket 单元配置, accept_fds_inst 为 spawn 实例时
     * 从 socket 单元复制的当次口径。 */
    int sock_accept_fds, accept_fds_inst;
    /* Init phase96: StandardInput/Output/Error=
     * (systemd.exec(5) 子集, 空=未设): null/journal/
     * socket/inherit/file:/append:/truncate: 逐通道
     * 显式覆盖缺省与 Accept=no 连接面, 未设通道维持
     * phase95 口径。tty/data:/fd: 等未建面坏值响亮拒
     * 不静默吞。 */
    char std_in[160], std_out[160], std_err[160];
    /* init-boot phase38: MaxConnectionsPerSource= 每源 IP
     * 同时实例上限 (0=不限, 缺省 0 同 systemd); 实例侧
     * accept_remote_addr 为计数同源面。 */
    int sock_max_conn_per_source;
    /* Init phase90: TriggerLimitIntervalSec/Burst 触发
     * 限流 (显式配置才执法, 缺省 0=不限同 StartLimit
     * 口径登记; 任一为 0 关闭)。trig_window_ms 为
     * 当前窗口锚 (单调 ms, 0=未开窗), trig_count 为
     * 窗口内触发次数 (Accept=yes 逐连接 / 单服务
     * 每次 pending 回升各计一)。超 Burst socket 进
     * failed 释放监听; 窗口过期计数重置; start 清窗。 */
    int sock_trigger_burst, sock_trigger_interval_ms;
    int sock_trig_count;
    int64_t sock_trig_window_ms;
    /* Init phase91: ListenSpecial= 型 5 同表 (绝对路径
     * 特殊文件, systemd.socket(5)): 启动期真打开 guest
     * 文件节点 (sock_file=memfs 条目) 或合成设备
     * /dev/null|zero|full|random|urandom
     * (sock_file=-1, sock_obj=dev 码 0..4 同
     * UK_FD_DEVNULL 面); 服务主进程经 LISTEN_FDS
     * 得 O_RDWR 真 fd。不触发激活 (pending 恒 0,
     * 特殊文件无连接语义), Accept= 忽略同 FIFO。 */
    /* init-boot phase39: CollectMode= 0=inactive-or-failed
     * (缺省同 systemd) 1=inactive (failed 保留不回收);
     * 模板实例槽位压力下按此回收已退出实例。 */
    int collect_mode;
    /* init-boot phase40: 已应用 drop-in 路径表 (空格分隔,
     * 文件名升序, show/status DropInPaths 同源);
     * phase42 上限 128 个 drop-in 路径全表容纳扩 3072 */
    char dropins[3072];
    int accept_conn_obj;
    char accept_conn_name[64], accept_remote_addr[64];
    int accept_remote_port;
    char sock_listen[UK_SOCK_LISTEN_MAX][128],
         sock_service[64];
    /* init-boot phase19: FileDescriptorName= (LISTEN_FDNAMES
     * 对应名, 空=缺省 <名>.socket) */
    char sock_fdname[64];
    char type[16], restart[16], unit_path[160];
} uk_svc;
static uk_svc uk_svcs[UK_NSVC];
/* init-boot phase12: FDSTORE 存 fd 占用 automount idle
 * 卸载 (ukernel.c uk_automount_busy 前置声明): 服务存
 * fd 副本独立于进程 fd 表持有引用, 同 fd 面口径判定。 */
static const char *uk_init_fdstore_busy(uk_kernel *k,
                                        const uk_mount *m) {
    int i, j;
    for (i = 0; i < UK_NSVC; i++) {
        if (!uk_svcs[i].used) continue;
        for (j = 0; j < uk_svcs[i].fdstore_n && j < 8; j++)
            if (uk_automount_busy_one(k, m,
                                      &uk_svcs[i].fdstore[j]))
                return "fdstore";
    }
    return NULL;
}
/* CVE phase98: fdstore 存活持有扫描 (ukernel.c 前置
 * 声明): 全部服务 fdstore 存副本中找同 gen 持有者。
 * 只扫 fdstore_n 内条目 (FDSTOREREMOVE 压实后槽外
 * 残留副本不认, 防陈旧保活)。binder_dom>=0 只认
 * binder kind+该 domain; <0 认非 epoll kind。excl 为
 * 正在释放的副本本身。gen=0 无身份不认。只放行、
 * 写/读/删保留。 */
static uk_fd *uk_fdstore_holder98(uk_kernel *k, uint32_t gen,
                                  const uk_fd *excl,
                                  int binder_dom) {
    int i, j;
    (void)k;
    if (!gen) return NULL;
    for (i = 0; i < UK_NSVC; i++) {
        if (!uk_svcs[i].used) continue;
        for (j = 0; j < uk_svcs[i].fdstore_n && j < 8; j++) {
            uk_fd *f = &uk_svcs[i].fdstore[j];
            if (f == excl || !f->used || f->gen != gen)
                continue;
            if (binder_dom >= 0) {
                if (f->kind == UK_FD_BINDER &&
                    f->dev == (uint8_t)binder_dom)
                    return f;
            } else if (f->kind != UK_FD_EPOLL)
                return f;
        }
    }
    return NULL;
}
/* CVE phase103: fdstore 存副本文件条目持有扫描
 * (ukernel.c 前置声明): 全部服务 fdstore 存副本中
 * 找同文件条目持有者 (FILE 面, 或已删 FIFO 节点
 * PIPE 面同 uk_file_fd_refs 口径)。只扫 fdstore_n
 * 内条目, excl 为正在释放的副本本身不自认持有。 */
static int uk_fdstore_file_holder103(uk_kernel *k,
                                     uint32_t fi,
                                     const uk_fd *excl) {
    int i, j;
    if (fi >= UK_NFILE) return 0;
    for (i = 0; i < UK_NSVC; i++) {
        if (!uk_svcs[i].used) continue;
        for (j = 0; j < uk_svcs[i].fdstore_n && j < 8; j++) {
            uk_fd *f = &uk_svcs[i].fdstore[j];
            if (f == excl || !f->used || f->file != fi)
                continue;
            if (f->kind == UK_FD_FILE) return 1;
            if (f->kind == UK_FD_PIPE && k->files[fi].used &&
                (k->files[fi].mode & 0170000u) == 0010000u &&
                k->files[fi].fifo_pipe ==
                    (uint32_t)(f->obj + 1))
                return 1;
        }
    }
    return 0;
}
/* init-boot phase18: kind 0=service 1=timer 2=socket */
static int uk_svc_kind(uk_svc *s) {
    return s->is_socket ? 2 : s->is_timer ? 1 : 0;
}
static const char *uk_svc_kind_name(int kind) {
    return kind == 2 ? "socket" : kind == 1 ? "timer" : "service";
}
static const char *uk_svc_kind_suffix(int kind) {
    return kind == 2 ? ".socket" : kind == 1 ? ".timer" : "";
}
/* init-boot phase39: CollectMode 名与模板实例可回收判定
 * (systemd.unit(5)): inactive-or-failed 回收 inactive 与
 * failed, inactive 只回收 inactive (failed 保留供检查);
 * 仅模板实例 (<前缀>@<实例>)、非 active/starting/
 * stopping、无 main_pid、无 FDSTORE 存 fd 者可回收。 */
static const char *uk_collect_mode_name(uk_svc *s) {
    return s->collect_mode == 1 ? "inactive"
                                : "inactive-or-failed";
}
static int uk_svc_collectable(uk_svc *o) {
    const char *at;
    if (!o->used || uk_svc_kind(o) != 0) return 0;
    at = strchr(o->name, '@');
    if (!at || at == o->name || !at[1]) return 0;
    if (o->state == 1 || o->starting || o->stopping ||
        o->main_pid || o->fdstore_n > 0)
        return 0;
    if (o->state == 2 && o->collect_mode == 1) return 0;
    return o->state == 0 || o->state == 2;
}
/* phase21: 按型计数/首址 (show/status 展示同源) */
static int uk_sock_count_type(uk_svc *s, int type) {
    int q, n = 0;
    for (q = 0; q < s->sock_nlisten; q++)
        if (s->sock_type[q] == type) n++;
    return n;
}
/* phase26: BindIPv6Only 展示名同源 (status/show) */
static const char *uk_sock_v6only_name(uk_svc *s) {
    return s->sock_bind_v6only == 1 ? "both" :
           s->sock_bind_v6only == 2 ? "ipv6-only" : "default";
}
/* init-boot phase30: Timestamping/SocketProtocol 展示名
 * (status/show 同源) */
static const char *uk_sock_timestamping_name(uk_svc *s) {
    return s->sock_timestamping == 1 ? "us" :
           s->sock_timestamping == 2 ? "ns" : "off";
}
static const char *uk_sock_protocol_name(uk_svc *s) {
    return s->sock_protocol == 1 ? "udplite" :
           s->sock_protocol == 2 ? "sctp" :
           s->sock_protocol == 3 ? "mptcp" :
           s->sock_protocol == 4 ? "mptcp-auto" : "default";
}
static const char *uk_sock_first_type(uk_svc *s, int type) {
    int q;
    for (q = 0; q < s->sock_nlisten; q++)
        if (s->sock_type[q] == type) return s->sock_listen[q];
    return "";
}
/* init-boot phase19 socket activation 数据面: active .socket
 * 的监听对象归属其 Service= 目标 (缺省同名 service), 服务
 * 主进程 spawn 时快照装入 fd 3.. (socket fd 在前, FDSTORE
 * 存 fd 随后, 同 systemd LISTEN_FDS 序)。快照只构造 uk_fd
 * 描述 (ofd=-1, 安装面另分配), 引用计数由安装面 +ref,
 * socket 单元 stop 只放自身引用, 服务副本续持监听对象。
 * 名 = FileDescriptorName= 或缺省 <名>.socket。 */
/* init-boot phase36: 聚合上限 32 -> 64 (多 .socket 各 8 条
 * 聚合面), eligible 全计数经 total_out 回报, 超限调用方
 * journal 响亮登记不静默截断。 */
#define UK_LISTEN_MAX 64
static int uk_svc_listen_snapshot(uk_kernel *k, uk_svc *s,
                                  uk_fd *out,
                                  char names[][64], int max,
                                  int *total_out) {
    int i, j, n = 0, total = 0;
    if (total_out) *total_out = 0;
    if (uk_svc_kind(s) != 0) return 0;
    /* init-boot phase37: Accept=yes 实例只得已接受连接
     * fd (不传监听 socket, 同 systemd.socket(5)); 快照
     * 消费 accept_conn_obj 防 Restart 重装已关连接。 */
    if (s->accept_conn_obj >= 0) {
        int ao = s->accept_conn_obj;
        s->accept_conn_obj = -1;
        if (ao >= UK_NSOCK || !k->socks[ao].used ||
            !k->socks[ao].connected || max < 1) {
            if (total_out) *total_out = 1;
            return 0;
        }
        memset(&out[0], 0, sizeof(uk_fd));
        out[0].used = 1; out[0].kind = UK_FD_SOCK;
        out[0].obj = ao; out[0].ofd = -1;
        out[0].flags = 2u;
        out[0].ctx = k->pol ? uk_label_for_path(k->pol,
                                                "/dev/socket")
                            : k->curctx;
        snprintf(names[0], 64, "%s",
                 s->accept_conn_name[0] ? s->accept_conn_name
                                        : "connection");
        if (total_out) *total_out = 1;
        return 1;
    }
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *ss = &uk_svcs[i];
        const char *target;
        if (!ss->used || !ss->is_socket || ss->state != 1)
            continue;
        target = ss->sock_service[0] ? ss->sock_service
                                     : ss->name;
        if (strcmp(target, s->name)) continue;
        for (j = 0; j < ss->sock_nlisten; j++) {
        /* Init phase91: ListenSpecial 条目装特殊文件
         * 真 fd (O_RDWR 同 systemd 打开面): guest 文件
         * 节点走 UK_FD_FILE (服务真读/写本体), 合成
         * 设备走 UK_FD_DEVNULL dev 码面。 */
        if (ss->sock_type[j] == 5) {
            if (ss->sock_file[j] >= 0 &&
                (ss->sock_file[j] >= (int)UK_NFILE ||
                 !k->files[ss->sock_file[j]].used))
                continue;
            total++; if (n >= max) continue;
            memset(&out[n], 0, sizeof(uk_fd));
            out[n].used = 1; out[n].ofd = -1;
            out[n].flags = 2u; /* O_RDWR */
            if (ss->sock_file[j] >= 0) {
                out[n].kind = UK_FD_FILE;
                out[n].file = (uint32_t)ss->sock_file[j];
            } else {
                out[n].kind = UK_FD_DEVNULL;
                out[n].dev = (uint8_t)ss->sock_obj[j];
            }
            out[n].ctx = k->pol ? uk_label_for_path(
                                      k->pol, ss->sock_listen[j])
                                : k->curctx;
            if (ss->sock_fdname[0])
                snprintf(names[n], 64, "%s", ss->sock_fdname);
            else
                snprintf(names[n], 64, "%s.socket", ss->name);
            n++;
            continue;
        }
        /* Init phase94: ListenMessageQueue 条目装 mq fd
         * (O_RDWR 同 systemd mq_open 面, 服务真收消息) */
        if (ss->sock_type[j] == 7) {
            uk_extra_state *es =
                (uk_extra_state *)k->sys_extra;
            if (!es || ss->sock_obj[j] < 0 ||
                ss->sock_obj[j] >= UK_NMQ ||
                !es->mq[ss->sock_obj[j]].used)
                continue;
            total++; if (n >= max) continue;
            memset(&out[n], 0, sizeof(uk_fd));
            out[n].used = 1; out[n].ofd = -1;
            out[n].kind = UK_FD_MQ;
            out[n].obj = ss->sock_obj[j];
            out[n].flags = 2u; /* O_RDWR */
            out[n].ctx = k->pol ? uk_label_for_path(
                                      k->pol, "/dev/mqueue")
                                : k->curctx;
            if (ss->sock_fdname[0])
                snprintf(names[n], 64, "%s", ss->sock_fdname);
            else
                snprintf(names[n], 64, "%s.socket", ss->name);
            n++;
            continue;
        }
        /* init-boot phase32: FIFO 条目装 pipe fd (RDWR,
         * 同 systemd O_RDWR|O_NONBLOCK 持有面; 服务真读
         * 消费, fstat 回 FIFO 节点 mode/属主) */
        if (ss->sock_type[j] == 3) {
            if (ss->sock_obj[j] < 0 ||
                ss->sock_obj[j] >= UK_NPIPE ||
                !k->pipes[ss->sock_obj[j]].used)
                continue;
            total++; if (n >= max) continue; /* init-boot phase36 */
            memset(&out[n], 0, sizeof(uk_fd));
            out[n].used = 1; out[n].kind = UK_FD_PIPE;
            out[n].obj = ss->sock_obj[j]; out[n].ofd = -1;
            out[n].file = ss->sock_file[j] >= 0
                              ? (uint32_t)ss->sock_file[j] : 0;
            out[n].flags = 2u; /* O_RDWR */
            out[n].ctx = k->pol ? uk_label_for_path(
                                      k->pol, ss->sock_listen[j])
                                : k->curctx;
            if (ss->sock_fdname[0])
                snprintf(names[n], 64, "%s", ss->sock_fdname);
            else
                snprintf(names[n], 64, "%s.socket", ss->name);
            n++;
            continue;
        }
        if (ss->sock_obj[j] < 0 || ss->sock_obj[j] >= UK_NSOCK ||
            !k->socks[ss->sock_obj[j]].used ||
            !(k->socks[ss->sock_obj[j]].listening ||
              ((k->socks[ss->sock_obj[j]].type == 2 ||
                ss->sock_type[j] == 6) && /* Init phase93 */
               k->socks[ss->sock_obj[j]].bound)))
            continue;
        total++; if (n >= max) continue; /* init-boot phase36 */
        memset(&out[n], 0, sizeof(uk_fd));
        out[n].used = 1; out[n].kind = UK_FD_SOCK;
        out[n].obj = ss->sock_obj[j]; out[n].ofd = -1;
        out[n].flags = 2u; /* O_RDWR, 无 CLOEXEC/NONBLOCK */
        out[n].ctx = k->pol ? uk_label_for_path(k->pol,
                                                "/dev/socket")
                            : k->curctx;
        if (ss->sock_fdname[0])
            snprintf(names[n], 64, "%s", ss->sock_fdname);
        else
            snprintf(names[n], 64, "%s.socket", ss->name);
        n++;
        }
    }
    if (total_out) *total_out = total; /* init-boot phase36 */
    return n;
}
static char uk_boot_order[UK_NSVC][64];
static int uk_boot_order_kind[UK_NSVC];
static int uk_boot_order_n;
/* init-boot phase16: 真启动序登记 (phase15 边界销账:
 * 非 boot 自启服务补停序为注册表逆序非真实启动序)。
 * 全部 uk_svc_start 成功面 move-to-end: systemctl 拉起、
 * 依赖拉起、重启后均按最新启动完成序登记, 关机逆序
 * 停即后启动先停。停服不删登记 (关机按 state 过滤,
 * 重启 move-to-end 自然更新), 免关机迭代中改表。
 * phase17: 登记带 kind (timer/service 并行数组), 同名
 * .timer/.service 不再互相覆盖, 关机按 kind 查找逆停,
 * timer 以 name.timer 入登记行, service 裸名不变。
 * phase18: kind 扩 socket, 同名三 kind 各占一位。 */
static void uk_svc_order_record(uk_svc *s) {
    int i;
    for (i = 0; i < uk_boot_order_n; i++)
        if (!strcmp(uk_boot_order[i], s->name) &&
            uk_boot_order_kind[i] == uk_svc_kind(s)) {
            memmove(uk_boot_order[i], uk_boot_order[i + 1],
                    (size_t)(uk_boot_order_n - i - 1) * 64);
            memmove(&uk_boot_order_kind[i],
                    &uk_boot_order_kind[i + 1],
                    (size_t)(uk_boot_order_n - i - 1) *
                        sizeof(int));
            uk_boot_order_n--;
            break;
        }
    if (uk_boot_order_n < UK_NSVC) {
        snprintf(uk_boot_order[uk_boot_order_n], 64, "%s",
                 s->name);
        uk_boot_order_kind[uk_boot_order_n++] = uk_svc_kind(s);
    }
}
static char uk_init_log[UK_INIT_LOG_LINES][192];
/* phase31 journal 字段绑定: 每行并行记录 unit 名与记录
 * 时刻的 invocation_id 快照 (换代后旧行仍属旧代, 同真
 * journal _SYSTEMD_UNIT/_SYSTEMD_INVOCATION_ID 字段)。
 * 服务日志恒 "service <name> ..." 前缀, 据此归属;
 * 非服务行两字段空, 字段匹配不命中。 */
static char uk_init_log_unit[UK_INIT_LOG_LINES][64];
static char uk_init_log_inv[UK_INIT_LOG_LINES][33];
static int uk_init_log_head, uk_init_log_len;
static int uk_init_adopted_total, uk_init_reaped_total;
/* boot-chain e2e phase18: 分离后 PID1 表项全局 pid 注册表。
 * phase17 前服务 ppid 字面 1 (全局无此进程, /proc PPid
 * 视图 0)、孤儿过继 ppid=1000 挂 shell, 与 PID1 独立
 * 表项名实不符。rootfs-boot 分离定版时登记, 服务 spawn
 * 与孤儿过继同源取之; 未分离/表项失效回旧口径 fallback,
 * 不假挂。只放行, 写/读/删保留。 */
static uint32_t uk_bc18_pid1_global;
static uint32_t uk_bc18_adopt_ppid(uk_kernel *k,
                                   uint32_t fallback) {
    uk_proc *ip;
    if (!uk_bc18_pid1_global) return fallback;
    ip = uk_proc_find(k, uk_bc18_pid1_global);
    if (!ip || ip->ns_pid != 1 || ip->state == 3)
        return fallback;
    return uk_bc18_pid1_global;
}
static int64_t uk_init_boot_ms; /* phase44 OnBootSec 基准 */

static void uk_init_reset(void) {
    memset(uk_svcs, 0, sizeof(uk_svcs));
    memset(uk_init_log, 0, sizeof(uk_init_log));
    memset(uk_init_log_unit, 0, sizeof(uk_init_log_unit));
    memset(uk_init_log_inv, 0, sizeof(uk_init_log_inv));
    uk_init_log_head = uk_init_log_len = 0;
    uk_boot_order_n = 0;
    uk_init_adopted_total = uk_init_reaped_total = 0;
    uk_bc18_pid1_global = 0; /* boot-chain e2e phase18 */
    { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
      uk_init_boot_ms = (int64_t)ts.tv_sec * 1000 +
                        ts.tv_nsec / 1000000; }
}
static void uk_init_logf(const char *fmt, ...) {
    char buf[192]; va_list ap; struct timespec ts;
    int slot = uk_init_log_head, i;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    snprintf(uk_init_log[slot], 192, "[%lld.%03lld] init: %s",
             (long long)ts.tv_sec, (long long)(ts.tv_nsec / 1000000), buf);
    uk_init_log_unit[slot][0] = 0;
    uk_init_log_inv[slot][0] = 0;
    if (!strncmp(buf, "service ", 8)) {
        char name[64]; size_t nl = strcspn(buf + 8, " :");
        if (nl && nl < sizeof(name)) {
            memcpy(name, buf + 8, nl); name[nl] = 0;
            for (i = 0; i < UK_NSVC; i++)
                if (uk_svcs[i].used &&
                    !strcmp(uk_svcs[i].name, name)) {
                    snprintf(uk_init_log_unit[slot], 64,
                             "%s", name);
                    snprintf(uk_init_log_inv[slot], 33, "%s",
                             uk_svcs[i].invocation_id);
                    break;
                }
        }
    }
    uk_init_log_head = (slot + 1) % UK_INIT_LOG_LINES;
    if (uk_init_log_len < UK_INIT_LOG_LINES) uk_init_log_len++;
}

/* 孤儿进程组判定 (POSIX): 组内无成员的父进程在同 session 的
 * 其它进程组。孤儿组读/写控制终端、tcsetpgrp 回 EIO 不发信号,
 * 停止成员在成孤儿时收 SIGHUP+SIGCONT (uk_init_on_proc_exit)。 */
static int uk_pgrp_orphaned(uk_kernel *k, uint32_t pgid) {
    int i;
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *m = &k->procs[i], *par;
        if (!m->used || m->pgid != pgid || m->state == 3) continue;
        par = uk_proc_find(k, m->ppid);
        if (par && par->state != 3 && par->sid == m->sid &&
            par->pgid != pgid)
            return 0;
    }
    return 1;
}
/* DIRECT-EXEC-INIT61: 退出前孤儿判定 (p 已置 zombie,
 * 按存活计 p 本身与以 p 为父的成员)。宿主实测只在
 * 变孤儿转移时唤醒停止成员: 异组父 setsid 使组变
 * 孤儿不唤醒, 其后运行成员再退出 (组已孤儿) 亦不
 * 唤醒; 旧面只看退出后已孤儿误醒后者。 */
static int uk_pgrp_orphaned_before61(uk_kernel *k, uint32_t pgid,
                                     uk_proc *p) {
    int i;
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *m = &k->procs[i], *par;
        if (!m->used || m->pgid != pgid ||
            (m != p && m->state == 3)) continue;
        par = uk_proc_find(k, m->ppid);
        if (par && (par == p || par->state != 3) &&
            par->sid == m->sid && par->pgid != pgid)
            return 0;
    }
    return 1;
}

/* uk_proc_exit 钩子: 会话首领退出 SIGHUP 前台组; 子进程过继
 * init (adopted); 过继时已 zombie 者立即回收; 新成孤儿的停止
 * 进程组 SIGHUP+SIGCONT; adopted 进程退出自动回收不留 zombie。
 * 调用点在 p 置 zombie 后、关 fd 前 (uk_f_slice.inc)。 */
/* phase36: forking 候选血统记录。p 退出时若 p 是某
 * forking 服务本代父进程/已记录候选/父进程后代, 把 p
 * 的子进程记入候选表 (双 fork 中间进程先于父退出时
 * daemon 仍入表, 不靠事后 ppid 猜)。 */
static void uk_svc_fork_cand_add(uk_svc *s, uint32_t pid) {
    int i;
    if (!pid || pid == s->fork_parent) return;
    for (i = 0; i < s->fork_cand_n; i++)
        if (s->fork_cand[i] == pid) return;
    if (s->fork_cand_n < 16)
        s->fork_cand[s->fork_cand_n++] = pid;
}
static void uk_svc_fork_record_children(uk_kernel *k, uk_proc *p) {
    int i, j;
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *s = &uk_svcs[i];
        int hit = 0, depth;
        uint32_t walk;
        if (!s->used || s->state != 1 || s->forking_done ||
            strcmp(s->type, "forking") || !s->fork_parent)
            continue;
        if (p->pid == s->fork_parent) hit = 1;
        for (j = 0; !hit && j < s->fork_cand_n; j++)
            if (s->fork_cand[j] == p->pid) hit = 1;
        walk = p->ppid;
        for (depth = 0; !hit && depth < 32 && walk > 1; depth++) {
            uk_proc *wp;
            if (walk == s->fork_parent) { hit = 1; break; }
            wp = uk_proc_find(k, walk);
            if (!wp) break;
            walk = wp->ppid;
        }
        if (!hit) continue;
        for (j = 0; j < UK_NPROC; j++) {
            uk_proc *c = &k->procs[j];
            if (c->used && c != p && c->ppid == p->pid)
                uk_svc_fork_cand_add(s, c->pid);
        }
    }
}
static void uk_init_on_proc_exit(uk_kernel *k, uk_proc *p) {
    int i, ncand60 = 0, fg_sent60 = -1;
    uint32_t cand60[UK_NPROC + 1];
    uint8_t before61[UK_NPROC + 1]; /* INIT61 转移判定 */
    uk_svc_fork_record_children(k, p); /* phase36 血统先记 */
    /* DIRECT-EXEC-INIT60: p 退出可使候选组变孤儿:
     * p 自身组 (成员退出) 与 p 直接子进程所在组
     * (异组父退出)。旧面只查直接子进程本身停止,
     * 运行子进程的停止同组兄弟 (父在同组) 漏醒。 */
    cand60[ncand60++] = p->pgid;
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *c = &k->procs[i];
        if (c->used && c != p && c->ppid == p->pid)
            cand60[ncand60++] = c->pgid;
    }
    for (i = 0; i < ncand60; i++)
        before61[i] = (uint8_t)uk_pgrp_orphaned_before61(
            k, cand60[i], p);
    if (p->sid == p->pid && p->ctty >= 0 && p->ctty < UK_NTTY) {
        uk_tty *t = &k->ttys[p->ctty];
        if (t->session == (int)p->sid) {
            /* DIRECT-EXEC-INIT58: 宿主实测 fg 为首领自身组时
             * 同组成员亦收 SIGHUP (旧面排除 fg==首领 pgid
             * 致同组误活); fg 他组时只 fg 收, 后台/同组活。
             * 全会话失 ctty、session 释放供新首领再夺。 */
            if (t->fg_pgrp > 0) {
                fg_sent60 = t->fg_pgrp; /* INIT60 防孤儿面重发 */
                uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 1);
                uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 18);
            }
            t->session = -1; t->fg_pgrp = -1;
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used && k->procs[i].sid == p->sid)
                    k->procs[i].ctty = -1;
            uk_init_logf("session leader %u exited, SIGHUP fg pgrp", p->pid);
        }
    }
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *c = &k->procs[i];
        if (!c->used || c->ppid != p->pid || c == p) continue;
        /* boot-chain e2e phase18: 过继挂 PID1 表项 */
        c->ppid = uk_bc18_adopt_ppid(k, 1000);
        c->adopted = 1; uk_init_adopted_total++;
        uk_init_logf("adopted orphan pid=%u comm=%s", c->pid, c->comm);
        if (c->state == 3) { /* 过继时已 zombie: init 立即回收 */
            c->used = 0; uk_init_reaped_total++;
            uk_init_logf("reaped zombie pid=%u status=%d",
                         c->pid, c->exit_status);
        }
    }
    /* DIRECT-EXEC-INIT60: 过继后统一扫候选组: 已孤儿
     * 且有停止成员 -> 全组 SIGHUP+SIGCONT (含非直接
     * 子进程的停止兄弟; fg 已发组不重发; 每组一次)。
     * INIT61: 退出前已孤儿不唤醒, 只转移时唤醒。 */
    for (i = 0; i < ncand60; i++) {
        int j, dup = 0, stopped = 0;
        uint32_t pg = cand60[i];
        if (!pg || (int)pg == fg_sent60) continue;
        for (j = 0; j < i; j++)
            if (cand60[j] == pg) { dup = 1; break; }
        if (dup || before61[i] ||
            !uk_pgrp_orphaned(k, pg)) continue;
        for (j = 0; j < UK_NPROC; j++) {
            uk_proc *m = &k->procs[j];
            if (m->used && m != p && m->pgid == pg &&
                m->state == 2)
                stopped = 1;
        }
        if (!stopped) continue;
        uk_sig_send_pgrp(k, pg, 1);  /* SIGHUP */
        uk_sig_send_pgrp(k, pg, 18); /* SIGCONT */
        uk_init_logf("orphaned pgrp %u stopped: SIGHUP+SIGCONT",
                     pg);
    }
    /* phase33: 记账服务主进程退出 (MAINPID 换主后的新主
     * 无 svc 线程等它, adopted 回收清槽前先记 ec 供监控
     * 线程转状态; 原主正常路径线程已先清 main_pid 不命中) */
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *s = &uk_svcs[i];
        if (s->used && s->state == 1 && s->main_pid == p->pid) {
            int st = p->exit_status;
            s->main_exited = 1;
            s->main_exit_pid = p->pid;
            s->main_exit_ec = (st & 0x7f) == 0
                ? (st >> 8) & 0xff : 128 + (st & 0x7f);
        }
    }
    if (p->adopted) { /* init 自动回收, 不留 zombie */
        uk_init_reaped_total++;
        uk_init_logf("reaped pid=%u comm=%s status=%d",
                     p->pid, p->comm, p->exit_status);
        p->used = 0;
    }
}

/* ---- dispatcher 输出: 写当前进程 fd1 真对象 (pipe/tty/memfs) ---- */
static void uk_init_out(uk_kernel *k, const char *s) {
    uk_fd *f; size_t n = strlen(s);
    if (!n) return;
    f = &k->fds[1];
    if (f->used && f->kind == UK_FD_PIPE && f->obj >= 0 &&
        f->obj < UK_NPIPE) {
        uk_pipe *pp = &k->pipes[f->obj];
        uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                    (const uint8_t *)s, (uint32_t)n);
        uk_service_waiters(k);
    } else if (f->used && f->kind == UK_FD_PTY_SLAVE && f->obj >= 0 &&
               f->obj < UK_NTTY) {
        uk_tty_slave_write(k, &k->ttys[f->obj], (const uint8_t *)s,
                           (uint32_t)n);
    } else if (f->used && f->kind == UK_FD_FILE && f->file < UK_NFILE) {
        uk_file *mf = &k->files[f->file];
        if ((f->flags & 0x400u)) f->off = mf->len;
        if (!uk_file_ensure(mf, f->off + (uint32_t)n)) {
            memcpy(mf->data + f->off, s, n);
            f->off += (uint32_t)n;
            if (f->off > mf->len) mf->len = f->off;
        }
    } else if (f->used && f->kind == UK_FD_DEVNULL) {
        /* /dev/null 吞 */
    } else {
        if (uk_out_sink) uk_out_sink(uk_out_opaque, 1, s, n);
        else { fwrite(s, 1, n, stdout); fflush(stdout); }
    }
}
static void uk_init_outf(uk_kernel *k, const char *fmt, ...) {
    /* init-boot phase42: DropInPaths 128 件全表/show 大
     * 格式串不截断, 缓冲 1024->8192 */
    char buf[8192]; va_list ap;
    va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    uk_init_out(k, buf);
}

/* ---- unit 文件真读 (memfs 上层优先, 否则 rootfs 下层) ---- */
/* phase65: 长度版 (NUL 分隔列表含内嵌 \0, strlen 口径不够);
 * *len_out 回实际读入字节 (cap-1 上限截断口径同旧版)。
 * phase66: *truncated_out 回是否超 cap-1 被截断 (restorecon
 * -f 文件列表与 stdin 侧统一响亮失败不静默截断; 旧调用方
 * 传 NULL 口径不变)。 */
static int uk_init_read_guest_len2(uk_kernel *k, const char *guest,
                                   char *out, size_t cap,
                                   size_t *len_out,
                                   int *truncated_out) {
    char mpath[192], host[512]; int32_t fi; FILE *fp; size_t n;
    if (truncated_out) *truncated_out = 0;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && k->files[fi].data) {
        n = k->files[fi].len;
        if (n >= cap) {
            if (truncated_out) *truncated_out = 1;
            n = cap - 1;
        }
        memcpy(out, k->files[fi].data, n); out[n] = 0;
        if (len_out) *len_out = n;
        return 0;
    }
    /* Init phase77: guest 已删下层文件 (whiteout)
     * 不得再直读宿主下层冒充存在 */
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0) return -1;
    fp = fopen(host, "rb");
    if (!fp) return -1;
    n = fread(out, 1, cap, fp); fclose(fp);
    if (n >= cap) {
        if (truncated_out) *truncated_out = 1;
        n = cap - 1;
    }
    out[n] = 0;
    if (len_out) *len_out = n;
    return 0;
}
static int uk_init_read_guest_len(uk_kernel *k, const char *guest,
                                  char *out, size_t cap,
                                  size_t *len_out) {
    return uk_init_read_guest_len2(k, guest, out, cap, len_out,
                                   NULL);
}
static int uk_init_read_guest(uk_kernel *k, const char *guest,
                              char *out, size_t cap) {
    return uk_init_read_guest_len(k, guest, out, cap, NULL);
}
static void uk_svc_append_list(char *dst, size_t cap, const char *add) {
    size_t n;
    if (!add[0]) { dst[0] = 0; return; } /* 空赋值重置列表 (systemd) */
    n = strlen(dst);
    if (n && n + 1 < cap) { dst[n] = ' '; dst[n + 1] = 0; }
    snprintf(dst + strlen(dst), cap - strlen(dst), "%s", add);
}
/* 多行命令追加 (换行分隔); 空赋值重置整表 (systemd) */
static void uk_svc_append_cmd(char *dst, size_t cap, const char *add) {
    size_t n;
    if (!add[0]) { dst[0] = 0; return; }
    n = strlen(dst);
    if (n && n + 1 < cap) { dst[n] = '\n'; dst[n + 1] = 0; }
    snprintf(dst + strlen(dst), cap - strlen(dst), "%s", add);
}
static int uk_svc_strip_prefix(char *cmd) {
    int ignore = 0;
    while (cmd[0] == '-' || cmd[0] == '@' || cmd[0] == '+' ||
           cmd[0] == '!') {
        if (cmd[0] == '-') ignore = 1;
        memmove(cmd, cmd + 1, strlen(cmd));
    }
    return ignore;
}
/* 信号名/号解析 (KillSignal=/SuccessExitStatus=): SIG 前缀可省,
 * 返回 1..31, 非法 -1 不猜。 */
static int uk_svc_parse_signal(const char *v) {
    static const struct { const char *n; int s; } tab[] = {
        {"HUP",1},{"INT",2},{"QUIT",3},{"ILL",4},{"TRAP",5},
        {"ABRT",6},{"BUS",7},{"FPE",8},{"KILL",9},{"USR1",10},
        {"SEGV",11},{"USR2",12},{"PIPE",13},{"ALRM",14},
        {"TERM",15},{"STKFLT",16},{"CHLD",17},{"CONT",18},
        {"STOP",19},{"TSTP",20},{"TTIN",21},{"TTOU",22},
        {"URG",23},{"XCPU",24},{"XFSZ",25},{"VTALRM",26},
        {"PROF",27},{"WINCH",28},{"IO",29},{"PWR",30},{"SYS",31},
        {NULL,0} };
    int i; char *end; long n;
    if (!strncmp(v, "SIG", 3)) v += 3;
    for (i = 0; tab[i].n; i++) if (!strcmp(v, tab[i].n)) return tab[i].s;
    n = strtol(v, &end, 10);
    if (end != v && !*end && n >= 1 && n <= 31) return (int)n;
    return -1;
}
/* systemd 时间跨度子集: 纯数字=秒, 后缀 ms/s/min/h,
 * infinity/0 返回 -1 (禁用超时); 非法 -2。 */
static int uk_svc_parse_time_ms(const char *v) {
    char *end; double d; double mult = 1000.0;
    if (!strcmp(v, "infinity")) return -1;
    d = strtod(v, &end);
    if (end == v || d < 0) return -2;
    while (*end == ' ') end++;
    if (!*end || !strcmp(end, "s") || !strcmp(end, "sec"))
        mult = 1000.0;
    else if (!strcmp(end, "ms")) mult = 1.0;
    else if (!strcmp(end, "min")) mult = 60000.0;
    else if (!strcmp(end, "h")) mult = 3600000.0;
    else return -2;
    if (d == 0) return -1;
    if (d * mult > 3600000.0) return 3600000; /* 上限 1h 登记 */
    return (int)(d * mult + 0.5);
}
static void uk_svc_config_bad(uk_svc *s, const char *what,
                              const char *val) {
    if (!s->config_invalid[0])
        snprintf(s->config_invalid, sizeof(s->config_invalid),
                 "%s=%s", what, val);
}
/* 退出成功判定: 0 / 单行 '-' 忽略 / SuccessExitStatus 表
 * (数字码, 或信号名按 shell 口径 128+sig)。 */
static int uk_svc_exit_success(uk_svc *s, int ec) {
    char buf[128], *save = NULL, *tok;
    if (ec == 0 || s->start_ignore) return 1;
    snprintf(buf, sizeof(buf), "%s", s->success_exit);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        char *end; long n = strtol(tok, &end, 10);
        if (end != tok && !*end) { if (n == ec) return 1; continue; }
        n = uk_svc_parse_signal(tok);
        if (n > 0 && 128 + n == ec) return 1;
    }
    return 0;
}
static int64_t uk_svc_now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* phase46 OnCalendar 解析 (systemd 子集, clean-room 自有
 * 实现): 别名 minutely/hourly/daily/weekly/monthly/
 * quarterly/semiannually/yearly/annually; [周几] [日期]
 * [时间], 组件 *, 数, a..b, 逗号列表, /步长 (含 a/步长
 * 与星号/步长)。非法形回 -1 由调用方 config_bad 拒绝。
 * 时区用宿主 localtime (guest TZ 未建模, 登记边界)。 */
static int uk_cal_comp(const char *tok, int lo, int hi,
                       uint64_t *mask) {
    char buf[96]; char *save = NULL, *item;
    *mask = 0;
    if (!tok[0] || strlen(tok) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", tok);
    for (item = strtok_r(buf, ",", &save); item;
         item = strtok_r(NULL, ",", &save)) {
        char *slash = strchr(item, '/'), *dots;
        int step = 1, a, b, v; char *end;
        if (slash) {
            *slash = 0;
            step = (int)strtol(slash + 1, &end, 10);
            if (end == slash + 1 || *end || step <= 0) return -1;
        }
        if (!strcmp(item, "*")) { a = lo; b = hi; }
        else if ((dots = strstr(item, "..")) != NULL) {
            *dots = 0;
            a = (int)strtol(item, &end, 10);
            if (end == item || *end) return -1;
            b = (int)strtol(dots + 2, &end, 10);
            if (end == dots + 2 || *end) return -1;
        } else {
            a = (int)strtol(item, &end, 10);
            if (end == item || *end) return -1;
            b = slash ? hi : a;
        }
        if (a < lo || b > hi || a > b) return -1;
        for (v = a; v <= b; v += step) *mask |= 1ULL << v;
    }
    return *mask ? 0 : -1;
}
static int uk_cal_dow(const char *tok, uint32_t *mask) {
    static const char *names[7] = { "Sun", "Mon", "Tue", "Wed",
                                    "Thu", "Fri", "Sat" };
    char buf[96]; char *save = NULL, *item;
    *mask = 0;
    if (!tok[0] || strlen(tok) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", tok);
    for (item = strtok_r(buf, ",", &save); item;
         item = strtok_r(NULL, ",", &save)) {
        char *dots = strstr(item, "..");
        int a = -1, b = -1, i;
        if (dots) *dots = 0;
        for (i = 0; i < 7; i++) {
            if (!strcmp(item, names[i])) a = i;
            if (dots && !strcmp(dots + 2, names[i])) b = i;
        }
        if (a < 0 || (dots && b < 0)) return -1;
        if (!dots) b = a;
        if (a > b) return -1;
        for (i = a; i <= b; i++) *mask |= 1u << i;
    }
    return *mask ? 0 : -1;
}
/* phase48 命名时区: 自有 TZif (v1-v4) 解析, clean-room。
 * 区数据查找 $UK_TZDIR/$TZDIR//usr/share/zoneinfo/
 * /system/usr/share/zoneinfo 下同名文件; 名字严格校验
 * (无穿越/绝对路径)。转换表外 (首转前) 取首个非 DST
 * 类型偏移 (TZif 口径); 末转后沿用末类型 (POSIX 尾串
 * 规则未解析, 登记边界)。 */
typedef struct {
    int64_t *trans; uint8_t *tidx; int ntrans;
    int32_t *off; uint8_t *isdst; int ntype;
    char **abbr; /* Init phase68: 每型 abbrev 串副本 */
    char posix[160]; /* phase49 TZif POSIX 尾串 */
    int posix_ok; /* Init phase74: footer 对账通过才求值 */
} uk_tzdata;
static uint32_t uk_tz_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static int uk_tz_name_ok(const char *n) {
    size_t i, len = strlen(n);
    if (!len || len >= 64 || n[0] == '/' || n[len - 1] == '/')
        return 0;
    for (i = 0; i < len; i++) {
        char ch = n[i];
        if (!((ch >= 'A' && ch <= 'Z') ||
              (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '/' ||
              ch == '_' || ch == '-' || ch == '+' || ch == '.'))
            return 0;
        if (ch == '.' && i + 1 < len && n[i + 1] == '.') return 0;
        if (ch == '/' && i + 1 < len && n[i + 1] == '/') return 0;
    }
    return 1;
}
static void uk_tz_free(uk_tzdata *z) {
    int i;
    free(z->trans); free(z->tidx); free(z->off); free(z->isdst);
    if (z->abbr) {
        for (i = 0; i < z->ntype; i++) free(z->abbr[i]);
        free(z->abbr);
    }
    memset(z, 0, sizeof(*z));
}
/* phase51: TZif 本体解析抽出, 命名区文件与 guest
 * /etc/localtime 副本共用同一解析面。
 * phase61: 本体须恰在数据块 (v1) 或 \n<POSIX footer>\n
 * (v2+) 处结束, 尾随/缺失/未终止 footer 响亮拒;
 * ttinfo abbrind 须 < charcnt, abbrev 末字节须 NUL,
 * isdst 恰 0/1, 头 15B 保留字节全零, 第二头版本
 * 字节同首头。宿主 zoneinfo 499 文件实证同形。
 * phase62: isstd/isut 计数恰 0 或 typcnt, 指示字节
 * 恰 0/1 且 UT=1 须同型 std=1; leap occurrence 首条
 * 非负严格升序, correction 首条 +-1 (v4 截断除外),
 * 相邻差 +-1 (v4 末条同值过期形除外)。
 * phase63: leap occurrence 月末对齐 (正 occ=次月首
 * POSIX+corr-1, 负 occ=次月首+corr; v4 截断首条
 * 双候选, 过期末条豁免)。
 * Init phase70: 两遍引用 abbrev 长 3..16 且字符集
 * 恰 [A-Za-z0-9+-]。
 * Init phase71: 两遍 abbrev 段每字节须被引用串覆盖。
 * Init phase72: 两型异偏移同串副本响亮拒。 */
/* phase63: POSIX 时刻恰 UTC 月首 00:00:00 (civil
 * from days 通用历法换算, 负时刻向下取整除法) */
static int uk_tz_month_start(int64_t t) {
    int64_t days, z, era, doe, yoe, doy, mp, d;
    if (t % 86400) return 0;
    days = t / 86400;
    z = days + 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    return d == 1;
}
/* Init phase74: footer 对账 helper 前置声明 (定义在
 * tzdata 面, parse_buf 计算 posix_ok 共用同口径) */
static int uk_tz_posix_footer(const char *s, int32_t *std,
                              int *has_dst, int32_t *dst,
                              const char **sname, size_t *slen,
                              const char **dname, size_t *dlen);
static int uk_tz_footer_last_ok(const uk_tzdata *z,
                                int32_t fstd, int has_dst,
                                int32_t fdst,
                                const char *sname, size_t slen,
                                const char *dname, size_t dlen);
static int uk_tz_parse_buf(const uint8_t *buf, long fsz,
                           uk_tzdata *z) {
    int ver, pass; size_t pos = 0, need = 0;
    memset(z, 0, sizeof(*z));
    if (!buf || fsz < 44 || fsz > 1048576) return -1;
    {
      if (memcmp(buf, "TZif", 4)) goto bad;
      ver = buf[4] ? buf[4] - '0' : 1;
      if (ver < 1 || ver > 4) goto bad;
      for (pass = 0; pass < (ver >= 2 ? 2 : 1); pass++) {
          uint32_t isut, isstd, leap, tcnt, typcnt, charcnt;
          int wide = (pass == 1);
          if (pos + 44 > (size_t)fsz ||
              memcmp(buf + pos, "TZif", 4)) goto bad;
          /* phase61: 第二头版本同首头, 保留字节全零 */
          if (buf[pos + 4] != buf[4]) goto bad;
          { int r; for (r = 5; r < 20; r++)
              if (buf[pos + r]) goto bad; }
          isut = uk_tz_be32(buf + pos + 20);
          isstd = uk_tz_be32(buf + pos + 24);
          leap = uk_tz_be32(buf + pos + 28);
          tcnt = uk_tz_be32(buf + pos + 32);
          typcnt = uk_tz_be32(buf + pos + 36);
          charcnt = uk_tz_be32(buf + pos + 40);
          /* phase62: 指示计数恰 0 或 typcnt (每型一字节
           * 或整面缺席), 旧面任意 <=64 计数全接受 */
          if (tcnt > 4096 || !typcnt || typcnt > 64 ||
              charcnt > 4096 || leap > 1024 ||
              (isut && isut != typcnt) ||
              (isstd && isstd != typcnt)) goto bad;
          need = 44 + (size_t)tcnt * (wide ? 9 : 5) +
                 (size_t)typcnt * 6 + charcnt +
                 (size_t)leap * (wide ? 12 : 8) + isstd + isut;
          if (pos + need > (size_t)fsz) goto bad;
          /* phase61: 两遍 ttinfo/abbrev 面同校验——
           * isdst 恰 0/1, abbrind < charcnt, abbrev
           * 非空且末字节 NUL (引用串必在段内终止)。
           * Init phase70: 引用 abbrev 串形制——长
           * 3..16 且字符集恰 [A-Za-z0-9+-] (宿主
           * 447 文件 5001 型实证长 3..5 同字符集;
           * 段末 NUL 保证串在段内终止)。旧面空串/
           * 短串/超长/空格/控制/高位/斜杠全放行。
           * Init phase71: 段覆盖——每字节须被某型
           * 引用串覆盖 (宿主 894 段实证全覆盖、无
           * 双 NUL; 后缀共享/重复引用合法)。旧面
           * 未引用串/控制/间隙/双 NUL 全放行。
           * Init phase72: 去重——异 abbrind 同串
           * 副本拒 (宿主 894 段零例; 乱序/后缀副本
           * /后缀共享/同偏移重复引用合法)。 */
          { size_t q = pos + 44 + (size_t)tcnt * (wide ? 9 : 5);
            uint32_t i;
            uint8_t cov[4096];
            uint8_t aind[64], alen[64];
            if (!charcnt ||
                buf[q + (size_t)typcnt * 6 + charcnt - 1])
                goto bad;
            memset(cov, 0, charcnt);
            for (i = 0; i < typcnt; i++) {
                const uint8_t *ab;
                size_t al = 0, ind;
                if (buf[q + (size_t)i * 6 + 4] > 1 ||
                    buf[q + (size_t)i * 6 + 5] >= charcnt)
                    goto bad;
                ind = buf[q + (size_t)i * 6 + 5];
                ab = buf + q + (size_t)typcnt * 6 + ind;
                while (ab[al]) {
                    uint8_t ch = ab[al++];
                    if (!((ch >= 'A' && ch <= 'Z') ||
                          (ch >= 'a' && ch <= 'z') ||
                          (ch >= '0' && ch <= '9') ||
                          ch == '+' || ch == '-'))
                        goto bad;
                    if (al > 16) goto bad;
                }
                if (al < 3) goto bad;
                memset(cov + ind, 1, al + 1);
                aind[i] = (uint8_t)ind;
                alen[i] = (uint8_t)al;
            }
            for (i = 0; i < charcnt; i++)
                if (!cov[i]) goto bad;
            /* Init phase72: 异偏移同串副本执法——
             * typcnt<=64 两两比对, 同偏移重复引用
             * 与异串 (大小写/前缀/后缀) 不误拒 */
            { uint32_t j;
              const uint8_t *seg =
                  buf + q + (size_t)typcnt * 6;
              for (i = 0; i < typcnt; i++)
                  for (j = i + 1; j < typcnt; j++)
                      if (aind[i] != aind[j] &&
                          alen[i] == alen[j] &&
                          !memcmp(seg + aind[i],
                                  seg + aind[j], alen[i]))
                          goto bad;
            }
          }
          /* phase62: 两遍 leap/指示面同校验——leap
           * occurrence 首条非负、严格升序, correction
           * 首条恰 +-1 (v4 表可截断在前除外), 相邻恰
           * 差 +-1 (v4 末条同 correction 为过期形除外);
           * std/wall 与 UT 指示字节恰 0/1, UT=1 须同型
           * std 指示在场且为 1。旧面整段不看全接受。 */
          { size_t q = pos + 44 + (size_t)tcnt * (wide ? 9 : 5) +
                       (size_t)typcnt * 6 + charcnt;
            uint32_t i; int64_t pocc = 0, pcorr = 0;
            for (i = 0; i < leap; i++, q += wide ? 12 : 8) {
                int64_t occ, corr;
                if (wide) {
                    occ = (int64_t)(((uint64_t)uk_tz_be32(buf + q) << 32) |
                                    uk_tz_be32(buf + q + 4));
                    corr = (int32_t)uk_tz_be32(buf + q + 8);
                } else {
                    occ = (int32_t)uk_tz_be32(buf + q);
                    corr = (int32_t)uk_tz_be32(buf + q + 4);
                }
                if (!i) {
                    if (occ < 0) goto bad;
                    if (ver < 4 && corr != 1 && corr != -1)
                        goto bad;
                } else {
                    int64_t d = corr - pcorr;
                    if (occ <= pocc) goto bad;
                    if (d != 1 && d != -1 &&
                        !(ver >= 4 && i + 1 == leap && d == 0))
                        goto bad;
                }
                /* phase63: occurrence 月末对齐——正 leap
                 * occ=次月首 POSIX+corr-1, 负 leap
                 * occ=次月首+corr (zic 实证); v4 截断
                 * 首条 delta 未知双候选任一对齐放行,
                 * v4 过期末条 (d=0) 豁免。旧面任意
                 * occurrence 全接受。 */
                { int64_t delta = !i ? (ver < 4 ? corr : 0)
                                      : corr - pcorr;
                  if (delta == 1) {
                      if (!uk_tz_month_start(occ - corr + 1))
                          goto bad;
                  } else if (delta == -1) {
                      if (!uk_tz_month_start(occ - corr))
                          goto bad;
                  } else if (!i) {
                      if (!uk_tz_month_start(occ - corr + 1) &&
                          !uk_tz_month_start(occ - corr))
                          goto bad;
                  }
                }
                pocc = occ; pcorr = corr;
            }
            for (i = 0; i < isstd; i++)
                if (buf[q + i] > 1) goto bad;
            for (i = 0; i < isut; i++) {
                if (buf[q + isstd + i] > 1) goto bad;
                if (buf[q + isstd + i] &&
                    (!isstd || !buf[q + i])) goto bad;
            }
          }
          if (pass == 0 && ver >= 2) { pos += need; continue; }
          z->ntrans = (int)tcnt; z->ntype = (int)typcnt;
          z->trans = (int64_t *)calloc(tcnt ? tcnt : 1, 8);
          z->tidx = (uint8_t *)calloc(tcnt ? tcnt : 1, 1);
          z->off = (int32_t *)calloc(typcnt, 4);
          z->isdst = (uint8_t *)calloc(typcnt, 1);
          z->abbr = (char **)calloc(typcnt, sizeof(char *));
          if (!z->trans || !z->tidx || !z->off || !z->isdst ||
              !z->abbr)
              goto bad;
          { size_t q = pos + 44; uint32_t i;
            for (i = 0; i < tcnt; i++) {
                if (wide) {
                    uint64_t v = ((uint64_t)uk_tz_be32(buf + q) << 32) |
                                 uk_tz_be32(buf + q + 4);
                    z->trans[i] = (int64_t)v; q += 8;
                } else {
                    z->trans[i] = (int32_t)uk_tz_be32(buf + q);
                    q += 4;
                }
            }
            for (i = 0; i < tcnt; i++) {
                z->tidx[i] = buf[q++];
                if (z->tidx[i] >= typcnt) goto bad;
                if (i && z->trans[i] <= z->trans[i - 1]) goto bad;
            }
            for (i = 0; i < typcnt; i++, q += 6) {
                /* Init phase68: 存 abbrev 串 (段末 NUL 与
                 * abbrind<charcnt 已 phase61 校验, 串必
                 * 在段内终止) 供 footer 缩写对账 */
                const char *ab = (const char *)buf + q +
                    (size_t)(typcnt - i) * 6 + buf[q + 5];
                size_t al = strlen(ab);
                z->off[i] = (int32_t)uk_tz_be32(buf + q);
                z->isdst[i] = buf[q + 4] ? 1 : 0;
                if (z->off[i] < -86400 || z->off[i] > 86400)
                    goto bad;
                z->abbr[i] = (char *)malloc(al + 1);
                if (!z->abbr[i]) goto bad;
                memcpy(z->abbr[i], ab, al + 1);
            }
          }
      }
      /* phase49: v2+ 尾部 \n<POSIX TZ 串>\n, 末转后规则求值。
       * phase61: 本体恰在此结束——v1 无尾随字节; v2+
       * footer 必在场且以 \n 终止、无尾随垃圾, footer
       * 字节可打印无空格, 超 posix 缓冲响亮拒不静默
       * 丢末转后规则。空 footer (\n\n) 放行。 */
      if (ver < 2) {
          if (pos + need != (size_t)fsz) goto bad;
      } else {
          size_t a = pos + need, b;
          if (a + 2 > (size_t)fsz || buf[a] != '\n' ||
              buf[fsz - 1] != '\n') goto bad;
          for (b = a + 1; b + 1 < (size_t)fsz; b++)
              if (buf[b] < 33 || buf[b] > 126) goto bad;
          if ((size_t)fsz - a - 2 >= sizeof(z->posix))
              goto bad;
          if ((size_t)fsz - a - 2 > 0) {
              memcpy(z->posix, buf + a + 1,
                     (size_t)fsz - a - 2);
              z->posix[(size_t)fsz - a - 2] = 0;
          }
          /* Init phase74: footer 对账 (全文法+标准/DST
           * 三元组+末转换, 同 phase67-69 tzdata 口径)
           * 通过才置 posix_ok 供求值面使用; 不对账
           * 不拒文件, 求值回落类型表不冒充, 原串
           * 保留供 tzdata 面整库拒。空 footer 不置。 */
          if (z->posix[0]) {
              int32_t fstd, fdst; int has_dst = 0, t;
              int std_type = 0, dst_type = 0;
              const char *sname, *dname; size_t slen, dlen;
              if (uk_tz_posix_footer(z->posix, &fstd,
                                     &has_dst, &fdst,
                                     &sname, &slen,
                                     &dname, &dlen)) {
                  for (t = 0; t < z->ntype; t++) {
                      if (!z->isdst[t] && z->off[t] == fstd &&
                          z->abbr[t] &&
                          strlen(z->abbr[t]) == slen &&
                          !memcmp(z->abbr[t], sname, slen))
                          std_type = 1;
                      if (z->isdst[t] && z->off[t] == fdst &&
                          dname && z->abbr[t] &&
                          strlen(z->abbr[t]) == dlen &&
                          !memcmp(z->abbr[t], dname, dlen))
                          dst_type = 1;
                  }
                  z->posix_ok = std_type &&
                      (!has_dst || dst_type) &&
                      uk_tz_footer_last_ok(z, fstd, has_dst,
                                           fdst, sname, slen,
                                           dname, dlen);
              }
          }
      }
      return 0;
    }
bad:
    uk_tz_free(z);
    return -1;
}
/* phase54: Android 单文件 tzdata 解析 (clean-room, 格式
 * 公开面): 12B 头 "tzdata"+5B 版本+NUL, BE int
 * index/data/zonetab 三偏移; 索引条目 52B = 40B 区名
 * NUL 填充 + BE int 数据偏移 (相对 data 段) + BE int
 * 长度 + BE int raw UTC 偏移; 数据段各区 TZif 本体
 * 拼接, 尾 zonetab 文本。头/索引全条目几何与
 * 填充校验, 任一坏/区不在索引/重名响亮失败回 -1,
 * 不挑好条目冒充整库可用。
 * phase56: 索引区名须严格升序 (真读者二分查找前提,
 * 未排序即整库坏); zonetab 真解析校验——zone.tab 形
 * 文本 (空行/# 注释行跳过, 其余行 tab 分字段 >=3,
 * 第三字段区名须在索引内), 字节只认 tab/LF/可打印,
 * 行数/段长封顶防畸形放大; 坏 zonetab 整库响亮拒,
 * 不因目标区本体完好就放行。zonetab 不要求覆盖全部
 * 索引区 (展示面子集合法), 空 zonetab 维持放行登记。
 * phase57: 第一字段国家码恰 2 位大写字母; 第二字段
 * 坐标 +-DDMM+-DDDMM 或带秒 +-DDMMSS+-DDDMMSS,
 * 纬度 <=90、经度 <=180、分秒 <60 且极值分秒须 0;
 * 第三字段区名在 zonetab 内不重复 (宿主 zone.tab
 * 实证形)。任一坏整库响亮拒。
 * phase58: 第四字段注释形——数据行至多四字段 (宿主
 * zone.tab 418 数据行 216 三字段/202 四字段), 第四
 * 字段在场须非空且首尾非空格, 第五字段整库响亮拒;
 * 区集合不要求与索引全等 (展示面子集), 空/comment-
 * only zonetab 维持放行登记。
 * phase59: 索引每条区名与 zonetab 第三字段区名须过
 * uk_tz_name_ok 同口径 (字符集 [A-Za-z0-9/_+-.]、无
 * ".."、无 "//"、不以 "/" 开头或结尾); 旧面只验
 * 可打印, "../x"、"/x"、"x//y"、"x/"、反斜杠名入
 * 索引+zonetab 仍整库放行, 但 OnCalendar 命名区
 * 解析期 name_ok 永拒、属不可达条目。任一坏整库
 * 响亮拒, 不挑目标区完好冒充。
 * phase60: 全索引区本体逐条同 uk_tz_parse_buf 校验
 * (魔数/版本/计数几何/转换升序/类型索引/偏移范围);
 * 旧面只解析目标区本体, 其余区本体为垃圾/截断/
 * 越界仍整库放行, 与 phase56-59 整库校验口径分叉。
 * 任一本体坏整库响亮拒, 目标区本体完好不冒充。
 * phase64: 数据段条目区间除完全相同共享外不得重叠,
 * 唯一区间并集恰满数据段无间隙; raw UTC 偏移须
 * 等于本体某个 ttinfo 类型偏移。
 * phase65: raw 须等于标准型 (isdst=0) 偏移 (无标准
 * 型维持 phase64 口径); 版本串 [0-9]{4}[a-z], 索引
 * 偏移恰 24 无头后间隙。
 * phase66: 本体带 POSIX footer 时 raw 须恰等于
 * footer 标准偏移 (现行标准真值, 历史标准型不再认);
 * zonetab 须至少一行数据行且末字节 LF。
 * phase67: footer 全文法合法, 标准偏移须有 isdst=0
 * 类型、DST 偏移 (显式/隐式+1h) 须有 isdst=1 类型。
 * phase68: footer 标准/DST 缩写须与同偏移同 isdst
 * 类型的 abbrev 串全等 (括号形去括号)。
 * phase69: footer 规则与末段转换对账 (见下 helper)。
 * Init phase73: footer 缩写名形制由 pname 本身
 * 执法 (裸名 >=3 字母/括号内 >=3 且
 * [A-Za-z0-9+-]), 不再只靠三元组间接挡。 */
/* Init phase67: POSIX footer 全文法解析——复用求值面
 * uk_tz_pname/uk_tz_phms/uk_tz_prule 同口径 (前置声明,
 * 定义在求值面): std 缩写+偏移 [dst 缩写 [偏移]
 * ,start[/time[basis]],end[/time[basis]]] 且恰到串尾;
 * DST 偏移缺省为标准+3600 (POSIX 隐式)。旧 phase66
 * 面只解析标准前缀, DST 段/规则/尾随垃圾全不看。
 * 形坏回 0 不冒充。 */
static const char *uk_tz_pname(const char *p);
static const char *uk_tz_phms(const char *p, int32_t *out,
                              int maxh);
static int uk_tz_prule(const char *p, const char **next,
                       int year, int64_t *day);
/* Init phase68: 缩写跨度——<...> 括号形取内串
 * (<-03> 与本体 abbrev -03 对账), 裸名取全名 */
static void uk_tz_name_span(const char *a, const char *b,
                            const char **np, size_t *nl) {
    if (b - a >= 2 && *a == '<' && b[-1] == '>') {
        *np = a + 1; *nl = (size_t)(b - a - 2);
    } else { *np = a; *nl = (size_t)(b - a); }
}
static int uk_tz_posix_footer(const char *s, int32_t *std,
                              int *has_dst, int32_t *dst,
                              const char **sname, size_t *slen,
                              const char **dname, size_t *dlen) {
    const char *p = uk_tz_pname(s); int32_t off; int i;
    if (!p) return 0;
    uk_tz_name_span(s, p, sname, slen);
    if (!(p = uk_tz_phms(p, &off, 24))) return 0;
    *std = -off; *has_dst = 0; *dst = *std + 3600;
    *dname = NULL; *dlen = 0;
    if (!*p) return 1;
    { const char *a = p;
      if (!(p = uk_tz_pname(p))) return 0;
      uk_tz_name_span(a, p, dname, dlen); }
    *has_dst = 1;
    if (*p && *p != ',') {
        if (!(p = uk_tz_phms(p, &off, 24))) return 0;
        *dst = -off;
    }
    for (i = 0; i < 2; i++) {
        const char *q; int64_t d0; int32_t t;
        if (*p != ',') return 0; /* DST 无规则不冒充默认 */
        if (uk_tz_prule(p + 1, &q, 2001, &d0)) return 0;
        p = q;
        if (*p == '/') {
            if (!(p = uk_tz_phms(p + 1, &t, 167))) return 0;
            if (*p == 's' || *p == 'u' || *p == 'g' ||
                *p == 'z' || *p == 'w') p++;
        }
    }
    return !*p;
}
/* Init phase69: footer 与转换表末段一致性——生成器形
 * 不变量 (宿主 zoneinfo 非链接 447 文件实证: DST
 * footer 125 区有效末转换全与 footer 事件精确对齐,
 * std-only 290 区末转换类型全为标准三元组, 其余
 * 32 区无转换)。DST: 有效末转换 (末条恰
 * 2147483647 哨兵且有前条时取前条, Chatham 等
 * 哨兵形) 须恰等于 footer start/end 规则在邻近
 * 年份生成的事件时刻 (时刻/基准同求值面口径),
 * 且该转换类型三元组与事件侧 (start=DST 型/
 * end=标准型) 全等; 规则月/时漂移、start/end
 * 互换旧面全放行。std-only: 末转换类型须为
 * footer 标准三元组, 末型为 DST 型 (接管时刻
 * 偏移跳变) 旧面放行。无转换不执法。 */
static int uk_tz_footer_last_ok(const uk_tzdata *z,
                                int32_t fstd, int has_dst,
                                int32_t fdst,
                                const char *sname, size_t slen,
                                const char *dname, size_t dlen) {
    int idx, t, i, y;
    int64_t tr;
    const char *p, *rule[2];
    int32_t rtime[2] = {7200, 7200};
    int rbasis[2] = {'w', 'w'};
    if (!z->ntrans) return 1;
    idx = z->ntrans - 1;
    t = z->tidx[idx];
    if (!has_dst) {
        return !z->isdst[t] && z->off[t] == fstd &&
               z->abbr[t] && strlen(z->abbr[t]) == slen &&
               !memcmp(z->abbr[t], sname, slen);
    }
    if (z->trans[idx] == 2147483647 && idx > 0) idx--;
    tr = z->trans[idx]; t = z->tidx[idx];
    p = uk_tz_pname(z->posix);
    if (!p) return 0;
    { int32_t off;
      if (!(p = uk_tz_phms(p, &off, 24))) return 0;
      if (!(p = uk_tz_pname(p))) return 0;
      if (*p && *p != ',' &&
          !(p = uk_tz_phms(p, &off, 24))) return 0; }
    for (i = 0; i < 2; i++) {
        const char *q; int64_t d0;
        if (*p != ',') return 0;
        rule[i] = p + 1;
        if (uk_tz_prule(rule[i], &q, 2001, &d0)) return 0;
        p = q;
        if (*p == '/') {
            if (!(p = uk_tz_phms(p + 1, &rtime[i], 167)))
                return 0;
            if (*p == 's' || *p == 'u' || *p == 'g' ||
                *p == 'z' || *p == 'w') rbasis[i] = *p++;
        }
    }
    if (*p) return 0;
    /* 年份近似 +-2 覆盖规则日跨年与近似误差 */
    y = 1970 + (int)(tr / 31557600);
    for (i = 0; i < 2; i++) {
        int yy;
        for (yy = y - 2; yy <= y + 2; yy++) {
            const char *q; int64_t day, ev;
            int32_t base;
            if (uk_tz_prule(rule[i], &q, yy, &day)) return 0;
            base = rbasis[i] == 'w' ? (i ? fdst : fstd)
                   : rbasis[i] == 's' ? fstd : 0;
            ev = day * 86400 + rtime[i] - base;
            if (ev != tr) continue;
            if (!i) { /* start 事件 -> DST 三元组 */
                if (z->isdst[t] && z->off[t] == fdst &&
                    dname && z->abbr[t] &&
                    strlen(z->abbr[t]) == dlen &&
                    !memcmp(z->abbr[t], dname, dlen))
                    return 1;
            } else {  /* end 事件 -> 标准三元组 */
                if (!z->isdst[t] && z->off[t] == fstd &&
                    z->abbr[t] &&
                    strlen(z->abbr[t]) == slen &&
                    !memcmp(z->abbr[t], sname, slen))
                    return 1;
            }
        }
    }
    return 0;
}
/* Init phase77: ISO 3166-1 alpha-2 官方 249 码
 * (升序拼接; 宿主 zone.tab 247 码实证 + BV/HM
 * 无时区官方码), zonetab 国家码查表执法 */
static int uk_tz_country_ok(uint8_t a, uint8_t b) {
    static const char codes[] =
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZ"
        "BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ"
        "CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ"
        "DEDJDKDMDODZ"
        "ECEEEGEHERESET"
        "FIFJFKFMFOFR"
        "GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY"
        "HKHMHNHRHTHU"
        "IDIEILIMINIOIQIRISIT"
        "JEJMJOJP"
        "KEKGKHKI"
        "KMKNKPKRKWKY"
        "KZ"
        "LALBLCLILKLRLSLTLULVLY"
        "MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ"
        "NANCNENFNGNINLNONPNRNUNZ"
        "OM"
        "PAPEPFPGPHPKPLPMPNPRPSPTPWPY"
        "QA"
        "RERORSRURW"
        "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ"
        "TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ"
        "UAUGUMUSUYUZ"
        "VAVCVEVGVIVNVU"
        "WFWS"
        "YEYT"
        "ZAZMZW";
    size_t i;
    for (i = 0; codes[i]; i += 2)
        if (codes[i] == (char)a && codes[i + 1] == (char)b)
            return 1;
    return 0;
}
static int uk_tz_parse_android(const uint8_t *buf, long fsz,
                               const char *name, uk_tzdata *z) {
    uint32_t idx, data, zone, count, i;
    long foff = -1, flen = 0; size_t nlen = strlen(name);
    uint64_t covered = 0; /* phase64: 唯一区间覆盖字节 */
    memset(z, 0, sizeof(*z));
    if (!buf || fsz < 24 || fsz > 4194304 ||
        memcmp(buf, "tzdata", 6) || buf[11])
        return -1;
    /* Init phase65: 版本串 IANA 形 [0-9]{4}[a-z]
     * (2026a 形), 旧面任意可打印五字符全接受。
     * Init phase78: 年份真实性——IANA tz 版本自
     * 1996 年起才为四位年份+小写字母 (官方
     * tz-link), 1995 及更早年份不可能, 整库拒;
     * 未来年份不拒 (新数据可先于设备时钟)。 */
    for (i = 6; i < 10; i++)
        if (buf[i] < '0' || buf[i] > '9') return -1;
    if (buf[10] < 'a' || buf[10] > 'z') return -1;
    if ((buf[6] - '0') * 1000 + (buf[7] - '0') * 100 +
        (buf[8] - '0') * 10 + (buf[9] - '0') < 1996)
        return -1;
    idx = uk_tz_be32(buf + 12);
    data = uk_tz_be32(buf + 16);
    zone = uk_tz_be32(buf + 20);
    /* Init phase65: 索引紧随 24B 头, 头后填充间隙拒 */
    if (idx != 24 || idx > data || data > zone ||
        zone > (uint32_t)fsz || (data - idx) % 52)
        return -1;
    count = (data - idx) / 52;
    if (!count || count > 4096) return -1;
    for (i = 0; i < count; i++) {
        /* phase56: 索引严格升序 (重名亦在此拒) */
        const uint8_t *e = buf + idx + (size_t)i * 52;
        uint32_t off = uk_tz_be32(e + 40);
        uint32_t len = uk_tz_be32(e + 44);
        int32_t raw = (int32_t)uk_tz_be32(e + 48);
        size_t j, elen = 0;
        while (elen < 40 && e[elen]) elen++;
        if (!elen || len < 44 || len > 1048576 ||
            off > zone - data || len > (zone - data) - off ||
            raw < -86400 || raw > 86400)
            return -1;
        for (j = 0; j < elen; j++)
            if (e[j] < 33 || e[j] > 126) return -1;
        for (j = elen + 1; j < 40; j++)
            if (e[j]) return -1;
        { /* phase59: 索引区名形同 uk_tz_name_ok */
            char nm[41];
            if (elen >= sizeof(nm)) return -1;
            memcpy(nm, e, elen); nm[elen] = 0;
            if (!uk_tz_name_ok(nm)) return -1;
        }
        { /* phase60: 全索引区本体 TZif 校验 (同目标区
           * uk_tz_parse_buf 口径), 非目标区本体坏亦整库拒 */
            uk_tzdata tmp; int t, raw_ok = 0, raw_std = 0,
                has_std = 0;
            if (uk_tz_parse_buf(buf + data + off, (long)len,
                                &tmp))
                return -1;
            /* phase64: raw UTC 偏移须等于本体某个 ttinfo
             * 类型偏移; Init phase65: raw 为标准偏移
             * (不含 DST), 本体有 isdst=0 标准型时 raw
             * 须等于某个标准型偏移——纯 DST 型偏移
             * (Berlin 7200/Shanghai 32400) 整库拒, 历史
             * 标准型 (Berlin 3208) 仍认不冒充现行真值;
             * 无标准型维持 phase64 任一类型口径 */
            for (t = 0; t < tmp.ntype; t++) {
                if (tmp.off[t] == raw) raw_ok = 1;
                if (!tmp.isdst[t]) {
                    has_std = 1;
                    if (tmp.off[t] == raw) raw_std = 1;
                }
            }
            /* Init phase66: 本体带 POSIX footer 时 raw
             * 须恰等于 footer 标准偏移 (现行标准真值,
             * Berlin 历史标准型 3208 不再认); footer
             * 标准偏移形坏整库拒不回落 phase65 口径 */
            if (tmp.posix[0]) {
                int32_t fstd, fdst; int has_dst = 0,
                    std_type = 0, dst_type = 0;
                const char *sname, *dname; size_t slen, dlen;
                if (!uk_tz_posix_footer(tmp.posix, &fstd,
                                        &has_dst, &fdst,
                                        &sname, &slen,
                                        &dname, &dlen) ||
                    raw != fstd) {
                    uk_tz_free(&tmp);
                    return -1;
                }
                /* Init phase67: footer 标准/DST 偏移须与
                 * 本体类型表对账——标准偏移有 isdst=0
                 * 类型、DST 偏移 (显式或隐式标准+1h)
                 * 有 isdst=1 类型; 旧面 footer DST 与
                 * 类型表无关 (CEST-4 无 14400 DST 型、
                 * 纯 DST 型本体冒充标准) 仍整库放行 */
                /* Init phase68: 三元组对账——缩写须与同
                 * 偏移同 isdst 类型的 abbrev 全等 (大小
                 * 写敏感); 旧面 XET-1CEST/CEST-1CEST/
                 * CET-1CET/cet-1CEST 缩写冒充全放行 */
                for (t = 0; t < tmp.ntype; t++) {
                    if (!tmp.isdst[t] && tmp.off[t] == fstd &&
                        tmp.abbr[t] &&
                        strlen(tmp.abbr[t]) == slen &&
                        !memcmp(tmp.abbr[t], sname, slen))
                        std_type = 1;
                    if (tmp.isdst[t] && tmp.off[t] == fdst &&
                        dname && tmp.abbr[t] &&
                        strlen(tmp.abbr[t]) == dlen &&
                        !memcmp(tmp.abbr[t], dname, dlen))
                        dst_type = 1;
                }
                if (!std_type || (has_dst && !dst_type)) {
                    uk_tz_free(&tmp);
                    return -1;
                }
                /* Init phase69: footer 规则与末段转换
                 * 对账 (DST 有效末转换须 footer 事件
                 * 精确对齐 / std-only 末型须标准型) */
                if (!uk_tz_footer_last_ok(&tmp, fstd, has_dst,
                                          fdst, sname, slen,
                                          dname, dlen)) {
                    uk_tz_free(&tmp);
                    return -1;
                }
            }
            uk_tz_free(&tmp);
            if (has_std ? !raw_std : !raw_ok) return -1;
        }
        { /* phase64: 条目区间几何——与先前条目除完全
           * 相同 (别名共享同一本体, 不重复计覆盖) 外
           * 不得重叠 (部分重叠/包含/同起异长皆拒);
           * 唯一区间覆盖累计, 段尾对账无间隙 */
            uint32_t k; int dup = 0;
            for (k = 0; k < i; k++) {
                const uint8_t *p = buf + idx + (size_t)k * 52;
                uint32_t poff = uk_tz_be32(p + 40);
                uint32_t plen = uk_tz_be32(p + 44);
                if (poff == off && plen == len) { dup = 1; continue; }
                if (off < poff + plen && poff < off + len)
                    return -1;
            }
            if (!dup) covered += len;
        }
        if (i) {
            const uint8_t *p = e - 52; size_t plen = 0, m;
            int cmp;
            while (plen < 40 && p[plen]) plen++;
            m = plen < elen ? plen : elen;
            cmp = memcmp(p, e, m);
            if (cmp > 0 || (cmp == 0 && plen >= elen))
                return -1; /* phase56 未排序/重名 */
        }
        if (elen == nlen && !memcmp(e, name, elen)) {
            if (foff >= 0) return -1; /* 重名索引坏 */
            foff = (long)off; flen = (long)len;
        }
    }
    /* phase64: 唯一区间并集恰满数据段——覆盖不足即
     * 首/中/尾存在无条目间隙 (生成器顺序拼接无填充),
     * 整库响亮拒; 重叠已在条目循环内拒, 覆盖不可能
     * 超出段长 */
    if (covered != (uint64_t)(zone - data)) return -1;
    /* phase56: zonetab 文本真解析校验 (见函数头口径);
     * phase57: 国家码/坐标形 + 重复区校验;
     * phase58: 第四字段注释形校验;
     * phase59: 第三字段区名形校验 */
    {
        uint32_t zt = (uint32_t)fsz - zone, pos = 0, lines = 0,
                 data_rows = 0; /* Init phase66 */
        uint8_t seen[4096];
        memset(seen, 0, sizeof(seen));
        if (zt > 1048576) return -1;
        /* Init phase66: zonetab 末字节须 LF (生成器文本
         * 形, 宿主 zone.tab 实证); 空段由数据行数拒 */
        if (zt && buf[fsz - 1] != '\n') return -1;
        while (pos < zt) {
            uint32_t ls = pos, le, tabs = 0, f1e = 0, f2s = 0,
                     f3s = 0, f3e = 0, f4s = 0, q;
            while (pos < zt && buf[zone + pos] != '\n') {
                uint8_t ch = buf[zone + pos];
                if (ch != '\t' && (ch < 32 || ch > 126))
                    return -1;
                pos++;
            }
            le = pos;
            if (pos < zt) pos++; /* 吃 LF */
            if (++lines > 8192) return -1;
            if (le == ls || buf[zone + ls] == '#') continue;
            data_rows++; /* Init phase66 */
            for (q = ls; q < le; q++) {
                if (buf[zone + q] != '\t') continue;
                tabs++;
                if (tabs == 1) { f1e = q; f2s = q + 1; }
                else if (tabs == 2) f3s = q + 1;
                else if (tabs == 3) { f3e = q; f4s = q + 1; }
            }
            if (tabs < 2 || tabs > 3) return -1; /* phase58 */
            if (!f3e) f3e = le;
            /* Init phase75: 第三字段上限与索引 40B 字段
             * 同口径——恰 40 字符名索引无 NUL 可读可查
             * (AOSP ZoneInfoDB 读至 NUL 或满 40B), 旧面
             * >=40 整库拒与索引面分叉; 41+ 索引装不下
             * 仍整库拒 */
            if (f3e <= f3s || f3e - f3s > 40) return -1;
            { /* phase59: 第三字段区名形同 uk_tz_name_ok */
                char nm[41];
                memcpy(nm, buf + zone + f3s, f3e - f3s);
                nm[f3e - f3s] = 0;
                if (!uk_tz_name_ok(nm)) return -1;
            }
            /* phase58: 第四字段注释在场须非空且首尾非空格 */
            if (tabs == 3 && (f4s >= le ||
                buf[zone + f4s] == ' ' ||
                buf[zone + le - 1] == ' '))
                return -1;
            /* phase57: 国家码恰 2 位大写字母;
             * Init phase77: 须 ISO 3166-1 alpha-2
             * 官方码, ZZ/UK 等表外码整库拒 */
            if (f1e - ls != 2 ||
                buf[zone + ls] < 'A' || buf[zone + ls] > 'Z' ||
                buf[zone + ls + 1] < 'A' ||
                buf[zone + ls + 1] > 'Z' ||
                !uk_tz_country_ok(buf[zone + ls],
                                  buf[zone + ls + 1]))
                return -1;
            /* phase57: 坐标 +-DDMM+-DDDMM (11) 或带秒
             * +-DDMMSS+-DDDMMSS (15); 纬 <=90 经 <=180,
             * 分秒 <60, 极值分秒须 0 */
            {
                const uint8_t *c = buf + zone + f2s;
                uint32_t cl = f3s - 1 - f2s, k, lat, lon,
                         lmin, omin, lsec = 0, osec = 0, so;
                if (cl != 11 && cl != 15) return -1;
                if ((c[0] != '+' && c[0] != '-') ||
                    (c[cl == 11 ? 5 : 7] != '+' &&
                     c[cl == 11 ? 5 : 7] != '-'))
                    return -1;
                for (k = 0; k < cl; k++) {
                    if (k == 0 || k == (cl == 11 ? 5u : 7u))
                        continue;
                    if (c[k] < '0' || c[k] > '9') return -1;
                }
                lat = (c[1] - '0') * 10u + (c[2] - '0');
                lmin = (c[3] - '0') * 10u + (c[4] - '0');
                so = cl == 11 ? 6 : 8;
                if (cl == 15)
                    lsec = (c[5] - '0') * 10u + (c[6] - '0');
                lon = (c[so] - '0') * 100u +
                      (c[so + 1] - '0') * 10u + (c[so + 2] - '0');
                omin = (c[so + 3] - '0') * 10u + (c[so + 4] - '0');
                if (cl == 15)
                    osec = (c[so + 5] - '0') * 10u +
                           (c[so + 6] - '0');
                if (lat > 90 || lon > 180 || lmin >= 60 ||
                    omin >= 60 || lsec >= 60 || osec >= 60 ||
                    (lat == 90 && (lmin || lsec)) ||
                    (lon == 180 && (omin || osec)))
                    return -1;
            }
            for (i = 0; i < count; i++) {
                const uint8_t *e = buf + idx + (size_t)i * 52;
                size_t elen = 0;
                while (elen < 40 && e[elen]) elen++;
                if (elen == f3e - f3s &&
                    !memcmp(e, buf + zone + f3s, elen))
                    break;
            }
            if (i == count) return -1; /* zonetab 区不在索引 */
            if (seen[i]) return -1; /* phase57 zonetab 重复区 */
            seen[i] = 1;
        }
        /* Init phase66: zonetab 须至少一行数据行——空/
         * 纯注释/纯空行段旧面放行, 生成器恒有数据行 */
        if (!data_rows) return -1;
    }
    if (foff < 0) return -1;
    return uk_tz_parse_buf(buf + data + foff, flen, z);
}
static int uk_tz_load(const char *name, uk_tzdata *z) {
    const char *dirs[4]; char path[256];
    uint8_t *buf = NULL; long fsz = 0; FILE *f = NULL; int d, rc;
    memset(z, 0, sizeof(*z));
    if (!uk_tz_name_ok(name)) return -1;
    dirs[0] = getenv("UK_TZDIR"); dirs[1] = getenv("TZDIR");
    dirs[2] = "/usr/share/zoneinfo";
    dirs[3] = "/system/usr/share/zoneinfo";
    for (d = 0; d < 4 && !f; d++) {
        if (!dirs[d] || !dirs[d][0]) continue;
        snprintf(path, sizeof(path), "%s/%s", dirs[d], name);
        f = fopen(path, "rb");
    }
    if (!f) {
        /* phase54: 宿主 Android 单文件面 ($UK_TZDATA 优先,
         * 次 /system 与 APEX 固定路径); 文件在但坏/缺区
         * 响亮失败, 不再试其它面冒充。
         * phase55: 宿主面同更新覆盖序 (/data 更新在
         * /system 出厂面之前)。 */
        const char *singles[5];
        singles[0] = getenv("UK_TZDATA");
        singles[1] = "/data/misc/zoneinfo/current/tzdata";
        singles[2] = "/data/misc/zoneinfo/tzdata";
        singles[3] = "/system/usr/share/zoneinfo/tzdata";
        singles[4] = "/apex/com.android.tzdata/etc/tz/tzdata";
        for (d = 0; d < 5 && !f; d++) {
            if (!singles[d] || !singles[d][0]) continue;
            f = fopen(singles[d], "rb");
        }
        if (!f) return -1;
        if (fseek(f, 0, SEEK_END) || (fsz = ftell(f)) < 24 ||
            fsz > 4194304 || fseek(f, 0, SEEK_SET)) {
            fclose(f); return -1;
        }
        buf = (uint8_t *)malloc((size_t)fsz);
        if (!buf || fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) {
            free(buf); fclose(f); return -1;
        }
        fclose(f);
        rc = uk_tz_parse_android(buf, fsz, name, z);
        free(buf);
        return rc;
    }
    if (fseek(f, 0, SEEK_END) || (fsz = ftell(f)) < 44 ||
        fsz > 1048576 || fseek(f, 0, SEEK_SET)) { fclose(f); return -1; }
    buf = (uint8_t *)malloc((size_t)fsz);
    if (!buf || fread(buf, 1, (size_t)fsz, f) != (size_t)fsz) {
        free(buf); fclose(f); return -1;
    }
    fclose(f);
    rc = uk_tz_parse_buf(buf, fsz, z);
    free(buf);
    return rc;
}
/* phase52: guest 自带 zoneinfo 优先于宿主区数据。
 * guest /usr/share/zoneinfo/<区> (次 /etc/zoneinfo/<区>)
 * 存在即以其为准: TZif 坏响亮失败不回落宿主同名区冒充;
 * guest 无此文件才查宿主 uk_tz_load 面。回 0 成功。 */
static int uk_tz_load_guest_first(uk_kernel *k, const char *name,
                                  uk_tzdata *z) {
    static const char *dirs[2] = { "/usr/share/zoneinfo",
                                   "/etc/zoneinfo" };
    char path[192]; char *buf; int d;
    memset(z, 0, sizeof(*z));
    if (!k || !uk_tz_name_ok(name)) return uk_tz_load(name, z);
    buf = (char *)malloc(262144);
    if (!buf) return uk_tz_load(name, z);
    for (d = 0; d < 2; d++) {
        size_t len = 0; int trunc = 0, rc;
        snprintf(path, sizeof(path), "%s/%s", dirs[d], name);
        rc = uk_init_read_guest_len2(k, path, buf, 262144,
                                     &len, &trunc);
        if (rc != 0) continue;
        if (trunc || len < 44 || memcmp(buf, "TZif", 4)) {
            free(buf); return -1;
        }
        rc = uk_tz_parse_buf((const uint8_t *)buf, (long)len, z);
        free(buf);
        return rc;
    }
    free(buf);
    /* phase54: guest Android 单文件面 (逐文件面之后、
     * 宿主面之前); 首个存在者权威, 坏/缺区响亮失败
     * 不回落宿主同名区。单文件上限 4MiB。
     * phase55: 更新覆盖序——/data/misc/zoneinfo/current
     * 更新包与直放形优先于出厂 /system/APEX 面, 首个
     * 存在者权威不回落低层同名区, 删更新后低层恢复;
     * 版本串不比对, 覆盖只认位置。 */
    {
        static const char *singles[5] = {
            "/data/misc/zoneinfo/current/tzdata",
            "/data/misc/zoneinfo/tzdata",
            "/system/usr/share/zoneinfo/tzdata",
            "/apex/com.android.tzdata/etc/tz/tzdata",
            "/usr/share/zoneinfo/tzdata" };
        char *big = (char *)malloc(4194305);
        if (big) {
            for (d = 0; d < 5; d++) {
                size_t len = 0; int trunc = 0, rc;
                rc = uk_init_read_guest_len2(k, singles[d], big,
                                             4194305, &len, &trunc);
                if (rc != 0) continue;
                if (trunc || len < 24) { free(big); return -1; }
                rc = uk_tz_parse_android((const uint8_t *)big,
                                         (long)len, name, z);
                free(big);
                return rc;
            }
            free(big);
        }
    }
    return uk_tz_load(name, z);
}
/* phase52: guest 路径规范化 (相对 dir 或绝对, ./ ../
 * 逐段折叠, 不越根)。成功回 0, out 为绝对 guest 路径。 */
static int uk_tz_guest_norm(const char *dir, const char *tgt,
                            char *out, size_t cap) {
    char joined[384]; char *parts[32]; int np = 0;
    char *save = NULL, *tok; size_t used = 0; int i;
    if (!tgt[0] || strlen(tgt) >= 200) return -1;
    if (tgt[0] == '/')
        snprintf(joined, sizeof(joined), "%s", tgt);
    else
        snprintf(joined, sizeof(joined), "%s/%s", dir, tgt);
    for (tok = strtok_r(joined, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (!strcmp(tok, ".")) continue;
        if (!strcmp(tok, "..")) { if (np) np--; continue; }
        if (np >= 32) return -1;
        parts[np++] = tok;
    }
    if (!np || cap < 2) return -1;
    out[0] = 0;
    for (i = 0; i < np; i++) {
        size_t l = strlen(parts[i]);
        if (used + l + 2 > cap) return -1;
        out[used++] = '/';
        memcpy(out + used, parts[i], l); used += l;
        out[used] = 0;
    }
    return 0;
}
/* phase52: /etc/localtime 非 zoneinfo 形链接目标跟随:
 * 任意 guest TZif 文件路径 (绝对或相对 /etc), 目标本身
 * 再为链接文本时逐跳跟随 (上限 4 跳防环), 相对目标按
 * 其所在目录解析。坏/缺失/成环回 -1 (调用方回 UTC)。 */
static int uk_tz_guest_link_follow(uk_kernel *k, const char *tgt,
                                   uk_tzdata *z, char *name_out,
                                   size_t cap) {
    char dir[192] = "/etc", cur[224];
    char *buf; int hop;
    snprintf(cur, sizeof(cur), "%s", tgt);
    buf = (char *)malloc(262144);
    if (!buf) return -1;
    for (hop = 0; hop < 4; hop++) {
        char path[224]; size_t len = 0; int trunc = 0, rc;
        if (uk_tz_guest_norm(dir, cur, path, sizeof(path))) {
            free(buf); return -1;
        }
        rc = uk_init_read_guest_len2(k, path, buf, 262144,
                                     &len, &trunc);
        if (rc != 0) { free(buf); return -1; }
        if (!trunc && len >= 44 && !memcmp(buf, "TZif", 4)) {
            rc = uk_tz_parse_buf((const uint8_t *)buf,
                                 (long)len, z);
            free(buf);
            if (rc) return -1;
            if (name_out && cap)
                snprintf(name_out, cap, "%s", path);
            return 0;
        }
        if (trunc || !len || len >= 200) { free(buf); return -1; }
        buf[len] = 0;
        while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' ' || buf[len - 1] == '\t'))
            buf[--len] = 0;
        { size_t i; char *slash;
          for (i = 0; i < len; i++)
              if (buf[i] < 33 || buf[i] > 126) break;
          if (!len || i != len) { free(buf); return -1; }
          snprintf(dir, sizeof(dir), "%s", path);
          slash = strrchr(dir, '/');
          if (slash && slash != dir) *slash = 0;
          else snprintf(dir, sizeof(dir), "/");
          snprintf(cur, sizeof(cur), "%s", buf);
        }
    }
    free(buf);
    return -1;
}
/* phase51 guest 本地时区: 回 1 已载 (name_out 为区名或
 * "/etc/localtime"), 0 guest 无时区文件 (调用方回宿主
 * localtime), -1 文件在但坏/未知区 (调用方回 UTC, 同
 * glibc 坏 /etc/localtime 口径, 不继承宿主时区冒充)。
 * 序: /etc/localtime (TZif 副本本体, 或 memfs 符号链接
 * 目标文本 ../usr/share/zoneinfo/<区> 等形) 优先, 次
 * /etc/timezone 区名文本 (Debian/Ubuntu 形)。读走
 * uk_init_read_guest 上下层同源 (memfs 写/删即时生效,
 * rootfs 下层链接由 host resolve 跟随)。 */
static int uk_tz_guest_local(uk_kernel *k, uk_tzdata *z,
                             char *name_out, size_t cap) {
    char *buf; size_t len = 0; int trunc = 0, rc;
    if (name_out && cap) name_out[0] = 0;
    memset(z, 0, sizeof(*z));
    buf = (char *)malloc(262144);
    if (!buf) return 0;
    rc = uk_init_read_guest_len2(k, "/etc/localtime", buf,
                                 262144, &len, &trunc);
    if (rc == 0) {
        if (!trunc && len >= 44 && !memcmp(buf, "TZif", 4)) {
            int pr = uk_tz_parse_buf((const uint8_t *)buf,
                                     (long)len, z);
            free(buf);
            if (pr) return -1;
            if (name_out && cap)
                snprintf(name_out, cap, "/etc/localtime");
            return 1;
        }
        /* memfs 符号链接: 内容即目标路径文本 */
        if (!trunc && len > 0 && len < 200) {
            char tgt[224], *zi;
            size_t i;
            memcpy(tgt, buf, len); tgt[len] = 0;
            while (len && (tgt[len - 1] == '\n' ||
                           tgt[len - 1] == '\r' ||
                           tgt[len - 1] == ' ' ||
                           tgt[len - 1] == '\t'))
                tgt[--len] = 0;
            for (i = 0; i < len; i++)
                if (tgt[i] < 33 || tgt[i] > 126) break;
            zi = strstr(tgt, "zoneinfo/");
            free(buf);
            if (i != len) return -1;
            if (zi && zi[9]) {
                /* phase52: guest 自带 zoneinfo 优先 */
                if (uk_tz_load_guest_first(k, zi + 9, z))
                    return -1;
                if (name_out && cap)
                    snprintf(name_out, cap, "%s", zi + 9);
                return 1;
            }
            /* phase52: 非 zoneinfo 形任意 guest TZif 路径跟随 */
            if (uk_tz_guest_link_follow(k, tgt, z, name_out, cap))
                return -1;
            return 1;
        }
        free(buf);
        return -1;
    }
    rc = uk_init_read_guest_len2(k, "/etc/timezone", buf,
                                 262144, &len, &trunc);
    if (rc != 0) { free(buf); return 0; }
    if (trunc || len == 0 || len >= 64) { free(buf); return -1; }
    buf[len] = 0;
    while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                   buf[len - 1] == ' ' || buf[len - 1] == '\t'))
        buf[--len] = 0;
    if (!len || uk_tz_load_guest_first(k, buf, z)) {
        free(buf); return -1;
    }
    if (name_out && cap) snprintf(name_out, cap, "%s", buf);
    free(buf);
    return 1;
}
/* phase49 POSIX TZ 尾串求值 (clean-room, POSIX.1 形):
 * std offset [dst [offset][,start[/time],end[/time]]];
 * offset 为本地加至 UTC 之值 (与 gmtoff 反号)。规则日
 * Jn / n / Mm.w.d; time 后缀 w(缺省,跳变前墙钟)/s/u。
 * 末转换之后由此求值, 远期 DST 真切换。解析失败回 -2
 * 由调用方沿用末类型, 不冒充。 */
static int64_t uk_days_civil(int y, int m, int d) {
    int era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + doe - 719468;
}
/* Init phase73: 缩写名形制——裸名 >=3 字母,
 * 括号形内串 >=3 且字符集 [A-Za-z0-9+-] (空名/
 * 短名/下划线/斜杠/嵌套 < 皆拒; 宿主 footer 与
 * glibc 求值实证同口径)。校验面与求值面共用,
 * 坏名整串无效不冒充。
 * Init phase76: 括号长判差一修复——a 指向 '<',
 * p 停 '>' 时 p-a = 内串长+1, 内串恰 3 字
 * (<+14> 形) p-a=4, 旧判 >=5 全拒; 改 >=4。 */
static const char *uk_tz_pname(const char *p) {
    const char *a = p;
    if (*p == '<') {
        p++;
        while ((*p >= 'A' && *p <= 'Z') ||
               (*p >= 'a' && *p <= 'z') ||
               (*p >= '0' && *p <= '9') ||
               *p == '+' || *p == '-') p++;
        return (*p == '>' && p - a >= 4) ? p + 1 : NULL;
    }
    while ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z'))
        p++;
    return p - a >= 3 ? p : NULL;
}
static const char *uk_tz_phms(const char *p, int32_t *out,
                              int maxh) {
    int sign = 1, h = 0, m = 0, sec = 0, nd = 0;
    if (*p == '-') { sign = -1; p++; } else if (*p == '+') p++;
    while (*p >= '0' && *p <= '9') { h = h * 10 + (*p++ - '0');
        if (++nd > 3) return NULL; }
    if (!nd || h > maxh) return NULL;
    if (*p == ':') { p++; if (!(*p >= '0' && *p <= '9'))
            return NULL;
        while (*p >= '0' && *p <= '9') m = m * 10 + (*p++ - '0');
        if (m > 59) return NULL;
        if (*p == ':') { p++; if (!(*p >= '0' && *p <= '9'))
                return NULL;
            while (*p >= '0' && *p <= '9')
                sec = sec * 10 + (*p++ - '0');
            if (sec > 59) return NULL; } }
    *out = sign * (h * 3600 + m * 60 + sec);
    return p;
}
/* 规则日 -> 该年日序 epoch (UTC 午夜); -1 失败 */
static int uk_tz_prule(const char *p, const char **next,
                       int year, int64_t *day) {
    int leap = (year % 4 == 0 && year % 100 != 0) ||
               year % 400 == 0;
    if (*p == 'J') { int n = 0, nd = 0; p++;
        while (*p >= '0' && *p <= '9') { n = n * 10 + (*p++ - '0');
            nd++; }
        if (!nd || n < 1 || n > 365) return -1;
        *day = uk_days_civil(year, 1, 1) + (n - 1) +
               (leap && n > 59 ? 1 : 0);
    } else if (*p == 'M') { int mo = 0, wk = 0, wd = 0, dim, first_wd, d;
        static const int mdim[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
        p++;
        while (*p >= '0' && *p <= '9') mo = mo * 10 + (*p++ - '0');
        if (*p++ != '.') return -1;
        while (*p >= '0' && *p <= '9') wk = wk * 10 + (*p++ - '0');
        if (*p++ != '.') return -1;
        while (*p >= '0' && *p <= '9') wd = wd * 10 + (*p++ - '0');
        if (mo < 1 || mo > 12 || wk < 1 || wk > 5 || wd > 6)
            return -1;
        dim = mdim[mo - 1] + (mo == 2 && leap ? 1 : 0);
        first_wd = (int)((uk_days_civil(year, mo, 1) + 4) % 7);
        if (first_wd < 0) first_wd += 7;
        d = 1 + ((wd - first_wd + 7) % 7) + (wk - 1) * 7;
        if (d > dim) d -= 7;
        *day = uk_days_civil(year, mo, d);
    } else { int n = 0, nd = 0;
        while (*p >= '0' && *p <= '9') { n = n * 10 + (*p++ - '0');
            nd++; }
        if (!nd || n > 365) return -1;
        *day = uk_days_civil(year, 1, 1) + n;
    }
    *next = p;
    return 0;
}
static int32_t uk_tz_posix_offset(const char *s, int64_t epoch) {
    const char *p = uk_tz_pname(s);
    int32_t soff, doff, tstart = 7200, tend = 7200;
    int have_dst = 0, sbasis = 'w', ebasis = 'w', y, i;
    const char *srule, *erule;
    time_t tt = (time_t)epoch; struct tm tmv;
    int64_t best = INT64_MIN; int best_dst = -1;
    if (!p || !(p = uk_tz_phms(p, &soff, 24))) return INT32_MIN;
    soff = -soff;
    if (!*p) return soff;
    if (!(p = uk_tz_pname(p))) return INT32_MIN;
    have_dst = 1; doff = soff + 3600;
    if (*p && *p != ',') {
        if (!(p = uk_tz_phms(p, &doff, 24))) return INT32_MIN;
        doff = -doff;
    }
    if (*p != ',') return INT32_MIN; /* 无规则不冒充默认 */
    srule = p + 1;
    { const char *q; int64_t d0;
      if (uk_tz_prule(srule, &q, 2001, &d0)) return INT32_MIN;
      p = q; }
    if (*p == '/') { if (!(p = uk_tz_phms(p + 1, &tstart, 167)))
            return INT32_MIN;
        if (*p == 's' || *p == 'u' || *p == 'g' || *p == 'z' ||
            *p == 'w') sbasis = *p++; }
    if (*p != ',') return INT32_MIN;
    erule = p + 1;
    { const char *q; int64_t d0;
      if (uk_tz_prule(erule, &q, 2001, &d0)) return INT32_MIN;
      p = q; }
    if (*p == '/') { if (!(p = uk_tz_phms(p + 1, &tend, 167)))
            return INT32_MIN;
        if (*p == 's' || *p == 'u' || *p == 'g' || *p == 'z' ||
            *p == 'w') ebasis = *p++; }
    if (*p) return INT32_MIN;
    (void)have_dst;
    if (!gmtime_r(&tt, &tmv)) return INT32_MIN;
    for (y = tmv.tm_year + 1899; y <= tmv.tm_year + 1901; y++) {
        int64_t sd, ed, se, ee; const char *q;
        if (uk_tz_prule(srule, &q, y, &sd) ||
            uk_tz_prule(erule, &q, y, &ed)) return INT32_MIN;
        se = sd * 86400 + tstart -
             (sbasis == 'w' ? soff : sbasis == 's' ? soff : 0);
        ee = ed * 86400 + tend -
             (ebasis == 'w' ? doff : ebasis == 's' ? soff : 0);
        if (se <= epoch && se > best) { best = se; best_dst = 1; }
        if (ee <= epoch && ee > best) { best = ee; best_dst = 0; }
    }
    if (best_dst < 0) return INT32_MIN;
    (void)i;
    return best_dst ? doff : soff;
}
static int32_t uk_tz_offset(const uk_tzdata *z, int64_t epoch) {
    int lo, hi, i;
    /* Init phase74: 仅对账通过的 footer 参与求值 */
    if (z->posix[0] && z->posix_ok &&
        (!z->ntrans || epoch >= z->trans[z->ntrans - 1])) {
        int32_t po = uk_tz_posix_offset(z->posix, epoch);
        if (po != INT32_MIN) return po;
    }
    if (!z->ntrans || epoch < z->trans[0]) {
        for (i = 0; i < z->ntype; i++)
            if (!z->isdst[i]) return z->off[i];
        return z->off[0];
    }
    lo = 0; hi = z->ntrans - 1;
    while (lo < hi) {
        int mid = lo + (hi - lo + 1) / 2;
        if (z->trans[mid] <= epoch) lo = mid; else hi = mid - 1;
    }
    return z->off[z->tidx[lo]];
}
/* 墙钟 (tm 字段) -> epoch (phase50 DST 空缺/重叠归一化,
 * 宿主 systemd-analyze 实测口径): 候选偏移取墙钟 +-48h
 * 内出现过的区偏移逐个校验 (ep=墙钟-偏移 且该时刻区
 * 偏移确为此值)。无有效候选 = 春跳空缺墙钟, 回
 * INT64_MIN 由调用方跳过该候选 (固定日期 never、每日
 * 形整日跳过, 不平移触发); 双有效 = 秋回重叠, 取较
 * 早的首次出现 (DST 侧), 只触发一次。 */
static int64_t uk_tz_wall_epoch(const uk_tzdata *z, struct tm *tmv) {
    int64_t cand = (int64_t)timegm(tmv), best = INT64_MIN;
    int32_t seen[8]; int nseen = 0, i, j;
    for (i = -8; i <= 8; i++) {
        int32_t o = uk_tz_offset(z, cand + (int64_t)i * 21600);
        int64_t ep;
        for (j = 0; j < nseen; j++) if (seen[j] == o) break;
        if (j < nseen) continue;
        if (nseen < 8) seen[nseen++] = o;
        ep = cand - o;
        if (uk_tz_offset(z, ep) == o &&
            (best == INT64_MIN || ep < best))
            best = ep;
    }
    return best;
}
/* phase47 dom 组件: 普通形走 uk_cal_comp, ~N (N=1..31)
 * 为月末倒数第 N 天入 dom_end, 可逗号混排 (~01,15)。 */
static int uk_cal_dom(const char *tok, uk_cal_spec *c) {
    char buf[96]; char *save = NULL, *item;
    c->dom = 0; c->dom_end = 0;
    if (!tok[0] || strlen(tok) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", tok);
    for (item = strtok_r(buf, ",", &save); item;
         item = strtok_r(NULL, ",", &save)) {
        if (item[0] == '~') {
            char *end; long n = strtol(item + 1, &end, 10);
            if (end == item + 1 || *end || n < 1 || n > 31)
                return -1;
            c->dom_end |= 1u << n;
        } else {
            uint64_t m;
            if (uk_cal_comp(item, 1, 31, &m)) return -1;
            c->dom |= (uint32_t)m;
        }
    }
    return (c->dom || c->dom_end) ? 0 : -1;
}
static int uk_cal_parse(uk_kernel *k, const char *text,
                        uk_cal_spec *c) {
    static const struct { const char *alias, *spec; } al[] = {
        { "minutely", "*-*-* *:*:00" },
        { "hourly", "*-*-* *:00:00" },
        { "daily", "*-*-* 00:00:00" },
        { "weekly", "Mon *-*-* 00:00:00" },
        { "monthly", "*-*-01 00:00:00" },
        { "quarterly", "*-01,04,07,10-01 00:00:00" },
        { "semiannually", "*-01,07-01 00:00:00" },
        { "yearly", "*-01-01 00:00:00" },
        { "annually", "*-01-01 00:00:00" },
    };
    char buf[160]; char *save = NULL, *tok;
    int i, seen_date = 0, seen_time = 0, seen_dow = 0;
    uint64_t m;
    memset(c, 0, sizeof(*c));
    c->dow = 0x7f; c->mon = 0x1ffe; c->dom = 0xfffffffeu;
    c->hour = 0; c->min = 1; c->sec = 1;
    c->year_lo = 1970; c->year_hi = 9999;
    if (!text[0] || strlen(text) >= sizeof(buf)) return -1;
    /* phase47 @epoch 绝对时刻形 (systemd 同形) */
    if (text[0] == '@') {
        char *end; long long e = strtoll(text + 1, &end, 10);
        if (end == text + 1 || *end || e <= 0) return -1;
        c->epoch = (int64_t)e;
        return 0;
    }
    snprintf(buf, sizeof(buf), "%s", text);
    for (i = 0; i < 9; i++) {
        /* phase48: 别名可带时区后缀 (daily Asia/Shanghai) */
        size_t alen = strlen(al[i].alias);
        if (!strncmp(buf, al[i].alias, alen) &&
            (!buf[alen] || buf[alen] == ' ' || buf[alen] == '\t')) {
            char nb[160];
            snprintf(nb, sizeof(nb), "%s%s", al[i].spec, buf + alen);
            snprintf(buf, sizeof(buf), "%s", nb);
            break;
        }
    }
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        if (!strcmp(tok, "UTC")) {
            /* phase47 UTC 后缀; phase48 命名时区见下 */
            if (c->utc || c->tz[0]) return -1;
            c->utc = 1;
        } else if (strchr(tok, '/') && !strchr(tok, ':') &&
                   ((tok[0] >= 'A' && tok[0] <= 'Z') ||
                    (tok[0] >= 'a' && tok[0] <= 'z') ||
                    tok[0] == '.')) {
            /* phase48 命名时区: 解析期真载 TZif 校验,
             * 未知区/穿越/坏文件 config_bad 响亮拒;
             * phase53 同求值期 guest zoneinfo 优先 */
            uk_tzdata z;
            if (c->utc || c->tz[0]) return -1;
            if (uk_tz_load_guest_first(k, tok, &z)) return -1;
            uk_tz_free(&z);
            snprintf(c->tz, sizeof(c->tz), "%s", tok);
        } else if (strchr(tok, ':')) {
            char *p1 = strchr(tok, ':'), *p2;
            if (seen_time) return -1;
            seen_time = 1; *p1 = 0; p2 = strchr(p1 + 1, ':');
            if (p2) *p2 = 0;
            if (uk_cal_comp(tok, 0, 23, &m)) return -1;
            c->hour = (uint32_t)m;
            if (uk_cal_comp(p1 + 1, 0, 59, &c->min)) return -1;
            if (p2) {
                if (uk_cal_comp(p2 + 1, 0, 59, &c->sec)) return -1;
            } else c->sec = 1;
        } else if (strchr(tok, '-') &&
                   (tok[0] == '*' || (tok[0] >= '0' && tok[0] <= '9'))) {
            char *p1 = strchr(tok, '-'), *p2;
            if (seen_date || !p1) return -1;
            seen_date = 1; *p1 = 0; p2 = strchr(p1 + 1, '-');
            if (!p2) return -1;
            *p2 = 0;
            if (!strcmp(tok, "*")) { /* 年任意 */ }
            else {
                char *dots = strstr(tok, ".."), *end;
                long a = strtol(tok, &end, 10);
                if (end == tok) return -1;
                if (dots) {
                    long b = strtol(dots + 2, &end, 10);
                    if (end == dots + 2 || *end || a > b) return -1;
                    c->year_lo = (int)a; c->year_hi = (int)b;
                } else {
                    if (*end) return -1;
                    c->year_lo = c->year_hi = (int)a;
                }
                if (c->year_lo < 1970 || c->year_hi > 9999) return -1;
            }
            if (uk_cal_comp(p1 + 1, 1, 12, &m)) return -1;
            c->mon = (uint16_t)m;
            if (uk_cal_dom(p2 + 1, c)) return -1;
        } else {
            uint32_t dm;
            if (!seen_dow && !uk_cal_dow(tok, &dm)) {
                seen_dow = 1; c->dow = dm;
            } else {
                /* phase48 单词时区 (CET/EST5EDT/GMT 等):
                 * 非周几词按区名真载校验, 载不到响亮拒 */
                uk_tzdata z;
                if (c->utc || c->tz[0]) return -1;
                /* phase53 单词区名同 guest 优先 */
                if (uk_tz_load_guest_first(k, tok, &z))
                    return -1;
                uk_tz_free(&z);
                snprintf(c->tz, sizeof(c->tz), "%s", tok);
            }
        }
    }
    return (seen_date || seen_time || seen_dow) ? 0 : -1;
}
/* 下次 (dir=1, 严格大于 after) / 上次 (dir=-1, 严格小于
 * after) 到期墙钟 epoch; 5 年内无匹配回 0。逐日查
 * dow/mon/dom/year, 日内 h/m/s 掩码序枚举。 */
static int64_t uk_cal_elapse(uk_kernel *k, const uk_cal_spec *c,
                             int64_t after, int dir) {
    int off; int64_t result = 0;
    uk_tzdata z; int have_tz = 0;
    /* phase47 @epoch: 单次绝对时刻, 过后无下次 */
    if (c->epoch > 0)
        return (dir > 0 ? c->epoch > after : c->epoch < after)
                   ? c->epoch : 0;
    /* phase48 命名时区: 区数据求值期真载, 载不到回 0
     * (解析期已校验, 文件后消失不假装本地时) */
    memset(&z, 0, sizeof(z));
    if (c->tz[0]) {
        /* phase52/53: 命名区解析+求值 guest 优先 */
        if (uk_tz_load_guest_first(k, c->tz, &z)) return 0;
        have_tz = 1;
    } else if (!c->utc && k) {
        /* phase51: 无后缀按 guest 本地时区求值 (DST 空缺/
         * 重叠同命名区口径); 坏文件合成 UTC 区, 全无才
         * 落下方宿主 localtime 面。 */
        int gr = uk_tz_guest_local(k, &z, NULL, 0);
        if (gr > 0) have_tz = 1;
        else if (gr < 0) {
            z.ntrans = 0; z.ntype = 1;
            z.trans = (int64_t *)calloc(1, 8);
            z.tidx = (uint8_t *)calloc(1, 1);
            z.off = (int32_t *)calloc(1, 4);
            z.isdst = (uint8_t *)calloc(1, 1);
            if (!z.trans || !z.tidx || !z.off || !z.isdst) {
                uk_tz_free(&z); return 0;
            }
            have_tz = 1;
        }
    }
    /* phase49: 固定年份在 5 年窗外时搜索基点跳至该年,
     * 否则远期固定日期恒回 0 (systemd 真给出下次) */
    { int64_t base_after = after;
      if (dir > 0 && c->year_lo > 1970) {
          int64_t j = uk_days_civil(c->year_lo, 1, 1) * 86400 - 172800;
          if (j > base_after) base_after = j;
      } else if (dir < 0 && c->year_hi < 9999) {
          int64_t j = uk_days_civil(c->year_hi, 12, 31) * 86400 + 172800;
          if (j < base_after) base_after = j;
      }
      after = base_after; }
    for (off = 0; off < 366 * 5 && !result; off++) {
        time_t base = (time_t)after;
        struct tm tmv; int hi, mi, si, dim;
        static const int mdays[12] = {31,28,31,30,31,30,
                                      31,31,30,31,30,31};
        if (have_tz) {
            time_t bl = (time_t)(after + uk_tz_offset(&z, after));
            gmtime_r(&bl, &tmv);
        } else if (c->utc) gmtime_r(&base, &tmv);
        else localtime_r(&base, &tmv);
        tmv.tm_mday += dir * off;
        tmv.tm_hour = 12; tmv.tm_min = 0; tmv.tm_sec = 0;
        tmv.tm_isdst = -1;
        if (have_tz || c->utc) {
            time_t norm = timegm(&tmv);
            if (norm == (time_t)-1) continue;
            gmtime_r(&norm, &tmv);
        } else if (mktime(&tmv) == (time_t)-1) continue;
        if (!(c->dow & (1u << tmv.tm_wday))) continue;
        if (!(c->mon & (1u << (tmv.tm_mon + 1)))) continue;
        dim = mdays[tmv.tm_mon] +
              (tmv.tm_mon == 1 &&
               ((tmv.tm_year + 1900) % 4 == 0 &&
                ((tmv.tm_year + 1900) % 100 != 0 ||
                 (tmv.tm_year + 1900) % 400 == 0)) ? 1 : 0);
        if (!(c->dom & (1u << tmv.tm_mday)) &&
            !(c->dom_end & (1u << (dim - tmv.tm_mday + 1))))
            continue;
        if (tmv.tm_year + 1900 < c->year_lo ||
            tmv.tm_year + 1900 > c->year_hi) continue;
        for (hi = 0; hi < 24; hi++) {
            int h = dir > 0 ? hi : 23 - hi;
            if (!(c->hour & (1u << h))) continue;
            for (mi = 0; mi < 60; mi++) {
                int mn = dir > 0 ? mi : 59 - mi;
                if (!(c->min & (1ULL << mn))) continue;
                for (si = 0; si < 60; si++) {
                    int sc = dir > 0 ? si : 59 - si;
                    struct tm cand = tmv; time_t ct;
                    if (!(c->sec & (1ULL << sc))) continue;
                    cand.tm_hour = h; cand.tm_min = mn;
                    cand.tm_sec = sc; cand.tm_isdst = -1;
                    if (have_tz) {
                        int64_t we = uk_tz_wall_epoch(&z, &cand);
                        /* phase50 空缺墙钟跳过该候选 */
                        if (we == INT64_MIN) continue;
                        ct = (time_t)we;
                    } else if (c->utc) ct = timegm(&cand);
                    else {
                        struct tm back;
                        ct = mktime(&cand);
                        if (ct == (time_t)-1) continue;
                        /* phase50 本地时区空缺墙钟: mktime
                         * 平移落点往返字段不符则跳过, 同
                         * systemd 不平移触发口径 */
                        if (!localtime_r(&ct, &back) ||
                            back.tm_year != cand.tm_year ||
                            back.tm_mon != cand.tm_mon ||
                            back.tm_mday != cand.tm_mday ||
                            back.tm_hour != cand.tm_hour ||
                            back.tm_min != cand.tm_min ||
                            back.tm_sec != cand.tm_sec)
                            continue;
                    }
                    if (ct == (time_t)-1) continue;
                    if (dir > 0 && (int64_t)ct > after)
                        result = (int64_t)ct;
                    if (dir < 0 && (int64_t)ct < after)
                        result = (int64_t)ct;
                    if (result) break;
                }
                if (result) break;
            }
            if (result) break;
        }
    }
    if (have_tz) uk_tz_free(&z);
    return result;
}
static int64_t uk_cal_next_svc(uk_kernel *k, uk_svc *s,
                               int64_t after, int dir) {
    int64_t best = 0; int i;
    for (i = 0; i < s->timer_cal_n; i++) {
        int64_t e = uk_cal_elapse(k, &s->timer_cal[i], after, dir);
        if (!e) continue;
        if (!best || (dir > 0 ? e < best : e > best)) best = e;
    }
    return best;
}
/* RestartSteps 退避: 第 n 次重启 (restarts 已自增) 延迟
 * RestartSec << min(n-1, steps), RestartMaxDelaySec 封顶;
 * steps=0 不增长 (同 systemd 默认), maxdelay 单独设只封顶。 */
static int uk_svc_restart_delay_ms(uk_svc *s) {
    int shift = s->restarts > 0 ? s->restarts - 1 : 0;
    int64_t d;
    if (shift > s->restart_steps) shift = s->restart_steps;
    d = (int64_t)s->restart_ms << shift;
    if (s->restart_max_delay_ms > 0 && d > s->restart_max_delay_ms)
        d = s->restart_max_delay_ms;
    if (d > 3600000) d = 3600000;
    return (int)d;
}
/* init-boot phase33: Listen 主机名解析。只查 guest
 * /etc/hosts 真文件 (memfs 优先/rootfs 下层, 同 unit
 * 读取口径) + 内置名 (localhost/ukernel/ip6-*,
 * 同 netview 生成 hosts 口径), 不走宿主 DNS (不冒充
 * guest 解析、不泄漏查询)。want6 (方括号形) 只取
 * v6; 无括号优先 v4、无 v4 取 v6。成功回 family,
 * ip_out 填数值地址串; 未知/坏名回 -1。 */
static int uk_sock_hostname_valid(const char *h) {
    size_t i, n = strlen(h);
    if (!n || n > 63 || h[0] == '.' || h[0] == '-' ||
        h[n - 1] == '.' || h[n - 1] == '-')
        return 0;
    for (i = 0; i < n; i++) {
        char c = h[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return 0;
        if (c == '.' && (h[i + 1] == '.' || h[i + 1] == '-'))
            return 0;
        if (c == '-' && h[i + 1] == '.') return 0;
    }
    return 1;
}
static int uk_sock_resolve_host(uk_kernel *k, const char *host,
                                int want6, char *ip_out,
                                size_t cap) {
    char text[8192]; size_t len = 0;
    char best4[64] = "", best6[64] = "";
    if (!uk_sock_hostname_valid(host)) return -1;
    if (uk_init_read_guest_len(k, "/etc/hosts", text,
                               sizeof(text), &len) == 0) {
        char *save = NULL, *line;
        for (line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char *hash = strchr(line, '#'), *lsave = NULL;
            char *ip, *name;
            if (hash) *hash = 0;
            ip = strtok_r(line, " \t\r", &lsave);
            if (!ip) continue;
            for (name = strtok_r(NULL, " \t\r", &lsave); name;
                 name = strtok_r(NULL, " \t\r", &lsave)) {
                struct in_addr a4; struct in6_addr a6;
                if (strcasecmp(name, host)) continue;
                if (!best4[0] &&
                    inet_pton(AF_INET, ip, &a4) == 1)
                    snprintf(best4, sizeof(best4), "%s", ip);
                else if (!best6[0] &&
                         inet_pton(AF_INET6, ip, &a6) == 1)
                    snprintf(best6, sizeof(best6), "%s", ip);
            }
        }
    }
    if (!best4[0] && !best6[0]) {
        if (!strcasecmp(host, "localhost")) {
            snprintf(best4, sizeof(best4), "127.0.0.1");
            snprintf(best6, sizeof(best6), "::1");
        } else if (!strcasecmp(host, "ukernel"))
            snprintf(best4, sizeof(best4), "127.0.1.1");
        else if (!strcasecmp(host, "ip6-localhost") ||
                 !strcasecmp(host, "ip6-loopback"))
            snprintf(best6, sizeof(best6), "::1");
        else if (!strcasecmp(host, "ip6-allnodes"))
            snprintf(best6, sizeof(best6), "ff02::1");
        else if (!strcasecmp(host, "ip6-allrouters"))
            snprintf(best6, sizeof(best6), "ff02::2");
    }
    if (want6) {
        if (!best6[0]) return -1;
        snprintf(ip_out, cap, "%s", best6);
        return 10;
    }
    if (best4[0]) {
        snprintf(ip_out, cap, "%s", best4);
        return 2;
    }
    if (best6[0]) {
        snprintf(ip_out, cap, "%s", best6);
        return 10;
    }
    return -1;
}
/* init-boot phase34: Listen 服务名端口解析。只查
 * guest /etc/services 真文件 (memfs 优先/rootfs 下层,
 * 同 unit 读取口径; name port/proto aliases 形,
 * 注释/别名/大小写不敏感, proto 须与监听型匹配:
 * stream=tcp/datagram=udp, 不匹配条目不冒充) +
 * 内置熟知表 (文件无此名时兜底, 同 phase33 内置
 * 主机名口径), 不走宿主 getservbyname (不冒充
 * guest 解析)。数字端口 1..65535 原口径。成功回
 * 端口, 未知服务名/坏名形回 -1。 */
static int uk_sock_parse_port(uk_kernel *k, const char *ps,
                              const char *proto) {
    char *end; long port; size_t i, n = strlen(ps);
    static const struct { const char *name; int port;
                          const char *proto; } builtin[] = {
        { "ssh", 22, "tcp" }, { "smtp", 25, "tcp" },
        { "domain", 53, "tcp" }, { "domain", 53, "udp" },
        { "http", 80, "tcp" }, { "pop3", 110, "tcp" },
        { "imap", 143, "tcp" }, { "ldap", 389, "tcp" },
        { "ldap", 389, "udp" }, { "https", 443, "tcp" },
        { "submission", 587, "tcp" },
        { "imaps", 993, "tcp" }, { "pop3s", 995, "tcp" },
    };
    if (!n || n > 63) return -1;
    port = strtol(ps, &end, 10);
    if (end != ps && !*end)
        return (port >= 1 && port <= 65535) ? (int)port : -1;
    if (ps[0] == '-' || ps[n - 1] == '-') return -1;
    for (i = 0; i < n; i++) {
        char c = ps[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-'))
            return -1;
    }
    { char text[65536]; size_t len = 0;
      if (uk_init_read_guest_len(k, "/etc/services", text,
                                 sizeof(text), &len) == 0) {
          char *save = NULL, *line;
          for (line = strtok_r(text, "\n", &save); line;
               line = strtok_r(NULL, "\n", &save)) {
              char *hash = strchr(line, '#'), *lsave = NULL;
              char *name, *pp, *alias, *slash;
              long p2; int match;
              if (hash) *hash = 0;
              name = strtok_r(line, " \t\r", &lsave);
              pp = name ? strtok_r(NULL, " \t\r", &lsave)
                        : NULL;
              if (!pp) continue;
              slash = strchr(pp, '/');
              if (!slash || strcasecmp(slash + 1, proto))
                  continue;
              p2 = strtol(pp, &end, 10);
              if (end != slash || p2 < 1 || p2 > 65535)
                  continue;
              match = !strcasecmp(name, ps);
              while (!match &&
                     (alias = strtok_r(NULL, " \t\r",
                                       &lsave)) != NULL)
                  match = !strcasecmp(alias, ps);
              if (match) return (int)p2;
          }
      } }
    for (i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
        if (!strcasecmp(builtin[i].name, ps) &&
            !strcmp(builtin[i].proto, proto))
            return builtin[i].port;
    return -1;
}
/* phase25: ListenStream/ListenDatagram 地址形解析。
 * unix 路径/abstract(@) family=1; 裸端口 (通配 v4)、
 * IPv4:端口 family=2; [IPv6]:端口 family=10。
 * init-boot phase33: name:端口/[name]:端口主机名形
 * 经 uk_sock_resolve_host 解析, canon_out 填规范化
 * 数值形, bind/status/show/重复判定同源数值面。
 * init-boot phase34: 端口位可为服务名 (裸服务名/
 * host:服务名/[host]:服务名均可), 经
 * uk_sock_parse_port 按 proto 解析, canon 端口位
 * 规范化为数字 (与同址数字形重复判定同源)。
 * 坏地址/坏端口/未知主机名/未知服务名回 -1 响亮
 * 拒。成功回 family, port_out 填端口。 */
static int uk_sock_parse_addr(uk_kernel *k, const char *v,
                              const char *proto,
                              int *port_out, char *canon,
                              size_t canon_cap) {
    const char *colon, *ps;
    char host[64], ip[64]; int port;
    *port_out = 0;
    snprintf(canon, canon_cap, "%s", v);
    if (v[0] == '/' || v[0] == '@') return 1;
    if (v[0] == '[') {
        const char *rb = strchr(v, ']');
        struct in6_addr a6; int fam;
        if (!rb || rb[1] != ':' || (size_t)(rb - v - 1) >=
                sizeof(host) || rb == v + 1)
            return -1;
        memcpy(host, v + 1, (size_t)(rb - v - 1));
        host[rb - v - 1] = 0;
        ps = rb + 2;
        port = uk_sock_parse_port(k, ps, proto);
        if (port < 0) return -1;
        if (inet_pton(AF_INET6, host, &a6) == 1) {
            snprintf(canon, canon_cap, "[%s]:%d", host, port);
            *port_out = port;
            return 10;
        }
        fam = uk_sock_resolve_host(k, host, 1, ip, sizeof(ip));
        if (fam != 10) return -1;
        snprintf(canon, canon_cap, "[%s]:%d", ip, port);
        *port_out = port;
        return 10;
    }
    colon = strrchr(v, ':');
    if (!colon) {
        port = uk_sock_parse_port(k, v, proto);
        if (port < 0) return -1;
        snprintf(canon, canon_cap, "%d", port);
        *port_out = port;
        return 2;
    }
    if (colon == v || (size_t)(colon - v) >= sizeof(host))
        return -1;
    memcpy(host, v, (size_t)(colon - v));
    host[colon - v] = 0;
    ps = colon + 1;
    port = uk_sock_parse_port(k, ps, proto);
    if (port < 0) return -1;
    { struct in_addr a4;
      if (inet_pton(AF_INET, host, &a4) == 1) {
          snprintf(canon, canon_cap, "%s:%d", host, port);
          *port_out = port;
          return 2;
      } }
    { int fam = uk_sock_resolve_host(k, host, 0, ip,
                                     sizeof(ip));
      if (fam < 0) return -1;
      if (fam == 10)
          snprintf(canon, canon_cap, "[%s]:%d", ip, port);
      else
          snprintf(canon, canon_cap, "%s:%d", ip, port);
      *port_out = port;
      return fam; }
}
/* init-boot phase44: Environment= 解析 (systemd.service(5)):
 * 空赋值重置累积表; 否则空白分词、单/双引号分组 (引号
 * 本身剥除), 每词须 NAME=value 且名合法, 坏词/超表
 * config_bad 响亮拒启不静默丢。 */
static int uk_env_name_ok(const char *tok, const char *eq) {
    const char *p;
    if (eq == tok) return 0;
    if (!((*tok >= 'A' && *tok <= 'Z') ||
          (*tok >= 'a' && *tok <= 'z') || *tok == '_'))
        return 0;
    for (p = tok + 1; p < eq; p++)
        if (!((*p >= 'A' && *p <= 'Z') ||
              (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_'))
            return 0;
    return 1;
}

/* init-boot phase51: BindPaths=/BindReadOnlyPaths= 解析
 * (systemd.exec(5)): 空白分词 src[:dst[:opts]], src/dst
 * 须绝对 (dst 缺省=src), '-' 前缀源缺失忽略, opts 只认
 * ro/rw (余者 config_bad 响亮不静默丢); 空赋值重置
 * 本类条目 (BindPaths 清 rw 类, BindReadOnlyPaths 清
 * ro 类, 同 systemd 重置口径)。 */
static void uk_svc_parse_bind_paths(uk_svc *s, const char *v,
                                    int from_ro) {
    const char *p = v;
    const char *what = from_ro ? "BindReadOnlyPaths" : "BindPaths";
    if (!*v) {
        int i, w = 0;
        for (i = 0; i < s->bind_n; i++) {
            if (s->bind_from_ro[i] == from_ro) continue;
            if (w != i) {
                memcpy(s->bind_src[w], s->bind_src[i], 160);
                memcpy(s->bind_dst[w], s->bind_dst[i], 160);
                s->bind_ro[w] = s->bind_ro[i];
                s->bind_ignore[w] = s->bind_ignore[i];
                s->bind_from_ro[w] = s->bind_from_ro[i];
            }
            w++;
        }
        s->bind_n = w;
        return;
    }
    while (*p) {
        char tok[340], *c1, *c2 = NULL;
        size_t tn = 0; int ign = 0, ro = from_ro;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        while (*p && *p != ' ' && *p != '\t') {
            if (tn + 1 < sizeof(tok)) tok[tn++] = *p;
            p++;
        }
        tok[tn] = 0;
        { char *q = tok;
          if (*q == '-') { ign = 1; q++; }
          c1 = strchr(q, ':');
          if (c1) { *c1 = 0; c2 = strchr(c1 + 1, ':');
                    if (c2) *c2 = 0; }
          if (q[0] != '/' || (c1 && c1[1] != '/') ||
              s->bind_n >= 4) {
              uk_svc_config_bad(s, what, tok); return;
          }
          if (c2) {
              char *save = NULL, *opt;
              for (opt = strtok_r(c2 + 1, ",", &save); opt;
                   opt = strtok_r(NULL, ",", &save)) {
                  if (!strcmp(opt, "ro")) ro = 1;
                  else if (!strcmp(opt, "rw")) ro = 0;
                  else { uk_svc_config_bad(s, what, tok);
                         return; }
              }
          }
          snprintf(s->bind_src[s->bind_n], 160, "%s", q);
          snprintf(s->bind_dst[s->bind_n], 160, "%s",
                   c1 ? c1 + 1 : q);
          s->bind_ro[s->bind_n] = ro;
          s->bind_ignore[s->bind_n] = ign;
          s->bind_from_ro[s->bind_n] = from_ro;
          s->bind_n++; }
    }
}
static void uk_svc_parse_environment(uk_svc *s, const char *v) {
    const char *p = v;
    if (!*v) { s->svc_env_n = 0; return; }
    while (*p) {
        char tok[160]; size_t tn = 0; char quote = 0;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        while (*p && (quote || (*p != ' ' && *p != '\t'))) {
            char c = *p++;
            if (quote) {
                if (c == quote) { quote = 0; continue; }
                if (c == '\\' && quote == '"' && *p) c = *p++;
            } else if (c == '\'' || c == '"') {
                quote = c; continue;
            } else if (c == '\\' && *p) c = *p++;
            if (tn + 1 < sizeof(tok)) tok[tn++] = c;
        }
        tok[tn] = 0;
        { const char *eq = strchr(tok, '=');
          if (quote || !eq || !uk_env_name_ok(tok, eq) ||
              s->svc_env_n >= 16) {
              uk_svc_config_bad(s, "Environment", tok);
              return;
          }
          snprintf(s->svc_env[s->svc_env_n],
                   sizeof(s->svc_env[0]), "%s", tok);
          s->svc_env_n++; }
    }
}
/* Init phase96: StandardInput/Output/Error= 校验
 * (chan 0/1/2)。空赋值清回未设; file:/append:/
 * truncate: 须绝对路径无空格 (append/truncate 仅
 * 输出面, journal 仅输出面); tty/data:/fd:/kmsg 等
 * 未建面与坏值 config_bad 响亮拒, 旧值保留。 */
static void uk_svc_parse_std96(uk_svc *s, int chan,
                               const char *v) {
    static const char *names[3] = { "StandardInput",
        "StandardOutput", "StandardError" };
    char *dst = chan == 0 ? s->std_in
              : chan == 1 ? s->std_out : s->std_err;
    const char *path = NULL;
    int ok = 0;
    if (!*v) { dst[0] = 0; return; }
    if (strlen(v) >= 160) ok = 0;
    else if (!strcmp(v, "null") || !strcmp(v, "socket") ||
             !strcmp(v, "inherit"))
        ok = 1;
    else if (!strcmp(v, "journal"))
        ok = chan != 0;
    else if (!strncmp(v, "file:", 5))
        path = v + 5, ok = 1;
    else if (chan != 0 && !strncmp(v, "append:", 7))
        path = v + 7, ok = 1;
    else if (chan != 0 && !strncmp(v, "truncate:", 9))
        path = v + 9, ok = 1;
    if (ok && path &&
        (path[0] != '/' || !path[1] || strchr(path, ' ')))
        ok = 0;
    if (ok) snprintf(dst, 160, "%s", v);
    else uk_svc_config_bad(s, names[chan], v);
}
static void uk_svc_parse(uk_kernel *k, uk_svc *s,
                         const char *text) {
    const char *p = text;
    while (*p) {
        char line[320]; size_t ln = 0;
        while (p[ln] && p[ln] != '\n' && ln < sizeof(line) - 1) ln++;
        memcpy(line, p, ln); line[ln] = 0;
        p += ln + (p[ln] == '\n' ? 1 : 0);
        if (!strncmp(line, "ExecStart=", 10))
            uk_svc_append_cmd(s->exec_start, sizeof(s->exec_start),
                              line + 10);
        else if (!strncmp(line, "ExecStop=", 9))
            uk_svc_append_cmd(s->exec_stop, sizeof(s->exec_stop),
                              line + 9);
        else if (!strncmp(line, "ExecStartPost=", 14))
            uk_svc_append_cmd(s->exec_post, sizeof(s->exec_post),
                              line + 14);
        else if (!strncmp(line, "ExecStopPost=", 13))
            uk_svc_append_cmd(s->exec_stop_post,
                              sizeof(s->exec_stop_post), line + 13);
        else if (!strncmp(line, "ExecReload=", 11))
            uk_svc_append_cmd(s->exec_reload, sizeof(s->exec_reload),
                              line + 11);
        else if (!strncmp(line, "Description=", 12))
            snprintf(s->desc, sizeof(s->desc), "%s", line + 12);
        else if (!strncmp(line, "Type=", 5)) {
            /* Init phase79: Type 枚举校验 (systemd.service
             * 七形), 坏值 config_bad 拒启且保留旧值,
             * 旧面任意串静默按 simple 跑 */
            const char *v = line + 5;
            if (!strcmp(v, "simple") || !strcmp(v, "exec") ||
                !strcmp(v, "forking") || !strcmp(v, "oneshot") ||
                !strcmp(v, "dbus") || !strcmp(v, "notify") ||
                !strcmp(v, "notify-reload") || !strcmp(v, "idle"))
                snprintf(s->type, sizeof(s->type), "%s", v);
            else uk_svc_config_bad(s, "Type", v);
        }
        else if (!strncmp(line, "BusName=", 8)) {
            /* Init phase79: BusName= D-Bus well-known 名形
             * (至少一个点, 元素 [A-Za-z0-9_-] 且不以
             * 数字开头, 空赋值清), 坏形 config_bad 拒启;
             * 旧面完全未解析静默吞 */
            const char *v = line + 8; int ok = 1, dots = 0;
            size_t j, vl = strlen(v);
            if (!*v) s->bus_name[0] = 0;
            else {
                if (vl >= sizeof(s->bus_name)) ok = 0;
                for (j = 0; ok && j < vl; j++) {
                    char c = v[j];
                    if (c == '.') {
                        dots++;
                        if (!j || v[j - 1] == '.' || j + 1 == vl)
                            ok = 0;
                    } else if (!((c >= 'a' && c <= 'z') ||
                                 (c >= 'A' && c <= 'Z') ||
                                 (c >= '0' && c <= '9') ||
                                 c == '_' || c == '-'))
                        ok = 0;
                    else if ((j == 0 || v[j - 1] == '.') &&
                             c >= '0' && c <= '9')
                        ok = 0;
                }
                if (ok && dots >= 1)
                    snprintf(s->bus_name, sizeof(s->bus_name),
                             "%s", v);
                else uk_svc_config_bad(s, "BusName", v);
            }
        }
        else if (!strncmp(line, "Restart=", 8))
            snprintf(s->restart, sizeof(s->restart), "%s", line + 8);
        else if (!strncmp(line, "ExecStartPre=", 13))
            uk_svc_append_cmd(s->exec_pre, sizeof(s->exec_pre),
                              line + 13);
        else if (!strncmp(line, "ExecCondition=", 14))
            uk_svc_append_cmd(s->exec_cond, sizeof(s->exec_cond),
                              line + 14);
        else if (!strncmp(line, "OnFailure=", 10))
            uk_svc_append_list(s->on_failure, sizeof(s->on_failure),
                               line + 10);
        else if (!strncmp(line, "OnSuccess=", 10))
            uk_svc_append_list(s->on_success, sizeof(s->on_success),
                               line + 10);
        else if (!strncmp(line, "FailureAction=", 14))
            snprintf(s->failure_action, sizeof(s->failure_action),
                     "%s", line + 14);
        else if (!strncmp(line, "SuccessAction=", 14))
            snprintf(s->success_action, sizeof(s->success_action),
                     "%s", line + 14);
        else if (!strncmp(line, "Wants=", 6))
            uk_svc_append_list(s->wants, sizeof(s->wants), line + 6);
        else if (!strncmp(line, "Requires=", 9))
            uk_svc_append_list(s->requires, sizeof(s->requires), line + 9);
        else if (!strncmp(line, "After=", 6))
            uk_svc_append_list(s->after, sizeof(s->after), line + 6);
        else if (!strncmp(line, "Conflicts=", 10))
            uk_svc_append_list(s->conflicts, sizeof(s->conflicts),
                               line + 10);
        else if (!strncmp(line, "Before=", 7))
            uk_svc_append_list(s->before, sizeof(s->before), line + 7);
        else if (!strncmp(line, "WantedBy=", 9))
            uk_svc_append_list(s->wanted_by,
                               sizeof(s->wanted_by), line + 9);
        else if (!strncmp(line, "DefaultInstance=", 16)) {
            /* init-boot phase47: 单实例名 (无 @/空白,
             * 空赋值清); 坏形 config_bad 拒绝启动 */
            const char *v = line + 16; int ok = *v != 0, j;
            for (j = 0; v[j]; j++) {
                char c = v[j];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' ||
                      c == '-' || c == '.' || c == ':' ||
                      c == '\\'))
                    ok = 0;
            }
            if (!*v) s->default_instance[0] = 0;
            else if (ok && strlen(v) < sizeof(s->default_instance))
                snprintf(s->default_instance,
                         sizeof(s->default_instance), "%s", v);
            else uk_svc_config_bad(s, "DefaultInstance", v);
        }
        else if (!strncmp(line, "Alias=", 6))
            /* init-boot phase47: 别名表 (空赋值重置) */
            uk_svc_append_list(s->aliases,
                               sizeof(s->aliases), line + 6);
        else if (!strncmp(line, "Also=", 5))
            /* init-boot phase47: enable/disable 联动表 */
            uk_svc_append_list(s->also,
                               sizeof(s->also), line + 5);
        else if (!strncmp(line, "SuccessExitStatus=", 18)) {
            uk_svc_append_list(s->success_exit,
                               sizeof(s->success_exit), line + 18);
            if (line[18]) { /* 逐 token 校验, 非法拒绝启动 */
                char buf[128], *save = NULL, *tok;
                snprintf(buf, sizeof(buf), "%s", line + 18);
                for (tok = strtok_r(buf, " \t", &save); tok;
                     tok = strtok_r(NULL, " \t", &save)) {
                    char *end; long n = strtol(tok, &end, 10);
                    if (end != tok && !*end && n >= 0 && n <= 255)
                        continue;
                    if (uk_svc_parse_signal(tok) > 0) continue;
                    uk_svc_config_bad(s, "SuccessExitStatus", tok);
                }
            }
        }
        else if (!strncmp(line, "KillSignal=", 11)) {
            int sig = uk_svc_parse_signal(line + 11);
            if (sig > 0) s->kill_signal = sig;
            else uk_svc_config_bad(s, "KillSignal", line + 11);
        }
        else if (!strncmp(line, "KillMode=", 9)) {
            const char *v = line + 9;
            if (!strcmp(v, "control-group") ||
                !strcmp(v, "process") || !strcmp(v, "mixed") ||
                !strcmp(v, "none"))
                snprintf(s->kill_mode, sizeof(s->kill_mode),
                         "%s", v);
            else uk_svc_config_bad(s, "KillMode", v);
        }
        else if (!strncmp(line, "FinalKillSignal=", 16)) {
            int sig = uk_svc_parse_signal(line + 16);
            if (sig > 0) s->final_kill_signal = sig;
            else uk_svc_config_bad(s, "FinalKillSignal",
                                   line + 16);
        }
        else if (!strncmp(line, "TimeoutStopSec=", 15)) {
            int ms = uk_svc_parse_time_ms(line + 15);
            if (ms != -2) s->timeout_stop_ms = ms;
            else uk_svc_config_bad(s, "TimeoutStopSec", line + 15);
        }
        else if (!strncmp(line, "SendSIGKILL=", 12))
            s->send_sigkill = strcmp(line + 12, "no") &&
                              strcmp(line + 12, "false");
        else if (!strncmp(line, "RestartSec=", 11)) {
            int ms = uk_svc_parse_time_ms(line + 11);
            if (ms == -1) s->restart_ms = 0;
            else if (ms > 0) s->restart_ms = ms;
            else uk_svc_config_bad(s, "RestartSec", line + 11);
        }
        else if (!strncmp(line, "StartLimitBurst=", 16)) {
            char *end; long n = strtol(line + 16, &end, 10);
            if (end != line + 16 && !*end && n >= 0 && n <= 1000)
                s->start_limit_burst = (int)n;
            else uk_svc_config_bad(s, "StartLimitBurst", line + 16);
        }
        else if (!strncmp(line, "StartLimitIntervalSec=", 22)) {
            int ms = uk_svc_parse_time_ms(line + 22);
            if (ms == -1) s->start_limit_interval_ms = 0;
            else if (ms > 0) s->start_limit_interval_ms = ms;
            else uk_svc_config_bad(s, "StartLimitIntervalSec",
                                   line + 22);
        }
        else if (!strncmp(line, "StartLimitAction=", 17))
            snprintf(s->start_limit_action,
                     sizeof(s->start_limit_action), "%s", line + 17);
        else if (!strncmp(line, "RestartSteps=", 13)) {
            char *end; long n = strtol(line + 13, &end, 10);
            if (end != line + 13 && !*end && n >= 0 && n <= 16)
                s->restart_steps = (int)n;
            else uk_svc_config_bad(s, "RestartSteps", line + 13);
        }
        else if (!strncmp(line, "RestartMaxDelaySec=", 19)) {
            int ms = uk_svc_parse_time_ms(line + 19);
            if (ms == -1) s->restart_max_delay_ms = 0;
            else if (ms > 0) s->restart_max_delay_ms = ms;
            else uk_svc_config_bad(s, "RestartMaxDelaySec",
                                   line + 19);
        }
        else if (!strncmp(line, "WatchdogSec=", 12)) {
            int ms = uk_svc_parse_time_ms(line + 12);
            if (ms == -1) s->watchdog_ms = 0;
            else if (ms > 0) s->watchdog_ms = ms;
            else uk_svc_config_bad(s, "WatchdogSec", line + 12);
        }
        else if (!strncmp(line, "TimeoutStartSec=", 16)) {
            int ms = uk_svc_parse_time_ms(line + 16);
            if (ms != -2) s->timeout_start_ms = ms;
            else uk_svc_config_bad(s, "TimeoutStartSec", line + 16);
        }
        else if (!strncmp(line, "NotifyAccess=", 13)) {
            if (!strcmp(line + 13, "main") ||
                !strcmp(line + 13, "exec") ||
                !strcmp(line + 13, "all") ||
                !strcmp(line + 13, "none"))
                snprintf(s->notify_access,
                         sizeof(s->notify_access), "%s", line + 13);
            else uk_svc_config_bad(s, "NotifyAccess", line + 13);
        }
        else if (!strncmp(line, "FileDescriptorStoreMax=", 23)) {
            char *end; long n = strtol(line + 23, &end, 10);
            if (end != line + 23 && !*end && n >= 0 && n <= 1024)
                s->fdstore_max = (int)n;
            else uk_svc_config_bad(s, "FileDescriptorStoreMax",
                                   line + 23);
        }
        else if (!strncmp(line, "FileDescriptorStorePreserve=", 28)) {
            const char *v = line + 28;
            if (!strcmp(v, "restart")) s->fdstore_preserve = 0;
            else if (!strcmp(v, "yes") || !strcmp(v, "true") ||
                     !strcmp(v, "on") || !strcmp(v, "1"))
                s->fdstore_preserve = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false") ||
                     !strcmp(v, "off") || !strcmp(v, "0"))
                s->fdstore_preserve = 2;
            else uk_svc_config_bad(s, "FileDescriptorStorePreserve", v);
        }
        else if (!strncmp(line, "PIDFile=", 8)) {
            /* phase36: PIDFile 须绝对路径 (systemd 口径),
             * 空赋值清; 相对路径 config_bad 拒绝启动 */
            if (!line[8]) s->pid_file[0] = 0;
            else if (line[8] == '/' || line[8] == '%')
                /* init-boot phase43: % specifier 展开后须绝对 */
                snprintf(s->pid_file, sizeof(s->pid_file),
                         "%s", line + 8);
            else uk_svc_config_bad(s, "PIDFile", line + 8);
        }
        else if (!strncmp(line, "WorkingDirectory=", 17)) {
            /* init-boot phase43: systemd 口径绝对路径,
             * '-' 前缀缺失忽略, ~ 家目录, 空清回缺省 /,
             * 相对路径 config_bad; % specifier 展开后校验 */
            const char *v = line + 17;
            s->work_dir_ignore = 0;
            if (!*v) s->work_dir[0] = 0;
            else {
                if (*v == '-') { s->work_dir_ignore = 1; v++; }
                if (*v == '/' || *v == '~' || *v == '%')
                    snprintf(s->work_dir, sizeof(s->work_dir),
                             "%s", v);
                else uk_svc_config_bad(s, "WorkingDirectory",
                                       line + 17);
            }
        }
        else if (!strncmp(line, "RootDirectory=", 14)) {
            /* init-boot phase48: systemd 口径绝对路径,
             * 空赋值清回外层根, 相对 config_bad;
             * % specifier 展开后校验同 WorkingDirectory */
            const char *v = line + 14;
            if (!*v) s->root_dir[0] = 0;
            else if (*v == '/' || *v == '%')
                snprintf(s->root_dir, sizeof(s->root_dir),
                         "%s", v);
            else uk_svc_config_bad(s, "RootDirectory", v);
        }
        else if (!strncmp(line, "RootImage=", 10)) {
            /* init-boot phase48: 同上; 镜像挂载未建,
             * 启动期响亮拒绝不静默忽略 */
            const char *v = line + 10;
            if (!*v) s->root_image[0] = 0;
            else if (*v == '/' || *v == '%')
                snprintf(s->root_image,
                         sizeof(s->root_image), "%s", v);
            else uk_svc_config_bad(s, "RootImage", v);
        }
        else if (!strncmp(line, "BindReadOnlyPaths=", 18))
            /* init-boot phase51 */
            uk_svc_parse_bind_paths(s, line + 18, 1);
        else if (!strncmp(line, "BindPaths=", 10))
            uk_svc_parse_bind_paths(s, line + 10, 0);
        else if (!strncmp(line, "EnvironmentFile=", 16)) {
            /* init-boot phase44: 绝对路径 ('-' 缺失忽略),
             * 空赋值重置文件表, 相对 config_bad;
             * % specifier 展开后校验同 WorkingDirectory */
            const char *v = line + 16; int ign = 0;
            if (!*v) s->env_file_n = 0;
            else {
                if (*v == '-') { ign = 1; v++; }
                if ((*v == '/' || *v == '%') &&
                    s->env_file_n < 4) {
                    snprintf(s->env_files[s->env_file_n],
                             sizeof(s->env_files[0]), "%s", v);
                    s->env_file_ignore[s->env_file_n] = ign;
                    s->env_file_n++;
                } else uk_svc_config_bad(s, "EnvironmentFile",
                                         line + 16);
            }
        }
        else if (!strncmp(line, "Environment=", 12))
            /* init-boot phase44: 累积/引号/重置见助手 */
            uk_svc_parse_environment(s, line + 12);
        else if (!strncmp(line, "OnActiveSec=", 12)) {
            int ms = uk_svc_parse_time_ms(line + 12);
            if (ms > 0) s->timer_on_active_ms = ms;
            else uk_svc_config_bad(s, "OnActiveSec", line + 12);
        }
        else if (!strncmp(line, "OnBootSec=", 10)) {
            int ms = uk_svc_parse_time_ms(line + 10);
            if (ms > 0) s->timer_on_boot_ms = ms;
            else uk_svc_config_bad(s, "OnBootSec", line + 10);
        }
        else if (!strncmp(line, "OnStartupSec=", 13)) {
            int ms = uk_svc_parse_time_ms(line + 13);
            if (ms > 0) s->timer_on_startup_ms = ms;
            else uk_svc_config_bad(s, "OnStartupSec", line + 13);
        }
        else if (!strncmp(line, "OnUnitActiveSec=", 16)) {
            int ms = uk_svc_parse_time_ms(line + 16);
            if (ms > 0) s->timer_on_unit_active_ms = ms;
            else uk_svc_config_bad(s, "OnUnitActiveSec", line + 16);
        }
        else if (!strncmp(line, "OnUnitInactiveSec=", 18)) {
            int ms = uk_svc_parse_time_ms(line + 18);
            if (ms > 0) s->timer_on_unit_inactive_ms = ms;
            else uk_svc_config_bad(s, "OnUnitInactiveSec", line + 18);
        }
        else if (!strncmp(line, "AccuracySec=", 12)) {
            int ms = uk_svc_parse_time_ms(line + 12);
            /* phase47: 0 关闭合并窗口 (parse_time 0 回 -1) */
            if (ms > 0) s->timer_accuracy_ms = ms;
            else if (ms == -1 && strcmp(line + 12, "infinity"))
                s->timer_accuracy_ms = 0;
            else uk_svc_config_bad(s, "AccuracySec", line + 12);
        }
        else if (!strncmp(line, "RandomizedDelaySec=", 19)) {
            /* phase47: 每轮到期前 [0,值] 伪随机延迟,
             * 0 关闭; infinity/坏值响亮拒 */
            int ms = uk_svc_parse_time_ms(line + 19);
            if (ms > 0) s->timer_randomized_ms = ms;
            else if (ms == -1 && strcmp(line + 19, "infinity"))
                s->timer_randomized_ms = 0;
            else uk_svc_config_bad(s, "RandomizedDelaySec",
                                   line + 19);
        }
        else if (!strncmp(line, "FixedRandomDelay=", 17)) {
            /* phase47: yes=同单元每轮同延迟 (名字哈希),
             * no=每轮换抽 (混入到期次数) */
            if (!strcmp(line + 17, "yes") ||
                !strcmp(line + 17, "true"))
                s->timer_fixed_random = 1;
            else if (!strcmp(line + 17, "no") ||
                     !strcmp(line + 17, "false"))
                s->timer_fixed_random = 0;
            else uk_svc_config_bad(s, "FixedRandomDelay",
                                   line + 17);
        }
        else if (!strncmp(line, "OnCalendar=", 11)) {
            /* phase46: 多条累积 (上限 4), 空赋值重置整表 */
            if (!line[11]) {
                s->timer_cal_n = 0; s->timer_cal_text[0] = 0;
            } else if (s->timer_cal_n >= 4 ||
                       uk_cal_parse(k, line + 11,
                                    &s->timer_cal[s->timer_cal_n]))
                uk_svc_config_bad(s, "OnCalendar", line + 11);
            else {
                s->timer_cal_n++;
                if (s->timer_cal_text[0])
                    strncat(s->timer_cal_text, ";",
                            sizeof(s->timer_cal_text) -
                            strlen(s->timer_cal_text) - 1);
                strncat(s->timer_cal_text, line + 11,
                        sizeof(s->timer_cal_text) -
                        strlen(s->timer_cal_text) - 1);
            }
        }
        else if (!strncmp(line, "Persistent=", 11)) {
            if (!strcmp(line + 11, "yes") ||
                !strcmp(line + 11, "true"))
                s->timer_persistent = 1;
            else if (!strcmp(line + 11, "no") ||
                     !strcmp(line + 11, "false"))
                s->timer_persistent = 0;
            else uk_svc_config_bad(s, "Persistent", line + 11);
        }
        else if (!strncmp(line, "Unit=", 5)) {
            /* phase44 timer 目标: 空赋值清 (回默认同名) */
            snprintf(s->timer_unit, sizeof(s->timer_unit),
                     "%s", line + 5);
        }
        else if (!strncmp(line, "RemainAfterElapse=", 18))
            s->timer_remain = strcmp(line + 18, "no") &&
                              strcmp(line + 18, "false");
        else if (!strncmp(line, "RemainAfterExit=", 16))
            s->remain = !strcmp(line + 16, "yes") ||
                        !strcmp(line + 16, "true");
        else if (!strncmp(line, "ListenStream=", 13) ||
                 !strncmp(line, "ListenDatagram=", 15) ||
                 !strncmp(line, "ListenFIFO=", 11) ||
                 !strncmp(line, "ListenSpecial=", 14) ||
                 !strncmp(line, "ListenNetlink=", 14) ||
                 !strncmp(line, "ListenMessageQueue=", 19) ||
                 !strncmp(line, "ListenSequentialPacket=",
                          23)) { /* Init phase89/91 */
            /* phase18/20/21 .socket: unix 路径/abstract(@)
             * stream 真监听 / datagram 真绑定收报。
             * phase25: inet 形 (裸端口/IPv4:端口/[IPv6]:
             * 端口) TCP/UDP 真 bind/listen, 坏形 config_bad。
             * init-boot phase32: ListenFIFO= 绝对路径 type=3
             * 同表 (相对/@/inet 形 config_bad)。
             * init-boot phase33: 主机名形 name:端口/
             * [name]:端口解析为规范化数值形存表 (重复
             * 判定与数值形同源), 未知主机名 config_bad。
             * init-boot phase34: 端口位服务名经 guest
             * /etc/services+内置表按 proto 解析, canon
             * 端口规范化数字, 未知服务名 config_bad。
             * 重复行追加 (同址重复/超限 config_bad),
             * 空赋值只清本型 (systemd 口径)。
             * init-boot phase35: 各型合计至多 8
             * (UK_SOCK_LISTEN_MAX), 第 9 条 config_bad;
             * 空赋值压缩平行数组 (obj/file/seen 同步,
             * 不串位到保留条目)。 */
            /* Init phase89: ListenSequentialPacket= 型 4,
             * unix 路径/abstract SOCK_SEQPACKET 真监听
             * (guest type5, 记录边界保留); inet 形
             * config_bad, 空赋值只清本型。 */
            int is_seq = !strncmp(line,
                                  "ListenSequentialPacket=",
                                  23);
            /* Init phase91: ListenSpecial 型 5 (line[7]
             * 'p' 与 ListenStream 't' 分流) */
            int is_special = !strncmp(line,
                                      "ListenSpecial=", 14);
            /* Init phase93: ListenNetlink 型 6
             * (line[6]=='N' 与 ListenStream 't' 分流) */
            int is_nl = !strncmp(line, "ListenNetlink=", 14);
            /* Init phase94: ListenMessageQueue 型 7 */
            int is_mq = !strncmp(line,
                                 "ListenMessageQueue=", 19);
            int is_fifo = line[6] == 'F';
            int is_dg = line[6] == 'D';
            int ltype = is_seq ? 4 : is_special ? 5
                        : is_nl ? 6 : is_mq ? 7
                        : is_fifo ? 3 : is_dg ? 2 : 1;
            const char *v = line + (is_seq ? 23
                                    : is_mq ? 19
                                    : (is_special || is_nl) ? 14
                                    : is_fifo ? 11
                                    : is_dg ? 15 : 13);
            const char *key = is_seq
                                  ? "ListenSequentialPacket"
                              : is_mq ? "ListenMessageQueue"
                              : is_nl ? "ListenNetlink"
                              : is_special ? "ListenSpecial"
                              : is_fifo ? "ListenFIFO"
                              : is_dg ? "ListenDatagram"
                                      : "ListenStream";
            int fam = 0, port = 0;
            unsigned nl_group = 0; int nl_ok = 0;
            char canon[128];
            snprintf(canon, sizeof(canon), "%s", v);
            /* Init phase93: ListenNetlink= family [group]
             * (systemd.socket(5) 名表, group 缺省 0);
             * 规范化 canon="name group", fam=16,
             * port=netlink protocol。坏名/坏 group/
             * 多余词 nl_ok=0 走 config_bad。 */
            if (is_nl && *v) {
                static const struct { const char *n; int p; }
                nltab[] = {
                    {"route",0},{"usersock",2},{"firewall",3},
                    {"inet-diag",4},{"sock-diag",4},
                    {"nflog",5},{"xfrm",6},{"selinux",7},
                    {"iscsi",8},{"audit",9},{"fib-lookup",10},
                    {"connector",11},{"netfilter",12},
                    {"ip6-fw",13},{"dnrtmsg",14},
                    {"kobject-uevent",15},{"generic",16},
                    {"scsitransport",18},{"ecryptfs",19},
                    {"rdma",20},{"crypto",21},{"smc",22}};
                char fb[64], *sp, *end; size_t ti;
                snprintf(fb, sizeof(fb), "%s", v);
                sp = strchr(fb, ' ');
                if (sp) {
                    long g;
                    *sp = 0;
                    g = strtol(sp + 1, &end, 10);
                    if (end != sp + 1 && !*end && g >= 0 &&
                        g <= 4294967295L)
                        nl_group = (unsigned)g;
                    else fb[0] = 0;
                }
                for (ti = 0; fb[0] &&
                     ti < sizeof(nltab)/sizeof(nltab[0]); ti++)
                    if (!strcmp(fb, nltab[ti].n)) {
                        fam = 16; port = nltab[ti].p;
                        nl_ok = 1;
                        snprintf(canon, sizeof(canon),
                                 "%s %u", fb, nl_group);
                        break;
                    }
            }
            if (!*v) {
                int q, w = 0;
                for (q = 0; q < s->sock_nlisten; q++)
                    if (s->sock_type[q] != ltype) {
                        /* init-boot phase35: w==q 自拷贝先清
                         * 首字节会抹空保留地址 (真缺陷),
                         * 同位不拷贝; 平行数组同压缩。 */
                        if (w != q) {
                            snprintf(s->sock_listen[w],
                                     sizeof(s->sock_listen[0]),
                                     "%s", s->sock_listen[q]);
                            s->sock_type[w] = s->sock_type[q];
                            s->sock_family[w] =
                                s->sock_family[q];
                            s->sock_port[w] = s->sock_port[q];
                            s->sock_obj[w] = s->sock_obj[q];
                            s->sock_file[w] = s->sock_file[q];
                            s->sock_seen_pending[w] =
                                s->sock_seen_pending[q];
                            s->sock_nl_group[w] = /* Init phase93 */
                                s->sock_nl_group[q];
                        }
                        w++;
                    }
                s->sock_nlisten = w;
            }
            else if ((is_mq
                          ? (v[0] == '/' && v[1] &&
                             !strchr(v + 1, '/') &&
                             !strchr(v, ' ') &&
                             strlen(v) < 63 &&
                             (fam = 0, 1))
                          : is_nl ? nl_ok
                          : is_seq
                          ? ((v[0] == '/' || v[0] == '@') &&
                             v[1] && (fam = 1, 1))
                          : (is_fifo || is_special)
                          ? (v[0] == '/' && v[1] &&
                             (fam = 0, 1))
                          : (fam = uk_sock_parse_addr(
                                 k, v, is_dg ? "udp" : "tcp",
                                 &port, canon,
                                 sizeof(canon))) > 0) &&
                     strlen(canon) <
                         sizeof(s->sock_listen[0]) &&
                     s->sock_nlisten < UK_SOCK_LISTEN_MAX) {
                int dup = 0, q;
                for (q = 0; q < s->sock_nlisten; q++)
                    if (!strcmp(s->sock_listen[q], canon) &&
                        (fam == 1 || is_fifo || is_special ||
                         is_nl || is_mq ||
                         s->sock_type[q] == ltype))
                        dup = 1;
                if (dup)
                    uk_svc_config_bad(s, key, v);
                else {
                    int idx = s->sock_nlisten;
                    snprintf(s->sock_listen[idx],
                             sizeof(s->sock_listen[0]),
                             "%s", canon);
                    s->sock_type[idx] = ltype;
                    s->sock_family[idx] = fam;
                    s->sock_port[idx] = port;
                    s->sock_nl_group[idx] = nl_group;
                    s->sock_nlisten++;
                }
            }
            else uk_svc_config_bad(s, key, v);
        }
        else if (!strncmp(line, "Service=", 8)) {
            /* phase18 socket 激活目标, 空清回默认同名;
             * 存裸名 (去 .service 后缀, 展示面统一拼) */
            size_t vl;
            snprintf(s->sock_service, sizeof(s->sock_service),
                     "%s", line + 8);
            vl = strlen(s->sock_service);
            if (vl > 8 &&
                !strcmp(s->sock_service + vl - 8, ".service"))
                s->sock_service[vl - 8] = 0;
        }
        else if (!strncmp(line, "Accept=", 7)) {
            /* init-boot phase37: Accept=yes 每 stream 连接
             * spawn 同名模板实例只传连接 fd; datagram/FIFO
             * 忽略此值单服务 (systemd.socket(5))。 */
            if (!strcmp(line + 7, "yes") ||
                !strcmp(line + 7, "true") ||
                !strcmp(line + 7, "1"))
                s->sock_accept = 1;
            else if (!strcmp(line + 7, "no") ||
                     !strcmp(line + 7, "false") ||
                     !strcmp(line + 7, "0"))
                s->sock_accept = 0;
            else uk_svc_config_bad(s, "Accept", line + 7);
        }
        else if (!strncmp(line, "AcceptFileDescriptors=", 22)) {
            /* Init phase95: 缺省 no (连接复制到实例
             * stdin/stdout/stderr), yes 经 LISTEN_FDS
             * fd3 传递 (systemd.socket(5)); 坏值响亮拒。 */
            if (!strcmp(line + 22, "yes") ||
                !strcmp(line + 22, "true") ||
                !strcmp(line + 22, "1"))
                s->sock_accept_fds = 1;
            else if (!strcmp(line + 22, "no") ||
                     !strcmp(line + 22, "false") ||
                     !strcmp(line + 22, "0"))
                s->sock_accept_fds = 0;
            else uk_svc_config_bad(s,
                                   "AcceptFileDescriptors",
                                   line + 22);
        }
        else if (!strncmp(line, "StandardInput=", 14))
            uk_svc_parse_std96(s, 0, line + 14);
        else if (!strncmp(line, "StandardOutput=", 15))
            uk_svc_parse_std96(s, 1, line + 15);
        else if (!strncmp(line, "StandardError=", 14))
            uk_svc_parse_std96(s, 2, line + 14);
        else if (!strncmp(line, "MaxConnectionsPerSource=", 24)) {
            /* init-boot phase38: 每源 IP 同时实例上限
             * (0=不限缺省, systemd.socket(5)), 超限拒绝。 */
            char *end; long n = strtol(line + 24, &end, 10);
            if (end != line + 24 && !*end && n >= 0 &&
                n <= 1024)
                s->sock_max_conn_per_source = (int)n;
            else uk_svc_config_bad(s,
                                   "MaxConnectionsPerSource",
                                   line + 24);
        }
        else if (!strncmp(line, "TriggerLimitBurst=", 18)) {
            /* Init phase90: 窗口内触发上限 (0=关闭限流,
             * 坏值/越界 config_bad 响亮拒) */
            char *end; long n = strtol(line + 18, &end, 10);
            if (end != line + 18 && !*end && n >= 0 &&
                n <= 100000)
                s->sock_trigger_burst = (int)n;
            else uk_svc_config_bad(s, "TriggerLimitBurst",
                                   line + 18);
        }
        else if (!strncmp(line, "TriggerLimitIntervalSec=",
                          24)) {
            /* Init phase90: 限流窗口 (0/infinity=关闭,
             * 坏值 config_bad; parse_time 0/infinity 回 -1) */
            int ms = uk_svc_parse_time_ms(line + 24);
            if (ms > 0) s->sock_trigger_interval_ms = ms;
            else if (ms == -1)
                s->sock_trigger_interval_ms = 0;
            else uk_svc_config_bad(s,
                                   "TriggerLimitIntervalSec",
                                   line + 24);
        }
        else if (!strncmp(line, "CollectMode=", 12)) {
            /* init-boot phase39: [Unit] CollectMode=
             * inactive / inactive-or-failed (缺省后者同
             * systemd), 坏形 config_bad 响亮拒。 */
            if (!strcmp(line + 12, "inactive"))
                s->collect_mode = 1;
            else if (!strcmp(line + 12, "inactive-or-failed"))
                s->collect_mode = 0;
            else uk_svc_config_bad(s, "CollectMode", line + 12);
        }
        else if (!strncmp(line, "MaxConnections=", 15)) {
            /* init-boot phase37: Accept=yes 同时实例上限
             * (缺省 64 同 systemd), 超限连接拒绝。 */
            char *end; long n = strtol(line + 15, &end, 10);
            if (end != line + 15 && !*end && n >= 1 &&
                n <= 1024)
                s->sock_max_conn = (int)n;
            else uk_svc_config_bad(s, "MaxConnections",
                                   line + 15);
        }
        else if (!strncmp(line, "Backlog=", 8)) {
            char *end; long n = strtol(line + 8, &end, 10);
            if (end != line + 8 && !*end && n >= 0 && n <= 4096)
                s->sock_backlog = (int)n;
            else uk_svc_config_bad(s, "Backlog", line + 8);
        }
        else if (!strncmp(line, "RemoveOnStop=", 13)) {
            /* phase20: 缺省 no (systemd 口径, 旧面无条件
             * 删 socket 文件纠正); yes 停时删文件 */
            if (!strcmp(line + 13, "yes") ||
                !strcmp(line + 13, "true"))
                s->sock_remove_on_stop = 1;
            else if (!strcmp(line + 13, "no") ||
                     !strcmp(line + 13, "false"))
                s->sock_remove_on_stop = 0;
            else uk_svc_config_bad(s, "RemoveOnStop", line + 13);
        }
        else if (!strncmp(line, "SocketMode=", 11)) {
            /* phase20: 八进制权限 (缺省 0666), 坏形响亮拒 */
            char *end; long m = strtol(line + 11, &end, 8);
            if (end != line + 11 && !*end && m >= 0 && m <= 07777)
                s->sock_mode = (int)m;
            else uk_svc_config_bad(s, "SocketMode", line + 11);
        }
        else if (!strncmp(line, "DirectoryMode=", 14)) {
            /* Init phase92: 父目录创建八进制 mode (缺省
             * 0755), 空赋值回缺省, 坏形响亮拒 */
            if (!line[14]) s->sock_dir_mode = -1;
            else {
                char *end; long m = strtol(line + 14, &end, 8);
                if (end != line + 14 && !*end && m >= 0 &&
                    m <= 07777)
                    s->sock_dir_mode = (int)m;
                else uk_svc_config_bad(s, "DirectoryMode",
                                       line + 14);
            }
        }
        else if (!strncmp(line, "Symlinks=", 9)) {
            /* Init phase92: 空格分隔绝对路径表追加 (上限
             * 4, 重复去重), 空赋值清表, 相对/超限整行
             * 响亮拒不部分入表 */
            if (!line[9]) s->sock_nsymlinks = 0;
            else {
                char buf[512], *save = NULL, *tok;
                char tmp[4][128]; int n = 0, bad = 0, i;
                snprintf(buf, sizeof(buf), "%s", line + 9);
                for (tok = strtok_r(buf, " \t", &save); tok;
                     tok = strtok_r(NULL, " \t", &save)) {
                    if (tok[0] != '/' || strlen(tok) >= 128)
                        bad = 1;
                    else {
                        int dup = 0;
                        for (i = 0; i < s->sock_nsymlinks; i++)
                            if (!strcmp(s->sock_symlinks[i], tok))
                                dup = 1;
                        for (i = 0; i < n; i++)
                            if (!strcmp(tmp[i], tok)) dup = 1;
                        if (!dup) {
                            if (s->sock_nsymlinks + n >= 4)
                                bad = 1;
                            else snprintf(tmp[n++], 128, "%s",
                                          tok);
                        }
                    }
                }
                if (bad || !n)
                    uk_svc_config_bad(s, "Symlinks", line + 9);
                else for (i = 0; i < n; i++)
                    snprintf(s->sock_symlinks[
                                 s->sock_nsymlinks++],
                             128, "%s", tmp[i]);
            }
        }
        else if (!strncmp(line, "MessageQueueMaxMessages=",
                          24)) {
            /* Init phase94: mq 最大消息数 1..256
             * (UK_NMQMSG 上限), 空赋值回缺省 10,
             * 坏值 config_bad 响亮拒 */
            if (!line[24]) s->sock_mq_maxmsg = 0;
            else {
                char *end; long n = strtol(line + 24, &end, 10);
                if (end != line + 24 && !*end && n >= 1 &&
                    n <= UK_NMQMSG)
                    s->sock_mq_maxmsg = (int)n;
                else uk_svc_config_bad(s,
                                       "MessageQueueMaxMessages",
                                       line + 24);
            }
        }
        else if (!strncmp(line, "MessageQueueMessageSize=",
                          24)) {
            /* Init phase94: mq 单条最大字节 1..8192
             * (UK_MQ_MSGSIZE_MAX), 空赋值回缺省 8192 */
            if (!line[24]) s->sock_mq_msgsize = 0;
            else {
                char *end; long n = strtol(line + 24, &end, 10);
                if (end != line + 24 && !*end && n >= 1 &&
                    n <= UK_MQ_MSGSIZE_MAX)
                    s->sock_mq_msgsize = (int)n;
                else uk_svc_config_bad(s,
                                       "MessageQueueMessageSize",
                                       line + 24);
            }
        }
        else if (!strncmp(line, "BindIPv6Only=", 13)) {
            /* phase26: default/both/ipv6-only (systemd 口径),
             * 坏形响亮拒; default 不设 IPV6_V6ONLY 随内核 */
            if (!strcmp(line + 13, "default"))
                s->sock_bind_v6only = 0;
            else if (!strcmp(line + 13, "both"))
                s->sock_bind_v6only = 1;
            else if (!strcmp(line + 13, "ipv6-only"))
                s->sock_bind_v6only = 2;
            else uk_svc_config_bad(s, "BindIPv6Only", line + 13);
        }
        else if (!strncmp(line, "FreeBind=", 9) ||
                 !strncmp(line, "ReusePort=", 10)) {
            /* phase26: 布尔选项, 坏形响亮拒 */
            int is_rp = line[0] == 'R';
            const char *v = line + (is_rp ? 10 : 9);
            int *dst = is_rp ? &s->sock_reuse_port
                             : &s->sock_free_bind;
            if (!strcmp(v, "yes") || !strcmp(v, "true"))
                *dst = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false"))
                *dst = 0;
            else uk_svc_config_bad(s,
                     is_rp ? "ReusePort" : "FreeBind", v);
        }
        else if (!strncmp(line, "Broadcast=", 10) ||
                 !strncmp(line, "KeepAlive=", 10) ||
                 !strncmp(line, "NoDelay=", 8)) {
            /* phase27: 布尔选项, 坏形响亮拒 */
            const char *v = strchr(line, '=') + 1;
            int *dst = line[0] == 'B' ? &s->sock_broadcast :
                       line[0] == 'K' ? &s->sock_keep_alive
                                      : &s->sock_no_delay;
            if (!strcmp(v, "yes") || !strcmp(v, "true"))
                *dst = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false"))
                *dst = 0;
            else uk_svc_config_bad(s,
                     line[0] == 'B' ? "Broadcast" :
                     line[0] == 'K' ? "KeepAlive" : "NoDelay", v);
        }
        else if (!strncmp(line, "BindToDevice=", 13)) {
            /* phase27: 设备名 [A-Za-z0-9_.-] 且 < IFNAMSIZ,
             * 空清回不限, 坏形响亮拒; 不存在设备启动期
             * setsockopt ENODEV 响亮失败 */
            const char *v = line + 13;
            size_t vl = strlen(v), q; int ok = vl > 0 && vl < 16;
            for (q = 0; ok && q < vl; q++) {
                char c = v[q];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '_' || c == '.' || c == '-'))
                    ok = 0;
            }
            if (!*v) s->sock_bind_device[0] = 0;
            else if (ok)
                snprintf(s->sock_bind_device, 16, "%s", v);
            else uk_svc_config_bad(s, "BindToDevice", v);
        }
        else if (!strncmp(line, "SendBuffer=", 11) ||
                 !strncmp(line, "ReceiveBuffer=", 14)) {
            /* phase28: 字节数 + 可选 K/M/G 后缀 (1024 进),
             * 空清回未设, 坏形/超 1GiB 响亮拒 */
            int is_send = line[0] == 'S';
            const char *v = strchr(line, '=') + 1;
            int *dst = is_send ? &s->sock_send_buffer
                               : &s->sock_recv_buffer;
            if (!*v) *dst = 0;
            else {
                char *end; long long n = strtoll(v, &end, 10);
                long long mult = 1;
                if (end != v && *end && !end[1]) {
                    if (*end == 'K') mult = 1024LL;
                    else if (*end == 'M') mult = 1024LL * 1024;
                    else if (*end == 'G')
                        mult = 1024LL * 1024 * 1024;
                    else mult = 0;
                    end++;
                }
                if (end != v && !*end && mult && n >= 1 &&
                    n <= (1024LL * 1024 * 1024) / mult)
                    *dst = (int)(n * mult);
                else uk_svc_config_bad(s,
                         is_send ? "SendBuffer"
                                 : "ReceiveBuffer", v);
            }
        }
        else if (!strncmp(line, "KeepAliveTimeSec=", 17)) {
            /* phase28: 时间跨度转秒 (TCP_KEEPIDLE), 空清;
             * 0/infinity/不足 1s 响亮拒 */
            const char *v = line + 17;
            if (!*v) s->sock_keep_alive_time = 0;
            else {
                int ms = uk_svc_parse_time_ms(v);
                if (ms >= 1000)
                    s->sock_keep_alive_time = ms / 1000;
                else uk_svc_config_bad(s,
                         "KeepAliveTimeSec", v);
            }
        }
        else if (!strncmp(line, "IPTTL=", 6) ||
                 !strncmp(line, "IPTOS=", 6) ||
                 !strncmp(line, "Priority=", 9)) {
            /* phase28: IPTTL 1..255, IPTOS 0..255 或
             * low-delay/throughput/reliability/low-cost 名,
             * Priority 0..15; 空清回未设, 坏形响亮拒 */
            const char *v = strchr(line, '=') + 1;
            const char *what = line[0] == 'P' ? "Priority" :
                               line[2] == 'T' && line[3] == 'T'
                                   ? "IPTTL" : "IPTOS";
            int *dst = line[0] == 'P' ? &s->sock_priority :
                       !strcmp(what, "IPTTL") ? &s->sock_ip_ttl
                                              : &s->sock_ip_tos;
            int lo = !strcmp(what, "IPTTL") ? 1 : 0;
            int hi = line[0] == 'P' ? 15 : 255;
            if (!*v) *dst = line[0] == 'P' ||
                            !strcmp(what, "IPTOS") ? -1 : 0;
            else if (!strcmp(what, "IPTOS") &&
                     (!strcmp(v, "low-delay") ||
                      !strcmp(v, "throughput") ||
                      !strcmp(v, "reliability") ||
                      !strcmp(v, "low-cost")))
                *dst = !strcmp(v, "low-delay") ? 0x10 :
                       !strcmp(v, "throughput") ? 0x08 :
                       !strcmp(v, "reliability") ? 0x04 : 0x02;
            else {
                char *end; long n = strtol(v, &end, 10);
                if (end != v && !*end && n >= lo && n <= hi)
                    *dst = (int)n;
                else uk_svc_config_bad(s, what, v);
            }
        }
        else if (!strncmp(line, "KeepAliveIntervalSec=", 21) ||
                 !strncmp(line, "DeferAcceptSec=", 15)) {
            /* phase29: 时间跨度转秒 (TCP_KEEPINTVL/
             * TCP_DEFER_ACCEPT), 空清; Interval 0/infinity/
             * 不足 1s 响亮拒, Defer 0 合法 (关) */
            int is_intvl = line[0] == 'K';
            const char *v = strchr(line, '=') + 1;
            int *dst = is_intvl ? &s->sock_keep_alive_interval
                                : &s->sock_defer_accept;
            if (!*v) *dst = 0;
            else if (!is_intvl && !strcmp(v, "0")) *dst = 0;
            else {
                int ms = uk_svc_parse_time_ms(v);
                if (ms >= 1000) *dst = ms / 1000;
                else uk_svc_config_bad(s,
                         is_intvl ? "KeepAliveIntervalSec"
                                  : "DeferAcceptSec", v);
            }
        }
        else if (!strncmp(line, "KeepAliveProbes=", 16)) {
            /* phase29: TCP_KEEPCNT 1..32767 (宿主探针
             * 0/32768 EINVAL), 空清回未设, 坏形响亮拒 */
            const char *v = line + 16;
            if (!*v) s->sock_keep_alive_probes = 0;
            else {
                char *end; long n = strtol(v, &end, 10);
                if (end != v && !*end && n >= 1 && n <= 32767)
                    s->sock_keep_alive_probes = (int)n;
                else uk_svc_config_bad(s,
                         "KeepAliveProbes", v);
            }
        }
        else if (!strncmp(line, "TCPCork=", 8) ||
                 !strncmp(line, "Transparent=", 12)) {
            /* phase29: 布尔选项, 坏形响亮拒 */
            int is_cork = line[0] == 'T' && line[1] == 'C';
            const char *v = strchr(line, '=') + 1;
            int *dst = is_cork ? &s->sock_tcp_cork
                               : &s->sock_transparent;
            if (!strcmp(v, "yes") || !strcmp(v, "true"))
                *dst = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false"))
                *dst = 0;
            else uk_svc_config_bad(s,
                     is_cork ? "TCPCork" : "Transparent", v);
        }
        else if (!strncmp(line, "Mark=", 5)) {
            /* phase29: SO_MARK 0..4294967295, 空清回未设,
             * 负数/溢出/坏形响亮拒 */
            const char *v = line + 5;
            if (!*v) s->sock_mark = -1;
            else if (v[0] >= '0' && v[0] <= '9') {
                char *end;
                unsigned long long n = strtoull(v, &end, 10);
                if (end != v && !*end && n <= 4294967295ULL)
                    s->sock_mark = (long long)n;
                else uk_svc_config_bad(s, "Mark", v);
            } else uk_svc_config_bad(s, "Mark", v);
        }
        else if (!strncmp(line, "TCPCongestion=", 14)) {
            /* init-boot phase30: TCP_CONGESTION 算法名
             * (内核 TCP_CA_NAME_MAX 16 含 NUL, 名长 1..15,
             * 字符集 [A-Za-z0-9_-]), 空清回未设, 坏形
             * 响亮拒; 未知算法应用期宿主 ENOENT 响亮失败 */
            const char *v = line + 14;
            size_t vl = strlen(v), q; int ok = vl > 0 && vl < 16;
            for (q = 0; ok && q < vl; q++) {
                char c = v[q];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '_' || c == '-'))
                    ok = 0;
            }
            if (!*v) s->sock_tcp_congestion[0] = 0;
            else if (ok)
                snprintf(s->sock_tcp_congestion, 16, "%s", v);
            else uk_svc_config_bad(s, "TCPCongestion", v);
        }
        else if (!strncmp(line, "PassCredentials=", 16) ||
                 !strncmp(line, "PassSecurity=", 13)) {
            /* init-boot phase30: SO_PASSCRED/SO_PASSSEC
             * 布尔 (AF_UNIX 面), 坏形响亮拒 */
            int is_cred = line[4] == 'C';
            const char *v = strchr(line, '=') + 1;
            int *dst = is_cred ? &s->sock_pass_credentials
                               : &s->sock_pass_security;
            if (!strcmp(v, "yes") || !strcmp(v, "true"))
                *dst = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false"))
                *dst = 0;
            else uk_svc_config_bad(s,
                     is_cred ? "PassCredentials"
                             : "PassSecurity", v);
        }
        else if (!strncmp(line, "Timestamping=", 13)) {
            /* init-boot phase30: off/us(usec)/ns(nsec),
             * SO_TIMESTAMP/SO_TIMESTAMPNS, 空清回 off,
             * 坏形响亮拒 */
            const char *v = line + 13;
            if (!*v || !strcmp(v, "off"))
                s->sock_timestamping = 0;
            else if (!strcmp(v, "us") || !strcmp(v, "usec") ||
                     !strcmp(v, "\xc2\xb5s"))
                s->sock_timestamping = 1;
            else if (!strcmp(v, "ns") || !strcmp(v, "nsec"))
                s->sock_timestamping = 2;
            else uk_svc_config_bad(s, "Timestamping", v);
        }
        else if (!strncmp(line, "SocketProtocol=", 15)) {
            /* init-boot phase30: udplite/sctp/mptcp/
             * mptcp-auto (后二新 systemd 面), 空清回
             * default, 坏形响亮拒 */
            const char *v = line + 15;
            if (!*v) s->sock_protocol = 0;
            else if (!strcmp(v, "udplite"))
                s->sock_protocol = 1;
            else if (!strcmp(v, "sctp"))
                s->sock_protocol = 2;
            else if (!strcmp(v, "mptcp"))
                s->sock_protocol = 3;
            else if (!strcmp(v, "mptcp-auto"))
                s->sock_protocol = 4;
            else uk_svc_config_bad(s, "SocketProtocol", v);
        }
        else if (!strncmp(line, "PassPacketInfo=", 15) ||
                 !strncmp(line, "SELinuxContextFromNet=", 22)) {
            /* init-boot phase31: 布尔选项, 坏形响亮拒 */
            int is_pkt = line[0] == 'P';
            const char *v = strchr(line, '=') + 1;
            int *dst = is_pkt ? &s->sock_pass_packet_info
                              : &s->sock_selinux_from_net;
            if (!strcmp(v, "yes") || !strcmp(v, "true"))
                *dst = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false"))
                *dst = 0;
            else uk_svc_config_bad(s,
                     is_pkt ? "PassPacketInfo"
                            : "SELinuxContextFromNet", v);
        }
        else if (!strncmp(line, "SmackLabelIPIn=", 15) ||
                 !strncmp(line, "SmackLabelIPOut=", 16) ||
                 !strncmp(line, "SmackLabel=", 11)) {
            /* init-boot phase31: Smack 标签 1..63 字符集
             * [A-Za-z0-9_.:-], 空清回未设, 坏形响亮拒;
             * 只登记只放行, 宿主无 Smack 不冒充下发 */
            const char *v = strchr(line, '=') + 1;
            const char *what = line[10] == 'I' && line[12] == 'I'
                                   ? "SmackLabelIPIn"
                               : line[10] == 'I'
                                   ? "SmackLabelIPOut"
                                   : "SmackLabel";
            char *dst = !strcmp(what, "SmackLabelIPIn")
                            ? s->sock_smack_ip_in
                        : !strcmp(what, "SmackLabelIPOut")
                            ? s->sock_smack_ip_out
                            : s->sock_smack_label;
            size_t vl = strlen(v), q; int ok = vl > 0 && vl < 64;
            for (q = 0; ok && q < vl; q++) {
                char c = v[q];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '_' || c == '.' || c == ':' ||
                      c == '-'))
                    ok = 0;
            }
            if (!*v) dst[0] = 0;
            else if (ok) snprintf(dst, 64, "%s", v);
            else uk_svc_config_bad(s, what, v);
        }
        else if (!strncmp(line, "PipeSize=", 9)) {
            /* init-boot phase31: 字节数 (后缀 K/M/G 二进制,
             * systemd 口径), 1..1GiB, 空清回未设, 坏形
             * 响亮拒; ListenFIFO 未建只登记不冒充已设 */
            const char *v = line + 9;
            if (!*v) s->sock_pipe_size = 0;
            else if (v[0] >= '0' && v[0] <= '9') {
                char *end;
                unsigned long long n = strtoull(v, &end, 10);
                unsigned long long mul = 1;
                if (end && *end && !end[1] &&
                    (*end == 'K' || *end == 'M' ||
                     *end == 'G'))
                    mul = *end == 'K' ? 1024ULL
                          : *end == 'M' ? 1048576ULL
                                        : 1073741824ULL;
                else if (end && *end) n = 0;
                n *= mul;
                if (n >= 1 && n <= 1073741824ULL)
                    s->sock_pipe_size = (long long)n;
                else uk_svc_config_bad(s, "PipeSize", v);
            } else uk_svc_config_bad(s, "PipeSize", v);
        }
        else if (!strncmp(line, "SocketUser=", 11) ||
                 !strncmp(line, "SocketGroup=", 12)) {
            /* phase22: 属主名字或数字 id, 空清回缺省 root;
             * 名字字符集 [A-Za-z0-9_.-], 坏形响亮拒, 解析
             * (guest passwd/group) 在启动期 */
            int is_grp = line[6] == 'G';
            const char *v = line + (is_grp ? 12 : 11);
            char *dst = is_grp ? s->sock_group : s->sock_user;
            size_t vl = strlen(v), q; int ok = vl > 0 && vl < 32;
            for (q = 0; ok && q < vl; q++) {
                char c = v[q];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '_' || c == '.' || c == '-' || c == '%')) /* init-boot phase43 */
                    ok = 0;
            }
            if (!*v) dst[0] = 0;
            else if (ok) snprintf(dst, 32, "%s", v);
            else uk_svc_config_bad(s,
                     is_grp ? "SocketGroup" : "SocketUser", v);
            if (is_grp) s->sock_gid = -1; else s->sock_uid = -1;
        }
        else if (!strncmp(line, "User=", 5) ||
                 !strncmp(line, "Group=", 6)) {
            /* phase23: 服务凭据名字或数字 id, 空清回缺省
             * root; 字符集同 SocketUser, 坏形响亮拒, 解析
             * (guest passwd/group) 在启动期 */
            int is_grp = line[0] == 'G';
            const char *v = line + (is_grp ? 6 : 5);
            char *dst = is_grp ? s->group : s->user;
            size_t vl = strlen(v), q; int ok = vl > 0 && vl < 32;
            for (q = 0; ok && q < vl; q++) {
                char c = v[q];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') ||
                      c == '_' || c == '.' || c == '-' || c == '%')) /* init-boot phase43 */
                    ok = 0;
            }
            if (!*v) dst[0] = 0;
            else if (ok) snprintf(dst, 32, "%s", v);
            else uk_svc_config_bad(s,
                     is_grp ? "Group" : "User", v);
            s->svc_uid = -1; s->svc_gid = -1;
        }
        else if (!strncmp(line, "SupplementaryGroups=", 20)) {
            /* phase23: 空格分隔名字/数字列表追加 (上限 32),
             * 空赋值清表; 坏 token/超限响亮拒 */
            const char *v = line + 20;
            if (!*v) { s->supp_groups[0] = 0; s->supp_n = 0; }
            else {
                char buf[256], *save = NULL, *tok;
                int cnt = 0; const char *q;
                for (q = s->supp_groups; *q; q++)
                    if (*q == ' ') cnt++;
                if (s->supp_groups[0]) cnt++;
                snprintf(buf, sizeof(buf), "%s", v);
                for (tok = strtok_r(buf, " \t", &save); tok;
                     tok = strtok_r(NULL, " \t", &save)) {
                    size_t vl = strlen(tok), j;
                    int ok = vl > 0 && vl < 32 && cnt < 32;
                    for (j = 0; ok && j < vl; j++) {
                        char c = tok[j];
                        if (!((c >= 'a' && c <= 'z') ||
                              (c >= 'A' && c <= 'Z') ||
                              (c >= '0' && c <= '9') ||
                              c == '_' || c == '.' || c == '-' || c == '%')) /* init-boot phase43 */
                            ok = 0;
                    }
                    if (!ok ||
                        strlen(s->supp_groups) + vl + 2 >
                            sizeof(s->supp_groups)) {
                        uk_svc_config_bad(s,
                            "SupplementaryGroups", tok);
                        break;
                    }
                    if (s->supp_groups[0])
                        strncat(s->supp_groups, " ",
                            sizeof(s->supp_groups) -
                            strlen(s->supp_groups) - 1);
                    strncat(s->supp_groups, tok,
                        sizeof(s->supp_groups) -
                        strlen(s->supp_groups) - 1);
                    cnt++;
                }
            }
            s->svc_uid = -1; s->svc_gid = -1;
        }
        else if (!strncmp(line, "DynamicUser=", 12)) {
            /* phase24: 布尔面, 坏值响亮拒; 关闭释放分配 */
            const char *v = line + 12;
            if (!strcmp(v, "yes") || !strcmp(v, "true") ||
                !strcmp(v, "1"))
                s->dynamic_user = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false") ||
                     !strcmp(v, "0")) {
                s->dynamic_user = 0; s->dyn_id = -1;
            } else uk_svc_config_bad(s, "DynamicUser", v);
            s->svc_uid = -1; s->svc_gid = -1;
        }
        else if (!strncmp(line, "FileDescriptorName=", 19)) {
            /* phase19: LISTEN_FDNAMES 对应名, 空清回缺省;
             * 冒号为分隔符不可入名, 空格/超长响亮拒 */
            const char *v = line + 19;
            if (!*v) s->sock_fdname[0] = 0;
            else if (strlen(v) < sizeof(s->sock_fdname) &&
                     !strchr(v, ':') && !strchr(v, ' ') &&
                     !strchr(v, '\t'))
                snprintf(s->sock_fdname,
                         sizeof(s->sock_fdname), "%s", v);
            else uk_svc_config_bad(s, "FileDescriptorName", v);
        }
    }
    /* 多行命令 '-' 前缀逐行判定 (uk_svc_run_multi / 服务线程),
     * 解析期不剥首行前缀 (phase22 首行 '-' 误剥口径已修) */
}
/* init-boot phase37 模板实例 specifier 展开: %i/%I 实例名,
 * %n 全名 (含后缀), %N 去后缀名, %p/%P 前缀, %% 百分号;
 * 未知 %x 原样保留不冒充全 specifier 表。 */
/* init-boot phase46: specifier 全表扩面 (systemd.unit(5)):
 * %a 架构 arm64; %u/%U/%h/%s 系统管理器用户面 (root,
 * home/shell 查 guest passwd 同源, 缺行回 /root//bin/sh);
 * %t/%T/%V/%C/%L/%S/%E/%r 目录根; %H/%l 主机名查
 * /etc/hostname、%m 查 /etc/machine-id (缺文件回空不
 * 编造); %I/%P 反转义 (\xNN 解码, '-' 路径面未建);
 * 非模板 unit 同展开由调用面保证 (%i 空/%p 去后缀名)。
 * %b boot-id/%v 内核版本无同源面维持未知原样登记。 */
static void uk_passwd_lookup(uk_kernel *k, const char *user,
                             int uid, int *gid_out,
                             char *home, size_t home_cap,
                             char *shell, size_t shell_cap);
static void uk_spec_unescape46(char *dst, size_t cap,
                               const char *src) {
    size_t o = 0, i;
    for (i = 0; src[i] && o + 1 < cap; i++) {
        if (src[i] == '\\' && src[i + 1] == 'x' &&
            isxdigit((unsigned char)src[i + 2]) &&
            isxdigit((unsigned char)src[i + 3])) {
            char hb[3] = { src[i + 2], src[i + 3], 0 };
            dst[o++] = (char)strtol(hb, NULL, 16);
            i += 3;
        } else dst[o++] = src[i];
    }
    dst[o] = 0;
}
static void uk_svc_expand_spec(uk_kernel *k, char *dst,
                               size_t cap,
                               const char *prefix,
                               const char *inst,
                               const char *full,
                               const char *bare) {
    char src[512], uinst[96], uprefix[96];
    char home[128], shell[64], host[128], shost[128];
    char mid[96]; int gid = -1;
    size_t o = 0, i;
    if (!strchr(dst, '%')) return; /* phase46 无 % 不读面 */
    uk_spec_unescape46(uinst, sizeof(uinst), inst);
    uk_spec_unescape46(uprefix, sizeof(uprefix), prefix);
    home[0] = shell[0] = host[0] = mid[0] = 0;
    uk_passwd_lookup(k, "root", 0, &gid, home, sizeof(home),
                     shell, sizeof(shell));
    if (!home[0]) snprintf(home, sizeof(home), "/root");
    if (!shell[0]) snprintf(shell, sizeof(shell), "/bin/sh");
    if (uk_init_read_guest(k, "/etc/hostname", host,
                           sizeof(host)) == 0) {
        host[strcspn(host, " \t\r\n")] = 0;
    } else host[0] = 0;
    snprintf(shost, sizeof(shost), "%s", host);
    shost[strcspn(shost, ".")] = 0;
    if (uk_init_read_guest(k, "/etc/machine-id", mid,
                           sizeof(mid)) == 0) {
        mid[strcspn(mid, " \t\r\n")] = 0;
    } else mid[0] = 0;
    snprintf(src, sizeof(src), "%s", dst);
    for (i = 0; src[i] && o + 1 < cap; i++) {
        const char *rep = NULL; char one[2] = {0, 0};
        if (src[i] == '%' && src[i + 1]) {
            switch (src[++i]) {
            case 'i': rep = inst; break;
            case 'I': rep = uinst; break; /* phase46 */
            case 'n': rep = full; break;
            case 'N': rep = bare; break;
            case 'p': rep = prefix; break;
            case 'P': rep = uprefix; break; /* phase46 */
            case 'a': rep = "arm64"; break; /* phase46 */
            case 'u': rep = "root"; break; /* phase46 */
            case 'U': rep = "0"; break; /* phase46 */
            case 'h': rep = home; break; /* phase46 */
            case 's': rep = shell; break; /* phase46 */
            case 't': rep = "/run"; break; /* phase46 */
            case 'T': rep = "/tmp"; break; /* phase46 */
            case 'V': rep = "/var/tmp"; break; /* phase46 */
            case 'C': rep = "/var/cache"; break; /* phase46 */
            case 'L': rep = "/var/log"; break; /* phase46 */
            case 'S': rep = "/var/lib"; break; /* phase46 */
            case 'E': rep = "/etc"; break; /* phase46 */
            case 'r': rep = "/"; break; /* phase46 */
            case 'H': rep = host; break; /* phase46 */
            case 'l': rep = shost; break; /* phase46 */
            case 'm': rep = mid; break; /* phase46 */
            case '%': rep = "%"; break;
            default: one[0] = '%'; rep = one; i--; break;
            }
        } else { one[0] = src[i]; rep = one; }
        { size_t rl = strlen(rep);
          if (o + rl >= cap) rl = cap - o - 1;
          memcpy(dst + o, rep, rl); o += rl; }
    }
    dst[o] = 0;
}
/* init-boot phase40: unit drop-in 合并 (systemd.unit(5)):
 * 主 unit 后读 <unit>.d/*.conf, 文件名升序解析 (后者覆盖
 * 标量、列表追加、空赋值重置同 uk_svc_parse 口径); 同名
 * 文件高优先级目录遮蔽低优先级 (/etc > /run > /lib >
 * /usr/lib, 空文件即遮蔽); 模板实例同时读模板
 * <前缀>@.<kind>.d 与实例 .d, 同名同目录实例胜模板;
 * 非 .conf 忽略。枚举宿主 rootfs 目录 + memfs 上层同源,
 * 上限 128 个 (phase42, 超限 journal 登记截断数)。仅主 unit 已找到时应用 (drop-in 不能单独
 * 定义 unit, 同 systemd)。 */
static void uk_svc_apply_dropins(uk_kernel *k, uk_svc *s,
                                 const char *base, int kind) {
    static const char *dirs[] = { "/etc/systemd/system",
        "/run/systemd/system", "/lib/systemd/system",
        "/usr/lib/systemd/system", NULL };
    /* init-boot phase42: 32->128, static 免栈膨胀
     * (apply 非重入, 同 uk_svcs 全局口径) */
    static struct { char name[64]; char path[192]; int score; }
        ents[128];
    char variants[2][64]; int nvar = 1, n = 0, d, v, i, j;
    int skipped42 = 0; /* init-boot phase42 超限截断登记 */
    const char *at = strchr(base, '@');
    snprintf(variants[0], sizeof(variants[0]), "%s", base);
    if (at && at != base && at[1]) {
        size_t pl = (size_t)(at - base);
        if (pl >= sizeof(variants[1]) - 2)
            pl = sizeof(variants[1]) - 3;
        memcpy(variants[1], base, pl);
        variants[1][pl] = '@'; variants[1][pl + 1] = 0;
        nvar = 2;
    }
    for (v = 0; v < nvar; v++)
    for (d = 0; dirs[d]; d++) {
        char gdir[192], host[512], mdir[192];
        int score = d * 2 + v;
        snprintf(gdir, sizeof(gdir), "%s/%s.%s.d", dirs[d],
                 variants[v], uk_svc_kind_name(kind));
        /* init-boot phase42: .d 目录本身为 memfs 链接时
         * 跟随到目标目录枚举 (host 下层链接 opendir
         * 自跟随); 记录路径用解析后目录。 */
        { char rd[192];
          int fr = uk_memfs_follow(k, gdir, rd, sizeof(rd));
          if (fr >= -1 && strcmp(rd, gdir))
              snprintf(gdir, sizeof(gdir), "%s", rd); }
        /* 宿主 rootfs 下层枚举 */
        if (uk_host_resolve(k, gdir, host, sizeof(host), 1) == 0) {
            DIR *dp = opendir(host);
            if (dp) {
                struct dirent *de;
                while ((de = readdir(dp)) != NULL) {
                    size_t nl = strlen(de->d_name);
                    if (nl < 6 || nl >= 64 ||
                        strcmp(de->d_name + nl - 5, ".conf"))
                        continue;
                    for (i = 0; i < n; i++)
                        if (!strcmp(ents[i].name, de->d_name))
                            break;
                    if (i < n) {
                        if (score < ents[i].score) {
                            ents[i].score = score;
                            snprintf(ents[i].path,
                                     sizeof(ents[i].path),
                                     "%s/%s", gdir, de->d_name);
                        }
                    } else if (n < 128) {
                        snprintf(ents[n].name,
                                 sizeof(ents[n].name), "%s",
                                 de->d_name);
                        snprintf(ents[n].path,
                                 sizeof(ents[n].path), "%s/%s",
                                 gdir, de->d_name);
                        ents[n].score = score; n++;
                    } else skipped42++;
                }
                closedir(dp);
            }
        }
        /* memfs 上层枚举 (guest 写/删即时同源) */
        uk_memfs_path(k, gdir, mdir, sizeof(mdir));
        { size_t ml = strlen(mdir);
          for (i = 0; i < UK_NFILE; i++) {
              const char *rest; size_t nl;
              if (!k->files[i].used) continue;
              if (strncmp(k->files[i].path, mdir, ml) ||
                  k->files[i].path[ml] != '/')
                  continue;
              rest = k->files[i].path + ml + 1;
              nl = strlen(rest);
              if (nl < 6 || nl >= 64 || strchr(rest, '/') ||
                  strcmp(rest + nl - 5, ".conf"))
                  continue;
              for (j = 0; j < n; j++)
                  if (!strcmp(ents[j].name, rest)) break;
              if (j < n) {
                  if (score <= ents[j].score) {
                      ents[j].score = score;
                      snprintf(ents[j].path,
                               sizeof(ents[j].path), "%s/%s",
                               gdir, rest);
                  }
              } else if (n < 128) {
                  snprintf(ents[n].name, sizeof(ents[n].name),
                           "%s", rest);
                  snprintf(ents[n].path, sizeof(ents[n].path),
                           "%s/%s", gdir, rest);
                  ents[n].score = score; n++;
              } else skipped42++;
          } }
    }
    if (skipped42)
        uk_init_logf("drop-in %s.%s.d truncated: %d over 128",
                     base, uk_svc_kind_name(kind), skipped42);
    for (i = 0; i < n; i++)
        for (j = i + 1; j < n; j++)
            if (strcmp(ents[j].name, ents[i].name) < 0) {
                char tn[64], tp[192]; int ts;
                snprintf(tn, sizeof(tn), "%s", ents[i].name);
                snprintf(tp, sizeof(tp), "%s", ents[i].path);
                ts = ents[i].score;
                snprintf(ents[i].name, sizeof(ents[i].name),
                         "%s", ents[j].name);
                snprintf(ents[i].path, sizeof(ents[i].path),
                         "%s", ents[j].path);
                ents[i].score = ents[j].score;
                snprintf(ents[j].name, sizeof(ents[j].name),
                         "%s", tn);
                snprintf(ents[j].path, sizeof(ents[j].path),
                         "%s", tp);
                ents[j].score = ts;
            }
    for (i = 0; i < n; i++) {
        char text[4096], final[256];
        /* init-boot phase42: drop-in 链接面 (systemd):
         * memfs 链接跟随目标内容; 指向 /dev/null (memfs
         * 或 host 下层) 为遮蔽, 同名低优先级已被名表
         * 遮蔽, 本件不解析不入 DropInPaths; 链接环跳过。 */
        int fr = uk_memfs_follow(k, ents[i].path, final,
                                 sizeof(final));
        if (fr == -2) continue;
        if (fr < -2)
            snprintf(final, sizeof(final), "%s", ents[i].path);
        if (!strcmp(final, "/dev/null")) continue;
        if (fr == -1) {
            char host[512];
            struct stat st;
            if (uk_host_resolve(k, final, host, sizeof(host),
                                0) == 0 &&
                lstat(host, &st) == 0 && S_ISLNK(st.st_mode)) {
                char tgt[256], norm[256];
                ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
                if (tn > 0) {
                    tgt[tn] = 0;
                    if (tgt[0] == '/') {
                        if (!uk_path_normalize("/", tgt, norm,
                                               sizeof(norm)) &&
                            !strcmp(norm, "/dev/null"))
                            continue;
                    } else {
                        char dir[256]; char *sl;
                        snprintf(dir, sizeof(dir), "%s", final);
                        sl = strrchr(dir, '/');
                        if (sl) *sl = 0;
                        if (!uk_path_normalize(dir[0] ? dir : "/",
                                               tgt, norm,
                                               sizeof(norm)) &&
                            !strcmp(norm, "/dev/null"))
                            continue;
                    }
                }
            }
        }
        if (uk_init_read_guest(k, final, text,
                               sizeof(text)) != 0)
            continue;
        uk_svc_parse(k, s, text);
        if (s->dropins[0])
            strncat(s->dropins, " ",
                    sizeof(s->dropins) - strlen(s->dropins) - 1);
        strncat(s->dropins, ents[i].path,
                sizeof(s->dropins) - strlen(s->dropins) - 1);
    }
}
/* init-boot phase41 前置声明 (定义在 find_kind 后) */
static void uk_svc_reset_config(uk_svc *s, const char *base,
                                int kind);
static void uk_svc_load_files(uk_kernel *k, uk_svc *s,
                              const char *base, int kind);
/* init-boot phase47: [Install] DefaultInstance=/Alias=
 * 解析助手 (systemd.unit(5)): 模板裸引用 <前缀>@ 经
 * DefaultInstance= 解析到默认实例; 无同名真文件时
 * Alias= 别名扫描解析到真 unit (真文件优先不遮蔽,
 * 模板实例文件面同优先)。搜索序同 load_files。 */
static const char *uk_svc_unit_dirs47[] = {
    "/etc/systemd/system", "/run/systemd/system",
    "/lib/systemd/system", "/usr/lib/systemd/system", NULL };
static int uk_svc_inst_name_ok47(const char *v) {
    int j;
    if (!*v) return 0;
    for (j = 0; v[j]; j++) {
        char c = v[j];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.' || c == ':' || c == '\\'))
            return 0;
    }
    return 1;
}
static int uk_svc_default_instance47(uk_kernel *k,
                                     const char *prefix, int kind,
                                     char *out, size_t cap) {
    char path[192], text[4096], found[64] = ""; int d;
    for (d = 0; uk_svc_unit_dirs47[d]; d++) {
        char *p;
        snprintf(path, sizeof(path), "%s/%s@.%s",
                 uk_svc_unit_dirs47[d], prefix,
                 uk_svc_kind_name(kind));
        if (uk_init_read_guest(k, path, text, sizeof(text)) != 0)
            continue;
        for (p = text; *p; ) {
            char line[320]; size_t ln = 0;
            while (p[ln] && p[ln] != '\n' &&
                   ln < sizeof(line) - 1) ln++;
            memcpy(line, p, ln); line[ln] = 0;
            p += ln + (p[ln] == '\n' ? 1 : 0);
            if (!strncmp(line, "DefaultInstance=", 16))
                snprintf(found, sizeof(found), "%s", line + 16);
        }
        break; /* 首个命中模板文件定版, 同 load_files */
    }
    if (!uk_svc_inst_name_ok47(found)) return 0;
    snprintf(out, cap, "%s", found);
    return 1;
}
static int uk_svc_unit_file_exists47(uk_kernel *k,
                                     const char *base, int kind) {
    char path[192], text[16]; int d;
    for (d = 0; uk_svc_unit_dirs47[d]; d++) {
        snprintf(path, sizeof(path), "%s/%s.%s",
                 uk_svc_unit_dirs47[d], base,
                 uk_svc_kind_name(kind));
        if (uk_init_read_guest(k, path, text, sizeof(text)) == 0)
            return 1;
    }
    { const char *at = strchr(base, '@');
      if (at && at != base && at[1]) {
          char prefix[64]; size_t pl = (size_t)(at - base);
          if (pl >= sizeof(prefix)) pl = sizeof(prefix) - 1;
          memcpy(prefix, base, pl); prefix[pl] = 0;
          for (d = 0; uk_svc_unit_dirs47[d]; d++) {
              snprintf(path, sizeof(path), "%s/%s@.%s",
                       uk_svc_unit_dirs47[d], prefix,
                       uk_svc_kind_name(kind));
              if (uk_init_read_guest(k, path, text,
                                     sizeof(text)) == 0)
                  return 1;
          }
      } }
    return 0;
}
static int uk_svc_alias_match47(uk_kernel *k, const char *dir,
                                const char *fn, const char *base,
                                int kind, char *out, size_t cap) {
    char cand[64], path[256], text[4096], *p;
    const char *suf = kind == 2 ? ".socket" :
                      kind == 1 ? ".timer" : ".service";
    size_t fl = strlen(fn), sl = strlen(suf);
    if (fl <= sl || strcmp(fn + fl - sl, suf)) return 0;
    if (fl - sl >= sizeof(cand)) return 0;
    memcpy(cand, fn, fl - sl); cand[fl - sl] = 0;
    if (!cand[0] || cand[strlen(cand) - 1] == '@' ||
        !strcmp(cand, base))
        return 0;
    snprintf(path, sizeof(path), "%s/%s", dir, fn);
    if (uk_init_read_guest(k, path, text, sizeof(text)) != 0)
        return 0;
    for (p = text; *p; ) {
        char line[320]; size_t ln = 0;
        while (p[ln] && p[ln] != '\n' && ln < sizeof(line) - 1)
            ln++;
        memcpy(line, p, ln); line[ln] = 0;
        p += ln + (p[ln] == '\n' ? 1 : 0);
        if (!strncmp(line, "Alias=", 6)) {
            char buf[256], *save = NULL, *tok;
            snprintf(buf, sizeof(buf), "%s", line + 6);
            for (tok = strtok_r(buf, " \t", &save); tok;
                 tok = strtok_r(NULL, " \t", &save)) {
                size_t tl = strlen(tok);
                if (tl > sl && !strcmp(tok + tl - sl, suf))
                    tok[tl - sl] = 0;
                if (!strcmp(tok, base)) {
                    snprintf(out, cap, "%s", cand);
                    return 1;
                }
            }
        }
    }
    return 0;
}
static int uk_svc_alias_target47(uk_kernel *k, const char *base,
                                 int kind, char *out, size_t cap) {
    int d, i;
    for (d = 0; uk_svc_unit_dirs47[d]; d++) {
        char host[512], mdir[192];
        if (uk_host_resolve(k, uk_svc_unit_dirs47[d], host,
                            sizeof(host), 1) == 0) {
            DIR *dp = opendir(host);
            if (dp) {
                struct dirent *de; int hit = 0;
                while (!hit && (de = readdir(dp)) != NULL)
                    hit = uk_svc_alias_match47(
                        k, uk_svc_unit_dirs47[d], de->d_name,
                        base, kind, out, cap);
                closedir(dp);
                if (hit) return 1;
            }
        }
        uk_memfs_path(k, uk_svc_unit_dirs47[d], mdir,
                      sizeof(mdir));
        { size_t ml = strlen(mdir);
          for (i = 0; i < UK_NFILE; i++) {
              const char *rest;
              if (!k->files[i].used) continue;
              if (strncmp(k->files[i].path, mdir, ml) ||
                  k->files[i].path[ml] != '/')
                  continue;
              rest = k->files[i].path + ml + 1;
              if (strchr(rest, '/')) continue;
              if (uk_svc_alias_match47(k, uk_svc_unit_dirs47[d],
                                       rest, base, kind, out,
                                       cap))
                  return 1;
          } }
    }
    return 0;
}
static uk_svc *uk_svc_find_kind(uk_kernel *k, const char *name,
                                int create, int kind) {
    char base[64]; int i; uk_svc *s = NULL;
    snprintf(base, sizeof(base), "%s", name);
    { const char *suf = kind == 2 ? ".socket" :
                        kind == 1 ? ".timer" : ".service";
      char *dot = strstr(base, suf);
      if (dot) *dot = 0; }
    for (i = 0; i < UK_NSVC; i++)
        if (uk_svcs[i].used && uk_svc_kind(&uk_svcs[i]) == kind &&
            !strcmp(uk_svcs[i].name, base))
            return &uk_svcs[i];
    /* init-boot phase47: DefaultInstance/Alias 解析后
     * 再查注册表 (解析目标或已登记) */
    { char resolved[64] = ""; size_t bl = strlen(base);
      if (bl > 1 && base[bl - 1] == '@') {
          char prefix[64], inst[64];
          snprintf(prefix, sizeof(prefix), "%s", base);
          prefix[bl - 1] = 0;
          if (uk_svc_default_instance47(k, prefix, kind, inst,
                                        sizeof(inst)))
              snprintf(resolved, sizeof(resolved), "%s@%s",
                       prefix, inst);
      } else if (!uk_svc_unit_file_exists47(k, base, kind)) {
          uk_svc_alias_target47(k, base, kind, resolved,
                                sizeof(resolved));
      }
      if (resolved[0] && strcmp(resolved, base)) {
          snprintf(base, sizeof(base), "%s", resolved);
          for (i = 0; i < UK_NSVC; i++)
              if (uk_svcs[i].used &&
                  uk_svc_kind(&uk_svcs[i]) == kind &&
                  !strcmp(uk_svcs[i].name, base))
                  return &uk_svcs[i];
      } }
    if (!create) return NULL;
    for (i = 0; i < UK_NSVC; i++)
        if (!uk_svcs[i].used) { s = &uk_svcs[i]; break; }
    if (!s) {
        /* init-boot phase39: 槽位压力下回收已退出模板
         * 实例 (CollectMode 口径), journal 登记被回收
         * 实例名; 无可回收者仍 NULL 由调用方响亮登记。 */
        for (i = 0; i < UK_NSVC; i++)
            if (uk_svc_collectable(&uk_svcs[i])) {
                uk_init_logf("collected %s.service "
                             "(CollectMode=%s)",
                             uk_svcs[i].name,
                             uk_collect_mode_name(&uk_svcs[i]));
                s = &uk_svcs[i];
                break;
            }
    }
    if (!s) return NULL;
    uk_svc_reset_config(s, base, kind);
    uk_svc_load_files(k, s, base, kind);
    return s;
}
/* init-boot phase41: 配置默认值重置 (daemon-reload 重扫
 * 与初次加载同源; 运行态字段由调用方另行保留) */
static void uk_svc_reset_config(uk_svc *s, const char *base,
                                int kind) {
    memset(s, 0, sizeof(*s));
    s->used = 1; s->is_timer = kind == 1;
    s->is_socket = kind == 2; s->timer_remain = 1;
    { int q; for (q = 0; q < UK_SOCK_LISTEN_MAX; q++)
          s->sock_obj[q] = s->sock_file[q] = -1; }
    /* phase32 / init-boot phase35 上限 8 同宽初始化 */
    s->sock_backlog = 128; s->sock_mode = -1;
    s->sock_dir_mode = -1; /* Init phase92 缺省 0755 */
    s->sock_max_conn = 64; s->accept_conn_obj = -1;
    s->accept_remote_port = -1; /* init-boot phase37 */
    s->sock_uid = -1; s->sock_gid = -1;
    s->sock_ip_tos = -1; s->sock_priority = -1; /* phase28 */
    s->sock_mark = -1; /* phase29 未设 */
    s->svc_uid = -1; s->svc_gid = -1; /* phase23 未解析 */
    s->dyn_id = -1; /* phase24 未分配 */
    snprintf(s->name, sizeof(s->name), "%s", base);
    snprintf(s->type, sizeof(s->type), "simple");
    snprintf(s->restart, sizeof(s->restart), "no");
    s->kill_signal = 15; s->send_sigkill = 1;
    snprintf(s->kill_mode, sizeof(s->kill_mode), "control-group");
    s->final_kill_signal = 9;
    s->timeout_stop_ms = 0; /* 0=未设: 旧有界等待不升级 */
    s->restart_ms = 100; /* systemd 默认 RestartSec=100ms */
    snprintf(s->notify_access, sizeof(s->notify_access), "main");
}
/* init-boot phase41: 主 unit 文件 + drop-in + enabled
 * 标记加载 (初次加载与 daemon-reload 重扫同源);
 * 搜索序 /etc > /run > /lib > /usr/lib 同 systemd,
 * /run 为运行时 unit 目录 (phase41 补入)。 */
static void uk_svc_load_files(uk_kernel *k, uk_svc *s,
                              const char *base, int kind) {
    { static const char *dirs[] = { "/etc/systemd/system",
          "/run/systemd/system", "/lib/systemd/system",
          "/usr/lib/systemd/system", NULL };
      char path[192], text[4096]; int d;
      for (d = 0; dirs[d]; d++) {
          snprintf(path, sizeof(path), "%s/%s.%s", dirs[d], base,
                   uk_svc_kind_name(kind));
          if (uk_init_read_guest(k, path, text, sizeof(text)) == 0) {
              snprintf(s->unit_path, sizeof(s->unit_path), "%s", path);
              uk_svc_parse(k, s, text);
              break;
          }
      }
      /* init-boot phase37: 模板实例 <前缀>@<实例> 无同名
       * 文件时回退模板文件 <前缀>@.<kind> 解析, %i 等
       * specifier 以实例名展开 (Accept=yes 实例面)。 */
      if (!s->unit_path[0]) {
          char *at = strchr(base, '@');
          if (at && at != base && at[1]) {
              char prefix[64], inst[64], full[96];
              size_t pl = (size_t)(at - base);
              if (pl >= sizeof(prefix)) pl = sizeof(prefix) - 1;
              memcpy(prefix, base, pl); prefix[pl] = 0;
              snprintf(inst, sizeof(inst), "%s", at + 1);
              snprintf(full, sizeof(full), "%s.%s", base,
                       uk_svc_kind_name(kind));
              for (d = 0; dirs[d]; d++) {
                  snprintf(path, sizeof(path), "%s/%s@.%s",
                           dirs[d], prefix,
                           uk_svc_kind_name(kind));
                  if (uk_init_read_guest(k, path, text,
                                         sizeof(text)) == 0) {
                      snprintf(s->unit_path,
                               sizeof(s->unit_path), "%s", path);
                      uk_svc_parse(k, s, text);
                      break;
                  }
              }
          }
      }
      /* init-boot phase40: drop-in 合并在主 unit/模板
       * 解析后、specifier 展开前 (drop-in 内 %i 同展开);
       * 实例同名文件面亦展开 (systemd 同口径)。 */
      if (s->unit_path[0]) {
          char *at = strchr(base, '@');
          uk_svc_apply_dropins(k, s, base, kind);
          /* init-boot phase46: 非模板 unit 同展开 specifier
           * (systemd 同口径): %i 空、%p 为去后缀名;
           * 模板实例维持 prefix/inst 分面。 */
          {
              char prefix[64], inst[64], full[96];
              if (at && at != base) {
                  size_t pl = (size_t)(at - base);
                  if (pl >= sizeof(prefix))
                      pl = sizeof(prefix) - 1;
                  memcpy(prefix, base, pl); prefix[pl] = 0;
                  snprintf(inst, sizeof(inst), "%s", at + 1);
              } else {
                  snprintf(prefix, sizeof(prefix), "%s", base);
                  inst[0] = 0;
              }
              snprintf(full, sizeof(full), "%s.%s", base,
                       uk_svc_kind_name(kind));
              uk_svc_expand_spec(k, s->desc, sizeof(s->desc),
                  prefix, inst, full, base);
              uk_svc_expand_spec(k, s->exec_start,
                  sizeof(s->exec_start), prefix, inst, full,
                  base);
              uk_svc_expand_spec(k, s->exec_stop,
                  sizeof(s->exec_stop), prefix, inst, full,
                  base);
              uk_svc_expand_spec(k, s->exec_pre,
                  sizeof(s->exec_pre), prefix, inst, full,
                  base);
              uk_svc_expand_spec(k, s->exec_post,
                  sizeof(s->exec_post), prefix, inst, full,
                  base);
              uk_svc_expand_spec(k, s->exec_stop_post,
                  sizeof(s->exec_stop_post), prefix, inst,
                  full, base);
              uk_svc_expand_spec(k, s->exec_reload,
                  sizeof(s->exec_reload), prefix, inst, full,
                  base);
              uk_svc_expand_spec(k, s->exec_cond,
                  sizeof(s->exec_cond), prefix, inst, full,
                  base);
              /* init-boot phase43: specifier 扩面至凭据/
               * 依赖/路径面 (systemd.unit specifier 表) */
              { char *flds[] = { s->user, s->group,
                    s->supp_groups, s->wants, s->requires,
                    s->after, s->before, s->conflicts,
                    s->on_failure, s->on_success,
                    s->wanted_by, s->pid_file, s->work_dir,
                    s->root_dir, s->root_image, /* phase48 */
                    s->sock_user, s->sock_group,
                    s->sock_service, s->sock_fdname,
                    s->timer_unit,
                    s->aliases, s->also }; /* phase47 */
                size_t caps[] = { sizeof(s->user),
                    sizeof(s->group), sizeof(s->supp_groups),
                    sizeof(s->wants), sizeof(s->requires),
                    sizeof(s->after), sizeof(s->before),
                    sizeof(s->conflicts), sizeof(s->on_failure),
                    sizeof(s->on_success), sizeof(s->wanted_by),
                    sizeof(s->pid_file), sizeof(s->work_dir),
                    sizeof(s->root_dir), sizeof(s->root_image),
                    sizeof(s->sock_user), sizeof(s->sock_group),
                    sizeof(s->sock_service),
                    sizeof(s->sock_fdname),
                    sizeof(s->timer_unit),
                    sizeof(s->aliases), sizeof(s->also) };
                size_t fi;
                for (fi = 0; fi < sizeof(flds) / sizeof(flds[0]);
                     fi++)
                    uk_svc_expand_spec(k, flds[fi], caps[fi],
                        prefix, inst, full, base);
                for (fi = 0; fi < UK_SOCK_LISTEN_MAX; fi++)
                    uk_svc_expand_spec(k, s->sock_listen[fi],
                        sizeof(s->sock_listen[fi]), prefix, inst,
                        full, base);
                /* init-boot phase44: Environment/
                 * EnvironmentFile 同展开 %i */
                for (fi = 0; fi < (size_t)s->svc_env_n; fi++)
                    uk_svc_expand_spec(k, s->svc_env[fi],
                        sizeof(s->svc_env[fi]), prefix, inst,
                        full, base);
                for (fi = 0; fi < (size_t)s->env_file_n; fi++)
                    uk_svc_expand_spec(k, s->env_files[fi],
                        sizeof(s->env_files[fi]), prefix, inst,
                        full, base); }
          }
      }
      if (!s->unit_path[0] && kind == 0) {
          snprintf(path, sizeof(path), "/etc/init.d/%s", base);
          if (uk_init_read_guest(k, path, text, sizeof(text)) == 0) {
              snprintf(s->unit_path, sizeof(s->unit_path), "%s", path);
              snprintf(s->exec_start, sizeof(s->exec_start),
                       "/bin/sh %s start", path);
              snprintf(s->exec_stop, sizeof(s->exec_stop),
                       "/bin/sh %s stop", path);
              snprintf(s->type, sizeof(s->type), "oneshot");
              s->remain = 1;
          }
      } }
    { char path[160], text[64];
      snprintf(path, sizeof(path), "/run/uk-init/enabled/%s%s",
               base, uk_svc_kind_suffix(kind));
      if (uk_init_read_guest(k, path, text, sizeof(text)) == 0)
          s->enabled = 1; }
}
static uk_svc *uk_svc_find(uk_kernel *k, const char *name,
                           int create) {
    return uk_svc_find_kind(k, name, create, 0);
}
static int uk_svc_known(uk_svc *s) { return s && s->unit_path[0]; }

/* init-boot phase41: 目录扫描登记单个 unit 文件名
 * (模板文件 <前缀>@.<kind> 不登记实例, 已登记跳过) */
static int uk_svc_register_unit_file(uk_kernel *k,
                                     const char *fn) {
    char fnbuf[128], *dot;
    int kind = -1, j, ok = 1;
    if (!fn || strlen(fn) >= sizeof(fnbuf)) return 0;
    snprintf(fnbuf, sizeof(fnbuf), "%s", fn);
    dot = strrchr(fnbuf, '.');
    if (!dot || dot == fnbuf) return 0;
    if (!strcmp(dot, ".service")) kind = 0;
    else if (!strcmp(dot, ".timer")) kind = 1;
    else if (!strcmp(dot, ".socket")) kind = 2;
    else return 0;
    *dot = 0;
    if (!fnbuf[0] || fnbuf[strlen(fnbuf) - 1] == '@')
        return 0;
    for (j = 0; fnbuf[j]; j++) {
        char c = fnbuf[j];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.' ||
              c == '@' || c == ':' || c == '\\'))
            ok = 0;
    }
    if (!ok || strlen(fnbuf) >= 64) return 0;
    for (j = 0; j < UK_NSVC; j++)
        if (uk_svcs[j].used &&
            uk_svc_kind(&uk_svcs[j]) == kind &&
            !strcmp(uk_svcs[j].name, fnbuf))
            return 0;
    return uk_svc_find_kind(k, fnbuf, 1, kind) != NULL;
}
/* init-boot phase41: daemon-reload 真重扫 (systemd 口径):
 * inactive/failed unit 重读主文件 + drop-in (含运行时
 * 新建 /run drop-in 与改写的主文件), 状态/退出码/重启
 * 计数/invocation 历史保留; active/starting/stopping/
 * 有 main_pid 或 FDSTORE 存 fd 者不重扫 (运行中配置
 * 不变, stop 后再 reload 生效); 运行时新建 unit 文件
 * 经目录扫描登记。文件已删者 unit_path 清空转未知。 */
static void uk_svc_daemon_reload(uk_kernel *k) {
    static const char *dirs[] = { "/etc/systemd/system",
        "/run/systemd/system", "/lib/systemd/system",
        "/usr/lib/systemd/system", NULL };
    int i, d, rescanned = 0, registered = 0;
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *s = &uk_svcs[i];
        char name[64], inv[33], hist_id[8][33], result[24];
        uint32_t hist_off[8], cg_gen;
        int kind, state, exit_status, restarts, hist_n;
        int dyn_id, enabled;
        if (!s->used) continue;
        if (s->state == 1 || s->starting || s->stopping ||
            s->main_pid || s->helper_pid || s->fdstore_n > 0)
            continue;
        snprintf(name, sizeof(name), "%s", s->name);
        snprintf(inv, sizeof(inv), "%s", s->invocation_id);
        memcpy(hist_id, s->inv_hist_id, sizeof(hist_id));
        memcpy(hist_off, s->inv_hist_off, sizeof(hist_off));
        snprintf(result, sizeof(result), "%s", s->result);
        kind = uk_svc_kind(s); state = s->state;
        exit_status = s->exit_status; restarts = s->restarts;
        hist_n = s->inv_hist_n; cg_gen = s->cg_gen;
        dyn_id = s->dyn_id; enabled = s->enabled;
        uk_svc_reset_config(s, name, kind);
        uk_svc_load_files(k, s, name, kind);
        s->state = state; s->exit_status = exit_status;
        s->restarts = restarts; s->inv_hist_n = hist_n;
        s->cg_gen = cg_gen; s->dyn_id = dyn_id;
        if (enabled) s->enabled = 1;
        snprintf(s->invocation_id, sizeof(s->invocation_id),
                 "%s", inv);
        memcpy(s->inv_hist_id, hist_id, sizeof(hist_id));
        memcpy(s->inv_hist_off, hist_off, sizeof(hist_off));
        snprintf(s->result, sizeof(s->result), "%s", result);
        rescanned++;
    }
    /* 目录扫描登记运行时新建 unit (宿主下层 + memfs
     * 上层同源) */
    for (d = 0; dirs[d]; d++) {
        char host[512], mdir[192];
        if (uk_host_resolve(k, dirs[d], host,
                            sizeof(host), 1) == 0) {
            DIR *dp = opendir(host);
            if (dp) {
                struct dirent *de;
                while ((de = readdir(dp)) != NULL)
                    registered += uk_svc_register_unit_file(
                        k, de->d_name);
                closedir(dp);
            }
        }
        uk_memfs_path(k, dirs[d], mdir, sizeof(mdir));
        { size_t ml = strlen(mdir);
          for (i = 0; i < UK_NFILE; i++) {
              const char *rest;
              if (!k->files[i].used) continue;
              if (strncmp(k->files[i].path, mdir, ml) ||
                  k->files[i].path[ml] != '/')
                  continue;
              rest = k->files[i].path + ml + 1;
              if (strchr(rest, '/')) continue;
              registered += uk_svc_register_unit_file(k, rest);
          } }
    }
    uk_init_logf("daemon-reload: unit files rescanned "
                 "(rescanned=%d registered=%d)",
                 rescanned, registered);
}

/* memfs 文件创建/追加 (服务日志/enable 标记) */
static int32_t uk_init_memfs_file(uk_kernel *k, const char *guest,
                                  int trunc) {
    char mpath[192]; int32_t fi; int i;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) { if (trunc) k->files[fi].len = 0; return fi; }
    /* inode-p0 phase1: 空槽分配单源 (满表扩容) */
    i = uk_file_slot_alloc1(k);
    if (i >= 0) {
        uk_file *mf = &k->files[i];
        if (mf->shm_fd4 > 0) { /* Python phase4 槽复用 */
            if (mf->data && mf->cap) munmap(mf->data, mf->cap);
            close(mf->shm_fd4);
        }
        memset(mf, 0, sizeof(*mf));
        mf->shm_fd4 = -1;
        mf->used = 1; mf->mode = 0100644u; mf->gen = 1;
        uk_ns_epoch_bump3(); /* VENV-STUBBORN phase3 */
        uk_ff_used10_note(k, i); /* VENV phase10 */
        snprintf(mf->path, sizeof(mf->path), "%s", mpath);
        mf->data = (uint8_t *)calloc(1, UK_FILESZ);
        mf->cap = mf->data ? UK_FILESZ : 0;
        uk_file_hash_insert(k, fi);
    }
    return fi;
}
/* phase65: 长度版 (-o -0 清单含内嵌 \0 分隔符)。 */
static void uk_init_memfs_write_len(uk_kernel *k, const char *guest,
                                    const char *text, size_t n) {
    int32_t fi = uk_init_memfs_file(k, guest, 0);
    uk_file *mf;
    if (fi < 0) return;
    mf = &k->files[fi];
    if (!uk_file_ensure(mf, mf->len + (uint32_t)n)) {
        memcpy(mf->data + mf->len, text, n);
        mf->len += (uint32_t)n;
    }
}
static void uk_init_memfs_write(uk_kernel *k, const char *guest,
                                const char *text) {
    uk_init_memfs_write_len(k, guest, text, strlen(text));
}
/* phase32: 服务 stdout 日志当前长度 (不存在=0) 与代次
 * 历史记录。偏移在 uk_svc_start 入口 (新 invocation
 * 生成后、ExecCondition/Pre 之前) 记录: 本代 helper 与
 * 主进程 stdout 全入本代切片, 上一代 ExecStop 输出在
 * 记录前已落文件归上一代。日志被 guest 截断/轮转后
 * 偏移超长时查询侧钳制为空切片, 不假装。 */
static uint32_t uk_svc_log_len(uk_kernel *k, uk_svc *s) {
    char path[160], mpath[192]; int32_t fi;
    snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
    uk_memfs_path(k, path, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    return fi >= 0 ? k->files[fi].len : 0;
}
static void uk_svc_inv_hist_record(uk_kernel *k, uk_svc *s) {
    int slot = s->inv_hist_n % 8;
    snprintf(s->inv_hist_id[slot], 33, "%s", s->invocation_id);
    s->inv_hist_off[slot] = uk_svc_log_len(k, s);
    s->inv_hist_n++;
}
/* 历史环按相对代次取槽: rel=0 最新, -1 上一代;
 * 越界 (含已被环覆盖的旧代) 返回 -1。 */
static int uk_svc_inv_hist_slot(uk_svc *s, int rel) {
    int idx;
    if (rel > 0 || s->inv_hist_n + rel <= 0) return -1;
    if (-rel >= 8 || -rel >= s->inv_hist_n) return -1;
    idx = s->inv_hist_n - 1 + rel;
    return idx % 8;
}

/* ---- 服务真 spawn: 宿主线程跑 ExecStart ---- */
static int32_t uk_execve_argv(uk_kernel *k, const char *guest,
                              char **argv, char **envp);
typedef struct { uk_kernel *k; int svc; uint32_t pid; int kind; /*0 main 1 helper*/ char cmd[2048];
    /* phase19: spawn 时 LISTEN 快照 (socket fd 名 + FDSTORE
     * 名), 环境注入与 fd 安装同源不随在途变更漂移 */
    int listen_n; char listen_names[UK_LISTEN_MAX][64];
    int fdstore_n; char fdstore_names[8][64]; } uk_svc_arg;
static void uk_svc_fire_onfailure(uk_kernel *k, uk_svc *s);
static void uk_svc_fire_onsuccess(uk_kernel *k, uk_svc *s);
static int uk_svc_start(uk_kernel *k, uk_svc *s);
static int uk_timer_start(uk_kernel *k, uk_svc *s);
static void uk_timer_stop(uk_svc *s);
/* init-boot phase18 .socket 启停 (定义在 timer 面后) */
static int uk_socket_start(uk_kernel *k, uk_svc *s);
static void uk_socket_stop(uk_kernel *k, uk_svc *s);
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why);
/* phase37 组信号 (定义在 stop 面, watchdog phase38 前置声明) */
static int uk_svc_kill_group(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             int sig, int include_main,
                             const char *why);
/* phase39 主退剩余清理 (定义在组面, svc/mainmon 前置声明) */
static void uk_svc_cleanup_remaining(uk_kernel *k, uk_svc *s,
                                     uint32_t main_pid,
                                     uint32_t main_pgid,
                                     int force, const char *why);
/* phase27 看门狗监控: 每代主进程一线程, 50ms 切片查
 * last_watchdog_ms (spawn/READY/WATCHDOG=1 刷新); 超
 * WatchdogSec 未喂狗 -> watchdog_fired + Result=watchdog +
 * SIGABRT (同 systemd), 宽限 (TimeoutStopSec 显式值, 未设
 * 5s 登记) 后仍活 -> SIGKILL 升级。主进程换代/停服/退出
 * 即自退, 不误杀新代 (pid 钉住)。 */
typedef struct { uk_kernel *k; int svc; uint32_t pid; } uk_wd_arg;
static void *uk_svc_watchdog_thread(void *op) {
    uk_wd_arg *a = (uk_wd_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    int64_t fired_at = 0; int kill_sent = 0;
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 50000000L};
        int64_t now; uk_proc *pr;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->main_pid != a->pid || s->state != 1 ||
            s->stopping || s->watchdog_ms <= 0) {
            uk_kern_release(); break;
        }
        now = uk_svc_now_ms();
        if (!s->watchdog_fired &&
            now - s->last_watchdog_ms > s->watchdog_ms &&
            now > s->extend_until_ms) {
            s->watchdog_fired = 1; fired_at = now;
            snprintf(s->result, sizeof(s->result), "watchdog");
            uk_init_logf("service %s watchdog timeout %dms: "
                         "sending SIGABRT", s->name,
                         s->watchdog_ms);
            pr = uk_proc_find(k, a->pid);
            if (pr && pr->state != 3) uk_sig_send(k, pr, 6);
        } else if (s->watchdog_fired && !kill_sent &&
                   now - fired_at >
                       (s->timeout_stop_ms > 0
                            ? s->timeout_stop_ms : 5000) &&
                   now > s->extend_until_ms) {
            /* phase38: 宽限升级同 stop 超时口径——
             * FinalKillSignal (默认 SIGKILL) 按 KillMode
             * 发组内剩余 (control-group/mixed) 或只主进程
             * (process); KillMode=none 不发信号;
             * SendSIGKILL=no 不升级 (systemd 该开关控制
             * FinalKillSignal 发送)。此前写死 SIGKILL 只
             * 杀主进程, 子进程成孤儿。 */
            kill_sent = 1;
            pr = uk_proc_find(k, a->pid);
            if (!s->send_sigkill ||
                !strcmp(s->kill_mode, "none")) {
                uk_init_logf("service %s watchdog grace "
                             "expired: %s, no final signal",
                             s->name, !s->send_sigkill
                                 ? "SendSIGKILL=no"
                                 : "KillMode=none");
            } else if (!strcmp(s->kill_mode, "process")) {
                uk_init_logf("service %s watchdog grace "
                             "expired: sending "
                             "FinalKillSignal %d to main",
                             s->name, s->final_kill_signal);
                if (pr && pr->state != 3)
                    uk_sig_send(k, pr, s->final_kill_signal);
            } else {
                uint32_t pgid = (pr && pr->pgid > 1)
                                    ? pr->pgid : a->pid;
                uk_init_logf("service %s watchdog grace "
                             "expired: sending "
                             "FinalKillSignal %d to group",
                             s->name, s->final_kill_signal);
                uk_svc_kill_group(k, s, a->pid, pgid,
                                  s->final_kill_signal, 1,
                                  "watchdog-grace");
            }
        }
        uk_kern_release();
    }
    free(a);
    return NULL;
}
/* phase33/36 换主监控线程 (定义在 notify 面): 新主无
 * svc 线程, 退出记账后由监控线程转状态。 */
typedef struct { uk_kernel *k; int svc; uint32_t pid; } uk_mainmon_arg;
static void *uk_svc_mainmon_thread(void *op);
static void uk_svc_spawn_mainmon(uk_kernel *k, uk_svc *s,
                                 uint32_t pid) {
    uk_mainmon_arg *ma = (uk_mainmon_arg *)xmalloc(sizeof(*ma));
    pthread_t mth;
    ma->k = k; ma->svc = (int)(s - uk_svcs); ma->pid = pid;
    if (pthread_create(&mth, NULL, uk_svc_mainmon_thread,
                       ma) == 0)
        pthread_detach(mth);
    else {
        free(ma);
        uk_init_logf("service %s main monitor spawn failed",
                     s->name);
    }
    if (s->watchdog_ms > 0) {
        uk_wd_arg *wa = (uk_wd_arg *)xmalloc(sizeof(*wa));
        pthread_t wth;
        wa->k = k; wa->svc = (int)(s - uk_svcs); wa->pid = pid;
        if (pthread_create(&wth, NULL, uk_svc_watchdog_thread,
                           wa) == 0)
            pthread_detach(wth);
        else free(wa);
    }
}
/* phase36: 清理本代候选 daemon (父失败/PIDFile 坏/
 * 启动超时时不留孤儿, 同 systemd cgroup 清理口径的
 * 候选表近似); 已换主的 daemon 不在此列。 */
static void uk_svc_fork_kill_cands(uk_kernel *k, uk_svc *s,
                                   const char *why) {
    int i;
    for (i = 0; i < s->fork_cand_n; i++) {
        uk_proc *pr = uk_proc_find(k, s->fork_cand[i]);
        if (pr && pr->state != 3 && s->fork_cand[i] != s->main_pid) {
            uk_init_logf("service %s forking candidate pid=%u "
                         "terminated (%s)", s->name,
                         s->fork_cand[i], why);
            uk_sig_send(k, pr, 15);
        }
    }
}
/* phase36 Type=forking 换主: 父进程成功退出后调用。
 * PIDFile 有则读 pid 并校验存活+候选血统 (或父/helper
 * 后代)+非他服务主/helper; 无则唯一存活候选猜主。
 * 成功换主起 mainmon 返回 1; 失败 journal 明说返回 0
 * (调用方转 failed + 清理候选)。 */
static int uk_svc_forking_adopt(uk_kernel *k, uk_svc *s,
                                uint32_t parent_pid) {
    uint32_t pid = 0;
    int i, alive_n = 0;
    uint32_t alive_pid = 0;
    if (s->pid_file[0]) {
        char text[64], *end = NULL;
        /* init-boot phase49: PIDFile 在服务命名空间内,
         * RootDirectory 在场时拼新根读回 (daemon 写新根
         * 内路径); EnvironmentFile 管理器外层读维持
         * phase44 口径不拼。show 仍报配置内层形。 */
        char pid_path[320];
        long v;
        if (s->root_dir[0] && strcmp(s->root_dir, "/"))
            snprintf(pid_path, sizeof(pid_path), "%s%s",
                     s->root_dir, s->pid_file);
        else
            snprintf(pid_path, sizeof(pid_path), "%s",
                     s->pid_file);
        if (uk_init_read_guest(k, pid_path, text,
                               sizeof(text)) != 0) {
            uk_init_logf("service %s forking pid-file %s "
                         "unreadable, adoption failed",
                         s->name, pid_path);
            return 0;
        }
        v = strtol(text, &end, 10);
        while (end && (*end == ' ' || *end == '\t' ||
                       *end == '\r' || *end == '\n')) end++;
        if (!end || end == text || *end || v <= 1 ||
            v >= 100000000L) {
            uk_init_logf("service %s forking pid-file %s "
                         "invalid content, adoption failed",
                         s->name, s->pid_file);
            return 0;
        }
        pid = (uint32_t)v;
        /* init-boot phase49: pidfile pid 为服务 pidns 视图
         * 值 (clone 回值/getpid 同视图), 管理器换主须
         * 翻译回全局 pid: 按 ns_pid 扫存活进程, 只认
         * 本代候选血统 (候选表/父/helper 子) 防重号误认。 */
        { int j, m;
          for (j = 0; j < UK_NPROC; j++) {
              uk_proc *cp = &k->procs[j];
              int in_c = 0;
              if (!cp->used || cp->state == 3 ||
                  cp->ns_pid != pid || cp->pid == pid)
                  continue;
              for (m = 0; m < s->fork_cand_n; m++)
                  if (s->fork_cand[m] == cp->pid) in_c = 1;
              if (in_c || cp->ppid == parent_pid ||
                  cp->ppid == s->helper_pid) {
                  pid = cp->pid;
                  break;
              }
          } }
    } else {
        for (i = 0; i < s->fork_cand_n; i++) {
            uk_proc *pr = uk_proc_find(k, s->fork_cand[i]);
            if (pr && pr->state != 3) {
                alive_n++; alive_pid = s->fork_cand[i];
            }
        }
        if (alive_n != 1) {
            uk_init_logf("service %s forking no PIDFile and "
                         "%d alive candidate(s), cannot guess "
                         "main, adoption failed",
                         s->name, alive_n);
            return 0;
        }
        pid = alive_pid;
    }
    { uk_proc *pr = uk_proc_find(k, pid);
      int ok = pr && pr->state != 3 && pid != 1000 &&
               pid != parent_pid;
      int in_cand = 0, depth;
      uint32_t walk = pid;
      for (i = 0; i < s->fork_cand_n; i++)
          if (s->fork_cand[i] == pid) in_cand = 1;
      if (ok && !in_cand && pid != s->helper_pid) {
          ok = 0;
          for (depth = 0; depth < 32 && walk > 1; depth++) {
              uk_proc *wp = uk_proc_find(k, walk);
              if (!wp) break;
              walk = wp->ppid;
              if (walk == parent_pid ||
                  walk == s->helper_pid) { ok = 1; break; }
          }
      }
      for (i = 0; ok && i < UK_NSVC; i++)
          if (uk_svcs[i].used && &uk_svcs[i] != s &&
              (uk_svcs[i].main_pid == pid ||
               uk_svcs[i].helper_pid == pid))
              ok = 0;
      if (!ok) {
          uk_init_logf("service %s forking pid-file %s pid=%u "
                       "not an alive daemon of this service, "
                       "adoption failed", s->name,
                       s->pid_file[0] ? s->pid_file : "(guess)",
                       pid);
          return 0;
      }
      pr->adopted = 1; /* init 回收口径同服务主进程 */
    }
    s->main_pid = pid;
    s->forking_done = 1;
    s->main_exited = 0; s->main_exit_pid = 0;
    s->last_watchdog_ms = uk_svc_now_ms();
    uk_init_logf("service %s forking daemon adopted main "
                 "pid=%u (%s)", s->name, pid,
                 s->pid_file[0] ? s->pid_file : "guessed");
    uk_svc_spawn_mainmon(k, s, pid);
    return 1;
}
/* init-boot phase19: Exec* 命令按 systemd 口径是 argv 不是
 * shell 脚本。无 shell 元字符 (引号外 ;|><&$` 等) 且首词
 * 绝对路径时分词直 exec (引号/反斜杠转义真解析), 使
 * ExecStart=/bin/socksvc 在 uksh -c 无操作 (uksh 忽略
 * argv 只读 stdin, guest rootfs 既有面) 的环境里也真跑,
 * LISTEN fd/env 直达服务进程; 含元字符 (oneshot 多行拼
 * 脚本/重定向/变量) 维持 /bin/sh -c 旧面不破。返回 argv
 * (所有权归 uk_execve_argv 释放) 或 NULL 走 shell 面。 */
/* init-boot phase45: Exec* $VAR/${VAR} 变量展开
 * (systemd.service(5)): ${VAR} 精确替换不分词; $VAR
 * 独立成词按空白分词 (空值整词删除); 作词的一部分
 * 精确替换; $$ 字面 $; 单引号内不展开、双引号内展开
 * 不分词; 未定义为空。展开源为已建服务 envp (默认面+
 * EnvironmentFile+Environment=)。首词含变量、命令替换
 * 命令替换与特殊参数等非名形维持 shell 面登记。 */
static const char *uk_svc_env_lookup(char **envp, int env_n,
                                     const char *name,
                                     size_t name_len) {
    int i;
    for (i = env_n - 1; i >= 0; i--) {
        const char *eq = strchr(envp[i], '=');
        if (eq && (size_t)(eq - envp[i]) == name_len &&
            !strncmp(envp[i], name, name_len))
            return eq + 1;
    }
    return "";
}
static int uk_svc_var_name_start(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           c == '_';
}
static int uk_svc_var_name_char(char c) {
    return uk_svc_var_name_start(c) || (c >= '0' && c <= '9');
}
/* 解析 p 处 $ 展开 (p[0]=='$'): 成功回新 p 并经 val 回值
 * (braced 标记 ${} 形); $$ 回 val=NULL 表示字面 $;
 * 非名形回 NULL 走 shell 面。 */
static const char *uk_svc_parse_var(const char *p, char **envp,
                                    int env_n,
                                    const char **val,
                                    int *braced) {
    const char *name; size_t nl;
    *braced = 0;
    if (p[1] == '$') { *val = NULL; return p + 2; }
    if (p[1] == '{') {
        name = p + 2;
        if (!uk_svc_var_name_start(*name)) return NULL;
        nl = 1;
        while (uk_svc_var_name_char(name[nl])) nl++;
        if (name[nl] != '}') return NULL;
        *braced = 1;
        *val = uk_svc_env_lookup(envp, env_n, name, nl);
        return name + nl + 1;
    }
    if (!uk_svc_var_name_start(p[1])) return NULL;
    name = p + 1; nl = 1;
    while (uk_svc_var_name_char(name[nl])) nl++;
    *val = uk_svc_env_lookup(envp, env_n, name, nl);
    return name + nl;
}
static char **uk_svc_direct_argv(const char *cmd, char **envp,
                                 int env_n) {
    char **argv = (char **)xmalloc(sizeof(char *) * 66);
    int argc = 0;
    const char *p = cmd;
    while (*p) {
        char tok[1024]; size_t tn = 0; int quote = 0;
        const char *word_start;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (argc >= 64) goto fail;
        word_start = p;
        /* init-boot phase45: 独立 $VAR 整词分词面先判
         * (首词变量不走直 exec, 维持 shell 面) */
        if (*p == '$' && p[1] != '$' && p[1] != '{' &&
            uk_svc_var_name_start(p[1])) {
            const char *val; int braced;
            const char *np = uk_svc_parse_var(p, envp, env_n,
                                              &val, &braced);
            if (np && (*np == ' ' || *np == '\t' || !*np)) {
                const char *v = val;
                if (argc == 0) goto fail;
                p = np;
                while (*v) {
                    char piece[1024]; size_t pn = 0;
                    while (*v == ' ' || *v == '\t' ||
                           *v == '\n') v++;
                    if (!*v) break;
                    if (argc >= 64) goto fail;
                    while (*v && *v != ' ' && *v != '\t' &&
                           *v != '\n') {
                        if (pn + 1 >= sizeof(piece)) goto fail;
                        piece[pn++] = *v++;
                    }
                    piece[pn] = 0;
                    argv[argc++] = xstrdup(piece);
                }
                continue;
            }
        }
        (void)word_start;
        while (*p && (quote || (*p != ' ' && *p != '\t'))) {
            char c = *p;
            if (quote == '\'') {
                if (c == '\'') { quote = 0; p++; continue; }
            } else if (quote == '"') {
                if (c == '"') { quote = 0; p++; continue; }
                if (c == '\\' && p[1]) { c = p[1]; p += 2;
                    goto emit; }
                if (c == '`') goto fail;
                if (c == '$') {
                    const char *val; int braced;
                    const char *np;
                    if (argc == 0 && tn == 0) goto fail;
                    np = uk_svc_parse_var(
                        p, envp, env_n, &val, &braced);
                    if (!np) goto fail;
                    p = np;
                    if (!val) { c = '$'; goto emit; }
                    while (*val) {
                        if (tn + 1 >= sizeof(tok)) goto fail;
                        tok[tn++] = *val++;
                    }
                    continue;
                }
            } else {
                if (c == '\'' || c == '"') {
                    quote = c; p++; continue;
                }
                if (c == '\\' && p[1]) { c = p[1]; p += 2;
                    goto emit; }
                if (c == '$') {
                    const char *val; int braced;
                    const char *np;
                    if (argc == 0 && tn == 0) goto fail;
                    np = uk_svc_parse_var(p, envp, env_n,
                                          &val, &braced);
                    if (!np) goto fail;
                    p = np;
                    if (!val) { c = '$'; goto emit; }
                    while (*val) {
                        if (tn + 1 >= sizeof(tok)) goto fail;
                        tok[tn++] = *val++;
                    }
                    continue;
                }
                if (strchr(";|><&`()*?~\n", c)) goto fail;
            }
            p++;
        emit:
            if (tn + 1 >= sizeof(tok)) goto fail;
            tok[tn++] = c;
        }
        if (quote) goto fail;
        tok[tn] = 0;
        argv[argc++] = xstrdup(tok);
    }
    if (!argc || argv[0][0] != '/') goto fail;
    argv[argc] = NULL;
    return argv;
fail:
    { int i; for (i = 0; i < argc; i++) free(argv[i]); }
    free(argv);
    return NULL;
}
static void uk_svc_env_apply(uk_kernel *k, uk_svc *s,
                             char **envp, int *ei, int cap);
static void *uk_svc_thread(void *op) {
    uk_svc_arg *a = (uk_svc_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = a->pid;
    for (;;) {
        char **argv;
        char **envp = (char **)xmalloc(sizeof(char *) * 96); /* init-boot phase44 Environment 扩容 */
        int32_t rc; int ec; int ei = 0; int zstatus = 0;
        const char *exec_path;
        /* phase28 环境注入 (同 systemd 服务进程面): 默认环境 +
         * NOTIFY_SOCKET 恒注入 (sd_notify 库调用据此寻址);
         * WatchdogSec 设时注入 WATCHDOG_USEC + WATCHDOG_PID
         * (主进程 pid, helper 亦同)。phase29 另注入
         * INVOCATION_ID (主进程启动时生成, helper 同代同值)。
         * envp 所有权归 uk_execve_argv 释放。 */
        envp[ei++] = xstrdup("PATH=/bin:/usr/bin:/sbin:/usr/sbin");
        { char buf[192];
          /* phase23: HOME/USER/LOGNAME/SHELL 与 User= 解析
           * 同源 (passwd home/shell), 未设 User 维持 root 面 */
          snprintf(buf, sizeof(buf), "HOME=%s",
                   s->svc_home[0] ? s->svc_home : "/root");
          envp[ei++] = xstrdup(buf);
          envp[ei++] = xstrdup("TERM=xterm-256color"); /* DIRECT-EXEC-INIT2 同终端 */
          envp[ei++] = xstrdup("LANG=C.UTF-8");
          snprintf(buf, sizeof(buf), "USER=%s",
                   s->svc_user_name[0] ? s->svc_user_name
                   : s->user[0] ? s->user : "root");
          envp[ei++] = xstrdup(buf);
          snprintf(buf, sizeof(buf), "LOGNAME=%s",
                   s->svc_user_name[0] ? s->svc_user_name
                   : s->user[0] ? s->user : "root");
          envp[ei++] = xstrdup(buf);
          snprintf(buf, sizeof(buf), "SHELL=%s",
                   s->svc_shell[0] ? s->svc_shell : "/bin/uksh");
          envp[ei++] = xstrdup(buf); }
        envp[ei++] = xstrdup("NOTIFY_SOCKET=/run/systemd/notify");
        /* init-boot phase37: Accept=yes inet 实例对端
         * REMOTE_ADDR/REMOTE_PORT (systemd.socket(5))。 */
        if (a->kind == 0 && s->accept_remote_addr[0]) {
            char buf[96];
            snprintf(buf, sizeof(buf), "REMOTE_ADDR=%s",
                     s->accept_remote_addr);
            envp[ei++] = xstrdup(buf);
            if (s->accept_remote_port >= 0) {
                snprintf(buf, sizeof(buf), "REMOTE_PORT=%d",
                         s->accept_remote_port);
                envp[ei++] = xstrdup(buf);
            }
        }
        if (s->invocation_id[0]) {
            char buf[64];
            snprintf(buf, sizeof(buf), "INVOCATION_ID=%s",
                     s->invocation_id);
            envp[ei++] = xstrdup(buf);
        }
        if (s->watchdog_ms > 0) {
            char buf[64];
            snprintf(buf, sizeof(buf), "WATCHDOG_USEC=%lld",
                     (long long)s->watchdog_ms * 1000LL);
            envp[ei++] = xstrdup(buf);
            snprintf(buf, sizeof(buf), "WATCHDOG_PID=%u",
                     s->main_pid ? s->main_pid : a->pid);
            envp[ei++] = xstrdup(buf);
        }
        if (a->kind == 0 && a->listen_n + a->fdstore_n > 0) {
            /* phase34/19 LISTEN_* (同 sd_listen_fds 面):
             * socket 监听 fd 在前, FDSTORE 存 fd 随后,
             * FDNAMES 冒号分隔与 fd 3.. 顺序对应; 计数/名
             * 用 spawn 快照与实际安装一致 */
            char buf[8192]; int fi, total; size_t off; /* init-boot phase36: 64+8 名不截断 */
            total = a->listen_n + a->fdstore_n;
            snprintf(buf, sizeof(buf), "LISTEN_FDS=%d", total);
            envp[ei++] = xstrdup(buf);
            snprintf(buf, sizeof(buf), "LISTEN_PID=%u", a->pid);
            envp[ei++] = xstrdup(buf);
            off = (size_t)snprintf(buf, sizeof(buf),
                                   "LISTEN_FDNAMES=");
            for (fi = 0; fi < total && off < sizeof(buf); fi++) {
                int w = snprintf(buf + off, sizeof(buf) - off,
                                 "%s%s", fi ? ":" : "",
                                 fi < a->listen_n
                                     ? a->listen_names[fi]
                                     : a->fdstore_names[
                                           fi - a->listen_n]);
                if (w < 0) break;
                off += (size_t)w;
            }
            envp[ei++] = xstrdup(buf);
        }
        /* init-boot phase44: EnvironmentFile/Environment=
         * 注入 (同名替换默认面, systemd 自设面受保护) */
        uk_svc_env_apply(k, s, envp, &ei, 95);
        envp[ei] = NULL;
        /* init-boot phase45: envp 建毕再分词展开 $VAR */
        argv = uk_svc_direct_argv(a->cmd, envp, ei);
        if (!argv) {
            argv = (char **)xmalloc(sizeof(char *) * 4);
            argv[0] = xstrdup("/bin/sh");
            argv[1] = xstrdup("-c");
            argv[2] = xstrdup(a->cmd); argv[3] = NULL;
        }
        exec_path = argv[0];
        uk_kern_acquire();
        uk_mm_switch(k, a->pid); /* MM-UAF-fix: exec 前切自身 mm */
        uk_proc_switch(k, a->pid);
        rc = uk_execve_argv(k, exec_path, argv, envp);
        /* Init phase80: execve 返回 rc!=0 = 未运行 (缺失/
         * 无 x 位/格式错), rc==0 = 已运行至退出 (含
         * exit 127); Type=exec start 等待面消费 */
        if (a->kind == 0) s->exec_wait_state = rc ? 2 : 1;
        ec = uk_tls_exec_done ? uk_tls_exec_exit : (rc ? 127 : 0);
        /* CVE phase24: 服务程序故障 zombie 信号编码, 合法
         * exit(139) 退出码形 (ec 分类面 sig_death 不变)。 */
        zstatus = uk_tls_exec_done && uk_tls_exec_fault_sig
                      ? uk_sig_core_status(
                            k, uk_proc_find(k, a->pid),
                            uk_tls_exec_fault_sig)
                      : (ec & 0xff) << 8; /* CVE phase25 */
        uk_tls_exec_done = 0;
        uk_tls_exec_fault_sig = 0;
        if (a->kind == 0 && s->main_pid == a->pid)
            s->exit_status = ec;
        uk_init_logf("service %s pid=%u exited status=%d",
                     s->name, a->pid, ec);
        { char line[192], path[160];
          snprintf(line, sizeof(line),
                   "init: %s exited status=%d\n", s->name, ec);
          snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
          uk_init_memfs_write(k, path, line); }
        if (a->kind == 1) { /* ExecStartPre/ExecStop helper */
            s->helper_exit = ec; s->helper_done = 1;
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3) pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        if (s->main_pid != a->pid) {
            /* phase33 MAINPID 已换主: 旧主 (forking 父进程)
             * 退出不转状态/不重启, 服务随新主; 只清本槽 */
            uk_init_logf("service %s former main pid=%u exited "
                         "status=%d, main now pid=%u",
                         s->name, a->pid, ec, s->main_pid);
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3)
                            pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        if (!strcmp(s->type, "forking") && !s->forking_done &&
            a->pid == s->fork_parent && !s->stopping) {
            /* phase36: 父进程退出是 forking 正常形态, 不转
             * inactive: 成功则读 PIDFile/猜主换 daemon 为
             * 主 (mainmon 接管状态), 失败/换主失败转
             * failed 并清理候选 daemon。Restart 口径随
             * daemon 退出 (mainmon), 父失败不走重启回环
             * (登记: systemd 父失败同样 start job 失败)。 */
            int psuccess = !s->watchdog_fired &&
                           uk_svc_exit_success(s, ec);
            if (psuccess && uk_svc_forking_adopt(k, s, a->pid)) {
                uk_proc *pr = uk_proc_find(k, a->pid);
                if (pr && pr->state != 3)
                    uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
                if (pr) { pr->host_thr_done = 1;
                          if (pr->adopted && pr->state == 3)
                              pr->used = 0; }
                if (k->mm_owner == a->pid) uk_mm_switch(k, 1000);
                uk_kern_broadcast(); uk_kern_release(); break;
            }
            uk_init_logf("service %s forking parent pid=%u "
                         "exited status=%d: %s", s->name,
                         a->pid, ec, psuccess
                             ? "daemon adoption failed"
                             : "parent failed");
            uk_svc_fork_kill_cands(k, s, "forking-start-failed");
            s->state = 2; s->main_pid = 0; s->stopping = 0;
            snprintf(s->result, sizeof(s->result), "%s",
                     psuccess ? "pid-file" : "exit-code");
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-exit");
            uk_svc_fire_onfailure(k, s);
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3)
                            pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        { int sig_death = (ec >= 129 && ec <= 160) ? ec - 128 : 0;
          int success = !s->watchdog_fired &&
                        uk_svc_exit_success(s, ec);
          if (ec != 0 && success)
              uk_init_logf("service %s exit %d treated as success "
                           "(%s)", s->name, ec,
                           s->start_ignore ? "ExecStart '-' prefix"
                                           : "SuccessExitStatus");
          if (!s->result[0])
              snprintf(s->result, sizeof(s->result), "%s",
                       success ? "success" :
                       sig_death ? "signal" : "exit-code");
          /* phase39: 主进程退出后剩余清理 (重启前清旧代子
           * 进程; stop 主动停走 stop 组面不重复;
           * RemainAfterExit 成功单元仍 active 不清理) */
          if (!s->stopping && s->remain && success) {
              uk_proc *mp = uk_proc_find(k, a->pid);
              s->remain_main_pid = a->pid;
              s->remain_pgid = (mp && mp->pgid > 1)
                                   ? mp->pgid : a->pid;
          }
          if (!s->stopping && !(s->remain && success)) {
              uk_proc *mp = uk_proc_find(k, a->pid);
              uk_svc_cleanup_remaining(
                  k, s, a->pid,
                  (mp && mp->pgid > 1) ? mp->pgid : a->pid,
                  0, "main-exit");
          }
          /* phase27 Restart 分类: on-watchdog 仅看门狗触发;
           * on-abnormal 信号死/看门狗; on-abort 非干净信号死
           * (干净=HUP/INT/TERM/PIPE 同 systemd); 信号死按
           * shell 128+sig 口径 (exit(139) 与 SIGSEGV 不可分,
           * 登记)。 */
          if (!s->stopping && s->restarts < 5 &&
              (!strcmp(s->restart, "always") ||
               (!strcmp(s->restart, "on-failure") && !success) ||
               (!strcmp(s->restart, "on-success") && success) ||
               (!strcmp(s->restart, "on-watchdog") &&
                s->watchdog_fired) ||
               (!strcmp(s->restart, "on-abnormal") &&
                (s->watchdog_fired || sig_death)) ||
               (!strcmp(s->restart, "on-abort") && sig_death &&
                sig_death != 1 && sig_death != 2 &&
                sig_death != 15 && sig_death != 13))) {
              int waited = 0, delay_ms;
              s->restarts++;
              delay_ms = uk_svc_restart_delay_ms(s);
              uk_init_logf("service %s restart %d (%s) after %dms",
                           s->name, s->restarts, s->restart,
                           delay_ms);
              uk_kern_release();
              /* RestartSec 延迟 (含退避): 切片等, stop 可取消 */
              while (waited < delay_ms && !s->stopping) {
                  struct timespec sl = {0, 10000000L};
                  nanosleep(&sl, NULL); waited += 10;
              }
              uk_kern_acquire();
              /* 清理旧进程槽: 同槽二次 execve 实测损坏 guest
               * 镜像 (phase24), 重启必须换新槽走完整 start
               * (ExecCondition/Pre/Post 随每次启动重跑) */
              { uk_proc *pr = uk_proc_find(k, a->pid);
                if (pr && pr->state != 3)
                    uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
                if (pr) { pr->host_thr_done = 1;
                          if (pr->adopted && pr->state == 3)
                              pr->used = 0; }
                if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
              if (s->stopping) {
                  s->state = 0; s->main_pid = 0; s->stopping = 0;
                  uk_init_logf("service %s restart cancelled "
                               "by stop", s->name);
              } else {
                  s->state = 0; s->main_pid = 0;
                  if (s->fdstore_preserve == 2)
                      uk_svc_fdstore_clear(k, s,
                                           "preserve-no-restart");
                  uk_tls_pid = 1000;
                  uk_proc_switch(k, 1000);
                  if (uk_svc_start(k, s) != 0)
                      uk_init_logf("service %s restart start "
                                   "failed", s->name);
              }
              uk_kern_broadcast(); uk_kern_release();
              break;
          }
          if (strcmp(s->restart, "no") &&
              strcmp(s->restart, "always") &&
              strcmp(s->restart, "on-failure") &&
              strcmp(s->restart, "on-success") &&
              strcmp(s->restart, "on-watchdog") &&
              strcmp(s->restart, "on-abnormal") &&
              strcmp(s->restart, "on-abort") && !s->stopping)
              uk_init_logf("service %s Restart=%s unsupported, "
                           "treated as no", s->name, s->restart);
          { int was_stopping = s->stopping;
            s->state = success ? (s->remain ? 1 : 0) : 2;
            if (was_stopping) s->state = 0;
            s->main_pid = 0; s->stopping = 0;
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-exit");
            if (s->state == 2) uk_svc_fire_onfailure(k, s);
            /* OnSuccess: 主进程成功退出 (含 '-' 忽略/
             * SuccessExitStatus/oneshot RemainAfterExit) 且非
             * stop 主动停; Restart 重试中不触发 (上面已回环) */
            else if (success && !was_stopping)
                uk_svc_fire_onsuccess(k, s); } }
        { uk_proc *pr = uk_proc_find(k, a->pid);
          if (pr && pr->state != 3)
              uk_proc_exit(k, pr, zstatus); /* CVE phase24 */
          if (pr) { pr->host_thr_done = 1;
                    if (pr->adopted && pr->state == 3) pr->used = 0; }
          if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
        uk_kern_broadcast();
        uk_kern_release();
        break;
    }
    free(a);
    return NULL;
}
/* phase29 INVOCATION_ID: 每次主进程启动生成新 128bit
 * 小写 hex (同 systemd sd_id128 口径); 熵源 /dev/urandom,
 * 失败退化 clock/pid/计数 xorshift (登记, 不假装强熵)。 */
static void uk_svc_new_invocation(uk_svc *s, uint32_t pid) {
    static unsigned counter;
    uint8_t b[16]; int i, got = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { got = fread(b, 1, 16, f) == 16; fclose(f); }
    if (!got) {
        uint64_t x = (uint64_t)uk_svc_now_ms() * 2654435761u ^
                     ((uint64_t)pid << 32) ^ (++counter * 40503u);
        for (i = 0; i < 16; i++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b[i] = (uint8_t)x;
        }
    } else counter++;
    /* 混入计数防同熵重复 (urandom 正常时不损随机性口径) */
    b[15] ^= (uint8_t)counter; b[14] ^= (uint8_t)(counter >> 8);
    for (i = 0; i < 16; i++)
        snprintf(s->invocation_id + i * 2, 3, "%02x", b[i]);
    s->invocation_id[32] = 0;
}
static int uk_svc_workdir(uk_kernel *k, uk_svc *s,
                          char *buf, size_t cap); /* phase43 */
static int uk_svc_spawn(uk_kernel *k, uk_svc *s, const char *cmd,
                        int kind) {
    uk_proc *ch = NULL, *main_p = &k->procs[0];
    uk_svc_arg *a; pthread_t thr; int i; int32_t logfi;
    char logpath[160];
    /* phase19 LISTEN 快照 (kind=0 主进程): socket 监听 fd
     * + FDSTORE 名, 安装与环境同源 */
    uk_fd listen_fds[UK_LISTEN_MAX];
    char listen_names[UK_LISTEN_MAX][64];
    int listen_n = 0, fdstore_n = 0, installed = 0;
    if (!cmd[0]) return -1;
    /* MM-UAF-fix: 快照源必须是当前进程自己的 mm。onexit/
     * mainmon/restart 线程只 proc_switch 时 k 可能仍指已退
     * fork 子缓冲, 下方 lift/sparse-copy/apply 即 UAF。 */
    { uk_proc *cur = uk_proc_find(k, k->cur_pid);
      if (!cur || k->mm_owner != cur->pid || !uk_mm_belongs(k, cur))
          uk_mm_switch(k, cur ? cur->pid : 1000); }
    for (i = 0; i < UK_NPROC; i++)
        if (!k->procs[i].used) { ch = &k->procs[i]; break; }
    if (!ch) return -1;
    snprintf(logpath, sizeof(logpath), "/var/log/%s.log", s->name);
    logfi = uk_init_memfs_file(k, logpath, 0);
    { uk_proc saved = *main_p; *ch = saved; }
    ch->used = 1; ch->state = 1; ch->pid = uk_pid_alloc(k);
    if (!ch->pid) { ch->used = 0; return -1; } /* phase7 pid_max */
    /* boot-chain e2e phase18: 服务挂 PID1 表项 (未分离回 1) */
    ch->ppid = uk_bc18_adopt_ppid(k, 1);
    ch->pgid = ch->pid; ch->sid = ch->pid; ch->ctty = -1;
    ch->setsid_done = 1; /* DIRECT-EXEC-INIT57: 天生首领无幂等面 */
    ch->adopted = 1; ch->pending = 0; ch->frame_depth = 0;
    /* phase42: cgroup 成员盖章 (覆盖整表复制的 shell 标记;
     * 主/helper 同代同标记, 后代 fork 继承, setsid 不清) */
    ch->svc_cg = ((uint32_t)(s - uk_svcs) + 1) << 24 |
                 (s->cg_gen & 0xffffff);
    /* phase23: 服务凭据盖章 (覆盖整表复制的 shell root 面):
     * real/effective/saved/fs 四元组同值, 补充组整表替换,
     * caps 清存储回 euid 派生 (非 root 空集, 不冒充 root
     * caps); 主/helper 同口径 (systemd Exec* 全面)。 */
    if (s->svc_uid >= 0) {
        int gi;
        ch->uid = ch->euid = ch->suid = ch->fsuid =
            (uint32_t)s->svc_uid;
        ch->fsuid_set = 1;
        ch->gid = ch->egid = ch->sgid = ch->fsgid =
            (uint32_t)s->svc_gid;
        ch->fsgid_set = 1;
        ch->ngroups = (uint32_t)s->supp_n;
        for (gi = 0; gi < s->supp_n && gi < 32; gi++)
            ch->groups[gi] = (uint32_t)s->supp_gids[gi];
        ch->cap_init = 0;
        memset(ch->cap_eff, 0, sizeof(ch->cap_eff));
        memset(ch->cap_perm, 0, sizeof(ch->cap_perm));
        memset(ch->cap_inh, 0, sizeof(ch->cap_inh));
        memset(ch->cap_amb, 0, sizeof(ch->cap_amb));
    }
    memset(ch->frames, 0, sizeof(ch->frames));
    memset(ch->handler, 0, sizeof(ch->handler));
    ch->stop_reported = 0; ch->cont_reported = 1; ch->execed = 0;
    ch->host_thr_valid = 1; ch->host_thr_done = 0;
    ch->clear_tid_addr = 0;
    /* 独立 mm 快照 (同 fork 子进程载体): exec core 换新 mem 与
     * mm_switch 保存/载入对称, 不与 shell 共享 maps/pg/mem */
    { uint8_t *cmem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG,
          PROT_READ | PROT_WRITE | PROT_EXEC,
          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (cmem == MAP_FAILED) { ch->used = 0; return -1; }
      /* 依赖/helper 等待后调用方 mem 受限页 host prot 已恢复
       * (PROT_NONE), sparse copy 直读 segfault (实测): 拷贝前
       * lift 受限段, 拷贝后 apply 恢复。 */
      uk_mem_lift(k);
      uk_mm_sparse_copy_ranged(cmem, k->mem, k->maps, k->memused,
                               k->heap_base, k->brk_cur);
      uk_mem_apply_prot(k);
      ch->mem = cmem; ch->mm_mem = cmem; }
    ch->mm_maps = (uk_mmap_region *)calloc(UK_NMAP_MAX, sizeof(uk_mmap_region)) /* java phase2 */;
    memcpy(ch->mm_maps, k->maps, UK_MAPS_BYTES /* java phase2 */);
    uk_maps_sync_base_ref_all(ch->mm_maps, 1); /* CVE phase65 */
    ch->mm_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    ch->mm_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    if (ch->mm_pg) memcpy(ch->mm_pg, k->pg_state, UK_NPG);
    if (ch->mm_pgprot) memcpy(ch->mm_pgprot, k->pg_prot, UK_NPG);
    ch->mm_heap = k->heap_base; ch->mm_brk = k->brk_cur;
    ch->mm_used = k->memused; ch->mm_dirty = 1;
    ch->mm_lifted = 0; ch->mm_applied = 0; ch->mm_lift_perm = 0;
    { int gi; for (gi = 0; gi < UK_NGTHR; gi++)
        if (!k->gthr[gi].used || !k->gthr[gi].alive) {
            k->gthr[gi].used = 1; k->gthr[gi].alive = 1;
            k->gthr[gi].tid = ch->pid; k->gthr[gi].pid = ch->pid;
            k->gthr[gi].clear_addr = 0;
            k->gthr[gi].robust_head = 0; k->gthr[gi].robust_off = 0;
            k->gthr[gi].comm[0] = 0; /* rootfs-boot phase18 槽复用 */
            break;
        } }
    snprintf(ch->comm, sizeof(ch->comm), "%.15s", s->name);
    /* init-boot phase43: 子进程 cwd = WorkingDirectory
     * 解析值 (start 已校验; helper 面同口径, 坏值回 /) */
    if (uk_svc_workdir(k, s, ch->cwd, sizeof(ch->cwd)) != 0)
        snprintf(ch->cwd, sizeof(ch->cwd), "/");
    /* init-boot phase48: RootDirectory 切 root_prefix
     * (chroot 视图, 主/helper 同面, 后代 fork 继承);
     * 未设维持外层根 "/" 不继承 shell 可能的 chroot */
    snprintf(ch->root_prefix, sizeof(ch->root_prefix), "%s",
             s->root_dir[0] ? s->root_dir : "/");
    ch->cwd_fi = -1;
    ch->cwd_deleted = 0;
    for (i = 0; i < UK_NFD; i++) memset(&ch->fds[i], 0, sizeof(uk_fd));
    ch->fds[0].used = 1; ch->fds[0].kind = UK_FD_DEVNULL;
    ch->fds[0].ofd = -1; ch->fds[0].flags = 0;
    /* CVE phase88: 服务子进程 stdio 三通道创建盖唯一
     * gen (旧面 memset 后 gen=0, 持 gen 引用面与关后
     * 同号复用 gen=0 条目同值误认; LISTEN/fdstore
     * 拷贝面继承源 gen 同 OFD 身份维持)。只放行。 */
    ch->fds[0].gen = ++k->fd_gen_ctr;
    if (!ch->fds[0].gen) ch->fds[0].gen = ++k->fd_gen_ctr;
    for (i = 1; i <= 2; i++) {
        ch->fds[i].used = 1; ch->fds[i].ofd = -1;
        ch->fds[i].gen = ++k->fd_gen_ctr;
        if (!ch->fds[i].gen) ch->fds[i].gen = ++k->fd_gen_ctr;
        ch->fds[i].flags = 1u | 0x400u; /* O_WRONLY|O_APPEND */
        if (logfi >= 0) { ch->fds[i].kind = UK_FD_FILE;
                          ch->fds[i].file = (uint32_t)logfi; }
        else ch->fds[i].kind = UK_FD_DEVNULL;
    }
    if (kind == 0) {
        /* phase19/34: LISTEN fd 装入主进程 fd 3.. — active
         * .socket 监听 fd 在前 (另 +ref, socket 单元本体
         * 保留, 服务 accept 真消费 pending), FDSTORE 存
         * fd 随后 (store 本体保留跨 restart); 清 CLOEXEC
         * 保 exec 后可见 (同 systemd LISTEN_FDS 面)。 */
        int fi;
        /* Init phase95: AcceptFileDescriptors=no (缺省)
         * 已接受连接复制到实例 stdin/stdout/stderr 三
         * 通道 (各 +ref, 同 systemd.socket(5)), 不经
         * LISTEN_FDS 传递; 消费 accept_conn_obj 防
         * Restart 重装。yes 面维持下方快照 fd3。 */
        if (s->accept_conn_obj >= 0 && !s->accept_fds_inst) {
            int ao = s->accept_conn_obj, si;
            s->accept_conn_obj = -1;
            if (ao < UK_NSOCK && k->socks[ao].used &&
                k->socks[ao].connected) {
                for (si = 0; si <= 2; si++) {
                    uk_fd *dst = &ch->fds[si];
                    memset(dst, 0, sizeof(uk_fd));
                    dst->used = 1; dst->kind = UK_FD_SOCK;
                    dst->obj = ao; dst->ofd = -1;
                    dst->flags = 2u; /* O_RDWR */
                    dst->gen = ++k->fd_gen_ctr;
                    if (!dst->gen)
                        dst->gen = ++k->fd_gen_ctr;
                    dst->ctx = k->pol
                        ? uk_label_for_path(k->pol,
                                            "/dev/socket")
                        : k->curctx;
                    uk_fd_obj_ref(k, dst, 1);
                    dst->ofd = uk_ofd_new_host(k);
                }
                uk_init_logf("service %s accept connection "
                             "on stdio (AcceptFile"
                             "Descriptors=no)", s->name);
            }
        }
        { int listen_total = 0; /* init-boot phase36 */
          listen_n = uk_svc_listen_snapshot(k, s, listen_fds,
                                            listen_names,
                                            UK_LISTEN_MAX,
                                            &listen_total);
          if (listen_total > listen_n)
              uk_init_logf("service %s listen fd overflow "
                           "eligible=%d passing=%d cap=%d",
                           s->name, listen_total, listen_n,
                           UK_LISTEN_MAX); }
        fdstore_n = s->fdstore_n;
        for (fi = 0; fi < listen_n + fdstore_n; fi++) {
            uk_fd *dst = &ch->fds[3 + fi];
            *dst = fi < listen_n ? listen_fds[fi]
                                 : s->fdstore[fi - listen_n];
            uk_fd_link_times_clear(dst); /* rwd phase21 */
            dst->flags &= ~0x80000u;
            uk_fd_obj_ref(k, dst, 1);
            if (dst->ofd >= 0)
                k->ofds[dst->ofd].ref++;
            else
                dst->ofd = uk_ofd_new_host(k);
            installed++;
        }
        if (listen_n > 0)
            uk_init_logf("service %s socket listen passed "
                         "%d fd(s) to main pid=%u at fd 3..",
                         s->name, listen_n, ch->pid);
        if (fdstore_n > 0)
            uk_init_logf("service %s fdstore passed %d fd(s) "
                         "to main pid=%u at fd %d..",
                         s->name, fdstore_n, ch->pid,
                         3 + listen_n);
    }
    /* Init phase96: StandardInput/Output/Error= 显式面
     * 逐通道覆盖缺省 (stdin /dev/null、out/err 日志)
     * 与 phase95 Accept=no 连接面; 未设/socket 通道
     * 维持既有面 (socket=保留连接, AFD=yes 时连接在
     * fd3 通道维持缺省登记)。被替换的连接 fd 放引用
     * 不漏。helper 同口径 (无连接面 socket 维持缺省)。
     * inherit: Error 同 stdout 当前面, Input/Output
     * 维持缺省登记。file: 输出截断同 truncate:,
     * append: 追加; 输入 file: 不存在响亮日志维持
     * /dev/null 不造空文件冒充。 */
    { int si96;
      const char *spec96[3] = { s->std_in, s->std_out,
                                s->std_err };
      for (si96 = 0; si96 < 3; si96++) {
        const char *v = spec96[si96];
        uk_fd *dst = &ch->fds[si96];
        int32_t fi96 = -1; uint32_t fl96 = 0;
        int kind96 = -1;
        if (!v[0] || !strcmp(v, "socket")) continue;
        if (!strcmp(v, "inherit")) {
            if (si96 != 2) continue;
            if (dst->kind == UK_FD_SOCK) {
                uk_fd_obj_ref(k, dst, -1);
                uk_ofd_unref(k, dst->ofd);
            }
            *dst = ch->fds[1];
            dst->gen = ++k->fd_gen_ctr;
            if (!dst->gen) dst->gen = ++k->fd_gen_ctr;
            if (dst->kind == UK_FD_SOCK) {
                uk_fd_obj_ref(k, dst, 1);
                dst->ofd = uk_ofd_new_host(k);
            }
            continue;
        }
        if (!strcmp(v, "null")) {
            kind96 = UK_FD_DEVNULL;
            fl96 = si96 ? 1u : 0;
        } else if (!strcmp(v, "journal")) {
            kind96 = logfi >= 0 ? UK_FD_FILE : UK_FD_DEVNULL;
            fi96 = logfi; fl96 = 1u | 0x400u;
        } else {
            const char *path = strchr(v, ':') + 1;
            int append96 = !strncmp(v, "append:", 7);
            if (si96 == 0) {
                char mp96[192];
                uk_memfs_path(k, path, mp96, sizeof(mp96));
                fi96 = uk_file_find(k, mp96);
                if (fi96 < 0) {
                    uk_init_logf("service %s StandardInput "
                                 "file %s absent, keeping "
                                 "/dev/null", s->name, path);
                    continue;
                }
                fl96 = 0;
            } else {
                fi96 = uk_init_memfs_file(k, path,
                                          !append96);
                if (fi96 < 0) {
                    uk_init_logf("service %s Standard%s "
                                 "file %s unavailable, "
                                 "keeping default", s->name,
                                 si96 == 1 ? "Output"
                                           : "Error", path);
                    continue;
                }
                fl96 = 1u | (append96 ? 0x400u : 0);
            }
            kind96 = UK_FD_FILE;
        }
        if (dst->kind == UK_FD_SOCK) {
            uk_fd_obj_ref(k, dst, -1);
            uk_ofd_unref(k, dst->ofd);
        }
        memset(dst, 0, sizeof(uk_fd));
        dst->used = 1; dst->kind = kind96; dst->ofd = -1;
        dst->flags = fl96;
        dst->gen = ++k->fd_gen_ctr;
        if (!dst->gen) dst->gen = ++k->fd_gen_ctr;
        if (fi96 >= 0) dst->file = (uint32_t)fi96;
      }
    }
    if (kind == 0) {
        s->state = 1; s->main_pid = ch->pid; s->stopping = 0;
        s->exit_status = 0;
        s->main_exited = 0; s->main_exit_ec = 0;
        s->main_exit_pid = 0;
        s->forking_done = 0; s->fork_cand_n = 0;
        s->fork_parent = !strcmp(s->type, "forking")
                             ? ch->pid : 0;
        s->notify_ready = 0; s->watchdog_fired = 0;
        s->exec_wait_state = 0; /* Init phase80 新代清结局 */
        /* notify_status 在 uk_svc_start 入口清 (phase30:
         * ExecStartPre helper 的 STATUS= 不被主 spawn 抹掉) */
        s->result[0] = 0;
        s->extend_until_ms = 0;
        /* invocation_id 在 uk_svc_start 入口生成 (phase31:
         * ExecStartPre helper 与 journal 行同代同值) */
        s->last_watchdog_ms = uk_svc_now_ms();
    } else {
        s->helper_pid = ch->pid; s->helper_done = 0; s->helper_exit = 0;
    }
    uk_init_logf("service %s %s pid=%u exec=%s", s->name,
                 kind ? "helper" : "started", ch->pid, cmd);
    { char line[320];
      snprintf(line, sizeof(line), "init: %s %s pid=%u\n",
               kind ? "helper" : "started", s->name, ch->pid);
      uk_init_memfs_write(k, logpath, line); }
    a = (uk_svc_arg *)xmalloc(sizeof(*a));
    a->k = k; a->svc = (int)(s - uk_svcs); a->pid = ch->pid;
    a->kind = kind; snprintf(a->cmd, sizeof(a->cmd), "%s", cmd);
    a->listen_n = listen_n; a->fdstore_n = fdstore_n;
    for (i = 0; i < listen_n; i++)
        snprintf(a->listen_names[i], 64, "%s", listen_names[i]);
    for (i = 0; i < fdstore_n; i++)
        snprintf(a->fdstore_names[i], 64, "%s",
                 s->fdstore_name[i]);
    if (pthread_create(&thr, NULL, uk_svc_thread, a) != 0) {
        /* phase19: 已装 LISTEN fd 引用回滚不漏 */
        for (i = 0; i < installed; i++) {
            uk_fd_obj_ref(k, &ch->fds[3 + i], -1);
            uk_ofd_unref(k, ch->fds[3 + i].ofd);
            memset(&ch->fds[3 + i], 0, sizeof(uk_fd));
        }
        free(a);
        if (kind == 0) { s->state = 2; s->main_pid = 0; }
        else s->helper_done = 1, s->helper_exit = 127;
        ch->used = 0;
        return -1;
    }
    ch->host_thr = thr;
    pthread_detach(thr);
    if (kind == 0 && s->watchdog_ms > 0) {
        uk_wd_arg *wa = (uk_wd_arg *)xmalloc(sizeof(*wa));
        pthread_t wth;
        wa->k = k; wa->svc = (int)(s - uk_svcs); wa->pid = ch->pid;
        if (pthread_create(&wth, NULL, uk_svc_watchdog_thread,
                           wa) == 0)
            pthread_detach(wth);
        else {
            free(wa);
            uk_init_logf("service %s watchdog monitor spawn "
                         "failed", s->name);
        }
    }
    return 0;
}

/* helper 有界等待: 调用方持 kern 锁 (dispatcher 口径), 释放让
 * helper 线程跑, 超时不假成功返回 -1。 */
static void uk_svc_yield_ms(uk_kernel *k) {
    /* dispatcher 在 syscall 嵌套内持多层递归锁: 全释放 helper
     * 线程才能进内核, 醒后重获并切回本进程 mm/fd 上下文。 */
    int depth = uk_kern_drop_all();
    struct timespec sl = {0, 10000000L};
    nanosleep(&sl, NULL);
    if (depth > 0) uk_kern_resume_all(k, depth, uk_tls_pid);
    else { uk_kern_acquire(); uk_mm_switch(k, uk_tls_pid);
           uk_proc_switch(k, uk_tls_pid); uk_kern_release(); }
}
static int uk_svc_wait_helper(uk_kernel *k, uk_svc *s) {
    int w;
    for (w = 0; w < 1000 && !s->helper_done; w++) uk_svc_yield_ms(k);
    return s->helper_done ? s->helper_exit : -1;
}
static int uk_svc_start(uk_kernel *k, uk_svc *s);
static int uk_svc_stop2(uk_kernel *k, uk_svc *s, int run_execstop);
/* helper 真跑并有界等待, 返回退出码 (-1 spawn/超时). */
static int uk_svc_run_helper(uk_kernel *k, uk_svc *s, const char *cmd,
                             const char *what) {
    int rc;
    if (uk_svc_spawn(k, s, cmd, 1) != 0) {
        uk_init_logf("service %s %s spawn failed", s->name, what);
        return -1;
    }
    rc = uk_svc_wait_helper(k, s);
    uk_init_logf("service %s %s rc=%d", s->name, what, rc);
    return rc;
}
/* 多命令 helper 顺序真跑 (ExecStartPre/Post/Stop/StopPost/
 * ExecCondition 多行). mode: 0 失败即停 (Pre/Post); 1 条件
 * (退出 1..254 跳过非失败, >=255 失败, 同 systemd); 2 跑完
 * 余行 (Stop/StopPost: 单行失败不吞后续清理命令).
 * 返回 0 全过; 1 条件跳过; -1 有非 '-' 前缀失败. */
static int uk_svc_run_multi(uk_kernel *k, uk_svc *s, const char *list,
                            const char *what, int mode) {
    char buf[512], *save = NULL, *line; int failed = 0;
    snprintf(buf, sizeof(buf), "%s", list);
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char cmd[512]; int ignore, rc;
        snprintf(cmd, sizeof(cmd), "%s", line);
        ignore = uk_svc_strip_prefix(cmd);
        if (!cmd[0]) continue;
        rc = uk_svc_run_helper(k, s, cmd, what);
        if (rc == 0) continue;
        if (mode == 1) {
            if (rc >= 1 && rc <= 254) {
                uk_init_logf("service %s ExecCondition rc=%d: skipped",
                             s->name, rc);
                return 1;
            }
            return -1;
        }
        if (ignore) {
            uk_init_logf("service %s %s failure ignored", s->name, what);
            continue;
        }
        failed = 1;
        if (mode == 0) return -1;
    }
    return failed ? -1 : 0;
}
/* OnFailure 执行面 (phase22): 单元进入 failed 后拉起 OnFailure=
 * 单元. 触发点持 kern 锁 (dispatcher/服务线程), 故另起宿主线程
 * 等锁后 start, 不在退出线程内嵌套 start (mm 切换竞态面).
 * 每失败回合只触发一次 (onfailure_fired, start 时清). */
typedef struct { uk_kernel *k; char list[256]; char name[64];
                 char label[16]; } uk_onfail_arg;
static void *uk_svc_onexit_thread(void *op) {
    uk_onfail_arg *a = (uk_onfail_arg *)op;
    char buf[256], *save = NULL, *tok;
    uk_cur_kernel = a->k; uk_tls_pid = 1000;
    uk_kern_acquire();
    uk_proc_switch(a->k, 1000);
    snprintf(buf, sizeof(buf), "%s", a->list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        uk_svc *d = uk_svc_find(a->k, tok, 1);
        if (!uk_svc_known(d)) {
            uk_init_logf("service %s %s %s not found",
                         a->name, a->label, tok);
            continue;
        }
        uk_init_logf("service %s: %s starting %s",
                     a->name, a->label, d->name);
        if (uk_svc_start(a->k, d) != 0)
            uk_init_logf("service %s %s %s start failed",
                         a->name, a->label, d->name);
    }
    uk_kern_broadcast(); uk_kern_release();
    free(a);
    return NULL;
}
/* FailureAction=/SuccessAction= 只登记不执行: ukernel 是用户态
 * 执行环境, 无宿主 reboot/poweroff/kexec 权限面, 明说不假成功.
 * 未知值同样登记为 invalid 不执行. */
static void uk_svc_log_action(uk_svc *s, const char *what,
                              const char *action) {
    static const char *known[] = { "none", "reboot", "reboot-force",
        "reboot-immediate", "poweroff", "poweroff-force",
        "poweroff-immediate", "exit", "exit-force", "kexec",
        "kexec-force", "halt", "halt-force", "halt-immediate", NULL };
    int i;
    if (!action[0] || !strcmp(action, "none")) return;
    for (i = 0; known[i]; i++) if (!strcmp(action, known[i])) break;
    uk_init_logf("service %s %s=%s %s: registered only, not executed "
                 "(no host power action in ukernel)", s->name, what,
                 action, known[i] ? "known" : "invalid");
}
static void uk_svc_fire_onexit(uk_kernel *k, uk_svc *s,
                               const char *list, const char *label,
                               int *fired) {
    uk_onfail_arg *a; pthread_t thr;
    if (!list[0] || *fired) return;
    *fired = 1;
    a = (uk_onfail_arg *)xmalloc(sizeof(*a));
    a->k = k;
    snprintf(a->list, sizeof(a->list), "%s", list);
    snprintf(a->name, sizeof(a->name), "%s", s->name);
    snprintf(a->label, sizeof(a->label), "%s", label);
    if (pthread_create(&thr, NULL, uk_svc_onexit_thread, a) != 0) {
        uk_init_logf("service %s %s spawn failed", s->name, label);
        free(a);
        return;
    }
    pthread_detach(thr);
}
static void uk_svc_fire_onfailure(uk_kernel *k, uk_svc *s) {
    uk_svc_log_action(s, "FailureAction", s->failure_action);
    uk_svc_fire_onexit(k, s, s->on_failure, "OnFailure",
                       &s->onfailure_fired);
}
static void uk_svc_fire_onsuccess(uk_kernel *k, uk_svc *s) {
    uk_svc_log_action(s, "SuccessAction", s->success_action);
    uk_svc_fire_onexit(k, s, s->on_success, "OnSuccess",
                       &s->onsuccess_fired);
}
/* 有界等主进程退出 (main_pid 清零), 超时返回 -1 不假成功. */
static int uk_svc_wait_main_ms(uk_kernel *k, uk_svc *s, int ms) {
    int w, n = ms / 10;
    if (n < 1) n = 1;
    for (w = 0; w < n && s->main_pid; w++) uk_svc_yield_ms(k);
    return s->main_pid ? -1 : 0;
}
static int uk_svc_wait_main_exit(uk_kernel *k, uk_svc *s) {
    return uk_svc_wait_main_ms(k, s, 10000);
}
/* phase30 停止宽限等待: 截止取 max(now+ms, extend_until_ms),
 * 且等待中服务再发 EXTEND_TIMEOUT_USEC 动态顺延 (notify
 * dispatcher 在 yield 释放锁期间可进)。超时返回 -1。 */
static int uk_svc_wait_main_extend_ms(uk_kernel *k, uk_svc *s,
                                      int ms) {
    int64_t deadline = uk_svc_now_ms() + ms;
    while (s->main_pid) {
        int64_t now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms) break;
        uk_svc_yield_ms(k);
    }
    return s->main_pid ? -1 : 0;
}
static int uk_svc_list_has(const char *list, const char *name) {
    char buf[256], *save = NULL, *tok; size_t nl = strlen(name);
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        size_t tl = strlen(tok);
        if (tl > 8 && !strcmp(tok + tl - 8, ".service")) tl -= 8;
        if (tl == nl && !strncmp(tok, name, nl)) return 1;
    }
    return 0;
}
/* Conflicts 执行面: 启动前停掉冲突的 active 单元 (双向: 本单元
 * 声明或对方声明均生效, 同 systemd 事务语义), 含其 ExecStop/
 * ExecStopPost; 未知冲突名只登记不冒充. */
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why);
static void uk_svc_stop_conflicts(uk_kernel *k, uk_svc *s) {
    int i;
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *o = &uk_svcs[i];
        if (!o->used || o == s || o->state != 1) continue;
        if (!uk_svc_list_has(s->conflicts, o->name) &&
            !uk_svc_list_has(o->conflicts, s->name)) continue;
        uk_init_logf("service %s conflicts %s: stopping %s",
                     s->name, o->name, o->name);
        uk_svc_stop2(k, o, 1);
        if (o->fdstore_preserve != 1)
            uk_svc_fdstore_clear(k, o, "conflicts");
    }
}
/* boot-chain e2e phase16 (Wants/Requires 依赖拉起服务
 * 级别入账): phase15 autostart_level 只认自启候选集,
 * 自启服务依赖拉起的 WantedBy=rescue/emergency 服务
 * 真启动而 effective 仍 0; 服务 Wants=/Requires=
 * rescue/emergency.target 更被当未知依赖 (Requires 形
 * 拖垮父服务)。现 boot 自启窗内 (recording) 依赖拉起
 * 成功者定版 dep_level/source(wants/requires)/unit/
 * parent, 首个达到最大级者登记; 已 active 者不算依赖
 * 拉起, 启动失败不计, 传递依赖同账 (本函数递归)。
 * rescue/emergency target 为已知依赖节点同入账不冒充
 * 服务进程。账本全局供 uk_rootfs_boot.inc 四面同源,
 * 只登记不改收集/降级判定, 只放行, 写/读/删保留。 */
static int uk_bc16_dep_level;
static char uk_bc16_dep_source[16] = "none";
static char uk_bc16_dep_unit[80] = "none";
static char uk_bc16_dep_parent[80] = "none";
static int uk_bc16_recording;
static int uk_bc16_wantedby_rank(const char *list) {
    char buf[160], *save = NULL, *tok;
    int m = 0;
    snprintf(buf, sizeof(buf), "%s", list ? list : "");
    for (tok = strtok_r(buf, " \t,", &save); tok;
         tok = strtok_r(NULL, " \t,", &save)) {
        int rk = !strcmp(tok, "emergency.target") ? 2
               : !strcmp(tok, "rescue.target") ? 1 : 0;
        if (rk > m) m = rk;
    }
    return m;
}
static void uk_bc16_dep_record(uk_svc *parent, int required,
                               const char *unit, int rank) {
    if (!uk_bc16_recording || rank <= uk_bc16_dep_level)
        return;
    uk_bc16_dep_level = rank;
    snprintf(uk_bc16_dep_source, sizeof(uk_bc16_dep_source),
             "%s", required ? "requires" : "wants");
    snprintf(uk_bc16_dep_unit, sizeof(uk_bc16_dep_unit),
             "%s", unit);
    snprintf(uk_bc16_dep_parent, sizeof(uk_bc16_dep_parent),
             "%s%s", parent->name,
             uk_svc_kind(parent) == 0 ? ".service"
             : uk_svc_kind_suffix(uk_svc_kind(parent)));
}
/* Init phase82: Type=idle 依赖拉起延后面。phase81 只
 * 延后 systemctl start 事务顶层列序的 idle; idle 作
 * Wants/Requires 依赖时旧面在 start_deps 内递归先于
 * 父 unit 执行。systemd.service(5): idle 执行延迟到
 * 所有 active job dispatch 后; 父 unit 无 After=<idle>
 * 排序约束时入延后队列, 最外层 start 事务 (或
 * systemctl start 多 unit 事务 hold 期) 完成后按入队
 * 序 dispatch; 有 After 约束者不延后 (排序优先)。
 * 已 active 不入队; 同 unit 去重; 队列满回退立即
 * 启动不静默吞; flush 有界防依赖环无限拉起。延后
 * 失败只记日志 (父 job 已 dispatch, 不回滚冒充)。 */
typedef struct { uk_svc *d, *parent; int required, rank;
                 char unit[80]; } uk_idle82_ent;
static uk_idle82_ent uk_idle82_q[16];
static int uk_idle82_n, uk_idle82_depth, uk_idle82_hold;
static int uk_idle82_flushing;
static void uk_idle82_flush(uk_kernel *k);
static int uk_idle82_enqueue(uk_svc *parent, uk_svc *d,
                             int required) {
    int i;
    for (i = 0; i < uk_idle82_n; i++)
        if (uk_idle82_q[i].d == d) return 1; /* 去重 */
    if (uk_idle82_n >= 16) return 0; /* 满: 回退立即启动 */
    uk_idle82_q[uk_idle82_n].d = d;
    uk_idle82_q[uk_idle82_n].parent = parent;
    uk_idle82_q[uk_idle82_n].required = required;
    uk_idle82_q[uk_idle82_n].rank =
        uk_bc16_wantedby_rank(d->wanted_by);
    snprintf(uk_idle82_q[uk_idle82_n].unit,
             sizeof(uk_idle82_q[0].unit), "%s.service", d->name);
    uk_idle82_n++;
    uk_init_logf("service %s Type=idle dep of %s (%s): "
                 "deferred until other jobs dispatched",
                 d->name, parent->name,
                 required ? "Requires" : "Wants");
    return 1;
}
/* Init phase84: idle 传递排序链判定。phase82/83 只认
 * 直接父子 After=/Before= 一对; idle Before=中间
 * unit、中间 unit 排序先于父时整条链要求 idle 先于
 * 父 dispatch, 延后即违链。沿排序边 (X Before=Y
 * 或 Y After=X) 双向 BFS: 正向自 idle 展开
 * before 名单 + 已登记 unit 的 after 反查, 反向自
 * 父展开 after 名单 + 已登记 unit 的 before 反查
 * (中间 unit 未拉起未登记时靠名单加载, 仅 unit
 * 文件存在才加载不造空登记); 任一向达对端即传递
 * 先于父。visited 防环, 队列有界 UK_NSVC, 断链/
 * 环无达父路径返回 0 仍延后。 */
/* Init phase85: 传递链中间 timer/socket/target 环面。
 * phase84 名单加载只认 kind=0 (.service), 中间环为
 * .timer/.socket/.target 时链判定断裂。phase85 链
 * 判定改按全 unit 名 (含后缀) BFS: timer/socket
 * 中间环按 kind 加载其 Before=/After=, target 无
 * uk_svc 登记不造空服务、按 unit 文件 [Unit]
 * Before=/After= 解析, 已登记 unit 反查按全名
 * 精确匹配 (同基名不同 kind 不误认); 无后缀名按
 * systemd 缺省补 .service。断链/环仍返回 0。 */
static void uk_idle85_norm(const char *tok, char *out,
                           size_t cap) {
    static const char *sufs[] = { ".service", ".timer",
        ".socket", ".target", ".mount", ".automount",
        ".path", ".slice", ".scope", ".device", ".swap",
        NULL };
    size_t tl = strlen(tok); int i;
    for (i = 0; sufs[i]; i++) {
        size_t sl = strlen(sufs[i]);
        if (tl > sl && !strcmp(tok + tl - sl, sufs[i])) {
            snprintf(out, cap, "%s", tok); return;
        }
    }
    snprintf(out, cap, "%s.service", tok);
}
static void uk_idle85_full(uk_svc *s, char *out, size_t cap) {
    snprintf(out, cap, "%s.%s", s->name,
             uk_svc_kind_name(uk_svc_kind(s)));
}
static int uk_idle85_list_has(const char *list,
                              const char *full) {
    char buf[256], *save = NULL, *tok;
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        char norm[80];
        uk_idle85_norm(tok, norm, sizeof(norm));
        if (!strcmp(norm, full)) return 1;
    }
    return 0;
}
static uk_svc *uk_idle84_load(uk_kernel *k, const char *tok) {
    char base[64]; size_t tl = strlen(tok);
    int kind = 0; uk_svc *o;
    if (tl > 8 && !strcmp(tok + tl - 8, ".service")) tl -= 8;
    else if (tl > 6 && !strcmp(tok + tl - 6, ".timer")) {
        tl -= 6; kind = 1;
    } else if (tl > 7 && !strcmp(tok + tl - 7, ".socket")) {
        tl -= 7; kind = 2;
    }
    if (tl >= sizeof(base)) tl = sizeof(base) - 1;
    memcpy(base, tok, tl); base[tl] = 0;
    o = uk_svc_find_kind(k, base, 0, kind);
    if (o) return uk_svc_known(o) ? o : NULL;
    if (!uk_svc_unit_file_exists47(k, base, kind)) return NULL;
    o = uk_svc_find_kind(k, base, 1, kind);
    return uk_svc_known(o) ? o : NULL;
}
/* Init phase86: 中间环其余 kind (mount/automount/
 * path/slice/scope/device/swap) 与 target 同为无
 * uk_svc 登记 kind, 统一按 unit 文件解析 [Unit]
 * Before=/After=, 不造空登记。 */
static int uk_idle86_file_kind(const char *full) {
    static const char *sufs[] = { ".target", ".mount",
        ".automount", ".path", ".slice", ".scope",
        ".device", ".swap", NULL };
    size_t fl = strlen(full); int i;
    for (i = 0; sufs[i]; i++) {
        size_t sl = strlen(sufs[i]);
        if (fl > sl && !strcmp(full + fl - sl, sufs[i]))
            return 1;
    }
    return 0;
}
static void uk_idle85_lists(uk_kernel *k, const char *full,
                            char *before, char *after) {
    before[0] = after[0] = 0;
    if (uk_idle86_file_kind(full)) { /* phase86 */
        static const char *dirs[] = { "/etc/systemd/system",
            "/run/systemd/system", "/lib/systemd/system",
            "/usr/lib/systemd/system", NULL };
        char path[192], text[4096]; int d;
        for (d = 0; dirs[d]; d++) {
            char *p;
            snprintf(path, sizeof(path), "%s/%s", dirs[d], full);
            if (uk_init_read_guest(k, path, text,
                                   sizeof(text)) != 0)
                continue;
            for (p = text; *p; ) {
                char line[320], *q; size_t ln = 0;
                while (p[ln] && p[ln] != '\n' &&
                       ln < sizeof(line) - 1)
                    ln++;
                memcpy(line, p, ln); line[ln] = 0;
                p += ln + (p[ln] == '\n' ? 1 : 0);
                q = line;
                while (*q == ' ' || *q == '\t') q++;
                if (!strncmp(q, "Before=", 7))
                    uk_svc_append_list(before, 256, q + 7);
                else if (!strncmp(q, "After=", 6))
                    uk_svc_append_list(after, 256, q + 6);
            }
            break; /* 首个命中文件定版, 同 load_files 搜索序 */
        }
        return;
    }
    { uk_svc *o = uk_idle84_load(k, full);
      if (o) {
          snprintf(before, 256, "%s", o->before);
          snprintf(after, 256, "%s", o->after);
      } }
}
static int uk_idle84_chain(uk_kernel *k, uk_svc *d, uk_svc *s) {
    int dir;
    for (dir = 0; dir < 2; dir++) {
        char q[UK_NSVC][80], seen[UK_NSVC][80];
        char from[80], to[80];
        int qn = 0, sn = 0, qi;
        uk_idle85_full(dir ? s : d, from, sizeof(from));
        uk_idle85_full(dir ? d : s, to, sizeof(to));
        snprintf(q[qn++], 80, "%s", from);
        snprintf(seen[sn++], 80, "%s", from);
        for (qi = 0; qi < qn; qi++) {
            char before[256], after[256], buf[256];
            char *save = NULL, *tok; int i;
            uk_idle85_lists(k, q[qi], before, after);
            snprintf(buf, sizeof(buf), "%s",
                     dir ? after : before);
            for (tok = strtok_r(buf, " \t", &save); tok;
                 tok = strtok_r(NULL, " \t", &save)) {
                char norm[80];
                uk_idle85_norm(tok, norm, sizeof(norm));
                if (!strcmp(norm, to)) return 1;
                for (i = 0; i < sn; i++)
                    if (!strcmp(seen[i], norm)) break;
                if (i == sn && sn < UK_NSVC && qn < UK_NSVC) {
                    snprintf(seen[sn++], 80, "%s", norm);
                    snprintf(q[qn++], 80, "%s", norm);
                }
            }
            for (i = 0; i < UK_NSVC; i++) {
                uk_svc *o = &uk_svcs[i]; char full[80]; int j;
                if (!o->used || !uk_svc_known(o)) continue;
                if (!uk_idle85_list_has(dir ? o->before
                                            : o->after, q[qi]))
                    continue;
                uk_idle85_full(o, full, sizeof(full));
                if (!strcmp(full, to)) return 1;
                for (j = 0; j < sn; j++)
                    if (!strcmp(seen[j], full)) break;
                if (j == sn && sn < UK_NSVC && qn < UK_NSVC) {
                    snprintf(seen[sn++], 80, "%s", full);
                    snprintf(q[qn++], 80, "%s", full);
                }
            }
        }
    }
    return 0;
}
static int uk_svc_start_deps(uk_kernel *k, uk_svc *s, const char *list,
                             int required) {
    char buf[256], *save = NULL, *tok;
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        uk_svc *d;
        int was_active;
        /* phase16: rescue/emergency target 已知依赖节点 */
        if (!strcmp(tok, "rescue.target") ||
            !strcmp(tok, "emergency.target")) {
            uk_bc16_dep_record(s, required, tok,
                               tok[0] == 'e' ? 2 : 1);
            continue;
        }
        if (!strcmp(tok, "multi-user.target") ||
            !strcmp(tok, "network.target") ||
            !strcmp(tok, "basic.target") ||
            !strcmp(tok, "sysinit.target") ||
            !strcmp(tok, "local-fs.target") ||
            !strcmp(tok, "remote-fs.target"))
            continue; /* target 节点无进程, 登记不冒充服务 */
        { size_t tl = strlen(tok);
          int dk = (tl > 7 && !strcmp(tok + tl - 7, ".socket")) ? 2
                 : (tl > 6 && !strcmp(tok + tl - 6, ".timer")) ? 1
                 : 0;
          d = uk_svc_find_kind(k, tok, 1, dk); }
        if (!uk_svc_known(d)) {
            uk_init_logf("service %s dep %s not found (%s)", s->name,
                         tok, required ? "Requires" : "Wants");
            if (required) return -1;
            continue;
        }
        was_active = d->state == 1;
        /* Init phase82: 无 After 约束的 idle 依赖延后。
         * Init phase83: 同一排序约束由 idle 一侧以
         * Before=<父> 声明时亦不延后 (两 unit 同在
         * 事务内, 排序优先于 idle 延后); Before=
         * 无关 unit 不构成与父的排序仍延后, 父声明
         * Before=<idle> 方向与延后一致仍延后。
         * Init phase84: 传递排序链 (idle 经中间 unit
         * Before=/After= 链先于父) 同样不延后, 断链/
         * 环无达父路径仍延后。
         * Init phase85: 中间环扩 timer/socket/target。 */
        if (!was_active && !d->is_timer && !d->is_socket &&
            !strcmp(d->type, "idle") &&
            !uk_svc_list_has(s->after, d->name) &&
            !uk_svc_list_has(d->before, s->name) &&
            !uk_idle84_chain(k, d, s) &&
            uk_idle82_enqueue(s, d, required))
            continue;
        if (uk_svc_start(k, d) != 0) {
            uk_init_logf("service %s dep %s failed (%s)", s->name,
                         d->name, required ? "Requires" : "Wants");
            if (required) return -1;
            continue;
        }
        if (!strcmp(d->type, "oneshot") && d->main_pid) {
            int w;
            for (w = 0; w < 1000 && d->main_pid; w++)
                uk_svc_yield_ms(k);
            if (d->exit_status != 0 && required) return -1;
        }
        /* phase16: 依赖拉起成功入级别账 (已 active 不算,
         * oneshot 非零退出/failed 态不计) */
        if (!was_active && d->state != 2 &&
            (strcmp(d->type, "oneshot") != 0 ||
             d->exit_status == 0)) {
            char unit[80];
            snprintf(unit, sizeof(unit), "%s%s", d->name,
                     uk_svc_kind(d) == 0 ? ".service"
                     : uk_svc_kind_suffix(uk_svc_kind(d)));
            uk_bc16_dep_record(s, required, unit,
                               uk_bc16_wantedby_rank(
                                   d->wanted_by));
        }
    }
    return 0;
}
/* Init phase82: 延后 idle 队列 dispatch (入队序)。
 * flush 中新入队者 (idle 的 idle 依赖) 同轮续跑;
 * 有界 32 次防依赖环, 超界点名丢弃不静默。启动
 * 成功同 start_deps 口径入 dep 级别账。 */
static void uk_idle82_flush(uk_kernel *k) {
    int budget = 32;
    if (uk_idle82_flushing || uk_idle82_hold > 0) return;
    uk_idle82_flushing = 1;
    while (uk_idle82_n > 0 && budget-- > 0) {
        uk_idle82_ent e = uk_idle82_q[0];
        memmove(uk_idle82_q, uk_idle82_q + 1,
                sizeof(uk_idle82_q[0]) * (size_t)--uk_idle82_n);
        if (e.d->state == 1) continue; /* 已被他路拉起 */
        uk_init_logf("service %s Type=idle: dispatching "
                     "deferred dep of %s", e.d->name,
                     e.parent->name);
        if (uk_svc_start(k, e.d) != 0)
            uk_init_logf("service %s dep %s failed (%s, "
                         "deferred idle)", e.parent->name,
                         e.d->name,
                         e.required ? "Requires" : "Wants");
        else if (e.d->state != 2)
            uk_bc16_dep_record(e.parent, e.required,
                               e.unit, e.rank);
    }
    if (uk_idle82_n > 0) {
        uk_init_logf("Type=idle deferred queue: %d entrie(s) "
                     "dropped (flush budget)", uk_idle82_n);
        uk_idle82_n = 0;
    }
    uk_idle82_flushing = 0;
}
/* phase34: 清 FD store 并释放存 fd 引用 (stop/shutdown/
 * FDSTOREREMOVE 共用单条释放口径)。 */
static void uk_svc_fdstore_release_one(uk_kernel *k, uk_fd *f) {
    uk_binder_discard97(k, f); /* CVE phase97 */
    /* CVE phase103: stop/shutdown/FDSTOREREMOVE 释放
     * 已 unlink/O_TMPFILE 隐藏条目存副本时同末关口径
     * 回收 (无其他持有者才回收, 含另一存副本); 此前
     * 只减对象引用, 隐藏条目永久泄漏占槽。 */
    uk_tmpfile_reclaim103(k, f);
    uk_fd_obj_ref(k, f, -1);
    uk_ofd_unref(k, f->ofd);
    memset(f, 0, sizeof(*f));
}
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why) {
    int i;
    if (!s->fdstore_n) return;
    for (i = 0; i < s->fdstore_n; i++)
        uk_svc_fdstore_release_one(k, &s->fdstore[i]);
    uk_init_logf("service %s fdstore cleared %d fd(s) (%s)",
                 s->name, s->fdstore_n, why);
    s->fdstore_n = 0;
}
/* phase23: 服务凭据启动期解析。数字直通, 名字查 guest
 * /etc/passwd|/etc/group (同 phase22 解析器); Group 未设
 * 且 User 已设时取 passwd 主组 (name 或 uid 匹配行第四
 * 字段, 无行回 root 组不冒充); home/shell 同行取供 env。
 * 未知 User/Group/SupplementaryGroups 响亮拒启不建进程
 * (systemd 口径), 每次 start 重解析 (passwd 可变)。 */
static int uk_sock_resolve_id(uk_kernel *k, const char *name,
                              int is_grp, int *out);
static void uk_passwd_lookup(uk_kernel *k, const char *user,
                             int uid, int *gid_out,
                             char *home, size_t home_cap,
                             char *shell, size_t shell_cap) {
    char buf[8192], *p;
    *gid_out = -1; home[0] = 0; shell[0] = 0;
    if (uk_init_read_guest(k, "/etc/passwd", buf,
                           sizeof(buf)) != 0)
        return;
    for (p = buf; *p; ) {
        char *eol = strchr(p, '\n'), *f[7]; int nf = 0;
        char *q = p;
        if (eol) *eol = 0;
        while (nf < 7) {
            f[nf++] = q;
            q = strchr(q, ':');
            if (!q) break;
            *q++ = 0;
        }
        if (nf >= 4 &&
            (!strcmp(f[0], user) ||
             (uid >= 0 && atoi(f[2]) == uid &&
              f[2][0] >= '0' && f[2][0] <= '9'))) {
            *gid_out = atoi(f[3]);
            if (nf >= 6 && f[5][0] == '/')
                snprintf(home, home_cap, "%s", f[5]);
            if (nf >= 7 && f[6][0] == '/')
                snprintf(shell, shell_cap, "%s", f[6]);
            return;
        }
        if (!eol) break;
        p = eol + 1;
    }
}
static int uk_svc_resolve_creds(uk_kernel *k, uk_svc *s) {
    int uid, gid, prim = -1;
    char home[128], shell[64];
    home[0] = 0; shell[0] = 0;
    if (s->dynamic_user) {
        /* phase24: DynamicUser= 分配 61184..65519 段
         * uid=gid; 有效名 User= 或服务名, 数字 User=
         * 无名可登记响亮拒; 同名服务复用已分配 id,
         * 异名哈希落点避碰线性探, 分配存 dyn_id
         * 重启稳定 (不写 guest passwd, 非 NSS 注册)。 */
        const char *nm = s->user[0] ? s->user : s->name;
        const char *q; int numeric = s->user[0] != 0;
        for (q = s->user; *q; q++)
            if (*q < '0' || *q > '9') numeric = 0;
        if (numeric) {
            uk_init_logf("service %s DynamicUser with "
                         "numeric User=%s: refusing",
                         s->name, s->user);
            s->svc_uid = -1; s->svc_gid = -1; return -1;
        }
        if (s->dyn_id < 0) {
            uint32_t h = 2166136261u; int i, cand;
            for (i = 0; i < UK_NSVC; i++) {
                uk_svc *o = &uk_svcs[i];
                const char *onm;
                if (o == s || !o->used || !o->dynamic_user ||
                    o->dyn_id < 0) continue;
                onm = o->user[0] ? o->user : o->name;
                if (!strcmp(onm, nm)) { s->dyn_id = o->dyn_id; break; }
            }
            if (s->dyn_id < 0) {
                for (q = nm; *q; q++) {
                    h ^= (uint8_t)*q; h *= 16777619u;
                }
                cand = 61184 + (int)(h % 4336u);
                for (;;) {
                    int clash = 0;
                    for (i = 0; i < UK_NSVC; i++) {
                        uk_svc *o = &uk_svcs[i];
                        if (o != s && o->used && o->dynamic_user &&
                            o->dyn_id == cand) clash = 1;
                    }
                    if (!clash) break;
                    cand = cand >= 65519 ? 61184 : cand + 1;
                }
                s->dyn_id = cand;
            }
        }
        uid = s->dyn_id;
        snprintf(s->svc_user_name, sizeof(s->svc_user_name),
                 "%s", nm);
        snprintf(home, sizeof(home), "/");
        snprintf(shell, sizeof(shell), "/usr/sbin/nologin");
    } else {
        if (uk_sock_resolve_id(k, s->user, 0, &uid) != 0) {
            uk_init_logf("service %s unknown User=%s: refusing",
                         s->name, s->user);
            s->svc_uid = -1; s->svc_gid = -1; return -1;
        }
        uk_passwd_lookup(k, s->user, uid, &prim,
                         home, sizeof(home), shell, sizeof(shell));
        snprintf(s->svc_user_name, sizeof(s->svc_user_name),
                 "%s", s->user[0] ? s->user : "root");
    }
    if (s->group[0]) {
        if (uk_sock_resolve_id(k, s->group, 1, &gid) != 0) {
            uk_init_logf("service %s unknown Group=%s: "
                         "refusing", s->name, s->group);
            s->svc_uid = -1; s->svc_gid = -1; return -1;
        }
    } else if (s->dynamic_user)
        gid = uid; /* phase24: 动态组同 id */
    else if (s->user[0] && prim >= 0)
        gid = prim; /* systemd: Group 未设取用户主组 */
    else
        gid = 0;
    s->supp_n = 0;
    if (s->supp_groups[0]) {
        char buf[256], *save = NULL, *tok;
        snprintf(buf, sizeof(buf), "%s", s->supp_groups);
        for (tok = strtok_r(buf, " \t", &save); tok;
             tok = strtok_r(NULL, " \t", &save)) {
            int g;
            if (s->supp_n >= 32 ||
                uk_sock_resolve_id(k, tok, 1, &g) != 0) {
                uk_init_logf("service %s unknown "
                             "SupplementaryGroups=%s: refusing",
                             s->name, tok);
                s->svc_uid = -1; s->svc_gid = -1;
                s->supp_n = 0; return -1;
            }
            s->supp_gids[s->supp_n++] = g;
        }
    }
    s->svc_uid = uid; s->svc_gid = gid;
    snprintf(s->svc_home, sizeof(s->svc_home), "%s",
             home[0] ? home : (uid ? "/" : "/root"));
    snprintf(s->svc_shell, sizeof(s->svc_shell), "%s",
             shell[0] ? shell : "/bin/uksh");
    return 0;
}
/* init-boot phase43: WorkingDirectory 解析 (~ 家目录同
 * svc_home; 缺失且 '-' 前缀回 /; 缺失无前缀响亮 -1) */
static int uk_is_dir_guest(uk_kernel *k, const char *guest);
static int uk_svc_workdir(uk_kernel *k, uk_svc *s,
                          char *buf, size_t cap) {
    if (!s->work_dir[0]) { snprintf(buf, cap, "/"); return 0; }
    if (s->work_dir[0] == '~' &&
        (s->work_dir[1] == 0 || s->work_dir[1] == '/'))
        snprintf(buf, cap, "%s%s",
                 s->svc_home[0] ? s->svc_home : "/root",
                 s->work_dir + 1);
    else snprintf(buf, cap, "%s", s->work_dir);
    if (buf[0] != '/') return -1;
    /* init-boot phase48: RootDirectory 在场时
     * WorkingDirectory 为新根内路径, 校验拼外层形;
     * buf 保持新根视图形 (cwd 同视图) */
    if (s->root_dir[0] && strcmp(s->root_dir, "/")) {
        char joined[320];
        snprintf(joined, sizeof(joined), "%s%s",
                 s->root_dir, buf);
        if (uk_is_dir_guest(k, joined)) return 0;
    } else if (uk_is_dir_guest(k, buf)) return 0;
    if (s->work_dir_ignore) { snprintf(buf, cap, "/"); return 0; }
    return -1;
}
/* init-boot phase44: EnvironmentFile 启动期校验 (缺失且
 * 无 '-' 前缀响亮拒启; 展开后非绝对同拒) 与注入面
 * (文件先、Environment= 后, 同名后者替换; systemd 自设
 * NOTIFY_SOCKET/WATCHDOG/LISTEN/INVOCATION_ID/
 * REMOTE 已在表时不被用户面覆盖)。 */
static int uk_svc_env_files_ok(uk_kernel *k, uk_svc *s) {
    int i;
    for (i = 0; i < s->env_file_n; i++) {
        char buf[8192];
        if (s->env_files[i][0] != '/') return -1;
        if (uk_init_read_guest(k, s->env_files[i], buf,
                               sizeof(buf)) != 0 &&
            !s->env_file_ignore[i])
            return -1;
    }
    return 0;
}
static void uk_envp_set(char **envp, int *ei, int cap,
                        const char *kv) {
    const char *eq = strchr(kv, '='); int i;
    if (!eq) return;
    for (i = 0; i < *ei; i++) {
        const char *e2 = strchr(envp[i], '=');
        if (e2 && (size_t)(e2 - envp[i]) == (size_t)(eq - kv) &&
            !strncmp(envp[i], kv, (size_t)(eq - kv))) {
            free(envp[i]); envp[i] = xstrdup(kv); return;
        }
    }
    if (*ei < cap) envp[(*ei)++] = xstrdup(kv);
}
static void uk_svc_env_apply(uk_kernel *k, uk_svc *s,
                             char **envp, int *ei, int cap) {
    static const char *prot[] = {
        "NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID",
        "LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES",
        "INVOCATION_ID", "REMOTE_ADDR", "REMOTE_PORT", NULL };
    int i, j;
    for (i = 0; i < s->env_file_n; i++) {
        char buf[8192], *p;
        if (uk_init_read_guest(k, s->env_files[i], buf,
                               sizeof(buf)) != 0)
            continue; /* '-' 忽略面; 无 '-' 已启动期拒 */
        for (p = buf; *p; ) {
            char *eol = strchr(p, '\n'), *eq, *val, *end;
            char kv[224];
            if (eol) *eol = 0;
            while (*p == ' ' || *p == '\t') p++;
            eq = strchr(p, '=');
            if (*p && *p != '#' && *p != ';' && eq &&
                uk_env_name_ok(p, eq)) {
                val = eq + 1;
                end = val + strlen(val);
                while (end > val &&
                       (end[-1] == ' ' || end[-1] == '\t' ||
                        end[-1] == '\r'))
                    *--end = 0;
                if (end - val >= 2 &&
                    ((val[0] == '"' && end[-1] == '"') ||
                     (val[0] == '\'' && end[-1] == '\''))) {
                    val++; end[-1] = 0;
                }
                snprintf(kv, sizeof(kv), "%.*s=%s",
                         (int)(eq - p), p, val);
                uk_envp_set(envp, ei, cap, kv);
            }
            if (!eol) break;
            p = eol + 1;
        }
    }
    for (i = 0; i < s->svc_env_n; i++) {
        const char *eq = strchr(s->svc_env[i], '=');
        int skip = 0;
        if (!eq) continue;
        for (j = 0; prot[j] && !skip; j++) {
            int m;
            if (strlen(prot[j]) != (size_t)(eq - s->svc_env[i]) ||
                strncmp(s->svc_env[i], prot[j],
                        (size_t)(eq - s->svc_env[i])))
                continue;
            for (m = 0; m < *ei; m++)
                if (!strncmp(envp[m], prot[j], strlen(prot[j])) &&
                    envp[m][strlen(prot[j])] == '=')
                    skip = 1;
        }
        if (!skip) uk_envp_set(envp, ei, cap, s->svc_env[i]);
    }
}

/* init-boot phase51: BindPaths 启动期注册。dst 为新根内
 * 绝对形, 挂载点 abs = RootDirectory+dst (无新根即 dst),
 * guest_base=外层 src: uk_memfs_path/uk_host_resolve 经
 * uk_guest_bind_map 把 dst 树映射回 src 树, 服务内读写删
 * 与外层同树 (真 bind 共享面)。同 dst/src/ro 已注册
 * 幂等复用不叠槽。源/绑入点须为现存目录 (文件 bind 与
 * 自动建绑入点未建, 缺失响亮拒启; '-' 前缀源缺失忽略
 * 同 systemd)。私有 mount ns 隔离未建: 注册面为全局
 * 挂载表, 外层同 dst_abs 路径亦见源树 (登记边界)。 */
static int uk_svc_bind_paths_apply(uk_kernel *k, uk_svc *s) {
    int i, j;
    for (i = 0; i < s->bind_n; i++) {
        char dst_abs[UK_PATH_CAP];
        if (s->root_dir[0] && strcmp(s->bind_dst[i], "/"))
            snprintf(dst_abs, sizeof(dst_abs), "%s%s",
                     s->root_dir, s->bind_dst[i]);
        else if (s->root_dir[0])
            snprintf(dst_abs, sizeof(dst_abs), "%s", s->root_dir);
        else
            snprintf(dst_abs, sizeof(dst_abs), "%s",
                     s->bind_dst[i]);
        if (!uk_is_dir_guest(k, s->bind_src[i])) {
            if (s->bind_ignore[i]) continue;
            uk_init_logf("service %s BindPaths source %s "
                         "missing: refusing",
                         s->name, s->bind_src[i]);
            return -1;
        }
        if (!uk_is_dir_guest(k, dst_abs)) {
            uk_init_logf("service %s BindPaths destination "
                         "%s missing: refusing",
                         s->name, dst_abs);
            return -1;
        }
        for (j = 0; j < UK_NMOUNT; j++)
            if (uk_mount_live(k, &k->mounts[j]) &&
                !strcmp(k->mounts[j].guest, dst_abs) &&
                !strcmp(k->mounts[j].guest_base,
                        s->bind_src[i]) &&
                k->mounts[j].readonly == s->bind_ro[i])
                break;
        if (j < UK_NMOUNT) continue;
        for (j = 0; j < UK_NMOUNT; j++)
            if (!k->mounts[j].used) break;
        if (j == UK_NMOUNT) {
            uk_init_logf("service %s BindPaths mount table "
                         "full: refusing", s->name);
            return -1;
        }
        memset(&k->mounts[j], 0, sizeof(uk_mount));
        k->mounts[j].used = 1;
        k->mounts[j].seq = ++k->mount_gen_ctr;
        k->mounts[j].mnt_ns = uk_cur_mnt_ns(k);
        k->mounts[j].readonly = s->bind_ro[i];
        snprintf(k->mounts[j].guest,
                 sizeof(k->mounts[j].guest), "%s", dst_abs);
        snprintf(k->mounts[j].guest_abs,
                 sizeof(k->mounts[j].guest_abs), "%s", dst_abs);
        snprintf(k->mounts[j].guest_base,
                 sizeof(k->mounts[j].guest_base), "%s",
                 s->bind_src[i]);
        snprintf(k->mounts[j].fstype,
                 sizeof(k->mounts[j].fstype), "bind");
        ++k->mount_gen_ctr; /* VENV phase12 init bind 发布 */
        uk_init_logf("service %s bind %s -> %s %s", s->name,
                     s->bind_src[i], dst_abs,
                     s->bind_ro[i] ? "ro" : "rw");
    }
    return 0;
}
static int uk_svc_start_inner(uk_kernel *k, uk_svc *s) {
    int rc;
    if (s->is_timer) return uk_timer_start(k, s); /* phase44 */
    if (s->is_socket) return uk_socket_start(k, s); /* phase18 */
    if (s->state == 1 && s->main_pid) return 0;
    if (s->starting) {
        uk_init_logf("service %s dependency cycle", s->name);
        return -1;
    }
    if (!s->exec_start[0]) return -1;
    if (s->config_invalid[0]) {
        s->state = 2;
        uk_init_logf("service %s invalid config %s: refusing",
                     s->name, s->config_invalid);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (!strcmp(s->type, "dbus") && !s->bus_name[0]) {
        /* Init phase79: systemd 口径 Type=dbus 无
         * BusName 拒启, 旧面照常按 simple 启动 */
        s->state = 2;
        uk_init_logf("service %s has Type=dbus but no "
                     "BusName specified: refusing", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (uk_svc_resolve_creds(k, s) != 0) { /* phase23 */
        s->state = 2;
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    /* init-boot phase48: RootImage 镜像挂载未建响亮
     * 拒绝; RootDirectory 展开后须绝对且为现存目录,
     * 缺失拒启不回外层根冒充 */
    if (s->root_image[0]) {
        s->state = 2;
        uk_init_logf("service %s RootImage=%s unsupported: "
                     "refusing", s->name, s->root_image);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (s->root_dir[0]) {
        size_t rl = strlen(s->root_dir);
        while (rl > 1 && s->root_dir[rl - 1] == '/')
            s->root_dir[--rl] = 0;
        if (s->root_dir[0] != '/' ||
            !uk_is_dir_guest(k, s->root_dir)) {
            s->state = 2;
            uk_init_logf("service %s RootDirectory=%s "
                         "missing: refusing",
                         s->name, s->root_dir);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
    }
    if (uk_svc_bind_paths_apply(k, s) != 0) {
        /* init-boot phase51: bind 源/绑入点缺失拒启 */
        s->state = 2;
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    { char wd[160]; /* init-boot phase43 */
      if (uk_svc_workdir(k, s, wd, sizeof(wd)) != 0) {
          s->state = 2;
          uk_init_logf("service %s WorkingDirectory=%s "
                       "missing: refusing", s->name, s->work_dir);
          uk_svc_fire_onfailure(k, s);
          return -1;
      } }
    if (uk_svc_env_files_ok(k, s) != 0) { /* init-boot phase44 */
        s->state = 2;
        uk_init_logf("service %s EnvironmentFile missing: "
                     "refusing", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (strchr(s->exec_start, '\n') && strcmp(s->type, "oneshot")) {
        /* systemd: 多条 ExecStart 仅 Type=oneshot 允许, 余者
         * 拒绝启动; ExecStart= 空赋值清表后可覆盖 */
        s->state = 2;
        uk_init_logf("service %s has more than one ExecStart= "
                     "setting, only allowed for Type=oneshot: "
                     "refusing", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (s->start_limit_burst > 0 &&
        s->start_limit_interval_ms > 0) {
        /* 启动限流: 窗口内已启动次数达 burst 拒绝 (含自动
         * 重启拉起与手动 start, 同 systemd); 本次计入窗口 */
        int64_t now = uk_svc_now_ms(); int i, cnt = 0;
        for (i = 0; i < s->start_hist_n; i++)
            if (now - s->start_hist[i] <
                s->start_limit_interval_ms) cnt++;
        if (cnt >= s->start_limit_burst) {
            s->state = 2;
            uk_init_logf("service %s start request repeated too "
                         "quickly (StartLimitBurst=%d in %dms): "
                         "refusing", s->name,
                         s->start_limit_burst,
                         s->start_limit_interval_ms);
            if (s->start_limit_action[0] &&
                strcmp(s->start_limit_action, "none"))
                uk_init_logf("service %s StartLimitAction=%s: "
                             "registered only, not executed",
                             s->name, s->start_limit_action);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        if (s->start_hist_n == 16) {
            memmove(s->start_hist, s->start_hist + 1,
                    sizeof(s->start_hist) - sizeof(int64_t));
            s->start_hist_n = 15;
        }
        s->start_hist[s->start_hist_n++] = now;
    }
    s->starting = 1; s->onfailure_fired = 0; s->onsuccess_fired = 0;
    s->remain_main_pid = 0; s->remain_pgid = 0; /* phase40 新代清快照 */
    s->notify_status[0] = 0; /* 新代清状态, Exec*Pre 可再设 */
    s->notify_errno = 0; /* phase33 新代清 ERRNO */
    s->notify_buserror[0] = 0; /* phase34 新代清 BUSERROR */
    /* phase31: 新代 invocation 在 start 入口生成, 本代
     * ExecCondition/ExecStartPre helper 环境与 journal 行
     * 绑定同值 (此前主 spawn 才生成, pre helper 无此 env,
     * 启动前日志行误绑上一代) */
    uk_svc_new_invocation(s, 0);
    /* phase42: 新代 cgroup 代次 (与 invocation 同点递增,
     * ExecCondition/Pre helper 同代盖章; 配置非法/限流
     * 拒绝在递增前返回, 旧代孤儿仍可达 stop 组面) */
    s->cg_gen = (s->cg_gen + 1) & 0xffffff;
    if (!s->cg_gen) s->cg_gen = 1;
    uk_svc_inv_hist_record(k, s); /* phase32 stdout 代次偏移 */
    uk_svc_stop_conflicts(k, s);
    if (uk_svc_start_deps(k, s, s->requires, 1) != 0 ||
        uk_svc_start_deps(k, s, s->wants, 0) != 0) {
        s->starting = 0; s->state = 2;
        uk_init_logf("service %s start aborted: dependency", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (s->exec_cond[0]) {
        rc = uk_svc_run_multi(k, s, s->exec_cond, "ExecCondition", 1);
        if (rc == 1) { /* 条件不满足: 跳过, 非失败 (systemd) */
            s->starting = 0; s->state = 0;
            uk_init_logf("service %s skipped: ExecCondition", s->name);
            return 0;
        }
        if (rc != 0) {
            s->starting = 0; s->state = 2;
            uk_init_logf("service %s ExecCondition failed", s->name);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
    }
    if (s->exec_pre[0]) {
        if (uk_svc_run_multi(k, s, s->exec_pre, "ExecStartPre", 0)
                != 0) {
            s->starting = 0; s->state = 2;
            uk_init_logf("service %s ExecStartPre failed rc=%d",
                         s->name, s->helper_exit);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        uk_init_logf("service %s ExecStartPre ok", s->name);
    }
    { char start_cmd[2048];
      if (strchr(s->exec_start, '\n')) {
          /* oneshot 多行 ExecStart 顺序真跑: 拼单个 sh 脚本
           * (同进程槽二次 execve 实测损坏 guest 镜像, 不用);
           * 逐行子 shell, '-' 忽略, 非 '-' 失败 exit 停余行 */
          char list[512], *save = NULL, *line; size_t off = 0;
          int overflow = 0;
          start_cmd[0] = 0;
          snprintf(list, sizeof(list), "%s", s->exec_start);
          for (line = strtok_r(list, "\n", &save); line;
               line = strtok_r(NULL, "\n", &save)) {
              char cmd[512]; int ignore, n;
              snprintf(cmd, sizeof(cmd), "%s", line);
              ignore = uk_svc_strip_prefix(cmd);
              if (!cmd[0]) continue;
              n = snprintf(start_cmd + off, sizeof(start_cmd) - off,
                           ignore ? "(%s) || true; "
                                  : "(%s); rc=$?; "
                                    "if [ $rc -ne 0 ]; then "
                                    "exit $rc; fi; ", cmd);
              if (n < 0 || off + (size_t)n >= sizeof(start_cmd)) {
                  overflow = 1; break;
              }
              off += (size_t)n;
          }
          if (overflow) {
              s->starting = 0; s->state = 2;
              uk_init_logf("service %s ExecStart list too long",
                           s->name);
              uk_svc_fire_onfailure(k, s);
              return -1;
          }
      } else {
          snprintf(start_cmd, sizeof(start_cmd), "%s", s->exec_start);
          /* 单行 '-' 前缀: 失败忽略判成功 (phase25) */
          s->start_ignore = uk_svc_strip_prefix(start_cmd);
      }
      if (strchr(s->exec_start, '\n')) s->start_ignore = 0;
      rc = uk_svc_spawn(k, s, start_cmd, 0);
    }
    if (rc == 0 && (!strcmp(s->type, "notify") ||
                    !strcmp(s->type, "notify-reload"))) {
        /* Type=notify/notify-reload (Init phase79 后者
         * 同等 READY, reload 信号面登记边界):
         * 等 systemd-notify READY=1 (TimeoutStartSec
         * 显式值; 未设 10s 有界登记, 非 systemd 默认 90s;
         * infinity 等到主进程退出/stop)。主进程就绪前退出
         * 且未在重启回环 = 启动失败。等待走 yield 释放锁,
         * 服务线程/notify dispatcher 才能进内核。 */
        int64_t t0 = uk_svc_now_ms();
        int limit = s->timeout_start_ms > 0
                        ? s->timeout_start_ms
                        : (s->timeout_start_ms < 0 ? -1 : 10000);
        while (!s->notify_ready && !s->stopping) {
            if (!s->main_pid && s->state != 1) break;
            if (limit >= 0 && uk_svc_now_ms() - t0 > limit &&
                uk_svc_now_ms() > s->extend_until_ms) break;
            uk_svc_yield_ms(k);
        }
        if (!s->notify_ready) {
            uk_proc *pr = s->main_pid
                              ? uk_proc_find(k, s->main_pid) : NULL;
            uint32_t mp0 = s->main_pid;
            uint32_t mpg = (pr && pr->pgid > 1) ? pr->pgid : mp0;
            uk_init_logf("service %s start timeout waiting for "
                         "READY=1 (Type=notify)", s->name);
            s->stopping = 1;
            if (pr && pr->state != 3)
                uk_sig_send(k, pr, s->kill_signal);
            uk_svc_wait_main_ms(k, s, 5000);
            /* phase39: 启动失败剩余清理同 KillMode 口径 */
            if (mp0) uk_svc_cleanup_remaining(
                         k, s, mp0, mpg, 1, "notify-timeout");
            s->state = 2; s->stopping = 0; s->starting = 0;
            snprintf(s->result, sizeof(s->result), "timeout");
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        uk_init_logf("service %s ready (READY=1)", s->name);
    }
    if (rc == 0 && !strcmp(s->type, "forking")) {
        /* phase36: start 等父进程退出并换主 daemon
         * (TimeoutStartSec 显式值; 未设 10s 有界登记同
         * notify 口径; infinity 等到换主/失败/stop)。
         * 父失败/换主失败已由服务线程转 failed。 */
        int64_t t0 = uk_svc_now_ms();
        int limit = s->timeout_start_ms > 0
                        ? s->timeout_start_ms
                        : (s->timeout_start_ms < 0 ? -1 : 10000);
        while (!s->forking_done && s->state == 1 &&
               s->main_pid && !s->stopping) {
            if (limit >= 0 && uk_svc_now_ms() - t0 > limit &&
                uk_svc_now_ms() > s->extend_until_ms) break;
            uk_svc_yield_ms(k);
        }
        if (!s->forking_done) {
            if (s->state == 1 && s->main_pid && !s->stopping) {
                uk_proc *pr = uk_proc_find(k, s->main_pid);
                uint32_t mp0 = s->main_pid;
                uint32_t mpg = (pr && pr->pgid > 1)
                                   ? pr->pgid : mp0;
                uk_init_logf("service %s start timeout waiting "
                             "for forking parent exit",
                             s->name);
                s->stopping = 1;
                if (pr && pr->state != 3)
                    uk_sig_send(k, pr, s->kill_signal);
                uk_svc_fork_kill_cands(k, s,
                                       "forking-start-timeout");
                uk_svc_wait_main_ms(k, s, 5000);
                /* phase39: 候选外组剩余同 KillMode 清理 */
                uk_svc_cleanup_remaining(
                    k, s, mp0, mpg, 1, "forking-timeout");
                s->state = 2; s->stopping = 0;
                snprintf(s->result, sizeof(s->result),
                         "timeout");
                uk_svc_fire_onfailure(k, s);
            }
            s->starting = 0;
            return -1;
        }
        uk_init_logf("service %s forking ready (daemon "
                     "pid=%u)", s->name, s->main_pid);
    }
    if (rc == 0 && !strcmp(s->type, "exec")) {
        /* Init phase80: Type=exec 等 execve 成败
         * (systemd.service(5): start job 在 execve 成功
         * 后才完成, 失败同步报错; simple 不等待)。
         * 成功面: 主进程 execed (长驻) 或线程记已运行
         * (快速退出含 exit 127, 状态转 failed 亦 start
         * 成功); 失败面: 线程记 exec 失败且状态已转
         * failed (OnFailure 由线程面触发, 此处不双发)。
         * TimeoutStartSec 口径同 notify/forking。 */
        int64_t t0 = uk_svc_now_ms();
        int limit = s->timeout_start_ms > 0
                        ? s->timeout_start_ms
                        : (s->timeout_start_ms < 0 ? -1 : 10000);
        int exec_ok = 0;
        for (;;) {
            uk_proc *pr = s->main_pid
                              ? uk_proc_find(k, s->main_pid)
                              : NULL;
            if (pr && pr->execed && !s->exec_wait_state) {
                exec_ok = 1; break;
            }
            if (s->exec_wait_state == 1) { exec_ok = 1; break; }
            if (s->exec_wait_state == 2 && s->state != 1)
                break;
            if (s->stopping) break;
            if (!s->main_pid && s->state != 1 &&
                !s->exec_wait_state)
                break;
            if (limit >= 0 && uk_svc_now_ms() - t0 > limit &&
                uk_svc_now_ms() > s->extend_until_ms)
                break;
            uk_svc_yield_ms(k);
        }
        if (!exec_ok) {
            if (s->state == 1 && s->main_pid && !s->stopping &&
                s->exec_wait_state != 2) {
                uk_proc *pr = uk_proc_find(k, s->main_pid);
                uint32_t mp0 = s->main_pid;
                uint32_t mpg = (pr && pr->pgid > 1)
                                   ? pr->pgid : mp0;
                uk_init_logf("service %s start timeout waiting "
                             "for execve (Type=exec)", s->name);
                s->stopping = 1;
                if (pr && pr->state != 3)
                    uk_sig_send(k, pr, s->kill_signal);
                uk_svc_wait_main_ms(k, s, 5000);
                if (mp0) uk_svc_cleanup_remaining(
                             k, s, mp0, mpg, 1, "exec-timeout");
                s->state = 2; s->stopping = 0;
                snprintf(s->result, sizeof(s->result),
                         "timeout");
                uk_svc_fire_onfailure(k, s);
            } else
                uk_init_logf("service %s execve failed "
                             "(Type=exec): start failed",
                             s->name);
            s->starting = 0;
            return -1;
        }
        uk_init_logf("service %s exec ready (Type=exec)",
                     s->name);
    }
    if (rc == 0 && s->exec_post[0]) {
        int prc = uk_svc_run_multi(k, s, s->exec_post,
                                   "ExecStartPost", 0);
        if (prc != 0) {
            uk_proc *pr = s->main_pid ? uk_proc_find(k, s->main_pid)
                                       : NULL;
            uint32_t mp0 = s->main_pid;
            uint32_t mpg = (pr && pr->pgid > 1) ? pr->pgid : mp0;
            s->stopping = 1;
            if (pr && pr->state != 3) uk_sig_send(k, pr, s->kill_signal);
            uk_svc_wait_main_exit(k, s);
            /* phase39: 启动失败剩余清理同 KillMode 口径 */
            if (mp0) uk_svc_cleanup_remaining(
                         k, s, mp0, mpg, 1, "execstartpost-failed");
            s->state = 2; s->stopping = 0; s->starting = 0;
            uk_init_logf("service %s start failed: ExecStartPost",
                         s->name);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
    }
    s->starting = 0;
    return rc;
}
/* init-boot phase16: 启动成功统一登记真启动序 (依赖在
 * inner 内经本包装先完成先登记, 父服务后登记, 同
 * systemd 后启动的依赖者关机先停)。已 active 重复
 * start 不刷新序 (inner 早返 rc=0 但非新启动, 以
 * main_pid/state 前态区分: 入口已 active 不登记)。 */
static int uk_svc_start(uk_kernel *k, uk_svc *s) {
    int was_active = (s->state == 1);
    int rc;
    uk_idle82_depth++; /* Init phase82 事务深度 */
    rc = uk_svc_start_inner(k, s);
    uk_idle82_depth--;
    if (rc == 0 && s->state == 1 && !was_active)
        uk_svc_order_record(s);
    /* 最外层 start 完成才 dispatch 延后 idle 依赖;
     * systemctl start 事务 hold 期内由事务尾 flush */
    if (uk_idle82_depth == 0) uk_idle82_flush(k);
    return rc;
}
/* phase37 KillMode 组收集 (cgroup 近似): 主进程 + 同 pgid
 * 进程 (服务 spawn 独立 session/pgid, 子进程默认继承) +
 * 主进程血统后代 (setpgid 子进程主存活时可达) + forking
 * 候选 daemon; 排除 shell/pid1/本服务 helper/他服务
 * 主/helper。phase42: 本代 cgroup 成员标记 (svc_cg) 同面
 * 收集, setsid/双 fork 后主退孤儿可达 (此前无载体登记
 * 边界销账); 旧代标记不入新代组面 (none restart 旧进程
 * 存活同 systemd)。无真 cgroup 文件面, 不冒充全员视图。 */
static int uk_svc_group_pids(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             uint32_t *out, int max) {
    int i, j, n = 0;
    for (i = 0; i < UK_NPROC && n < max; i++) {
        uk_proc *pr = &k->procs[i];
        int in = 0, depth;
        uint32_t walk;
        if (!pr->used || pr->state == 3 || pr->pid <= 1 ||
            pr->pid == 1000 || pr->pid == s->helper_pid)
            continue;
        for (j = 0; j < UK_NSVC; j++)
            if (uk_svcs[j].used && &uk_svcs[j] != s &&
                (uk_svcs[j].main_pid == pr->pid ||
                 uk_svcs[j].helper_pid == pr->pid))
                break;
        if (j < UK_NSVC) continue;
        if (pr->pid == main_pid) in = 1;
        else if (s->cg_gen && pr->svc_cg ==
                 (((uint32_t)(s - uk_svcs) + 1) << 24 |
                  s->cg_gen)) in = 1; /* phase42 成员标记 */
        else if (main_pgid > 1 && pr->pgid == main_pgid) in = 1;
        else {
            for (j = 0; j < s->fork_cand_n; j++)
                if (s->fork_cand[j] == pr->pid) in = 1;
            walk = pr->pid;
            for (depth = 0; !in && depth < 32 && walk > 1;
                 depth++) {
                uk_proc *wp = uk_proc_find(k, walk);
                if (!wp) break;
                walk = wp->ppid;
                if (walk == main_pid) in = 1;
            }
        }
        if (in) out[n++] = pr->pid;
    }
    return n;
}
static int uk_svc_kill_group(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             int sig, int include_main,
                             const char *why) {
    uint32_t pids[64]; int n, i, sent = 0;
    n = uk_svc_group_pids(k, s, main_pid, main_pgid, pids, 64);
    for (i = 0; i < n; i++) {
        uk_proc *pr;
        if (!include_main && pids[i] == main_pid) continue;
        pr = uk_proc_find(k, pids[i]);
        if (pr && pr->state != 3) {
            uk_sig_send(k, pr, sig); sent++;
        }
    }
    if (sent)
        uk_init_logf("service %s KillMode=%s sent signal %d "
                     "to %d process(es) (%s)", s->name,
                     s->kill_mode, sig, sent, why);
    return sent;
}
/* phase37 组等待: 主进程退出且组内无剩余进程才算停完
 * (mixed/control-group 子进程忽略 KillSignal 时等到
 * TimeoutStopSec 截止再 FinalKillSignal 升级, 同 systemd
 * cgroup 空判定近似); EXTEND 延期同口径顺延。 */
static int uk_svc_wait_group_extend_ms(uk_kernel *k, uk_svc *s,
                                       uint32_t main_pid,
                                       uint32_t main_pgid,
                                       int ms) {
    int64_t deadline = uk_svc_now_ms() + ms;
    for (;;) {
        uint32_t pids[64]; int n; int64_t now;
        n = uk_svc_group_pids(k, s, main_pid, main_pgid,
                              pids, 64);
        if (!s->main_pid && n == 0) return 0;
        now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms)
            return -1;
        uk_svc_yield_ms(k);
    }
}
/* phase39 组剩余计数 (排除主进程本身) */
static int uk_svc_group_remaining(uk_kernel *k, uk_svc *s,
                                  uint32_t main_pid,
                                  uint32_t main_pgid) {
    uint32_t pids[64]; int n, i, rem = 0;
    n = uk_svc_group_pids(k, s, main_pid, main_pgid, pids, 64);
    for (i = 0; i < n; i++)
        if (pids[i] != main_pid) rem++;
    return rem;
}
/* phase39 主进程退出/启动失败后剩余进程清理: 此前主退
 * 子进程成孤儿存活 (watchdog SIGABRT 即退同面)。
 * KillMode=control-group/mixed: 剩余收 KillSignal, 宽限
 * (TimeoutStopSec 显式值, 未设 5s 登记同 watchdog 宽限
 * 口径, EXTEND 顺延) 后仍活收 FinalKillSignal
 * (SendSIGKILL=no 不升级, 日志明说); process/none
 * 剩余存活只登记。force=启动失败面 (stopping 已置,
 * stop 组面未跑); 非 force 且 stopping 时 stop 面已
 * 负责组清理, 不重复。等待走 yield 释放锁 (tls 切
 * shell 防 resume 到已退主 mm), 有界不死等。 */
static void uk_svc_cleanup_remaining(uk_kernel *k, uk_svc *s,
                                     uint32_t main_pid,
                                     uint32_t main_pgid,
                                     int force, const char *why) {
    int rem, grace_ms;
    int64_t deadline;
    uint32_t saved_tls;
    if (!force && s->stopping) return;
    rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
    if (rem == 0) return;
    if (!strcmp(s->kill_mode, "process") ||
        !strcmp(s->kill_mode, "none")) {
        uk_init_logf("service %s KillMode=%s: %d remaining "
                     "process(es) left running (%s)",
                     s->name, s->kill_mode, rem, why);
        return;
    }
    uk_init_logf("service %s main exited: sending "
                 "KillSignal %d to %d remaining process(es) "
                 "(%s)", s->name, s->kill_signal, rem, why);
    uk_svc_kill_group(k, s, main_pid, main_pgid,
                      s->kill_signal, 0, why);
    grace_ms = s->timeout_stop_ms > 0 ? s->timeout_stop_ms
                                      : 5000;
    saved_tls = uk_tls_pid; uk_tls_pid = 1000;
    deadline = uk_svc_now_ms() + grace_ms;
    while (uk_svc_group_remaining(k, s, main_pid, main_pgid)
           > 0) {
        int64_t now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms) break;
        uk_svc_yield_ms(k);
    }
    rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
    if (rem > 0 && s->send_sigkill) {
        uk_init_logf("service %s cleanup grace expired: "
                     "sending FinalKillSignal %d to %d "
                     "remaining process(es) (%s)",
                     s->name, s->final_kill_signal, rem, why);
        uk_svc_kill_group(k, s, main_pid, main_pgid,
                          s->final_kill_signal, 0, why);
        deadline = uk_svc_now_ms() + 5000;
        while (uk_svc_group_remaining(k, s, main_pid,
                                      main_pgid) > 0 &&
               uk_svc_now_ms() <= deadline)
            uk_svc_yield_ms(k);
        rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
        if (rem > 0)
            uk_init_logf("service %s cleanup: %d process(es) "
                         "still running after FinalKillSignal "
                         "(%s)", s->name, rem, why);
    } else if (rem > 0) {
        uk_init_logf("service %s cleanup grace expired: "
                     "SendSIGKILL=no, %d process(es) left "
                     "running (%s)", s->name, rem, why);
    }
    uk_tls_pid = saved_tls;
}
static int uk_svc_stop2(uk_kernel *k, uk_svc *s, int run_execstop) {
    uk_proc *pr;
    if (s->is_socket) { (void)run_execstop;
                        uk_socket_stop(k, s); return 0; }
    if (s->is_timer) { (void)run_execstop; uk_timer_stop(s);
                       return 0; } /* phase44 */
    uint32_t main_pid0, main_pgid;
    int group_mode;
    if (s->state != 1) { s->state = 0; return 0; }
    s->stopping = 1;
    /* phase40: RemainAfterExit 主已退 main_pid=0, 用 remain
     * 快照作组面载体 (旧主 pid/pgid), stop 才能达剩余
     * 子进程; 无快照维持旧口径。 */
    main_pid0 = s->main_pid ? s->main_pid : s->remain_main_pid;
    pr = s->main_pid ? uk_proc_find(k, s->main_pid) : NULL;
    main_pgid = (pr && pr->pgid > 1) ? pr->pgid
                : (!s->main_pid && s->remain_pgid > 1)
                      ? s->remain_pgid : main_pid0;
    group_mode = !strcmp(s->kill_mode, "control-group") ||
                 !strcmp(s->kill_mode, "mixed");
    uk_init_logf("service %s stopping pid=%u", s->name, s->main_pid);
    if (run_execstop && s->exec_stop[0]) {
        /* 多行 ExecStop 跑完余行 (mode=2), 失败不阻断 SIGTERM */
        if (uk_svc_run_multi(k, s, s->exec_stop, "ExecStop", 2) != 0)
            uk_init_logf("service %s ExecStop had failures", s->name);
    }
    if (!strcmp(s->kill_mode, "none")) {
        /* KillMode=none: 只跑 ExecStop, 不发任何信号;
         * 单元转 inactive 进程存活 (systemd 同口径),
         * 主进程后退由 former-main 分支清槽 */
        uk_init_logf("service %s KillMode=none: no signal "
                     "sent, processes left running", s->name);
        if (run_execstop && s->exec_stop_post[0]) {
            if (uk_svc_run_multi(k, s, s->exec_stop_post,
                                 "ExecStopPost", 2) != 0)
                uk_init_logf("service %s ExecStopPost had "
                             "failures", s->name);
        }
        if (run_execstop) {
            s->state = 0; s->main_pid = 0; s->stopping = 0;
            s->remain_main_pid = 0; s->remain_pgid = 0;
        }
        return 0;
    }
    if (!strcmp(s->kill_mode, "control-group")) {
        if (uk_svc_kill_group(k, s, main_pid0, main_pgid,
                              s->kill_signal, 1, "stop") == 0 &&
            !s->main_pid) {
            s->state = 0; s->stopping = 0;
        }
    } else {
        /* process/mixed: KillSignal 只给主进程 */
        pr = s->main_pid ? uk_proc_find(k, s->main_pid) : NULL;
        if (pr && pr->state != 3) {
            uk_sig_send(k, pr, s->kill_signal);
            uk_init_logf("service %s KillMode=%s sent signal "
                         "%d to main pid=%u", s->name,
                         s->kill_mode, s->kill_signal,
                         s->main_pid);
        } else if (!s->main_pid) {
            s->state = 0; s->stopping = 0;
        }
    }
    /* RestartSec 延迟中 main_pid 仍在但进程已退: 线程回环顶
     * 见 stopping 取消重启并清 main_pid, 下面等待覆盖 */
    if (run_execstop) {
        /* TimeoutStopSec 显式设置: 超时升级
         * FinalKillSignal (默认 SIGKILL; SendSIGKILL=no
         * 不升级); 未设/infinity 保持旧 10s 有界等待不
         * 升级, 如实登记。phase30: 截止取
         * max(TimeoutStopSec, EXTEND_TIMEOUT_USEC 延期)。
         * phase37: group_mode 等组空 (主退子进程残留亦
         * 等到截止), 升级发组内剩余 (mixed/control-
         * group) 或只主进程 (process)。 */
        if (s->timeout_stop_ms > 0) {
            int wrc = group_mode
                ? uk_svc_wait_group_extend_ms(k, s, main_pid0,
                                              main_pgid,
                                              s->timeout_stop_ms)
                : uk_svc_wait_main_extend_ms(k, s,
                                             s->timeout_stop_ms);
            if (wrc != 0) {
                if (s->send_sigkill &&
                    (s->final_kill_signal != s->kill_signal ||
                     group_mode)) {
                    uk_init_logf("service %s stop timeout %dms: "
                                 "sending FinalKillSignal %d",
                                 s->name, s->timeout_stop_ms,
                                 s->final_kill_signal);
                    if (group_mode)
                        uk_svc_kill_group(k, s, main_pid0,
                                          main_pgid,
                                          s->final_kill_signal,
                                          1, "stop-timeout");
                    else {
                        pr = s->main_pid
                                 ? uk_proc_find(k, s->main_pid)
                                 : NULL;
                        if (pr && pr->state != 3)
                            uk_sig_send(k, pr,
                                        s->final_kill_signal);
                    }
                    if ((group_mode
                             ? uk_svc_wait_group_extend_ms(
                                   k, s, main_pid0, main_pgid,
                                   5000)
                             : uk_svc_wait_main_ms(k, s, 5000))
                            != 0)
                        uk_init_logf("service %s final-kill "
                                     "wait timeout pid=%u",
                                     s->name, s->main_pid);
                } else {
                    uk_init_logf("service %s stop timeout %dms: "
                                 "SendSIGKILL=no, still running",
                                 s->name, s->timeout_stop_ms);
                }
            }
        } else if (uk_svc_wait_main_exit(k, s) != 0)
            uk_init_logf("service %s stop wait timeout pid=%u",
                         s->name, s->main_pid);
        /* ExecStopPost 在主进程退出后真跑 */
        if (s->exec_stop_post[0]) {
            if (uk_svc_run_multi(k, s, s->exec_stop_post,
                                 "ExecStopPost", 2) != 0)
                uk_init_logf("service %s ExecStopPost had failures",
                             s->name);
        }
    }
    /* phase40: remain 快照面无 svc 线程转状态, stop 收尾
     * 自行转 inactive 并清快照 (KillMode=none 上面已 return
     * 同口径清; process 子存活亦转 inactive 同 systemd) */
    if (!s->main_pid && s->remain_main_pid) {
        s->state = 0; s->stopping = 0;
        s->remain_main_pid = 0; s->remain_pgid = 0;
    }
    return 0;
}
/* ExecReload 执行面: active 且有 ExecReload 才多行顺序真跑;
 * 无 ExecReload / 未 active 确定失败不假成功 (try=1 时未
 * active 为 no-op 成功, 同 systemctl try-reload). */
static int uk_svc_reload(uk_kernel *k, uk_svc *s, int try_only) {
    int rc;
    if (s->state != 1) {
        if (try_only) return 0;
        uk_init_logf("service %s reload: not active", s->name);
        return -1;
    }
    if (!s->exec_reload[0]) {
        uk_init_logf("service %s reload: no ExecReload", s->name);
        return -1;
    }
    rc = uk_svc_run_multi(k, s, s->exec_reload, "ExecReload", 0);
    return rc == 0 ? 0 : -1;
}
static int uk_svc_stop(uk_kernel *k, uk_svc *s) {
    return uk_svc_stop2(k, s, 0);
}
/* phase44 .timer: 等待线程 50ms 切片查 gen/state/deadline,
 * stop/restart 递增 gen 取消在途等待不误触发; 到期拉起
 * Unit= 目标 (默认同名 .service), RemainAfterElapse=no
 * 到期后转 inactive, 否则保持 active (deadline 清零)。
 * OnBootSec 以 uk_init_boot_ms 为基准, 已过点立即到期。
 * phase46 OnCalendar 日历重复触发 + Persistent 戳文件
 * (/var/lib/systemd/timers/stamp-<名>.timer, 内容为上次
 * 到期墙钟 epoch; 启动时上次应到期点晚于戳即补触发,
 * 无戳只建戳不补)。phase47 随机延迟/合并窗见下。 */
/* phase46 Persistent 戳: memfs 上层真写 (guest 可读删,
 * persist 层落盘), 读走 uk_init_read_guest 上下层同源 */
static void uk_timer_stamp_path(uk_svc *s, char *out, size_t cap) {
    snprintf(out, cap, "/var/lib/systemd/timers/stamp-%s.timer",
             s->name);
}
static void uk_timer_stamp_write(uk_kernel *k, uk_svc *s,
                                 int64_t epoch) {
    char guest[160], mpath[192], text[32]; int32_t fi;
    uk_timer_stamp_path(s, guest, sizeof(guest));
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0)
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol, guest)
                                : k->curctx);
    if (fi < 0) return;
    snprintf(text, sizeof(text), "%lld\n", (long long)epoch);
    memcpy(k->files[fi].data, text, strlen(text));
    k->files[fi].len = (uint32_t)strlen(text);
    uk_file_touch(k, fi, 6);
}
/* phase47 RandomizedDelay 抽延迟: FNV-1a 名字哈希,
 * FixedRandomDelay=yes 每轮同值, 否则混入到期次数换抽;
 * 结果 [0, timer_randomized_ms]。AccuracySec 合并窗口
 * 模型取窗口末端 (systemd 允许窗内任意时刻到期)。 */
static int uk_timer_random_ms(uk_svc *s) {
    uint32_t h = 2166136261u; const char *p;
    if (s->timer_randomized_ms <= 0) return 0;
    for (p = s->name; *p; p++) {
        h ^= (uint8_t)*p; h *= 16777619u;
    }
    if (!s->timer_fixed_random)
        h ^= (uint32_t)(s->timer_elapse_n + 1) * 2654435761u;
    return (int)(h % (uint32_t)(s->timer_randomized_ms + 1));
}
static int64_t uk_timer_effective(uk_svc *s, int64_t raw) {
    int64_t eff = raw;
    if (!raw) { s->timer_random_delay_ms = 0; return 0; }
    if (s->timer_accuracy_ms > 0) eff += s->timer_accuracy_ms;
    s->timer_random_delay_ms = uk_timer_random_ms(s);
    return eff + s->timer_random_delay_ms;
}
typedef struct { uk_kernel *k; int svc; uint32_t gen; } uk_timer_arg;
static void *uk_timer_thread(void *op) {
    uk_timer_arg *a = (uk_timer_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    int64_t mono = -1, state_since = 0, cal_mono = -1;
    int64_t raw_seen = 0, eff_cand = 0; /* phase47 */
    int seen_state = -1;
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 50000000L};
        int64_t now, cand = 0;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->timer_gen != a->gen || s->state != 1) {
            uk_kern_release(); break;
        }
        now = uk_svc_now_ms();
        if (mono < 0) mono = s->timer_raw_deadline_ms;
        /* phase46 OnCalendar: 墙钟下次到期换算单调截止,
         * 到期后重算形成日历重复触发 */
        if (s->timer_cal_n > 0 && cal_mono < 0) {
            int64_t wall = (int64_t)time(NULL);
            int64_t nxt = uk_cal_next_svc(k, s, wall, 1);
            cal_mono = nxt ? now + (nxt - wall) * 1000 : 0;
        }
        /* phase45 OnUnitActive/InactiveSec: 观察目标状态
         * 转换时刻起算, 到期拉起后目标再转换重新武装,
         * 形成重复触发; 初始状态以 timer 启动观察起算。 */
        if (s->timer_on_unit_active_ms > 0 ||
            s->timer_on_unit_inactive_ms > 0) {
            char target[64]; uk_svc *d; int tstate;
            snprintf(target, sizeof(target), "%s",
                     s->timer_unit[0] ? s->timer_unit : s->name);
            d = uk_svc_find(k, target, 1);
            tstate = uk_svc_known(d) ? d->state : 0;
            if (tstate != seen_state) {
                seen_state = tstate; state_since = now;
            }
            if (tstate == 1 && s->timer_on_unit_active_ms > 0)
                cand = state_since + s->timer_on_unit_active_ms;
            if (tstate != 1 && s->timer_on_unit_inactive_ms > 0)
                cand = state_since + s->timer_on_unit_inactive_ms;
        }
        if (mono > 0 && (!cand || mono < cand)) cand = mono;
        if (cal_mono > 0 && (!cand || cal_mono < cand))
            cand = cal_mono;
        /* phase47: 原始到期点变化才重抽随机延迟/合并窗,
         * 同一到期点等待期有效截止稳定不漂移 */
        if (cand != raw_seen) {
            raw_seen = cand;
            eff_cand = uk_timer_effective(s, cand);
        }
        s->timer_deadline_ms = eff_cand;
        if (!eff_cand || now < eff_cand) {
            uk_kern_release(); continue;
        }
        if (mono > 0 && mono <= now) mono = 0;
        if (cal_mono > 0 && cal_mono <= now) cal_mono = -1;
        if (s->timer_persistent && s->timer_cal_n > 0)
            uk_timer_stamp_write(k, s, (int64_t)time(NULL));
        state_since = now; /* 目标未转换时按间隔重武装防忙触发 */
        s->timer_elapse_n++; raw_seen = 0; eff_cand = 0;
        s->timer_last_ms = now;
        s->timer_deadline_ms = 0;
        if (!s->timer_remain) s->state = 0;
        { char target[64]; uk_svc *d; size_t tl;
          snprintf(target, sizeof(target), "%s",
                   s->timer_unit[0] ? s->timer_unit : s->name);
          tl = strlen(target);
          if (tl > 8 && !strcmp(target + tl - 8, ".service"))
              target[tl - 8] = 0;
          uk_init_logf("timer %s elapsed: starting %s.service",
                       s->name, target);
          d = uk_svc_find(k, target, 1);
          if (!uk_svc_known(d)) {
              s->state = 2;
              uk_init_logf("timer %s target %s.service not found",
                           s->name, target);
          } else if (uk_svc_start(k, d) != 0)
              uk_init_logf("timer %s target %s.service "
                           "start failed", s->name, target);
        }
        if (s->state != 1 ||
            (s->timer_on_unit_active_ms <= 0 &&
             s->timer_on_unit_inactive_ms <= 0 &&
             s->timer_cal_n <= 0)) {
            uk_kern_release(); break;
        }
        uk_kern_release();
    }
    free(a);
    return NULL;
}
static int uk_timer_start(uk_kernel *k, uk_svc *s) {
    int64_t now, deadline = 0;
    uk_timer_arg *a; pthread_t thr;
    if (s->state == 1) return 0;
    if (s->config_invalid[0]) {
        s->state = 2;
        uk_init_logf("timer %s invalid config %s: refusing",
                     s->name, s->config_invalid);
        return -1;
    }
    if (s->timer_on_active_ms <= 0 && s->timer_on_boot_ms <= 0 &&
        s->timer_on_startup_ms <= 0 &&
        s->timer_on_unit_active_ms <= 0 &&
        s->timer_on_unit_inactive_ms <= 0 &&
        s->timer_cal_n <= 0) {
        s->state = 2;
        uk_init_logf("timer %s has no trigger: refusing", s->name);
        return -1;
    }
    now = uk_svc_now_ms();
    if (s->timer_on_active_ms > 0)
        deadline = now + s->timer_on_active_ms;
    if (s->timer_on_boot_ms > 0) {
        int64_t bd = uk_init_boot_ms + s->timer_on_boot_ms;
        if (bd < now) bd = now;
        if (!deadline || bd < deadline) deadline = bd;
    }
    if (s->timer_on_startup_ms > 0) {
        /* phase45: 服务管理器首次启动基准同 uk_init_boot_ms */
        int64_t bd = uk_init_boot_ms + s->timer_on_startup_ms;
        if (bd < now) bd = now;
        if (!deadline || bd < deadline) deadline = bd;
    }
    if (s->timer_cal_n > 0) {
        /* phase46 OnCalendar 首到期 + Persistent 补触发 */
        int64_t wall = (int64_t)time(NULL);
        int64_t nxt = uk_cal_next_svc(k, s, wall, 1);
        if (nxt) {
            int64_t cd = now + (nxt - wall) * 1000;
            if (!deadline || cd < deadline) deadline = cd;
        } else if (uk_cal_next_svc(k, s, wall + 1, -1) > 0) {
            /* phase47 @epoch 已过: 立即到期一次 (无下次) */
            deadline = now;
        }
        if (s->timer_persistent) {
            char guest[160], text[64];
            uk_timer_stamp_path(s, guest, sizeof(guest));
            if (uk_init_read_guest(k, guest, text,
                                   sizeof(text)) == 0) {
                int64_t stamp = strtoll(text, NULL, 10);
                int64_t prev = uk_cal_next_svc(k, s, wall + 1, -1);
                if (prev > stamp) {
                    deadline = now;
                    uk_init_logf("timer %s persistent: missed "
                                 "elapse, catching up", s->name);
                }
            } else
                uk_timer_stamp_write(k, s, wall);
        }
    }
    a = (uk_timer_arg *)malloc(sizeof(*a));
    if (!a) return -1;
    s->timer_gen++; if (!s->timer_gen) s->timer_gen = 1;
    s->state = 1; s->timer_raw_deadline_ms = deadline;
    s->timer_deadline_ms = uk_timer_effective(s, deadline);
    a->k = k; a->svc = (int)(s - uk_svcs); a->gen = s->timer_gen;
    if (pthread_create(&thr, NULL, uk_timer_thread, a) != 0) {
        free(a); s->state = 2; s->timer_deadline_ms = 0;
        s->timer_raw_deadline_ms = 0;
        return -1;
    }
    pthread_detach(thr);
    uk_init_logf("timer %s active: next elapse in %lldms -> "
                 "%s.service", s->name,
                 (long long)(deadline ? deadline - now :
                     (s->timer_on_unit_active_ms > 0 ?
                      s->timer_on_unit_active_ms :
                      s->timer_on_unit_inactive_ms)),
                 s->timer_unit[0] ? s->timer_unit : s->name);
    return 0;
}
static void uk_timer_stop(uk_svc *s) {
    s->timer_gen++; if (!s->timer_gen) s->timer_gen = 1;
    s->timer_deadline_ms = 0; s->timer_raw_deadline_ms = 0;
    if (s->state == 1) s->state = 0;
    uk_init_logf("timer %s stopped", s->name);
}
/* init-boot phase18 .socket: ListenStream unix 真监听 +
 * 连接触发 Service= 激活。watcher 50ms 切片查 pending,
 * 同 timer 线程锁口径 (kern 锁内 uk_svc_start, 启动序
 * 经包装登记在 socket 之后, 关机逆停先停服务后停
 * socket)。phase19: 监听 fd 经 LISTEN_FDS 传服务主进程
 * fd 3.. 真 accept 消费 pending, seen_pending 随消费
 * 回落重arm, 未消费旧连接不忙重启。stop 释放监听
 * 对象 (pending 连接随之断开同真内核) 并删 socket
 * 文件; guest 写/读/删面不削弱。 */
/* phase25: 单监听 pending 数同源 (watcher/status):
 * inet hostfd 以 poll POLLIN 计 0/1 (真队列深度宿主
 * 不暴露, 不伪造); unix stream npending, datagram
 * 队列段数。 */
static int uk_socket_pending(uk_svc *s, int q, uk_sock *ls) {
    if (ls->hostfd >= 0) {
        struct pollfd pfd;
        int pend;
        pfd.fd = ls->hostfd; pfd.events = POLLIN;
        pfd.revents = 0;
        pend = poll(&pfd, 1, 0) > 0 &&
               (pfd.revents & POLLIN) ? 1 : 0;
        /* phase25: guest UDP loopback 投递入队列面绕
         * hostfd (uk_udp_loopback_deliver), 队列段同计
         * pending 否则 watcher 永不触发。 */
        if (s->sock_type[q] == 2) {
            uk_sockseg *sg;
            for (sg = ls->head; sg; sg = sg->next) pend++;
        }
        return pend;
    }
    if (s->sock_type[q] == 2 || s->sock_type[q] == 6) {
        /* Init phase93: netlink 回复/组播段同 datagram
         * 队列段计 pending (无段不触发) */
        uk_sockseg *sg; int pend = 0;
        for (sg = ls->head; sg; sg = sg->next) pend++;
        return pend;
    }
    return ls->npending;
}
/* init-boot phase32: 单条 pending 同源 (watcher/status):
 * FIFO 以 pipe 字节数计 (数据到达触发, 服务读消费后
 * 回落重arm 同 socket 面); 其余走 uk_socket_pending。 */
static int uk_listen_pending_any(uk_kernel *k, uk_svc *s, int q) {
    /* Init phase91: ListenSpecial 无连接语义, 不触发
     * 激活 (fd 于服务启动时经 LISTEN_FDS 传递) */
    if (s->sock_type[q] == 5) return 0;
    /* Init phase94: mq 以队列消息数计 pending
     * (消息到达触发, 服务收消费后回落重arm) */
    if (s->sock_type[q] == 7) {
        uk_extra_state *es = (uk_extra_state *)k->sys_extra;
        return (es && s->sock_obj[q] >= 0 &&
                s->sock_obj[q] < UK_NMQ &&
                es->mq[s->sock_obj[q]].used)
                   ? (int)es->mq[s->sock_obj[q]].nmsg : 0;
    }
    if (s->sock_type[q] == 3)
        return (s->sock_obj[q] >= 0 &&
                s->sock_obj[q] < UK_NPIPE &&
                k->pipes[s->sock_obj[q]].used)
                   ? (int)k->pipes[s->sock_obj[q]].len : 0;
    if (s->sock_obj[q] >= 0 && s->sock_obj[q] < UK_NSOCK &&
        k->socks[s->sock_obj[q]].used)
        return uk_socket_pending(s, q, &k->socks[s->sock_obj[q]]);
    return 0;
}
/* init-boot phase37 Accept=yes: init 侧摘一条已接受连接
 * (unix pending 队首 / inet hostfd accept4), 回对象号,
 * pending 引用 (ref=1) 随之转 watcher; 无连接回 -1。
 * inet 对端地址/端口经出参供 REMOTE_ADDR/PORT。 */
static int uk_socket_accept_one(uk_kernel *k, uk_svc *s, int q,
                                char *remote_addr,
                                int *remote_port) {
    uk_sock *ls;
    remote_addr[0] = 0; *remote_port = -1;
    if (s->sock_obj[q] < 0 || s->sock_obj[q] >= UK_NSOCK ||
        !k->socks[s->sock_obj[q]].used)
        return -1;
    ls = &k->socks[s->sock_obj[q]];
    if (ls->hostfd >= 0) {
        struct sockaddr_storage sa; socklen_t sl = sizeof(sa);
        int hfd = accept4(ls->hostfd, (struct sockaddr *)&sa,
                          &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        int ao;
        if (hfd < 0) return -1;
        ao = uk_sock_alloc_obj(k, 1);
        if (ao < 0) { close(hfd); return -1; }
        k->socks[ao].family = ls->family;
        k->socks[ao].hostfd = hfd;
        k->socks[ao].connected = 1;
        k->socks[ao].protocol = ls->protocol;
        k->socks[ao].timestamping = ls->timestamping;
        k->socks[ao].pass_pktinfo = ls->pass_pktinfo;
        k->socks[ao].se_from_net = ls->se_from_net;
        k->socks[ao].passcred = ls->passcred;
        k->socks[ao].passsec = ls->passsec;
        snprintf(k->socks[ao].smack_label, 64, "%s",
                 ls->smack_label);
        snprintf(k->socks[ao].smack_ip_in, 64, "%s",
                 ls->smack_ip_in);
        snprintf(k->socks[ao].smack_ip_out, 64, "%s",
                 ls->smack_ip_out);
        snprintf(k->socks[ao].se_label,
                 sizeof(k->socks[ao].se_label), "%s",
                 ls->se_label);
        if (sa.ss_family == AF_INET) {
            struct sockaddr_in *in =
                (struct sockaddr_in *)&sa;
            const uint8_t *b =
                (const uint8_t *)&in->sin_addr;
            const uint8_t *pb =
                (const uint8_t *)&in->sin_port;
            snprintf(remote_addr, 64, "%u.%u.%u.%u",
                     b[0], b[1], b[2], b[3]);
            *remote_port = (pb[0] << 8) | pb[1];
        } else if (sa.ss_family == AF_INET6) {
            struct sockaddr_in6 *in6 =
                (struct sockaddr_in6 *)&sa;
            const uint8_t *b =
                (const uint8_t *)&in6->sin6_addr;
            const uint8_t *pb =
                (const uint8_t *)&in6->sin6_port;
            snprintf(remote_addr, 64,
                     "%x:%x:%x:%x:%x:%x:%x:%x",
                     (b[0] << 8) | b[1], (b[2] << 8) | b[3],
                     (b[4] << 8) | b[5], (b[6] << 8) | b[7],
                     (b[8] << 8) | b[9], (b[10] << 8) | b[11],
                     (b[12] << 8) | b[13],
                     (b[14] << 8) | b[15]);
            *remote_port = (pb[0] << 8) | pb[1];
        }
        return ao;
    }
    while (ls->npending > 0) {
        int ao = ls->pending[0];
        uint32_t agen = ls->pending_gen[0];
        memmove(ls->pending, ls->pending + 1,
                sizeof(int) * (size_t)(ls->npending - 1));
        memmove(ls->pending_gen, ls->pending_gen + 1,
                sizeof(uint32_t) * (size_t)(ls->npending - 1));
        ls->npending--;
        if (ao >= 0 && ao < UK_NSOCK && k->socks[ao].used &&
            k->socks[ao].gen == agen) {
            uk_service_waiters(k);
            return ao;
        }
    }
    return -1;
}
/* init-boot phase37: 为一条已接受连接 spawn 模板实例
 * <socket 名>@<序号>.service; MaxConnections 同时上限
 * 超限拒绝连接响亮登记; 实例未知/启动失败关连接不漏。 */
static void uk_socket_spawn_instance(uk_kernel *k, uk_svc *s,
                                     int ao,
                                     const char *remote_addr,
                                     int remote_port) {
    char inst[64]; uk_svc *d; int i, active = 0;
    size_t nl = strlen(s->name);
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *o = &uk_svcs[i];
        if (o->used && uk_svc_kind(o) == 0 &&
            o->state == 1 && !strncmp(o->name, s->name, nl) &&
            o->name[nl] == '@')
            active++;
    }
    if (active >= s->sock_max_conn) {
        uk_init_logf("socket %s connection refused: "
                     "MaxConnections=%d active=%d",
                     s->name, s->sock_max_conn, active);
        if (--k->socks[ao].ref <= 0) uk_sock_obj_free(k, ao);
        return;
    }
    /* init-boot phase38: MaxConnectionsPerSource= 每源 IP
     * 同时实例上限; unix 连接无源地址不计 (systemd 口径
     * 只对 IP socket), 拒绝不消费实例序号。 */
    if (s->sock_max_conn_per_source > 0 && remote_addr[0]) {
        int per = 0;
        for (i = 0; i < UK_NSVC; i++) {
            uk_svc *o = &uk_svcs[i];
            if (o->used && uk_svc_kind(o) == 0 &&
                o->state == 1 &&
                !strncmp(o->name, s->name, nl) &&
                o->name[nl] == '@' &&
                !strcmp(o->accept_remote_addr, remote_addr))
                per++;
        }
        if (per >= s->sock_max_conn_per_source) {
            uk_init_logf("socket %s connection refused: "
                         "MaxConnectionsPerSource=%d "
                         "source=%s active=%d",
                         s->name,
                         s->sock_max_conn_per_source,
                         remote_addr, per);
            if (--k->socks[ao].ref <= 0)
                uk_sock_obj_free(k, ao);
            return;
        }
    }
    snprintf(inst, sizeof(inst), "%s@%d", s->name,
             ++s->sock_accept_seq);
    d = uk_svc_find(k, inst, 1);
    if (!d) {
        /* init-boot phase39: 无空槽且无可回收实例
         * (如 CollectMode=inactive 的 failed 占满),
         * 与模板缺失分开响亮登记, 连接关闭不漏。 */
        uk_init_logf("socket %s instance %s.service "
                     "instance slot table full",
                     s->name, inst);
        if (--k->socks[ao].ref <= 0) uk_sock_obj_free(k, ao);
        return;
    }
    if (!uk_svc_known(d)) {
        uk_init_logf("socket %s activation template "
                     "%s@.service not found", s->name, s->name);
        if (--k->socks[ao].ref <= 0) uk_sock_obj_free(k, ao);
        return;
    }
    d->accept_conn_obj = ao;
    d->accept_fds_inst = s->sock_accept_fds; /* Init phase95 */
    snprintf(d->accept_conn_name, sizeof(d->accept_conn_name),
             "%s", s->sock_fdname[0] ? s->sock_fdname : "");
    if (!d->accept_conn_name[0])
        snprintf(d->accept_conn_name,
                 sizeof(d->accept_conn_name), "%s.socket",
                 s->name);
    snprintf(d->accept_remote_addr,
             sizeof(d->accept_remote_addr), "%s", remote_addr);
    d->accept_remote_port = remote_port;
    uk_init_logf("socket %s connection: starting %s.service",
                 s->name, inst);
    if (uk_svc_start(k, d) != 0)
        uk_init_logf("socket %s instance %s.service "
                     "start failed", s->name, inst);
    /* spawn 安装已 +ref (或失败未装): watcher 放 pending
     * 引用, 未消费的 accept_conn_obj 一并清防重装。 */
    d->accept_conn_obj = -1;
    if (k->socks[ao].used && --k->socks[ao].ref <= 0)
        uk_sock_obj_free(k, ao);
}
static void uk_socket_release_all(uk_kernel *k, uk_svc *s,
                                  int remove_files);
/* Init phase90: 记一次触发, 回 0 放行 / -1 超限。
 * 未配置 (burst 或 interval 为 0) 不计数不限流;
 * 窗口锚为首触发时刻, 过期重置锚与计数。超限
 * 当次计入 TriggerCount (burst+1 可见)。 */
static int uk_socket_trigger_hit(uk_svc *s) {
    int64_t now;
    if (s->sock_trigger_burst <= 0 ||
        s->sock_trigger_interval_ms <= 0)
        return 0;
    now = uk_svc_now_ms();
    if (!s->sock_trig_window_ms ||
        now - s->sock_trig_window_ms >=
            s->sock_trigger_interval_ms) {
        s->sock_trig_window_ms = now;
        s->sock_trig_count = 0;
    }
    s->sock_trig_count++;
    return s->sock_trig_count > s->sock_trigger_burst
               ? -1 : 0;
}
/* Init phase90: 超限收尾 (watcher 线程内调用):
 * socket 进 failed、gen 递增令 watcher 退出、
 * 释放监听对象 (RemoveOnStop 同 stop 口径)。 */
static void uk_socket_trigger_fail(uk_kernel *k, uk_svc *s) {
    uk_init_logf("socket %s trigger limit hit "
                 "(TriggerLimitBurst=%d in %dms): "
                 "entering failed state",
                 s->name, s->sock_trigger_burst,
                 s->sock_trigger_interval_ms);
    s->sock_gen++; if (!s->sock_gen) s->sock_gen = 1;
    uk_socket_release_all(k, s, s->sock_remove_on_stop);
    s->state = 2;
    snprintf(s->result, sizeof(s->result),
             "trigger-limit-hit");
}
typedef struct { uk_kernel *k; int svc; uint32_t gen; } uk_sock_arg;
static void *uk_socket_thread(void *op) {
    uk_sock_arg *a = (uk_sock_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 50000000L};
        uk_sock *ls;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->sock_gen != a->gen || s->state != 1) {
            uk_kern_release(); break;
        }
        /* phase19/20: 任一监听 pending 回升触发; accept
         * 消费后 seen 回落重arm, 未消费旧连接不忙重启 */
        { int q, trig = 0, trig_fail = 0;
          for (q = 0; q < s->sock_nlisten && !trig_fail;
               q++) {
              (void)ls;
              /* init-boot phase37: Accept=yes stream 条目
               * 逐连接摘队 spawn 模板实例; datagram/FIFO
               * 忽略 Accept= 走下方单服务触发。 */
              if (s->sock_accept &&
                  (s->sock_type[q] == 1 ||
                   s->sock_type[q] == 4)) { /* Init phase89 */
                  int ao; char raddr[64]; int rport;
                  while ((ao = uk_socket_accept_one(
                              k, s, q, raddr, &rport)) >= 0) {
                      /* Init phase90: 逐连接计触发, 超限
                       * 关当次连接不 spawn 并整单元失败 */
                      if (uk_socket_trigger_hit(s) != 0) {
                          if (k->socks[ao].used &&
                              --k->socks[ao].ref <= 0)
                              uk_sock_obj_free(k, ao);
                          trig_fail = 1;
                          break;
                      }
                      uk_socket_spawn_instance(k, s, ao,
                                               raddr, rport);
                  }
                  s->sock_seen_pending[q] = 0;
                  continue;
              }
              { int pend = uk_listen_pending_any(k, s, q);
                /* init-boot phase32 FIFO 同面 */
                if (pend < s->sock_seen_pending[q])
                    s->sock_seen_pending[q] = pend;
                if (pend > s->sock_seen_pending[q]) {
                    s->sock_seen_pending[q] = pend;
                    trig = 1;
                }
              }
          }
          /* Init phase90: 单服务触发同计一次, 超限不
           * 拉起目标整单元失败 (Accept 面已置 trig_fail) */
          if (trig && !trig_fail &&
              uk_socket_trigger_hit(s) != 0)
              trig_fail = 1;
          if (trig_fail)
              uk_socket_trigger_fail(k, s);
          else if (trig) {
            char target[64]; uk_svc *d; size_t tl;
            snprintf(target, sizeof(target), "%s",
                     s->sock_service[0] ? s->sock_service
                                        : s->name);
            tl = strlen(target);
            if (tl > 8 && !strcmp(target + tl - 8, ".service"))
                target[tl - 8] = 0;
            d = uk_svc_find(k, target, 1);
            if (!uk_svc_known(d)) {
                uk_init_logf("socket %s activation target "
                             "%s.service not found",
                             s->name, target);
            } else if (d->state != 1) {
                uk_init_logf("socket %s connection: starting "
                             "%s.service", s->name, target);
                if (uk_svc_start(k, d) != 0)
                    uk_init_logf("socket %s target %s.service "
                                 "start failed",
                                 s->name, target);
            }
          }
        }
        uk_kern_release();
    }
    free(a);
    return NULL;
}
/* phase22: SocketUser/SocketGroup 启动期解析: 数字直通
 * (0..2000000000), 名字查 guest /etc/passwd|/etc/group
 * 第三字段; 未知/越界响亮失败不建 socket 文件 (systemd
 * 口径), 缺省 root=0。每次 start 重解析 (passwd 可变)。 */
static int uk_sock_resolve_id(uk_kernel *k, const char *name,
                              int is_grp, int *out) {
    char buf[8192], *p;
    size_t nl;
    if (!name[0]) { *out = 0; return 0; }
    { const char *q; int numeric = 1;
      for (q = name; *q; q++)
          if (*q < '0' || *q > '9') numeric = 0;
      if (numeric) {
          char *end; long n = strtol(name, &end, 10);
          if (*end || n < 0 || n > 2000000000L) return -1;
          *out = (int)n; return 0;
      }
    }
    if (uk_init_read_guest(k, is_grp ? "/etc/group"
                                     : "/etc/passwd",
                           buf, sizeof(buf)) != 0)
        return -1;
    nl = strlen(name);
    for (p = buf; *p; ) {
        char *eol = strchr(p, '\n'), *c1, *c2;
        if (eol) *eol = 0;
        c1 = strchr(p, ':');
        if (c1 && (size_t)(c1 - p) == nl &&
            !strncmp(p, name, nl) &&
            (c2 = strchr(c1 + 1, ':')) != NULL) {
            char *end; long n = strtol(c2 + 1, &end, 10);
            if (end != c2 + 1 && (*end == ':' || !*end) &&
                n >= 0 && n <= 2000000000L) {
                *out = (int)n; return 0;
            }
            return -1;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -1;
}
static int uk_socket_resolve_owner(uk_kernel *k, uk_svc *s) {
    if (uk_sock_resolve_id(k, s->sock_user, 0,
                           &s->sock_uid) != 0) {
        uk_init_logf("socket %s unknown SocketUser=%s: "
                     "refusing", s->name, s->sock_user);
        s->sock_uid = -1; return -1;
    }
    if (uk_sock_resolve_id(k, s->sock_group, 1,
                           &s->sock_gid) != 0) {
        uk_init_logf("socket %s unknown SocketGroup=%s: "
                     "refusing", s->name, s->sock_group);
        s->sock_gid = -1; return -1;
    }
    return 0;
}
/* Init phase92: 逐级建缺失父目录 (DirectoryMode,
 * 缺省 0755, 属主 SocketUser/Group); 已存在目录
 * (含下层) 不改 mode, 分量为非目录响亮拒。 */
static int uk_sock_ensure_parent(uk_kernel *k, uk_svc *s,
                                 const char *path) {
    char parent[128], prefix[128], *sl;
    size_t i, pl;
    snprintf(parent, sizeof(parent), "%s", path);
    sl = strrchr(parent, '/');
    if (!sl || sl == parent) return 0; /* 父为根 */
    *sl = 0;
    pl = strlen(parent);
    for (i = 1; i <= pl; i++) {
        char mpath[192]; int32_t fi;
        if (i < pl && parent[i] != '/') continue;
        snprintf(prefix, sizeof(prefix), "%.*s", (int)i,
                 parent);
        if (uk_is_dir_guest(k, prefix)) continue;
        uk_memfs_path(k, prefix, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0 ||
            (!uk_persist_whiteouted(k, prefix) &&
             uk_persist_lower_exists(k, mpath))) {
            uk_init_logf("socket %s listen %s parent %s "
                         "not directory: refusing",
                         s->name, path, prefix);
            return -1;
        }
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol,
                                                    prefix)
                                : k->curctx);
        if (fi < 0) return -1;
        k->files[fi].mode = 0040000u | (uint32_t)(
            s->sock_dir_mode >= 0 ? s->sock_dir_mode : 0755);
        k->files[fi].uid = (uint32_t)(s->sock_uid >= 0
                                          ? s->sock_uid : 0);
        k->files[fi].gid = (uint32_t)(s->sock_gid >= 0
                                          ? s->sock_gid : 0);
        k->files[fi].len = 0;
        uk_persist_opaque_dir(k, mpath);
        (void)uk_persist_sync_idx(k, fi);
    }
    return 0;
}
/* Init phase92: Symlinks= 绑定后真建符号链接指向
 * 唯一文件系统监听路径 (多/无文件系统监听响亮拒
 * 不猜目标); 链接父目录同 DirectoryMode 建, 既有
 * 同目标链接复用, 非链接/异目标/下层既有响亮拒
 * 不覆盖。 */
static int uk_sock_make_symlinks(uk_kernel *k, uk_svc *s) {
    const char *target = NULL;
    int q, i, nfs = 0;
    if (!s->sock_nsymlinks) return 0;
    for (q = 0; q < s->sock_nlisten; q++)
        if (s->sock_listen[q][0] == '/' &&
            s->sock_type[q] != 5 &&
            s->sock_type[q] != 7) { /* Init phase94 */
            target = s->sock_listen[q]; nfs++;
        }
    if (nfs != 1) {
        uk_init_logf("socket %s Symlinks requires exactly "
                     "one filesystem listen address (%d): "
                     "refusing", s->name, nfs);
        return -1;
    }
    for (i = 0; i < s->sock_nsymlinks; i++) {
        char mpath[192]; int32_t fi;
        const char *link = s->sock_symlinks[i];
        if (uk_sock_ensure_parent(k, s, link) != 0)
            return -1;
        uk_memfs_path(k, link, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0) {
            if ((k->files[fi].mode & 0170000u) == 0120000u &&
                k->files[fi].len == strlen(target) &&
                !memcmp(k->files[fi].data, target,
                        k->files[fi].len))
                continue; /* 同目标复用 */
            uk_init_logf("socket %s symlink %s exists: "
                         "refusing", s->name, link);
            return -1;
        }
        if (!uk_persist_whiteouted(k, link) &&
            uk_persist_lower_exists(k, mpath)) {
            uk_init_logf("socket %s symlink %s exists in "
                         "lower: refusing", s->name, link);
            return -1;
        }
        fi = uk_file_new(k, mpath,
                         k->pol ? uk_label_for_path(k->pol,
                                                    link)
                                : k->curctx);
        if (fi < 0) return -1;
        k->files[fi].mode = 0120777u;
        k->files[fi].uid = (uint32_t)(s->sock_uid >= 0
                                          ? s->sock_uid : 0);
        k->files[fi].gid = (uint32_t)(s->sock_gid >= 0
                                          ? s->sock_gid : 0);
        if (uk_file_ensure(&k->files[fi],
                           (uint32_t)strlen(target) + 1) != 0)
            return -1;
        snprintf((char *)k->files[fi].data, UK_FILESZ,
                 "%s", target);
        k->files[fi].len = (uint32_t)strlen(target);
        (void)uk_persist_sync_idx(k, fi);
    }
    return 0;
}
/* phase20: 单监听建对象 (start 逐条调用, 失败由调用面
 * 回滚已建条); mode 应用于 socket 文件 (缺省 0666) */
static int uk_socket_listen_one(uk_kernel *k, uk_svc *s, int idx) {
    int abstract, oi; uk_sock *ls;
    char path[128];
    /* Init phase91: ListenSpecial 真打开特殊文件
     * (systemd.socket(5) O_RDWR|O_NONBLOCK|O_CLOEXEC
     * 打开面, 本面 fd 传递时清 CLOEXEC 同 LISTEN_FDS
     * 口径): 合成设备 /dev/null|zero|full|random|
     * urandom 记 dev 码; guest 文件节点真持有条目;
     * 下层 rootfs 普通文件物化上层节点并载入内容
     * (overlay 同 guest 写面, 上限 16MiB 响亮拒);
     * 不存在/whiteout 遮蔽/目录响亮拒不假装持有。 */
    if (s->sock_type[idx] == 5) {
        static const char *devs[5] = {"/dev/null",
            "/dev/zero", "/dev/full", "/dev/random",
            "/dev/urandom"};
        char mpath[192], host[512]; int32_t fi; int d;
        snprintf(path, sizeof(path), "%s",
                 s->sock_listen[idx]);
        for (d = 0; d < 5; d++)
            if (!strcmp(path, devs[d])) {
                s->sock_obj[idx] = d;
                s->sock_file[idx] = -1;
                s->sock_seen_pending[idx] = 0;
                return 0;
            }
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) {
            struct stat st; FILE *fp;
            if (uk_persist_whiteouted(k, path) ||
                uk_host_resolve(k, path, host,
                                sizeof(host), 1) != 0 ||
                stat(host, &st) != 0 ||
                !S_ISREG(st.st_mode) ||
                st.st_size > 16 * 1024 * 1024) {
                uk_init_logf("socket %s listen special %s "
                             "cannot open: refusing",
                             s->name, path);
                return -1;
            }
            fi = uk_file_new(k, mpath,
                             k->pol ? uk_label_for_path(
                                          k->pol, path)
                                    : k->curctx);
            if (fi < 0) return -1;
            if (uk_file_ensure(&k->files[fi],
                               (uint32_t)st.st_size + 1) != 0)
                return -1;
            fp = fopen(host, "rb");
            if (!fp) return -1;
            k->files[fi].len = (uint32_t)fread(
                k->files[fi].data, 1, (size_t)st.st_size, fp);
            fclose(fp);
            k->files[fi].mode = 0100000u |
                (uint32_t)(st.st_mode & 07777);
            k->files[fi].uid = (uint32_t)st.st_uid;
            k->files[fi].gid = (uint32_t)st.st_gid;
        }
        if ((k->files[fi].mode & 0170000u) == 0040000u) {
            uk_init_logf("socket %s listen special %s is "
                         "directory: refusing", s->name, path);
            return -1;
        }
        s->sock_obj[idx] = -1;
        s->sock_file[idx] = fi;
        s->sock_seen_pending[idx] = 0;
        return 0;
    }
    /* Init phase93: ListenNetlink 真建 guest AF_NETLINK
     * 对象并 bind (SOCK_RAW, nl_groups=group, port id
     * 自动分配冲突递增同 uk_nl_autobind); guest 内核
     * 仅 NETLINK_ROUTE(0) 进程内回答, 其余 protocol
     * 响亮失败不冒充 (同 guest socket() 面口径)。
     * 服务经 LISTEN_FDS 得 fd 真请求/真回复。 */
    if (s->sock_type[idx] == 6) {
        if (s->sock_port[idx] != 0) {
            uk_init_logf("socket %s listen netlink %s "
                         "protocol %d unsupported: refusing",
                         s->name, s->sock_listen[idx],
                         s->sock_port[idx]);
            return -1;
        }
        oi = uk_sock_alloc_obj(k, 3);
        if (oi < 0) return -1;
        ls = &k->socks[oi];
        ls->family = UK_AF_NETLINK;
        ls->protocol = 0;
        ls->owner_uid = (uint32_t)(s->sock_uid >= 0
                                   ? s->sock_uid : 0);
        ls->owner_gid = (uint32_t)(s->sock_gid >= 0
                                   ? s->sock_gid : 0);
        uk_nl_autobind(k, ls);
        ls->nl_groups = s->sock_nl_group[idx];
        s->sock_obj[idx] = oi;
        s->sock_file[idx] = -1;
        s->sock_seen_pending[idx] = 0;
        return 0;
    }
    /* Init phase94: ListenMessageQueue 真建 guest
     * POSIX mq 对象 (同 mq_open O_CREAT 面单源:
     * 已有同名队列复用且 attr 不改, 新建按
     * MaxMessages/MessageSize 缺省 10/8192,
     * mode=SocketMode 缺省 0600, SocketUser/Group
     * 属主); 单元持 ref, 服务经 LISTEN_FDS 得
     * mq fd 真收, /dev/mqueue/<name> 文件面同源。 */
    if (s->sock_type[idx] == 7) {
        uk_extra_state *es = uk_extra(k);
        int qi;
        if (!es) return -1;
        for (qi = 0; qi < UK_NMQ; qi++)
            if (es->mq[qi].used &&
                !es->mq[qi].unlink_pending &&
                !strcmp(es->mq[qi].name, s->sock_listen[idx]))
                break;
        if (qi == UK_NMQ) {
            for (qi = 0; qi < UK_NMQ; qi++)
                if (!es->mq[qi].used) break;
            if (qi == UK_NMQ) {
                uk_init_logf("socket %s listen messagequeue "
                             "%s no mq slot: refusing",
                             s->name, s->sock_listen[idx]);
                return -1;
            }
            ukx_mq_clear_msgs(es, qi);
            memset(&es->mq[qi], 0, sizeof(es->mq[qi]));
            es->mq[qi].used = 1;
            snprintf(es->mq[qi].name, sizeof(es->mq[qi].name),
                     "%s", s->sock_listen[idx]);
            es->mq[qi].maxmsg = s->sock_mq_maxmsg > 0
                ? (uint32_t)s->sock_mq_maxmsg : 10;
            es->mq[qi].msgsize = s->sock_mq_msgsize > 0
                ? (uint32_t)s->sock_mq_msgsize
                : UK_MQ_MSGSIZE_MAX;
            es->mq[qi].mode = (uint32_t)(
                s->sock_mode >= 0 ? s->sock_mode : 0600);
            es->mq[qi].uid = (uint32_t)(s->sock_uid >= 0
                                        ? s->sock_uid : 0);
            es->mq[qi].gid = (uint32_t)(s->sock_gid >= 0
                                        ? s->sock_gid : 0);
        }
        es->mq[qi].ref++;
        s->sock_obj[idx] = qi;
        s->sock_file[idx] = -1;
        s->sock_seen_pending[idx] = 0;
        return 0;
    }
    /* init-boot phase32: ListenFIFO 真建 guest FIFO 节点
     * (memfs 0010000|SocketMode, SocketUser/Group 属主)
     * + pipe 后备, 单元以 O_RDWR 口径持有 (readers/
     * writers 各 +1, 写者 open 不 ENXIO/不阻塞, 服务
     * fd3 同 pipe 真读); PipeSize 真设逻辑容量 (页
     * 取整, 超物理 64KiB 响亮失败不冒充)。既有非
     * FIFO 节点/父目录缺失响亮拒 (systemd 口径)。 */
    if (s->sock_type[idx] == 3) {
        char parent[128], mpath[192], *sl;
        int32_t fi; int pi;
        snprintf(path, sizeof(path), "%s", s->sock_listen[idx]);
        snprintf(parent, sizeof(parent), "%s", path);
        sl = strrchr(parent, '/');
        if (sl && sl != parent) *sl = 0;
        else snprintf(parent, sizeof(parent), "/");
        /* Init phase92: 缺失父目录按 DirectoryMode 建 */
        if (uk_sock_ensure_parent(k, s, path) != 0)
            return -1;
        if (s->sock_pipe_size > UK_PIPE_CAP) {
            uk_init_logf("socket %s PipeSize=%lld exceeds "
                         "pipe capacity %d: refusing",
                         s->name, s->sock_pipe_size,
                         UK_PIPE_CAP);
            return -1;
        }
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0 &&
            (k->files[fi].mode & 0170000u) != 0010000u) {
            uk_init_logf("socket %s listen %s exists not fifo: "
                         "refusing", s->name, path);
            return -1;
        }
        if (fi < 0) {
            fi = uk_file_new(k, mpath,
                             k->pol ? uk_label_for_path(k->pol,
                                                        path)
                                    : k->curctx);
            if (fi < 0) return -1;
        }
        k->files[fi].mode = 0010000u |
            (uint32_t)(s->sock_mode >= 0 ? s->sock_mode : 0666);
        k->files[fi].uid = (uint32_t)(s->sock_uid >= 0
                                          ? s->sock_uid : 0);
        k->files[fi].gid = (uint32_t)(s->sock_gid >= 0
                                          ? s->sock_gid : 0);
        k->files[fi].len = 0;
        pi = k->files[fi].fifo_pipe
                 ? (int)k->files[fi].fifo_pipe - 1 : -1;
        if (pi >= 0 && (pi >= UK_NPIPE || !k->pipes[pi].used))
            pi = -1;
        if (pi < 0) {
            for (pi = 0; pi < UK_NPIPE; pi++)
                if (!k->pipes[pi].used) break;
            if (pi >= UK_NPIPE) return -1;
            memset(&k->pipes[pi], 0, sizeof(uk_pipe));
            k->pipes[pi].used = 1;
            k->files[fi].fifo_pipe = (uint32_t)pi + 1;
        }
        if (s->sock_pipe_size > 0) {
            uint32_t want = ((uint32_t)s->sock_pipe_size +
                             4095u) & ~4095u;
            if (k->pipes[pi].len > want) {
                uk_init_logf("socket %s PipeSize=%lld below "
                             "queued %u: refusing", s->name,
                             s->sock_pipe_size,
                             k->pipes[pi].len);
                return -1;
            }
            k->pipes[pi].cap = want;
        }
        k->pipes[pi].readers++;
        k->pipes[pi].writers++;
        s->sock_obj[idx] = pi;
        s->sock_file[idx] = fi;
        s->sock_seen_pending[idx] =
            (int)k->pipes[pi].len;
        return 0;
    }
    /* phase25: inet 形真宿主 socket bind/listen, 对象
     * hostfd 转发面同 guest AF_INET socket; 服务经
     * LISTEN_FDS fd 真 accept/recvfrom。bind 冲突/权限
     * 响亮失败回滚, 不假装监听。SocketUser/Group 只
     * 登记 owner 面 (inet 无文件属主)。 */
    if (s->sock_family[idx] == 2 || s->sock_family[idx] == 10) {
        int fam = s->sock_family[idx];
        int type = s->sock_type[idx] == 2 ? 2 : 1;
        struct sockaddr_storage sa; socklen_t sl;
        int hfd, one = 1;
        memset(&sa, 0, sizeof(sa));
        if (fam == 2) {
            struct sockaddr_in *in = (struct sockaddr_in *)&sa;
            const char *colon = strrchr(s->sock_listen[idx], ':');
            in->sin_family = AF_INET;
            in->sin_port = htons((uint16_t)s->sock_port[idx]);
            in->sin_addr.s_addr = htonl(INADDR_ANY);
            if (colon) {
                char host[64];
                size_t hl = (size_t)(colon - s->sock_listen[idx]);
                if (hl >= sizeof(host)) return -1;
                memcpy(host, s->sock_listen[idx], hl);
                host[hl] = 0;
                if (inet_pton(AF_INET, host, &in->sin_addr) != 1)
                    return -1;
            }
            sl = sizeof(*in);
        } else {
            struct sockaddr_in6 *in6 =
                (struct sockaddr_in6 *)&sa;
            const char *rb = strchr(s->sock_listen[idx], ']');
            char host[64]; size_t hl;
            if (!rb) return -1;
            hl = (size_t)(rb - s->sock_listen[idx] - 1);
            if (hl >= sizeof(host)) return -1;
            memcpy(host, s->sock_listen[idx] + 1, hl);
            host[hl] = 0;
            in6->sin6_family = AF_INET6;
            in6->sin6_port = htons((uint16_t)s->sock_port[idx]);
            if (inet_pton(AF_INET6, host, &in6->sin6_addr) != 1)
                return -1;
            sl = sizeof(*in6);
        }
        oi = uk_sock_alloc_obj(k, type);
        if (oi < 0) return -1;
        ls = &k->socks[oi];
        /* init-boot phase30: SocketProtocol 选 inet
         * protocol (udplite=136/sctp=132/mptcp=262,
         * 宿主探针钉版: udplite 只 datagram、mptcp 只
         * stream、sctp 本宿主 EPROTONOSUPPORT 响亮失败
         * 不假装); mptcp-auto 不支持时回落默认 TCP/UDP。
         * 实际 protocol 登记对象供 SO_PROTOCOL 同源。 */
        { int proto = s->sock_protocol == 1 ? 136 :
                      s->sock_protocol == 2 ? 132 :
                      s->sock_protocol >= 3 ? 262 : 0;
          hfd = socket(fam, type | SOCK_NONBLOCK | SOCK_CLOEXEC,
                       proto);
          if (hfd < 0 && s->sock_protocol == 4 &&
              (errno == EPROTONOSUPPORT || errno == EINVAL)) {
              proto = 0;
              hfd = socket(fam,
                           type | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           0);
          }
          ls->protocol = proto; }
        if (hfd < 0) {
            uk_init_logf("socket %s listen %s socket failed: %s",
                         s->name, s->sock_listen[idx],
                         strerror(errno));
            uk_sock_obj_free(k, oi);
            return -1;
        }
        ls->family = fam; ls->hostfd = hfd;
        ls->timestamping = s->sock_timestamping; /* phase30 */
        setsockopt(hfd, SOL_SOCKET, SO_REUSEADDR, &one,
                   sizeof(one));
        /* phase26: 三选项真 setsockopt (bind 前)。
         * BindIPv6Only default 不设随内核 (旧面恒 V6ONLY=1
         * 纠正为 systemd 口径); both=0 / ipv6-only=1。
         * FreeBind 非本地地址可绑; ReusePort 同址多监听。
         * setsockopt 失败响亮拒不假装已应用。 */
        {
            int bad = 0, zero = 0;
#ifndef IP_FREEBIND
#define IP_FREEBIND 15
#endif
#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif
#ifndef SO_REUSEPORT
#define SO_REUSEPORT 15
#endif
#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
            if (fam == 10 && s->sock_bind_v6only == 1)
                bad |= setsockopt(hfd, IPPROTO_IPV6,
                                  IPV6_V6ONLY, &zero,
                                  sizeof(zero)) != 0;
            else if (fam == 10 && s->sock_bind_v6only == 2)
                bad |= setsockopt(hfd, IPPROTO_IPV6,
                                  IPV6_V6ONLY, &one,
                                  sizeof(one)) != 0;
            if (s->sock_free_bind)
                bad |= setsockopt(hfd,
                                  fam == 10 ? IPPROTO_IPV6
                                            : IPPROTO_IP,
                                  fam == 10 ? IPV6_FREEBIND
                                            : IP_FREEBIND,
                                  &one, sizeof(one)) != 0;
            if (s->sock_reuse_port)
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  SO_REUSEPORT, &one,
                                  sizeof(one)) != 0;
            /* phase27: Broadcast/KeepAlive 全 inet 面;
             * NoDelay 只 TCP stream (datagram 设 TCP 选项
             * ENOPROTOOPT, systemd 同只 stream 面);
             * BindToDevice 不存在设备 ENODEV 响亮失败。 */
            if (s->sock_broadcast)
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  SO_BROADCAST, &one,
                                  sizeof(one)) != 0;
            if (s->sock_keep_alive)
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  SO_KEEPALIVE, &one,
                                  sizeof(one)) != 0;
            if (s->sock_no_delay && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_NODELAY, &one,
                                  sizeof(one)) != 0;
            if (s->sock_bind_device[0])
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  SO_BINDTODEVICE,
                                  s->sock_bind_device,
                                  strlen(s->sock_bind_device))
                       != 0;
            /* phase28: 缓冲全 inet 面 (内核翻倍/封顶随
             * 宿主); KeepAliveTimeSec 只 TCP stream 面
             * (datagram 设 TCP 选项 ENOPROTOOPT 宿主探针
             * 钉版, 不冒充已设); IPTTL/IP TOS v4 用
             * IP_TTL/IP_TOS, v6 用 UNICAST_HOPS/TCLASS;
             * Priority SO_PRIORITY (7..15 需 CAP, 无权
             * EPERM 响亮失败不假装)。 */
#ifndef TCP_KEEPIDLE
#define TCP_KEEPIDLE 4
#endif
#ifndef IP_TTL
#define IP_TTL 2
#endif
#ifndef IP_TOS
#define IP_TOS 1
#endif
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 16
#endif
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 67
#endif
#ifndef SO_PRIORITY
#define SO_PRIORITY 12
#endif
            if (s->sock_send_buffer)
                bad |= setsockopt(hfd, SOL_SOCKET, SO_SNDBUF,
                                  &s->sock_send_buffer,
                                  sizeof(int)) != 0;
            if (s->sock_recv_buffer)
                bad |= setsockopt(hfd, SOL_SOCKET, SO_RCVBUF,
                                  &s->sock_recv_buffer,
                                  sizeof(int)) != 0;
            if (s->sock_keep_alive_time && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_KEEPIDLE,
                                  &s->sock_keep_alive_time,
                                  sizeof(int)) != 0;
            if (s->sock_ip_ttl)
                bad |= setsockopt(hfd,
                                  fam == 10 ? IPPROTO_IPV6
                                            : IPPROTO_IP,
                                  fam == 10 ? IPV6_UNICAST_HOPS
                                            : IP_TTL,
                                  &s->sock_ip_ttl,
                                  sizeof(int)) != 0;
            if (s->sock_ip_tos >= 0)
                bad |= setsockopt(hfd,
                                  fam == 10 ? IPPROTO_IPV6
                                            : IPPROTO_IP,
                                  fam == 10 ? IPV6_TCLASS
                                            : IP_TOS,
                                  &s->sock_ip_tos,
                                  sizeof(int)) != 0;
            if (s->sock_priority >= 0)
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  SO_PRIORITY,
                                  &s->sock_priority,
                                  sizeof(int)) != 0;
            /* phase29: KeepAliveIntervalSec/Probes/TCPCork/
             * DeferAcceptSec 只 TCP stream 面 (datagram 设
             * TCP 选项 ENOPROTOOPT 宿主探针钉版, 不冒充
             * 已设); Mark/Transparent 全 inet 面, 需
             * CAP_NET_ADMIN, 无权 EPERM 响亮失败不假装。 */
#ifndef TCP_KEEPINTVL
#define TCP_KEEPINTVL 5
#endif
#ifndef TCP_KEEPCNT
#define TCP_KEEPCNT 6
#endif
#ifndef TCP_CORK
#define TCP_CORK 3
#endif
#ifndef TCP_DEFER_ACCEPT
#define TCP_DEFER_ACCEPT 9
#endif
#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif
            if (s->sock_keep_alive_interval && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_KEEPINTVL,
                                  &s->sock_keep_alive_interval,
                                  sizeof(int)) != 0;
            if (s->sock_keep_alive_probes && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_KEEPCNT,
                                  &s->sock_keep_alive_probes,
                                  sizeof(int)) != 0;
            if (s->sock_tcp_cork && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_CORK, &one,
                                  sizeof(one)) != 0;
            if (s->sock_defer_accept && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_DEFER_ACCEPT,
                                  &s->sock_defer_accept,
                                  sizeof(int)) != 0;
            if (s->sock_mark >= 0) {
                unsigned int mk = (unsigned int)s->sock_mark;
                bad |= setsockopt(hfd, SOL_SOCKET, SO_MARK,
                                  &mk, sizeof(mk)) != 0;
            }
            if (s->sock_transparent)
                bad |= setsockopt(hfd,
                                  fam == 10 ? IPPROTO_IPV6
                                            : IPPROTO_IP,
                                  fam == 10 ? IPV6_TRANSPARENT
                                            : IP_TRANSPARENT,
                                  &one, sizeof(one)) != 0;
            /* init-boot phase30: TCPCongestion 只 inet
             * stream 面 (datagram ENOPROTOOPT 宿主探针
             * 钉版跳过不冒充, 未知算法 ENOENT 响亮失败);
             * Timestamping us/ns 全 inet 面真 setsockopt;
             * PassCredentials/PassSecurity inet 面
             * ENOTSUP 跳过 (AF_UNIX 面见 unix 分支)。 */
#ifndef TCP_CONGESTION
#define TCP_CONGESTION 13
#endif
#ifndef SO_TIMESTAMP
#define SO_TIMESTAMP 29
#endif
#ifndef SO_TIMESTAMPNS
#define SO_TIMESTAMPNS 35
#endif
            if (s->sock_tcp_congestion[0] && type == 1)
                bad |= setsockopt(hfd, IPPROTO_TCP,
                                  TCP_CONGESTION,
                                  s->sock_tcp_congestion,
                                  strlen(s->sock_tcp_congestion)
                                      + 1) != 0;
            if (s->sock_timestamping)
                bad |= setsockopt(hfd, SOL_SOCKET,
                                  s->sock_timestamping == 1
                                      ? SO_TIMESTAMP
                                      : SO_TIMESTAMPNS,
                                  &one, sizeof(one)) != 0;
            /* init-boot phase31: PassPacketInfo inet 面真
             * setsockopt (v4 IP_PKTINFO / v6
             * IPV6_RECVPKTINFO, 宿主探针钉版 stream/
             * datagram 均可); SELinuxContextFromNet/
             * Smack 三标签落 guest 对象登记只放行;
             * PipeSize 无 FIFO 面只登记。 */
#ifndef IP_PKTINFO
#define IP_PKTINFO 8
#endif
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO 49
#endif
            if (s->sock_pass_packet_info)
                bad |= setsockopt(hfd,
                                  fam == 10 ? IPPROTO_IPV6
                                            : IPPROTO_IP,
                                  fam == 10 ? IPV6_RECVPKTINFO
                                            : IP_PKTINFO,
                                  &one, sizeof(one)) != 0;
            ls->pass_pktinfo = s->sock_pass_packet_info;
            ls->se_from_net = s->sock_selinux_from_net;
            snprintf(ls->smack_label, 64, "%s",
                     s->sock_smack_label);
            snprintf(ls->smack_ip_in, 64, "%s",
                     s->sock_smack_ip_in);
            snprintf(ls->smack_ip_out, 64, "%s",
                     s->sock_smack_ip_out);
            if (bad) {
                uk_init_logf("socket %s listen %s setsockopt "
                             "failed: %s", s->name,
                             s->sock_listen[idx],
                             strerror(errno));
                uk_sock_obj_free(k, oi);
                return -1;
            }
        }
        if (bind(hfd, (struct sockaddr *)&sa, sl) != 0 ||
            (type == 1 && listen(hfd, s->sock_backlog) != 0)) {
            uk_init_logf("socket %s listen %s bind failed: %s",
                         s->name, s->sock_listen[idx],
                         strerror(errno));
            uk_sock_obj_free(k, oi);
            return -1;
        }
        ls->bound = 1;
        ls->listening = type == 1;
        ls->backlog = s->sock_backlog > 16 ? 16
                                           : s->sock_backlog;
        ls->owner_pid = 1;
        ls->owner_uid = (uint32_t)(s->sock_uid >= 0
                                       ? s->sock_uid : 0);
        ls->owner_gid = (uint32_t)(s->sock_gid >= 0
                                       ? s->sock_gid : 0);
        snprintf(ls->path, sizeof(ls->path), "%s",
                 s->sock_listen[idx]);
        s->sock_obj[idx] = oi; s->sock_seen_pending[idx] = 0;
        uk_sock_hook_addr(k, fam, type, "bind", "bind",
                          ls->se_label, &sa);
        if (type == 1)
            uk_sock_hook(k, fam, type, "listen", "listen",
                         ls->se_label);
        return 0;
    }
    abstract = s->sock_listen[idx][0] == '@';
    snprintf(path, sizeof(path), "%s",
             s->sock_listen[idx] + (abstract ? 1 : 0));
    if (uk_sock_find_bound(k, path, abstract)) {
        uk_init_logf("socket %s listen %s already bound: "
                     "refusing", s->name, s->sock_listen[idx]);
        return -1;
    }
    if (!abstract) {
        char parent[128], mpath[192], *sl;
        int32_t fi;
        snprintf(parent, sizeof(parent), "%s", path);
        sl = strrchr(parent, '/');
        if (sl && sl != parent) *sl = 0;
        else snprintf(parent, sizeof(parent), "/");
        /* Init phase92: 缺失父目录按 DirectoryMode 建 */
        if (uk_sock_ensure_parent(k, s, path) != 0)
            return -1;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0140000u) {
            uk_init_logf("socket %s listen %s exists not socket: "
                         "refusing", s->name, path);
            return -1;
        }
        if (fi < 0) {
            fi = uk_file_new(k, mpath,
                             k->pol ? uk_label_for_path(k->pol,
                                                        path)
                                    : k->curctx);
            if (fi < 0) return -1;
        }
        k->files[fi].mode = 0140000u |
            (uint32_t)(s->sock_mode >= 0 ? s->sock_mode : 0666);
        k->files[fi].uid = (uint32_t)(s->sock_uid >= 0
                                          ? s->sock_uid : 0);
        k->files[fi].gid = (uint32_t)(s->sock_gid >= 0
                                          ? s->sock_gid : 0);
        k->files[fi].len = 0;
    }
    oi = uk_sock_alloc_obj(k, s->sock_type[idx] == 2 ? 2
                                  : s->sock_type[idx] == 4
                                        ? 5 : 1); /* Init phase89 */
    if (oi < 0) return -1;
    ls = &k->socks[oi];
    ls->bound = 1; ls->abstract = abstract;
    ls->listening = s->sock_type[idx] != 2;
    ls->backlog = s->sock_backlog > 16 ? 16 : s->sock_backlog;
    ls->owner_pid = 1;
    ls->owner_uid = (uint32_t)(s->sock_uid >= 0 ? s->sock_uid : 0);
    ls->owner_gid = (uint32_t)(s->sock_gid >= 0 ? s->sock_gid : 0);
    snprintf(ls->path, sizeof(ls->path), "%s", path);
    /* init-boot phase30: AF_UNIX 面 PassCredentials/
     * PassSecurity/Timestamping 落 guest 对象同源
     * (SO_PASSCRED/SO_PASSSEC/SO_TIMESTAMP[NS] 面,
     * accept 侧继承见 uk_sock.inc); TCPCongestion/
     * SocketProtocol unix 面无此语义跳过不冒充。 */
    ls->passcred = s->sock_pass_credentials;
    ls->passsec = s->sock_pass_security;
    ls->timestamping = s->sock_timestamping;
    /* init-boot phase31: unix 面 PassPacketInfo 无此
     * 语义 (宿主 ENOTSUP) 跳过不冒充, 字段登记;
     * SELinuxContextFromNet/Smack 标签落对象只放行 */
    ls->pass_pktinfo = s->sock_pass_packet_info;
    ls->se_from_net = s->sock_selinux_from_net;
    snprintf(ls->smack_label, 64, "%s", s->sock_smack_label);
    snprintf(ls->smack_ip_in, 64, "%s", s->sock_smack_ip_in);
    snprintf(ls->smack_ip_out, 64, "%s",
             s->sock_smack_ip_out);
    s->sock_obj[idx] = oi; s->sock_seen_pending[idx] = 0;
    return 0;
}
static void uk_socket_release_all(uk_kernel *k, uk_svc *s,
                                  int remove_files) {
    int q;
    /* init-boot phase35: 释放面同上限 8 全槽扫 */
    for (q = 0; q < UK_SOCK_LISTEN_MAX; q++) {
        /* Init phase91: ListenSpecial 持有释放只清登记
         * (文件节点本体保留, RemoveOnStop 不删特殊
         * 文件; sock_obj 为 dev 码非 socket 下标) */
        if (s->sock_type[q] == 5) {
            s->sock_obj[q] = -1; s->sock_file[q] = -1;
            s->sock_seen_pending[q] = 0;
            continue;
        }
        /* Init phase94: mq 单元持有释放 (ref-1, 服务
         * 副本续持; RemoveOnStop 同 mq_unlink 语义
         * unlink_pending, 末引用清对象) */
        if (s->sock_type[q] == 7) {
            uk_extra_state *es =
                (uk_extra_state *)k->sys_extra;
            if (es && s->sock_obj[q] >= 0 &&
                s->sock_obj[q] < UK_NMQ &&
                es->mq[s->sock_obj[q]].used) {
                if (remove_files)
                    es->mq[s->sock_obj[q]].unlink_pending = 1;
                if (--es->mq[s->sock_obj[q]].ref <= 0 &&
                    es->mq[s->sock_obj[q]].unlink_pending) {
                    ukx_mq_clear_msgs(es, s->sock_obj[q]);
                    es->mq[s->sock_obj[q]].used = 0;
                }
            }
            s->sock_obj[q] = -1; s->sock_file[q] = -1;
            s->sock_seen_pending[q] = 0;
            continue;
        }
        /* init-boot phase32: FIFO 单元持有释放 (RDWR
         * 双向计数各 -1, 服务副本续持; 末释放回收 pipe
         * 并清节点关联同 uk_fd_obj_ref 口径) */
        if (s->sock_type[q] == 3 && s->sock_obj[q] >= 0 &&
            s->sock_obj[q] < UK_NPIPE &&
            k->pipes[s->sock_obj[q]].used) {
            uk_pipe *pp = &k->pipes[s->sock_obj[q]];
            pp->readers--; pp->writers--;
            if (pp->readers <= 0 && pp->writers <= 0 &&
                pp->opath_refs <= 0) {
                uint32_t i_;
                pp->used = 0;
                for (i_ = 0; i_ < UK_NFILE; i_++)
                    if (k->files[i_].fifo_pipe ==
                        (uint32_t)s->sock_obj[q] + 1)
                        k->files[i_].fifo_pipe = 0;
            }
        } else if (s->sock_obj[q] >= 0 &&
                   s->sock_obj[q] < UK_NSOCK &&
                   k->socks[s->sock_obj[q]].used &&
                   --k->socks[s->sock_obj[q]].ref <= 0)
            uk_sock_obj_free(k, s->sock_obj[q]);
        s->sock_obj[q] = -1; s->sock_file[q] = -1;
        s->sock_seen_pending[q] = 0;
    }
    if (remove_files) {
        for (q = 0; q < s->sock_nlisten; q++)
            if (s->sock_listen[q][0] == '/') {
                char mpath[192]; int32_t fi;
                uk_memfs_path(k, s->sock_listen[q], mpath,
                              sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi >= 0 &&
                    ((k->files[fi].mode & 0170000u) ==
                         0140000u ||
                     (s->sock_type[q] == 3 &&
                      (k->files[fi].mode & 0170000u) ==
                          0010000u)))
                    k->files[fi].used = 0;
            }
        /* Init phase92: RemoveOnStop 同删 Symlinks=
         * 链接 (只删仍指向本监听路径的链接, 用户
         * 改指/替换的不动) */
        for (q = 0; q < s->sock_nsymlinks; q++) {
            char mpath[192]; int32_t fi; int t;
            uk_memfs_path(k, s->sock_symlinks[q], mpath,
                          sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0 ||
                (k->files[fi].mode & 0170000u) != 0120000u)
                continue;
            for (t = 0; t < s->sock_nlisten; t++)
                if (k->files[fi].len ==
                        strlen(s->sock_listen[t]) &&
                    !memcmp(k->files[fi].data,
                            s->sock_listen[t],
                            k->files[fi].len)) {
                    k->files[fi].used = 0;
                    break;
                }
        }
    }
}
static int uk_socket_start(uk_kernel *k, uk_svc *s) {
    uk_sock_arg *a; pthread_t thr; int q;
    if (s->state == 1) return 0;
    if (s->config_invalid[0]) {
        s->state = 2;
        uk_init_logf("socket %s invalid config %s: refusing",
                     s->name, s->config_invalid);
        return -1;
    }
    if (s->sock_nlisten <= 0) {
        s->state = 2;
        uk_init_logf("socket %s has no listen address: refusing",
                     s->name);
        return -1;
    }
    /* init-boot phase37: Service= 只许 Accept=no
     * (systemd.socket(5)); Accept=yes 且有 stream 条目
     * 时目标恒同名模板, 并存响亮拒。纯 datagram/FIFO
     * 忽略 Accept=, Service= 照常。 */
    if (s->sock_accept && s->sock_service[0]) {
        int has_stream = 0;
        for (q = 0; q < s->sock_nlisten; q++)
            if (s->sock_type[q] == 1 ||
                s->sock_type[q] == 4) has_stream = 1; /* Init phase89 */
        if (has_stream) {
            s->state = 2;
            uk_init_logf("socket %s Service= not allowed "
                         "with Accept=yes: refusing", s->name);
            return -1;
        }
    }
    if (uk_socket_resolve_owner(k, s) != 0) {
        s->state = 2; return -1;
    }
    for (q = 0; q < s->sock_nlisten; q++)
        if (uk_socket_listen_one(k, s, q) != 0) {
            uk_socket_release_all(k, s, s->sock_remove_on_stop);
            s->state = 2;
            return -1;
        }
    /* Init phase92: 绑定后建 Symlinks= 链接 */
    if (uk_sock_make_symlinks(k, s) != 0) {
        uk_socket_release_all(k, s, s->sock_remove_on_stop);
        s->state = 2;
        return -1;
    }
    a = (uk_sock_arg *)malloc(sizeof(*a));
    if (!a) {
        uk_socket_release_all(k, s, s->sock_remove_on_stop);
        s->state = 2; return -1;
    }
    s->sock_gen++; if (!s->sock_gen) s->sock_gen = 1;
    /* Init phase90: (重)start 清触发窗口计数 */
    s->sock_trig_count = 0; s->sock_trig_window_ms = 0;
    s->state = 1;
    a->k = k; a->svc = (int)(s - uk_svcs); a->gen = s->sock_gen;
    if (pthread_create(&thr, NULL, uk_socket_thread, a) != 0) {
        free(a);
        uk_socket_release_all(k, s, s->sock_remove_on_stop);
        s->state = 2;
        return -1;
    }
    pthread_detach(thr);
    uk_init_logf("socket %s active: listening %s (+%d more) "
                 "-> %s%s.service",
                 s->name, s->sock_listen[0], s->sock_nlisten - 1,
                 s->sock_service[0] ? s->sock_service : s->name,
                 s->sock_accept && !s->sock_service[0]
                     ? "@" : ""); /* init-boot phase37 */
    return 0;
}
static void uk_socket_stop(uk_kernel *k, uk_svc *s) {
    s->sock_gen++; if (!s->sock_gen) s->sock_gen = 1;
    /* phase20 RemoveOnStop: 缺省 no 文件保留 (重启复用),
     * yes 删 socket 文件; 监听对象引用照放 */
    uk_socket_release_all(k, s, s->sock_remove_on_stop);
    if (s->state == 1) s->state = 0;
    uk_init_logf("socket %s stopped", s->name);
}
static const char *uk_svc_state_str(uk_svc *s) {
    return s->state == 1 ? "active" : s->state == 2 ? "failed"
                                                     : "inactive";
}
static void uk_svc_status_out(uk_kernel *k, uk_svc *s) {
    uk_init_outf(k, "%s.%s - %s\n", s->name,
                 uk_svc_kind_name(uk_svc_kind(s)),
                 s->desc[0] ? s->desc : s->name);
    uk_init_outf(k, "   Loaded: loaded (%s; %s)\n", s->unit_path,
                 s->enabled ? "enabled" : "disabled");
    uk_init_outf(k, "   Active: %s%s\n", uk_svc_state_str(s),
                 s->state == 1 ? " (running)" : "");
    /* init-boot phase39: CollectMode 展示同 show 面 */
    uk_init_outf(k, "   CollectMode=%s\n",
                 uk_collect_mode_name(s));
    /* init-boot phase40: DropInPaths 展示同 show 面 */
    if (s->dropins[0])
        uk_init_outf(k, "   DropInPaths=%s\n", s->dropins);
    if (s->main_pid)
        uk_init_outf(k, " Main PID: %u (%s)\n", s->main_pid, s->name);
    if (s->is_timer)
        uk_init_outf(k, "    Trigger: OnActiveSec=%dms "
                        "OnBootSec=%dms Unit=%s.service "
                        "NextElapseInMS=%lld\n",
                     s->timer_on_active_ms, s->timer_on_boot_ms,
                     s->timer_unit[0] ? s->timer_unit : s->name,
                     s->timer_deadline_ms
                         ? (long long)(s->timer_deadline_ms -
                                       uk_svc_now_ms())
                         : -1LL);
    if (s->is_socket) {
        int q, pend = 0;
        for (q = 0; q < s->sock_nlisten; q++)
            pend += uk_listen_pending_any(k, s, q); /* phase32 */
        uk_init_outf(k, "    Listen: %s (+%d more) "
                        "Service=%s.service "
                        "Backlog=%d FDName=%s Pending=%d "
                        "RemoveOnStop=%s SocketMode=%04o "
                        "DirectoryMode=%04o Symlinks=%d " /* Init phase92 */
                        "Datagram=%d FIFO=%d Special=%d Netlink=%d MessageQueue=%d SocketUser=%s SocketUID=%d " /* phase32/91/93/94 */
                        "SocketGroup=%s SocketGID=%d "
                        "BindIPv6Only=%s FreeBind=%s "
                        "ReusePort=%s BindToDevice=%s "
                        "Broadcast=%s KeepAlive=%s "
                        "NoDelay=%s SendBuffer=%d "
                        "ReceiveBuffer=%d "
                        "KeepAliveTimeSec=%d IPTTL=%d "
                        "IPTOS=%d Priority=%d "
                        "KeepAliveIntervalSec=%d "
                        "KeepAliveProbes=%d TCPCork=%s "
                        "DeferAcceptSec=%d Mark=%lld "
                        "Transparent=%s TCPCongestion=%s "
                        "PassCredentials=%s "
                        "PassSecurity=%s Timestamping=%s "
                        "SocketProtocol=%s "
                        "PassPacketInfo=%s "
                        "SELinuxContextFromNet=%s "
                        "SmackLabel=%s SmackLabelIPIn=%s "
                        "SmackLabelIPOut=%s PipeSize=%lld "
                        "Accept=%s AcceptFileDescriptors=%s "
                        "MaxConnections=%d "
                        "MaxConnectionsPerSource=%d "
                        "TriggerLimitBurst=%d " /* Init phase90 */
                        "TriggerLimitIntervalSec=%d "
                        "TriggerCount=%d\n",
                     s->sock_nlisten ? s->sock_listen[0] : "(none)",
                     s->sock_nlisten > 0 ? s->sock_nlisten - 1 : 0,
                     s->sock_service[0] ? s->sock_service
                                        : s->name,
                     s->sock_backlog,
                     s->sock_fdname[0] ? s->sock_fdname
                                       : "(default)",
                     pend,
                     s->sock_remove_on_stop ? "yes" : "no",
                     s->sock_mode >= 0 ? s->sock_mode : 0666,
                     s->sock_dir_mode >= 0 ? s->sock_dir_mode
                                           : 0755, /* Init phase92 */
                     s->sock_nsymlinks,
                     uk_sock_count_type(s, 2),
                     uk_sock_count_type(s, 3), /* phase32 */
                     uk_sock_count_type(s, 5), /* Init phase91 */
                     uk_sock_count_type(s, 6), /* Init phase93 */
                     uk_sock_count_type(s, 7), /* Init phase94 */
                     s->sock_user[0] ? s->sock_user : "root",
                     s->sock_uid,
                     s->sock_group[0] ? s->sock_group : "root",
                     s->sock_gid,
                     uk_sock_v6only_name(s),
                     s->sock_free_bind ? "yes" : "no",
                     s->sock_reuse_port ? "yes" : "no",
                     s->sock_bind_device[0]
                         ? s->sock_bind_device : "(none)",
                     s->sock_broadcast ? "yes" : "no",
                     s->sock_keep_alive ? "yes" : "no",
                     s->sock_no_delay ? "yes" : "no",
                     s->sock_send_buffer, s->sock_recv_buffer,
                     s->sock_keep_alive_time, s->sock_ip_ttl,
                     s->sock_ip_tos, s->sock_priority,
                     s->sock_keep_alive_interval,
                     s->sock_keep_alive_probes,
                     s->sock_tcp_cork ? "yes" : "no",
                     s->sock_defer_accept, s->sock_mark,
                     s->sock_transparent ? "yes" : "no",
                     s->sock_tcp_congestion[0]
                         ? s->sock_tcp_congestion : "(none)",
                     s->sock_pass_credentials ? "yes" : "no",
                     s->sock_pass_security ? "yes" : "no",
                     uk_sock_timestamping_name(s),
                     uk_sock_protocol_name(s),
                     s->sock_pass_packet_info ? "yes" : "no",
                     s->sock_selinux_from_net ? "yes" : "no",
                     s->sock_smack_label[0]
                         ? s->sock_smack_label : "(none)",
                     s->sock_smack_ip_in[0]
                         ? s->sock_smack_ip_in : "(none)",
                     s->sock_smack_ip_out[0]
                         ? s->sock_smack_ip_out : "(none)",
                     s->sock_pipe_size,
                     s->sock_accept ? "yes" : "no",
                     s->sock_accept_fds ? "yes" : "no",
                     s->sock_max_conn,
                     s->sock_max_conn_per_source,
                     s->sock_trigger_burst, /* Init phase90 */
                     s->sock_trigger_interval_ms / 1000,
                     s->sock_trig_count);
                     /* init-boot phase37/38 */
    }
    if (!strcmp(s->type, "forking") || s->pid_file[0])
        uk_init_outf(k, "   Type: %s PIDFile=%s\n", s->type,
                     s->pid_file);
    if (s->user[0] || s->group[0] || s->supp_groups[0] ||
        s->dynamic_user)
        uk_init_outf(k, "   User: %s UID=%d Group: %s GID=%d "
                        "SupplementaryGroups: %s "
                        "DynamicUser=%s\n",
                     s->svc_user_name[0] ? s->svc_user_name
                     : s->user[0] ? s->user : "root", s->svc_uid,
                     s->group[0] ? s->group : "(primary)",
                     s->svc_gid,
                     s->supp_groups[0] ? s->supp_groups
                                       : "(none)",
                     s->dynamic_user ? "yes" : "no");
    uk_init_outf(k, "   ExecStart: %s\n", s->exec_start);
    if (s->std_in[0] || s->std_out[0] || s->std_err[0])
        uk_init_outf(k, "   StandardInput=%s "
                        "StandardOutput=%s "
                        "StandardError=%s\n", /* Init phase96 */
                     s->std_in[0] ? s->std_in : "null",
                     s->std_out[0] ? s->std_out : "journal",
                     s->std_err[0] ? s->std_err : "inherit");
    if (s->exec_pre[0])
        uk_init_outf(k, "   ExecStartPre: %s\n", s->exec_pre);
    if (s->exec_stop[0])
        uk_init_outf(k, "   ExecStop: %s\n", s->exec_stop);
    if (s->exec_post[0])
        uk_init_outf(k, "   ExecStartPost: %s\n", s->exec_post);
    if (s->exec_stop_post[0])
        uk_init_outf(k, "   ExecStopPost: %s\n", s->exec_stop_post);
    if (s->exec_reload[0])
        uk_init_outf(k, "   ExecReload: %s\n", s->exec_reload);
    if (s->exec_cond[0])
        uk_init_outf(k, "   ExecCondition: %s\n", s->exec_cond);
    if (s->on_failure[0])
        uk_init_outf(k, "   OnFailure: %s\n", s->on_failure);
    if (s->on_success[0])
        uk_init_outf(k, "   OnSuccess: %s\n", s->on_success);
    if (s->failure_action[0])
        uk_init_outf(k, "   FailureAction: %s (registered only)\n",
                     s->failure_action);
    if (s->success_action[0])
        uk_init_outf(k, "   SuccessAction: %s (registered only)\n",
                     s->success_action);
    if (s->conflicts[0])
        uk_init_outf(k, "   Conflicts: %s\n", s->conflicts);
    if (s->before[0])
        uk_init_outf(k, "   Before: %s\n", s->before);
    if (s->wants[0]) uk_init_outf(k, "   Wants: %s\n", s->wants);
    if (s->requires[0])
        uk_init_outf(k, "   Requires: %s\n", s->requires);
    if (s->after[0]) uk_init_outf(k, "   After: %s\n", s->after);
    uk_init_outf(k, "   Restart: %s RestartSec=%dms "
                    "KillSignal=%d KillMode=%s "
                    "FinalKillSignal=%d TimeoutStopSec=%dms "
                    "SendSIGKILL=%s\n", s->restart, s->restart_ms,
                 s->kill_signal, s->kill_mode,
                 s->final_kill_signal, s->timeout_stop_ms,
                 s->send_sigkill ? "yes" : "no");
    if (s->start_limit_burst > 0 || s->restart_steps > 0 ||
        s->restart_max_delay_ms > 0)
        uk_init_outf(k, "   StartLimitBurst=%d "
                        "StartLimitIntervalSec=%dms "
                        "RestartSteps=%d RestartMaxDelaySec=%dms "
                        "NRestarts=%d\n",
                     s->start_limit_burst,
                     s->start_limit_interval_ms, s->restart_steps,
                     s->restart_max_delay_ms, s->restarts);
    if (s->watchdog_ms > 0 || !strcmp(s->type, "notify"))
        uk_init_outf(k, "   WatchdogSec=%dms NotifyAccess=%s "
                        "Ready=%s Status: %s\n",
                     s->watchdog_ms, s->notify_access,
                     s->notify_ready ? "yes" : "no",
                     s->notify_status);
    if (s->notify_errno)
        uk_init_outf(k, "   Errno=%d\n", s->notify_errno);
    if (s->notify_buserror[0])
        uk_init_outf(k, "   BusError=%s\n", s->notify_buserror);
    if (s->fdstore_max > 0 || s->fdstore_n > 0)
        uk_init_outf(k, "   FileDescriptorStoreMax=%d "
                        "FileDescriptorStorePreserve=%s "
                        "FDStoreCount=%d\n",
                     s->fdstore_max,
                     s->fdstore_preserve == 1 ? "yes" :
                     s->fdstore_preserve == 2 ? "no" : "restart",
                     s->fdstore_n);
    if (s->success_exit[0])
        uk_init_outf(k, "   SuccessExitStatus: %s\n",
                     s->success_exit);
    if (s->config_invalid[0])
        uk_init_outf(k, "   InvalidConfig: %s\n", s->config_invalid);
    if (s->state == 2)
        uk_init_outf(k, "   Result: %s status=%d\n",
                     s->result[0] ? s->result : "exit-code",
                     s->exit_status);
}

/* ---- dispatcher: restorecon (phase62/63/64 机制线清单 3) ----
 * guest 命令面: restorecon [-RnvFiD0] [-e dir]... [-f file]...
 *               [-o file] [--] path...
 * -R 递归后代, -n dry 只计数不落标, -v 逐条报 old->new;
 * phase63 余面: -F 强制重打已一致条目并跟随根符号链接
 * (memfs 链接链解析到目标再打标, 悬空链接打链接本身并
 * 登记), -e dir 排除子树 (可重复, -eDIR/--exclude[=]DIR),
 * -i 忽略不存在路径 (不报错 rc=0, missing 计数仍登记);
 * phase64 余面: -f file 从 guest 文件逐行读 root 路径
 * (可重复, 空行跳过, 文件不存在确定失败 rc=1 不打标),
 * -o file 把 changed 路径
 * 逐行写 guest 文件 (截断重写, dry 时即 would-change
 * 清单, 同真工具 -n -o 口径; 缓冲溢出计数登记不静默
 * 截断), -D 处理完报 progress 100% processed=N
 * (单次 apply 无中间百分比, 不伪造进度);
 * phase65 余面: -f - 从 guest fd0 真读列表 (pipe 排空至
 * 写端全关/file/hostfile 按 fd 偏移推进/devnull 与裸
 * stdio 为 EOF 空表; tty stdin 同步 dispatcher 无行编辑/
 * EOF 面, 确定失败不吃 type-ahead 不伪造; 超 8KiB 上限
 * 响亮失败不截断), -0/--null 列表 NUL 分隔 (-f 输入
 * 精确路径不剥空白, -o 输出条目以 \0 分隔同真工具);
 * phase66 余面: -f 文件超 8KiB 与 stdin 统一响亮失败
 * 不截断; rootfs 下层条目 copy-up 落显式标 (apply 面,
 * copyup/copyup_skipped 计数登记, dry 只预览);
 * phase67 余面: -f - socket fd0 真读 (stream 排空至对端
 * EOF/shutdown_rd, dgram/netlink 排空现有数据报后返回
 * 不等后续报, AF_INET hostfd 转发 recv 至 EOF; listening/
 * 未连接 stream 响亮失败; O_NONBLOCK 只排空现有数据),
 * tty slave stdin 行读 (canonical 行队列 + ^D EOF 标记/
 * master 关闭 EOF, console raw 懒投递逐行喂入, 有界等待
 * 10s 超时响亮失败; master fd0 响亮失败不读终端输出);
 * phase68 余面: dispatcher 拦截收窄 (见
 * uk_restorecon_dispatch_target: 仅解析目标为精确 stub
 * 内容时自答, 真文件/缺失/已删 stub 放行真 execve,
 * argv[0] 冒充不拦截);
 * 长选项 --recursive/--nochange/--verbose/--force/--ignore/
 * --progress/--null/--file[=]/--output[=]。
 * phase72 机制线清单 3 真工具参数面对账 (restorecon(8)):
 * 此前 -D 误作 progress, 真义 -p progress (与 -v 互斥),
 * -D 为目录 specfile 摘要 (security.sehash 面, 本实现
 * SHA-256 hex 存 uk_file.sehash 会话内, 命中跳过该 root,
 * 成功后存/更新; -I 忽略摘要强制检查并更新, -D/-I 互斥);
 * -r 递归别名, -h/-?/--help usage rc=0, -c 计数且
 * changed>=1 才 rc=0, -U 改 user/role/type 不改 range
 * (默认只改 type, -F 全量, 分部合并 uk_ctx_merge_restorecon),
 * -W selabel_stats 式模式统计, -m 不读 mounts 排除表
 * (guest 无此排除面, 行为同无 -m 登记 nomounts=1),
 * -T nthreads 校验登记 (执行单线程, 在 up to 口径内);
 * phase74 清单 6: RESTORECON_THREADS guest 环境面
 * (真工具 restorecon(8): 设默认线程数, -T 优先覆盖,
 * 无效值警告忽略不失败, 0=可用核数默认, 1=单线程;
 * 本实现 uk_kernel 状态非线程安全, 执行恒单线程
 * threads_exec=1 在 up to 口径内, 不假装真并行,
 * stats 登记 threads/threads_source)。
 * phase73 机制线清单 3: -j 硬链接跳过 (下层宿主 nlink>1
 * 普通文件不 copy-up/不落标, hard_skipped 计数; memfs
 * 硬链接副本语义 nlink 恒 1 登记), -x 不跨挂载 (挂载
 * 身份 uk_mount_id 与 root 不同跳过 xdev_skipped, root
 * 本身挂载点子树照常), sehash 随 persist meta 落盘
 * 重启保留 (旧 meta 无 sehash 读回为空)。
 * 相对路径按 guest cwd 归一 (词法折叠 ./..), 无路径/未知
 * 选项 usage 确定失败 rc=1 (同真工具参数面, 非 SELinux
 * 拒绝); 路径不存在逐条报 No such file 且 rc=1, 其余路径
 * 照常处理; guest 策略 absent 响亮登记 rc=1 不伪造落标。
 * 落标失败只计数 (sink_failed), 永不阻断 guest (只放行)。 */
typedef struct {
    uk_kernel *k; int verbose;
    char *buf; size_t len, cap;
    uint32_t entries, overflow;
    char sep; /* phase65: -o 条目分隔 '\n' 或 -0 时 '\0' */
} uk_rc_collect;
static void uk_restorecon_verbose_out(void *vctx, const char *path,
                                      const char *old_ctx,
                                      const char *new_ctx) {
    uk_rc_collect *c = (uk_rc_collect *)vctx;
    size_t pl = strlen(path);
    if (c->verbose)
        uk_init_outf(c->k, "restorecon: %s %s->%s\n", path,
                     old_ctx ? old_ctx : "(none)", new_ctx);
    if (c->buf) {
        if (c->len + pl + 2 <= c->cap) {
            memcpy(c->buf + c->len, path, pl);
            c->len += pl; c->buf[c->len++] = c->sep;
            c->buf[c->len] = 0; c->entries++;
        } else c->overflow++;
    }
}
static int uk_restorecon_norm(uk_kernel *k, const char *in,
                              char *out, size_t cap) {
    char joined[UK_PATH_CAP * 2];
    char *parts[128]; int np = 0; size_t len = 0; char *save = NULL;
    char *tok;
    if (in[0] == '/')
        snprintf(joined, sizeof(joined), "%s", in);
    else {
        uk_proc *p = uk_cur_proc(k);
        const char *cwd = (p && p->cwd[0]) ? p->cwd : "/";
        snprintf(joined, sizeof(joined), "%s/%s", cwd, in);
    }
    for (tok = strtok_r(joined, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (!strcmp(tok, ".")) continue;
        if (!strcmp(tok, "..")) { if (np) np--; continue; }
        if (np >= 128) return -1;
        parts[np++] = tok;
    }
    if (!np) { snprintf(out, cap, "/"); return 0; }
    out[0] = 0;
    for (len = 0; len < (size_t)np; len++) {
        size_t cur = strlen(out);
        if (cur + 1 + strlen(parts[len]) + 1 > cap) return -1;
        out[cur] = '/'; strcpy(out + cur + 1, parts[len]);
    }
    return 0;
}
/* phase65/67: -f - 真读 guest fd0 列表 (上限 cap-1 字节)。
 * pipe 排空至写端全关 (有界等待 10s, 超时/超限响亮失败
 * 不截断不伪造); file/hostfile 按 fd 偏移读并推进;
 * devnull/裸 stdio 为 EOF 空表 (同 read 口径);
 * phase67: socket fd0 (stream 至 EOF, dgram 排空现有报,
 * hostfd 转发至 EOF, listening/未连接响亮失败,
 * O_NONBLOCK 只排空现有), tty slave 行读 (canonical
 * ^D EOF 标记/master 关闭 EOF, console 逐行懒投递,
 * 有界等待; master 响亮失败); 其余 kind 不支持响亮
 * 失败。返回 0 成功 (*len_out 字节数), -1 失败
 * (*why 原因串)。失败前已消费的字节不回滚 (同真 read
 * 部分消费口径, 登记不伪造)。 */
static int uk_restorecon_read_stdin(uk_kernel *k, char *out,
                                    size_t cap, size_t *len_out,
                                    const char **why) {
    uk_fd *f = &k->fds[0];
    size_t len = 0;
    *len_out = 0; *why = "stdin unreadable";
    if (!f->used || (f->flags & 3) == 1 ||
        (f->flags & 0x200000u)) { *why = "stdin not open for reading"; return -1; }
    switch (f->kind) {
    case UK_FD_STDIO: case UK_FD_DEVNULL:
        if (f->kind == UK_FD_DEVNULL && f->dev == 1)
            { *why = "stdin is /dev/zero"; return -1; }
        out[0] = 0; return 0; /* EOF 空表 */
    case UK_FD_FILE: {
        uk_file *mf;
        if (f->file >= UK_NFILE) return -1;
        mf = &k->files[f->file];
        if (f->off < mf->len) {
            len = mf->len - f->off;
            if (len >= cap) { *why = "file list too large"; return -1; }
            memcpy(out, mf->data + f->off, len);
            f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
        }
        break; }
    case UK_FD_HOSTFILE: {
        uk_hostfile *h;
        if (f->obj < 0 || f->obj >= UK_NHOSTF) return -1;
        h = &k->hostfiles[f->obj];
        if (h->gen) {
            if (f->off < h->gen_len) {
                len = h->gen_len - f->off;
                if (len >= cap) { *why = "file list too large"; return -1; }
                memcpy(out, h->gen + f->off, len);
                f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
            }
        } else {
            ssize_t r = pread(h->hostfd, out, cap, f->off);
            if (r < 0) return -1;
            if ((size_t)r >= cap) { *why = "file list too large"; return -1; }
            len = (size_t)r;
            f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
        }
        break; }
    case UK_FD_PIPE: {
        uk_pipe *pp; int waited_ms = 0;
        if (f->obj < 0 || f->obj >= UK_NPIPE) return -1;
        pp = &k->pipes[f->obj];
        for (;;) {
            if (pp->len) {
                uint32_t want = (uint32_t)(cap - 1 - len);
                if (pp->len > want) { *why = "file list too large"; return -1; }
                len += uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                   &pp->len, (uint8_t *)out + len,
                                   pp->len);
                continue;
            }
            if (pp->writers <= 0) break; /* EOF */
            if (waited_ms >= 10000)
                { *why = "stdin pipe wait timeout"; return -1; }
            /* dispatcher 持内核锁: 释放等待写端线程跑完关闭,
             * 醒后切回本进程 fd 上下文 (同 uk_svc_yield 口径),
             * 否则空 pipe 写端永不关闭自锁超时。 */
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_PIPE ||
                f->obj < 0 || &k->pipes[f->obj] != pp)
                { *why = "stdin changed while reading"; return -1; }
        }
        break; }
    case UK_FD_SOCK: {
        /* phase67: socket fd0 列表读。stream 排空接收段至
         * 对端 EOF (peer 全关/shutdown_wr) 或 shutdown_rd;
         * dgram/netlink 无 EOF 面, 排空现有数据报即返回
         * (后续报不读, 登记); AF_INET hostfd 转发 recv
         * 至对端关闭; listening/未连接 stream 响亮失败;
         * O_NONBLOCK 只排空现有数据不等待; 否则有界等待
         * 10s (yield 让对端线程发送/关闭, 同 pipe 口径),
         * 超时/超限响亮失败不截断。段内 SCM 传递 fd 无
         * ctrl 面接收, 按 recv 无 ctrl 口径关闭登记。 */
        uk_sock *s = uk_sock_of(k, f);
        int waited_ms = 0, nonblock = (f->flags & 0x800u) != 0;
        if (!s) { *why = "stdin socket invalid"; return -1; }
        if (s->listening)
            { *why = "stdin is a listening socket"; return -1; }
        if (s->type == 1 && !s->connected && s->hostfd < 0 &&
            !s->head)
            { *why = "stdin socket not connected"; return -1; }
        for (;;) {
            while (s->head && !s->head->len && !s->head->nfds) {
                uk_sockseg *z = s->head; /* 空段不冒充 EOF */
                s->head = z->next;
                if (!s->head) s->tail = NULL;
                free(z->data); free(z);
            }
            if (s->head) {
                uk_sockseg *seg = s->head;
                uint32_t avail = seg->len - seg->off;
                int i;
                if (avail > cap - 1 - len)
                    { *why = "file list too large"; return -1; }
                memcpy(out + len, seg->data + seg->off, avail);
                len += avail;
                for (i = 0; i < seg->nfds; i++) {
                    uk_binder_discard97(k, &seg->fds[i]); /* CVE phase97 */
                    uk_fd_obj_ref(k, &seg->fds[i], -1);
                    uk_ofd_unref(k, seg->fds[i].ofd);
                }
                s->qbytes -= avail;
                s->head = seg->next;
                if (!s->head) s->tail = NULL;
                free(seg->data); free(seg);
                uk_service_waiters(k);
                continue;
            }
            if (s->hostfd >= 0) { /* AF_INET 转发面 */
                ssize_t r = recv(s->hostfd, out + len,
                                 cap - 1 - len, MSG_DONTWAIT);
                if (r > 0) {
                    len += (size_t)r;
                    if (len >= cap - 1) {
                        char probe;
                        if (recv(s->hostfd, &probe, 1,
                                 MSG_DONTWAIT | MSG_PEEK) > 0)
                            { *why = "file list too large";
                              return -1; }
                    }
                    continue;
                }
                if (r == 0) break; /* 对端关闭 EOF */
                if (errno != EAGAIN && errno != EWOULDBLOCK)
                    { *why = "stdin socket recv failed";
                      return -1; }
                if (s->type != 1) break; /* dgram 现有报排空 */
                if (nonblock) break;
            } else if (s->type != 1) {
                if (len || nonblock) break; /* 现有报排空 */
            } else if (s->shutdown_rd ||
                       (s->connected && uk_sock_peer_gone(k, s))) {
                break; /* EOF */
            } else if (nonblock) break;
            if (waited_ms >= 10000)
                { *why = "stdin socket wait timeout"; return -1; }
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_SOCK ||
                uk_sock_of(k, f) != s)
                { *why = "stdin changed while reading"; return -1; }
        }
        break; }
    case UK_FD_PTY_SLAVE: {
        /* phase67: tty slave stdin 行读。canonical 行队列
         * 逐字节排空, 行首 ^D EOF 标记消费后结束 (同 slave
         * read 口径), master 关闭且队列空为 EOF; console
         * raw 输入经 uk_console_feed 逐行懒投递 (只吃列表
         * 行与 ^D, 后续 shell 命令留在 raw 队列不吃
         * type-ahead); raw 模式无 EOF 标记, 至 master
         * 关闭; O_NONBLOCK 只排空现有行; 否则有界等待
         * 10s 超时响亮失败 (已消费行不回滚, 登记)。 */
        uk_tty *t;
        int waited_ms = 0, nonblock = (f->flags & 0x800u) != 0;
        int prev_nl = 1; /* 起始即行首 */
        if (f->obj < 0 || f->obj >= UK_NTTY ||
            !k->ttys[f->obj].used)
            { *why = "stdin terminal invalid"; return -1; }
        t = &k->ttys[f->obj];
        for (;;) {
            if (t->console) uk_console_feed(k);
            while (t->in_len) {
                uint8_t c;
                uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, &c, 1);
                if ((t->tio.lflag & UK_TC_ICANON) && prev_nl &&
                    c == 0x04)
                    goto tty_done; /* ^D EOF 标记已消费 */
                if (len >= cap - 1)
                    { *why = "file list too large"; return -1; }
                out[len++] = (char)c;
                prev_nl = (c == '\n');
            }
            if (t->master_open <= 0) break; /* EOF */
            if (nonblock) break;
            if (waited_ms >= 10000)
                { *why = "stdin terminal wait timeout";
                  return -1; }
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_PTY_SLAVE ||
                f->obj < 0 || &k->ttys[f->obj] != t)
                { *why = "stdin changed while reading"; return -1; }
        }
      tty_done:
        break; }
    case UK_FD_PTY_MASTER:
        *why = "stdin is a terminal master"; return -1;
    default:
        *why = "stdin kind unsupported"; return -1;
    }
    out[len] = 0; *len_out = len;
    return 0;
}
/* phase65: 列表文本入 roots (换行分隔剥行尾空白同 phase64;
 * -0 时 NUL 分隔精确路径不剥)。空条目跳过; root 上限/
 * 路径过长响亮失败。text 就地改写。 */
static int uk_restorecon_add_list(uk_kernel *k, char *text,
                                  size_t tlen, int null_sep,
                                  char (*norm)[UK_PATH_CAP],
                                  const char **roots, int *nroots) {
    size_t pos = 0;
    while (pos < tlen) {
        char *line = text + pos; size_t ll = 0;
        while (pos + ll < tlen &&
               text[pos + ll] != (null_sep ? '\0' : '\n')) ll++;
        pos += ll + 1;
        if (!null_sep)
            while (ll && (line[ll - 1] == '\r' ||
                          line[ll - 1] == ' ' ||
                          line[ll - 1] == '\t'))
                ll--;
        line[ll] = 0;
        if (!ll) continue;
        if (*nroots >= 64 ||
            uk_restorecon_norm(k, line, norm[*nroots],
                               sizeof(norm[*nroots]))) {
            uk_init_outf(k, "restorecon: %s: path too long\n", line);
            return -1;
        }
        roots[*nroots] = norm[*nroots]; (*nroots)++;
    }
    return 0;
}
static int uk_restorecon_cmd(uk_kernel *k, char **argv,
                             char **envp, int *rc_out) {
    int recursive = 0, dry = 0, verbose = 0, force = 0, ignore = 0;
    int progress = 0, have_out = 0, null_sep = 0;
    int digest_mode = 0, help = 0, count_mode = 0, user_role = 0;
    int warn_stats = 0, nomounts = 0, threads = -1;
    const char *threads_source = "default";
    int skip_hard = 0, one_fs = 0; /* phase73 -j/-x */
    int i, nroots = 0, nexcl = 0, ninfile = 0, seen_dd = 0;
    const char *roots[64], *excl[16];
    char norm[64][UK_PATH_CAP], enorm[16][UK_PATH_CAP];
    char inorm[8][UK_PATH_CAP], onorm[UK_PATH_CAP];
    char *outbuf = NULL;
    uk_rc_collect collect;
    uk_restorecon_stats rs;
    uint32_t skipped = 0, missing = 0, excluded = 0;
    uint32_t copyup = 0, copyup_skipped = 0; /* phase66 */
    uint32_t pat_total = 0, pat_unmatched = 0;
    uint32_t digest_skipped = 0, digest_stored = 0;
    uint32_t hard_skipped = 0, xdev_skipped = 0;
    for (i = 1; argv[i]; i++) {
        const char *a = argv[i];
        if (!seen_dd && !strcmp(a, "--")) { seen_dd = 1; continue; }
        if (!seen_dd && a[0] == '-' && a[1] == '-' && a[2]) {
            const char *ev = NULL, *fv = NULL, *ov = NULL;
            if (!strcmp(a, "--recursive")) recursive = 1;
            else if (!strcmp(a, "--nochange")) dry = 1;
            else if (!strcmp(a, "--verbose")) verbose = 1;
            else if (!strcmp(a, "--force")) force = 1;
            else if (!strcmp(a, "--ignore")) ignore = 1;
            else if (!strcmp(a, "--progress")) progress = 1;
            else if (!strcmp(a, "--null")) null_sep = 1;
            else if (!strcmp(a, "--help")) help = 1;
            else if (!strcmp(a, "--skip-hard-links")) skip_hard = 1;
            else if (!strcmp(a, "--one-file-system")) one_fs = 1;
            else if (!strncmp(a, "--exclude=", 10)) ev = a + 10;
            else if (!strcmp(a, "--exclude")) {
                if (!argv[i + 1]) ev = "";
                else ev = argv[++i];
            } else if (!strncmp(a, "--file=", 7)) fv = a + 7;
            else if (!strcmp(a, "--file")) {
                if (!argv[i + 1]) fv = "";
                else fv = argv[++i];
            } else if (!strncmp(a, "--output=", 9)) ov = a + 9;
            else if (!strcmp(a, "--output")) {
                if (!argv[i + 1]) ov = "";
                else ov = argv[++i];
            } else {
                uk_init_outf(k, "restorecon: invalid option '%s'\n"
                                "usage: restorecon [-Rnv0] path... "
                                "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                                "[-o file] [-T n]\n", a);
                *rc_out = 1; return 1;
            }
            if (ev) {
                if (!ev[0] || nexcl >= 16 ||
                    uk_restorecon_norm(k, ev, enorm[nexcl],
                                       sizeof(enorm[nexcl]))) {
                    uk_init_outf(k, "restorecon: %s: exclude "
                                    "path invalid\n", ev);
                    *rc_out = 1; return 1;
                }
                excl[nexcl] = enorm[nexcl]; nexcl++;
            }
            if (fv) {
                if (!fv[0] || ninfile >= 8 ||
                    (strcmp(fv, "-") &&
                     uk_restorecon_norm(k, fv, inorm[ninfile],
                                        sizeof(inorm[ninfile])))) {
                    uk_init_outf(k, "restorecon: %s: file list "
                                    "path invalid\n", fv);
                    *rc_out = 1; return 1;
                }
                if (!strcmp(fv, "-"))
                    snprintf(inorm[ninfile],
                             sizeof(inorm[ninfile]), "-");
                ninfile++;
            }
            if (ov) {
                if (!ov[0] ||
                    uk_restorecon_norm(k, ov, onorm,
                                       sizeof(onorm))) {
                    uk_init_outf(k, "restorecon: %s: output "
                                    "path invalid\n", ov);
                    *rc_out = 1; return 1;
                }
                have_out = 1;
            }
            continue;
        }
        if (!seen_dd && a[0] == '-' && a[1]) {
            int j, bad = 0;
            for (j = 1; a[j]; j++) {
                if (a[j] == 'R' || a[j] == 'r') recursive = 1;
                else if (a[j] == 'n') dry = 1;
                else if (a[j] == 'v') verbose = 1;
                else if (a[j] == 'F') force = 1;
                else if (a[j] == 'i') ignore = 1;
                else if (a[j] == 'p') progress = 1;
                else if (a[j] == 'D') {
                    if (digest_mode == 2) bad = 1;
                    else digest_mode = 1;
                }
                else if (a[j] == 'I') {
                    if (digest_mode == 1) bad = 1;
                    else digest_mode = 2;
                }
                else if (a[j] == 'h' || a[j] == '?') help = 1;
                else if (a[j] == 'c') count_mode = 1;
                else if (a[j] == 'U') user_role = 1;
                else if (a[j] == 'W') warn_stats = 1;
                else if (a[j] == 'm') nomounts = 1;
                else if (a[j] == 'j') skip_hard = 1;
                else if (a[j] == 'x') one_fs = 1;
                else if (a[j] == '0') null_sep = 1;
                else if (a[j] == 'T') {
                    const char *tv = a[j + 1] ? a + j + 1
                                              : argv[i + 1];
                    char *end = NULL;
                    long tvv = tv ? strtol(tv, &end, 10) : -1;
                    if (!tv || !tv[0] || !end || *end ||
                        tvv < 0 || tvv > 1024) {
                        uk_init_outf(k, "restorecon: invalid "
                                        "thread count '%s'\n",
                                     tv ? tv : "");
                        *rc_out = 1; return 1;
                    }
                    threads = (int)tvv;
                    if (!a[j + 1]) i++;
                    break;
                }
                else if (a[j] == 'e' || a[j] == 'f' ||
                         a[j] == 'o') {
                    const char *ev = a[j + 1] ? a + j + 1
                                              : argv[i + 1];
                    int ok = ev && ev[0];
                    if (ok && a[j] == 'e')
                        ok = nexcl < 16 &&
                            !uk_restorecon_norm(
                                k, ev, enorm[nexcl],
                                sizeof(enorm[nexcl]));
                    else if (ok && a[j] == 'f')
                        ok = ninfile < 8 &&
                            (!strcmp(ev, "-") ||
                             !uk_restorecon_norm(
                                 k, ev, inorm[ninfile],
                                 sizeof(inorm[ninfile])));
                    else if (ok)
                        ok = !uk_restorecon_norm(
                            k, ev, onorm, sizeof(onorm));
                    if (!ok) {
                        uk_init_outf(k, "restorecon: %s path "
                                        "invalid\n",
                                     a[j] == 'e' ? "exclude" :
                                     a[j] == 'f' ? "file list" :
                                                   "output");
                        *rc_out = 1; return 1;
                    }
                    if (a[j] == 'e') {
                        excl[nexcl] = enorm[nexcl]; nexcl++;
                    } else if (a[j] == 'f') {
                        if (!strcmp(ev, "-"))
                            snprintf(inorm[ninfile],
                                     sizeof(inorm[ninfile]), "-");
                        ninfile++;
                    }
                    else have_out = 1;
                    if (!a[j + 1]) i++;
                    break;
                }
                else bad = 1;
            }
            if (bad) {
                uk_init_outf(k, "restorecon: invalid option '%s'\n"
                                "usage: restorecon [-Rnv0] path... "
                                "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                                "[-o file] [-T n]\n", a);
                *rc_out = 1; return 1;
            }
            continue;
        }
        if (nroots >= 64 ||
            uk_restorecon_norm(k, a, norm[nroots],
                               sizeof(norm[nroots]))) {
            uk_init_outf(k, "restorecon: %s: path too long\n", a);
            *rc_out = 1; return 1;
        }
        roots[nroots] = norm[nroots]; nroots++;
    }
    if (help) {
        uk_init_out(k, "usage: restorecon [-Rnv0] path... "
                       "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                       "[-o file] [-T n]\n");
        *rc_out = 0; return 1;
    }
    if (progress && verbose) {
        uk_init_out(k, "restorecon: options -p and -v are "
                       "mutually exclusive\n");
        *rc_out = 1; return 1;
    }
    if (threads < 0) {
        /* phase74: RESTORECON_THREADS guest env (execve envp,
         * 非宿主 getenv); -T 已给定时不解析不警告 (覆盖);
         * 无效值警告忽略回默认 0, 空值静默忽略。 */
        const char *te = NULL;
        int ei;
        threads = 0;
        for (ei = 0; envp && envp[ei]; ei++)
            if (!strncmp(envp[ei], "RESTORECON_THREADS=", 19))
                te = envp[ei] + 19;
        if (te && te[0]) {
            char *end = NULL;
            long tvv = strtol(te, &end, 10);
            if (!end || *end || tvv < 0 || tvv > 1024)
                uk_init_outf(k, "restorecon: warning: ignoring "
                                "invalid RESTORECON_THREADS "
                                "'%s'\n", te);
            else { threads = (int)tvv; threads_source = "env"; }
        }
    } else threads_source = "option";
    for (i = 0; i < ninfile; i++) {
        /* -f 路径列表: guest 文件或 -f - fd0 真读 (phase65);
         * 换行分隔空行跳过, -0 时 NUL 分隔; 读失败确定
         * 失败 rc=1 不打标。 */
        char text[8192]; size_t tlen = 0;
        if (!strcmp(inorm[i], "-")) {
            const char *why = NULL;
            if (uk_restorecon_read_stdin(k, text, sizeof(text),
                                         &tlen, &why)) {
                uk_init_outf(k, "restorecon: -: file list path "
                                "invalid (%s)\n", why);
                *rc_out = 1; return 1;
            }
        } else {
            /* phase66: -f 文件超 8KiB 与 stdin 侧统一响亮
             * 失败不截断 (截断列表会静默漏打 root)。 */
            int truncated = 0;
            if (uk_init_read_guest_len2(k, inorm[i], text,
                                        sizeof(text), &tlen,
                                        &truncated)) {
                uk_init_outf(k, "restorecon: %s: cannot open "
                                "file list\n", inorm[i]);
                *rc_out = 1; return 1;
            }
            if (truncated) {
                uk_init_outf(k, "restorecon: %s: file list "
                                "too large\n", inorm[i]);
                *rc_out = 1; return 1;
            }
        }
        if (uk_restorecon_add_list(k, text, tlen, null_sep,
                                   norm, roots, &nroots)) {
            *rc_out = 1; return 1;
        }
    }
    if (!nroots) {
        uk_init_out(k, "usage: restorecon [-Rnv0] path... "
                       "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                       "[-o file] [-T n]\n");
        *rc_out = 1; return 1;
    }
    if (force) {
        /* -F 跟随根符号链接: memfs 链接链解析到目标条目时
         * 以目标路径为 root 打标; 悬空/下层链接保留原 root
         * (打链接本身, 不伪造目标)。 */
        for (i = 0; i < nroots; i++) {
            char cur[UK_PATH_CAP];
            int32_t fi = uk_memfs_follow(k, roots[i], cur,
                                         sizeof(cur));
            if (fi >= 0 && strcmp(cur, roots[i]))
                snprintf(norm[i], sizeof(norm[i]), "%s", cur);
        }
    }
    memset(&collect, 0, sizeof(collect));
    collect.k = k; collect.verbose = verbose;
    collect.sep = null_sep ? '\0' : '\n';
    if (have_out) {
        collect.cap = 16384;
        outbuf = (char *)xmalloc(collect.cap);
        outbuf[0] = 0; collect.buf = outbuf;
    }
    if (uk_restorecon_vfs_apply_paths(
            k, dry, &rs, &skipped, roots, (uint32_t)nroots,
            recursive, &missing, excl, (uint32_t)nexcl, force,
            &excluded,
            (verbose || have_out) ? uk_restorecon_verbose_out
                                  : NULL,
            &collect, &copyup, &copyup_skipped,
            force ? 2 : (user_role ? 1 : 0), digest_mode,
            &pat_total, &pat_unmatched, &digest_skipped,
            &digest_stored, skip_hard, one_fs, &hard_skipped,
            &xdev_skipped)) {
        free(outbuf);
        uk_init_outf(k, "restorecon: guest_policy=absent "
                        "dry_run=%d selinux=allow-only\n", dry);
        /* apt phase2: 无 guest 策略 = 无可打标, allow-only
         * 成功 rc=0 (真 Ubuntu 无 SELinux 时 restorecon
         * 缺席或 no-op); rc=1 会打断 tzdata postinst
         * (set -e + which restorecon 命中本 stub)。 */
        *rc_out = 0; return 1;
    }
    if (have_out) {
        /* -o changed 清单截断重写 guest 文件 (memfs 上层);
         * 写失败响亮登记 rc=1, 已落标不回滚 (只放行)。 */
        if (uk_init_memfs_file(k, onorm, 1) < 0) {
            uk_init_outf(k, "restorecon: %s: cannot write "
                            "output file\n", onorm);
            free(outbuf);
            *rc_out = 1; return 1;
        }
        if (collect.len)
            uk_init_memfs_write_len(k, onorm, outbuf,
                                    collect.len);
        free(outbuf);
    }
    if (progress)
        uk_init_outf(k, "restorecon: progress 100%% "
                        "processed=%u\n",
                     rs.changed + rs.unchanged + rs.unmatched +
                     excluded);
    if (missing && !ignore) {
        /* 逐条指出不存在的 root (与 apply 同口径复查) */
        for (i = 0; i < nroots; i++) {
            char mpath[UK_PATH_CAP], host[1024]; int found = 0;
            uint32_t fi;
            uk_memfs_path(k, roots[i], mpath, sizeof(mpath));
            for (fi = 0; fi < UK_NFILE && !found; fi++)
                if (k->files[fi].used)
                    found = uk_restorecon_root_hit(
                        mpath, k->files[fi].path, 1);
            if (!found &&
                uk_host_resolve(k, roots[i], host, sizeof(host),
                                1) == 0 &&
                access(host, F_OK) == 0)
                found = 1;
            if (!found)
                uk_init_outf(k, "restorecon: %s: No such file "
                                "or directory\n", roots[i]);
        }
    }
    if (warn_stats)
        uk_init_outf(k, "restorecon: selabel_stats patterns=%u "
                        "patterns_unmatched=%u "
                        "files_unmatched=%u\n",
                     pat_total, pat_unmatched, rs.unmatched);
    if (count_mode)
        uk_init_outf(k, "restorecon: count=%u\n", rs.changed);
    uk_init_outf(k, "restorecon: dry_run=%d changed=%u applied=%u "
                    "unchanged=%u unmatched=%u sink_failed=%u "
                    "missing=%u skipped_pats=%u excluded=%u "
                    "outfile_entries=%u outfile_overflow=%u "
                    "copyup=%u copyup_skipped=%u "
                    "digest_skipped=%u digest_stored=%u "
                    "pat_total=%u pat_unmatched=%u threads=%d "
                    "nomounts=%d hard_skipped=%u xdev_skipped=%u "
                    "threads_source=%s threads_exec=1 "
                    "selinux=allow-only\n",
                 dry, rs.changed, rs.applied, rs.unchanged,
                 rs.unmatched, rs.sink_failed, missing, skipped,
                 excluded, collect.entries, collect.overflow,
                 copyup, copyup_skipped, digest_skipped,
                 digest_stored, pat_total, pat_unmatched, threads,
                 nomounts, hard_skipped, xdev_skipped,
                 threads_source);
    *rc_out = (missing && !ignore) ? 1
            : (count_mode && rs.changed == 0) ? 1 : 0;
    return 1;
}

/* ---- dispatcher: systemd-notify (phase27) + NOTIFY_SOCKET
 * socket 面 (phase28) ----
 * sd_notify 两面同归属/同应用: 命令面 READY=/WATCHDOG=/
 * STATUS=/STOPPING= + --ready/--status; socket 面为
 * /run/systemd/notify (pathname/abstract) dgram 数据报,
 * 赋值行以 \n 分隔 (真 daemon sd_notify() 库调用形态),
 * 经 uk_sock.inc 投递 uk_notify_socket_send。归属按调用
 * 进程祖先链找服务主/helper pid (ExecStart 恒经 sh -c
 * 包装, 主进程树口径登记; phase30 NotifyAccess 区分:
 * main 只接受主进程树 (helper/Exec* 控制进程树拒绝),
 * exec 接受主+helper 树, none 全拒绝/丢弃; phase43
 * all 扩到本代 cgroup 全员: 祖先链断的 setsid/双 fork
 * 孤儿按 svc_cg 本代标记归属接受, exec/main 同形拒绝,
 * 旧代标记归属可辨但拒绝不串代)。phase33 MAINPID=/
 * ERRNO= 真应用 (见 uk_svc_notify_apply), BUSERROR=/
 * FDSTORE= 只登记不应用, EXTEND_TIMEOUT_USEC=
 * phase29/30 真延期 (启动/看门狗/停止宽限)。
 * 命令面无归属/未知选项确定失败 rc=1; socket 面同真
 * systemd: 数据报发送成功, 无归属/NotifyAccess=none 的
 * 赋值丢弃并 journal 明说, 不假应用。RELOADING=1 清
 * ready (须再 READY=1, 同 systemd)。 */
static uk_svc *uk_svc_notify_for_caller(uk_kernel *k,
                                        uint32_t pid,
                                        int *via_helper,
                                        int *via_cgroup) {
    int i, depth;
    uint32_t walk = pid;
    if (via_helper) *via_helper = 0;
    if (via_cgroup) *via_cgroup = 0;
    for (depth = 0; depth < 16 && walk > 1; depth++) {
        uk_proc *pr;
        for (i = 0; i < UK_NSVC; i++)
            if (uk_svcs[i].used &&
                (uk_svcs[i].main_pid == walk ||
                 uk_svcs[i].helper_pid == walk)) {
                if (via_helper)
                    *via_helper =
                        uk_svcs[i].helper_pid == walk &&
                        uk_svcs[i].main_pid != walk;
                return &uk_svcs[i];
            }
        pr = uk_proc_find(k, walk);
        if (!pr) break;
        walk = pr->ppid;
    }
    /* phase43: 祖先链断 (setsid/双 fork 孤儿, 主已退) 时
     * 按调用进程自身 svc_cg 成员标记归属: 本代标记
     * via_cgroup=1, 旧代标记 via_cgroup=2 (可辨归属但
     * access 判定拒绝, 不串代不冒充无服务)。 */
    {
        uk_proc *pr = uk_proc_find(k, pid);
        if (pr && pr->svc_cg) {
            uint32_t idx = (pr->svc_cg >> 24) - 1;
            uint32_t gen = pr->svc_cg & 0xffffff;
            if (idx < UK_NSVC && uk_svcs[idx].used && gen) {
                if (via_cgroup)
                    *via_cgroup =
                        gen == (uk_svcs[idx].cg_gen & 0xffffff)
                        ? 1 : 2;
                return &uk_svcs[idx];
            }
        }
    }
    return NULL;
}
/* phase30/43 NotifyAccess 判定: none 全拒; main 只主
 * 进程树 (拒 helper 树与 cgroup 孤儿); exec 主+helper
 * 树 (拒 cgroup 孤儿); all 另接受本代 cgroup 全员
 * (服务 active 时), 旧代标记全拒。返回 1 接受。 */
static int uk_svc_notify_access_ok(uk_svc *s, int via_helper,
                                   int via_cgroup) {
    if (!strcmp(s->notify_access, "none")) return 0;
    if (via_cgroup == 2) return 0;
    if (via_cgroup == 1)
        return !strcmp(s->notify_access, "all") &&
               s->state == 1;
    if (!strcmp(s->notify_access, "main") && via_helper)
        return 0;
    return 1;
}
static const char *uk_svc_notify_via_str(int via_helper,
                                         int via_cgroup) {
    if (via_cgroup == 2) return ", stale cgroup generation";
    if (via_cgroup == 1) return ", cgroup member process";
    if (via_helper) return ", helper process";
    return "";
}
/* phase33 MAINPID 换主监控: 新主无 svc 线程, 退出记账
 * (uk_init_on_proc_exit) 后由本线程按 svc 线程同口径转
 * 状态 (success/Result/Restart/OnFailure/OnSuccess)。
 * 主再换/服务已转状态即自退, pid 钉住不误转新代。 */
static void *uk_svc_mainmon_thread(void *op) {
    uk_mainmon_arg *a = (uk_mainmon_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 20000000L};
        int ec, sig_death, success, was_stopping;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->main_pid != a->pid || s->state != 1) {
            uk_kern_release(); break;
        }
        if (!s->main_exited || s->main_exit_pid != a->pid) {
            uk_kern_release(); continue;
        }
        ec = s->main_exit_ec;
        s->exit_status = ec;
        uk_init_logf("service %s main pid=%u exited status=%d",
                     s->name, a->pid, ec);
        sig_death = (ec >= 129 && ec <= 160) ? ec - 128 : 0;
        success = !s->watchdog_fired &&
                  uk_svc_exit_success(s, ec);
        if (!s->result[0])
            snprintf(s->result, sizeof(s->result), "%s",
                     success ? "success" :
                     sig_death ? "signal" : "exit-code");
        /* phase39: 换主后新主退出剩余清理同 svc 线程口径
         * (新主槽已被 adopted 回收, pgid 以主 pid 近似:
         * spawn 独立 pgid=pid, daemon 子进程默认继承) */
        if (!s->stopping && s->remain && success) {
            s->remain_main_pid = a->pid;
            s->remain_pgid = a->pid;
        }
        if (!s->stopping && !(s->remain && success))
            uk_svc_cleanup_remaining(k, s, a->pid, a->pid,
                                     0, "main-exit");
        if (!s->stopping && s->restarts < 5 &&
            (!strcmp(s->restart, "always") ||
             (!strcmp(s->restart, "on-failure") && !success) ||
             (!strcmp(s->restart, "on-success") && success) ||
             (!strcmp(s->restart, "on-watchdog") &&
              s->watchdog_fired) ||
             (!strcmp(s->restart, "on-abnormal") &&
              (s->watchdog_fired || sig_death)) ||
             (!strcmp(s->restart, "on-abort") && sig_death &&
              sig_death != 1 && sig_death != 2 &&
              sig_death != 15 && sig_death != 13))) {
            int waited = 0, delay_ms;
            s->restarts++;
            delay_ms = uk_svc_restart_delay_ms(s);
            uk_init_logf("service %s restart %d (%s) after %dms",
                         s->name, s->restarts, s->restart,
                         delay_ms);
            uk_kern_release();
            while (waited < delay_ms && !s->stopping) {
                struct timespec s2 = {0, 10000000L};
                nanosleep(&s2, NULL); waited += 10;
            }
            uk_kern_acquire();
            if (s->main_pid != a->pid) {
                uk_kern_release(); break;
            }
            if (s->stopping) {
                s->state = 0; s->main_pid = 0; s->stopping = 0;
                uk_init_logf("service %s restart cancelled "
                             "by stop", s->name);
            } else {
                s->state = 0; s->main_pid = 0;
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s,
                                         "preserve-no-restart");
                uk_tls_pid = 1000;
                uk_proc_switch(k, 1000);
                if (uk_svc_start(k, s) != 0)
                    uk_init_logf("service %s restart start "
                                 "failed", s->name);
            }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        was_stopping = s->stopping;
        s->state = success ? (s->remain ? 1 : 0) : 2;
        if (was_stopping) s->state = 0;
        s->main_pid = 0; s->stopping = 0;
        if (s->fdstore_preserve == 2)
            uk_svc_fdstore_clear(k, s, "preserve-no-exit");
        if (s->state == 2) uk_svc_fire_onfailure(k, s);
        else if (success && !was_stopping)
            uk_svc_fire_onsuccess(k, s);
        uk_kern_broadcast(); uk_kern_release(); break;
    }
    free(a);
    return NULL;
}
/* 单条赋值应用, 返回 1 已应用/登记, 0 未知 (调用方决定
 * 命令面忽略计数/socket 面 journal)。 */
static int uk_svc_notify_apply(uk_kernel *k, uk_svc *s,
                               const char *a) {
    if (!strcmp(a, "READY=1")) {
        s->notify_ready = 1;
        s->last_watchdog_ms = uk_svc_now_ms();
        uk_init_logf("service %s notify READY=1", s->name);
    } else if (!strcmp(a, "RELOADING=1")) {
        s->notify_ready = 0;
        uk_init_logf("service %s notify RELOADING=1", s->name);
    } else if (!strcmp(a, "WATCHDOG=1")) {
        s->last_watchdog_ms = uk_svc_now_ms();
    } else if (!strcmp(a, "WATCHDOG=trigger")) {
        if (s->watchdog_ms > 0) {
            s->last_watchdog_ms =
                uk_svc_now_ms() - s->watchdog_ms - 1;
            uk_init_logf("service %s notify WATCHDOG=trigger",
                         s->name);
        } else
            uk_init_logf("service %s notify WATCHDOG=trigger "
                         "ignored (no WatchdogSec)", s->name);
    } else if (!strncmp(a, "STATUS=", 7)) {
        snprintf(s->notify_status, sizeof(s->notify_status),
                 "%s", a + 7);
    } else if (!strcmp(a, "STOPPING=1")) {
        uk_init_logf("service %s notify STOPPING=1", s->name);
    } else if (!strncmp(a, "EXTEND_TIMEOUT_USEC=", 20)) {
        /* phase29 真延期: 截止 = max(现有 extend, now+usec);
         * 启动等待/看门狗均查 extend_until_ms。非法/非正/
         * 溢出值 journal 不应用, 不假延期。 */
        char *end = NULL;
        long long usec = strtoll(a + 20, &end, 10);
        if (!end || *end || usec <= 0 || usec > 3600000000LL)
            uk_init_logf("service %s notify EXTEND_TIMEOUT_USEC "
                         "invalid value %.24s ignored",
                         s->name, a + 20);
        else {
            int64_t until = uk_svc_now_ms() + usec / 1000;
            if (until > s->extend_until_ms)
                s->extend_until_ms = until;
            uk_init_logf("service %s notify "
                         "EXTEND_TIMEOUT_USEC=%lld applied",
                         s->name, usec);
        }
    } else if (!strncmp(a, "MAINPID=", 8)) {
        /* phase33 真换主: 目标须活进程、非 pid1、非他服务
         * 主/helper, 且为本服务主/helper 树后代 (含自身)
         * 或 phase43 本代 cgroup 成员 (setsid 孤儿祖先链
         * 断亦可, 旧代/他服务标记不认)。非法 journal
         * 不应用, 主不变。换主后旧主退出不转状态 (svc
         * 线程), 新主退出监控线程转状态, watchdog 随新主
         * 另起监控 (旧监控见 main_pid 变自退)。 */
        char *end = NULL;
        long v = strtol(a + 8, &end, 10);
        uk_proc *pr = NULL;
        int ok = end && end != a + 8 && !*end &&
                 v > 1 && v < 100000000L;
        if (ok) {
            int i, depth;
            uint32_t pid = (uint32_t)v, walk = pid;
            pr = uk_proc_find(k, pid);
            if (!pr || pr->state == 3) ok = 0;
            for (i = 0; ok && i < UK_NSVC; i++)
                if (uk_svcs[i].used && &uk_svcs[i] != s &&
                    (uk_svcs[i].main_pid == pid ||
                     uk_svcs[i].helper_pid == pid))
                    ok = 0;
            if (ok && pid != s->main_pid &&
                pid != s->helper_pid) {
                ok = 0;
                /* phase43: 本代 cgroup 成员目标直接认 */
                if (pr && s->cg_gen && pr->svc_cg ==
                    (((uint32_t)(s - uk_svcs) + 1) << 24 |
                     (s->cg_gen & 0xffffff)))
                    ok = 1;
                for (depth = 0; !ok && depth < 32 && walk > 1;
                     depth++) {
                    uk_proc *wp = uk_proc_find(k, walk);
                    if (!wp) break;
                    walk = wp->ppid;
                    if (walk == s->main_pid ||
                        walk == s->helper_pid) { ok = 1; break; }
                }
            }
        }
        if (!ok)
            uk_init_logf("service %s notify MAINPID=%.24s "
                         "rejected, main unchanged pid=%u",
                         s->name, a + 8, s->main_pid);
        else if ((uint32_t)v == s->main_pid)
            uk_init_logf("service %s notify MAINPID=%ld "
                         "applied (already main)", s->name, v);
        else {
            uint32_t old = s->main_pid;
            uk_mainmon_arg *ma;
            pthread_t mth;
            s->main_pid = (uint32_t)v;
            s->main_exited = 0; s->main_exit_pid = 0;
            uk_init_logf("service %s notify MAINPID=%ld "
                         "applied (main %u -> %ld)",
                         s->name, v, old, v);
            ma = (uk_mainmon_arg *)xmalloc(sizeof(*ma));
            ma->k = k; ma->svc = (int)(s - uk_svcs);
            ma->pid = (uint32_t)v;
            if (pthread_create(&mth, NULL,
                               uk_svc_mainmon_thread, ma) == 0)
                pthread_detach(mth);
            else {
                free(ma);
                uk_init_logf("service %s main monitor spawn "
                             "failed", s->name);
            }
            if (s->watchdog_ms > 0) {
                uk_wd_arg *wa =
                    (uk_wd_arg *)xmalloc(sizeof(*wa));
                pthread_t wth;
                wa->k = k; wa->svc = (int)(s - uk_svcs);
                wa->pid = (uint32_t)v;
                if (pthread_create(&wth, NULL,
                                   uk_svc_watchdog_thread,
                                   wa) == 0)
                    pthread_detach(wth);
                else free(wa);
            }
        }
    } else if (!strncmp(a, "ERRNO=", 6)) {
        /* phase33: errno 码存储展示 (status/show Errno=),
         * 新代清零; 非法值 journal 不应用。 */
        char *end = NULL;
        long v = strtol(a + 6, &end, 10);
        if (!end || end == a + 6 || *end || v < 0 || v > 9999)
            uk_init_logf("service %s notify ERRNO=%.24s "
                         "invalid value ignored",
                         s->name, a + 6);
        else {
            s->notify_errno = (int)v;
            uk_init_logf("service %s notify ERRNO=%ld applied",
                         s->name, v);
        }
    } else if (!strncmp(a, "BUSERROR=", 9)) {
        /* phase34: D-Bus error name 存储展示 (status/show
         * BusError=), 新代清零; 空值清除; 非法字符/超长
         * journal 不应用不假存。 */
        const char *v = a + 9; size_t vl = strlen(v), vi;
        int ok = vl < sizeof(s->notify_buserror);
        for (vi = 0; ok && vi < vl; vi++) {
            char c = v[vi];
            if (!((c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-'))
                ok = 0;
        }
        if (!ok)
            uk_init_logf("service %s notify BUSERROR=%.24s "
                         "invalid value ignored", s->name, v);
        else {
            snprintf(s->notify_buserror,
                     sizeof(s->notify_buserror), "%s", v);
            uk_init_logf("service %s notify BUSERROR=%s applied",
                         s->name, v[0] ? v : "(cleared)");
        }
    } else if (!strncmp(a, "FDSTORE=", 8) ||
               !strncmp(a, "FDNAME=", 7) ||
               !strncmp(a, "FDSTOREREMOVE=", 14)) {
        /* phase34: FDSTORE 只经 NOTIFY_SOCKET SCM_RIGHTS
         * ancillary 真存; 命令面/无 ancillary 明确拒绝,
         * 不登记冒充已存。socket 面在 handler 拦截处理,
         * 不进本分支。 */
        uk_init_logf("service %s notify %.24s rejected: "
                     "FDSTORE requires SCM_RIGHTS ancillary "
                     "on NOTIFY_SOCKET", s->name, a);
    } else {
        return 0;
    }
    return 1;
}
/* phase28: NOTIFY_SOCKET 数据报入口 (uk_sock.inc 前置声明)。
 * 返回 len (发送成功口径同真 systemd), 赋值按行应用;
 * 无归属/NotifyAccess=none 丢弃 + journal, 不假应用。
 * phase34: pass/npass 为 SCM_RIGHTS ancillary fd (已 +ref,
 * 所有权转入本函数): FDSTORE=1+FDNAME= 真存入服务
 * fdstore (FileDescriptorStoreMax=0/超限拒绝并释放),
 * FDSTOREREMOVE=1+FDNAME= 按名移除, 其余情形 ancillary
 * 一律释放不泄漏不假存。 */
static int32_t uk_notify_socket_send(uk_kernel *k,
                                     const uint8_t *data,
                                     uint32_t len,
                                     uk_fd *pass, int npass) {
    uint32_t pid = k->cur_pid ? k->cur_pid : uk_tls_pid;
    int via_helper = 0, via_cgroup = 0, i;
    uk_svc *s = uk_svc_notify_for_caller(k, pid, &via_helper,
                                         &via_cgroup);
    char buf[1024], *save = NULL, *line;
    char fdname[64] = "stored";
    int fdstore = 0, fdremove = 0, fdname_ok = 1;
    uint32_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    if (!s || !uk_svc_notify_access_ok(s, via_helper,
                                       via_cgroup)) {
        if (!s)
            uk_init_logf("notify socket: no service for caller "
                         "pid=%u, datagram ignored", pid);
        else
            uk_init_logf("service %s notify socket rejected "
                         "(NotifyAccess=%s%s)", s->name,
                         s->notify_access,
                         uk_svc_notify_via_str(via_helper,
                                               via_cgroup));
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
        return (int32_t)len;
    }
    memcpy(buf, data, n); buf[n] = 0;
    if (len > n)
        uk_init_logf("service %s notify socket datagram "
                     "truncated %u->%u", s->name, len, n);
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        size_t ll = strlen(line);
        while (ll && (line[ll - 1] == '\r' ||
                      line[ll - 1] == ' ' ||
                      line[ll - 1] == '\t'))
            line[--ll] = 0;
        if (!ll) continue;
        if (!strcmp(line, "FDSTORE=1")) { fdstore = 1; continue; }
        if (!strcmp(line, "FDSTOREREMOVE=1")) {
            fdremove = 1; continue;
        }
        if (!strncmp(line, "FDNAME=", 7)) {
            const char *v = line + 7; size_t vl = strlen(v), vi;
            fdname_ok = vl > 0 && vl < sizeof(fdname);
            for (vi = 0; fdname_ok && vi < vl; vi++) {
                char c = v[vi];
                if (!((c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') ||
                      c == '.' || c == '_' || c == '-'))
                    fdname_ok = 0;
            }
            if (fdname_ok)
                snprintf(fdname, sizeof(fdname), "%s", v);
            continue;
        }
        if (!uk_svc_notify_apply(k, s, line))
            uk_init_logf("service %s notify socket unknown "
                         "assignment %.32s ignored",
                         s->name, line);
    }
    if (fdremove) {
        int removed = 0, w = 0;
        if (!fdname_ok)
            uk_init_logf("service %s notify FDSTOREREMOVE "
                         "rejected: invalid FDNAME", s->name);
        else {
            for (i = 0; i < s->fdstore_n; i++) {
                if (!strcmp(s->fdstore_name[i], fdname)) {
                    uk_svc_fdstore_release_one(
                        k, &s->fdstore[i]);
                    removed++;
                } else {
                    if (w != i) {
                        s->fdstore[w] = s->fdstore[i];
                        snprintf(s->fdstore_name[w],
                                 sizeof(s->fdstore_name[w]),
                                 "%s", s->fdstore_name[i]);
                    }
                    w++;
                }
            }
            s->fdstore_n = w;
            uk_init_logf("service %s notify FDSTOREREMOVE "
                         "name=%s removed=%d count=%d",
                         s->name, fdname, removed,
                         s->fdstore_n);
        }
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
    } else if (fdstore) {
        int cap = s->fdstore_max < 8 ? s->fdstore_max : 8;
        int stored = 0;
        if (!fdname_ok || npass <= 0 || cap <= 0)
            uk_init_logf("service %s notify FDSTORE rejected: "
                         "%s (max=%d ancillary=%d)",
                         s->name,
                         !fdname_ok ? "invalid FDNAME" :
                         npass <= 0 ? "no SCM_RIGHTS ancillary" :
                         "FileDescriptorStoreMax=0",
                         s->fdstore_max, npass);
        for (i = 0; i < npass; i++) {
            if (fdname_ok && s->fdstore_n < cap) {
                s->fdstore[s->fdstore_n] = pass[i];
                snprintf(s->fdstore_name[s->fdstore_n],
                         sizeof(s->fdstore_name[0]),
                         "%s", fdname);
                s->fdstore_n++; stored++;
            } else
                uk_svc_fdstore_release_one(k, &pass[i]);
        }
        if (stored)
            uk_init_logf("service %s notify FDSTORE stored=%d "
                         "name=%s count=%d max=%d",
                         s->name, stored, fdname,
                         s->fdstore_n, s->fdstore_max);
        else if (fdname_ok && npass > 0 && cap > 0)
            uk_init_logf("service %s notify FDSTORE rejected: "
                         "store full count=%d max=%d",
                         s->name, s->fdstore_n,
                         s->fdstore_max);
    } else if (npass > 0) {
        uk_init_logf("service %s notify socket ancillary "
                     "%d fd(s) without FDSTORE=1 discarded",
                     s->name, npass);
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
    }
    return (int32_t)len;
}
static int uk_systemd_notify_cmd(uk_kernel *k, char **argv,
                                 int *rc_out) {
    int via_helper = 0, via_cgroup = 0;
    uk_svc *s = uk_svc_notify_for_caller(
        k, k->cur_pid ? k->cur_pid : uk_tls_pid, &via_helper,
        &via_cgroup);
    int i, applied = 0;
    if (!s) {
        uk_init_outf(k, "systemd-notify: no service for caller "
                        "pid=%u\n", k->cur_pid);
        *rc_out = 1; return 1;
    }
    if (!uk_svc_notify_access_ok(s, via_helper, via_cgroup)) {
        uk_init_logf("service %s notify rejected "
                     "(NotifyAccess=%s%s)", s->name,
                     s->notify_access,
                     uk_svc_notify_via_str(via_helper,
                                           via_cgroup));
        uk_init_outf(k, "systemd-notify: NotifyAccess=%s for "
                        "%s.service\n", s->notify_access,
                     s->name);
        *rc_out = 1; return 1;
    }
    for (i = 1; argv[i]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--ready")) a = "READY=1";
        else if (!strncmp(a, "--status=", 9)) {
            snprintf(s->notify_status, sizeof(s->notify_status),
                     "%s", a + 9);
            applied++; continue;
        } else if (!strcmp(a, "--status") && argv[i + 1]) {
            snprintf(s->notify_status, sizeof(s->notify_status),
                     "%s", argv[++i]);
            applied++; continue;
        } else if (!strncmp(a, "--pid=", 6)) {
            uk_init_logf("service %s notify --pid registered "
                         "only", s->name);
            continue;
        } else if (a[0] == '-' && a[1] == '-') {
            uk_init_outf(k, "systemd-notify: unknown option %s\n",
                         a);
            *rc_out = 1; return 1;
        }
        if (uk_svc_notify_apply(k, s, a)) applied++;
        else
            uk_init_logf("service %s notify unknown assignment "
                         "%.32s ignored", s->name, a);
    }
    if (!applied) {
        uk_init_out(k, "usage: systemd-notify READY=1|"
                       "WATCHDOG=1|STATUS=text|STOPPING=1\n");
        *rc_out = 1; return 1;
    }
    *rc_out = 0; return 1;
}

/* ---- dispatcher: systemctl/service/rc-service/journalctl ---- */
/* phase68: restorecon dispatcher 拦截收窄。此前按 argv[0]
 * basename 无条件拦截: 树内真 restorecon (policycoreutils
 * 二进制/脚本, 含 canonical 路径覆盖 stub 者) 永不执行,
 * execve 任意文件冒充 argv[0]=restorecon 亦被自答, 缺失/
 * 已删路径假成功。现仅当 execve 目标经全链接展开
 * (中间+最终分量, 同 uk_read_guest_file 口径) 后解析到
 * 精确 stub 内容 (memfs 上层或 rootfs 下层 host 文件,
 * 内容逐字节等于 uk_init_install_stubs 写入的标记) 时
 * 且解析后 basename 为 restorecon 时才 dispatcher 自答
 * (各 dispatcher stub 同文, 须 basename 区分 systemctl
 * 等): canonical stub、指向 stub 的符号链接、复制为
 * restorecon 名的 stub 均命中 (argv[0] 可任意); 真文件、
 * 缺失、已删 stub、whiteout、链接环一律放行真 execve
 * 按真语义执行/报错。systemctl 等其余 dispatcher 命令
 * 仍 basename 拦截 (init 线余面, 登记不混改)。 */
#define UK_INIT_STUB_TEXT \
    "#!/bin/sh\n# ukernel-init dispatcher stub\n"
static int uk_restorecon_dispatch_target(uk_kernel *k,
                                          const char *guest) {
    char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP], host[1024];
    int32_t fi;
    if (!guest || !guest[0]) return 0;
    if (uk_restorecon_norm(k, guest, resolved, sizeof(resolved)))
        return 0;
    if (uk_expand_links(k, resolved, sizeof(resolved), 1, 0,
                        "/", NULL))
        return 0; /* 环/中间错误: 放行真 execve 报错 */
    { const char *bn = strrchr(resolved, '/');
      if (strcmp(bn ? bn + 1 : resolved, "restorecon"))
          return 0; /* stub 同文: 非 restorecon 名不自答 */ }
    uk_memfs_path(k, resolved, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) {
        uk_file *f = &k->files[fi];
        return (f->mode & 0170000u) == 0100000u &&
               f->len == sizeof(UK_INIT_STUB_TEXT) - 1 &&
               !memcmp(f->data, UK_INIT_STUB_TEXT, f->len);
    }
    if (uk_persist_whiteouted(k, resolved)) return 0;
    if (uk_host_resolve(k, resolved, host, sizeof(host), 1) == 0) {
        struct stat st; FILE *fp; char buf[sizeof(UK_INIT_STUB_TEXT)];
        size_t n;
        if (stat(host, &st) || !S_ISREG(st.st_mode) ||
            st.st_size != (off_t)(sizeof(UK_INIT_STUB_TEXT) - 1))
            return 0;
        fp = fopen(host, "rb");
        if (!fp) return 0;
        n = fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
        return n == sizeof(UK_INIT_STUB_TEXT) - 1 &&
               !memcmp(buf, UK_INIT_STUB_TEXT, n);
    }
    return 0;
}
static int uk_init_cmd(uk_kernel *k, const char *guest,
                       char **argv, char **envp, int *rc_out) {
    const char *bn = strrchr(argv[0], '/');
    const char *cmd; int i;
    bn = bn ? bn + 1 : argv[0];
    *rc_out = 0;
    if (uk_restorecon_dispatch_target(k, guest))
        return uk_restorecon_cmd(k, argv, envp, rc_out);
    if (!strcmp(bn, "restorecon"))
        return 0; /* 真文件/缺失/argv[0] 冒充: 放行真 execve */
    if (!strcmp(bn, "systemd-notify"))
        return uk_systemd_notify_cmd(k, argv, rc_out);
    if (!strcmp(bn, "journalctl")) {
        const char *unit = NULL; int nlines = 0;
        /* phase31 字段匹配 (同真 journalctl FIELD=value):
         * _SYSTEMD_INVOCATION_ID=<32hex> / --invocation=<id>
         * 按记录时刻 invocation 快照过滤 (旧代行不串新代),
         * _SYSTEMD_UNIT=<name>[.service] 按 unit 过滤;
         * 多字段 AND; 未知字段无命中 (-- No entries --),
         * 不假装全量。-u 仍读服务 stdout 日志文件。 */
        const char *m_inv = NULL, *m_unit = NULL;
        int m_unknown = 0;
        for (i = 1; argv[i]; i++) {
            if (!strcmp(argv[i], "-u") && argv[i + 1]) unit = argv[++i];
            else if (!strncmp(argv[i], "--unit=", 7)) unit = argv[i] + 7;
            else if (!strcmp(argv[i], "-n") && argv[i + 1])
                nlines = atoi(argv[++i]);
            else if (!strncmp(argv[i], "--invocation=", 13))
                m_inv = argv[i] + 13;
            else if (!strncmp(argv[i],
                              "_SYSTEMD_INVOCATION_ID=", 23))
                m_inv = argv[i] + 23;
            else if (!strncmp(argv[i], "_SYSTEMD_UNIT=", 14))
                m_unit = argv[i] + 14;
            else if (strchr(argv[i], '=') && argv[i][0] != '-')
                m_unknown = 1;
        }
        /* phase32 --invocation 解析: 32hex 精确 / 相对代次
         * 0=最新 -1=上一代 (配 -u/_SYSTEMD_UNIT 按该 unit
         * 历史环, 无 unit 按 journal 快照最近不同
         * invocation); 非法/越界 -- No entries --。 */
        { char resolved_inv[33] = ""; int inv_bad = 0;
          if (m_inv) {
            const char *v = m_inv; char *end = NULL;
            long rel = strtol(v, &end, 10);
            /* 相对代次仅 "0"/"-N" 短形: 32 位全零是
             * invocation id 本身, 不得误作相对 0 */
            int is_rel = end != v && end && !*end &&
                         rel <= 0 && rel >= -1000 &&
                         (!strcmp(v, "0") || v[0] == '-');
            if (is_rel) {
                const char *uname = unit ? unit : m_unit;
                if (uname) {
                    uk_svc *sv = uk_svc_find(k, uname, 1);
                    int slot = sv ? uk_svc_inv_hist_slot(
                                        sv, (int)rel) : -1;
                    if (slot < 0) inv_bad = 1;
                    else snprintf(resolved_inv,
                                  sizeof(resolved_inv), "%s",
                                  sv->inv_hist_id[slot]);
                } else {
                    char seen[16][33]; int nseen = 0, j;
                    for (j = uk_init_log_len - 1; j >= 0; j--) {
                        int idx = (uk_init_log_head -
                                   uk_init_log_len + j +
                                   UK_INIT_LOG_LINES * 2) %
                                  UK_INIT_LOG_LINES, t, dup = 0;
                        const char *iv = uk_init_log_inv[idx];
                        if (!iv[0]) continue;
                        for (t = 0; t < nseen; t++)
                            if (!strcmp(seen[t], iv)) dup = 1;
                        if (dup) continue;
                        if (nseen < 16)
                            snprintf(seen[nseen++], 33, "%s", iv);
                        if (nseen - 1 == -rel) {
                            snprintf(resolved_inv,
                                     sizeof(resolved_inv),
                                     "%s", iv);
                            break;
                        }
                    }
                    if (!resolved_inv[0]) inv_bad = 1;
                }
            } else if (strlen(v) == 32) {
                int t;
                for (t = 0; t < 32; t++) {
                    char c = v[t];
                    if (c >= 'A' && c <= 'F') c += 32;
                    if (!((c >= '0' && c <= '9') ||
                          (c >= 'a' && c <= 'f'))) inv_bad = 1;
                    resolved_inv[t] = c;
                }
                resolved_inv[32] = 0;
            } else inv_bad = 1;
            if (inv_bad) {
                uk_init_out(k, "-- No entries --\n");
                return 1;
            }
            /* resolved_inv 生命周期: 本块后 m_inv 指向栈
             * 缓冲, 须在同块内消费 -- 切片与字段过滤均
             * 在下方同作用域完成 (见块尾标记)。 */
            m_inv = resolved_inv;
          }
        /* phase32 -u + invocation: 服务 stdout 该代切片
         * (历史环最近 8 代; 更旧代次切片已覆盖如实
         * No entries, init 日志字段过滤仍可查旧行)。 */
        if (unit && m_inv && !m_unknown) {
            uk_svc *sv = uk_svc_find(k, unit, 1);
            int rel, slot = -1;
            if (!uk_svc_known(sv)) {
                uk_init_outf(k, "No journal files were found "
                                "for %s.\n", unit);
                *rc_out = 1; return 1;
            }
            if (m_unit) {
                size_t ul = strlen(m_unit);
                if (ul > 8 &&
                    !strcmp(m_unit + ul - 8, ".service")) ul -= 8;
                if (ul != strlen(sv->name) ||
                    strncmp(m_unit, sv->name, ul)) {
                    uk_init_out(k, "-- No entries --\n");
                    return 1;
                }
            }
            for (rel = 0; rel > -8; rel--) {
                int sl = uk_svc_inv_hist_slot(sv, rel);
                if (sl >= 0 &&
                    !strcmp(sv->inv_hist_id[sl], m_inv)) {
                    slot = sl; break;
                }
            }
            if (slot < 0) {
                uk_init_out(k, "-- No entries --\n");
                return 1;
            }
            { char path[160], mpath[192]; int32_t fi;
              uint32_t start = sv->inv_hist_off[slot], stop, pos;
              snprintf(path, sizeof(path), "/var/log/%s.log",
                       sv->name);
              uk_memfs_path(k, path, mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath);
              if (fi < 0 || !k->files[fi].data) {
                  uk_init_out(k, "-- No entries --\n");
                  return 1;
              }
              stop = rel == 0 ? k->files[fi].len
                     : sv->inv_hist_off[
                           uk_svc_inv_hist_slot(sv, rel + 1)];
              if (start > k->files[fi].len)
                  start = k->files[fi].len;
              if (stop > k->files[fi].len)
                  stop = k->files[fi].len;
              if (stop < start) stop = start;
              if (nlines > 0) { /* -n 取切片末尾行 */
                  uint32_t q = stop; int seen_nl = 0;
                  if (q > start &&
                      k->files[fi].data[q - 1] == '\n') q--;
                  while (q > start && seen_nl < nlines) {
                      q--;
                      if (k->files[fi].data[q] == '\n')
                          seen_nl++;
                  }
                  if (seen_nl >= nlines) start = q + 1;
              }
              if (stop <= start) {
                  uk_init_out(k, "-- No entries --\n");
                  return 1;
              }
              for (pos = start; pos < stop; ) {
                  char chunk[513]; uint32_t n = stop - pos;
                  if (n > 512) n = 512;
                  memcpy(chunk, k->files[fi].data + pos, n);
                  chunk[n] = 0;
                  uk_init_out(k, chunk);
                  pos += n;
              }
              if (k->files[fi].data[stop - 1] != '\n')
                  uk_init_out(k, "\n");
              return 1;
            }
        }
        if (m_inv || m_unit || m_unknown) {
            int cnt = uk_init_log_len, j, shown = 0;
            char want_unit[64] = "";
            if (m_unit) {
                size_t ul = strlen(m_unit);
                if (ul > 8 && !strcmp(m_unit + ul - 8, ".service"))
                    ul -= 8;
                if (ul >= sizeof(want_unit)) ul = sizeof(want_unit) - 1;
                memcpy(want_unit, m_unit, ul); want_unit[ul] = 0;
            }
            { int total = 0, skip = 0, seen = 0;
              for (j = 0; j < cnt && !m_unknown; j++) {
                int idx = (uk_init_log_head - uk_init_log_len + j
                           + UK_INIT_LOG_LINES * 2)
                          % UK_INIT_LOG_LINES;
                if (m_inv &&
                    strcmp(uk_init_log_inv[idx], m_inv)) continue;
                if (m_unit &&
                    strcmp(uk_init_log_unit[idx], want_unit))
                    continue;
                total++;
              }
              if (nlines > 0 && total > nlines)
                  skip = total - nlines; /* -n 取末尾同真口径 */
            for (j = 0; j < cnt; j++) {
                int idx = (uk_init_log_head - uk_init_log_len + j
                           + UK_INIT_LOG_LINES * 2)
                          % UK_INIT_LOG_LINES;
                if (m_unknown) continue;
                if (m_inv &&
                    strcmp(uk_init_log_inv[idx], m_inv)) continue;
                if (m_unit &&
                    strcmp(uk_init_log_unit[idx], want_unit))
                    continue;
                if (seen++ < skip) continue;
                uk_init_outf(k, "%s _SYSTEMD_UNIT=%s.service "
                                "_SYSTEMD_INVOCATION_ID=%s\n",
                             uk_init_log[idx],
                             uk_init_log_unit[idx],
                             uk_init_log_inv[idx]);
                shown++;
            } }
            if (!shown) uk_init_out(k, "-- No entries --\n");
            return 1;
        }
        } /* phase32 resolved_inv 作用域 */
        if (unit) {
            uk_svc *s = uk_svc_find(k, unit, 1);
            char path[160], text[8192];
            if (!uk_svc_known(s)) {
                uk_init_outf(k, "No journal files were found for %s.\n",
                             unit);
                *rc_out = 1; return 1;
            }
            snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
            if (uk_init_read_guest(k, path, text, sizeof(text)) == 0)
                uk_init_out(k, text);
            else uk_init_out(k, "-- No entries --\n");
            return 1;
        }
        { int start = uk_init_log_len > UK_INIT_LOG_LINES
                      ? 0 : 0, cnt = uk_init_log_len, j;
          if (nlines > 0 && cnt > nlines) { start = cnt - nlines;
                                            cnt = nlines; }
          for (j = 0; j < cnt; j++) {
              int idx = (uk_init_log_head - uk_init_log_len + start + j
                         + UK_INIT_LOG_LINES * 2) % UK_INIT_LOG_LINES;
              uk_init_outf(k, "%s\n", uk_init_log[idx]);
          }
          if (!cnt) uk_init_out(k, "-- No entries --\n"); }
        return 1;
    }
    if (strcmp(bn, "systemctl") && strcmp(bn, "service") &&
        strcmp(bn, "rc-service") && strcmp(bn, "rc-update"))
        return 0;
    /* 参数归一: systemctl <verb> [unit] / service <unit> <verb> /
     * rc-service <unit> <verb> / rc-update add|del|show [unit] */
    { const char *verb = NULL, *unit = NULL;
      /* Init phase77: systemctl 多 unit 收集 (上限 16,
       * 超出点名拒不静默吞); service/rc 单 unit 同面 */
      const char *units77[16]; int n_units77 = 0;
      if (!strcmp(bn, "systemctl")) {
          for (i = 1; argv[i]; i++) {
              if (argv[i][0] == '-') {
                  if (!strcmp(argv[i], "--version")) {
                      uk_init_out(k, "systemd 255 (ukernel-init)\n");
                      return 1;
                  }
                  continue;
              }
              if (!verb) verb = argv[i];
              else if (n_units77 < 16)
                  units77[n_units77++] = argv[i];
              else {
                  uk_init_outf(k, "systemctl: too many units\n");
                  *rc_out = 1; return 1;
              }
          }
          if (!verb) verb = "list-units";
          unit = n_units77 ? units77[0] : NULL;
      } else if (!strcmp(bn, "rc-update")) {
          verb = argv[1]; unit = argv[2];
          if (verb && !strcmp(verb, "add")) verb = "enable";
          else if (verb && !strcmp(verb, "del")) verb = "disable";
          else if (!verb || !strcmp(verb, "show")) verb = "list-unit-files";
          if (unit) units77[n_units77++] = unit;
      } else {
          unit = argv[1]; verb = argv[2];
          if (unit && !strcmp(unit, "--status-all")) {
              verb = "list-units"; unit = NULL;
          }
          if (!verb) verb = "status";
          if (unit) units77[n_units77++] = unit;
      }
      if (!strcmp(verb, "daemon-reload")) {
          uk_svc_daemon_reload(k); /* init-boot phase41 */
          return 1;
      }
      if (!strcmp(verb, "list-timers")) {
          int any = 0;
          for (i = 0; i < UK_NSVC; i++) if (uk_svcs[i].used &&
              uk_svcs[i].is_timer && uk_svc_known(&uk_svcs[i])) {
              uk_svc *ts = &uk_svcs[i];
              uk_init_outf(k, "%s.timer %s next-in-ms=%lld "
                              "unit=%s.service %s\n", ts->name,
                           uk_svc_state_str(ts),
                           ts->timer_deadline_ms
                               ? (long long)(ts->timer_deadline_ms -
                                             uk_svc_now_ms())
                               : -1LL,
                           ts->timer_unit[0] ? ts->timer_unit
                                             : ts->name,
                           ts->desc);
              any = 1;
          }
          if (!any) uk_init_out(k, "0 timers listed.\n");
          return 1;
      }
      if (!strcmp(verb, "list-sockets")) {
          int any = 0;
          for (i = 0; i < UK_NSVC; i++) if (uk_svcs[i].used &&
              uk_svcs[i].is_socket && uk_svc_known(&uk_svcs[i])) {
              uk_svc *ss = &uk_svcs[i];
              uk_init_outf(k, "%s.socket %s listen=%s "
                              "service=%s.service %s\n", ss->name,
                           uk_svc_state_str(ss),
                           ss->sock_nlisten ? ss->sock_listen[0]
                                            : "(none)",
                           ss->sock_service[0] ? ss->sock_service
                                               : ss->name,
                           ss->desc);
              any = 1;
          }
          if (!any) uk_init_out(k, "0 sockets listed.\n");
          return 1;
      }
      if (!strcmp(verb, "list-units") ||
          !strcmp(verb, "list-unit-files")) {
          int any = 0;
          for (i = 0; i < UK_NSVC; i++) if (uk_svcs[i].used &&
                                            uk_svc_known(&uk_svcs[i])) {
              uk_init_outf(k, "%s.%s %s %s %s\n", uk_svcs[i].name,
                           uk_svc_kind_name(
                               uk_svc_kind(&uk_svcs[i])),
                           uk_svc_state_str(&uk_svcs[i]),
                           uk_svcs[i].enabled ? "enabled" : "disabled",
                           uk_svcs[i].desc);
              any = 1;
          }
          if (!any) uk_init_out(k, "0 loaded units listed.\n");
          return 1;
      }
      if (!unit) {
          uk_init_outf(k, "%s: missing unit name\n", bn);
          *rc_out = 1; return 1;
      }
      { int ui77, pass81;
        /* Init phase77: 逐 unit 执行同 verb (多 unit
         * show/start/stop 同真 systemd), 未知者点名
         * 续跑余者、rc 记失败。Init phase81:
         * Type=idle 排序面 (systemd.service(5): idle
         * 执行延迟到所有 active job dispatch 后):
         * start 事务两趟, 非 idle 先 dispatch、idle
         * 后趟保列序; 单独 idle 无他 job 即第二趟
         * 立即执行, 执行失败面同 simple 不等待。 */
        int npass81 = !strcmp(verb, "start") ? 2 : 1;
        /* Init phase82: start 事务 hold 延后 idle 依赖,
         * 全部列 unit dispatch 后事务尾统一 flush */
        if (npass81 == 2) uk_idle82_hold++;
        for (pass81 = 0; pass81 < npass81; pass81++)
        for (ui77 = 0; ui77 < n_units77; ui77++) {
        unit = units77[ui77];
        if (npass81 == 2) {
            size_t ul81 = strlen(unit);
            int wk81 = (ul81 > 7 &&
                        !strcmp(unit + ul81 - 7, ".socket")) ? 2
                     : (ul81 > 6 &&
                        !strcmp(unit + ul81 - 6, ".timer")) ? 1
                     : 0;
            uk_svc *ps81 = uk_svc_find_kind(k, unit, 1, wk81);
            int idle81 = uk_svc_known(ps81) && wk81 == 0 &&
                         !strcmp(ps81->type, "idle");
            if (idle81 != pass81) continue;
            if (idle81 && n_units77 > 1)
                uk_init_logf("service %s Type=idle: "
                             "dispatched after other jobs",
                             ps81->name);
        }
        { size_t ul = strlen(unit);
        int want_kind = (ul > 7 &&
                         !strcmp(unit + ul - 7, ".socket")) ? 2
                      : (ul > 6 &&
                         !strcmp(unit + ul - 6, ".timer")) ? 1 : 0;
        uk_svc *s = uk_svc_find_kind(k, unit, 1, want_kind);
        if (!uk_svc_known(s)) {
            uk_init_outf(k, "Failed to %s %s.%s: Unit %s.%s "
                            "not found.\n", verb, s ? s->name : unit,
                         uk_svc_kind_name(want_kind),
                         s ? s->name : unit,
                         uk_svc_kind_name(want_kind));
            *rc_out = !strcmp(verb, "status") ? 4 : 5;
            continue;
        }
        if (!strcmp(verb, "start")) {
            if (uk_svc_start(k, s) != 0) {
                uk_init_outf(k, "Failed to start %s.%s.\n", s->name,
                             uk_svc_kind_name(uk_svc_kind(s)));
                *rc_out = 1;
            }
        } else if (!strcmp(verb, "reload") ||
                   !strcmp(verb, "try-reload")) {
            if (uk_svc_reload(k, s, !strcmp(verb, "try-reload")) != 0) {
                uk_init_outf(k, "Failed to reload %s.service.\n",
                             s->name);
                *rc_out = 1;
            }
        } else if (!strcmp(verb, "stop")) {
            uk_svc_stop2(k, s, 1);
            /* phase35 Preserve: yes 跨 stop 保留, 其余清 */
            if (s->fdstore_preserve != 1)
                uk_svc_fdstore_clear(k, s, "stop");
        } else if (!strcmp(verb, "restart")) {
            uk_svc_stop2(k, s, 1);
            /* 等旧进程退出再拉起 (有界): stop 是异步 SIGTERM */
            { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                  uk_svc_yield_ms(k);
                  if (!uk_proc_find(k, s->main_pid)) break;
              } }
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-restart");
            s->restarts = 0;
            if (uk_svc_start(k, s) != 0) *rc_out = 1;
        } else if (!strcmp(verb, "reset-failed")) {
            if (s->state == 2) {
                s->state = 0; s->exit_status = 0;
                s->onfailure_fired = 0; s->onsuccess_fired = 0;
                s->start_hist_n = 0; s->restarts = 0;
                s->watchdog_fired = 0; s->notify_ready = 0;
                s->result[0] = 0;
                uk_init_logf("service %s reset-failed", s->name);
            }
        } else if (!strcmp(verb, "try-restart")) {
            if (s->state == 1) {
                uk_svc_stop2(k, s, 1);
                { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                      uk_svc_yield_ms(k);
                      if (!uk_proc_find(k, s->main_pid)) break;
                  } }
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s, "preserve-no-restart");
                s->restarts = 0;
                if (uk_svc_start(k, s) != 0) *rc_out = 1;
            } /* 未 active: no-op rc=0 (systemctl try-restart) */
        } else if (!strcmp(verb, "reload-or-restart")) {
            if (s->state == 1 && s->exec_reload[0]) {
                if (uk_svc_reload(k, s, 0) != 0) *rc_out = 1;
            } else {
                if (s->state == 1) {
                    uk_svc_stop2(k, s, 1);
                    { int w; for (w = 0; w < 1000 && s->main_pid;
                           w++) {
                          uk_svc_yield_ms(k);
                          if (!uk_proc_find(k, s->main_pid)) break;
                      } }
                }
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s, "preserve-no-restart");
                s->restarts = 0;
                if (uk_svc_start(k, s) != 0) *rc_out = 1;
            }
        } else if (!strcmp(verb, "status")) {
            uk_svc_status_out(k, s);
            *rc_out = s->state == 1 ? 0 : 3;
        } else if (!strcmp(verb, "is-active")) {
            uk_init_outf(k, "%s\n", uk_svc_state_str(s));
            *rc_out = s->state == 1 ? 0 : 3;
        } else if (!strcmp(verb, "is-enabled")) {
            uk_init_outf(k, "%s\n", s->enabled ? "enabled" : "disabled");
            *rc_out = s->enabled ? 0 : 1;
        } else if (!strcmp(verb, "enable") ||
                   !strcmp(verb, "disable")) {
            /* init-boot phase47: Also= 联动 enable/disable
             * (systemd.unit(5) [Install]), 栈遍历 + 已访
             * 去重防环路; Also 目标经 find_kind 解析
             * (Alias/DefaultInstance 同面), 未知者跳过
             * 登记日志不冒充已联动。 */
            uk_svc *stack47[16]; int sp47 = 0;
            char seen47[16][72]; int seen47_n = 0;
            stack47[sp47++] = s;
            while (sp47 > 0) {
                uk_svc *cur = stack47[--sp47];
                char key47[72], path[160]; int q, dup = 0;
                snprintf(key47, sizeof(key47), "%s.%s", cur->name,
                         uk_svc_kind_name(uk_svc_kind(cur)));
                for (q = 0; q < seen47_n; q++)
                    if (!strcmp(seen47[q], key47)) dup = 1;
                if (dup || seen47_n >= 16) continue;
                snprintf(seen47[seen47_n++], sizeof(seen47[0]),
                         "%s", key47);
                cur->enabled = !strcmp(verb, "enable");
                snprintf(path, sizeof(path),
                         "/run/uk-init/enabled/%s%s", cur->name,
                         uk_svc_kind_suffix(uk_svc_kind(cur)));
                if (cur->enabled) {
                    uk_init_memfs_write(k, path, "enabled\n");
                    uk_init_outf(k, "Created symlink %s -> %s.\n",
                                 path, cur->unit_path);
                } else {
                    char mpath[192]; int32_t fi;
                    uk_memfs_path(k, path, mpath, sizeof(mpath));
                    fi = uk_file_find(k, mpath);
                    if (fi >= 0) k->files[fi].used = 0;
                    uk_init_outf(k, "Removed %s.\n", path);
                }
                uk_init_logf("service %s %s", cur->name, verb);
                if (cur->also[0]) {
                    char buf[256], *save = NULL, *tok;
                    snprintf(buf, sizeof(buf), "%s", cur->also);
                    for (tok = strtok_r(buf, " \t", &save); tok;
                         tok = strtok_r(NULL, " \t", &save)) {
                        size_t tl = strlen(tok);
                        int tk = (tl > 7 &&
                                  !strcmp(tok + tl - 7,
                                          ".socket")) ? 2
                               : (tl > 6 &&
                                  !strcmp(tok + tl - 6,
                                          ".timer")) ? 1 : 0;
                        uk_svc *d = uk_svc_find_kind(k, tok, 1, tk);
                        if (uk_svc_known(d) && sp47 < 16)
                            stack47[sp47++] = d;
                        else
                            uk_init_logf("service %s also %s "
                                         "not found", cur->name,
                                         tok);
                    }
                }
            }
        } else if (!strcmp(verb, "list-dependencies")) {
            uk_init_outf(k, "%s.service\n", s->name);
            if (s->requires[0])
                uk_init_outf(k, "  Requires: %s\n", s->requires);
            if (s->wants[0])
                uk_init_outf(k, "  Wants: %s\n", s->wants);
            if (s->after[0])
                uk_init_outf(k, "  After: %s\n", s->after);
            if (s->before[0])
                uk_init_outf(k, "  Before: %s\n", s->before);
            if (s->conflicts[0])
                uk_init_outf(k, "  Conflicts: %s\n", s->conflicts);
        } else if (!strcmp(verb, "show")) {
            char fdname[80], caltz[80];
            char env_join[1024] = "", envf_join[512] = "";
            char bind_join[1400] = "", bindro_join[1400] = "";
            char sym_join[560] = ""; /* Init phase92 */
            /* init-boot phase51: BindPaths show 拼接 */
            { int i; size_t o = 0; /* init-boot phase44 */
              for (i = 0; i < s->svc_env_n && o < sizeof(env_join);
                   i++)
                  o += (size_t)snprintf(env_join + o,
                      sizeof(env_join) - o, "%s%s",
                      i ? " " : "", s->svc_env[i]);
              o = 0;
              for (i = 0; i < s->env_file_n &&
                   o < sizeof(envf_join); i++)
                  o += (size_t)snprintf(envf_join + o,
                      sizeof(envf_join) - o, "%s%s%s",
                      i ? " " : "",
                      s->env_file_ignore[i] ? "-" : "",
                      s->env_files[i]);
              { size_t os92 = 0; /* Init phase92 Symlinks 拼接 */
                for (i = 0; i < s->sock_nsymlinks &&
                            os92 < sizeof(sym_join); i++)
                    os92 += (size_t)snprintf(
                        sym_join + os92,
                        sizeof(sym_join) - os92, "%s%s",
                        i ? " " : "", s->sock_symlinks[i]); }
              { size_t o2 = 0, o3 = 0; /* init-boot phase51 */
                for (i = 0; i < s->bind_n; i++) {
                    char *dst = s->bind_from_ro[i]
                        ? bindro_join : bind_join;
                    size_t *oo = s->bind_from_ro[i] ? &o3 : &o2;
                    if (*oo < 1400)
                        *oo += (size_t)snprintf(dst + *oo,
                            1400 - *oo, "%s%s%s:%s%s",
                            *oo ? " " : "",
                            s->bind_ignore[i] ? "-" : "",
                            s->bind_src[i], s->bind_dst[i],
                            s->bind_ro[i] &&
                            !s->bind_from_ro[i] ? ":ro" : "");
                } } }
            /* phase51: CalendarTimezone 展示同求值口径
             * (命名区/UTC/guest 本地区名或 /etc/localtime/
             * 坏文件 UTC/全无 local) */
            if (s->timer_cal_n > 0 && s->timer_cal[0].tz[0])
                snprintf(caltz, sizeof(caltz), "%s",
                         s->timer_cal[0].tz);
            else if (s->timer_cal_n > 0 && s->timer_cal[0].utc)
                snprintf(caltz, sizeof(caltz), "UTC");
            else if (s->timer_cal_n > 0) {
                uk_tzdata gz; char gn[64];
                int gr = uk_tz_guest_local(k, &gz, gn, sizeof(gn));
                if (gr > 0) {
                    snprintf(caltz, sizeof(caltz), "%s", gn);
                    uk_tz_free(&gz);
                } else if (gr < 0)
                    snprintf(caltz, sizeof(caltz), "UTC");
                else
                    snprintf(caltz, sizeof(caltz), "local");
            } else
                snprintf(caltz, sizeof(caltz), "local");
            if (s->sock_fdname[0])
                snprintf(fdname, sizeof(fdname), "%s",
                         s->sock_fdname);
            else
                snprintf(fdname, sizeof(fdname), "%s.socket",
                         s->name);
            uk_init_outf(k, "Id=%s.%s\nActiveState=%s\n"
                            "Unit=%s.service\n"
                            "OnActiveUSec=%d\nOnBootUSec=%d\n"
                            "OnStartupUSec=%d\n"
                            "OnUnitActiveUSec=%d\n"
                            "OnUnitInactiveUSec=%d\n"
                            "AccuracyUSec=%d\n"
                            "RandomizedDelayUSec=%d\n"
                            "FixedRandomDelay=%s\n"
                            "RandomDelayMS=%d\n"
                            "OnCalendar=%s\nPersistent=%s\n"
                            "CalendarTimezone=%s\n"
                            "NextCalendarElapse=%lld\n"
                            "NextElapseInMS=%lld\n"
                            "ListenStream=%s\nService=%s.service\n"
                            "Backlog=%d\nFileDescriptorName=%s\n"
                            "ListenStreamCount=%d\n"
                            "ListenDatagram=%s\n"
                            "ListenDatagramCount=%d\n"
                            "ListenFIFO=%s\n" /* phase32 */
                            "ListenFIFOCount=%d\n"
                            "ListenSequentialPacket=%s\n"
                            "ListenSequentialPacketCount=%d\n"
                            "ListenSpecial=%s\n" /* Init phase91 */
                            "ListenSpecialCount=%d\n"
                            "ListenNetlink=%s\n" /* Init phase93 */
                            "ListenNetlinkCount=%d\n"
                            "ListenMessageQueue=%s\n" /* Init phase94 */
                            "ListenMessageQueueCount=%d\n"
                            "MessageQueueMaxMessages=%d\n"
                            "MessageQueueMessageSize=%d\n"
                            "RemoveOnStop=%s\nSocketMode=%04o\n"
                            "DirectoryMode=%04o\n" /* Init phase92 */
                            "Symlinks=%s\nSymlinksCount=%d\n"
                            "SocketUser=%s\nSocketUID=%d\n"
                            "SocketGroup=%s\nSocketGID=%d\n"
                            "BindIPv6Only=%s\nFreeBind=%s\n"
                            "ReusePort=%s\nBindToDevice=%s\n"
                            "Broadcast=%s\nKeepAlive=%s\n"
                            "NoDelay=%s\nSendBuffer=%d\n"
                            "ReceiveBuffer=%d\n"
                            "KeepAliveTimeSec=%d\n"
                            "IPTTL=%d\nIPTOS=%d\n"
                            "Priority=%d\n"
                            "KeepAliveIntervalSec=%d\n"
                            "KeepAliveProbes=%d\n"
                            "TCPCork=%s\n"
                            "DeferAcceptSec=%d\n"
                            "Mark=%lld\n"
                            "Transparent=%s\n"
                            "TCPCongestion=%s\n"
                            "PassCredentials=%s\n"
                            "PassSecurity=%s\n"
                            "Timestamping=%s\n"
                            "SocketProtocol=%s\n"
                            "PassPacketInfo=%s\n"
                            "SELinuxContextFromNet=%s\n"
                            "SmackLabel=%s\n"
                            "SmackLabelIPIn=%s\n"
                            "SmackLabelIPOut=%s\n"
                            "PipeSize=%lld\n"
                            "Accept=%s\n"
                            "AcceptFileDescriptors=%s\n"
                            "MaxConnections=%d\n"
                            "MaxConnectionsPerSource=%d\n"
                            "TriggerLimitBurst=%d\n" /* Init phase90 */
                            "TriggerLimitIntervalUSec=%d\n"
                            "TriggerCount=%d\n"
                            "CollectMode=%s\n"
                            "DropInPaths=%s\n" /* init-boot phase40 */
                            "User=%s\nUID=%d\n"
                            "Group=%s\nGID=%d\n"
                            "SupplementaryGroups=%s\n"
                            "DynamicUser=%s\n"
                            "MainPID=%u\nType=%s\nPIDFile=%s\n"
                            "BusName=%s\n" /* Init phase79 */
                            "WorkingDirectory=%s\n"
                            "RootDirectory=%s\n" /* phase48 */
                            "RootImage=%s\n"
                            "BindPaths=%s\n" /* init-boot phase51 */
                            "BindReadOnlyPaths=%s\n"
                            "Environment=%s\n" /* init-boot phase44 */
                            "EnvironmentFiles=%s\n"
                            "Wants=%s\n"
                            "Requires=%s\nAfter=%s\n"
                            "ExecStart=%s\n"
                            "ExecReload=%s\nConflicts=%s\nBefore=%s\n"
                            "ExecCondition=%s\nOnFailure=%s\n"
                            "OnSuccess=%s\nFailureAction=%s\n"
                            "SuccessAction=%s\nRestart=%s\n"
                            "RestartUSec=%d\nKillSignal=%d\n"
                            "KillMode=%s\nFinalKillSignal=%d\n"
                            "TimeoutStopUSec=%d\n"
                            "SuccessExitStatus=%s\n"
                            "StartLimitBurst=%d\n"
                            "StartLimitIntervalUSec=%d\n"
                            "StartLimitAction=%s\n"
                            "RestartSteps=%d\n"
                            "RestartMaxDelayUSec=%d\n"
                            "NRestarts=%d\n"
                            "WatchdogUSec=%d\n"
                            "TimeoutStartUSec=%d\n"
                            "NotifyAccess=%s\n"
                            "StatusText=%s\n"
                            "Errno=%d\n"
                            "BusError=%s\n"
                            "FileDescriptorStoreMax=%d\n"
                            "FileDescriptorStorePreserve=%s\n"
                            "FDStoreCount=%d\n"
                            "InvocationID=%s\n"
                            "Result=%s\n"
                            "DefaultInstance=%s\n" /* phase47 */
                            "StandardInput=%s\n" /* Init phase96 */
                            "StandardOutput=%s\n"
                            "StandardError=%s\n"
                            "Aliases=%s\nAlso=%s\n",
                         s->name,
                         uk_svc_kind_name(uk_svc_kind(s)),
                         uk_svc_state_str(s),
                         s->timer_unit[0] ? s->timer_unit : s->name,
                         s->timer_on_active_ms * 1000,
                         s->timer_on_boot_ms * 1000,
                         s->timer_on_startup_ms * 1000,
                         s->timer_on_unit_active_ms * 1000,
                         s->timer_on_unit_inactive_ms * 1000,
                         s->timer_accuracy_ms * 1000,
                         s->timer_randomized_ms * 1000,
                         s->timer_fixed_random ? "yes" : "no",
                         s->timer_random_delay_ms,
                         s->timer_cal_text,
                         s->timer_persistent ? "yes" : "no",
                         caltz,
                         (long long)(s->timer_cal_n > 0
                             ? uk_cal_next_svc(k, s,
                                   (int64_t)time(NULL), 1) : 0),
                         s->timer_deadline_ms
                             ? (long long)(s->timer_deadline_ms -
                                           uk_svc_now_ms())
                             : -1LL,
                         uk_sock_first_type(s, 1),
                         s->sock_service[0] ? s->sock_service
                                            : s->name,
                         s->sock_backlog, fdname,
                         uk_sock_count_type(s, 1),
                         uk_sock_first_type(s, 2),
                         uk_sock_count_type(s, 2),
                         uk_sock_first_type(s, 3), /* phase32 */
                         uk_sock_count_type(s, 3),
                         uk_sock_first_type(s, 4), /* Init phase89 */
                         uk_sock_count_type(s, 4),
                         uk_sock_first_type(s, 5), /* Init phase91 */
                         uk_sock_count_type(s, 5),
                         uk_sock_first_type(s, 6), /* Init phase93 */
                         uk_sock_count_type(s, 6),
                         uk_sock_first_type(s, 7), /* Init phase94 */
                         uk_sock_count_type(s, 7),
                         s->sock_mq_maxmsg > 0
                             ? s->sock_mq_maxmsg : 10,
                         s->sock_mq_msgsize > 0
                             ? s->sock_mq_msgsize
                             : UK_MQ_MSGSIZE_MAX,
                         s->sock_remove_on_stop ? "yes" : "no",
                         s->sock_mode >= 0 ? s->sock_mode : 0666,
                         s->sock_dir_mode >= 0 ? s->sock_dir_mode
                                               : 0755, /* Init phase92 */
                         sym_join, s->sock_nsymlinks,
                         s->sock_user[0] ? s->sock_user : "root",
                         s->sock_uid,
                         s->sock_group[0] ? s->sock_group : "root",
                         s->sock_gid,
                         uk_sock_v6only_name(s),
                         s->sock_free_bind ? "yes" : "no",
                         s->sock_reuse_port ? "yes" : "no",
                         s->sock_bind_device[0]
                             ? s->sock_bind_device : "(none)",
                         s->sock_broadcast ? "yes" : "no",
                         s->sock_keep_alive ? "yes" : "no",
                         s->sock_no_delay ? "yes" : "no",
                         s->sock_send_buffer,
                         s->sock_recv_buffer,
                         s->sock_keep_alive_time,
                         s->sock_ip_ttl, s->sock_ip_tos,
                         s->sock_priority,
                         s->sock_keep_alive_interval,
                         s->sock_keep_alive_probes,
                         s->sock_tcp_cork ? "yes" : "no",
                         s->sock_defer_accept, s->sock_mark,
                         s->sock_transparent ? "yes" : "no",
                         s->sock_tcp_congestion[0]
                             ? s->sock_tcp_congestion : "(none)",
                         s->sock_pass_credentials ? "yes" : "no",
                         s->sock_pass_security ? "yes" : "no",
                         uk_sock_timestamping_name(s),
                         uk_sock_protocol_name(s),
                         s->sock_pass_packet_info ? "yes"
                                                  : "no",
                         s->sock_selinux_from_net ? "yes"
                                                  : "no",
                         s->sock_smack_label[0]
                             ? s->sock_smack_label : "(none)",
                         s->sock_smack_ip_in[0]
                             ? s->sock_smack_ip_in : "(none)",
                         s->sock_smack_ip_out[0]
                             ? s->sock_smack_ip_out : "(none)",
                         s->sock_pipe_size,
                         s->sock_accept ? "yes" : "no",
                         s->sock_accept_fds ? "yes" : "no",
                         s->sock_max_conn,
                         s->sock_max_conn_per_source,
                         s->sock_trigger_burst, /* Init phase90 */
                         s->sock_trigger_interval_ms * 1000,
                         s->sock_trig_count,
                         uk_collect_mode_name(s),
                         s->dropins,
                         s->svc_user_name[0] ? s->svc_user_name
                         : s->user[0] ? s->user : "root",
                         s->svc_uid,
                         s->group[0] ? s->group : "(primary)",
                         s->svc_gid,
                         s->supp_groups,
                         s->dynamic_user ? "yes" : "no",
                         s->main_pid,
                         s->type, s->pid_file, s->bus_name,
                         s->work_dir[0] ? s->work_dir : "/",
                         s->root_dir, s->root_image, /* phase48 */
                         bind_join, bindro_join, /* init-boot phase51 */
                         env_join, envf_join, /* init-boot phase44 */
                         s->wants, s->requires, s->after,
                         s->exec_start, s->exec_reload, s->conflicts,
                         s->before, s->exec_cond, s->on_failure,
                         s->on_success, s->failure_action,
                         s->success_action, s->restart,
                         s->restart_ms * 1000, s->kill_signal,
                         s->kill_mode, s->final_kill_signal,
                         s->timeout_stop_ms * 1000, s->success_exit,
                         s->start_limit_burst,
                         s->start_limit_interval_ms * 1000,
                         s->start_limit_action, s->restart_steps,
                         s->restart_max_delay_ms * 1000,
                         s->restarts, s->watchdog_ms * 1000,
                         s->timeout_start_ms * 1000,
                         s->notify_access, s->notify_status,
                         s->notify_errno, s->notify_buserror,
                         s->fdstore_max,
                         s->fdstore_preserve == 1 ? "yes" :
                         s->fdstore_preserve == 2 ? "no" : "restart",
                         s->fdstore_n,
                         s->invocation_id, s->result,
                         s->default_instance,
                         s->std_in[0] ? s->std_in
                             : "null", /* Init phase96 */
                         s->std_out[0] ? s->std_out
                             : "journal",
                         s->std_err[0] ? s->std_err
                             : "inherit",
                         s->aliases,
                         s->also); /* init-boot phase47 */
        } else if (!strcmp(verb, "cat")) {
            char text[4096];
            if (uk_init_read_guest(k, s->unit_path, text,
                                   sizeof(text)) == 0)
                uk_init_out(k, text);
        } else {
            uk_init_outf(k, "%s: unknown verb %s\n", bn, verb);
            *rc_out = 1;
        } }
        } /* Init phase77 多 unit 循环 */
        if (npass81 == 2) { /* Init phase82 事务尾 flush */
            uk_idle82_hold--;
            uk_idle82_flush(k);
        }
      }
      return 1;
    }
}

/* dispatcher 命令 guest 可见 stub: bash PATH 搜索先于 execve,
 * 树内无 systemctl/journalctl/rc-* 时装 memfs stub (execve 分派
 * 到 uk_init_cmd, stub 内容不执行; restorecon phase68 起仅
 * 精确 stub 内容命中, 真文件覆盖后放行真执行)。树内已有真
 * 文件不覆盖。 */
static void uk_init_install_stubs(uk_kernel *k) {
    static const char *stubs[] = {
        "/usr/bin/systemctl", "/usr/bin/journalctl",
        "/usr/bin/systemd-notify",
        "/sbin/rc-service", "/sbin/rc-update",
        "/usr/sbin/service",
        "/usr/sbin/restorecon", "/sbin/restorecon", NULL
    };
    int i;
    for (i = 0; stubs[i]; i++) {
        char host[512], mpath[192];
        uk_memfs_path(k, stubs[i], mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) continue;
        if (uk_host_resolve(k, stubs[i], host, sizeof(host), 1) == 0 &&
            access(host, F_OK) == 0)
            continue;
        { int32_t fi = uk_init_memfs_file(k, stubs[i], 0);
          if (fi >= 0) {
              k->files[fi].mode = 0100755u;
              uk_init_memfs_write(k, stubs[i], UK_INIT_STUB_TEXT);
          } }
    }
}

/* init-boot phase15: boot 自启序登记, 关机逆序停服。
 * 此前 shutdown 按注册表序停且不跑 ExecStop (uk_svc_stop
 * run_execstop=0), 与 systemd 关机逆序 + ExecStop 语义
 * 相悖: 后启动的依赖者先停、ExecStop 真跑。会话内
 * systemctl 拉起未登记者随后按注册表逆序补停。 */
static void uk_init_boot_record(uk_svc *s) {
    int i;
    for (i = 0; i < uk_boot_order_n; i++)
        if (!strcmp(uk_boot_order[i], s->name) &&
            uk_boot_order_kind[i] == uk_svc_kind(s)) return;
    if (uk_boot_order_n < UK_NSVC) {
        snprintf(uk_boot_order[uk_boot_order_n], 64, "%s",
                 s->name);
        uk_boot_order_kind[uk_boot_order_n++] = uk_svc_kind(s);
    }
}
/* 会话关闭: 停全部服务 + SIGTERM adopted 进程, 使宿主线程在
 * join 窗口内退出, 不留线程踩已释放内核态。 */
static void uk_init_shutdown(uk_kernel *k) {
    int i, stopped = 0;
    fprintf(stderr, "init-boot: stage=shutdown order=");
    for (i = uk_boot_order_n - 1; i >= 0; i--) {
        uk_svc *s = uk_svc_find_kind(k, uk_boot_order[i], 0,
                                     uk_boot_order_kind[i]);
        if (s && s->used && s->state == 1) {
            fprintf(stderr, "%s%s%s", stopped ? "," : "",
                    s->name,
                    uk_svc_kind_suffix(uk_svc_kind(s)));
            stopped++;
        }
    }
    fprintf(stderr, " stopped=%d execstop=1\n", stopped);
    /* ExecStop helper 须在 kern 锁上下文 spawn (同 dispatcher
     * stop 口径); shutdown 在会话线程外无锁, 先取锁切 PID1,
     * helper 等待面 uk_svc_yield_ms 全释放让其跑。 */
    uk_cur_kernel = k; uk_tls_pid = 1;
    uk_kern_acquire(); uk_proc_switch(k, 1);
    for (i = uk_boot_order_n - 1; i >= 0; i--) {
        uk_svc *s = uk_svc_find_kind(k, uk_boot_order[i], 0,
                                     uk_boot_order_kind[i]);
        if (s && s->used && s->state == 1) {
            uk_svc_stop2(k, s, 1);
            fprintf(stderr, "init-boot: shutdown service=%s%s "
                    "execstop=%d helper_rc=%d state=%d\n",
                    s->name,
                    uk_svc_kind_suffix(uk_svc_kind(s)),
                    !!s->exec_stop[0], s->helper_exit,
                    s->state);
        }
    }
    for (i = UK_NSVC - 1; i >= 0; i--)
        if (uk_svcs[i].used && uk_svcs[i].state == 1)
            uk_svc_stop2(k, &uk_svcs[i], 1);
    uk_kern_release();
    for (i = 0; i < UK_NSVC; i++)
        if (uk_svcs[i].used)
            uk_svc_fdstore_clear(k, &uk_svcs[i], "shutdown");
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].adopted &&
            k->procs[i].state != 3)
            uk_sig_send(k, &k->procs[i], 15);
    { int round;
      for (round = 0; round < 40; round++) {
          int alive = 0;
          for (i = 0; i < UK_NPROC; i++)
              if (k->procs[i].used && k->procs[i].adopted &&
                  k->procs[i].state != 3) alive = 1;
          if (!alive) break;
          if (round == 20)
              for (i = 0; i < UK_NPROC; i++)
                  if (k->procs[i].used && k->procs[i].adopted &&
                      k->procs[i].state != 3)
                      uk_sig_send(k, &k->procs[i], 9);
          usleep(50000);
      } }
    uk_init_logf("shutdown: services stopped adopted=%d reaped=%d",
                 uk_init_adopted_total, uk_init_reaped_total);
}
