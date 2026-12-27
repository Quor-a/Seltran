package com.seltran.wake

/**
 * 唤醒浮层的建议气泡池。
 *
 * 每次唤起浮层随机抽 [COUNT] 条（不重复、尽量不和上一批重复），浮层上还有「换一批」可再抽。
 * 词条都对应 Seltran 真实具备的能力（屏幕读取 / 设备状态 / 设备控制 / 提醒闹钟 / 消息通话 / 日程 / 相册等），
 * 避免点下去提到 AI 根本做不到的事。
 */
object WakeSuggestionPool {

    const val COUNT = 3

    private val pool: List<String> = listOf(
        // 屏幕 / 操作
        "看看我现在的屏幕",
        "帮我读一下当前屏幕",
        "截个图看看现在画面",
        "帮我回到桌面",
        "打开微信",
        "打开设置",
        // 设备状态
        "手机还剩多少电",
        "现在几点了",
        "内存和存储还剩多少",
        "现在连的是哪个 Wi-Fi",
        "剪贴板里刚才复制了什么",
        "今天走了多少步",
        "现在开着勿扰模式吗",
        "音量现在多大",
        // 设备控制
        "屏幕亮度调到一半",
        "把手电筒打开",
        "音量调到 30%",
        "打开勿扰模式",
        "手机震一下",
        "打开网络面板",
        "把亮度调高一点",
        // 提醒 / 闹钟 / 日程
        "定一个 10 分钟后的提醒",
        "半小时后叫我",
        "定个明早 7 点的闹钟",
        "设一个 3 分钟计时器",
        "明天有什么日程",
        "今天日历上还有什么安排",
        "帮我记一下：出门别忘了带钥匙",
        // 消息 / 通话 / 联系人
        "最近收到什么短信",
        "谁刚才给我打过电话",
        "帮我看看最近的通话记录",
        "最近拍的照片有哪些",
        // 查询 / 陪聊
        "今天天气怎么样",
        "搜一下今天有什么新闻",
        "最近有什么新鲜事",
        "用一句话总结一下我今天",
        "讲个冷笑话",
        "我有点累，陪我聊两句",
        "给我一个放松的建议",
        "帮我用大白话解释一个概念",
    )

    private val lock = Any()
    private var lastPicked: List<String> = emptyList()

    /** 随机抽 [count] 条；优先避开上一批，池子里不够换时退回整池随机。 */
    fun pick(count: Int = COUNT): List<String> {
        synchronized(lock) {
            val n = count.coerceIn(1, minOf(pool.size, 5))
            val fresh = if (lastPicked.isEmpty()) pool else pool.filter { it !in lastPicked }
            val source = if (fresh.size >= n) fresh else pool
            val chosen = source.shuffled().take(n)
            lastPicked = chosen
            return chosen
        }
    }

    val total: Int get() = pool.size
}
