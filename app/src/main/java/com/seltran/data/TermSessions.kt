package com.seltran.data

/**
 * 终端多会话状态（页面导航后仍保留）。
 *
 * 底层 TtyBridge 是单 PTY 单例，所以会话切换时把当前 PTY 的可见输出存档到
 * [Session.output]，再重建一个干净 PTY；历史/草稿各自独立。这样每个会话有：
 *   · 独立输出存档（切回来仍能看到之前的命令与结果）
 *   · 独立命令历史（↑↓）
 *   · 独立输入草稿
 * 切走会话时其前台进程会被终止（单 PTY 架构的诚实边界），但输出与历史不丢。
 */
object TermSessions {

    data class Session(
        val id: Long,
        val label: String,
        /** 已存档的可见输出（切走时从 PTY 拷出，切回来前置显示） */
        var output: String = "",
        val history: MutableList<String> = mutableListOf(),
        var draft: String = "",
    )

    private var seq = 1L
    val list: MutableList<Session> = mutableListOf()
    var activeId: Long = 0L
        private set

    init {
        val first = Session(seq++, "1")
        list.add(first)
        activeId = first.id
    }

    fun active(): Session = list.firstOrNull { it.id == activeId } ?: list[0]

    fun create(): Session {
        val s = Session(seq++, "$seq")
        list.add(s)
        return s
    }

    fun switchTo(id: Long): Boolean {
        if (list.none { it.id == id }) return false
        activeId = id
        return true
    }

    /** 关闭会话，返回是否关的是当前会话（调用方据此决定是否重建 PTY）。 */
    fun close(id: Long): Boolean {
        if (list.size <= 1) return false
        val idx = list.indexOfFirst { it.id == id }
        if (idx < 0) return false
        val wasActive = activeId == id
        list.removeAt(idx)
        if (wasActive) activeId = list[(idx - 1).coerceAtLeast(0)].id
        return wasActive
    }

    /** 存档当前 PTY 可见输出到活动会话（切换/关闭前调用）。 */
    fun archiveCurrent(visibleOutput: String) {
        val s = active()
        if (visibleOutput.isNotEmpty()) s.output = (s.output + visibleOutput).takeLast(120_000)
    }
}
