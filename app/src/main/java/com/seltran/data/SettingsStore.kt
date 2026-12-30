package com.seltran.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromStream
import kotlinx.serialization.json.encodeToStream
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

private val Context.dataStore by preferencesDataStore(name = "seltran")
/** 仅用于一次性迁移旧版单字符串全量对话；迁移完成即清空该 key，不再写入。 */
private val Context.convStore by preferencesDataStore(name = "seltran_convs")
private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
private val CFG_KEY = stringPreferencesKey("config")
private val CONVS_KEY = stringPreferencesKey("conversations")
private val PROFILES_KEY = stringPreferencesKey("profiles")

class SettingsStore(private val context: Context) {
    val config: Flow<ModelConfig> = context.dataStore.data.map { p ->
        // 🔴 存取均走 CryptoBox（Keystore AES/GCM）：save 加密，read 解密；历史明文透明兼容
        p[CFG_KEY]?.let { s ->
            runCatching { json.decodeFromString<ModelConfig>(CryptoBox.decrypt(s)) }.getOrNull()
        } ?: ModelConfig()
    }

    suspend fun save(config: ModelConfig) {
        context.dataStore.edit { it[CFG_KEY] = CryptoBox.encrypt(json.encodeToString(config)) }
    }

    val profiles: Flow<List<ApiProfile>> = context.dataStore.data.map { p ->
        p[PROFILES_KEY]?.let {
            runCatching { json.decodeFromString<List<ApiProfile>>(CryptoBox.decrypt(it)) }.getOrDefault(emptyList())
        } ?: emptyList()
    }

    suspend fun saveProfiles(list: List<ApiProfile>) {
        context.dataStore.edit { it[PROFILES_KEY] = CryptoBox.encrypt(json.encodeToString(list)) }
    }
}

/**
 * 对话持久化：每对话单文件 + 流式序列化（filesDir/conversations_v2/<id>.json）。
 *
 * 🔴 为什么不沿用 DataStore 单字符串：
 *   旧实现把全量 conversations（含图片 base64 附件）encodeToString 成一个字符串写进
 *   DataStore 的 `conversations` key。DataStore 的 PreferencesSerializer.writeTo 在
 *   writeStringNoTag 时必须一次性分配整块 UTF-8 byte[]，对话+附件累积到数十 MB 后
 *   峰值直接超过堆上限 → OutOfMemoryError（IO 线程 FATAL 杀进程）。
 *   改为按对话分片 + encodeToStream 流式写后，单次写峰值 = 单条对话大小，
 *   不再随历史总量线性膨胀，也彻底消除整块 byte[] 分配。
 *
 * 对外 API（conversations / save / update / export / restore）完全不变，UI 零改动。
 */
@OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
class ChatStore(private val context: Context) {
    companion object {
        private const val DIR = "conversations_v2"
        private const val SUFFIX = ".json"

        /**
         * 🔴 进程级写锁：ChatViewModel / Proactive / Autonomous 三处各自
         * `读快照 → 改 → 写回`，DataStore 虽串行化 edit，但"读到的快照"与"写回"
         * 之间会插进别的写入者 → 后写覆盖先写（消息凭空消失）。
         * 这里把读-改-写变成同一把锁内的原子操作。
         */
        private val WRITE_LOCK = Mutex()

        /** 所有 ChatStore 实例共享同一份内存状态，Flow 变更实时广播给全部收集者。 */
        private val CACHE = MutableStateFlow<List<Conversation>?>(null)
        private val LOAD_STARTED = AtomicBoolean(false)

        private fun dir(ctx: Context): File = File(ctx.filesDir, DIR).apply { mkdirs() }
        private fun fileOf(ctx: Context, id: Long): File = File(dir(ctx), "$id$SUFFIX")
    }

    /** 首次收集时触发一次磁盘加载（含旧版 DataStore 迁移），之后走共享状态。 */
    val conversations: Flow<List<Conversation>>
        get() {
            ensureLoaded()
            return CACHE.filterNotNull()
        }

    private fun ensureLoaded() {
        if (LOAD_STARTED.compareAndSet(false, true)) {
            com.seltran.core.AppScope.io {
                WRITE_LOCK.withLock {
                    if (CACHE.value == null) {
                        val list = runCatching { loadLocked() }.getOrDefault(emptyList())
                        CACHE.value = list
                    }
                }
            }
        }
    }

    /** 锁内加载：先做一次性旧数据迁移，再扫描分片文件。 */
    private suspend fun loadLocked(): List<Conversation> {
        val legacy = runCatching { context.convStore.data.first()[CONVS_KEY] }.getOrNull()
        if (!legacy.isNullOrEmpty()) {
            val parsed = runCatching { json.decodeFromString<List<Conversation>>(legacy) }
                .getOrDefault(emptyList())
            // 无论解析成功与否都要清掉旧巨型 key，否则每次启动都会再读一次大字符串
            runCatching { writeAllLocked(parsed) }
            runCatching { context.convStore.edit { it.remove(CONVS_KEY) } }
            return parsed
        }
        return scanLocked()
    }

    private fun scanLocked(): List<Conversation> {
        val files = dir(context).listFiles { f -> f.isFile && f.name.endsWith(SUFFIX) }.orEmpty()
        val out = ArrayList<Conversation>(files.size)
        for (f in files) {
            runCatching {
                f.inputStream().use { json.decodeFromStream<Conversation>(it) }
            }.onSuccess { out.add(it) }
        }
        out.sortByDescending { it.updated }
        return out
    }

    /** 锁内原子落盘：逐对话流式写临时文件再 rename，删除已移除的对话分片。 */
    private fun writeAllLocked(list: List<Conversation>) {
        val d = dir(context)
        val keep = HashSet<Long>(list.size)
        for (c in list) {
            keep.add(c.id)
            val tmp = File(d, "${c.id}.tmp")
            runCatching {
                tmp.outputStream().use { json.encodeToStream(c, it) }
                if (!tmp.renameTo(fileOf(context, c.id))) tmp.delete()
            }
        }
        d.listFiles { f -> f.isFile && f.name.endsWith(SUFFIX) }?.forEach { f ->
            val id = f.name.removeSuffix(SUFFIX).toLongOrNull()
            if (id == null || id !in keep) f.delete()
        }
        CACHE.value = list
    }

    suspend fun save(list: List<Conversation>) = WRITE_LOCK.withLock {
        if (CACHE.value == null) loadLocked()
        writeAllLocked(list)
    }

    /** 原子读-改-写：lambda 拿到的是锁内的最新快照。 */
    suspend fun update(f: (List<Conversation>) -> List<Conversation>) = WRITE_LOCK.withLock {
        val cur = CACHE.value ?: loadLocked()
        writeAllLocked(f(cur))
    }

    /** 备份：全部会话序列化为 JSON。 */
    fun export(list: List<Conversation>): String = json.encodeToString(list)

    /** 恢复：从 JSON 反序列化（失败返回 null）。 */
    fun restore(text: String): List<Conversation>? =
        runCatching { json.decodeFromString<List<Conversation>>(text) }.getOrNull()
}
