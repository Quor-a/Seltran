package com.seltran.wake

import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.provider.Settings

/**
 * Seltran 自研的「官方语音助手」识别表。
 *
 * 思路：不内置唤醒词声学模型，而是当用户喊出各家手机自带的语音助手（小爱 / 小V / 小布 / YOYO / 小艺…）
 * 弹出悬浮语音窗时，由无障碍服务识别出这个窗口属于官方助手，退掉它并把语音对话转交给 Seltran 自己的
 * 唤醒助手。这里是各品牌官方助手的包名数据与窗口启发式判断，全部是自写逻辑。
 *
 * 识别分三层（从快到慢、从准到宽），任何一层命中都算：
 *  1. 内置包名表 [knownPackages] + 包名特征词 [packageHints]（零 IPC，事件路径直接用）；
 *  2. 运行时动态发现 [discovered]：查 PackageManager，把「厂商前缀 + 助手特征词/助手名称」
 *     的包收进来（OPPO 系换包名、新品牌新助手不用等发版）；
 *  3. 兜底：厂商前缀 + 助手特征词直接判（动态发现还没跑完时也能命中）。
 */
data class WakeProfile(
    val key: String,
    val brandLabel: String,
    val assistantName: String,
    val wakePhrase: String,
    val packages: List<String>,
)

object WakeOem {

    /** 各品牌官方语音助手（包名 + 唤醒词，仅用于识别与设置页展示）。 */
    val profiles: List<WakeProfile> = listOf(
        WakeProfile(
            "xiaomi", "小米 / Redmi / POCO", "小爱同学", "小爱同学",
            listOf(
                "com.miui.voiceassist",
                "com.miui.voicetrigger",
                "com.xiaomi.aiasst.service",
                "com.xiaomi.voiceassistant",
            ),
        ),
        WakeProfile(
            "vivo", "vivo / iQOO", "蓝心小V / Jovi", "小V小V",
            listOf(
                "com.vivo.agent",
                "com.vivo.ai.copilot",
                "com.vivo.assistant",
                "com.vivo.voicewakeup",
            ),
        ),
        WakeProfile(
            "oppo", "OPPO / 一加 / realme", "小布助手", "小布小布",
            listOf(
                "com.heytap.speechassist",
                "com.coloros.speechassist",
                "com.oplus.speechassist",
                "com.oppo.speechassist",
                "com.oplus.breeno",
                "com.heytap.breeno",
                "com.coloros.breeno",
            ),
        ),
        WakeProfile(
            "huawei", "华为", "小艺", "小艺小艺",
            listOf(
                "com.huawei.vassistant",
                "com.huawei.hiassistant",
                "com.huawei.voicewakeup",
            ),
        ),
        WakeProfile(
            "honor", "荣耀", "YOYO 助理", "你好 YOYO",
            listOf(
                "com.hihonor.magicvoice",
                "com.hihonor.voiceassistant",
                "com.hihonor.yoyo",
            ),
        ),
        WakeProfile(
            "samsung", "三星", "Bixby", "Hi Bixby",
            listOf(
                "com.samsung.android.bixby.agent",
                "com.samsung.android.bixby.wakeup",
            ),
        ),
        WakeProfile(
            "meizu", "魅族", "Aicy 语音", "你好 Aicy",
            listOf("com.meizu.voiceassistant", "com.meizu.ai.assistant"),
        ),
        WakeProfile(
            "nubia", "努比亚 / 红魔 / 中兴", "小兴语音", "你好小兴",
            listOf("cn.nubia.voiceassistant", "com.zte.voiceassistant"),
        ),
        WakeProfile(
            "lenovo", "联想 / 摩托罗拉", "乐语音 / Moto 助理", "你好小天",
            listOf(
                "com.zui.voiceassistant",
                "com.lenovo.voiceassistant",
                "com.motorola.motoassistant",
            ),
        ),
        WakeProfile(
            "transsion", "传音", "Folax", "Hi Folax",
            listOf("com.transsion.aivoiceassistant", "com.transsion.ella"),
        ),
    )

    /** 所有已知官方助手包名的并集（零 PackageManager 查询，事件路径可直接哈希匹配）。 */
    val knownPackages: Set<String> = profiles.flatMap { it.packages }.toSet()

    /** 包名特征词：不在表里的新品牌/新版助手，凭包名里的特征也能认出来。 */
    private val packageHints = listOf(
        "voiceassist", "voiceassistant", "speechassist", "vassistant",
        "magicvoice", "voicewakeup", "aivoiceassistant", "breeno", "bixby",
    )

    /** 各厂商系统应用前缀（动态发现只看这些前缀下的包，避免误伤第三方应用里的 "assistant" 字样）。 */
    private val vendorPrefixes = listOf(
        "com.heytap.", "com.oplus.", "com.coloros.", "com.oppo.", "com.oneplus.", "com.realme.",
        "com.miui.", "com.xiaomi.", "com.vivo.", "com.iqoo.",
        "com.huawei.", "com.hihonor.", "com.honor.",
        "com.samsung.", "com.meizu.", "com.zte.", "cn.nubia.",
        "com.lenovo.", "com.motorola.", "com.zui.", "com.transsion.",
    )

    /** 厂商包名里出现这些词 → 视作语音助手候选（配合 [candidateExclude] 排除同名干扰项）。 */
    private val assistantKeywords = listOf(
        "speechassist", "voiceassist", "voiceassistant", "voicewakeup", "voice_wakeup",
        "voiceprint", "magicvoice", "breeno", "xiaobu", "assistant", "assist",
        "copilot", "bixby", "aicy", "yoyo", "aiassist", "smartvoice", "aivoice",
    )

    /** 候选排除词：名字里带这些的不是语音唤醒浮窗（速览、识屏、桌面、游戏助手、录音机…）。 */
    private val candidateExclude = listOf(
        "assistantscreen", "launcher", "directui", "settings", "inputmethod", "keyboard",
        "camera", "gallery", "recorder", "voicemail", "phonerecord", "game", "security",
        "filemanager", "notes", "weather", "clock", "contacts", "dialer", "mms", "sms",
        "push", "appstore", "market", "theme", "wallpaper", "backup", "clone",
        "wear", "nearme", "resolver", "permission", "overlay", "print", "midrive",
    )

    /** 应用名（label）里出现这些词 → 也认作助手候选（兜住包名完全看不出用途的改名应用）。 */
    private val assistantLabelHints = listOf(
        "小布", "breeno", "小爱", "小v", "jovi", "yoyo", "小艺", "bixby", "aicy", "小兴",
        "语音助手", "智能助手", "voice assistant", "voiceassistant",
    )

    /** 应用名排除词：录音机 / 语音备忘录之类虽然带「语音」但不是助手。 */
    private val labelExclude = listOf("录音", "备忘录", "收音机", "信箱", "recorder", "voicemail", "note")

    /** 动态发现的助手包（后台线程刷新，事件路径只读）。 */
    @Volatile
    private var discovered: Set<String> = emptySet()

    @Volatile
    private var discoveredAtElapsed: Long = 0L

    private const val REDISCOVER_INTERVAL_MS = 10 * 60 * 1000L

    /**
     * **系统当前认可的数字助理**（另一条发现线，和品牌表无关）：
     *  - `Settings.Secure "assistant"` / `"voice_interaction_service"`（设置 › 默认应用 › 数字助理 指向谁）
     *  - Android 10+ 的 `ROLE_ASSISTANT` 持有者
     *  - 所有声明了 `VoiceInteractionService` / `VoiceInteractionSessionService` 的应用
     *  - 所有声明了 `Intent.ACTION_ASSIST` 入口的应用
     *
     * 这条线的意义：手机把内置助手换了（换默认助手、厂商 OTA 改名换包、用户自己装了别的助手），
     * 不用等 Seltran 发版加表 —— 只要系统认它是"数字助理"，这里就跟着认。
     */
    @Volatile
    private var systemAssistants: Set<String> = emptySet()

    @Volatile
    private var systemAssistantsAt: Long = 0L

    private const val SYSTEM_ASSISTANT_INTERVAL_MS = 15_000L

    fun discoveredPackages(): Set<String> = discovered

    fun systemAssistantPackages(): Set<String> = systemAssistants

    /** 窗口类名/标题里出现这些词 → 系统默认助手的窗口算「被唤醒的助手窗口」（避免把普通 App 误判）。 */
    private val assistantTextHints = listOf(
        "voice", "assist", "speech", "助手", "语音", "breeno", "xiaobu",
        "bixby", "jovi", "yoyo", "aicy", "magicvoice", "小布", "小爱",
    )

    /**
     * 判断「系统当前默认助手」这类包：厂商前缀的直接认；非厂商前缀（如 Google/第三方）要求
     * 窗口类名或标题带助手语义，避免把用户正常打开这个 App 的窗口也拦下来。
     */
    fun isSystemAssistantWindow(pkg: String?, clsOrText: String?): Boolean {
        if (pkg.isNullOrBlank()) return false
        if (pkg !in systemAssistants) return false
        val low = pkg.lowercase()
        if (vendorPrefixes.any { low.startsWith(it) }) return true
        val text = clsOrText?.lowercase() ?: return false
        return assistantTextHints.any { text.contains(it) }
    }

    /** 从「component 或纯包名」里取出包名；不是合法包名形态返回 null。 */
    private fun packageOfComponent(v: String?): String? {
        val pkg = v?.substringBefore('/')?.trim().orEmpty()
        return pkg.takeIf { looksLikePackage(it) }
    }

    /**
     * 刷新「系统当前认可的数字助理」集合（15 秒缓存，事件路径可随意调用）。
     * 任何异常都静默（返回旧值）。
     */
    fun refreshSystemAssistant(ctx: Context, force: Boolean = false) {
        val now = SystemClock.elapsedRealtime()
        if (!force && systemAssistantsAt != 0L && now - systemAssistantsAt < SYSTEM_ASSISTANT_INTERVAL_MS) return
        systemAssistantsAt = now
        runCatching {
            val app = ctx.applicationContext
            val out = LinkedHashSet<String>()
            val cr = app.contentResolver
            // ① 系统设置的默认数字助理 / 语音交互服务
            runCatching { packageOfComponent(Settings.Secure.getString(cr, "assistant"))?.let { out += it } }
            runCatching { packageOfComponent(Settings.Secure.getString(cr, "voice_interaction_service"))?.let { out += it } }
            // ② ROLE_ASSISTANT 持有者（Android 10+；getRoleHolders 是系统隐藏 API，走反射，失败静默）
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) runCatching {
                val rm = app.getSystemService(RoleManager::class.java)
                @Suppress("UNCHECKED_CAST")
                val holders = rm?.javaClass
                    ?.getMethod("getRoleHolders", String::class.java)
                    ?.invoke(rm, RoleManager.ROLE_ASSISTANT) as? List<String>
                holders?.forEach { out += it }
            }
            // ③ 声明语音交互服务 / 会话服务的应用（任何内置或第三方助手）
            val pm = app.packageManager
            runCatching {
                pm.queryIntentServices(Intent("android.service.voice.VoiceInteractionService"), 0).forEach { ri ->
                    ri.serviceInfo?.packageName?.let { out += it }
                }
            }
            runCatching {
                pm.queryIntentServices(Intent("android.service.voice.VoiceInteractionSessionService"), 0).forEach { ri ->
                    ri.serviceInfo?.packageName?.let { out += it }
                }
            }
            // ④ 声明 ACTION_ASSIST 入口的应用
            runCatching {
                pm.queryIntentActivities(
                    Intent(Intent.ACTION_ASSIST).addCategory(Intent.CATEGORY_DEFAULT), 0
                ).forEach { ri -> ri.activityInfo?.packageName?.let { out += it } }
            }
            // 自己（Seltran 自己也可以被设为默认数字助理）、系统壳、输入法不算「要拦截的官方助手」
            out.removeAll { it == app.packageName || isIgnored(app, it) }
            if (out != systemAssistants) {
                systemAssistants = out
                WakeDiag.log(
                    "识别",
                    "系统当前默认助手/语音服务：" + (out.joinToString(",").ifBlank { "（无）" }).take(240),
                )
            }
        }
    }

    /** 绝对不碰的包：自己、系统设置、权限控制器、输入法、桌面与系统栏。 */
    private val ignoredPackages = setOf(
        "com.android.settings",
        "com.android.systemui",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
    )

    private val ignoredTitleHints = listOf(
        "statusbar", "navigationbar", "navigation_bar", "gesture", "inputmethod", "edgeback", "edge_back",
    )

    /** 通过品牌粗略判断本机属于哪个 OEM（只用于设置页展示，不参与事件路径）。 */
    fun detectBrandProfile(): WakeProfile? {
        val brand = (android.os.Build.MANUFACTURER + " " + android.os.Build.BRAND).lowercase()
        val key = when {
            brand.contains("xiaomi") || brand.contains("redmi") || brand.contains("poco") -> "xiaomi"
            brand.contains("vivo") || brand.contains("iqoo") -> "vivo"
            brand.contains("oppo") || brand.contains("oneplus") || brand.contains("realme") ||
                brand.contains("oplus") || brand.contains("heytap") -> "oppo"
            brand.contains("honor") -> "honor"
            brand.contains("huawei") -> "huawei"
            brand.contains("samsung") -> "samsung"
            brand.contains("meizu") -> "meizu"
            brand.contains("nubia") || brand.contains("zte") || brand.contains("redmagic") -> "nubia"
            brand.contains("motorola") || brand.contains("lenovo") || brand.contains("zui") -> "lenovo"
            brand.contains("transsion") || brand.contains("infinix") ||
                brand.contains("tecno") || brand.contains("itel") -> "transsion"
            else -> null
        }
        return profiles.firstOrNull { it.key == key }
    }

    /** 该包名是否属于需要忽略的系统/自身窗口。 */
    fun isIgnored(ctx: Context, pkg: String?): Boolean {
        if (pkg.isNullOrBlank()) return true
        if (pkg == ctx.packageName) return true
        if (pkg in ignoredPackages) return true
        val low = pkg.lowercase()
        return low.contains("inputmethod") || low.contains("keyboard")
    }

    /** 窗口标题是不是系统手势条 / 状态栏 / 输入法之类的边缘窗，不当作助手窗口。 */
    fun isBarTitle(title: String?): Boolean {
        val t = title?.lowercase() ?: return false
        return ignoredTitleHints.any { t.contains(it) }
    }

    /** 窗口标题里出现这些关键词就算官方助手（有些系统助手浮窗的根节点拿不到包名，只能靠标题）。 */
    private val titleHints: List<Pair<String, String>> = listOf(
        "小布" to "com.heytap.speechassist",
        "breeno" to "com.heytap.speechassist",
        "小爱" to "com.miui.voiceassist",
        "小v" to "com.vivo.agent",
        "蓝心" to "com.vivo.agent",
        "jovi" to "com.vivo.agent",
        "小艺" to "com.huawei.vassistant",
        "yoyo" to "com.hihonor.magicvoice",
        "bixby" to "com.samsung.android.bixby.agent",
        "aicy" to "com.meizu.voiceassistant",
        "小兴" to "cn.nubia.voiceassistant",
        "folax" to "com.transsion.aivoiceassistant",
        "语音助手" to "",
        "voiceassist" to "",
        "speechassist" to "",
        "voice assistant" to "",
        "智能助手" to "",
    )

    /**
     * 窗口标题是否指向官方语音助手。
     *
     * 为什么需要它：小布这类系统助手用的是自己的悬浮窗（WindowManager overlay），
     * 部分 ColorOS 版本里 `AccessibilityWindowInfo.getRoot()` 拿不到包名或节点尚未就绪，
     * 但窗口标题（`getTitle()`）往往就是「小布助手」或 `com.heytap.speechassist/...`。
     * 不依赖根节点做二次识别，避免「窗口明明出现了却没认出来」。
     */
    fun isAssistantTitle(title: String?, extra: Set<String> = emptySet()): Boolean {
        val t = title?.lowercase() ?: return false
        if (t.isBlank()) return false
        if (isBarTitle(title)) return false
        if (knownPackages.any { t.contains(it.lowercase()) }) return true
        if (extra.any { it.isNotBlank() && t.contains(it.lowercase()) }) return true
        return titleHints.any { t.contains(it.first) }
    }

    /** 从窗口标题反推官方助手包名（用于 source 标注 / force-stop）；推不出来返回 null。 */
    fun packageForTitle(title: String?, extra: Set<String> = emptySet()): String? {
        val raw = title ?: return null
        val t = raw.lowercase()
        knownPackages.firstOrNull { t.contains(it.lowercase()) }?.let { return it }
        discovered.firstOrNull { t.contains(it.lowercase()) }?.let { return it }
        extra.firstOrNull { it.isNotBlank() && t.contains(it.lowercase()) }?.let { return it }
        val first = raw.substringBefore('/').trim()
        if (first.contains('.') && isAssistantWindow(first, null, extra)) return first
        titleHints.firstOrNull { it.second.isNotBlank() && t.contains(it.first) }?.let { return it.second }
        return null
    }

    /** 是否是合法包名形态（force-stop 只接受包名，避免把窗口标题当命令参数）。 */
    fun looksLikePackage(s: String?): Boolean =
        s != null && s.matches(Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$"))

    /**
     * 官方助手 App 自身的「设置页 / 主界面」类名。
     *
     * 用户自己打开小布助手的 App 或它的设置页时不应该被当成「被唤醒」——只拦语音交互浮窗。
     * 类名明显是设置/偏好/主界面时跳过（认不出来的仍按助手窗口处理，宁可拦下语音浮窗）。
     */
    fun isAssistantAppUi(cls: String?): Boolean {
        val c = cls?.lowercase() ?: return false
        if (c.isBlank()) return false
        return c.contains("settings") || c.contains("preference") ||
            c.contains("aboutactivity") || c.contains("permissionactivity") ||
            c.contains("设置") || c.contains("偏好")
    }

    /** 包名是否属于「官方语音助手」这一类（表 + 特征词 + 动态发现 + 厂商兜底）。 */
    fun isAssistantPackage(pkg: String?, extra: Set<String> = emptySet()): Boolean {
        if (pkg.isNullOrBlank()) return false
        if (pkg in extra) return true
        if (pkg in knownPackages) return true
        if (pkg in discovered) return true
        val low = pkg.lowercase()
        if (packageHints.any { low.contains(it) }) return true
        if (vendorPrefixes.any { low.startsWith(it) } &&
            !candidateExclude.any { low.contains(it) } &&
            assistantKeywords.any { low.contains(it) }
        ) return true
        return false
    }

    /**
     * 判断一个窗口是否像官方语音助手。
     *
     * @param pkg   窗口根节点的包名
     * @param cls   窗口类名或标题（小写也可）
     * @param extra 用户在设置里额外添加的自定义拦截包名
     */
    fun isAssistantWindow(pkg: String?, cls: String?, extra: Set<String> = emptySet()): Boolean {
        if (pkg.isNullOrBlank()) return false
        if (isAssistantPackage(pkg, extra)) return true
        // 系统当前默认助手（含厂商改名换包、用户换过的第三方助手）：厂商前缀直接认；
        // 非厂商前缀要求窗口类名/标题带助手语义，避免把普通 App 主界面拦下来。
        if (isSystemAssistantWindow(pkg, cls)) return true
        // 类名/标题兜底：只有包名本身带语音/AI 语义时才认，避免普通应用的 "Assistant" 页面误伤。
        val c = cls?.lowercase() ?: return false
        val low = pkg.lowercase()
        val pkgLooksAi = low.contains("voice") || low.contains("speech") || low.contains("assist") || low.contains("ai.")
        if (!pkgLooksAi) return false
        return c.contains("voiceassistant") || c.contains("voice_assistant") ||
            c.contains("speechassist") || c.contains("voiceinteraction") ||
            c.contains("助手") || c.contains("语音")
    }

    /**
     * 后台线程调用：扫描已安装应用，把「厂商前缀 + 助手特征」的包纳入动态识别集。
     * 结果缓存在内存；10 分钟内不重复扫。任何异常静默忽略（表 + 特征词依然兜底）。
     */
    fun refreshInstalled(ctx: Context, force: Boolean = false) {
        val now = SystemClock.elapsedRealtime()
        if (!force && discoveredAtElapsed != 0L && now - discoveredAtElapsed < REDISCOVER_INTERVAL_MS) return
        discoveredAtElapsed = now
        runCatching {
            val app = ctx.applicationContext
            val pm = app.packageManager
            val out = LinkedHashSet<String>()
            val on = HashSet<String>()
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledPackages(0)
            for (pi in installed) {
                val pkg = pi.packageName ?: continue
                if (pkg == app.packageName || isIgnored(app, pkg)) continue
                val label = runCatching { pi.applicationInfo?.loadLabel(pm)?.toString().orEmpty() }.getOrDefault("")
                if (isVendorAssistantCandidate(pkg, label)) out += pkg
                if (pi.applicationInfo?.enabled == true) on += pkg
            }
            discovered = out
            if (out.isNotEmpty() || force) {
                WakeDiag.log("识别", "动态发现助手包 ${out.size} 个：${out.joinToString(",").take(240)}")
            }
        }.onFailure {
            WakeDiag.log("识别", "动态发现失败：${it.javaClass.simpleName}")
        }
    }

    /** 未缓存时的即时查询（诊断用）：列出本机所有「看起来像助手」的包（含未启用的）。 */
    fun freshAssistantPackages(ctx: Context): List<String> {
        return runCatching {
            val pm = ctx.applicationContext.packageManager
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(0).mapNotNull { pi ->
                val pkg = pi.packageName ?: return@mapNotNull null
                if (pkg == ctx.packageName || isIgnored(ctx, pkg)) return@mapNotNull null
                val label = runCatching { pi.applicationInfo?.loadLabel(pm)?.toString().orEmpty() }.getOrDefault("")
                pkg.takeIf { isVendorAssistantCandidate(pkg, label) }
            }.sorted()
        }.getOrDefault(emptyList())
    }

    private fun isVendorAssistantCandidate(pkg: String, label: String): Boolean {
        val low = pkg.lowercase()
        if (candidateExclude.any { low.contains(it) }) return false
        val vendor = vendorPrefixes.any { low.startsWith(it) }
        if (!vendor) return false
        if (assistantKeywords.any { low.contains(it) }) return true
        val lab = label.lowercase()
        if (lab.isBlank()) return false
        if (labelExclude.any { lab.contains(it) }) return false
        return assistantLabelHints.any { lab.contains(it) }
    }
}
