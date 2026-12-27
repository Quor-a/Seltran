package com.seltran.data

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import org.w3c.dom.Element
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.xml.parsers.DocumentBuilderFactory

/**
 * S3 兼容对象存储客户端 + 镜像同步（AWS S3 / Cloudflare R2 / MinIO / 阿里云 OSS 的 S3 端点 / 腾讯云 COS 的 S3 端点）。
 *
 * 不引第三方 SDK：只需要「列对象 + 下载 + 上传」，自己实现 AWS Signature V4 即可，
 * 省掉十几 MB 的 aws-sdk / minio-java。实现在 [sign] 里，照 AWS 官方规范逐步拼：
 *   canonical request → string to sign → signing key(HMAC 链) → Authorization 头。
 *
 * 同步策略（与 SAF 镜像一致，保守不删）：
 * - 远端有、本地没有 / 远端 ETag 变了且本地没改 → 下载；
 * - 本地改了（mtime 比上次同步晚 2s 以上，或大小变了）→ 上传覆盖；
 * - 两边都改了 → 本地改名 `*.local-<时间戳>` 备份，再拉远端；
 * - 本地新增文件 → 上传；本地删除不传播（远端对象保留，下次拉回来）；
 * - 单文件 > [MAX_BYTES] 跳过并计数，避免把手机存储撑爆。
 */
object S3Mirror {

    private const val MAX_BYTES = 512L * 1024 * 1024
    private const val EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    data class Config(
        val endpoint: String,
        val region: String,
        val bucket: String,
        val prefix: String,
        val accessKey: String,
        val secretKey: String,
        val pathStyle: Boolean = true,
    ) {
        fun validate(): String? {
            if (!endpoint.startsWith("http://") && !endpoint.startsWith("https://")) return "Endpoint 需以 http:// 或 https:// 开头"
            val host = runCatching { java.net.URL(endpoint.trimEnd('/')).host }.getOrNull()
            if (host.isNullOrBlank()) return "Endpoint 不是合法 URL（只填协议+主机，可带端口）"
            return when {
                region.isBlank() -> "Region 不能为空（R2 可填 auto）"
                bucket.isBlank() -> "Bucket 不能为空"
                accessKey.isBlank() -> "Access Key 不能为空"
                secretKey.isBlank() -> "Secret Key 不能为空"
                else -> null
            }
        }

        fun toJson(): JSONObject = JSONObject()
            .put("endpoint", endpoint).put("region", region).put("bucket", bucket)
            .put("prefix", prefix).put("accessKey", accessKey).put("secretKey", secretKey)
            .put("pathStyle", pathStyle)

        /** UI 展示摘要：绝不回显 secretKey。 */
        fun summary(): String = "${endpoint.trimEnd('/')}/$bucket/${prefix.trimStart('/')}".trimEnd('/')

        companion object {
            fun fromJson(o: JSONObject): Config = Config(
                endpoint = o.optString("endpoint").trimEnd('/'),
                region = o.optString("region", "auto").ifBlank { "auto" },
                bucket = o.optString("bucket"),
                prefix = o.optString("prefix"),
                accessKey = o.optString("accessKey"),
                secretKey = o.optString("secretKey"),
                pathStyle = o.optBoolean("pathStyle", true),
            )
        }
    }

    private data class Obj(val key: String, val rel: String, val etag: String, val size: Long)

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(120, TimeUnit.SECONDS)
            .writeTimeout(120, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    // ---------------- 摘要 / 编码 / 签名 ----------------

    private fun hex(b: ByteArray): String = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun hmac(key: ByteArray, data: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data.toByteArray(Charsets.UTF_8))
    }

    /** AWS URI 编码：只保留 unreserved（A-Z a-z 0-9 - _ . ~），其余 %XX（大写）；'/' 由调用方决定是否保留。 */
    private fun awsEnc(s: String, keepSlash: Boolean): String {
        val sb = StringBuilder()
        for (byte in s.toByteArray(Charsets.UTF_8)) {
            val c = byte.toInt() and 0xff
            val ch = c.toChar()
            if (ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '_' || ch == '.' || ch == '~' ||
                (keepSlash && ch == '/')
            ) {
                sb.append(ch)
            } else {
                sb.append('%').append(String.format(Locale.ROOT, "%02X", c))
            }
        }
        return sb.toString()
    }

    private fun amzDates(): Pair<String, String> {
        val fmt = SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val d = Date()
        val amz = fmt.format(d)
        return amz to amz.substring(0, 8)
    }

    private fun hostHeader(scheme: String, host: String, port: Int): String {
        val def = if (scheme == "https") 443 else 80
        return if (port == -1 || port == def) host else "$host:$port"
    }

    /**
     * 生成签名后的 OkHttp Request。
     * @param pathSegments 未编码的路径（path-style 时为 [bucket, key...]；virtual-host 时只有 key）
     * @param query 已编码前的键值对（按 key 排序后参与签名）
     */
    private fun sign(
        cfg: Config, method: String, key: String, query: List<Pair<String, String>>,
        payloadHash: String, body: okhttp3.RequestBody?,
    ): Request {
        val endpoint = cfg.endpoint.trimEnd('/')
        val uri = endpoint.toHttpUrlOrNot() ?: throw IllegalArgumentException("Endpoint 非法：${cfg.endpoint}")
        val scheme = uri.scheme
        val keySegs = key.split('/').filter { it.isNotEmpty() }
        val pathSegs: List<String> = if (cfg.pathStyle) listOf(cfg.bucket) + keySegs else keySegs
        val canonicalUri = "/" + pathSegs.joinToString("/") { awsEnc(it, false) }
        val canonicalQuery = query.sortedWith(compareBy({ it.first }, { it.second }))
            .joinToString("&") { awsEnc(it.first, false) + "=" + awsEnc(it.second, false) }
        val host = if (cfg.pathStyle) uri.host else "${cfg.bucket}.${uri.host}"
        val port = if (cfg.pathStyle) uri.port else -1
        val hostHdr = hostHeader(scheme, host, port)
        val (amzDate, dateStamp) = amzDates()
        val signedHeaders = "host;x-amz-content-sha256;x-amz-date"
        val canonicalHeaders = "host:$hostHdr\n" +
            "x-amz-content-sha256:$payloadHash\n" +
            "x-amz-date:$amzDate\n"
        val canonicalRequest = "$method\n$canonicalUri\n$canonicalQuery\n$canonicalHeaders\n$signedHeaders\n$payloadHash"
        val scope = "$dateStamp/${cfg.region}/s3/aws4_request"
        val stringToSign = "AWS4-HMAC-SHA256\n$amzDate\n$scope\n${hex(sha256(canonicalRequest.toByteArray(Charsets.UTF_8)))}"
        val kDate = hmac(("AWS4" + cfg.secretKey).toByteArray(Charsets.UTF_8), dateStamp)
        val kRegion = hmac(kDate, cfg.region)
        val kService = hmac(kRegion, "s3")
        val kSigning = hmac(kService, "aws4_request")
        val signature = hex(hmac(kSigning, stringToSign))
        val authorization = "AWS4-HMAC-SHA256 Credential=${cfg.accessKey}/$scope, SignedHeaders=$signedHeaders, Signature=$signature"

        val url = StringBuilder("$scheme://$hostHdr$canonicalUri")
        if (canonicalQuery.isNotEmpty()) url.append('?').append(canonicalQuery)
        val builder = Request.Builder()
            .url(url.toString())
            .header("x-amz-content-sha256", payloadHash)
            .header("x-amz-date", amzDate)
            .header("Authorization", authorization)
        when (method) {
            "GET" -> builder.get()
            "PUT" -> builder.put(body ?: "".toRequestBody(null))
            "DELETE" -> builder.delete()
            "HEAD" -> builder.head()
        }
        return builder.build()
    }

    private fun String.toHttpUrlOrNot(): okhttp3.HttpUrl? = runCatching {
        okhttp3.HttpUrl.Builder()
            .scheme(substringBefore("://"))
            .host(substringAfter("://").substringBefore('/').substringBefore(':').substringBefore('?'))
            .apply {
                val afterScheme = substringAfter("://")
                val authority = afterScheme.substringBefore('/')
                val portPart = authority.substringAfter(':', "")
                if (portPart.isNotBlank()) port(portPart.toInt())
                val path = afterScheme.substringAfter('/', "")
                if (path.isNotBlank()) {
                    for (seg in path.split('/')) addPathSegment(seg)
                }
            }
            .build()
    }.getOrNull()

    // ---------------- 基础操作 ----------------

    private fun normPrefix(p: String): String {
        val t = p.trim().trimStart('/').let { if (it.isNotEmpty() && !it.endsWith("/")) "$it/" else it }
        return t
    }

    private fun request(cfg: Config, method: String, key: String, query: List<Pair<String, String>> = emptyList()): Request {
        if (method == "GET" || method == "HEAD") return sign(cfg, method, key, query, EMPTY_SHA256, null)
        return sign(cfg, method, key, query, EMPTY_SHA256, "".toRequestBody(null))
    }

    private fun errText(resp: okhttp3.Response): String {
        val body = runCatching { resp.body?.string().orEmpty() }.getOrDefault("")
        val code = runCatching {
            val m = Regex("<Code>([^<]+)</Code>").find(body)
            val msg = Regex("<Message>([^<]+)</Message>").find(body)
            listOfNotNull(m?.groupValues?.get(1), msg?.groupValues?.get(1)).joinToString(": ")
        }.getOrDefault("")
        return "HTTP ${resp.code} ${resp.message} ${code.ifBlank { body.take(160) }}".trim()
    }

    /** 列出 prefix 下全部对象（自动翻页）。 */
    private fun listAll(cfg: Config, prefix: String): List<Obj> {
        val out = ArrayList<Obj>()
        var token: String? = null
        var pages = 0
        while (pages++ < 500) {
            val q = ArrayList<Pair<String, String>>()
            q += "list-type" to "2"
            if (prefix.isNotEmpty()) q += "prefix" to prefix
            if (token != null) q += "continuation-token" to token
            val req = request(cfg, "GET", "", q)
            var more = false
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) throw IOException("S3 ListObjects 失败：${errText(resp)}")
                val bytes = resp.body?.bytes() ?: throw IOException("S3 ListObjects 响应为空")
                val (objs, truncated, next) = parseList(bytes, prefix)
                out += objs
                if (truncated && next != null) { token = next; more = true }
            }
            if (!more) break
        }
        return out
    }

    private fun parseList(xml: ByteArray, prefix: String): Triple<List<Obj>, Boolean, String?> {
        val dbf = DocumentBuilderFactory.newInstance()
        runCatching {
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        }
        val doc = dbf.newDocumentBuilder().parse(ByteArrayInputStream(xml))
        val list = ArrayList<Obj>()
        val contents = doc.getElementsByTagName("Contents")
        for (i in 0 until contents.length) {
            val el = contents.item(i) as? Element ?: continue
            val key = childText(el, "Key") ?: continue
            val etag = (childText(el, "ETag") ?: "").trim('"')
            val size = childText(el, "Size")?.toLongOrNull() ?: 0L
            if (!key.startsWith(prefix) || key.endsWith("/")) continue
            val rel = key.removePrefix(prefix)
            if (rel.isEmpty()) continue
            // 防路径穿越：S3 key 里出现 .. 段直接跳过
            if (rel.split('/').any { it == ".." || it == "." || it.isEmpty() }) continue
            list += Obj(key, rel, etag, size)
        }
        val trunc = childText(doc.documentElement, "IsTruncated")?.equals("true", true) == true
        val next = childText(doc.documentElement, "NextContinuationToken")
        return Triple(list, trunc, next)
    }

    private fun childText(parent: Element, tag: String): String? {
        val nodes = parent.getElementsByTagName(tag)
        if (nodes.length == 0) return null
        return nodes.item(0).textContent
    }

    private fun download(cfg: Config, obj: Obj, dest: File) {
        val req = request(cfg, "GET", obj.key)
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("下载失败 ${obj.key}：${errText(resp)}")
            dest.parentFile?.mkdirs()
            val tmp = File(dest.parentFile, dest.name + ".s3-tmp")
            resp.body?.byteStream()?.use { ins ->
                tmp.outputStream().use { outs -> ins.copyTo(outs, 64 * 1024) }
            } ?: throw IOException("下载响应为空：${obj.key}")
            if (dest.exists()) dest.delete()
            if (!tmp.renameTo(dest)) { tmp.copyTo(dest, overwrite = true); tmp.delete() }
        }
    }

    private fun upload(cfg: Config, key: String, file: File): String {
        val hash = file.inputStream().use { ins ->
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = ins.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
            hex(md.digest())
        }
        val body = file.asRequestBody("application/octet-stream".toMediaType())
        val req = sign(cfg, "PUT", key, emptyList(), hash, body)
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("上传失败 $key：${errText(resp)}")
            return (resp.header("ETag") ?: "").trim('"')
        }
    }

    // ---------------- 同步 ----------------

    fun sync(cfg: Config, dir: File, stateFile: File, log: (String) -> Unit = {}): String {
        cfg.validate()?.let { throw IllegalStateException(it) }
        dir.mkdirs()
        val state = runCatching { if (stateFile.isFile) JSONObject(stateFile.readText()) else JSONObject() }
            .getOrDefault(JSONObject())
        val prefix = normPrefix(cfg.prefix)
        val remoteList = listAll(cfg, prefix)
        val remote = LinkedHashMap<String, Obj>()
        for (o in remoteList) remote[o.rel] = o
        log("S3 远端 ${remote.size} 个对象，prefix=$prefix")

        var dl = 0; var up = 0; var skip = 0; var conflict = 0; var big = 0; var err = 0

        fun backup(local: File) {
            val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
            runCatching { local.copyTo(File(local.parentFile, local.name + ".local-$ts"), overwrite = true) }
            conflict++
        }
        fun rec(rel: String, etag: String, size: Long, local: File) {
            state.put(rel, JSONObject().put("etag", etag).put("size", size)
                .put("localMtime", local.lastModified()).put("localSize", local.length()))
        }

        // 1) 远端 → 本地
        for ((rel, obj) in remote) {
            val local = File(dir, rel)
            val st = state.optJSONObject(rel)
            val localExists = local.isFile
            val lm = if (localExists) local.lastModified() else 0L
            val changedLocally = localExists &&
                (st == null || lm > st.optLong("localMtime", 0L) + 2000L || local.length() != st.optLong("localSize", local.length()))
            val sameAsState = st != null && st.optString("etag") == obj.etag
            // 远端自上次同步后没变、本地还在：本地若有改动留给下面「本地 → 远端」上传，不在这一步覆盖
            if (sameAsState && localExists) { skip++; continue }
            if (localExists && (changedLocally || st == null)) {
                // 远端变了（或没有基线）而本地已有同名文件 → 本地先备份，再以远端为准
                backup(local)
            }
            if (obj.size > MAX_BYTES) { big++; continue }
            try {
                download(cfg, obj, local)
                rec(rel, obj.etag, obj.size, local)
                dl++
            } catch (t: Throwable) {
                err++
                log("下载失败 $rel: ${t.message}")
            }
        }

        // 2) 本地 → 远端（新增 / 改动；删除不传播）
        val localFiles = ArrayList<File>()
        fun walk(d: File) {
            d.listFiles()?.forEach { f ->
                if (f.name.endsWith(".s3-tmp") || f.name.contains(".local-")) return@forEach
                if (f.isDirectory) walk(f) else if (f.isFile) localFiles += f
            }
        }
        walk(dir)
        for (f in localFiles) {
            val rel = f.relativeTo(dir).path.replace(File.separatorChar, '/')
            if (remote.containsKey(rel)) {
                val st = state.optJSONObject(rel)
                val obj = remote[rel] ?: continue
                val changed = st != null && (f.lastModified() > st.optLong("localMtime", 0L) + 2000L ||
                    f.length() != st.optLong("localSize", f.length()))
                if (!changed) continue
                // 远端在我们拉取后没变才覆盖（避免覆盖别的客户端刚上传的新版本）
                if (st != null && st.optString("etag") != obj.etag) { skip++; continue }
                if (f.length() > MAX_BYTES) { big++; continue }
                try {
                    val key = prefix + rel
                    val etag = upload(cfg, key, f)
                    val st2 = JSONObject().put("etag", if (etag.isNotBlank()) etag else st?.optString("etag").orEmpty())
                        .put("size", f.length()).put("localMtime", f.lastModified()).put("localSize", f.length())
                    state.put(rel, st2)
                    up++
                } catch (t: Throwable) {
                    err++
                    log("上传失败 $rel: ${t.message}")
                }
            } else {
                // 本地新增（或上次未成功上传）→ 上传
                if (f.length() > MAX_BYTES) { big++; continue }
                try {
                    val key = prefix + rel
                    val etag = upload(cfg, key, f)
                    state.put(rel, JSONObject().put("etag", etag).put("size", f.length())
                        .put("localMtime", f.lastModified()).put("localSize", f.length()))
                    up++
                } catch (t: Throwable) {
                    err++
                    log("上传失败 $rel: ${t.message}")
                }
            }
        }

        runCatching {
            stateFile.parentFile?.mkdirs()
            val tmp = File(stateFile.parentFile, stateFile.name + ".tmp")
            tmp.writeText(state.toString())
            if (!tmp.renameTo(stateFile)) { stateFile.writeText(state.toString()); tmp.delete() }
        }

        val ts = SimpleDateFormat("MM-dd HH:mm", Locale.CHINA).format(Date())
        val sb = StringBuilder()
        sb.append("S3「${cfg.bucket}${if (prefix.isEmpty()) "" else "/" + prefix.trimEnd('/')}」同步完成：")
        sb.append("下载 $dl，上传 $up，未变 $skip")
        if (conflict > 0) sb.append("，冲突备份 $conflict")
        if (big > 0) sb.append("，跳过过大 $big")
        if (err > 0) sb.append("，失败 $err")
        sb.append(" · $ts")
        return sb.toString()
    }
}
