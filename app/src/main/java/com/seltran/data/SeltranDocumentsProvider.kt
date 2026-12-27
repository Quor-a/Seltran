package com.seltran.data

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.webkit.MimeTypeMap
import com.seltran.R
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.Files
import java.util.Locale

/**
 * Seltran 自己的 DocumentsProvider —— 让系统的「文件」App / 任意 SAF 选择器
 * 侧栏里出现一个 **Seltran** 根（标题 + 「可用空间：xx GB」小字），点进去能像
 * Termux 那样浏览、复制、新建、重命名、删除终端里的文件。
 *
 * 暴露范围（只此三棵子树，不暴露 filesDir 里的 token / 配置 / 插件数据）：
 * - 「终端主目录」→ `filesDir/usr/var/lib/proot-distro/installed-rootfs/alpine/root`（guest 的 `/root`，即终端 `~`）
 * - 「终端共享」  → `filesDir/proot_home`（guest 的 `/mnt/shared`、`/root/shared`）
 * - 「工作区」    → `filesDir/workspace`（应用内工作区，`/workspace` 的默认后端）
 *
 * 文档 id 方案：`root` 是虚拟根（只列出上面三个目录），`terminal` / `shared` / `workspace`
 * 是三棵子树的别名根，子项为 `terminal/a/b.txt` 这种前缀 + 相对路径。
 *
 * 安全约束：
 * - 所有相对路径禁止 `.` / `..` / 空段；
 * - 每次解析都做 canonical 包含检查（`inside()`），指向树外的符号链接一律拒绝；
 * - 别名根 / 虚拟根不能删、不能改名；
 * - 终端 rootfs 尚未解压时（`alpine/root` 还不存在）**不主动 mkdirs**：提前造出空目录会让
 *   TtyBridge 的 `ls -A rootfs` 判为非空而跳过解压，终端会起不来。目录不存在就只读空列表。
 */
class SeltranDocumentsProvider : DocumentsProvider() {

    companion object {
        /** authority = `${applicationId}.documents`，与 AndroidManifest 中的声明一致。 */
        const val AUTHORITY_SUFFIX = ".documents"

        private const val ROOT_ID = "seltran"
        private const val DOC_ROOT = "root"
        private const val DOC_TERMINAL = "terminal"
        private const val DOC_SHARED = "shared"
        private const val DOC_WORKSPACE = "workspace"

        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_ICON,
            Root.COLUMN_FLAGS,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_AVAILABLE_BYTES,
        )

        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_SIZE,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
        )

        fun authority(context: Context): String = context.packageName + AUTHORITY_SUFFIX
    }

    /** 解析后的文档节点。[file] 为 null 仅虚拟根；[alias] 为三棵子树的根（目录本身不可删改）。 */
    private class Node(
        val docId: String,
        val prefix: String,
        val base: File,
        val file: File?,
        val displayName: String,
        val alias: Boolean,
        val virtualRoot: Boolean,
    )

    // ---------------- DocumentsProvider 生命周期 ----------------

    override fun onCreate(): Boolean = true

    // ---------------- 目录映射 ----------------

    private fun filesDir(): File = context!!.filesDir

    private fun terminalHome(): File = File(filesDir(), "usr/var/lib/proot-distro/installed-rootfs/alpine/root")

    private fun sharedHome(): File = File(filesDir(), "proot_home")

    private fun workspaceDir(): File = File(filesDir(), "workspace")

    private fun treeBase(prefix: String): File? = when (prefix) {
        DOC_TERMINAL -> terminalHome()
        DOC_SHARED -> sharedHome()
        DOC_WORKSPACE -> workspaceDir()
        else -> null
    }

    private fun aliasTitle(prefix: String): String = when (prefix) {
        DOC_TERMINAL -> "终端主目录"
        DOC_SHARED -> "终端共享"
        DOC_WORKSPACE -> "工作区"
        else -> prefix
    }

    private fun resolve(docId: String): Node? {
        if (docId == DOC_ROOT || docId.isEmpty()) {
            return Node(DOC_ROOT, "", filesDir(), null, "Seltran", alias = false, virtualRoot = true)
        }
        val slash = docId.indexOf('/')
        val prefix = if (slash < 0) docId else docId.substring(0, slash)
        val base = treeBase(prefix) ?: return null
        if (slash < 0) {
            return Node(docId, prefix, base, base, aliasTitle(prefix), alias = true, virtualRoot = false)
        }
        val rel = docId.substring(slash + 1)
        if (rel.isEmpty()) return null
        val segs = rel.split('/')
        if (segs.any { it.isEmpty() || it == "." || it == ".." || it.indexOf('\u0000') >= 0 }) return null
        val f = File(base, segs.joinToString(File.separator))
        if (!inside(base, f)) return null
        return Node(docId, prefix, base, f, f.name, alias = false, virtualRoot = false)
    }

    /** 规范路径包含校验：解析符号链接后仍必须落在树根内。 */
    private fun inside(base: File, f: File): Boolean = runCatching {
        val b = base.canonicalPath
        val p = f.canonicalPath
        p == b || p.startsWith(b + File.separator)
    }.getOrDefault(false)

    private fun docIdFor(prefix: String, base: File, file: File): String {
        val rel = file.relativeTo(base).path.replace(File.separatorChar, '/')
        return if (rel.isEmpty()) prefix else "$prefix/$rel"
    }

    // ---------------- 行数据 ----------------

    private fun rootRow(): Map<String, Any?> {
        val avail = runCatching { StatFs(filesDir().absolutePath).availableBytes }.getOrDefault(0L)
        return mapOf(
            Root.COLUMN_ROOT_ID to ROOT_ID,
            Root.COLUMN_DOCUMENT_ID to DOC_ROOT,
            Root.COLUMN_TITLE to "Seltran",
            Root.COLUMN_SUMMARY to "可用空间：${formatSize(avail)}",
            Root.COLUMN_ICON to R.mipmap.ic_launcher,
            Root.COLUMN_FLAGS to (Root.FLAG_LOCAL_ONLY or Root.FLAG_SUPPORTS_CREATE or Root.FLAG_SUPPORTS_IS_CHILD),
            Root.COLUMN_MIME_TYPES to "*/*",
            Root.COLUMN_AVAILABLE_BYTES to avail,
        )
    }

    private fun documentRow(node: Node): Map<String, Any?> {
        if (node.virtualRoot) {
            return mapOf(
                Document.COLUMN_DOCUMENT_ID to node.docId,
                Document.COLUMN_MIME_TYPE to Document.MIME_TYPE_DIR,
                Document.COLUMN_DISPLAY_NAME to node.displayName,
                Document.COLUMN_SIZE to null,
                Document.COLUMN_LAST_MODIFIED to null,
                Document.COLUMN_FLAGS to 0,
            )
        }
        val f = node.file!!
        if (!f.exists()) {
            if (node.alias) {
                // 目录还没建（终端未初始化等）：仍然展示为目录，但不给任何写标记
                return mapOf(
                    Document.COLUMN_DOCUMENT_ID to node.docId,
                    Document.COLUMN_MIME_TYPE to Document.MIME_TYPE_DIR,
                    Document.COLUMN_DISPLAY_NAME to node.displayName,
                    Document.COLUMN_SIZE to null,
                    Document.COLUMN_LAST_MODIFIED to null,
                    Document.COLUMN_FLAGS to 0,
                )
            }
            throw FileNotFoundException(node.docId)
        }
        val isDir = f.isDirectory
        val flags = if (isDir) {
            var fl = Document.FLAG_DIR_SUPPORTS_CREATE
            if (!node.alias) {
                fl = fl or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
            }
            fl
        } else {
            Document.FLAG_SUPPORTS_WRITE or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        }
        return mapOf(
            Document.COLUMN_DOCUMENT_ID to node.docId,
            Document.COLUMN_MIME_TYPE to if (isDir) Document.MIME_TYPE_DIR else mimeOf(f),
            Document.COLUMN_DISPLAY_NAME to if (node.alias) node.displayName else f.name,
            Document.COLUMN_SIZE to if (isDir) null else f.length(),
            Document.COLUMN_LAST_MODIFIED to f.lastModified().takeIf { it > 0L },
            Document.COLUMN_FLAGS to flags,
        )
    }

    private fun cursorOf(
        projection: Array<String>?,
        default: Array<String>,
        rows: List<Map<String, Any?>>,
    ): Cursor {
        val cols = projection?.takeIf { it.isNotEmpty() } ?: default
        val cursor = MatrixCursor(cols)
        for (row in rows) {
            val rb = cursor.newRow()
            for (col in cols) rb.add(row[col])
        }
        return cursor
    }

    private fun mimeOf(f: File): String {
        val ext = f.name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        if (ext.isEmpty()) return "application/octet-stream"
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private fun formatSize(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var v = bytes.toDouble()
        var i = 0
        while (v >= 1000.0 && i < units.lastIndex) {
            v /= 1000.0
            i++
        }
        return if (i == 0) "$bytes B" else String.format(Locale.ROOT, "%.2f %s", v, units[i])
    }

    // ---------------- 查询 ----------------

    override fun queryRoots(projection: Array<String>?): Cursor =
        cursorOf(projection, DEFAULT_ROOT_PROJECTION, listOf(rootRow()))

    override fun queryDocument(documentId: String, projection: Array<String>?): Cursor {
        val node = resolve(documentId) ?: throw FileNotFoundException(documentId)
        return cursorOf(projection, DEFAULT_DOCUMENT_PROJECTION, listOf(documentRow(node)))
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<String>?,
        sortOrder: String?,
    ): Cursor {
        val parent = resolve(parentDocumentId) ?: throw FileNotFoundException(parentDocumentId)
        val rows = ArrayList<Map<String, Any?>>()
        if (parent.virtualRoot) {
            for (id in listOf(DOC_TERMINAL, DOC_SHARED, DOC_WORKSPACE)) {
                resolve(id)?.let { rows += documentRow(it) }
            }
        } else {
            val dir = parent.file
            if (dir != null && dir.isDirectory) {
                val base = parent.base
                val kids = dir.listFiles()
                    ?.filter { it.name != "." && it.name != ".." && inside(base, it) }
                    ?.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
                kids?.forEach { f ->
                    val id = docIdFor(parent.prefix, base, f)
                    rows += documentRow(Node(id, parent.prefix, base, f, f.name, alias = false, virtualRoot = false))
                }
            }
        }
        return cursorOf(projection, DEFAULT_DOCUMENT_PROJECTION, rows)
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val parent = resolve(parentDocumentId) ?: return false
        val child = resolve(documentId) ?: return false
        if (child.virtualRoot) return false
        if (parent.virtualRoot) return true
        if (parent.prefix != child.prefix) return false
        if (parent.docId == child.docId) return false
        val pf = parent.file ?: return false
        val cf = child.file ?: return false
        return inside(pf, cf)
    }

    // ---------------- 读写 ----------------

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        val node = resolve(documentId) ?: throw FileNotFoundException(documentId)
        if (node.virtualRoot || node.alias) throw FileNotFoundException(documentId)
        val f = node.file ?: throw FileNotFoundException(documentId)
        if (!f.exists() || f.isDirectory) throw FileNotFoundException(documentId)
        val pfdMode = try {
            ParcelFileDescriptor.parseMode(mode)
        } catch (_: IllegalArgumentException) {
            throw FileNotFoundException("不支持的打开模式：$mode")
        }
        return try {
            ParcelFileDescriptor.open(f, pfdMode)
        } catch (e: IOException) {
            throw FileNotFoundException("无法打开 ${f.name}：${e.message}")
        }
    }

    override fun createDocument(parentDocumentId: String, mimeType: String, displayName: String): String {
        val parent = resolve(parentDocumentId) ?: throw FileNotFoundException(parentDocumentId)
        if (parent.virtualRoot) throw FileNotFoundException(parentDocumentId)
        val dir = parent.file ?: throw FileNotFoundException(parentDocumentId)
        // 🔴 终端 rootfs 目录不存在时绝不 mkdirs（否则 TtyBridge 会跳过 alpine 解压）
        if (parent.prefix == DOC_TERMINAL && !dir.exists()) {
            throw FileNotFoundException("终端尚未初始化，暂时不能写入：$displayName")
        }
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) {
            throw FileNotFoundException(parentDocumentId)
        }
        val clean = sanitizeName(displayName)
        val isDir = mimeType == Document.MIME_TYPE_DIR
        val target = uniqueChild(dir, clean, isDir)
        val ok = try {
            if (isDir) target.mkdirs() || target.isDirectory else target.createNewFile() || target.isFile
        } catch (e: IOException) {
            throw FileNotFoundException("无法创建 $clean：${e.message}")
        } catch (e: SecurityException) {
            throw FileNotFoundException("无法创建 $clean：${e.message}")
        }
        if (!ok) throw FileNotFoundException("无法创建：$clean")
        return docIdFor(parent.prefix, parent.base, target)
    }

    override fun deleteDocument(documentId: String) {
        val node = resolve(documentId) ?: throw FileNotFoundException(documentId)
        if (node.virtualRoot || node.alias) throw FileNotFoundException(documentId)
        val f = node.file ?: throw FileNotFoundException(documentId)
        if (!f.exists()) throw FileNotFoundException(documentId)
        val ok = safeDelete(f, node.base)
        if (!ok && f.exists()) throw FileNotFoundException("删除失败：${f.name}")
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val node = resolve(documentId) ?: throw FileNotFoundException(documentId)
        if (node.virtualRoot || node.alias) throw FileNotFoundException(documentId)
        val f = node.file ?: throw FileNotFoundException(documentId)
        if (!f.exists()) throw FileNotFoundException(documentId)
        val clean = sanitizeName(displayName)
        val parentDir = f.parentFile ?: throw FileNotFoundException(documentId)
        val target = File(parentDir, clean)
        if (target.absolutePath == f.absolutePath) return documentId
        if (target.exists()) throw FileNotFoundException("已存在同名项目：$clean")
        if (!inside(node.base, target)) throw FileNotFoundException(documentId)
        if (!f.renameTo(target)) throw FileNotFoundException("重命名失败：$clean")
        return docIdFor(node.prefix, node.base, target)
    }

    // ---------------- 工具 ----------------

    private fun sanitizeName(raw: String): String {
        var n = raw.replace('/', '_').replace('\u0000', '_').trim()
        if (n.isEmpty() || n == "." || n == "..") throw FileNotFoundException("非法文件名")
        if (n.length > 120) {
            val ext = n.substringAfterLast('.', "")
            n = if (ext.isNotEmpty() && ext.length < 12) {
                n.dropLast(ext.length + 1).take(120 - ext.length - 1) + "." + ext
            } else {
                n.take(120)
            }
        }
        return n
    }

    private fun uniqueChild(dir: File, name: String, isDir: Boolean): File {
        var candidate = File(dir, name)
        if (!candidate.exists()) return candidate
        val dot = name.lastIndexOf('.')
        val base = if (!isDir && dot > 0) name.substring(0, dot) else name
        val ext = if (!isDir && dot > 0) name.substring(dot) else ""
        var i = 1
        while (true) {
            candidate = File(dir, "$base ($i)$ext")
            if (!candidate.exists()) return candidate
            i++
        }
    }

    /** 递归删除但不跟随符号链接（堆栈式，避免深目录爆栈）。 */
    private fun safeDelete(f: File, base: File): Boolean {
        if (f.isDirectory && !Files.isSymbolicLink(f.toPath())) {
            val kids = f.listFiles()
            if (kids != null) {
                for (k in kids) {
                    if (!safeDelete(k, base)) return false
                }
            }
        }
        return runCatching { f.delete() }.getOrDefault(false) || !f.exists()
    }
}
