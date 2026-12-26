package org.cybershield.lab

import android.content.Context
import android.net.Uri
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

/**
 * Intercepts browser downloads, checks URL reputation first, performs a bounded private temp download
 * for supported documents/QR images (<= 15 MB), scans via DocumentScanner, and never auto-executes files.
 */
object DownloadShield {
    private const val MAX_DL_BYTES = 15 * 1024 * 1024
    private val inspectableExts = setOf("pdf", "docx", "xlsx", "pptx", "txt", "csv", "png", "jpg", "jpeg", "webp")

    fun inferFileName(url: String, contentDisposition: String?): String {
        if (!contentDisposition.isNullOrBlank()) {
            val m = Regex("filename=\"?([^\";]+)\"?", RegexOption.IGNORE_CASE).find(contentDisposition)
            val f = m?.groupValues?.getOrNull(1)?.trim()
            if (!f.isNullOrBlank()) return f.replace(Regex("[^A-Za-z0-9._-]"), "_")
        }
        val path = runCatching { URL(url).path }.getOrDefault("")
        val last = path.substringAfterLast('/').ifBlank { "download.bin" }
        return last.substringBefore('?').replace(Regex("[^A-Za-z0-9._-]"), "_")
    }

    fun inspectAndScanDownload(
        context: Context,
        downloadUrl: String,
        contentDisposition: String?
    ): DownloadItem {
        val fileName = inferFileName(downloadUrl, contentDisposition)
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.US)
        val urlVerdict = NavigationGuard.assessNavigation(
            NavContext(targetUrl = downloadUrl, isDownload = true, isUserGesture = false)
        )

        if (urlVerdict.risk == "HIGH" || ext in setOf("apk", "exe", "bat", "cmd", "scr", "msi", "vbs", "ps1")) {
            val item = DownloadItem(
                fileName = fileName,
                url = downloadUrl,
                risk = "HIGH",
                category = "SUSPICIOUS DOCUMENT · ${urlVerdict.category}",
                completeness = "blocked_pre_download"
            )
            BrowserStore.addDownload(context, item)
            return item
        }

        if (ext !in inspectableExts) {
            val item = DownloadItem(
                fileName = fileName,
                url = downloadUrl,
                risk = if (urlVerdict.risk == "SAFE") "UNVERIFIED" else urlVerdict.risk,
                category = "Unsupported binary format (.$ext) — not auto-executed",
                completeness = "unable_to_inspect"
            )
            BrowserStore.addDownload(context, item)
            return item
        }

        val tmpDir = File(context.cacheDir, "cs_dl_tmp").apply { mkdirs() }
        val tmpFile = File(tmpDir, "scan_${System.currentTimeMillis()}_$fileName")
        return try {
            val conn = (URL(downloadUrl).openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 8000
                instanceFollowRedirects = false
                requestMethod = "GET"
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                val item = DownloadItem(
                    fileName = fileName,
                    url = downloadUrl,
                    risk = "UNVERIFIED",
                    category = "HTTP $code during pre-open scan",
                    completeness = "unable_to_inspect"
                )
                BrowserStore.addDownload(context, item)
                return item
            }
            var total = 0
            conn.inputStream.use { input ->
                FileOutputStream(tmpFile).use { out ->
                    val buf = ByteArray(8192)
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > MAX_DL_BYTES) {
                            val item = DownloadItem(
                                fileName = fileName,
                                url = downloadUrl,
                                risk = "UNVERIFIED",
                                category = "UNVERIFIED (>15 MB download cap)",
                                completeness = "size_limit"
                            )
                            BrowserStore.addDownload(context, item)
                            return item
                        }
                        out.write(buf, 0, n)
                    }
                }
            }
            val scan = DocumentScanner.scanUri(context, Uri.fromFile(tmpFile), fileName, IntelligenceEngine.model)
            val item = DownloadItem(
                fileName = fileName,
                url = downloadUrl,
                risk = scan.scamRisk,
                category = scan.category,
                completeness = scan.scanCompleteness,
                localPath = tmpFile.absolutePath
            )
            BrowserStore.addDownload(context, item)
            item
        } catch (e: Exception) {
            val item = DownloadItem(
                fileName = fileName,
                url = downloadUrl,
                risk = "UNVERIFIED",
                category = "Pre-open scan failed (${e.javaClass.simpleName})",
                completeness = "unable_to_inspect"
            )
            BrowserStore.addDownload(context, item)
            item
        }
    }
}
