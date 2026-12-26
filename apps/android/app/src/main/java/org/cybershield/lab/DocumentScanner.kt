package org.cybershield.lab

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.ParcelFileDescriptor
import com.google.android.gms.tasks.Tasks
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.Inflater
import java.util.zip.ZipInputStream

data class DocumentScanResult(
    val fileName: String,
    val scanCompleteness: String, // "complete", "ocr_complete", "encrypted", "unable_to_inspect", "size_limit"
    val privacySensitivity: String, // "sensitive_personal_document" or "none"
    val scamRisk: String, // "SAFE", "SUSPICIOUS", "HIGH", "NOT_SCANNED"
    val category: String,
    val reasons: List<String>,
    val extractedUrls: List<String>,
    val sanitizedExcerpt: String,
    val qrPayload: String? = null
)

object DocumentScanner {
    private const val MAX_BYTES = 15 * 1024 * 1024 // 15 MB safety cap
    private const val MAX_XML_BYTES = 2 * 1024 * 1024

    private val aadhaarRegex = Regex("\\b\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}\\b|aadhaar|uidai", RegexOption.IGNORE_CASE)
    private val panDocRegex = Regex("\\b[A-Z]{5}\\d{4}[A-Z]\\b|income tax department|permanent account number", RegexOption.IGNORE_CASE)
    private val bankDocRegex = Regex("account statement|ifsc|opening balance|closing balance", RegexOption.IGNORE_CASE)

    fun scanUri(context: Context, uri: Uri, displayName: String, model: ScamModelV2? = null): DocumentScanResult {
        val bytes = context.contentResolver.openInputStream(uri)?.use { readBounded(it, MAX_BYTES + 1) }
            ?: return DocumentScanResult(displayName, "unable_to_inspect", "none", "UNVERIFIED", "UNVERIFIED (Unable to read)", listOf("Document stream could not be opened."), emptyList(), "")

        if (bytes.size > MAX_BYTES) {
            return DocumentScanResult(displayName, "size_limit", "none", "UNVERIFIED", "UNVERIFIED (>15 MB)", listOf("File exceeds 15 MB local inspection cap."), emptyList(), "")
        }

        val lower = displayName.lowercase(Locale.US)
        if (lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".webp")) {
            return scanImageBytes(bytes, displayName, model)
        }

        val baseResult = scanBytes(bytes, displayName, model)
        if (baseResult.scanCompleteness == "unable_to_inspect" && (lower.endsWith(".pdf") || startsWithPdf(bytes))) {
            val (ocrText, partial) = ocrScannedPdf(context, uri)
            if (ocrText.isNotBlank()) {
                return classifyExtractedText(ocrText, displayName, if (partial) "partially_scanned" else "ocr_complete", null, model)
            }
        }
        return baseResult
    }

    fun scanImageBytes(bytes: ByteArray, fileName: String, model: ScamModelV2? = null): DocumentScanResult {
        val opts = BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 }
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
            ?: return DocumentScanResult(fileName, "unable_to_inspect", "none", "UNVERIFIED", "UNVERIFIED (Invalid image)", listOf("Could not decode image."), emptyList(), "")
        return try {
            val qrText = extractQrFromBitmap(bmp)
            val ocrText = runOnDeviceOcr(bmp)
            val combined = listOfNotNull(qrText?.takeIf { it.isNotBlank() }, ocrText.takeIf { it.isNotBlank() }).joinToString("\n")
            if (combined.isBlank()) {
                DocumentScanResult(fileName, "unable_to_inspect", "none", "UNVERIFIED", "UNVERIFIED (No text or QR found)", listOf("No QR code or readable text detected on-device."), emptyList(), "")
            } else {
                classifyExtractedText(combined, fileName, "ocr_complete", qrText, model)
            }
        } finally {
            bmp.recycle()
        }
    }

    fun scanBytes(bytes: ByteArray, fileName: String, model: ScamModelV2? = null): DocumentScanResult {
        val lower = fileName.lowercase(Locale.US)
        val extractedText = when {
            lower.endsWith(".pdf") || startsWithPdf(bytes) -> {
                if (isEncryptedPdf(bytes)) {
                    return DocumentScanResult(fileName, "encrypted", "none", "UNVERIFIED", "UNVERIFIED (Encrypted PDF)", listOf("Password-protected or encrypted PDF cannot be inspected without decryption."), emptyList(), "")
                }
                extractPdfText(bytes)
            }
            lower.endsWith(".docx") || lower.endsWith(".xlsx") || lower.endsWith(".pptx") -> extractOfficeXmlText(bytes)
            lower.endsWith(".txt") || lower.endsWith(".csv") -> String(bytes, Charsets.UTF_8).take(120_000)
            else -> String(bytes, Charsets.US_ASCII).filter { it.code in 32..126 || it == '\n' }.take(40_000)
        }

        if (extractedText.isBlank()) {
            return DocumentScanResult(
                fileName,
                "unable_to_inspect",
                "none",
                "UNVERIFIED",
                "UNVERIFIED (No extractable text)",
                listOf("Scanned image-only PDF or binary content; no selectable text found."),
                emptyList(),
                ""
            )
        }

        return classifyExtractedText(extractedText, fileName, "complete", null, model)
    }

    private fun classifyExtractedText(
        extractedText: String,
        fileName: String,
        completeness: String,
        qrPayload: String?,
        model: ScamModelV2?
    ): DocumentScanResult {
        val isSensitiveId = aadhaarRegex.containsMatchIn(extractedText) ||
            panDocRegex.containsMatchIn(extractedText) ||
            bankDocRegex.containsMatchIn(extractedText)
        val privacySensitivity = if (isSensitiveId) "sensitive_personal_document" else "none"

        val msgVerdict = MessageClassifier.classify(extractedText, model)
        val qrVerdict = qrPayload?.let { inspectQrPayload(it) }

        var scamRisk = if (isSensitiveId && msgVerdict.risk == "SUSPICIOUS" && msgVerdict.extractedUrls.isEmpty() && msgVerdict.reasons.size <= 1) {
            "SAFE"
        } else {
            msgVerdict.risk
        }
        val reasons = msgVerdict.reasons.toMutableList()
        if (qrVerdict != null && qrVerdict.risk != "SAFE") {
            if (qrVerdict.risk == "HIGH") scamRisk = "HIGH"
            else if (scamRisk == "SAFE") scamRisk = "SUSPICIOUS"
            reasons.addAll(qrVerdict.reasons)
        }

        val category = when {
            scamRisk == "HIGH" || scamRisk == "SUSPICIOUS" -> "SUSPICIOUS DOCUMENT · ${qrVerdict?.category ?: msgVerdict.category}"
            isSensitiveId -> "Sensitive Personal Document (No scam indicators)"
            else -> "No scam indicators found"
        }

        return DocumentScanResult(
            fileName = fileName,
            scanCompleteness = completeness,
            privacySensitivity = privacySensitivity,
            scamRisk = scamRisk,
            category = category,
            reasons = if (scamRisk == "SAFE" && isSensitiveId) listOf("Personal identity/financial record detected locally; not classified as fraudulent.") else reasons.distinct(),
            extractedUrls = msgVerdict.extractedUrls,
            sanitizedExcerpt = msgVerdict.redactedPreview,
            qrPayload = qrPayload
        )
    }

    fun decodeQrFromArgb(pixels: IntArray, width: Int, height: Int): String? {
        return try {
            val source = RGBLuminanceSource(width, height, pixels)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            MultiFormatReader().decode(bitmap).text
        } catch (_: Exception) {
            null
        }
    }

    fun extractQrFromBitmap(bmp: Bitmap): String? {
        val pixels = IntArray(bmp.width * bmp.height)
        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        return decodeQrFromArgb(pixels, bmp.width, bmp.height)
    }

    private fun runOnDeviceOcr(bmp: Bitmap): String {
        return try {
            val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)
            val image = InputImage.fromBitmap(bmp, 0)
            val result = Tasks.await(recognizer.process(image), 8, TimeUnit.SECONDS)
            result.text ?: ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun ocrScannedPdf(context: Context, uri: Uri, maxPages: Int = 5): Pair<String, Boolean> {
        var pfd: ParcelFileDescriptor? = null
        var renderer: PdfRenderer? = null
        return try {
            pfd = context.contentResolver.openFileDescriptor(uri, "r") ?: return "" to false
            renderer = PdfRenderer(pfd)
            val pages = minOf(renderer.pageCount, maxPages)
            var partial = renderer.pageCount > maxPages
            val sb = StringBuilder()
            for (i in 0 until pages) {
                renderer.openPage(i).use { page ->
                    val scale = minOf(1600f / maxOf(page.width, 1), 2200f / maxOf(page.height, 1)).coerceIn(1.5f, 3.0f)
                    val w = maxOf((page.width * scale).toInt(), 1)
                    val h = maxOf((page.height * scale).toInt(), 1)
                    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                    try {
                        bmp.eraseColor(Color.WHITE)
                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        val txt = runOnDeviceOcr(bmp)
                        if (txt.isNotBlank()) sb.append(txt).append('\n') else partial = true
                    } finally {
                        bmp.recycle()
                    }
                }
            }
            sb.toString().trim() to partial
        } catch (_: Exception) {
            "" to false
        } finally {
            runCatching { renderer?.close() }
            runCatching { pfd?.close() }
        }
    }

    fun inspectQrPayload(rawPayload: String): GuardVerdict {
        val trimmed = rawPayload.trim()
        if (trimmed.lowercase(Locale.US).startsWith("upi://pay")) {
            val hasCollectRisk = trimmed.contains("am=", ignoreCase = true) &&
                (trimmed.contains("cashback", ignoreCase = true) || trimmed.contains("reward", ignoreCase = true) || trimmed.contains("verify", ignoreCase = true))
            return if (hasCollectRisk) {
                GuardVerdict("upi://pay", "HIGH", "Suspicious Payment QR", listOf("QR payment URI contains reward/verification pretext; paying via UPI sends money out, never receives money."), "BLOCK")
            } else {
                GuardVerdict("upi://pay", "SUSPICIOUS", "UPI Payment QR", listOf("Verify recipient name and amount before authorizing any UPI payment."), "WARN")
            }
        }
        return NavigationGuard.assessUrl(trimmed)
    }

    private fun readBounded(input: InputStream, cap: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (total < cap) {
            val n = input.read(buf, 0, minOf(buf.size, cap - total))
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun startsWithPdf(bytes: ByteArray): Boolean =
        bytes.size >= 4 && bytes[0] == '%'.code.toByte() && bytes[1] == 'P'.code.toByte() && bytes[2] == 'D'.code.toByte() && bytes[3] == 'F'.code.toByte()

    private fun isEncryptedPdf(bytes: ByteArray): Boolean {
        val tail = String(bytes, maxOf(0, bytes.size - 16384), minOf(bytes.size, 16384), Charsets.ISO_8859_1)
        return tail.contains("/Encrypt")
    }

    internal fun extractPdfText(bytes: ByteArray): String {
        val raw = String(bytes, Charsets.ISO_8859_1)
        val sb = StringBuilder()

        var idx = 0
        while (idx < raw.length && sb.length < 120_000) {
            val streamStart = raw.indexOf("stream", idx)
            if (streamStart < 0) break
            val headerWindow = raw.substring(maxOf(0, streamStart - 200), streamStart)
            var dataStart = streamStart + 6
            if (dataStart < raw.length && raw[dataStart] == '\r') dataStart++
            if (dataStart < raw.length && raw[dataStart] == '\n') dataStart++
            val streamEnd = raw.indexOf("endstream", dataStart)
            if (streamEnd < 0) break

            val chunkLen = streamEnd - dataStart
            if (chunkLen in 4..2_000_000 && headerWindow.contains("FlateDecode")) {
                val compressed = if (headerWindow.contains("ASCII85Decode")) {
                    decodeAscii85(bytes, dataStart, chunkLen)
                } else {
                    bytes.copyOfRange(dataStart, streamEnd)
                }
                val decoded = if (compressed != null) inflateSafe(compressed, 0, compressed.size) else null
                if (decoded != null) collectPdfOperators(decoded, sb)
            } else if (chunkLen in 4..500_000 && !headerWindow.contains("Image")) {
                collectPdfOperators(raw.substring(dataStart, streamEnd), sb)
            }
            idx = streamEnd + 9
        }
        if (sb.isEmpty()) collectPdfOperators(raw, sb)
        return sb.toString().trim()
    }

    private fun decodeAscii85(bytes: ByteArray, off: Int, len: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        var tuple = 0L
        var count = 0
        val end = off + len
        var i = off
        while (i < end) {
            val ch = bytes[i++].toInt() and 0xFF
            if (ch <= 32) continue
            if (ch == '~'.code) break
            if (ch == 'z'.code && count == 0) {
                out.write(0); out.write(0); out.write(0); out.write(0)
                continue
            }
            if (ch < 33 || ch > 117) return null
            tuple = tuple * 85L + (ch - 33)
            count++
            if (count == 5) {
                out.write(((tuple ushr 24) and 0xFF).toInt())
                out.write(((tuple ushr 16) and 0xFF).toInt())
                out.write(((tuple ushr 8) and 0xFF).toInt())
                out.write((tuple and 0xFF).toInt())
                tuple = 0L
                count = 0
            }
        }
        if (count > 1) {
            for (k in count until 5) tuple = tuple * 85L + 84L
            for (k in 0 until (count - 1)) {
                out.write(((tuple ushr (24 - 8 * k)) and 0xFF).toInt())
            }
        }
        return out.toByteArray()
    }

    private fun inflateSafe(bytes: ByteArray, off: Int, len: Int): String? {
        return try {
            val inf = Inflater()
            inf.setInput(bytes, off, len)
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (!inf.finished() && out.size() < 512_000) {
                val n = inf.inflate(buf)
                if (n == 0) break
                out.write(buf, 0, n)
            }
            inf.end()
            out.toString("ISO-8859-1")
        } catch (_: Exception) {
            null
        }
    }

    private fun collectPdfOperators(content: String, out: StringBuilder) {
        val litRegex = Regex("\\(([^()\\\\]{2,200}(?:\\\\.[^()]{0,40})*)\\)\\s*(?:Tj|'|\"|\\])")
        for (m in litRegex.findAll(content)) {
            val clean = m.groupValues[1]
                .replace("\\(", "(")
                .replace("\\)", ")")
                .replace("\\n", " ")
            if (clean.any { it.isLetterOrDigit() }) {
                out.append(clean).append(' ')
            }
            if (out.length >= 120_000) break
        }
    }

    internal fun extractOfficeXmlText(bytes: ByteArray): String {
        val sb = StringBuilder()
        var totalRead = 0
        ZipInputStream(bytes.inputStream()).use { zis ->
            while (totalRead < MAX_XML_BYTES) {
                val entry = zis.nextEntry ?: break
                val name = entry.name.lowercase(Locale.US)
                if (name.endsWith(".xml") && (name.contains("document") || name.contains("sharedstrings") || name.contains("slide"))) {
                    val xmlBytes = readBounded(zis, MAX_XML_BYTES - totalRead)
                    totalRead += xmlBytes.size
                    val xml = String(xmlBytes, Charsets.UTF_8)
                    val stripped = xml.replace(Regex("<[^>]+>"), " ").replace(Regex("\\s+"), " ")
                    sb.append(stripped).append('\n')
                }
                zis.closeEntry()
            }
        }
        return sb.toString().trim()
    }
}
