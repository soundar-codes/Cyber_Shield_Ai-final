package org.cybershield.lab

import android.content.Context
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Locale
import java.util.zip.Inflater
import java.util.zip.ZipInputStream

data class DocumentScanResult(
    val fileName: String,
    val scanCompleteness: String, // "complete", "encrypted", "unable_to_inspect", "size_limit"
    val privacySensitivity: String, // "sensitive_personal_document" or "none"
    val scamRisk: String, // "SAFE", "SUSPICIOUS", "HIGH", "NOT_SCANNED"
    val category: String,
    val reasons: List<String>,
    val extractedUrls: List<String>,
    val sanitizedExcerpt: String
)

object DocumentScanner {
    private const val MAX_BYTES = 15 * 1024 * 1024 // 15 MB safety cap
    private const val MAX_XML_BYTES = 2 * 1024 * 1024

    private val aadhaarRegex = Regex("\\b\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}\\b|aadhaar|uidai", RegexOption.IGNORE_CASE)
    private val panDocRegex = Regex("\\b[A-Z]{5}\\d{4}[A-Z]\\b|income tax department|permanent account number", RegexOption.IGNORE_CASE)
    private val bankDocRegex = Regex("account statement|ifsc|opening balance|closing balance", RegexOption.IGNORE_CASE)

    fun scanUri(context: Context, uri: Uri, displayName: String, model: ScamModelV2? = null): DocumentScanResult {
        val bytes = context.contentResolver.openInputStream(uri)?.use { readBounded(it, MAX_BYTES + 1) }
            ?: return DocumentScanResult(displayName, "unable_to_inspect", "none", "NOT_SCANNED", "Unable to read document", listOf("Document stream could not be opened."), emptyList(), "")

        if (bytes.size > MAX_BYTES) {
            return DocumentScanResult(displayName, "size_limit", "none", "NOT_SCANNED", "Not scanned (>15 MB)", listOf("File exceeds 15 MB local inspection cap."), emptyList(), "")
        }
        return scanBytes(bytes, displayName, model)
    }

    fun scanBytes(bytes: ByteArray, fileName: String, model: ScamModelV2? = null): DocumentScanResult {
        val lower = fileName.lowercase(Locale.US)
        val extractedText = when {
            lower.endsWith(".pdf") || startsWithPdf(bytes) -> {
                if (isEncryptedPdf(bytes)) {
                    return DocumentScanResult(fileName, "encrypted", "none", "NOT_SCANNED", "Not scanned (encrypted)", listOf("Password-protected or encrypted PDF cannot be inspected without decryption."), emptyList(), "")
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
                "NOT_SCANNED",
                "Not scanned (no extractable text)",
                listOf("Scanned image-only PDF or binary content; no selectable text found."),
                emptyList(),
                ""
            )
        }

        val isSensitiveId = aadhaarRegex.containsMatchIn(extractedText) ||
            panDocRegex.containsMatchIn(extractedText) ||
            bankDocRegex.containsMatchIn(extractedText)
        val privacySensitivity = if (isSensitiveId) "sensitive_personal_document" else "none"

        val msgVerdict = MessageClassifier.classify(extractedText, model)
        // A genuine Aadhaar/PAN/bank statement must NOT be flagged as scam merely for containing identity keywords
        val scamRisk = if (isSensitiveId && msgVerdict.risk == "SUSPICIOUS" && msgVerdict.extractedUrls.isEmpty() && msgVerdict.reasons.size <= 1) {
            "SAFE"
        } else {
            msgVerdict.risk
        }

        val category = when {
            scamRisk == "HIGH" || scamRisk == "SUSPICIOUS" -> msgVerdict.category
            isSensitiveId -> "Sensitive Personal Document (No scam indicators)"
            else -> "No scam indicators found"
        }

        return DocumentScanResult(
            fileName = fileName,
            scanCompleteness = "complete",
            privacySensitivity = privacySensitivity,
            scamRisk = scamRisk,
            category = category,
            reasons = if (scamRisk == "SAFE" && isSensitiveId) listOf("Personal identity/financial record detected locally; not classified as fraudulent.") else msgVerdict.reasons,
            extractedUrls = msgVerdict.extractedUrls,
            sanitizedExcerpt = msgVerdict.redactedPreview
        )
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

        // 1. Decompress FlateDecode PDF streams safely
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
        // Fallback: direct literal strings outside streams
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
