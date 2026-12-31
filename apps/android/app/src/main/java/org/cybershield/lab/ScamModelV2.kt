package org.cybershield.lab

import android.content.Context
import java.io.InputStream
import java.util.Locale
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

data class ModelV2Score(val prob: Double, val margin: Double, val matched: Int)

class ScamModelV2(
    val version: String,
    private val vocab: Map<String, Int>,
    private val idf: DoubleArray,
    private val coef: DoubleArray,
    private val intercept: Double,
    val threshold: Double
) {
    private val tokenRegex = Regex("[a-z0-9]+(?:'[a-z0-9]+)?")

    fun score(rawText: String?): ModelV2Score {
        val s = (rawText ?: "").lowercase(Locale.US)
        val toks = tokenRegex.findAll(s).map { it.value }.toList()
        if (toks.isEmpty()) return ModelV2Score(0.0, intercept, 0)

        val tf = HashMap<Int, Int>()
        fun add(k: String) {
            val idx = vocab[k] ?: return
            tf[idx] = (tf[idx] ?: 0) + 1
        }
        for (i in toks.indices) {
            add(toks[i])
            if (i + 1 < toks.size) add("${toks[i]} ${toks[i + 1]}")
        }
        if (tf.isEmpty()) {
            val p = sigmoid(intercept)
            return ModelV2Score(p, intercept, 0)
        }
        var normSq = 0.0
        val weighted = ArrayList<Pair<Int, Double>>(tf.size)
        for ((idx, cnt) in tf) {
            val w = (1.0 + ln(cnt.toDouble())) * idf[idx]
            normSq += w * w
            weighted.add(idx to w)
        }
        val norm = sqrt(normSq).let { if (it == 0.0) 1.0 else it }
        var z = intercept
        for ((idx, w) in weighted) {
            z += (w / norm) * coef[idx]
        }
        return ModelV2Score(sigmoid(z), z, tf.size)
    }

    private fun sigmoid(z: Double): Double =
        if (z >= 0.0) 1.0 / (1.0 + exp(-z)) else exp(z) / (1.0 + exp(z))

    companion object {
        fun fromStream(stream: InputStream): ScamModelV2 {
            val raw = stream.bufferedReader().use { it.readText() }
            val version = Regex("\"version\":\"([^\"]+)\"").find(raw)?.groupValues?.get(1) ?: "2.0-tfidf-lr"
            val intercept = Regex("\"intercept\":([-0-9.eE]+)").find(raw)?.groupValues?.get(1)?.toDouble() ?: 0.0
            val threshold = Regex("\"threshold\":([-0-9.eE]+)").find(raw)?.groupValues?.get(1)?.toDouble() ?: 0.62

            val vocabBlock = Regex("\"vocab\":\\{([^}]*)\\}").find(raw)?.groupValues?.get(1).orEmpty()
            val vocab = HashMap<String, Int>()
            for (m in Regex("\"((?:[^\"\\\\]|\\\\.)*)\":(\\d+)").findAll(vocabBlock)) {
                val key = m.groupValues[1].replace("\\\"", "\"").replace("\\\\", "\\")
                vocab[key] = m.groupValues[2].toInt()
            }

            fun parseDoubleArray(name: String): DoubleArray {
                val block = Regex("\"$name\":\\[([^\\]]*)\\]").find(raw)?.groupValues?.get(1).orEmpty()
                if (block.isBlank()) return DoubleArray(0)
                val parts = block.split(',')
                return DoubleArray(parts.size) { parts[it].toDouble() }
            }

            return ScamModelV2(
                version = version,
                vocab = vocab,
                idf = parseDoubleArray("idf"),
                coef = parseDoubleArray("coef"),
                intercept = intercept,
                threshold = threshold
            )
        }

        fun fromAssets(context: Context): ScamModelV2 =
            context.assets.open("model-v2.json").use { fromStream(it) }
    }
}
