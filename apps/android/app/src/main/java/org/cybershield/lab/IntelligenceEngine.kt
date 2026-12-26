package org.cybershield.lab

import android.content.Context
import android.util.LruCache
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

object IntelligenceEngine {
    @Volatile private var initialized = false
    @Volatile var model: ScamModelV2? = null
        private set

    // Bounded worker queue (drops oldest queued work if overwhelmed to prevent OOM/battery drain)
    val workerPool: ExecutorService = ThreadPoolExecutor(
        1, 2, 30L, TimeUnit.SECONDS,
        LinkedBlockingQueue(32),
        ThreadPoolExecutor.DiscardOldestPolicy()
    )

    private val msgCache = LruCache<String, MessageVerdict>(128)
    private val urlCache = LruCache<String, GuardVerdict>(256)

    fun ensureInitialized(context: Context) {
        if (initialized && model != null) return
        synchronized(this) {
            ThreatIntelStore.ensureLoaded(context.applicationContext)
            if (model == null) {
                runCatching {
                    context.applicationContext.assets.open("model-v2.json").use { s ->
                        model = ScamModelV2.fromStream(s)
                    }
                }
            }
            initialized = true
        }
    }

    fun classifyMessageCached(rawText: String?): MessageVerdict {
        val text = (rawText ?: "").trim()
        if (text.isEmpty()) return MessageClassifier.classify("", model)
        val key = ThreatIntelStore.sha256Hex(text.toByteArray(Charsets.UTF_8))
        msgCache.get(key)?.let { return it }
        val res = MessageClassifier.classify(text, model)
        msgCache.put(key, res)
        return res
    }

    fun assessUrlCached(rawUrl: String?): GuardVerdict {
        val u = (rawUrl ?: "").trim()
        if (u.isEmpty()) return NavigationGuard.assessUrl("")
        urlCache.get(u)?.let { return it }
        val res = NavigationGuard.assessUrl(u)
        urlCache.put(u, res)
        return res
    }
}
