package org.cybershield.lab

import android.content.Context
import android.util.LruCache
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class QueueMetrics(
    val enqueued: Long,
    val completed: Long,
    val saturatedFallbacks: Long,
    val dropped: Long,
    val highWaterMark: Int
)

object IntelligenceEngine {
    @Volatile private var initialized = false
    @Volatile var model: ScamModelV2? = null
        private set

    private val enqueuedCount = AtomicLong(0)
    private val completedCount = AtomicLong(0)
    private val saturatedCount = AtomicLong(0)
    private val droppedCount = AtomicLong(0)
    private val highWaterMark = AtomicInteger(0)

    private val workQueue = LinkedBlockingQueue<Runnable>(32)

    // Bounded worker pool with CallerRuns backpressure: never silently drops a security event
    val workerPool: ExecutorService = ThreadPoolExecutor(
        1, 2, 30L, TimeUnit.SECONDS,
        workQueue
    ) { r, executor ->
        saturatedCount.incrementAndGet()
        if (!executor.isShutdown) {
            r.run()
        } else {
            droppedCount.incrementAndGet()
        }
    }

    private val msgCache = LruCache<String, MessageVerdict>(128)
    private val urlCache = LruCache<String, GuardVerdict>(256)

    fun submitSecurityTask(task: Runnable) {
        enqueuedCount.incrementAndGet()
        val qSize = workQueue.size + 1
        highWaterMark.updateAndGet { cur -> maxOf(cur, qSize) }
        workerPool.execute {
            try {
                task.run()
            } finally {
                completedCount.incrementAndGet()
            }
        }
    }

    fun metrics(): QueueMetrics = QueueMetrics(
        enqueued = enqueuedCount.get(),
        completed = completedCount.get(),
        saturatedFallbacks = saturatedCount.get(),
        dropped = droppedCount.get(),
        highWaterMark = highWaterMark.get()
    )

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
        // Store verdict metadata ONLY in cache — never retain raw or preview message text
        val sanitizedForCache = res.copy(redactedPreview = "")
        msgCache.put(key, sanitizedForCache)
        return sanitizedForCache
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
