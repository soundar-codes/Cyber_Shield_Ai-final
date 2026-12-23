package org.cybershield.lab

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import org.vosk.LibVosk
import org.vosk.LogLevel
import org.vosk.Model
import org.vosk.Recognizer
import java.io.File
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean

// Only the bundled public model is copied. Neither audio nor recognized words are written.
internal class VoiceLab {
    private companion object { val engineLock = Any() }
    private val permitted = AtomicBoolean(true)
    @Volatile private var input: InputStream? = null
    fun stop() {
        permitted.set(false)
        val active = input
        if (active != null) Thread { runCatching { active.close() } }.start()
    }

    private fun checkConsent() = check(permitted.get())

    @Synchronized private fun assets(context: Context): File {
        val target = File(context.noBackupFilesDir, "voice04")
        val marker = File(target, ".complete")
        if (!marker.exists()) {
            fun copy(path: String, file: File) {
                checkConsent()
                val items = context.assets.list(path) ?: error("Missing assets")
                if (items.isEmpty()) {
                    context.assets.open(path).use { src -> file.outputStream().use { dst -> src.copyTo(dst) } }
                } else {
                    file.mkdirs()
                    for (item in items) copy("$path/$item", File(file, item))
                }
            }
            copy("voice04", target)
            marker.createNewFile()
        }
        return target
    }

    fun inspect(context: Context, uri: Uri): String = synchronized(engineLock) {
        checkConsent()
        require(uri.scheme == "content" && uri.authority in setOf(
            "com.android.externalstorage.documents", "com.android.providers.media.documents",
            "com.android.providers.downloads.documents"))
        LibVosk.setLogLevel(LogLevel.WARNINGS)
        var words=0
        var cue=RequestCue.NONE
        fun segment(json: String) {
            checkConsent()
            val text=JSONObject(json).optString("text").trim()
            if(text.isNotEmpty()) words+=text.split(' ').size
            if(cue==RequestCue.NONE) cue=RequestCue.check(text)
        }
        Model(assets(context).absolutePath).use { model ->
            checkConsent()
            Recognizer(model,16000f).use { recognizer ->
                checkConsent()
                requireNotNull(context.contentResolver.openInputStream(uri)).use { stream ->
                    input=stream
                    try {
                        AudioWindow.process(stream, { permitted.get() }) { bytes ->
                            if(recognizer.acceptWaveForm(bytes,bytes.size)) segment(recognizer.result)
                        }
                        segment(recognizer.finalResult)
                    } finally { input=null }
                }
            }
        }
        checkConsent()
        "Recognized $words words locally. Transcript discarded. Experimental wording check only. ${cue.note} No scam verdict."
    }
}
