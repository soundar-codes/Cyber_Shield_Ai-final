package org.cybershield.lab

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun VoiceCard() {
    val context=LocalContext.current
    val owner=LocalLifecycleOwner.current
    val scope=rememberCoroutineScope()
    var selected by remember { mutableStateOf<Uri?>(null) }
    var consent by remember { mutableStateOf(false) }
    var job by remember { mutableStateOf<VoiceLab?>(null) }
    var status by remember { mutableStateOf("No audio selected") }
    fun clear() {
        job?.stop()
        job=null
        selected=null
        consent=false
        status="No audio selected"
    }
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        clear()
        if(result.resultCode==Activity.RESULT_OK) selected=result.data?.data
        if(selected!=null) status="Selected · waiting for consent"
    }
    DisposableEffect(owner) {
        val observer=LifecycleEventObserver { _,event -> if(event==Lifecycle.Event.ON_PAUSE) clear() }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer); clear() }
    }
    Card {
        Column(Modifier.padding(20.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
            Text("Offline speech lab",style=MaterialTheme.typography.titleLarge)
            Text("Indian English · Vosk 0.4. Choose a synthetic WAV from local storage. Mono 16 kHz, 16-bit PCM, 20 ms frames, at most 30 seconds. Experimental English request cues can be wrong. File mode does not use the microphone.")
            Text(status, color=MaterialTheme.colorScheme.primary)
            if(job==null) {
                OutlinedButton(onClick={
                    picker.launch(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type="audio/*"
                        putExtra(Intent.EXTRA_LOCAL_ONLY,true)
                    })
                }) { Text("Choose local WAV") }
                if(selected!=null) {
                    Row {
                        Checkbox(checked=consent,onCheckedChange={consent=it})
                        Text("I have permission from everyone recorded for this local analysis.")
                    }
                    Button(enabled=consent,onClick={
                        val uri=selected ?: return@Button
                        val task=VoiceLab()
                        job=task
                        status="Analyzing on this device…"
                        scope.launch {
                            val text=withContext(Dispatchers.IO) {
                                try { task.inspect(context.applicationContext,uri) }
                                catch (_: Exception) { "Unavailable. Check the local WAV format and source." }
                                catch (_: LinkageError) { "Speech engine unavailable on this device." }
                            }
                            if(job===task) { clear();status=text }
                        }
                    }) { Text("Analyze locally") }
                }
            } else LinearProgressIndicator()
            TextButton(onClick={clear()}) { Text("Stop and clear") }
        }
    }
}
