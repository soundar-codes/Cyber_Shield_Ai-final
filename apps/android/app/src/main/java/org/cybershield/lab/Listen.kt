package org.cybershield.lab

import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.media.*
import android.os.*
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.compose.material3.*
import androidx.compose.foundation.layout.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import org.vosk.*
import org.json.JSONObject

class Listen: Service() {
    companion object {
        val running=mutableStateOf(false)
        val status=mutableStateOf("Off · English only")
        @Volatile var visible=false
        @Volatile private var generation=0L
        fun end(c:Context){
            generation++
            running.value=false
            status.value="Off · English only"
            val service=Intent(c,Listen::class.java)
            c.stopService(service)
        }
    }
    private val lab=VoiceLab()
    private val main=Handler(Looper.getMainLooper())
    @Volatile private var alive=true
    private var ticket=-1L
    override fun onBind(intent:Intent?)=null
    override fun onDestroy(){
        alive=false
        lab.stop()
        if(ticket==generation) running.value=false
        super.onDestroy()
    }
    private fun allowed()=alive && visible && ticket==generation
    private fun show(s:String){main.post{if(allowed()) status.value=s}}
    override fun onStartCommand(intent:Intent?,flags:Int,id:Int):Int {
        if(intent?.action!="start" || !visible || !running.value){
            end(this)
            return START_NOT_STICKY
        }
        if(ticket!=-1L)return START_NOT_STICKY
        ticket=generation
        try {
            val nm=getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel("mic","Local microphone",NotificationManager.IMPORTANCE_LOW))
            check(nm.areNotificationsEnabled() && nm.getNotificationChannel("mic").importance!=0)
            val stop=PendingIntent.getService(this,0,Intent(this,Listen::class.java).setAction("stop"),PendingIntent.FLAG_IMMUTABLE)
            startForeground(17,Notification.Builder(this,"mic").setSmallIcon(R.drawable.shield)
                .setContentTitle("CyberShield · microphone session").setContentText("Local analysis only")
                .setOngoing(true).addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?,"Stop",stop).build()).build())
            Thread { capture(id) }.start()
        } catch(_:Exception){status.value="Unavailable · check microphone and notifications";stopSelf()}
        return START_NOT_STICKY
    }
    private fun capture(id:Int){
        var result="Session ended"
        try {
            synchronized(VoiceLab.engineLock) {
                check(allowed())
                LibVosk.setLogLevel(LogLevel.WARNINGS)
                Model(lab.assets(this).absolutePath).use { model ->
                    Recognizer(model,16000f).use { rec ->
                        val am=getSystemService(AudioManager::class.java)
                        check(allowed() && am.mode==AudioManager.MODE_NORMAL)
                        check(checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)==PackageManager.PERMISSION_GRANTED)
                        val size=AudioRecord.getMinBufferSize(16000,16,2)
                        check(size>0)
                        val mic=AudioRecord(MediaRecorder.AudioSource.MIC,16000,AudioFormat.CHANNEL_IN_MONO,AudioFormat.ENCODING_PCM_16BIT,maxOf(size,6400))
                        val bytes=ByteArray(1600)
                        try {
                            check(allowed())
                            mic.startRecording()
                            check(mic.recordingState==AudioRecord.RECORDSTATE_RECORDING)
                            show("Checking microphone input…")
                            var signal=false
                            var lastSignal=SystemClock.elapsedRealtime()
                            val until=SystemClock.elapsedRealtime()+180000
                            while(allowed() && SystemClock.elapsedRealtime()<until){
                                check(getSystemService(NotificationManager::class.java).areNotificationsEnabled())
                                check(am.mode==AudioManager.MODE_NORMAL && !am.isMicrophoneMute && mic.activeRecordingConfiguration?.isClientSilenced!=true)
                                val n=mic.read(bytes,0,bytes.size,AudioRecord.READ_NON_BLOCKING)
                                check(n>=0)
                                check(SystemClock.elapsedRealtime()-lastSignal<8000)
                                if(n==0){Thread.sleep(20);continue}
                                if((0 until n).any { bytes[it].toInt()!=0 }){
                                    lastSignal=SystemClock.elapsedRealtime()
                                    if(!signal)show("Listening locally · microphone only")
                                    signal=true
                                }
                                if(allowed() && rec.acceptWaveForm(bytes,n)){
                                    val cue=RequestCue.check(JSONObject(rec.result).optString("text"))
                                    if(cue!=RequestCue.NONE)show("Possible risk · "+cue.note)
                                }
                                bytes.fill(0)
                            }
                        } finally {bytes.fill(0);runCatching{mic.stop()};mic.release()}
                    }
                }
            }
        } catch(_:Exception){result="Unavailable · no signal, blocked audio, active call or engine error"}
          catch(_:LinkageError){result="Offline engine unavailable"}
        finally {main.post{if(allowed())status.value=result;stopSelf(id)}}
    }
}

@Composable fun LiveCard(){
    val c=LocalContext.current
    var consent by remember { mutableStateOf(false) }
    val ask=rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()){
        Listen.status.value="Review permissions, then confirm again to start"
    }
    Card { Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(10.dp)){
        Text("Microphone lab",style=MaterialTheme.typography.titleLarge)
        Text("Indian English · Up to 3 minutes. Nearby speech only. Cannot hear carrier-call audio. Experimental cues may be wrong.")
        Text(Listen.status.value,color=MaterialTheme.colorScheme.primary)
        if(Listen.running.value) Button(onClick={Listen.end(c)}){Text("Stop and clear")}
        else {
            Row { Checkbox(consent,{consent=it});Text("Everyone present agrees to this synthetic speech test.") }
            Button(enabled=consent,onClick={
                consent=false
                val permissions=mutableListOf(android.Manifest.permission.RECORD_AUDIO)
                if(Build.VERSION.SDK_INT>=33)permissions.add(android.Manifest.permission.POST_NOTIFICATIONS)
                if(permissions.any{c.checkSelfPermission(it)!=PackageManager.PERMISSION_GRANTED}) ask.launch(permissions.toTypedArray())
                else try {
                    Listen.running.value=true
                    Listen.status.value="Preparing local engine"
                    c.startForegroundService(Intent(c,Listen::class.java).setAction("start"))
                } catch(_:Exception){Listen.running.value=false;Listen.status.value="Start unavailable"}
            }){Text("Start microphone test")}
        }
    }}
}
