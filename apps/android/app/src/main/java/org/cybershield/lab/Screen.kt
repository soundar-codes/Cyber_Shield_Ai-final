package org.cybershield.lab

import android.os.Build
import android.os.Handler
import android.os.Looper
import android.telecom.Call
import android.telecom.Connection
import android.telecom.CallScreeningService
import androidx.compose.runtime.mutableStateOf

// Main thread only. No caller identifiers, history, credentials or persistent state.
internal object NumberSignal {
    val message = mutableStateOf("")
    var visible = false
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { message.value = "" }
    fun clear() {
        handler.removeCallbacks(expire)
        message.value = ""
    }
    fun show(status: Int) {
        if (!visible) return
        clear()
        message.value = when (status) {
            Connection.VERIFICATION_STATUS_FAILED ->
                "Number verification failed. Caller ID may be misleading. Verify independently."
            Connection.VERIFICATION_STATUS_PASSED ->
                "Network number check passed. The caller’s intent is still unknown."
            else -> "Number verification unavailable. No inference about the caller."
        }
        handler.postDelayed(expire, 15000L)
    }
}

class Screen : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) return
        respondToCall(callDetails, CallResponse.Builder().setDisallowCall(false).build())
        if (Build.VERSION.SDK_INT >= 30 && NumberSignal.visible) {
            NumberSignal.show(callDetails.callerNumberVerificationStatus)
        }
    }
}
