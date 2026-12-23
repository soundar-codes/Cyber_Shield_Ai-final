package org.cybershield.lab

import android.telecom.Call
import android.telecom.CallScreeningService

class Screen : CallScreeningService() {
    override fun onScreenCall(callDetails: Call.Details) {
        if (callDetails.callDirection != Call.Details.DIRECTION_INCOMING) return
        // No reputation feed has been validated. Never read or retain the handle.
        respondToCall(callDetails, CallResponse.Builder().setDisallowCall(false).build())
    }
}
