package fr.neopipe.argus

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Starts the alert service after a reboot or an update of the app. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> AlertService.start(context)
        }
    }
}
