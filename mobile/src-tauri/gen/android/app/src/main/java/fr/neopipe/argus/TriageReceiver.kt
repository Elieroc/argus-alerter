package fr.neopipe.argus

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/**
 * The triage buttons of an alert notification (false positive, benign, acknowledged): the alert is triaged on the
 * server with the app's account (Rust, `notifier::triage`), off the main thread, and its notification says so.
 */
class TriageReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != AlertService.ACTION_TRIAGE) return
        val id = intent.getStringExtra(AlertService.EXTRA_ID) ?: return
        val status = intent.getStringExtra(AlertService.EXTRA_STATUS) ?: return
        val title = intent.getStringExtra(AlertService.EXTRA_TITLE) ?: ""
        val label = context.getString(
            when (status) {
                "false_positive" -> R.string.triage_false_positive
                "benign_true_positive" -> R.string.triage_benign
                else -> R.string.triage_acknowledged
            }
        )
        // The buttons go away at once: a second tap would triage twice.
        NotificationManagerCompat.from(context).let { nm ->
            try {
                nm.notify(
                    AlertService.notificationId(id),
                    NotificationCompat.Builder(context, AlertService.CHANNEL_ALERTS)
                        .setSmallIcon(R.drawable.ic_notification)
                        .setContentTitle(title)
                        .setContentText(context.getString(R.string.triage_sending, label))
                        .setSilent(true)
                        .setProgress(0, 0, true)
                        .build()
                )
            } catch (_: SecurityException) {
            }
        }
        val pending = goAsync()
        Thread({
            try {
                System.loadLibrary("argus_mobile_lib")
                val error = AlertService.nativeTriage(context.filesDir.absolutePath, id, status)
                val service = AlertService.instance
                if (service != null) {
                    service.triaged(id, title, label, error)
                } else if (error.isEmpty()) {
                    NotificationManagerCompat.from(context).cancel(AlertService.notificationId(id))
                }
            } finally {
                pending.finish()
            }
        }, "argus-triage").start()
    }
}
