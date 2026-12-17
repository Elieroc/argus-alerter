package fr.neopipe.argus

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Foreground service that keeps the notifier (Rust, `src/notifier.rs`) running, the app open or not.
 * The notifier runs on its own thread in [nativeRun] and calls back [postAlert] and [onStatus].
 */
class AlertService : Service() {
    companion object {
        private const val TAG = "argus"
        const val CHANNEL_ALERTS = "alerts"
        const val CHANNEL_FAILED = "alerts_failed"
        /** The notification Android requires for a foreground service, on a channel created blocked: not shown. */
        const val CHANNEL_SERVICE = "service_hidden"
        private const val CHANNEL_SERVICE_OLD = "service"
        const val EXTRA_URL = "fr.neopipe.argus.URL"
        private const val ONGOING_ID = 1
        private const val GROUP = "fr.neopipe.argus.ALERTS"

        @Volatile internal var instance: AlertService? = null
        @Volatile private var started = false
        /** Last state of the notifier (`muted`: alert notifications turned off on the home screen). */
        @Volatile private var lastState = ""
        @Volatile private var appContext: Context? = null

        @JvmStatic external fun nativeRun(dir: String, language: String)
        @JvmStatic external fun nativeNetworkChanged()
        /** Triages an alert on the server; empty when done, else the error. */
        @JvmStatic external fun nativeTriage(dir: String, id: String, status: String): String

        const val ACTION_TRIAGE = "fr.neopipe.argus.TRIAGE"
        const val EXTRA_ID = "fr.neopipe.argus.ID"
        const val EXTRA_STATUS = "fr.neopipe.argus.STATUS"
        const val EXTRA_TITLE = "fr.neopipe.argus.TITLE"

        fun notificationId(id: String): Int = id.hashCode().let { if (it == ONGOING_ID) it + 1 else it }

        fun start(context: Context) {
            appContext = context.applicationContext
            try {
                ContextCompat.startForegroundService(context, Intent(context, AlertService::class.java))
            } catch (e: Exception) {
                Log.w(TAG, "cannot start the alert service: $e")
            }
        }

        /** Called by Rust for every new alert. */
        @JvmStatic
        fun postAlert(id: String, title: String, rule: String, text: String, url: String, failed: Boolean) {
            val s = instance ?: return
            s.post(id, title, rule, text, url, failed)
            MainActivity.alertNotified()
        }

        /** Called by Rust when the connection state changes. */
        @JvmStatic
        fun onStatus(state: String, detail: String) {
            Log.i(TAG, "status: $state")
            lastState = state
            val s = instance
            when {
                // Notifications off: nothing to keep running in the background.
                state == "muted" -> s?.halt()
                s != null -> s.updateOngoing(state, detail)
                // Back on (from the home screen, the app in front): the service again.
                else -> appContext?.let { start(it) }
            }
        }

        fun channels(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CHANNEL_ALERTS, context.getString(R.string.channel_alerts), NotificationManager.IMPORTANCE_HIGH).apply {
                description = context.getString(R.string.channel_alerts_desc)
                enableVibration(true)
            })
            nm.createNotificationChannel(NotificationChannel(CHANNEL_FAILED, context.getString(R.string.channel_failed), NotificationManager.IMPORTANCE_HIGH).apply {
                description = context.getString(R.string.channel_failed_desc)
            })
            nm.deleteNotificationChannel(CHANNEL_SERVICE_OLD)
            nm.createNotificationChannel(NotificationChannel(CHANNEL_SERVICE, context.getString(R.string.channel_service), NotificationManager.IMPORTANCE_NONE).apply {
                description = context.getString(R.string.channel_service_desc)
                setShowBadge(false)
            })
        }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        appContext = applicationContext
        channels(this)
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, ONGOING_ID, ongoing(getString(R.string.state_starting), ""), type)
        if (!started) {
            started = true
            val dir = filesDir.absolutePath
            val language = java.util.Locale.getDefault().language
            Thread({
                System.loadLibrary("argus_mobile_lib")
                nativeRun(dir, language)
                started = false
            }, "argus-notifier").start()
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(network)
        if (lastState == "muted") halt()
    }

    /** Stops the service; the notifier thread waits, muted, for the notifications to be turned back on. */
    fun halt() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Reconnects at once when the network comes back or changes (Wi-Fi to mobile data): the old connection is dead. */
    private val network = object : ConnectivityManager.NetworkCallback() {
        private var first = true

        override fun onAvailable(n: Network) {
            // The first call reports the network already there when registering.
            if (first) {
                first = false
                return
            }
            if (!started) return
            nativeNetworkChanged()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        try {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(network)
        } catch (_: Exception) {
        }
        instance = null
        super.onDestroy()
    }

    private fun openApp(url: String?, requestCode: Int): PendingIntent {
        val i = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            if (url != null) putExtra(EXTRA_URL, url)
        }
        return PendingIntent.getActivity(this, requestCode, i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun ongoing(title: String, text: String): Notification =
        NotificationCompat.Builder(this, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(openApp(null, 0))
            .build()

    private fun updateOngoing(state: String, detail: String) {
        val title = when (state) {
            "connected" -> getString(R.string.state_connected)
            "connecting" -> getString(R.string.state_connecting)
            "idle" -> getString(R.string.state_idle)
            "auth_failed" -> getString(R.string.state_auth_failed)
            "error" -> getString(R.string.state_error)
            else -> state
        }
        notify(ONGOING_ID, ongoing(title, detail))
    }

    /** A triage button of an alert notification, handled by [TriageReceiver]. */
    private fun triageAction(id: String, title: String, status: String, label: Int, icon: Int): NotificationCompat.Action {
        val i = Intent(this, TriageReceiver::class.java).apply {
            action = ACTION_TRIAGE
            putExtra(EXTRA_ID, id)
            putExtra(EXTRA_STATUS, status)
            putExtra(EXTRA_TITLE, title)
        }
        val pi = PendingIntent.getBroadcast(this, (id + status).hashCode(), i, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Action.Builder(icon, getString(label), pi).build()
    }

    private fun post(id: String, title: String, rule: String, text: String, url: String, failed: Boolean) {
        val b = NotificationCompat.Builder(this, if (failed) CHANNEL_FAILED else CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(if (failed) 0xFFE3193B.toInt() else 0xFFF59E0B.toInt())
            .setContentTitle(title)
            .setSubText(if (title != rule) rule else null)
            .setContentText(text.lineSequence().firstOrNull() ?: "")
            .setStyle(NotificationCompat.BigTextStyle().bigText(text).setSummaryText(if (title != rule) rule else null))
            .setCategory(NotificationCompat.CATEGORY_EVENT)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setWhen(System.currentTimeMillis())
            .setShowWhen(true)
            .setGroup(GROUP)
            .setContentIntent(openApp(url, id.hashCode()))
        // A test notification has no alert behind it.
        if (!id.startsWith("test-")) {
            b.addAction(triageAction(id, title, "false_positive", R.string.triage_false_positive, R.drawable.nav_check))
            b.addAction(triageAction(id, title, "benign_true_positive", R.string.triage_benign, R.drawable.nav_shield))
            b.addAction(triageAction(id, title, "acknowledged", R.string.triage_acknowledged, R.drawable.nav_eye))
        }
        notify(notificationId(id), b.build())
    }

    /** What a triage button did: a short silent notification in place of the alert's. */
    fun triaged(id: String, title: String, label: String, error: String) {
        val n = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(if (error.isEmpty()) getString(R.string.triage_done, label) else getString(R.string.triage_failed, error))
            .setSilent(true)
            .setAutoCancel(true)
            .setGroup(GROUP)
            .apply { if (error.isEmpty()) setTimeoutAfter(4000) }
            .build()
        notify(notificationId(id), n)
    }

    private fun notify(id: Int, n: Notification) {
        try {
            NotificationManagerCompat.from(this).notify(id, n)
        } catch (e: SecurityException) {
            Log.w(TAG, "notifications not allowed: $e")
        }
    }
}
