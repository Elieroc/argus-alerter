package fr.neopipe.ea3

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
        private const val TAG = "ea3"
        const val CHANNEL_ALERTS = "alerts"
        const val CHANNEL_FAILED = "alerts_failed"
        const val CHANNEL_SERVICE = "service"
        const val EXTRA_URL = "fr.neopipe.ea3.URL"
        private const val ONGOING_ID = 1
        private const val GROUP = "fr.neopipe.ea3.ALERTS"

        @Volatile private var instance: AlertService? = null
        @Volatile private var started = false

        @JvmStatic external fun nativeRun(dir: String, language: String)
        @JvmStatic external fun nativeNetworkChanged()

        fun start(context: Context) {
            try {
                ContextCompat.startForegroundService(context, Intent(context, AlertService::class.java))
            } catch (e: Exception) {
                Log.w(TAG, "cannot start the alert service: $e")
            }
        }

        /** Called by Rust for every new alert. */
        @JvmStatic
        fun postAlert(id: String, rule: String, text: String, url: String, failed: Boolean) {
            val s = instance ?: return
            s.post(id, rule, text, url, failed)
            MainActivity.alertNotified()
        }

        /** Called by Rust when the connection state changes. */
        @JvmStatic
        fun onStatus(state: String, detail: String) {
            Log.i(TAG, "status: $state")
            val s = instance ?: return
            s.updateOngoing(state, detail)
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
            nm.createNotificationChannel(NotificationChannel(CHANNEL_SERVICE, context.getString(R.string.channel_service), NotificationManager.IMPORTANCE_MIN).apply {
                description = context.getString(R.string.channel_service_desc)
                setShowBadge(false)
            })
        }
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        channels(this)
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, ONGOING_ID, ongoing(getString(R.string.state_starting), ""), type)
        if (!started) {
            started = true
            val dir = filesDir.absolutePath
            val language = java.util.Locale.getDefault().language
            Thread({
                System.loadLibrary("ea3_mobile_lib")
                nativeRun(dir, language)
                started = false
            }, "ea3-notifier").start()
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(network)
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

    private fun post(id: String, rule: String, text: String, url: String, failed: Boolean) {
        val n = NotificationCompat.Builder(this, if (failed) CHANNEL_FAILED else CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(if (failed) 0xFFE3193B.toInt() else 0xFFF59E0B.toInt())
            .setContentTitle(rule)
            .setContentText(text.lineSequence().firstOrNull() ?: "")
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setCategory(NotificationCompat.CATEGORY_EVENT)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setWhen(System.currentTimeMillis())
            .setShowWhen(true)
            .setGroup(GROUP)
            .setContentIntent(openApp(url, id.hashCode()))
            .build()
        notify(id.hashCode().let { if (it == ONGOING_ID) it + 1 else it }, n)
    }

    private fun notify(id: Int, n: Notification) {
        try {
            NotificationManagerCompat.from(this).notify(id, n)
        } catch (e: SecurityException) {
            Log.w(TAG, "notifications not allowed: $e")
        }
    }
}
