package fr.neopipe.ea3

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

class MainActivity : TauriActivity() {
    companion object {
        private const val HOME = "http://tauri.localhost/"
        private const val ASK_NOTIFICATIONS = 1

        init {
            System.loadLibrary("ea3_mobile_lib")
        }

        @JvmStatic external fun nativeInit(dir: String)
        @JvmStatic external fun nativeSetPending(url: String)
    }

    private var webView: WebView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        nativeInit(filesDir.absolutePath)
        takeUrl(intent)
        super.onCreate(savedInstanceState)
        AlertService.channels(this)
        AlertService.start(this)
        askNotifications()
    }

    override fun onWebViewCreate(webView: WebView) {
        this.webView = webView
        super.onWebViewCreate(webView)
    }

    /** A tapped notification while the app runs: back to the home screen, which opens the alert's page. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (takeUrl(intent)) webView?.loadUrl(HOME)
    }

    private fun takeUrl(intent: Intent?): Boolean {
        val url = intent?.getStringExtra(AlertService.EXTRA_URL) ?: return false
        intent.removeExtra(AlertService.EXTRA_URL)
        nativeSetPending(url)
        return true
    }

    private fun askNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), ASK_NOTIFICATIONS)
        } else {
            askBattery()
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == ASK_NOTIFICATIONS) askBattery()
    }

    /** Without it, Doze cuts the network and the live feed with it. */
    @SuppressLint("BatteryLife")
    private fun askBattery() {
        val pm = getSystemService(PowerManager::class.java)
        if (!pm.isIgnoringBatteryOptimizations(packageName)) {
            try {
                startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
            } catch (_: Exception) {
            }
        }
    }
}
