package fr.neopipe.argus

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.content.res.Configuration
import android.os.PowerManager
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebView
import android.widget.LinearLayout
import androidx.activity.enableEdgeToEdge
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.navigation.NavigationBarView
import com.google.android.material.navigation.NavigationView
import org.json.JSONObject

class MainActivity : TauriActivity() {
    companion object {
        private const val HOME = "http://tauri.localhost/"
        private const val ASK_NOTIFICATIONS = 1

        init {
            System.loadLibrary("argus_mobile_lib")
        }

        @JvmStatic external fun nativeInit(dir: String)
        @JvmStatic external fun nativeSetPending(url: String)
        @JvmStatic external fun nativeBaseUrl(): String

        /** Web UI pages of the tabs and of the "more" sheet. */
        private val PAGES = mapOf(
            R.id.nav_alerts to "/alerts",
            R.id.nav_rules to "/rules",
            R.id.nav_cases to "/cases",
            R.id.page_silences to "/silences",
            R.id.page_dashboard to "/",
            R.id.page_llm to "/llm",
            R.id.page_attack to "/attack",
            R.id.page_sigma to "/sigma",
            R.id.page_health to "/health",
            R.id.page_config to "/config",
            R.id.page_users to "/users",
        )

        @Volatile private var current: MainActivity? = null

        /** Called by [AlertService] for every alert notified: the badge of the alerts tab. */
        fun alertNotified() {
            val a = current ?: return
            a.runOnUiThread { a.bumpBadge() }
        }

        /** Called by Rust (`open_console`): the web UI session, before opening the web UI. */
        @JvmStatic
        fun setCookie(url: String, cookie: String) {
            val cm = CookieManager.getInstance()
            cm.setAcceptCookie(true)
            cm.setCookie(url, cookie)
            cm.flush()
        }
    }

    private var webView: WebView? = null
    private var nav: BottomNavigationView? = null
    private var unseen = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        current = this
        enableEdgeToEdge()
        nativeInit(filesDir.absolutePath)
        takeUrl(intent)
        super.onCreate(savedInstanceState)
        fitSystemBars()
        AlertService.channels(this)
        AlertService.start(this)
        askNotifications()
    }

    override fun onDestroy() {
        if (current === this) current = null
        super.onDestroy()
    }

    override fun onWebViewCreate(webView: WebView) {
        this.webView = webView
        super.onWebViewCreate(webView)
    }

    /** Wry sets the web view as the whole content: put the tab bar under it. */
    override fun setContentView(view: View?) {
        if (view !is WebView) return super.setContentView(view)
        val bar = BottomNavigationView(this).apply {
            inflateMenu(R.menu.bottom_nav)
            labelVisibilityMode = NavigationBarView.LABEL_VISIBILITY_LABELED
            setBackgroundColor(ContextCompat.getColor(context, R.color.nav_background))
            itemIconTintList = ContextCompat.getColorStateList(context, R.color.nav_item)
            itemTextColor = ContextCompat.getColorStateList(context, R.color.nav_item)
            itemActiveIndicatorColor = ContextCompat.getColorStateList(context, R.color.nav_indicator)
            setOnItemSelectedListener { item -> onTab(item.itemId) }
            setOnItemReselectedListener { item -> onTab(item.itemId) }
        }
        nav = bar
        val border = View(this).apply { setBackgroundColor(ContextCompat.getColor(context, R.color.nav_border)) }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(view, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(border, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1))
            addView(bar, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        super.setContentView(root)
    }

    /** A tab: true to show it selected. */
    private fun onTab(id: Int): Boolean {
        when (id) {
            R.id.nav_home -> webView?.loadUrl(HOME)
            R.id.nav_more -> {
                showMore()
                return false
            }
            else -> PAGES[id]?.let { openPage(it) }
        }
        return true
    }

    private fun showMore() {
        val sheet = BottomSheetDialog(this)
        val list = NavigationView(this).apply {
            inflateMenu(R.menu.more_pages)
            setBackgroundColor(ContextCompat.getColor(context, R.color.nav_background))
            itemIconTintList = ContextCompat.getColorStateList(context, R.color.nav_item)
            itemTextColor = ContextCompat.getColorStateList(context, R.color.nav_item)
            setNavigationItemSelectedListener { item ->
                sheet.dismiss()
                PAGES[item.itemId]?.let { openPage(it) }
                true
            }
        }
        sheet.setContentView(list)
        sheet.show()
    }

    /** Opens a page of the web UI: in place when it is already open (no reload), else through the home screen's sign-in. */
    private fun openPage(path: String) {
        val base = nativeBaseUrl()
        if (base.isEmpty()) {
            webView?.loadUrl(HOME)
            return
        }
        open("$base$path")
    }

    private fun open(url: String) {
        val wv = webView ?: return
        val base = nativeBaseUrl()
        val here = wv.url ?: ""
        if (base.isNotEmpty() && url.startsWith("$base/") && here.startsWith("$base/")) {
            // The web UI is a single-page app: change its route like its own links do.
            val path = JSONObject.quote(url.removePrefix(base))
            wv.evaluateJavascript(
                "(function(p){if(location.pathname+location.search!==p){history.pushState(null,'',p);" +
                    "window.dispatchEvent(new PopStateEvent('popstate',{state:null}));}})($path)", null
            )
        } else {
            nativeSetPending(url)
            wv.loadUrl(HOME)
        }
    }

    /** Keeps the selected tab in step with the page, whatever opened it (a link, back, a notification). */
    override fun onWebViewHistoryChanged(webView: WebView) {
        super.onWebViewHistoryChanged(webView)
        syncTab(webView.url ?: "")
    }

    private fun syncTab(url: String) {
        val bar = nav ?: return
        val base = nativeBaseUrl()
        val path = if (base.isNotEmpty() && url.startsWith(base)) url.removePrefix(base).substringBefore('?').ifEmpty { "/" } else null
        val id = when {
            path == null -> R.id.nav_home
            path.startsWith("/alerts") -> R.id.nav_alerts
            path.startsWith("/rules") -> R.id.nav_rules
            path.startsWith("/cases") -> R.id.nav_cases
            else -> R.id.nav_more
        }
        bar.menu.findItem(id)?.isChecked = true
        if (id == R.id.nav_alerts) clearBadge()
    }

    private fun bumpBadge() {
        val bar = nav ?: return
        if (bar.selectedItemId == R.id.nav_alerts && !isFinishing && hasWindowFocus()) return
        unseen += 1
        bar.getOrCreateBadge(R.id.nav_alerts).apply {
            number = unseen
            isVisible = true
        }
    }

    private fun clearBadge() {
        unseen = 0
        nav?.removeBadge(R.id.nav_alerts)
    }

    /** A tapped notification while the app runs: its alert, in place when the web UI is open. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val url = intent.getStringExtra(AlertService.EXTRA_URL) ?: return
        intent.removeExtra(AlertService.EXTRA_URL)
        open(url)
    }

    /** Edge to edge is forced from Android 15: keep the web UI out of the status and navigation bars. */
    private fun fitSystemBars() {
        val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        window.decorView.setBackgroundColor(if (night) 0xFF111112.toInt() else 0xFFF1F4F7.toInt())
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = !night
            isAppearanceLightNavigationBars = !night
        }
        val content = findViewById<View>(android.R.id.content)
        ViewCompat.setOnApplyWindowInsetsListener(content) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            // The keyboard takes the place of the tab bar.
            nav?.visibility = if (insets.isVisible(WindowInsetsCompat.Type.ime())) View.GONE else View.VISIBLE
            WindowInsetsCompat.CONSUMED
        }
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
