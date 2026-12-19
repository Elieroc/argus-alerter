package fr.neopipe.argus

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.os.PowerManager
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.WebView
import android.widget.GridLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.navigation.NavigationBarView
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

        /** Web UI pages of the tabs. */
        private val TABS = mapOf(
            R.id.nav_alerts to "/alerts",
            R.id.nav_rules to "/rules",
            R.id.nav_cases to "/cases",
        )

        private class Page(val path: String, val icon: Int, val label: Int, val admin: Boolean = false)

        /** The other pages, in the "more" sheet: the sections of the web UI's side menu, without the tabs. */
        private val SECTIONS = listOf(
            R.string.sec_monitor to listOf(
                Page("/", R.drawable.nav_dashboard, R.string.nav_dashboard),
                Page("/silences", R.drawable.nav_silences, R.string.nav_silences),
                Page("/llm", R.drawable.nav_llm, R.string.nav_llm),
            ),
            R.string.sec_detect to listOf(
                Page("/playbooks", R.drawable.nav_playbooks, R.string.nav_playbooks),
                Page("/hunting", R.drawable.nav_hunting, R.string.nav_hunting),
                Page("/attack", R.drawable.nav_attack, R.string.nav_attack),
                Page("/sigma", R.drawable.nav_sigma, R.string.nav_sigma),
            ),
            R.string.sec_operate to listOf(
                Page("/health", R.drawable.nav_health, R.string.nav_health),
                Page("/config", R.drawable.nav_config, R.string.nav_config, admin = true),
                Page("/users", R.drawable.nav_users, R.string.nav_users, admin = true),
            ),
            R.string.sec_help to listOf(
                Page("/docs", R.drawable.nav_docs, R.string.nav_docs),
            ),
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
    private var border: View? = null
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
        // Tells the web UI it runs in the app: it leaves the navigation to the tab bar (no drawer).
        webView.settings.userAgentString = webView.settings.userAgentString + " ArgusAndroid"
        super.onWebViewCreate(webView)
    }

    /** Wry sets the web view as the whole content: put the tab bar under it. */
    override fun setContentView(view: View?) {
        if (view !is WebView) return super.setContentView(view)
        val bar = BottomNavigationView(this).apply {
            inflateMenu(R.menu.bottom_nav)
            labelVisibilityMode = NavigationBarView.LABEL_VISIBILITY_LABELED
            setOnItemSelectedListener { item -> onTab(item.itemId) }
            setOnItemReselectedListener { item -> onTab(item.itemId) }
        }
        nav = bar
        val border = View(this)
        this.border = border
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(view, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(border, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1))
            addView(bar, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        super.setContentView(root)
        applyColors()
    }

    /** The app follows the phone's dark mode without a restart (uiMode is in configChanges): colors set again. */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        applyColors()
    }

    private fun applyColors() {
        val night = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = !night
            isAppearanceLightNavigationBars = !night
        }
        nav?.apply {
            setBackgroundColor(color(R.color.nav_background))
            itemIconTintList = ContextCompat.getColorStateList(context, R.color.nav_item)
            itemTextColor = ContextCompat.getColorStateList(context, R.color.nav_item)
            itemActiveIndicatorColor = ContextCompat.getColorStateList(context, R.color.nav_indicator)
        }
        border?.setBackgroundColor(color(R.color.nav_border))
        // The status bar band takes the color of what is under it: the web UI's top bar, or the home screen.
        window.decorView.setBackgroundColor(color(if (currentPath() == null) R.color.page_background else R.color.nav_background))
    }

    /** A tab: true to show it selected. */
    private fun onTab(id: Int): Boolean {
        when (id) {
            R.id.nav_home -> webView?.loadUrl(HOME)
            R.id.nav_more -> {
                showMore()
                return false
            }
            else -> TABS[id]?.let { openPage(it) }
        }
        return true
    }

    private fun dp(v: Int): Int = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun color(id: Int): Int = ContextCompat.getColor(this, id)

    /** The path of the web UI page shown, or null on the home screen. */
    private fun currentPath(): String? {
        val base = nativeBaseUrl()
        val url = webView?.url ?: return null
        if (base.isEmpty() || !url.startsWith(base)) return null
        return url.removePrefix(base).substringBefore('?').ifEmpty { "/" }
    }

    /** "More": the other pages as tiles, by section; the admin pages only for an admin (the role the web UI knows). */
    private fun showMore() {
        val wv = webView ?: return
        wv.evaluateJavascript("document.documentElement.dataset.role||''") { role ->
            showMore(role?.trim('"') == "viewer")
        }
    }

    private fun showMore(viewer: Boolean) {
        val sheet = BottomSheetDialog(this, R.style.ThemeOverlay_Argus_Sheet)
        val here = currentPath()
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(16))
        }
        column.addView(View(this).apply {
            background = GradientDrawable().apply { cornerRadius = dp(2).toFloat(); setColor(color(R.color.nav_border)) }
        }, LinearLayout.LayoutParams(dp(36), dp(4)).apply { gravity = Gravity.CENTER_HORIZONTAL; bottomMargin = dp(12) })
        column.addView(TextView(this).apply {
            setText(R.string.nav_more)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(context, R.color.nav_text))
            setPadding(dp(4), 0, 0, dp(4))
        })
        for ((title, pages) in SECTIONS) {
            val shown = pages.filter { !(it.admin && viewer) }
            if (shown.isEmpty()) continue
            column.addView(TextView(this).apply {
                text = getString(title).uppercase()
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                letterSpacing = 0.06f
                setTypeface(typeface, android.graphics.Typeface.BOLD)
                setTextColor(color(R.color.nav_inactive))
                setPadding(dp(4), dp(16), 0, dp(8))
            })
            val grid = GridLayout(this).apply { columnCount = 3 }
            shown.forEachIndexed { i, page ->
                val active = here != null && (if (page.path == "/") here == "/" else here.startsWith(page.path))
                grid.addView(tile(page, active) {
                    sheet.dismiss()
                    openPage(page.path)
                }, GridLayout.LayoutParams(GridLayout.spec(i / 3), GridLayout.spec(i % 3, 1f)).apply {
                    width = 0
                    setMargins(dp(4), dp(4), dp(4), dp(4))
                })
            }
            // Empty cells fill the last row: every tile has the same width.
            for (i in shown.size until (shown.size + 2) / 3 * 3) {
                grid.addView(View(this), GridLayout.LayoutParams(GridLayout.spec(i / 3), GridLayout.spec(i % 3, 1f)).apply { width = 0 })
            }
            column.addView(grid)
        }
        val root = ScrollView(this).apply { addView(column) }
        sheet.setContentView(root)
        sheet.behavior.state = BottomSheetBehavior.STATE_EXPANDED
        sheet.behavior.skipCollapsed = true
        sheet.window?.let { w ->
            WindowCompat.setDecorFitsSystemWindows(w, false)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) w.isNavigationBarContrastEnforced = false
            @Suppress("DEPRECATION")
            w.navigationBarColor = Color.TRANSPARENT
        }
        sheet.show()
    }

    /** A page of the "more" sheet: its icon over its name, highlighted when it is the page shown. */
    private fun tile(page: Page, active: Boolean, onClick: () -> Unit): View {
        val fg = color(if (active) R.color.nav_active else R.color.nav_text)
        val shape = GradientDrawable().apply {
            cornerRadius = dp(16).toFloat()
            setColor(color(if (active) R.color.nav_indicator else R.color.nav_tile))
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            minimumHeight = dp(84)
            setPadding(dp(6), dp(12), dp(6), dp(10))
            background = RippleDrawable(ColorStateList.valueOf(color(R.color.nav_indicator)), shape, null)
            isClickable = true
            isFocusable = true
            contentDescription = getString(page.label)
            setOnClickListener { onClick() }
            addView(ImageView(context).apply {
                setImageResource(page.icon)
                imageTintList = ColorStateList.valueOf(fg)
            }, LinearLayout.LayoutParams(dp(26), dp(26)).apply { bottomMargin = dp(8) })
            addView(TextView(context).apply {
                setText(page.label)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setTextColor(fg)
                gravity = Gravity.CENTER
                maxLines = 2
                ellipsize = TextUtils.TruncateAt.END
                if (active) setTypeface(typeface, android.graphics.Typeface.BOLD)
            })
        }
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
        applyColors()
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
        applyColors()
        val content = findViewById<View>(android.R.id.content)
        ViewCompat.setOnApplyWindowInsetsListener(content) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            val ime = insets.isVisible(WindowInsetsCompat.Type.ime())
            // The tab bar runs under the gesture bar (its color, not a band of the page's); the keyboard takes its place.
            v.setPadding(bars.left, bars.top, bars.right, if (ime || nav == null) bars.bottom else 0)
            nav?.visibility = if (ime) View.GONE else View.VISIBLE
            nav?.setPadding(0, 0, 0, if (ime) 0 else bars.bottom)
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
