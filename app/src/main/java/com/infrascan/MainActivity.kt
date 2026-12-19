package com.infrascan

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.Text
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.infrascan.data.Glyphs
import com.infrascan.data.Palette
import com.infrascan.data.Palettes
import com.infrascan.data.Store
import com.infrascan.net.Severity
import com.infrascan.ui.AppTheme
import com.infrascan.ui.AppViewModel
import com.infrascan.ui.BlinkCursor
import com.infrascan.ui.C
import com.infrascan.ui.CyberButton
import com.infrascan.ui.DeviceScreen
import com.infrascan.ui.FindingDetail
import com.infrascan.ui.Glyph
import com.infrascan.ui.HistoryScreen
import com.infrascan.ui.MapScreen
import com.infrascan.ui.ScanScreen
import com.infrascan.ui.SettingsScreen
import com.infrascan.ui.SherTheme
import com.infrascan.ui.Tab
import com.infrascan.ui.ThemeSwatches
import com.infrascan.ui.ToolKind
import com.infrascan.ui.ToolsScreen
import com.infrascan.ui.UiState
import com.infrascan.ui.VulnsScreen
import com.infrascan.ui.WebScreen
import com.infrascan.web.Power
import com.infrascan.ui.bracketed
import com.infrascan.ui.scanlines
import com.infrascan.work.AppVisibility
import com.infrascan.work.Notifier
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        // Load the theme before the first frame so the app never flashes the default colours.
        val store = Store(this)
        AppTheme.palette = Palettes.app(store.themeId)
        AppTheme.fontMode = store.fontMode
        bars(AppTheme.palette)
        super.onCreate(savedInstanceState)
        setContent {
            val p = AppTheme.palette
            LaunchedEffect(p.id) { bars(p) }
            SherTheme { App(vm) }
        }
        if (savedInstanceState == null) handle(intent)
    }

    /** Status and navigation bar icons follow the theme: light icons on dark themes, dark on light. */
    private fun bars(p: Palette) {
        val bg = p.bg.toInt()
        val style = if (p.dark) SystemBarStyle.dark(bg) else SystemBarStyle.light(bg, bg)
        enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Notification taps carry the id of the scan to open. */
    private fun handle(i: Intent?) {
        val id = i?.getLongExtra(Notifier.EXTRA_SCAN_ID, -1L) ?: -1L
        if (id > 0) { vm.openScanById(id); i?.removeExtra(Notifier.EXTRA_SCAN_ID) }
    }

    override fun onStart() {
        super.onStart()
        AppVisibility.foreground = true
    }

    override fun onStop() {
        AppVisibility.foreground = false
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        vm.refreshNetwork()
    }
}

@Composable
private fun App(vm: AppViewModel) {
    val s by vm.state.collectAsStateWithLifecycle()
    val ctx = LocalContext.current
    val drawer = rememberDrawerState(DrawerValue.Closed)
    val scope = rememberCoroutineScope()

    val perms = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { vm.refreshNetwork() }
    val notif = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    val bgLocation = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        val list = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) list += Manifest.permission.NEARBY_WIFI_DEVICES
        perms.launch(list.toTypedArray())
    }
    LaunchedEffect(s.toast) {
        s.toast?.let { Toast.makeText(ctx, it, Toast.LENGTH_SHORT).show(); vm.consumeToast() }
    }

    val go: (Tab) -> Unit = { t ->
        vm.select(null); vm.openDetail(null); vm.setTab(t)
        scope.launch { drawer.close() }
    }
    val openTool: (ToolKind, String) -> Unit = { k, arg ->
        vm.select(null); vm.setTab(Tab.TOOLS)
        vm.runTool(k, arg)
    }
    val requestNotifications = { if (Build.VERSION.SDK_INT >= 33) notif.launch(Manifest.permission.POST_NOTIFICATIONS) }

    // Back: close the sidebar, then return to SCAN from other tabs. Device and issue pages handle their own back.
    BackHandler(enabled = drawer.isOpen) { scope.launch { drawer.close() } }
    BackHandler(enabled = !drawer.isOpen && s.tab != Tab.SCAN && s.selected == null && s.detail == null) { vm.setTab(Tab.SCAN) }

    ModalNavigationDrawer(
        drawerState = drawer,
        scrimColor = Color.Black.copy(alpha = 0.6f),
        drawerContent = {
            ModalDrawerSheet(
                modifier = Modifier.width(304.dp),
                drawerContainerColor = C.Panel,
                drawerContentColor = C.Fg,
                drawerShape = if (C.cyber) RectangleShape else RoundedCornerShape(topEnd = 18.dp, bottomEnd = 18.dp),
            ) { Sidebar(s, vm, go, requestNotifications) }
        },
    ) {
        Box(Modifier.fillMaxSize().background(C.Bg).scanlines()) {
            Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                TopBar(s, onMenu = { scope.launch { drawer.open() } }, onSettings = { go(Tab.SETTINGS) }, onWeb = { go(Tab.WEB) })
                Box(Modifier.weight(1f)) {
                    when (s.tab) {
                        Tab.SCAN -> ScanScreen(s, vm)
                        Tab.MAP -> MapScreen(s, vm)
                        Tab.VULNS -> VulnsScreen(s, vm)
                        Tab.TOOLS -> ToolsScreen(s, vm)
                        Tab.HISTORY -> HistoryScreen(s, vm)
                        Tab.WEB -> WebScreen(s, vm, requestNotifications)
                        Tab.SETTINGS -> SettingsScreen(
                            s, vm,
                            requestNotifications = requestNotifications,
                            requestBackgroundLocation = {
                                // Android 10+: asked separately, after foreground location (opens "Allow all the time" on 11+).
                                if (Build.VERSION.SDK_INT >= 29 && androidx.core.content.ContextCompat.checkSelfPermission(
                                        ctx, Manifest.permission.ACCESS_BACKGROUND_LOCATION) != android.content.pm.PackageManager.PERMISSION_GRANTED
                                ) bgLocation.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                            },
                            openWeb = { go(Tab.WEB) },
                        )
                    }
                    s.selected?.let { h -> DeviceScreen(h, s, vm, openTool) }
                    s.detail?.let { d -> FindingDetail(d, s, vm) }
                }
                BottomNav(s.tab, go)
            }
        }
    }

    if (!s.acceptedTerms) TermsDialog { vm.acceptTerms() }
}

/** SHER//SEC wordmark with the magnifier mark. */
@Composable
private fun Logo(size: Int = 19) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Glyph(Glyphs.LENS, color = C.Accent, size = (size + 3).dp)
        Spacer(Modifier.width(7.dp))
        if (C.cyber) {
            Text("SHER", fontWeight = FontWeight.Bold, fontSize = size.sp, color = C.White, letterSpacing = 3.sp)
            Text("//", fontSize = size.sp, color = C.Dim)
            Text("SEC", fontWeight = FontWeight.Bold, fontSize = size.sp, color = C.OnAccent, letterSpacing = 3.sp,
                modifier = Modifier.background(C.Accent).padding(horizontal = 4.dp))
        } else {
            Text("Sher", fontWeight = FontWeight.Bold, fontSize = (size + 1).sp, color = C.White)
            Text("Sec", fontWeight = FontWeight.Bold, fontSize = (size + 1).sp, color = C.Accent)
        }
    }
}

@Composable
private fun IconBtn(icon: String, onClick: () -> Unit, tint: Color = C.Mid) {
    Box(Modifier.size(40.dp).clip(CircleShape).clickable(onClick = onClick), contentAlignment = Alignment.Center) {
        Glyph(icon, color = tint, size = 22.dp)
    }
}

@Composable
private fun TopBar(s: UiState, onMenu: () -> Unit, onSettings: () -> Unit, onWeb: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconBtn(Glyphs.MENU, onMenu, C.White)
        Spacer(Modifier.width(2.dp))
        Logo()
        Spacer(Modifier.weight(1f))
        if (s.scanning) {
            Row(
                Modifier.clip(C.small).background(C.Accent.copy(alpha = 0.14f)).padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("LIVE ${(s.progress * 100).toInt()}%", color = C.Accent, fontSize = 11.sp, letterSpacing = 1.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.width(2.dp))
                BlinkCursor()
            }
        } else Text("READY", color = C.Dim, fontSize = 11.sp, letterSpacing = 2.sp, modifier = Modifier.padding(horizontal = 6.dp))
        if (s.web.running) IconBtn(Glyphs.GLOBE, onWeb, C.Accent)
        IconBtn(Glyphs.SLIDERS, onSettings)
    }
    Box(Modifier.fillMaxWidth().height(1.dp).background(C.Line2))
}

@Composable
private fun BottomNav(tab: Tab, onTab: (Tab) -> Unit) {
    Box(Modifier.fillMaxWidth().height(1.dp).background(C.Line2))
    Row(Modifier.fillMaxWidth().background(C.Panel).padding(horizontal = 4.dp, vertical = 6.dp)) {
        Tab.BOTTOM.forEach { t ->
            val sel = t == tab
            Column(
                Modifier.weight(1f).clip(C.small).clickable { onTab(t) }.padding(vertical = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    Modifier.width(52.dp).height(28.dp).clip(if (C.cyber) RectangleShape else RoundedCornerShape(14.dp))
                        .background(if (sel) (if (C.cyber) C.Accent else C.Accent.copy(alpha = 0.16f)) else Color.Transparent),
                    contentAlignment = Alignment.Center,
                ) {
                    Glyph(t.icon, color = if (sel) (if (C.cyber) C.OnAccent else C.Accent) else C.Dim, size = 20.dp)
                }
                Spacer(Modifier.height(3.dp))
                Text(t.label, color = if (sel) C.Accent else C.Dim, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal,
                    fontSize = 10.sp, letterSpacing = 1.sp, maxLines = 1)
            }
        }
    }
}

// ============================== SIDEBAR ==============================

@Composable
private fun Sidebar(s: UiState, vm: AppViewModel, go: (Tab) -> Unit, requestNotifications: () -> Unit) {
    Column(Modifier.fillMaxHeight().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Logo(22)
        Spacer(Modifier.height(6.dp))
        Text("Sherlock for your network: finds the weak spots and shows the evidence.", color = C.Dim, fontSize = 12.sp)
        Text("v${BuildConfig.VERSION_NAME}", color = C.Line2, fontSize = 10.sp, modifier = Modifier.padding(top = 2.dp))
        Spacer(Modifier.height(14.dp))

        // Where we are.
        val n = s.network
        Column(Modifier.fillMaxWidth().clip(C.shape).background(C.Bg).border(1.dp, C.Line, C.shape).padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Glyph(Glyphs.WIFI, color = C.Accent, size = 16.dp)
                Spacer(Modifier.width(8.dp))
                Text(n?.mode?.let { "$it · this phone" } ?: n?.ssid ?: n?.cidr ?: "Not connected", color = C.White,
                    fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            }
            Text(listOfNotNull(n?.cidr, n?.localIp?.let { "you $it" }).joinToString(" · ").ifEmpty { "Join a Wi-Fi network to scan" },
                color = C.Dim, fontSize = 11.sp, modifier = Modifier.padding(top = 3.dp))
            Text(if (s.scanning) "Scanning · ${(s.progress * 100).toInt()}% · ${s.hosts.size} found" else "${s.hosts.size} devices on screen",
                color = if (s.scanning) C.Accent else C.Mid, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp))
        }
        Spacer(Modifier.height(12.dp))

        val risks = s.hosts.values.sumOf { h -> h.activeFindings.count { it.severity >= Severity.HIGH } }
        listOf(Tab.SCAN, Tab.MAP, Tab.VULNS, Tab.TOOLS, Tab.HISTORY, Tab.WEB, Tab.SETTINGS).forEach { t ->
            val badge = when (t) {
                Tab.SCAN -> s.hosts.size.takeIf { it > 0 }?.toString()
                Tab.VULNS -> risks.takeIf { it > 0 }?.toString()
                Tab.HISTORY -> s.history.size.takeIf { it > 0 }?.toString()
                Tab.WEB -> if (s.web.running) "ON" else null
                else -> null
            }
            NavItem(t, t == s.tab, badge) { go(t) }
        }

        Spacer(Modifier.height(14.dp))
        Text(if (C.cyber) "// WEB PANEL" else "Web panel", color = C.Dim, fontSize = 11.sp, letterSpacing = 1.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(6.dp))
        val ctx = LocalContext.current
        Column(Modifier.fillMaxWidth().clip(C.shape).background(C.Bg).border(1.dp, if (s.web.running) C.Accent else C.Line, C.shape).padding(12.dp)) {
            if (s.web.running) {
                Text(s.web.url ?: s.web.status ?: "Starting…", color = if (s.web.url != null) C.Accent else C.Mid,
                    fontWeight = FontWeight.Bold, fontSize = 13.sp)
                Text(if (s.web.sessions == 0) "No browser logged in" else "${s.web.sessions} browser${if (s.web.sessions != 1) "s" else ""} logged in",
                    color = C.Mid, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                CyberButton("Stop", Modifier.fillMaxWidth(), icon = Glyphs.STOP) { vm.stopWeb() }
            } else {
                CyberButton(if (s.web.starting) "Starting…" else "Start", Modifier.fillMaxWidth(), filled = true, icon = Glyphs.PLAY,
                    enabled = !s.web.starting && s.acceptedTerms) {
                    if (!s.webPasswordSet) go(Tab.WEB)
                    else {
                        requestNotifications()
                        if (!Power.unrestricted(ctx) && !s.webBatteryAsked) { vm.markBatteryAsked(); Power.askUnrestricted(ctx) }
                        vm.startWeb()
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))
        Text(if (C.cyber) "// THEME" else "Theme", color = C.Dim, fontSize = 11.sp, letterSpacing = 1.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(8.dp))
        ThemeSwatches(s.themeId) { vm.setTheme(it) }
        Spacer(Modifier.height(18.dp))
        Text("Authorized use only: scan networks you own or may test.", color = C.Line2, fontSize = 10.sp)
    }
}

@Composable
private fun NavItem(t: Tab, selected: Boolean, badge: String?, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(C.small).background(if (selected) C.Accent.copy(alpha = if (C.cyber) 1f else 0.14f) else Color.Transparent)
            .clickable(onClick = onClick).padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val fg = if (selected) (if (C.cyber) C.OnAccent else C.Accent) else C.Fg
        Glyph(t.icon, color = fg, size = 20.dp)
        Spacer(Modifier.width(14.dp))
        Text(t.title, color = fg, fontSize = 14.sp, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal, modifier = Modifier.weight(1f))
        if (badge != null) {
            Text(badge, color = if (selected && C.cyber) C.OnAccent else C.Dim, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
    }
    Spacer(Modifier.height(2.dp))
}

@Composable
private fun TermsDialog(onAccept: () -> Unit) {
    Dialog(onDismissRequest = {}, properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false)) {
        Column(Modifier.clip(C.shape).background(C.Bg).bracketed().border(1.dp, C.Line2, C.shape).padding(20.dp)) {
            Logo(20)
            Spacer(Modifier.height(14.dp))
            Text("AUTHORIZED USE ONLY", fontWeight = FontWeight.Bold, color = C.White, fontSize = 15.sp, letterSpacing = 2.sp)
            Spacer(Modifier.height(10.dp))
            Text(
                "SherSec probes every device on the network you're connected to: host discovery, port scans, " +
                    "service banners and non-intrusive vulnerability checks (handshakes and read-only requests).\n\n" +
                    "Only scan networks you own or have explicit permission to test. Scanning other " +
                    "people's networks can break laws and acceptable-use policies.",
                color = C.Mid, fontSize = 12.sp,
            )
            Spacer(Modifier.height(18.dp))
            CyberButton("I understand", Modifier.fillMaxWidth(), filled = true, onClick = onAccept)
            Text("Results stay on this device.",
                color = C.Dim, fontSize = 10.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(top = 10.dp))
        }
    }
}
