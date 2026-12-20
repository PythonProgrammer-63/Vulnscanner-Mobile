package com.example

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.HostLookupScreen
import com.example.ui.screens.NewScanScreen
import com.example.ui.screens.ScanDetailScreen
import com.example.ui.screens.ScanHistoryScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.VulnerabilityDetailScreen
import com.example.ui.theme.VulnScanTheme
import com.example.ui.viewmodel.UiEvent
import com.example.ui.viewmodel.VulnScanViewModel

object Routes {
    const val DASHBOARD = "dashboard"
    const val NEW_SCAN = "new_scan"
    const val HOST_LOOKUP = "host_lookup"
    const val HISTORY = "history"
    const val SETTINGS = "settings"
    const val SCAN_DETAIL = "scan_detail/{reportId}"
    const val VULN_DETAIL = "vuln_detail/{reportId}/{findingId}"

    fun scanDetail(reportId: String) = "scan_detail/$reportId"
    fun vulnDetail(reportId: String, findingId: String) = "vuln_detail/$reportId/$findingId"
}

private data class TopNavItem(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val topNavItems = listOf(
    TopNavItem(Routes.DASHBOARD, "Home", Icons.Filled.Dashboard, Icons.Outlined.Dashboard, "nav_dashboard"),
    TopNavItem(Routes.NEW_SCAN, "Scan", Icons.Filled.Radar, Icons.Outlined.Radar, "nav_scan"),
    TopNavItem(Routes.HOST_LOOKUP, "Server IP", Icons.Filled.Dns, Icons.Outlined.Dns, "nav_host_lookup"),
    TopNavItem(Routes.HISTORY, "History", Icons.Filled.History, Icons.Outlined.History, "nav_history"),
    TopNavItem(Routes.SETTINGS, "Settings", Icons.Filled.Settings, Icons.Outlined.Settings, "nav_settings")
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            VulnScanTheme {
                VulnScanApp()
            }
        }
    }
}

@Composable
fun VulnScanApp(
    viewModel: VulnScanViewModel = viewModel()
) {
    val context = LocalContext.current
    val navController = rememberNavController()
    val snackbarHostState = remember { SnackbarHostState() }

    val stats by viewModel.dashboardStats.collectAsStateWithLifecycle()
    val reports by viewModel.allReports.collectAsStateWithLifecycle()
    val formState by viewModel.newScanForm.collectAsStateWithLifecycle()
    val hostLookupState by viewModel.hostLookupState.collectAsStateWithLifecycle()
    val liveProgress by viewModel.liveScanProgress.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        viewModel.startAuthorizedScan()
    }

    LaunchedEffect(Unit) {
        viewModel.events.collect { event ->
            when (event) {
                is UiEvent.OpenShareIntent -> {
                    runCatching { context.startActivity(event.intent) }
                }
                is UiEvent.ShowMessage -> {
                    snackbarHostState.showSnackbar(event.message)
                }
                is UiEvent.NavigateToReport -> {
                    navController.navigate(Routes.scanDetail(event.reportId))
                }
            }
        }
    }

    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = navBackStackEntry?.destination
    val isTopLevelRoute = topNavItems.any { item ->
        currentDestination?.hierarchy?.any { it.route == item.route } == true
    }

    val useNavigationRail = LocalConfiguration.current.screenWidthDp >= 600

    val launchScanWithNotificationCheck: () -> Unit = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (granted) {
                viewModel.startAuthorizedScan()
            } else {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        } else {
            viewModel.startAuthorizedScan()
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = if (isTopLevelRoute) {
            WindowInsets.safeDrawing.only(
                WindowInsetsSides.Top + WindowInsetsSides.Horizontal
            )
        } else {
            WindowInsets(0, 0, 0, 0)
        },
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        bottomBar = {
            if (isTopLevelRoute && !useNavigationRail) {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surface
                ) {
                    topNavItems.forEach { item ->
                        val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
                        NavigationBarItem(
                            selected = selected,
                            onClick = {
                                navController.navigate(item.route) {
                                    popUpTo(navController.graph.findStartDestination().id) {
                                        saveState = true
                                    }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            icon = {
                                Icon(
                                    imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                    contentDescription = item.label
                                )
                            },
                            label = { Text(item.label) },
                            modifier = Modifier.testTag(item.testTag)
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (isTopLevelRoute && useNavigationRail) {
                NavigationRail(
                    containerColor = MaterialTheme.colorScheme.surface
                ) {
                    topNavItems.forEach { item ->
                        val selected = currentDestination?.hierarchy?.any { it.route == item.route } == true
                        NavigationRailItem(
                            selected = selected,
                            onClick = {
                                navController.navigate(item.route) {
                                    popUpTo(navController.graph.findStartDestination().id) {
                                        saveState = true
                                    }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            icon = {
                                Icon(
                                    imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                                    contentDescription = item.label
                                )
                            },
                            label = { Text(item.label) },
                            modifier = Modifier.testTag(item.testTag)
                        )
                    }
                }
            }

            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.TopCenter
            ) {
                NavHost(
                    navController = navController,
                    startDestination = Routes.DASHBOARD,
                    modifier = Modifier.fillMaxSize()
                ) {
                    composable(Routes.DASHBOARD) {
                        DashboardScreen(
                            stats = stats,
                            recentReports = reports,
                            onStartNewScan = {
                                navController.navigate(Routes.NEW_SCAN) {
                                    popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            onOpenHostLookup = {
                                navController.navigate(Routes.HOST_LOOKUP) {
                                    popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            onOpenReport = { reportId ->
                                navController.navigate(Routes.scanDetail(reportId))
                            },
                            onOpenHistory = {
                                navController.navigate(Routes.HISTORY) {
                                    popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            }
                        )
                    }

                    composable(Routes.HOST_LOOKUP) {
                        HostLookupScreen(
                            uiState = hostLookupState,
                            onUrlChange = viewModel::updateHostLookupUrl,
                            onLookupClick = viewModel::lookupWebsiteHost,
                            onCopyText = viewModel::notifyMessage,
                            onLaunchVulnScan = { host ->
                                viewModel.prefillScanTarget(host)
                                navController.navigate(Routes.NEW_SCAN) {
                                    popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            }
                        )
                    }

                    composable(Routes.NEW_SCAN) {
                        NewScanScreen(
                            formState = formState,
                            liveProgress = liveProgress,
                            onTargetChange = viewModel::updateTargetInput,
                            onProfileSelect = viewModel::selectProfile,
                            onToggleCustomPorts = viewModel::toggleUseCustomPorts,
                            onCustomPortsChange = viewModel::updateCustomPortsInput,
                            onAuthorizationToggle = viewModel::setAuthorizationConfirmed,
                            onStartScan = launchScanWithNotificationCheck,
                            onCancelScan = viewModel::cancelScan,
                            onOpenCompletedReport = { reportId ->
                                navController.navigate(Routes.scanDetail(reportId))
                            },
                            onResetProgress = viewModel::resetLiveScanState
                        )
                    }

                    composable(Routes.HISTORY) {
                        ScanHistoryScreen(
                            reports = reports,
                            onOpenReport = { reportId ->
                                navController.navigate(Routes.scanDetail(reportId))
                            },
                            onDeleteScan = viewModel::deleteScan,
                            onClearAll = viewModel::clearAllHistory
                        )
                    }

                    composable(Routes.SETTINGS) {
                        SettingsScreen(
                            settings = settings,
                            onUpdateSettings = viewModel::updateSettings
                        )
                    }

                    composable(
                        route = Routes.SCAN_DETAIL,
                        arguments = listOf(navArgument("reportId") { type = NavType.StringType })
                    ) { backStackEntry ->
                        val reportId = backStackEntry.arguments?.getString("reportId").orEmpty()
                        val report by viewModel.observeReport(reportId).collectAsStateWithLifecycle(initialValue = null)
                        ScanDetailScreen(
                            report = report,
                            onBack = { navController.popBackStack() },
                            onOpenFinding = { findingId ->
                                navController.navigate(Routes.vulnDetail(reportId, findingId))
                            },
                            onExport = viewModel::exportReport
                        )
                    }

                    composable(
                        route = Routes.VULN_DETAIL,
                        arguments = listOf(
                            navArgument("reportId") { type = NavType.StringType },
                            navArgument("findingId") { type = NavType.StringType }
                        )
                    ) { backStackEntry ->
                        val reportId = backStackEntry.arguments?.getString("reportId").orEmpty()
                        val findingId = backStackEntry.arguments?.getString("findingId").orEmpty()
                        val report by viewModel.observeReport(reportId).collectAsStateWithLifecycle(initialValue = null)
                        val finding = report?.findings?.find { it.id == findingId }
                        VulnerabilityDetailScreen(
                            finding = finding,
                            onBack = { navController.popBackStack() }
                        )
                    }
                }
            }
        }
    }
}
