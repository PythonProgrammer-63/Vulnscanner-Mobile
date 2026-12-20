package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Http
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PictureAsPdf
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.ExportFormat
import com.example.model.ScanReport
import com.example.model.Severity
import com.example.ui.components.EmptyStateView
import com.example.ui.components.FindingSummaryCard
import com.example.ui.components.SecurityScoreGauge
import com.example.ui.components.SeverityDistributionBar
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.color

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanDetailScreen(
    report: ScanReport?,
    onBack: () -> Unit,
    onOpenFinding: (String) -> Unit,
    onExport: (ScanReport, ExportFormat) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedTab by remember { mutableIntStateOf(0) }
    var selectedSeverityFilter by remember { mutableStateOf<Severity?>(null) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = report?.normalizedHost ?: "Assessment Report",
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1
                        )
                        if (report != null) {
                            Text(
                                text = "${report.resolvedIp} • ${report.profile.label}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.testTag("scan_detail_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        }
    ) { innerPadding ->
        if (report == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(16.dp)
            ) {
                EmptyStateView(
                    title = "Report Not Found",
                    subtitle = "This assessment record may have been deleted."
                )
            }
            return@Scaffold
        }

        val filteredFindings = remember(report.findings, selectedSeverityFilter) {
            if (selectedSeverityFilter == null) report.findings
            else report.findings.filter { it.severity == selectedSeverityFilter }
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Summary Card
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, SlateBorder)
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Security Posture Score",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = formatTimestamp(report.completedAtMillis),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "Ports scanned: ${report.totalPortsScanned} • Open: ${report.openPorts.size} • Findings: ${report.findings.size}",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(modifier = Modifier.height(10.dp))
                                SeverityDistributionBar(
                                    critical = report.criticalCount,
                                    high = report.highCount,
                                    medium = report.mediumCount,
                                    low = report.lowCount,
                                    info = report.infoCount
                                )
                            }
                            Spacer(modifier = Modifier.width(14.dp))
                            SecurityScoreGauge(score = report.securityScore, size = 96.dp)
                        }

                        Spacer(modifier = Modifier.height(14.dp))

                        // Export Actions (PDF / JSON / CSV)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { onExport(report, ExportFormat.PDF) },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("export_pdf_button"),
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f))
                            ) {
                                Icon(Icons.Outlined.PictureAsPdf, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("PDF")
                            }
                            OutlinedButton(
                                onClick = { onExport(report, ExportFormat.JSON) },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("export_json_button"),
                                border = BorderStroke(1.dp, SlateBorder),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface)
                            ) {
                                Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("JSON")
                            }
                            OutlinedButton(
                                onClick = { onExport(report, ExportFormat.CSV) },
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("export_csv_button"),
                                border = BorderStroke(1.dp, SlateBorder),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.onSurface)
                            ) {
                                Icon(Icons.Outlined.Description, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("CSV")
                            }
                        }
                    }
                }
            }

            // Section Tabs
            item {
                TabRow(
                    selectedTabIndex = selectedTab,
                    containerColor = MaterialTheme.colorScheme.surface,
                    contentColor = MaterialTheme.colorScheme.primary
                ) {
                    Tab(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        text = { Text("Findings (${report.findings.size})") },
                        modifier = Modifier.testTag("tab_findings")
                    )
                    Tab(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        text = { Text("Ports (${report.openPorts.size})") },
                        modifier = Modifier.testTag("tab_ports")
                    )
                    Tab(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        text = { Text("TLS & HTTP") },
                        modifier = Modifier.testTag("tab_tls_http")
                    )
                }
            }

            when (selectedTab) {
                0 -> {
                    // Severity filter chips
                    item {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(
                                selected = selectedSeverityFilter == null,
                                onClick = { selectedSeverityFilter = null },
                                label = { Text("All (${report.findings.size})") },
                                modifier = Modifier.testTag("filter_all")
                            )
                            Severity.entries.forEach { sev ->
                                val count = report.findings.count { it.severity == sev }
                                val sevColor = sev.color()
                                FilterChip(
                                    selected = selectedSeverityFilter == sev,
                                    onClick = {
                                        selectedSeverityFilter = if (selectedSeverityFilter == sev) null else sev
                                    },
                                    label = { Text("${sev.label} ($count)") },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = sevColor.copy(alpha = 0.2f),
                                        selectedLabelColor = sevColor
                                    ),
                                    modifier = Modifier.testTag("filter_${sev.name}")
                                )
                            }
                        }
                    }

                    if (filteredFindings.isEmpty()) {
                        item {
                            EmptyStateView(
                                title = "No Findings Match Filter",
                                subtitle = "Select 'All' or another severity category to view findings."
                            )
                        }
                    } else {
                        items(filteredFindings, key = { it.id }) { finding ->
                            FindingSummaryCard(
                                finding = finding,
                                onClick = { onOpenFinding(finding.id) }
                            )
                        }
                    }
                }

                1 -> {
                    if (report.openPorts.isEmpty()) {
                        item {
                            EmptyStateView(
                                title = "No Open TCP Ports Discovered",
                                subtitle = "None of the ${report.totalPortsScanned} scanned TCP ports accepted a connection."
                            )
                        }
                    } else {
                        items(report.openPorts, key = { it.port }) { port ->
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                                border = BorderStroke(1.dp, SlateBorder)
                            ) {
                                Column(modifier = Modifier.padding(14.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            text = "TCP/${port.port} • ${port.serviceName}",
                                            fontFamily = JetBrainsMonoFontFamily,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                        Text(
                                            text = "${port.latencyMs} ms",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = CyberEmerald
                                        )
                                    }
                                    val productInfo = listOfNotNull(port.detectedProduct, port.detectedVersion).joinToString(" ")
                                    if (productInfo.isNotBlank()) {
                                        Spacer(modifier = Modifier.height(4.dp))
                                        Text(
                                            text = "Fingerprinted: $productInfo",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                    if (port.banner.isNotBlank()) {
                                        Spacer(modifier = Modifier.height(8.dp))
                                        Surface(
                                            color = MaterialTheme.colorScheme.background,
                                            shape = RoundedCornerShape(8.dp),
                                            border = BorderStroke(1.dp, SlateBorder),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                text = port.banner,
                                                fontFamily = JetBrainsMonoFontFamily,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                modifier = Modifier.padding(10.dp)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                2 -> {
                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                            border = BorderStroke(1.dp, SlateBorder)
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Outlined.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = "SSL/TLS Assessment Summary",
                                        style = MaterialTheme.typography.titleMedium
                                    )
                                }
                                val tls = report.tlsSummary
                                if (tls == null) {
                                    Text("TLS module was not executed for this scan.", style = MaterialTheme.typography.bodySmall)
                                } else if (!tls.isTlsAvailable) {
                                    Text(
                                        text = "TLS unavailable on port ${tls.port}: ${tls.errorMessage}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = SeverityCritical
                                    )
                                } else {
                                    InfoLine("Negotiated Protocol", tls.negotiatedProtocol ?: "Unknown")
                                    InfoLine("Cipher Suite", tls.cipherSuite ?: "Unknown")
                                    InfoLine("Hostname Verified", if (tls.hostnameMatches) "Yes" else "Mismatch")
                                    InfoLine("Certificate Chain Trusted", if (tls.chainTrusted) "Yes" else "Untrusted / Self-signed")
                                    InfoLine("Days Until Expiry", tls.daysUntilExpiry?.toString() ?: "Unknown")
                                    InfoLine("Certificate Subject", tls.certificateSubject ?: "Unknown")
                                    InfoLine("Issuer", tls.certificateIssuer ?: "Unknown")
                                }
                            }
                        }
                    }

                    item {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                            border = BorderStroke(1.dp, SlateBorder)
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Outlined.Http, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(
                                        text = "HTTP Security Headers Summary",
                                        style = MaterialTheme.typography.titleMedium
                                    )
                                }
                                val http = report.httpSummary
                                if (http == null || http.statusCode == null) {
                                    Text(
                                        text = http?.errorMessage ?: "No HTTP/HTTPS web service responded.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                } else {
                                    InfoLine("Final URL", http.finalUrl ?: http.probedUrl)
                                    InfoLine("HTTP Status", http.statusCode.toString())
                                    InfoLine("HTTP -> HTTPS Redirect", if (http.redirectsToHttps) "Enforced" else "Not Detected")
                                    http.serverHeader?.let { InfoLine("Server Header", it) }
                                    http.poweredByHeader?.let { InfoLine("X-Powered-By", it) }
                                    InfoLine(
                                        "Present Headers",
                                        http.presentSecurityHeaders.ifEmpty { listOf("None") }.joinToString(", ")
                                    )
                                    InfoLine(
                                        "Missing Headers",
                                        http.missingSecurityHeaders.ifEmpty { listOf("None") }.joinToString(", ")
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            fontFamily = JetBrainsMonoFontFamily,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}
