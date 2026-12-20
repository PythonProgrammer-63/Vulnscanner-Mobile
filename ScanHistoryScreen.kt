package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CompareArrows
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.model.ScanReport
import com.example.ui.components.EmptyStateView
import com.example.ui.components.SeverityDistributionBar
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SlateBorder
import com.example.ui.theme.securityScoreColor

@Composable
fun ScanHistoryScreen(
    reports: List<ScanReport>,
    onOpenReport: (String) -> Unit,
    onDeleteScan: (String) -> Unit,
    onClearAll: () -> Unit,
    modifier: Modifier = Modifier
) {
    var searchQuery by remember { mutableStateOf("") }
    var compareMode by remember { mutableStateOf(false) }
    var selectedForCompare by remember { mutableStateOf<List<String>>(emptyList()) }
    var showCompareDialog by remember { mutableStateOf(false) }
    var showClearDialog by remember { mutableStateOf(false) }

    val filteredReports = remember(reports, searchQuery) {
        if (searchQuery.isBlank()) reports
        else reports.filter {
            it.normalizedHost.contains(searchQuery, ignoreCase = true) ||
                it.resolvedIp.contains(searchQuery, ignoreCase = true) ||
                it.targetDisplay.contains(searchQuery, ignoreCase = true)
        }
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .widthIn(max = 720.dp),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Scan History",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (reports.size >= 2) {
                        FilterChip(
                            selected = compareMode,
                            onClick = {
                                compareMode = !compareMode
                                selectedForCompare = emptyList()
                            },
                            label = { Text(if (compareMode) "Cancel Compare" else "Compare") },
                            leadingIcon = {
                                Icon(imageVector = Icons.Outlined.CompareArrows, contentDescription = null)
                            },
                            modifier = Modifier.testTag("history_compare_toggle")
                        )
                    }
                    if (reports.isNotEmpty()) {
                        IconButton(
                            onClick = { showClearDialog = true },
                            modifier = Modifier.testTag("history_clear_all_button")
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.DeleteOutline,
                                contentDescription = "Clear all scan history",
                                tint = SeverityCritical
                            )
                        }
                    }
                }
            }
        }

        if (reports.isNotEmpty()) {
            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    singleLine = true,
                    placeholder = { Text("Search host, URL, or IP...") },
                    leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("history_search_input")
                )
            }
        }

        if (compareMode) {
            item {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Select 2 scans to compare (${selectedForCompare.size}/2)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (selectedForCompare.size == 2) {
                            TextButton(
                                onClick = { showCompareDialog = true },
                                modifier = Modifier.testTag("run_compare_button")
                            ) {
                                Text("Compare Now")
                            }
                        }
                    }
                }
            }
        }

        if (filteredReports.isEmpty()) {
            item {
                EmptyStateView(
                    title = if (reports.isEmpty()) "No Saved Scans" else "No Matching Scans",
                    subtitle = if (reports.isEmpty()) {
                        "Completed vulnerability assessments are stored locally in SQLite for review, comparison, and report export."
                    } else {
                        "Try adjusting your host or IP search query."
                    },
                    icon = Icons.Outlined.History
                )
            }
        } else {
            items(filteredReports, key = { it.id }) { report ->
                val isSelected = report.id in selectedForCompare
                val scoreColor = securityScoreColor(report.securityScore)
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("history_item_${report.id}")
                        .clickable {
                            if (compareMode) {
                                selectedForCompare = when {
                                    isSelected -> selectedForCompare - report.id
                                    selectedForCompare.size < 2 -> selectedForCompare + report.id
                                    else -> listOf(selectedForCompare[1], report.id)
                                }
                            } else {
                                onOpenReport(report.id)
                            }
                        },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(
                        1.dp,
                        if (isSelected) MaterialTheme.colorScheme.primary else SlateBorder
                    )
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        if (compareMode) {
                            Checkbox(
                                checked = isSelected,
                                onCheckedChange = { checked ->
                                    selectedForCompare = if (checked) {
                                        if (selectedForCompare.size < 2) selectedForCompare + report.id
                                        else listOf(selectedForCompare[1], report.id)
                                    } else {
                                        selectedForCompare - report.id
                                    }
                                }
                            )
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = report.normalizedHost,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Surface(
                                    color = scoreColor.copy(alpha = 0.14f),
                                    shape = RoundedCornerShape(6.dp)
                                ) {
                                    Text(
                                        text = "${report.securityScore}/100",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = scoreColor,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                    )
                                }
                            }
                            Text(
                                text = "${report.resolvedIp} • ${report.profile.label}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            SeverityDistributionBar(
                                critical = report.criticalCount,
                                high = report.highCount,
                                medium = report.mediumCount,
                                low = report.lowCount,
                                info = report.infoCount
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "${formatTimestamp(report.completedAtMillis)} • ${report.findings.size} findings",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (!compareMode) {
                            Spacer(modifier = Modifier.width(4.dp))
                            IconButton(
                                onClick = { onDeleteScan(report.id) },
                                modifier = Modifier.testTag("delete_scan_${report.id}")
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.DeleteOutline,
                                    contentDescription = "Delete scan",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showClearDialog) {
        AlertDialog(
            onDismissRequest = { showClearDialog = false },
            title = { Text("Clear All Scan History?") },
            text = { Text("This permanently deletes all locally stored assessment reports and findings.") },
            confirmButton = {
                TextButton(onClick = {
                    showClearDialog = false
                    onClearAll()
                }) {
                    Text("Delete All", color = SeverityCritical)
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showCompareDialog && selectedForCompare.size == 2) {
        val baseline = reports.find { it.id == selectedForCompare[1] }
        val latest = reports.find { it.id == selectedForCompare[0] }
        if (baseline != null && latest != null) {
            val older = if (baseline.completedAtMillis <= latest.completedAtMillis) baseline else latest
            val newer = if (older.id == baseline.id) latest else baseline
            val olderTitles = older.findings.map { it.title }.toSet()
            val newerTitles = newer.findings.map { it.title }.toSet()
            val newlyIntroduced = newerTitles - olderTitles
            val resolved = olderTitles - newerTitles
            val scoreDelta = newer.securityScore - older.securityScore

            AlertDialog(
                onDismissRequest = { showCompareDialog = false },
                title = { Text("Scan Comparison") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "Baseline: ${older.normalizedHost} (${older.securityScore}/100)\nLatest: ${newer.normalizedHost} (${newer.securityScore}/100)",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            text = "Security Score Delta: ${if (scoreDelta >= 0) "+$scoreDelta" else "$scoreDelta"}",
                            style = MaterialTheme.typography.titleSmall,
                            color = if (scoreDelta >= 0) CyberEmerald else SeverityCritical
                        )
                        Text(
                            text = "Resolved Findings (${resolved.size}):\n" +
                                if (resolved.isEmpty()) "None" else resolved.take(5).joinToString("\n• ", prefix = "• "),
                            style = MaterialTheme.typography.bodySmall,
                            color = CyberEmerald
                        )
                        Text(
                            text = "New Findings (${newlyIntroduced.size}):\n" +
                                if (newlyIntroduced.isEmpty()) "None" else newlyIntroduced.take(5).joinToString("\n• ", prefix = "• "),
                            style = MaterialTheme.typography.bodySmall,
                            color = SeverityCritical
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = { showCompareDialog = false }) {
                        Text("Close")
                    }
                }
            )
        }
    }
}
