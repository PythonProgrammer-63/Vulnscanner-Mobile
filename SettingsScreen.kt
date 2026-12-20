package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.model.ScanSettings
import com.example.ui.theme.SeverityHigh
import com.example.ui.theme.SlateBorder
import kotlin.math.roundToInt

@Composable
fun SettingsScreen(
    settings: ScanSettings,
    onUpdateSettings: ((ScanSettings) -> ScanSettings) -> Unit,
    modifier: Modifier = Modifier
) {
    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .widthIn(max = 720.dp),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Text(
                text = "Scanner Settings & Safety",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Control concurrency, socket timeouts, rate limits, and authorized scope boundaries.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        // Engine Rate & Concurrency Controls
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, SlateBorder)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("TCP Engine Performance", style = MaterialTheme.typography.titleMedium)
                    }

                    Column {
                        Text(
                            text = "Max Concurrent Sockets: ${settings.concurrencyLimit}",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Slider(
                            value = settings.concurrencyLimit.toFloat(),
                            onValueChange = { value ->
                                onUpdateSettings { it.copy(concurrencyLimit = value.roundToInt()) }
                            },
                            valueRange = 4f..48f,
                            steps = 10,
                            modifier = Modifier.testTag("concurrency_slider")
                        )
                    }

                    Column {
                        Text(
                            text = "Connect Timeout: ${settings.socketTimeoutMs} ms",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Slider(
                            value = settings.socketTimeoutMs.toFloat(),
                            onValueChange = { value ->
                                onUpdateSettings { it.copy(socketTimeoutMs = (value / 100f).roundToInt() * 100) }
                            },
                            valueRange = 500f..5000f,
                            steps = 8,
                            modifier = Modifier.testTag("timeout_slider")
                        )
                    }

                    Column {
                        Text(
                            text = "Rate-Limit Delay Between Probes: ${settings.rateLimitDelayMs} ms",
                            style = MaterialTheme.typography.titleSmall
                        )
                        Slider(
                            value = settings.rateLimitDelayMs.toFloat(),
                            onValueChange = { value ->
                                onUpdateSettings { it.copy(rateLimitDelayMs = (value / 5f).roundToInt() * 5L) }
                            },
                            valueRange = 0f..200f,
                            steps = 19,
                            modifier = Modifier.testTag("ratelimit_slider")
                        )
                    }
                }
            }
        }

        // Scope & SSRF Safety Controls
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, SlateBorder)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.AdminPanelSettings, contentDescription = null, tint = SeverityHigh)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Scope & SSRF Protection", style = MaterialTheme.typography.titleMedium)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Allow Authorized LAN / Private IPs",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "Allows scanning 10.x, 172.16.x, and 192.168.x lab targets you own. Cloud metadata (169.254.169.254) and loopback remain strictly blocked.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Switch(
                            checked = settings.allowPrivateNetworkTargets,
                            onCheckedChange = { enabled ->
                                onUpdateSettings { it.copy(allowPrivateNetworkTargets = enabled) }
                            },
                            modifier = Modifier.testTag("allow_private_targets_switch")
                        )
                    }

                    OutlinedTextField(
                        value = settings.backendApiUrl,
                        onValueChange = { url ->
                            onUpdateSettings { it.copy(backendApiUrl = url) }
                        },
                        singleLine = true,
                        label = { Text("Optional Remote FastAPI Backend URL") },
                        placeholder = { Text("https://scanner-api.yourdomain.internal") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("backend_url_input")
                    )
                }
            }
        }

        // About & Compliance Policy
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
                        Icon(Icons.Outlined.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("About VulnScan Mobile", style = MaterialTheme.typography.titleMedium)
                    }
                    Text(
                        text = "VulnScan Mobile performs authorized, non-destructive network port discovery, banner analysis, X.509/TLS inspection, and passive HTTP security header & OWASP Top 10 checks.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "Authorized Use Policy: Never scan networks, websites, or endpoints without explicit owner permission. No credential brute-forcing or destructive exploitation is performed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
