package com.example.scanner

import android.content.Context
import com.example.data.ScanRepository
import com.example.model.LiveScanProgress
import com.example.model.PortScanResult
import com.example.model.ScanConfig
import com.example.model.ScanReport
import com.example.model.ScanStatus
import com.example.model.VulnerabilityFinding
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * Coordinates end-to-end authorized scan execution, live progress streaming,
 * Foreground Service updates, cancellation, and persistence to Room.
 */
object ScanCoordinator {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tcpScanner = TcpScanner()
    private val tlsInspector = TlsInspector()
    private val httpAnalyzer = HttpSecurityAnalyzer()

    private val _progress = MutableStateFlow(LiveScanProgress())
    val progress: StateFlow<LiveScanProgress> = _progress.asStateFlow()

    private var activeJob: Job? = null
    private var activeContext: Context? = null

    fun startScan(
        context: Context,
        config: ScanConfig,
        allowPrivateNetworks: Boolean,
        repository: ScanRepository
    ) {
        if (activeJob?.isActive == true) return
        val appContext = context.applicationContext
        activeContext = appContext

        val scanId = UUID.randomUUID().toString()
        val startedAt = System.currentTimeMillis()

        _progress.value = LiveScanProgress(
            scanId = scanId,
            status = ScanStatus.VALIDATING,
            targetDisplay = config.rawTarget,
            currentPhase = "Validating target & authorization scope...",
            progressFraction = 0.03f,
            totalPorts = config.customPorts.size,
            logLines = listOf(logLine("Authorized assessment initialized for ${config.rawTarget}"))
        )

        ScanForegroundService.start(appContext, config.rawTarget)

        activeJob = scope.launch {
            try {
                if (!config.authorizationConfirmed) {
                    failScan(appContext, "Explicit target ownership/authorization confirmation is required.")
                    return@launch
                }

                val validation = TargetValidator.validateAndNormalize(
                    rawInput = config.rawTarget,
                    allowPrivateNetworks = allowPrivateNetworks
                )

                if (validation is TargetValidationResult.Invalid) {
                    failScan(appContext, validation.reason)
                    return@launch
                }

                val validTarget = validation as TargetValidationResult.Valid
                val portsToScan = buildList {
                    addAll(config.customPorts)
                    validTarget.explicitPort?.let { add(it) }
                }.distinct().sorted()

                appendLog("Resolved ${validTarget.normalizedHost} -> ${validTarget.resolvedIp}")
                appendLog("Starting Module 1: TCP port discovery (${portsToScan.size} ports, concurrency=${config.concurrency})")

                _progress.update {
                    it.copy(
                        status = ScanStatus.RUNNING,
                        currentPhase = "Network Discovery (TCP Port Scan & Banner Grabbing)",
                        totalPorts = portsToScan.size,
                        progressFraction = 0.08f
                    )
                }

                val discoveredPorts = mutableListOf<PortScanResult>()
                tcpScanner.scanPortsFlow(
                    host = validTarget.resolvedIp,
                    ports = portsToScan,
                    config = TcpScanConfig(
                        concurrency = config.concurrency,
                        connectTimeoutMs = config.connectTimeoutMs,
                        readTimeoutMs = config.readTimeoutMs,
                        rateLimitDelayMs = config.rateLimitDelayMs
                    )
                ).collect { event ->
                    when (event) {
                        is TcpScanEvent.PortDiscovered -> {
                            discoveredPorts.add(event.result)
                            val productStr = listOfNotNull(
                                event.result.detectedProduct,
                                event.result.detectedVersion
                            ).joinToString(" ").ifBlank { event.result.serviceName }
                            appendLog("OPEN TCP/${event.result.port} ($productStr) - ${event.result.latencyMs} ms")
                            _progress.update {
                                it.copy(discoveredOpenPorts = discoveredPorts.sortedBy { p -> p.port })
                            }
                        }

                        is TcpScanEvent.Progress -> {
                            val tcpProgress = 0.08f + (event.scannedCount.toFloat() / event.totalCount.coerceAtLeast(1)) * 0.52f
                            _progress.update {
                                it.copy(
                                    portsScanned = event.scannedCount,
                                    progressFraction = tcpProgress
                                )
                            }
                            if (event.scannedCount % 5 == 0 || event.scannedCount == event.totalCount) {
                                ScanForegroundService.update(
                                    appContext,
                                    validTarget.normalizedHost,
                                    "Scanning ports ${event.scannedCount}/${event.totalCount}...",
                                    (tcpProgress * 100).toInt()
                                )
                            }
                        }

                        is TcpScanEvent.Completed -> Unit
                    }
                }

                val findings = mutableListOf<VulnerabilityFinding>()
                val networkFindings = VulnerabilityClassifier.classifyNetworkFindings(
                    host = validTarget.normalizedHost,
                    openPorts = discoveredPorts
                )
                findings.addAll(networkFindings)
                updateFindings(findings)

                // Module 2: TLS/SSL Inspection
                var tlsSummary: com.example.model.TlsAssessmentSummary? = null
                val tlsPort = when {
                    validTarget.explicitPort != null && validTarget.preferredScheme == "https" -> validTarget.explicitPort
                    discoveredPorts.any { it.port == 443 } -> 443
                    discoveredPorts.any { it.port == 8443 } -> 8443
                    config.profile.runTlsCheck -> 443
                    else -> null
                }

                if (config.profile.runTlsCheck && tlsPort != null) {
                    _progress.update {
                        it.copy(
                            currentPhase = "Module 2: SSL/TLS Certificate & Cipher Assessment",
                            progressFraction = 0.68f
                        )
                    }
                    ScanForegroundService.update(
                        appContext,
                        validTarget.normalizedHost,
                        "Assessing TLS/SSL on port $tlsPort...",
                        68
                    )
                    appendLog("Starting Module 2: TLS/SSL inspection on ${validTarget.normalizedHost}:$tlsPort")
                    tlsSummary = tlsInspector.inspect(
                        host = validTarget.normalizedHost,
                        port = tlsPort,
                        connectTimeoutMs = (config.connectTimeoutMs * 2).coerceAtLeast(3000)
                    )
                    if (tlsSummary.isTlsAvailable) {
                        appendLog("TLS negotiated ${tlsSummary.negotiatedProtocol} (${tlsSummary.cipherSuite})")
                    } else {
                        appendLog("TLS unavailable on port $tlsPort: ${tlsSummary.errorMessage}")
                    }
                    findings.addAll(VulnerabilityClassifier.classifyTlsFindings(tlsSummary))
                    updateFindings(findings)
                }

                // Module 3: HTTP Security Headers & Passive OWASP Checks
                var httpSummary: com.example.model.HttpHeaderSummary? = null
                val shouldRunHttp = config.profile.runHttpChecks && (
                    validTarget.rawInput.startsWith("http", ignoreCase = true) ||
                        discoveredPorts.any { it.port in setOf(80, 443, 3000, 5000, 8000, 8080, 8443) }
                    )

                if (shouldRunHttp) {
                    _progress.update {
                        it.copy(
                            currentPhase = "Module 3: HTTP Security Headers & Passive OWASP Checks",
                            progressFraction = 0.84f
                        )
                    }
                    ScanForegroundService.update(
                        appContext,
                        validTarget.normalizedHost,
                        "Analyzing HTTP security headers...",
                        84
                    )
                    appendLog("Starting Module 3: Passive HTTP & OWASP Top 10 header checks")
                    val httpResult = httpAnalyzer.analyze(
                        host = validTarget.normalizedHost,
                        preferredScheme = validTarget.preferredScheme,
                        explicitPort = validTarget.explicitPort,
                        allowPrivateNetworks = allowPrivateNetworks,
                        timeoutMs = (config.connectTimeoutMs * 2).coerceAtLeast(3500)
                    )
                    httpSummary = httpResult.summary
                    if (httpSummary.statusCode != null) {
                        appendLog("HTTP probe returned ${httpSummary.statusCode} at ${httpSummary.finalUrl}")
                    } else {
                        appendLog("HTTP probe note: ${httpSummary.errorMessage ?: "No web service responded"}")
                    }
                    findings.addAll(VulnerabilityClassifier.classifyHttpFindings(httpResult))
                    updateFindings(findings)
                }

                // Finalize & classify
                _progress.update {
                    it.copy(
                        currentPhase = "Generating CVSS Risk Report & Saving to History...",
                        progressFraction = 0.96f
                    )
                }

                val sortedFindings = findings.sortedWith(
                    compareByDescending<VulnerabilityFinding> { it.severity.weight }
                        .thenByDescending { it.cvssScore }
                )
                val score = VulnerabilityClassifier.calculateSecurityScore(sortedFindings)
                val completedAt = System.currentTimeMillis()

                val report = ScanReport(
                    id = scanId,
                    targetDisplay = validTarget.rawInput,
                    normalizedHost = validTarget.normalizedHost,
                    resolvedIp = validTarget.resolvedIp,
                    profile = config.profile,
                    status = ScanStatus.COMPLETED,
                    startedAtMillis = startedAt,
                    completedAtMillis = completedAt,
                    securityScore = score,
                    openPorts = discoveredPorts.sortedBy { it.port },
                    findings = sortedFindings,
                    tlsSummary = tlsSummary,
                    httpSummary = httpSummary,
                    totalPortsScanned = portsToScan.size,
                    auditNote = "Authorized non-destructive assessment confirmed by operator."
                )

                repository.saveReport(report)
                appendLog("Assessment completed. Security Score: $score/100 (${sortedFindings.size} findings)")

                _progress.update {
                    it.copy(
                        status = ScanStatus.COMPLETED,
                        currentPhase = "Scan Complete",
                        progressFraction = 1f,
                        liveFindings = sortedFindings,
                        completedReportId = scanId
                    )
                }
            } catch (_: CancellationException) {
                appendLog("Scan cancelled by user.")
                _progress.update {
                    it.copy(
                        status = ScanStatus.CANCELLED,
                        currentPhase = "Scan Cancelled"
                    )
                }
            } catch (e: Exception) {
                failScan(appContext, e.message ?: "Unexpected scan engine error")
            } finally {
                ScanForegroundService.stop(appContext)
            }
        }
    }

    fun cancelActiveScan() {
        activeJob?.cancel()
        activeJob = null
        activeContext?.let { ScanForegroundService.stop(it) }
    }

    fun resetProgress() {
        if (activeJob?.isActive != true) {
            _progress.value = LiveScanProgress()
        }
    }

    private fun failScan(context: Context, message: String) {
        appendLog("ERROR: $message")
        _progress.update {
            it.copy(
                status = ScanStatus.FAILED,
                currentPhase = "Failed",
                errorMessage = message
            )
        }
        ScanForegroundService.stop(context)
    }

    private fun updateFindings(findings: List<VulnerabilityFinding>) {
        _progress.update {
            it.copy(
                liveFindings = findings.sortedWith(
                    compareByDescending<VulnerabilityFinding> { f -> f.severity.weight }
                        .thenByDescending { f -> f.cvssScore }
                )
            )
        }
    }

    private fun appendLog(message: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        _progress.update { state ->
            state.copy(logLines = (state.logLines + "[$ts] $message").takeLast(80))
        }
    }

    private fun logLine(message: String): String {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        return "[$ts] $message"
    }
}
