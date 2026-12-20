package com.example.ui.viewmodel

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.VulnScanApplication
import com.example.data.ExportFormat
import com.example.data.ReportGenerator
import com.example.model.LiveScanProgress
import com.example.model.ScanConfig
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScanSettings
import com.example.model.Severity
import com.example.scanner.HostLookupOutcome
import com.example.scanner.HostLookupResult
import com.example.scanner.HostLookupService
import com.example.scanner.ScanCoordinator
import com.example.scanner.TargetValidator
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class DashboardStats(
    val totalScans: Int = 0,
    val totalFindings: Int = 0,
    val criticalCount: Int = 0,
    val highCount: Int = 0,
    val mediumCount: Int = 0,
    val lowCount: Int = 0,
    val infoCount: Int = 0,
    val averageSecurityScore: Int = 100
)

data class NewScanFormState(
    val targetInput: String = "",
    val selectedProfile: ScanProfile = ScanProfile.STANDARD,
    val useCustomPorts: Boolean = false,
    val customPortsInput: String = "21, 22, 80, 443, 8080, 8443",
    val authorizationConfirmed: Boolean = false,
    val validationError: String? = null
)

data class HostLookupUiState(
    val urlInput: String = "",
    val isLoading: Boolean = false,
    val result: HostLookupResult? = null,
    val errorMessage: String? = null
)

sealed class UiEvent {
    data class OpenShareIntent(val intent: Intent) : UiEvent()
    data class ShowMessage(val message: String) : UiEvent()
    data class NavigateToReport(val reportId: String) : UiEvent()
}

class VulnScanViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as VulnScanApplication
    private val scanRepository = app.scanRepository
    private val settingsRepository = app.settingsRepository

    val settings: StateFlow<ScanSettings> = settingsRepository.settingsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), ScanSettings())

    val allReports: StateFlow<List<ScanReport>> = scanRepository.observeAllReports()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val dashboardStats: StateFlow<DashboardStats> = allReports.combine(
        MutableStateFlow(Unit)
    ) { reports, _ ->
        if (reports.isEmpty()) {
            DashboardStats()
        } else {
            DashboardStats(
                totalScans = reports.size,
                totalFindings = reports.sumOf { it.findings.size },
                criticalCount = reports.sumOf { it.criticalCount },
                highCount = reports.sumOf { it.highCount },
                mediumCount = reports.sumOf { it.mediumCount },
                lowCount = reports.sumOf { it.lowCount },
                infoCount = reports.sumOf { it.infoCount },
                averageSecurityScore = reports.map { it.securityScore }.average().toInt()
            )
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), DashboardStats())

    val liveScanProgress: StateFlow<LiveScanProgress> = ScanCoordinator.progress

    private val hostLookupService = HostLookupService()

    private val _newScanForm = MutableStateFlow(NewScanFormState())
    val newScanForm: StateFlow<NewScanFormState> = _newScanForm.asStateFlow()

    private val _hostLookupState = MutableStateFlow(HostLookupUiState())
    val hostLookupState: StateFlow<HostLookupUiState> = _hostLookupState.asStateFlow()

    private val _events = MutableSharedFlow<UiEvent>()
    val events = _events.asSharedFlow()

    private var lastAutoNavigatedScanId: String? = null

    init {
        viewModelScope.launch {
            settings.collect { loaded ->
                _newScanForm.update { form ->
                    if (form.targetInput.isBlank()) {
                        form.copy(selectedProfile = loaded.defaultProfile)
                    } else form
                }
            }
        }
        viewModelScope.launch {
            liveScanProgress.collect { progress ->
                val completedId = progress.completedReportId
                if (completedId != null && completedId != lastAutoNavigatedScanId) {
                    lastAutoNavigatedScanId = completedId
                    _events.emit(UiEvent.NavigateToReport(completedId))
                }
            }
        }
    }

    fun updateTargetInput(value: String) {
        _newScanForm.update { it.copy(targetInput = value, validationError = null) }
    }

    fun selectProfile(profile: ScanProfile) {
        _newScanForm.update { it.copy(selectedProfile = profile, validationError = null) }
    }

    fun toggleUseCustomPorts(enabled: Boolean) {
        _newScanForm.update { it.copy(useCustomPorts = enabled, validationError = null) }
    }

    fun updateCustomPortsInput(value: String) {
        _newScanForm.update { it.copy(customPortsInput = value, validationError = null) }
    }

    fun setAuthorizationConfirmed(confirmed: Boolean) {
        _newScanForm.update { it.copy(authorizationConfirmed = confirmed, validationError = null) }
    }

    fun startAuthorizedScan() {
        val form = _newScanForm.value
        val currentSettings = settings.value

        if (form.targetInput.isBlank()) {
            _newScanForm.update { it.copy(validationError = "Please enter a target website URL or IP address.") }
            return
        }
        if (!form.authorizationConfirmed) {
            _newScanForm.update {
                it.copy(validationError = "Confirm that you own or have written authorization to assess this target.")
            }
            return
        }

        val ports = if (form.useCustomPorts) {
            val parsed = TargetValidator.parseCustomPorts(form.customPortsInput)
            if (parsed == null) {
                _newScanForm.update {
                    it.copy(validationError = "Invalid custom port list. Use comma-separated ports or ranges (max 1024 per range), e.g., 22, 80, 443, 8000-8100.")
                }
                return
            }
            parsed
        } else {
            form.selectedProfile.defaultPorts
        }

        val config = ScanConfig(
            rawTarget = form.targetInput.trim(),
            normalizedHost = form.targetInput.trim(),
            targetUrl = null,
            resolvedIp = null,
            profile = form.selectedProfile,
            customPorts = ports,
            concurrency = currentSettings.concurrencyLimit,
            connectTimeoutMs = currentSettings.socketTimeoutMs,
            readTimeoutMs = (currentSettings.socketTimeoutMs + 300).coerceAtLeast(1500),
            rateLimitDelayMs = currentSettings.rateLimitDelayMs,
            authorizationConfirmed = true
        )

        ScanCoordinator.startScan(
            context = app,
            config = config,
            allowPrivateNetworks = currentSettings.allowPrivateNetworkTargets,
            repository = scanRepository
        )
    }

    fun cancelScan() {
        ScanCoordinator.cancelActiveScan()
    }

    fun resetLiveScanState() {
        ScanCoordinator.resetProgress()
    }

    fun observeReport(reportId: String) = scanRepository.observeReport(reportId)

    fun deleteScan(scanId: String) {
        viewModelScope.launch {
            scanRepository.deleteReport(scanId)
            _events.emit(UiEvent.ShowMessage("Scan record deleted"))
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch {
            scanRepository.clearHistory()
            _events.emit(UiEvent.ShowMessage("All scan history cleared"))
        }
    }

    fun exportReport(report: ScanReport, format: ExportFormat) {
        viewModelScope.launch {
            runCatching {
                val file = ReportGenerator.generateReportFile(app, report, format)
                val shareIntent = ReportGenerator.createShareIntent(app, file, format)
                _events.emit(UiEvent.OpenShareIntent(Intent.createChooser(shareIntent, "Export ${format.label}")))
            }.onFailure { err ->
                _events.emit(UiEvent.ShowMessage("Export failed: ${err.message}"))
            }
        }
    }

    fun updateSettings(update: (ScanSettings) -> ScanSettings) {
        viewModelScope.launch {
            settingsRepository.updateSettings(update)
        }
    }

    fun updateHostLookupUrl(value: String) {
        _hostLookupState.update { it.copy(urlInput = value, errorMessage = null) }
    }

    fun lookupWebsiteHost() {
        val rawUrl = _hostLookupState.value.urlInput.trim()
        if (rawUrl.isBlank()) {
            _hostLookupState.update { it.copy(errorMessage = "Enter a website URL or domain name.") }
            return
        }
        viewModelScope.launch {
            _hostLookupState.update { it.copy(isLoading = true, errorMessage = null) }
            when (val outcome = hostLookupService.lookup(rawUrl, settings.value.allowPrivateNetworkTargets)) {
                is HostLookupOutcome.Success -> {
                    _hostLookupState.update {
                        it.copy(isLoading = false, result = outcome.result, errorMessage = null)
                    }
                }
                is HostLookupOutcome.Failure -> {
                    _hostLookupState.update {
                        it.copy(isLoading = false, errorMessage = outcome.message)
                    }
                }
            }
        }
    }

    fun notifyMessage(message: String) {
        viewModelScope.launch {
            _events.emit(UiEvent.ShowMessage(message))
        }
    }

    fun prefillScanTarget(host: String) {
        _newScanForm.update { it.copy(targetInput = host, validationError = null) }
    }

    fun severityCountLabel(severity: Severity, report: ScanReport): Int = when (severity) {
        Severity.CRITICAL -> report.criticalCount
        Severity.HIGH -> report.highCount
        Severity.MEDIUM -> report.mediumCount
        Severity.LOW -> report.lowCount
        Severity.INFORMATIONAL -> report.infoCount
    }
}
