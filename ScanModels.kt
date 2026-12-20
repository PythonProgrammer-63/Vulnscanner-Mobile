package com.example.model

import java.util.UUID

enum class Severity(
    val label: String,
    val weight: Int,
    val scorePenalty: Int
) {
    CRITICAL("Critical", 5, 25),
    HIGH("High", 4, 15),
    MEDIUM("Medium", 3, 8),
    LOW("Low", 2, 3),
    INFORMATIONAL("Informational", 1, 0)
}

enum class ConfidenceLevel(val label: String) {
    CONFIRMED("Confirmed"),
    POTENTIAL("Potential")
}

enum class ScanProfile(
    val label: String,
    val description: String,
    val defaultPorts: List<Int>,
    val runTlsCheck: Boolean,
    val runHttpChecks: Boolean,
    val runPassiveOwaspChecks: Boolean
) {
    QUICK(
        label = "Quick Discovery",
        description = "Top 12 critical web & remote admin ports, TLS check & security headers",
        defaultPorts = listOf(21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 8080, 8443),
        runTlsCheck = true,
        runHttpChecks = true,
        runPassiveOwaspChecks = false
    ),
    STANDARD(
        label = "Standard Assessment",
        description = "Top 30 common service ports, banner grabbing, TLS & passive OWASP checks",
        defaultPorts = listOf(
            20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900,
            6379, 8000, 8080, 8443, 27017
        ),
        runTlsCheck = true,
        runHttpChecks = true,
        runPassiveOwaspChecks = true
    ),
    DEEP(
        label = "Deep Audit",
        description = "50+ infrastructure, database, cache & dev ports with full passive analysis",
        defaultPorts = listOf(
            20, 21, 22, 23, 25, 53, 69, 80, 88, 110, 111, 123, 135, 137, 139,
            143, 161, 389, 443, 445, 465, 514, 587, 636, 873, 993, 995, 1080,
            1433, 1521, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4443, 5000,
            5432, 5601, 5900, 5984, 6379, 7001, 8000, 8080, 8081, 8443, 8888,
            9000, 9090, 9200, 11211, 27017
        ),
        runTlsCheck = true,
        runHttpChecks = true,
        runPassiveOwaspChecks = true
    )
}

enum class ScanStatus(val label: String) {
    IDLE("Idle"),
    VALIDATING("Validating Target"),
    RUNNING("Scanning"),
    COMPLETED("Completed"),
    CANCELLED("Cancelled"),
    FAILED("Failed")
}

data class PortScanResult(
    val port: Int,
    val isOpen: Boolean,
    val serviceName: String,
    val detectedProduct: String? = null,
    val detectedVersion: String? = null,
    val banner: String = "",
    val latencyMs: Long = 0L,
    val isTlsLikely: Boolean = false
)

data class VulnerabilityFinding(
    val id: String = UUID.randomUUID().toString(),
    val title: String,
    val severity: Severity,
    val confidence: ConfidenceLevel,
    val cvssScore: Double,
    val cvssVector: String,
    val affectedEndpoint: String,
    val cweId: String?,
    val owaspCategory: String?,
    val detectionMethod: String,
    val evidence: String,
    val technicalExplanation: String,
    val attackScenario: String = "",
    val potentialImpact: String,
    val remediation: String,
    val referenceUrls: List<String> = emptyList()
)

data class TlsAssessmentSummary(
    val testedHost: String,
    val port: Int,
    val isTlsAvailable: Boolean,
    val negotiatedProtocol: String? = null,
    val cipherSuite: String? = null,
    val certificateSubject: String? = null,
    val certificateIssuer: String? = null,
    val validFromMillis: Long? = null,
    val validUntilMillis: Long? = null,
    val daysUntilExpiry: Long? = null,
    val hostnameMatches: Boolean = true,
    val chainTrusted: Boolean = true,
    val supportsDeprecatedProtocols: List<String> = emptyList(),
    val errorMessage: String? = null
)

data class HttpHeaderSummary(
    val probedUrl: String,
    val statusCode: Int? = null,
    val redirectsToHttps: Boolean = false,
    val finalUrl: String? = null,
    val serverHeader: String? = null,
    val poweredByHeader: String? = null,
    val presentSecurityHeaders: List<String> = emptyList(),
    val missingSecurityHeaders: List<String> = emptyList(),
    val cookieIssues: List<String> = emptyList(),
    val errorMessage: String? = null
)

data class ScanConfig(
    val rawTarget: String,
    val normalizedHost: String,
    val targetUrl: String?,
    val resolvedIp: String?,
    val profile: ScanProfile,
    val customPorts: List<Int> = profile.defaultPorts,
    val concurrency: Int = 24,
    val connectTimeoutMs: Int = 1500,
    val readTimeoutMs: Int = 1800,
    val rateLimitDelayMs: Long = 10L,
    val authorizationConfirmed: Boolean = false
)

data class ScanReport(
    val id: String = UUID.randomUUID().toString(),
    val targetDisplay: String,
    val normalizedHost: String,
    val resolvedIp: String,
    val profile: ScanProfile,
    val status: ScanStatus,
    val startedAtMillis: Long,
    val completedAtMillis: Long,
    val securityScore: Int,
    val openPorts: List<PortScanResult>,
    val findings: List<VulnerabilityFinding>,
    val tlsSummary: TlsAssessmentSummary?,
    val httpSummary: HttpHeaderSummary?,
    val totalPortsScanned: Int,
    val auditNote: String = ""
) {
    val criticalCount: Int get() = findings.count { it.severity == Severity.CRITICAL }
    val highCount: Int get() = findings.count { it.severity == Severity.HIGH }
    val mediumCount: Int get() = findings.count { it.severity == Severity.MEDIUM }
    val lowCount: Int get() = findings.count { it.severity == Severity.LOW }
    val infoCount: Int get() = findings.count { it.severity == Severity.INFORMATIONAL }
}

data class LiveScanProgress(
    val scanId: String = "",
    val status: ScanStatus = ScanStatus.IDLE,
    val targetDisplay: String = "",
    val currentPhase: String = "Ready",
    val progressFraction: Float = 0f,
    val portsScanned: Int = 0,
    val totalPorts: Int = 0,
    val discoveredOpenPorts: List<PortScanResult> = emptyList(),
    val liveFindings: List<VulnerabilityFinding> = emptyList(),
    val logLines: List<String> = emptyList(),
    val errorMessage: String? = null,
    val completedReportId: String? = null
)

data class ScanSettings(
    val concurrencyLimit: Int = 24,
    val socketTimeoutMs: Int = 1500,
    val rateLimitDelayMs: Long = 10L,
    val allowPrivateNetworkTargets: Boolean = false,
    val defaultProfile: ScanProfile = ScanProfile.STANDARD,
    val backendApiUrl: String = ""
)
