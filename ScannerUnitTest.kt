package com.example

import com.example.model.PortScanResult
import com.example.model.Severity
import com.example.scanner.TargetValidationResult
import com.example.scanner.TargetValidator
import com.example.scanner.TcpScanConfig
import com.example.scanner.TcpScanner
import com.example.scanner.VulnerabilityClassifier
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ServerSocket
import kotlin.concurrent.thread

class ScannerUnitTest {

    @Test
    fun `tcp scanner detects open local socket and grabs SSH banner`() = runBlocking {
        val server = ServerSocket(0)
        val port = server.localPort
        val serverThread = thread(start = true) {
            runCatching {
                server.accept().use { client ->
                    client.getOutputStream().write("SSH-2.0-OpenSSH_9.3p1 Debian-1\r\n".toByteArray())
                    client.getOutputStream().flush()
                    Thread.sleep(150)
                }
            }
        }

        try {
            val scanner = TcpScanner()
            val results = scanner.scanPorts(
                host = "127.0.0.1",
                ports = listOf(port),
                config = TcpScanConfig(concurrency = 4, connectTimeoutMs = 1500, readTimeoutMs = 1500, rateLimitDelayMs = 0L)
            )
            assertEquals(1, results.size)
            val open = results.first()
            assertTrue(open.isOpen)
            assertEquals("SSH", open.serviceName)
            assertEquals("OpenSSH", open.detectedProduct)
            assertEquals("9.3p1", open.detectedVersion)
        } finally {
            server.close()
            serverThread.join(1000)
        }
    }

    @Test
    fun `tcp scanner parses HTTP server banner cleanly`() {
        val scanner = TcpScanner()
        val parsed = scanner.parseBanner(
            port = 80,
            rawBanner = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n\r\n"
        )
        assertEquals("HTTP", parsed.serviceName)
        assertEquals("nginx", parsed.product)
        assertEquals("1.24.0", parsed.version)
    }

    @Test
    fun `target validator blocks cloud metadata and loopback SSRF`() = runBlocking {
        val metadataResult = TargetValidator.validateAndNormalize("http://169.254.169.254/latest/meta-data", allowPrivateNetworks = true)
        assertTrue(metadataResult is TargetValidationResult.Invalid)

        val loopbackResult = TargetValidator.validateAndNormalize("127.0.0.1", allowPrivateNetworks = true)
        assertTrue(loopbackResult is TargetValidationResult.Invalid)

        val privateBlocked = TargetValidator.validateAndNormalize("192.168.1.10", allowPrivateNetworks = false)
        assertTrue(privateBlocked is TargetValidationResult.Invalid)

        val privateAllowed = TargetValidator.validateAndNormalize("192.168.1.10", allowPrivateNetworks = true)
        assertTrue(privateAllowed is TargetValidationResult.Valid)
    }

    @Test
    fun `classifier flags telnet as critical and calculates reduced security score`() {
        val findings = VulnerabilityClassifier.classifyNetworkFindings(
            host = "lab.local",
            openPorts = listOf(
                PortScanResult(port = 23, isOpen = true, serviceName = "Telnet", banner = "Welcome to Telnet")
            )
        )
        assertEquals(1, findings.size)
        assertEquals(Severity.CRITICAL, findings.first().severity)
        val score = VulnerabilityClassifier.calculateSecurityScore(findings)
        assertFalse(score == 100)
        assertEquals(75, score)
    }

    @Test
    fun `host lookup service infers cloudflare and aws hosting from headers and rdns`() {
        val service = com.example.scanner.HostLookupService()

        val cfProvider = service.inferHostingProvider(
            serverHeader = "cloudflare",
            headers = mapOf("CF-RAY" to "8f123abc-LAX"),
            reverseDns = null,
            cnames = emptyList(),
            nameServers = listOf("ada.ns.cloudflare.com"),
            organization = "Cloudflare, Inc.",
            isp = "Cloudflare, Inc.",
            isPrivateNetwork = false
        )
        assertEquals("Cloudflare", cfProvider)

        val awsProvider = service.inferHostingProvider(
            serverHeader = "nginx/1.24.0",
            headers = mapOf("Server" to "nginx/1.24.0"),
            reverseDns = "ec2-54-12-34-56.compute-1.amazonaws.com",
            cnames = emptyList(),
            nameServers = listOf("ns-123.awsdns-12.com"),
            organization = "Amazon.com, Inc.",
            isp = "Amazon Data Services",
            isPrivateNetwork = false
        )
        assertEquals("Amazon Web Services (AWS)", awsProvider)
    }

    @Test
    fun `classifier detects real world web exposures and populates attack and remediation guidance`() {
        val httpResult = com.example.scanner.HttpAnalysisResult(
            summary = com.example.model.HttpHeaderSummary(
                probedUrl = "https://lab.example.com/",
                statusCode = 200,
                redirectsToHttps = true,
                finalUrl = "https://lab.example.com/",
                missingSecurityHeaders = listOf("Strict-Transport-Security", "Referrer-Policy")
            ),
            redirectsHttpToHttps = true,
            corsWildcardWithCredentials = false,
            corsReflectsUntrustedOrigin = true,
            dangerousHttpMethods = listOf("TRACE", "PUT"),
            exposedEndpoints = listOf(
                com.example.scanner.ExposedEndpointCheck(
                    path = "/.git/HEAD",
                    label = "Exposed Git Repository Metadata",
                    evidenceSnippet = "GET https://lab.example.com/.git/HEAD returned HTTP 200 (ref: refs/heads/main)",
                    confirmed = true
                )
            ),
            directoryListingDetected = false,
            exposedSecurityTxt = true,
            exposedRobotsTxt = true,
            verboseErrorSignature = null
        )

        val webFindings = VulnerabilityClassifier.classifyHttpFindings(httpResult)
        assertTrue(webFindings.any { it.title.contains("Git Repository", ignoreCase = true) && it.severity == Severity.CRITICAL })
        assertTrue(webFindings.any { it.title.contains("CORS Origin Reflection", ignoreCase = true) && it.severity == Severity.HIGH })
        assertTrue(webFindings.any { it.title.contains("HTTP Methods", ignoreCase = true) })
        assertTrue(webFindings.all { it.attackScenario.isNotBlank() && it.remediation.isNotBlank() })

        val ssh1Findings = VulnerabilityClassifier.classifyNetworkFindings(
            host = "lab.example.com",
            openPorts = listOf(
                PortScanResult(port = 22, isOpen = true, serviceName = "SSH", banner = "SSH-1.5-OpenSSH_3.0")
            )
        )
        assertEquals(Severity.CRITICAL, ssh1Findings.first().severity)
        assertTrue(ssh1Findings.first().attackScenario.isNotBlank())
    }
}
