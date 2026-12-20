package com.example.scanner

import com.example.model.HttpHeaderSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

data class ExposedEndpointCheck(
    val path: String,
    val label: String,
    val evidenceSnippet: String,
    val confirmed: Boolean
)

data class HttpAnalysisResult(
    val summary: HttpHeaderSummary,
    val redirectsHttpToHttps: Boolean,
    val corsWildcardWithCredentials: Boolean,
    val corsReflectsUntrustedOrigin: Boolean,
    val dangerousHttpMethods: List<String>,
    val exposedEndpoints: List<ExposedEndpointCheck>,
    val directoryListingDetected: Boolean,
    val exposedSecurityTxt: Boolean,
    val exposedRobotsTxt: Boolean,
    val verboseErrorSignature: String?
)

/**
 * Performs passive, non-destructive HTTP/HTTPS header, cookie, redirect, HTTP method,
 * CORS reflection, and sensitive-path misconfiguration checks with SSRF redirect protection.
 */
class HttpSecurityAnalyzer {

    suspend fun analyze(
        host: String,
        preferredScheme: String,
        explicitPort: Int?,
        allowPrivateNetworks: Boolean,
        timeoutMs: Int = 4000
    ): HttpAnalysisResult = withContext(Dispatchers.IO) {
        val client = OkHttpClient.Builder()
            .connectTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()

        val httpPortSuffix = if (explicitPort != null && preferredScheme == "http" && explicitPort != 80) ":$explicitPort" else ""
        val httpsPortSuffix = if (explicitPort != null && preferredScheme == "https" && explicitPort != 443) ":$explicitPort" else ""

        // 1. Check whether HTTP redirects to HTTPS
        var redirectsToHttps = false
        val httpProbeUrl = "http://$host$httpPortSuffix/"
        runCatching {
            val req = Request.Builder()
                .url(httpProbeUrl)
                .header("User-Agent", "VulnScanMobile/1.0 (Authorized Security Assessment)")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.code in 300..399) {
                    val location = resp.header("Location")
                    if (!location.isNullOrBlank() &&
                        location.startsWith("https://", ignoreCase = true) &&
                        TargetValidator.isUrlSafeForRedirect(location, allowPrivateNetworks)
                    ) {
                        redirectsToHttps = true
                    }
                }
            }
        }

        // 2. Fetch primary endpoint (prefer HTTPS, fallback to HTTP if preferred or HTTPS unavailable)
        val primaryUrl = if (preferredScheme == "http") {
            "http://$host$httpPortSuffix/"
        } else {
            "https://$host$httpsPortSuffix/"
        }

        val followClient = client.newBuilder()
            .addInterceptor { chain ->
                val request = chain.request()
                val response = chain.proceed(request)
                if (response.isRedirect) {
                    val location = response.header("Location")
                    if (!location.isNullOrBlank()) {
                        val resolved = response.request.url.resolve(location)?.toString()
                        if (resolved == null || !TargetValidator.isUrlSafeForRedirect(resolved, allowPrivateNetworks)) {
                            response.close()
                            throw SecurityException("Blocked unsafe redirect target: $location")
                        }
                    }
                }
                response
            }
            .followRedirects(true)
            .followSslRedirects(true)
            .build()

        var statusCode: Int? = null
        var finalUrl: String? = null
        var serverHeader: String? = null
        var poweredBy: String? = null
        val presentSecurityHeaders = mutableListOf<String>()
        val missingSecurityHeaders = mutableListOf<String>()
        val cookieIssues = mutableListOf<String>()
        var corsWildcardWithCreds = false
        var corsReflectsOrigin = false
        var directoryListing = false
        var verboseError: String? = null
        var errorMessage: String? = null

        val targetUrls = if (preferredScheme == "https") {
            listOf("https://$host$httpsPortSuffix/", "http://$host$httpPortSuffix/")
        } else {
            listOf("http://$host$httpPortSuffix/")
        }

        var succeeded = false
        for (url in targetUrls) {
            if (succeeded) break
            try {
                val testOrigin = "https://untrusted-origin-check.invalid"
                val request = Request.Builder()
                    .url(url)
                    .header("User-Agent", "VulnScanMobile/1.0 (Authorized Passive Assessment)")
                    .header("Origin", testOrigin)
                    .get()
                    .build()

                followClient.newCall(request).execute().use { response ->
                    succeeded = true
                    statusCode = response.code
                    finalUrl = response.request.url.toString()
                    val headers = response.headers

                    serverHeader = headers["Server"]
                    poweredBy = headers["X-Powered-By"] ?: headers["X-AspNet-Version"]

                    val isHttpsResponse = finalUrl?.startsWith("https://", ignoreCase = true) == true
                    val csp = headers["Content-Security-Policy"]
                    val xfo = headers["X-Frame-Options"]
                    val xcto = headers["X-Content-Type-Options"]
                    val hsts = headers["Strict-Transport-Security"]
                    val referrer = headers["Referrer-Policy"]
                    val permissions = headers["Permissions-Policy"]
                    val coop = headers["Cross-Origin-Opener-Policy"]

                    if (isHttpsResponse) {
                        if (!hsts.isNullOrBlank()) presentSecurityHeaders.add("Strict-Transport-Security")
                        else missingSecurityHeaders.add("Strict-Transport-Security")
                    }

                    if (!csp.isNullOrBlank()) presentSecurityHeaders.add("Content-Security-Policy")
                    else missingSecurityHeaders.add("Content-Security-Policy")

                    val hasFrameAncestors = csp?.contains("frame-ancestors", ignoreCase = true) == true
                    if (!xfo.isNullOrBlank() || hasFrameAncestors) {
                        presentSecurityHeaders.add("X-Frame-Options / frame-ancestors")
                    } else {
                        missingSecurityHeaders.add("X-Frame-Options")
                    }

                    if (xcto.equals("nosniff", ignoreCase = true)) {
                        presentSecurityHeaders.add("X-Content-Type-Options")
                    } else {
                        missingSecurityHeaders.add("X-Content-Type-Options")
                    }

                    if (!referrer.isNullOrBlank()) presentSecurityHeaders.add("Referrer-Policy")
                    else missingSecurityHeaders.add("Referrer-Policy")

                    if (!permissions.isNullOrBlank()) presentSecurityHeaders.add("Permissions-Policy")
                    else missingSecurityHeaders.add("Permissions-Policy")

                    if (!coop.isNullOrBlank()) presentSecurityHeaders.add("Cross-Origin-Opener-Policy")
                    else missingSecurityHeaders.add("Cross-Origin-Opener-Policy")

                    // Check CORS
                    val acao = headers["Access-Control-Allow-Origin"]
                    val acac = headers["Access-Control-Allow-Credentials"]
                    if (acao == "*" && acac.equals("true", ignoreCase = true)) {
                        corsWildcardWithCreds = true
                    }
                    if (acao.equals(testOrigin, ignoreCase = true) && acac.equals("true", ignoreCase = true)) {
                        corsReflectsOrigin = true
                    }

                    // Inspect Set-Cookie attributes
                    val cookies = headers.values("Set-Cookie")
                    for (cookie in cookies) {
                        val name = cookie.substringBefore("=").trim()
                        val lower = cookie.lowercase()
                        val issues = mutableListOf<String>()
                        if (isHttpsResponse && !lower.contains("secure")) issues.add("missing Secure")
                        if (!lower.contains("httponly")) issues.add("missing HttpOnly")
                        if (!lower.contains("samesite")) issues.add("missing SameSite")
                        if (issues.isNotEmpty()) {
                            cookieIssues.add("Cookie '$name': ${issues.joinToString(", ")}")
                        }
                    }

                    // Passive body inspection (limited to first 32 KB)
                    val bodySnippet = response.body?.string()?.take(32_768).orEmpty()
                    if (bodySnippet.contains("<title>Index of /", ignoreCase = true) ||
                        bodySnippet.contains("Directory Listing For /", ignoreCase = true)
                    ) {
                        directoryListing = true
                    }

                    verboseError = detectVerboseError(bodySnippet)
                }
            } catch (e: Exception) {
                errorMessage = e.message ?: "HTTP probe failed"
            }
        }

        // 3. Passive discovery & HTTP method checks
        val baseUrl = finalUrl?.trimEnd('/') ?: primaryUrl.trimEnd('/')
        val dangerousMethods = if (succeeded) checkDangerousHttpMethods(followClient, "$baseUrl/") else emptyList()
        val exposedEndpoints = if (succeeded) checkSensitiveEndpoints(followClient, baseUrl) else emptyList()
        val hasSecurityTxt = checkPassiveResourceExists(followClient, "$baseUrl/.well-known/security.txt")
        val hasRobotsTxt = checkPassiveResourceExists(followClient, "$baseUrl/robots.txt")

        HttpAnalysisResult(
            summary = HttpHeaderSummary(
                probedUrl = primaryUrl,
                statusCode = statusCode,
                redirectsToHttps = redirectsToHttps,
                finalUrl = finalUrl,
                serverHeader = serverHeader,
                poweredByHeader = poweredBy,
                presentSecurityHeaders = presentSecurityHeaders,
                missingSecurityHeaders = missingSecurityHeaders,
                cookieIssues = cookieIssues,
                errorMessage = if (succeeded) null else errorMessage
            ),
            redirectsHttpToHttps = redirectsToHttps,
            corsWildcardWithCredentials = corsWildcardWithCreds,
            corsReflectsUntrustedOrigin = corsReflectsOrigin,
            dangerousHttpMethods = dangerousMethods,
            exposedEndpoints = exposedEndpoints,
            directoryListingDetected = directoryListing,
            exposedSecurityTxt = hasSecurityTxt,
            exposedRobotsTxt = hasRobotsTxt,
            verboseErrorSignature = verboseError
        )
    }

    private fun checkDangerousHttpMethods(client: OkHttpClient, url: String): List<String> {
        return runCatching {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "VulnScanMobile/1.0")
                .method("OPTIONS", null)
                .build()
            client.newCall(req).execute().use { resp ->
                val allow = resp.header("Allow") ?: resp.header("Public") ?: return@use emptyList()
                val risky = setOf("TRACE", "TRACK", "PUT", "DELETE")
                allow.split(",")
                    .map { it.trim().uppercase() }
                    .filter { it in risky }
                    .distinct()
            }
        }.getOrDefault(emptyList())
    }

    private fun checkSensitiveEndpoints(client: OkHttpClient, baseUrl: String): List<ExposedEndpointCheck> {
        val candidates = listOf(
            "/.git/HEAD" to "Exposed Git Repository Metadata",
            "/.env" to "Exposed Environment Configuration (.env)",
            "/phpinfo.php" to "Exposed PHP Info Diagnostic Page",
            "/actuator/env" to "Exposed Spring Boot Actuator Environment",
            "/swagger-ui.html" to "Publicly Exposed API Documentation (Swagger UI)"
        )
        val found = mutableListOf<ExposedEndpointCheck>()
        for ((path, label) in candidates) {
            runCatching {
                val req = Request.Builder()
                    .url("$baseUrl$path")
                    .header("User-Agent", "VulnScanMobile/1.0")
                    .get()
                    .build()
                client.newCall(req).execute().use { resp ->
                    if (resp.code == 200) {
                        val body = resp.body?.string()?.take(2048).orEmpty()
                        val matchesSignature = when (path) {
                            "/.git/HEAD" -> body.trimStart().startsWith("ref: ")
                            "/.env" -> !body.contains("<html", ignoreCase = true) &&
                                Regex("""^[A-Z0-9_]{2,}=.+""", RegexOption.MULTILINE).containsMatchIn(body)
                            "/phpinfo.php" -> body.contains("PHP Version", ignoreCase = true) &&
                                body.contains("phpinfo()", ignoreCase = true)
                            "/actuator/env" -> body.contains("\"activeProfiles\"", ignoreCase = true) ||
                                body.contains("\"propertySources\"", ignoreCase = true)
                            "/swagger-ui.html" -> body.contains("swagger", ignoreCase = true)
                            else -> false
                        }
                        if (matchesSignature) {
                            found += ExposedEndpointCheck(
                                path = path,
                                label = label,
                                evidenceSnippet = "GET $baseUrl$path returned HTTP 200 (${body.lines().firstOrNull()?.take(80).orEmpty()})",
                                confirmed = path != "/swagger-ui.html"
                            )
                        }
                    }
                }
            }
        }
        return found
    }

    private fun checkPassiveResourceExists(client: OkHttpClient, url: String): Boolean {
        return runCatching {
            val req = Request.Builder()
                .url(url)
                .header("User-Agent", "VulnScanMobile/1.0")
                .head()
                .build()
            client.newCall(req).execute().use { it.code == 200 }
        }.getOrDefault(false)
    }

    private fun detectVerboseError(body: String): String? {
        val signatures = listOf(
            "Traceback (most recent call last)" to "Python stack trace",
            "at java.lang." to "Java stack trace",
            "System.NullReferenceException" to ".NET stack trace",
            "Fatal error: Uncaught" to "PHP fatal error trace",
            "SQLSTATE[" to "Database SQL error disclosure"
        )
        for ((needle, label) in signatures) {
            if (body.contains(needle, ignoreCase = false)) {
                return label
            }
        }
        return null
    }
}
