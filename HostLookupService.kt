package com.example.scanner

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.TimeUnit

data class HostLookupResult(
    val inputUrl: String,
    val normalizedHost: String,
    val finalUrl: String?,
    val httpStatusCode: Int?,
    val primaryIp: String,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val reverseDnsHostname: String?,
    val cnameRecords: List<String>,
    val nameServers: List<String>,
    val webServerSoftware: String?,
    val poweredBy: String?,
    val hostingProvider: String,
    val cdnOrProxyIndicators: List<String>,
    val asn: String?,
    val isp: String?,
    val organization: String?,
    val location: String?,
    val responseTimeMs: Long,
    val inspectedHeaders: Map<String, String>,
    val isPrivateNetwork: Boolean
)

sealed class HostLookupOutcome {
    data class Success(val result: HostLookupResult) : HostLookupOutcome()
    data class Failure(val message: String) : HostLookupOutcome()
}

/**
 * Resolves a website URL to its IPv4/IPv6 addresses, reverse DNS PTR record,
 * CNAME/NS records, HTTP web server headers, and hosting provider / ASN details.
 */
class HostLookupService {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5000L, TimeUnit.MILLISECONDS)
        .readTimeout(5000L, TimeUnit.MILLISECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    suspend fun lookup(
        rawUrl: String,
        allowPrivateNetworks: Boolean
    ): HostLookupOutcome = withContext(Dispatchers.IO) {
        val validation = TargetValidator.validateAndNormalize(
            rawInput = rawUrl,
            allowPrivateNetworks = allowPrivateNetworks
        )
        if (validation is TargetValidationResult.Invalid) {
            return@withContext HostLookupOutcome.Failure(validation.reason)
        }
        val target = validation as TargetValidationResult.Valid

        val startNanos = System.nanoTime()
        val addresses = runCatching { InetAddress.getAllByName(target.normalizedHost).toList() }
            .getOrElse { emptyList() }

        val ipv4 = addresses.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.distinct()
        val ipv6 = addresses.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress }.distinct()
        val primaryIp = ipv4.firstOrNull() ?: ipv6.firstOrNull() ?: target.resolvedIp

        coroutineScope {
            val reverseDnsDeferred = async { resolveReverseDns(primaryIp) }
            val httpProbeDeferred = async { probeHttpServer(target, allowPrivateNetworks) }
            val cnameDeferred = async { queryDnsOverHttps(target.normalizedHost, "CNAME") }
            val nsDeferred = async { queryDnsOverHttps(target.normalizedHost, "NS") }
            val ipIntelDeferred = async {
                if (target.isPrivateNetwork) IpOwnershipInfo(null, null, "Private / Local Network", null)
                else queryIpOwnership(primaryIp)
            }

            val reverseDns = reverseDnsDeferred.await()
            val httpProbe = httpProbeDeferred.await()
            val cnames = cnameDeferred.await()
            val nameServers = nsDeferred.await()
            val ipIntel = ipIntelDeferred.await()

            val elapsedMs = ((System.nanoTime() - startNanos) / 1_000_000L).coerceAtLeast(1L)

            val hostingProvider = inferHostingProvider(
                serverHeader = httpProbe.serverHeader,
                headers = httpProbe.inspectedHeaders,
                reverseDns = reverseDns,
                cnames = cnames,
                nameServers = nameServers,
                organization = ipIntel.organization,
                isp = ipIntel.isp,
                isPrivateNetwork = target.isPrivateNetwork
            )

            HostLookupOutcome.Success(
                HostLookupResult(
                    inputUrl = rawUrl.trim(),
                    normalizedHost = target.normalizedHost,
                    finalUrl = httpProbe.finalUrl,
                    httpStatusCode = httpProbe.statusCode,
                    primaryIp = primaryIp,
                    ipv4Addresses = ipv4,
                    ipv6Addresses = ipv6,
                    reverseDnsHostname = reverseDns,
                    cnameRecords = cnames,
                    nameServers = nameServers,
                    webServerSoftware = httpProbe.serverHeader,
                    poweredBy = httpProbe.poweredBy,
                    hostingProvider = hostingProvider,
                    cdnOrProxyIndicators = httpProbe.cdnIndicators,
                    asn = ipIntel.asn,
                    isp = ipIntel.isp,
                    organization = ipIntel.organization,
                    location = ipIntel.location,
                    responseTimeMs = elapsedMs,
                    inspectedHeaders = httpProbe.inspectedHeaders,
                    isPrivateNetwork = target.isPrivateNetwork
                )
            )
        }
    }

    private fun resolveReverseDns(ip: String): String? {
        return runCatching {
            val addr = InetAddress.getByName(ip)
            val canonical = addr.canonicalHostName
            if (canonical.isNullOrBlank() || canonical == ip) null else canonical
        }.getOrNull()
    }

    private data class HttpProbeInfo(
        val finalUrl: String?,
        val statusCode: Int?,
        val serverHeader: String?,
        val poweredBy: String?,
        val cdnIndicators: List<String>,
        val inspectedHeaders: Map<String, String>
    )

    private fun probeHttpServer(
        target: TargetValidationResult.Valid,
        allowPrivateNetworks: Boolean
    ): HttpProbeInfo {
        val followClient = client.newBuilder()
            .addInterceptor { chain ->
                val req = chain.request()
                val resp = chain.proceed(req)
                if (resp.isRedirect) {
                    val loc = resp.header("Location")
                    if (!loc.isNullOrBlank()) {
                        val resolved = resp.request.url.resolve(loc)?.toString()
                        if (resolved == null || !TargetValidator.isUrlSafeForRedirect(resolved, allowPrivateNetworks)) {
                            resp.close()
                            throw SecurityException("Blocked unsafe redirect")
                        }
                    }
                }
                resp
            }
            .followRedirects(true)
            .followSslRedirects(true)
            .build()

        val candidates = if (target.rawInput.startsWith("http://", ignoreCase = true)) {
            listOf(target.normalizedUrl, "https://${target.normalizedHost}/")
        } else {
            listOf(target.normalizedUrl, "http://${target.normalizedHost}/")
        }

        for (candidateUrl in candidates) {
            val result = runCatching {
                val request = Request.Builder()
                    .url(candidateUrl)
                    .header("User-Agent", "VulnScanMobile/1.0 (Host Lookup)")
                    .head()
                    .build()

                followClient.newCall(request).execute().use { response ->
                    val headers = response.headers
                    val server = headers["Server"]
                    val poweredBy = headers["X-Powered-By"] ?: headers["X-AspNet-Version"]

                    val interestingNames = listOf(
                        "Server", "X-Powered-By", "Via", "X-Served-By", "X-Cache",
                        "CF-RAY", "CF-Cache-Status", "X-Amz-Cf-Id", "X-Amz-Cf-Pop",
                        "X-Vercel-Id", "X-GitHub-Request-Id", "X-Azure-Ref",
                        "Fly-Request-Id", "X-Netlify-Cache", "X-Fastly-Request-ID"
                    )
                    val headerMap = linkedMapOf<String, String>()
                    for (name in interestingNames) {
                        headers[name]?.let { headerMap[name] = it }
                    }

                    val indicators = mutableListOf<String>()
                    if (headers["CF-RAY"] != null) indicators += "Cloudflare Edge (CF-RAY)"
                    if (headers["X-Amz-Cf-Id"] != null) indicators += "AWS CloudFront (X-Amz-Cf-Id)"
                    if (headers["X-Vercel-Id"] != null) indicators += "Vercel Edge (X-Vercel-Id)"
                    if (headers["X-GitHub-Request-Id"] != null) indicators += "GitHub Pages"
                    if (headers["X-Azure-Ref"] != null) indicators += "Microsoft Azure Front Door"
                    if (headers["Fly-Request-Id"] != null) indicators += "Fly.io Edge"
                    if (headers["X-Fastly-Request-ID"] != null || headers["X-Served-By"]?.contains("cache-", true) == true) {
                        indicators += "Fastly CDN"
                    }
                    headers["Via"]?.let { indicators += "Via: $it" }

                    HttpProbeInfo(
                        finalUrl = response.request.url.toString(),
                        statusCode = response.code,
                        serverHeader = server,
                        poweredBy = poweredBy,
                        cdnIndicators = indicators.distinct(),
                        inspectedHeaders = headerMap
                    )
                }
            }.getOrNull()

            if (result != null) return result
        }

        return HttpProbeInfo(
            finalUrl = null,
            statusCode = null,
            serverHeader = null,
            poweredBy = null,
            cdnIndicators = emptyList(),
            inspectedHeaders = emptyMap()
        )
    }

    private fun queryDnsOverHttps(host: String, recordType: String): List<String> {
        return runCatching {
            val url = "https://dns.google/resolve?name=$host&type=$recordType"
            val req = Request.Builder().url(url).get().build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@runCatching emptyList()
                val body = resp.body?.string().orEmpty()
                val json = JSONObject(body)
                val answers = json.optJSONArray("Answer") ?: return@runCatching emptyList()
                buildList {
                    for (i in 0 until answers.length()) {
                        val item = answers.optJSONObject(i) ?: continue
                        val data = item.optString("data").trim().trimEnd('.')
                        if (data.isNotBlank()) add(data)
                    }
                }.distinct()
            }
        }.getOrDefault(emptyList())
    }

    private data class IpOwnershipInfo(
        val asn: String?,
        val isp: String?,
        val organization: String?,
        val location: String?
    )

    private fun queryIpOwnership(ip: String): IpOwnershipInfo {
        // Primary: ipwho.is HTTPS JSON
        val primary = runCatching {
            val req = Request.Builder().url("https://ipwho.is/$ip").get().build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@runCatching null
                val json = JSONObject(resp.body?.string().orEmpty())
                if (!json.optBoolean("success", false)) return@runCatching null
                val conn = json.optJSONObject("connection")
                val asnNum = conn?.optInt("asn", 0)?.takeIf { it > 0 }?.let { "AS$it" }
                val isp = conn?.optString("isp")?.takeIf { it.isNotBlank() }
                val org = conn?.optString("org")?.takeIf { it.isNotBlank() }
                val city = json.optString("city").takeIf { it.isNotBlank() }
                val region = json.optString("region").takeIf { it.isNotBlank() }
                val country = json.optString("country").takeIf { it.isNotBlank() }
                val loc = listOfNotNull(city, region, country).joinToString(", ").ifBlank { null }
                IpOwnershipInfo(asn = asnNum, isp = isp, organization = org ?: isp, location = loc)
            }
        }.getOrNull()

        if (primary != null) return primary

        // Fallback: official RDAP registry lookup
        return runCatching {
            val req = Request.Builder().url("https://rdap.org/ip/$ip").get().build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@runCatching IpOwnershipInfo(null, null, null, null)
                val json = JSONObject(resp.body?.string().orEmpty())
                val netName = json.optString("name").takeIf { it.isNotBlank() }
                val country = json.optString("country").takeIf { it.isNotBlank() }
                IpOwnershipInfo(asn = null, isp = netName, organization = netName, location = country)
            }
        }.getOrDefault(IpOwnershipInfo(null, null, null, null))
    }

    fun inferHostingProvider(
        serverHeader: String?,
        headers: Map<String, String>,
        reverseDns: String?,
        cnames: List<String>,
        nameServers: List<String>,
        organization: String?,
        isp: String?,
        isPrivateNetwork: Boolean
    ): String {
        if (isPrivateNetwork) return "Private / Local Network"

        val corpus = buildList {
            serverHeader?.let { add(it) }
            reverseDns?.let { add(it) }
            organization?.let { add(it) }
            isp?.let { add(it) }
            addAll(cnames)
            addAll(nameServers)
            addAll(headers.keys)
            addAll(headers.values)
        }.joinToString(" ").lowercase(Locale.US)

        return when {
            headers.containsKey("CF-RAY") || "cloudflare" in corpus -> "Cloudflare"
            headers.containsKey("X-Vercel-Id") || "vercel" in corpus -> "Vercel"
            headers.containsKey("X-GitHub-Request-Id") || "github.com" in corpus || "github.io" in corpus -> "GitHub Pages"
            "netlify" in corpus -> "Netlify"
            headers.containsKey("X-Amz-Cf-Id") || "cloudfront" in corpus -> "Amazon Web Services (CloudFront / AWS)"
            "amazonaws" in corpus || "amazon" in corpus || "awsdns" in corpus || serverHeader.equals("AmazonS3", true) ->
                "Amazon Web Services (AWS)"
            "1e100.net" in corpus || "googleusercontent" in corpus || "google" in corpus || serverHeader.equals("GSE", true) || serverHeader.equals("gws", true) ->
                "Google Cloud / Google Infrastructure"
            headers.containsKey("X-Azure-Ref") || "azure" in corpus || "microsoft" in corpus ->
                "Microsoft Azure"
            headers.containsKey("X-Fastly-Request-ID") || "fastly" in corpus -> "Fastly CDN"
            "akamai" in corpus -> "Akamai"
            headers.containsKey("Fly-Request-Id") || "fly.io" in corpus -> "Fly.io"
            "digitalocean" in corpus -> "DigitalOcean"
            "hetzner" in corpus -> "Hetzner"
            "linode" in corpus || "akamai" in corpus -> "Linode / Akamai"
            "ovh" in corpus -> "OVHcloud"
            !organization.isNullOrBlank() -> organization
            !isp.isNullOrBlank() -> isp
            !reverseDns.isNullOrBlank() -> reverseDns
            else -> "Dedicated / Unidentified Hosting"
        }
    }
}
