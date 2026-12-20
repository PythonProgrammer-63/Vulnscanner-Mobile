package com.example.scanner

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.util.Locale

sealed class TargetValidationResult {
    data class Valid(
        val rawInput: String,
        val normalizedHost: String,
        val resolvedIp: String,
        val preferredScheme: String,
        val normalizedUrl: String,
        val explicitPort: Int?,
        val isPrivateNetwork: Boolean
    ) : TargetValidationResult()

    data class Invalid(val reason: String) : TargetValidationResult()
}

object TargetValidator {

    private val blockedMetadataHosts = setOf(
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "fd00:ec2::254"
    )

    private val hostnameRegex = Regex(
        "^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
    )

    private val ipv4Regex = Regex(
        "^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$"
    )

    suspend fun validateAndNormalize(
        rawInput: String,
        allowPrivateNetworks: Boolean
    ): TargetValidationResult = withContext(Dispatchers.IO) {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) {
            return@withContext TargetValidationResult.Invalid("Enter a target URL, hostname, or IP address.")
        }
        if (trimmed.length > 255) {
            return@withContext TargetValidationResult.Invalid("Target input exceeds maximum allowed length.")
        }
        if (trimmed.any { it.isWhitespace() || it.isISOControl() }) {
            return@withContext TargetValidationResult.Invalid("Target must not contain spaces or control characters.")
        }

        val hasExplicitScheme = trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        val uriCandidate = if (hasExplicitScheme) trimmed else "https://$trimmed"

        val parsedUri = runCatching { URI(uriCandidate) }.getOrNull()
            ?: return@withContext TargetValidationResult.Invalid("Malformed URL or host format.")

        val scheme = (parsedUri.scheme ?: "https").lowercase(Locale.US)
        if (scheme != "http" && scheme != "https") {
            return@withContext TargetValidationResult.Invalid("Only HTTP and HTTPS schemes or bare hosts/IPs are permitted.")
        }

        val host = parsedUri.host?.lowercase(Locale.US)?.trimEnd('.')
            ?: return@withContext TargetValidationResult.Invalid("Unable to extract a valid hostname or IP address.")

        if (host in blockedMetadataHosts) {
            return@withContext TargetValidationResult.Invalid(
                "Blocked target: cloud metadata endpoints are strictly prohibited for SSRF protection."
            )
        }

        if (!ipv4Regex.matches(host) && !hostnameRegex.matches(host)) {
            return@withContext TargetValidationResult.Invalid("Invalid hostname or IPv4 syntax: $host")
        }

        val explicitPort = parsedUri.port.takeIf { it in 1..65535 }

        val addresses = runCatching { InetAddress.getAllByName(host) }.getOrNull()
            ?: return@withContext TargetValidationResult.Invalid(
                "DNS resolution failed for '$host'. Verify connectivity and host name."
            )

        if (addresses.isEmpty()) {
            return@withContext TargetValidationResult.Invalid("No IP addresses resolved for '$host'.")
        }

        // Prevent DNS-rebinding or multi-record SSRF into link-local / metadata / loopback / multicast
        var anyPrivate = false
        for (addr in addresses) {
            val ipText = addr.hostAddress?.lowercase(Locale.US) ?: continue
            if (ipText in blockedMetadataHosts || addr.isLinkLocalAddress || addr.isMulticastAddress || addr.isAnyLocalAddress) {
                return@withContext TargetValidationResult.Invalid(
                    "Blocked target IP ($ipText): link-local, metadata, or multicast ranges are prohibited."
                )
            }
            if (addr.isLoopbackAddress) {
                return@withContext TargetValidationResult.Invalid(
                    "Loopback addresses (127.0.0.0/8, ::1) are blocked to prevent local loopback SSRF."
                )
            }
            if (isPrivateOrInternalIp(addr)) {
                anyPrivate = true
                if (!allowPrivateNetworks) {
                    return@withContext TargetValidationResult.Invalid(
                        "Target resolves to private RFC1918/internal network ($ipText). Enable 'Allow Authorized LAN/Private Targets' in Settings if you own this lab network."
                    )
                }
            }
        }

        val primaryIp = addresses.firstOrNull { it is Inet4Address }?.hostAddress
            ?: addresses.first().hostAddress
            ?: host

        val normalizedUrl = buildString {
            append(scheme).append("://").append(host)
            if (explicitPort != null &&
                !((scheme == "http" && explicitPort == 80) || (scheme == "https" && explicitPort == 443))
            ) {
                append(":").append(explicitPort)
            }
        }

        TargetValidationResult.Valid(
            rawInput = trimmed,
            normalizedHost = host,
            resolvedIp = primaryIp,
            preferredScheme = scheme,
            normalizedUrl = normalizedUrl,
            explicitPort = explicitPort,
            isPrivateNetwork = anyPrivate
        )
    }

    fun isUrlSafeForRedirect(url: String, allowPrivateNetworks: Boolean): Boolean {
        val uri = runCatching { URI(url) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.US) ?: return false
        if (scheme != "http" && scheme != "https") return false
        val host = uri.host?.lowercase(Locale.US)?.trimEnd('.') ?: return false
        if (host in blockedMetadataHosts) return false
        val addresses = runCatching { InetAddress.getAllByName(host) }.getOrNull() ?: return false
        return addresses.all { addr ->
            val ip = addr.hostAddress?.lowercase(Locale.US) ?: ""
            ip !in blockedMetadataHosts &&
                !addr.isLinkLocalAddress &&
                !addr.isMulticastAddress &&
                !addr.isAnyLocalAddress &&
                !addr.isLoopbackAddress &&
                (allowPrivateNetworks || !isPrivateOrInternalIp(addr))
        }
    }

    private fun isPrivateOrInternalIp(address: InetAddress): Boolean {
        if (address.isSiteLocalAddress) return true
        if (address is Inet4Address) {
            val bytes = address.address
            val first = bytes[0].toInt() and 0xFF
            val second = bytes[1].toInt() and 0xFF
            // 10.0.0.0/8
            if (first == 10) return true
            // 172.16.0.0/12
            if (first == 172 && second in 16..31) return true
            // 192.168.0.0/16
            if (first == 192 && second == 168) return true
            // 100.64.0.0/10 (Carrier-Grade NAT)
            if (first == 100 && second in 64..127) return true
            // 0.0.0.0/8
            if (first == 0) return true
        } else if (address is Inet6Address) {
            val first = address.address[0].toInt() and 0xFF
            // fc00::/7 unique local address
            if ((first and 0xFE) == 0xFC) return true
        }
        return false
    }

    fun parseCustomPorts(portSpec: String): List<Int>? {
        val trimmed = portSpec.trim()
        if (trimmed.isEmpty()) return null
        val ports = linkedSetOf<Int>()
        for (token in trimmed.split(",")) {
            val part = token.trim()
            if (part.isEmpty()) continue
            if ("-" in part) {
                val bounds = part.split("-")
                if (bounds.size != 2) return null
                val start = bounds[0].trim().toIntOrNull() ?: return null
                val end = bounds[1].trim().toIntOrNull() ?: return null
                if (start !in 1..65535 || end !in 1..65535 || start > end) return null
                if (end - start > 1024) return null // Bound range size for safety
                for (p in start..end) ports.add(p)
            } else {
                val p = part.toIntOrNull() ?: return null
                if (p !in 1..65535) return null
                ports.add(p)
            }
        }
        return if (ports.isEmpty()) null else ports.toList()
    }
}
