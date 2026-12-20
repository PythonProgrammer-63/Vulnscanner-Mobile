package com.example.scanner

import com.example.model.PortScanResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger

data class TcpScanConfig(
    val concurrency: Int = 24,
    val connectTimeoutMs: Int = 1500,
    val readTimeoutMs: Int = 1800,
    val rateLimitDelayMs: Long = 10L
)

data class ParsedServiceInfo(
    val serviceName: String,
    val product: String?,
    val version: String?,
    val cleanedBanner: String
)

sealed class TcpScanEvent {
    data class Progress(
        val scannedCount: Int,
        val totalCount: Int,
        val lastPort: Int
    ) : TcpScanEvent()

    data class PortDiscovered(val result: PortScanResult) : TcpScanEvent()
    data class Completed(val openPorts: List<PortScanResult>) : TcpScanEvent()
}

/**
 * Asynchronous TCP port discovery and service banner grabbing engine
 * backed by Kotlin Coroutines on Dispatchers.IO with bounded concurrency.
 */
class TcpScanner {

    fun scanPortsFlow(
        host: String,
        ports: List<Int>,
        config: TcpScanConfig = TcpScanConfig()
    ): Flow<TcpScanEvent> = channelFlow {
        val uniquePorts = ports.distinct().filter { it in 1..65535 }
        val total = uniquePorts.size
        if (total == 0) {
            send(TcpScanEvent.Completed(emptyList()))
            return@channelFlow
        }

        val semaphore = Semaphore(config.concurrency.coerceIn(1, 64))
        val completedCounter = AtomicInteger(0)

        val results = coroutineScope {
            uniquePorts.map { port ->
                async(Dispatchers.IO) {
                    semaphore.withPermit {
                        if (config.rateLimitDelayMs > 0L) {
                            delay(config.rateLimitDelayMs)
                        }
                        val portResult = scanPort(
                            host = host,
                            port = port,
                            connectTimeoutMs = config.connectTimeoutMs,
                            readTimeoutMs = config.readTimeoutMs
                        )
                        val count = completedCounter.incrementAndGet()
                        if (portResult.isOpen) {
                            send(TcpScanEvent.PortDiscovered(portResult))
                        }
                        send(
                            TcpScanEvent.Progress(
                                scannedCount = count,
                                totalCount = total,
                                lastPort = port
                            )
                        )
                        portResult
                    }
                }
            }.awaitAll()
        }

        val openPorts = results
            .filter { it.isOpen }
            .sortedBy { it.port }
        send(TcpScanEvent.Completed(openPorts))
    }

    suspend fun scanPorts(
        host: String,
        ports: List<Int>,
        config: TcpScanConfig = TcpScanConfig()
    ): List<PortScanResult> = withContext(Dispatchers.IO) {
        val uniquePorts = ports.distinct().filter { it in 1..65535 }
        val semaphore = Semaphore(config.concurrency.coerceIn(1, 64))
        coroutineScope {
            uniquePorts.map { port ->
                async(Dispatchers.IO) {
                    semaphore.withPermit {
                        if (config.rateLimitDelayMs > 0L) {
                            delay(config.rateLimitDelayMs)
                        }
                        scanPort(
                            host = host,
                            port = port,
                            connectTimeoutMs = config.connectTimeoutMs,
                            readTimeoutMs = config.readTimeoutMs
                        )
                    }
                }
            }.awaitAll()
                .filter { it.isOpen }
                .sortedBy { it.port }
        }
    }

    suspend fun scanPort(
        host: String,
        port: Int,
        connectTimeoutMs: Int = 1500,
        readTimeoutMs: Int = 1800
    ): PortScanResult = withContext(Dispatchers.IO) {
        val startNanos = System.nanoTime()
        var socket: Socket? = null
        try {
            socket = Socket()
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            val latencyMs = ((System.nanoTime() - startNanos) / 1_000_000L).coerceAtLeast(1L)
            socket.soTimeout = readTimeoutMs

            val rawBanner = grabBanner(socket, host, port)
            val parsed = parseBanner(port, rawBanner)
            val isTlsLikely = port in TLS_PORTS ||
                parsed.serviceName.equals("HTTPS", ignoreCase = true) ||
                parsed.serviceName.contains("TLS", ignoreCase = true)

            PortScanResult(
                port = port,
                isOpen = true,
                serviceName = parsed.serviceName,
                detectedProduct = parsed.product,
                detectedVersion = parsed.version,
                banner = parsed.cleanedBanner,
                latencyMs = latencyMs,
                isTlsLikely = isTlsLikely
            )
        } catch (_: Exception) {
            PortScanResult(
                port = port,
                isOpen = false,
                serviceName = inferServiceName(port)
            )
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun grabBanner(socket: Socket, host: String, port: Int): String {
        return try {
            val input = BufferedInputStream(socket.getInputStream())
            val buffer = ByteArray(2048)

            // 1. For plain HTTP-like ports, send a minimal non-destructive HEAD request
            if (port in HTTP_PORTS) {
                val request = "HEAD / HTTP/1.1\r\nHost: $host\r\nUser-Agent: VulnScanMobile/1.0\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(request.toByteArray(StandardCharsets.US_ASCII))
                socket.getOutputStream().flush()
                val read = readAvailableWithShortWait(input, buffer)
                return if (read > 0) String(buffer, 0, read, StandardCharsets.UTF_8) else ""
            }

            // 2. For TLS ports, do not send plaintext HTTP; let TlsInspector handle handshake
            if (port in TLS_PORTS) {
                return ""
            }

            // 3. Try passive greeting read first (SSH, FTP, SMTP, POP3, IMAP, MySQL, etc.)
            val passiveBytes = readAvailableWithShortWait(input, buffer)
            if (passiveBytes > 0) {
                return String(buffer, 0, passiveBytes, StandardCharsets.UTF_8)
            }

            // 4. Fallback minimal safe probe for silent services (e.g., Redis PING or HTTP HEAD on alt port)
            if (port == 6379) {
                socket.getOutputStream().write("PING\r\n".toByteArray(StandardCharsets.US_ASCII))
                socket.getOutputStream().flush()
                val bytes = readAvailableWithShortWait(input, buffer)
                if (bytes > 0) return String(buffer, 0, bytes, StandardCharsets.UTF_8)
            } else {
                val probe = "HEAD / HTTP/1.0\r\nHost: $host\r\n\r\n"
                socket.getOutputStream().write(probe.toByteArray(StandardCharsets.US_ASCII))
                socket.getOutputStream().flush()
                val bytes = readAvailableWithShortWait(input, buffer)
                if (bytes > 0) return String(buffer, 0, bytes, StandardCharsets.UTF_8)
            }
            ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun readAvailableWithShortWait(input: BufferedInputStream, buffer: ByteArray): Int {
        return try {
            val read = input.read(buffer)
            if (read > 0) read else 0
        } catch (_: Exception) {
            0
        }
    }

    fun parseBanner(port: Int, rawBanner: String): ParsedServiceInfo {
        val cleaned = sanitizeBanner(rawBanner)
        val defaultService = inferServiceName(port)

        if (cleaned.isEmpty()) {
            return ParsedServiceInfo(
                serviceName = defaultService,
                product = null,
                version = null,
                cleanedBanner = ""
            )
        }

        // SSH banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
        val sshMatch = Regex("""SSH-\d+\.\d+-([A-Za-z0-9._-]+)""").find(cleaned)
        if (sshMatch != null) {
            val token = sshMatch.groupValues[1]
            val parts = token.split("_", limit = 2)
            return ParsedServiceInfo(
                serviceName = "SSH",
                product = parts.getOrNull(0),
                version = parts.getOrNull(1),
                cleanedBanner = cleaned
            )
        }

        // HTTP banner: extract status + Server header
        if (cleaned.startsWith("HTTP/", ignoreCase = true)) {
            val serverLine = cleaned.lines().firstOrNull {
                it.startsWith("Server:", ignoreCase = true)
            }?.substringAfter(":")?.trim()
            val (product, version) = splitProductVersion(serverLine)
            return ParsedServiceInfo(
                serviceName = if (port in TLS_PORTS) "HTTPS" else "HTTP",
                product = product ?: serverLine,
                version = version,
                cleanedBanner = cleaned
            )
        }

        // FTP banner: 220 (vsFTPd 3.0.5) or 220 ProFTPD 1.3.8
        if (port == 21 || cleaned.startsWith("220 ") && cleaned.contains("FTP", ignoreCase = true)) {
            val ftpMatch = Regex("""(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)[\s/]*([0-9.a-z-]+)?""", RegexOption.IGNORE_CASE).find(cleaned)
            return ParsedServiceInfo(
                serviceName = "FTP",
                product = ftpMatch?.groupValues?.getOrNull(1)?.ifBlank { null },
                version = ftpMatch?.groupValues?.getOrNull(2)?.ifBlank { null },
                cleanedBanner = cleaned
            )
        }

        // SMTP banner: 220 mail.example.com ESMTP Postfix
        if (port in setOf(25, 465, 587) || cleaned.contains("ESMTP", ignoreCase = true) || cleaned.contains("SMTP", ignoreCase = true)) {
            val smtpMatch = Regex("""(Postfix|Exim|Sendmail|Microsoft ESMTP|OpenSMTPD)[\s/]*([0-9.]+)?""", RegexOption.IGNORE_CASE).find(cleaned)
            return ParsedServiceInfo(
                serviceName = "SMTP",
                product = smtpMatch?.groupValues?.getOrNull(1)?.ifBlank { null },
                version = smtpMatch?.groupValues?.getOrNull(2)?.ifBlank { null },
                cleanedBanner = cleaned
            )
        }

        // Redis
        if (cleaned.startsWith("+PONG") || cleaned.contains("NOAUTH Authentication required", ignoreCase = true)) {
            return ParsedServiceInfo(
                serviceName = "Redis",
                product = "Redis",
                version = null,
                cleanedBanner = cleaned
            )
        }

        // MySQL greeting packet often contains version string like 8.0.36 or MariaDB
        val mysqlMatch = Regex("""([0-9]+\.[0-9]+\.[0-9]+(?:-MariaDB[0-9A-Za-z.-]*)?)""").find(cleaned)
        if (port == 3306 && mysqlMatch != null) {
            val ver = mysqlMatch.groupValues[1]
            val prod = if (ver.contains("MariaDB", ignoreCase = true)) "MariaDB" else "MySQL"
            return ParsedServiceInfo(
                serviceName = "MySQL",
                product = prod,
                version = ver,
                cleanedBanner = cleaned
            )
        }

        return ParsedServiceInfo(
            serviceName = defaultService,
            product = null,
            version = null,
            cleanedBanner = cleaned
        )
    }

    private fun splitProductVersion(serverHeader: String?): Pair<String?, String?> {
        if (serverHeader.isNullOrBlank()) return null to null
        val firstToken = serverHeader.trim().split(" ").firstOrNull() ?: return null to null
        return if ("/" in firstToken) {
            val parts = firstToken.split("/", limit = 2)
            parts[0] to parts.getOrNull(1)
        } else {
            firstToken to null
        }
    }

    private fun sanitizeBanner(raw: String): String {
        if (raw.isEmpty()) return ""
        val filtered = buildString(raw.length.coerceAtMost(512)) {
            for (ch in raw) {
                if (length >= 512) break
                if (ch == '\n' || ch == '\r' || ch == '\t' || (ch.code in 32..126)) {
                    append(ch)
                }
            }
        }
        return filtered.trim()
    }

    fun inferServiceName(port: Int): String = COMMON_PORT_SERVICES[port] ?: "TCP/$port"

    companion object {
        val HTTP_PORTS = setOf(80, 3000, 5000, 7001, 8000, 8080, 8081, 8888, 9000, 9090, 9200)
        val TLS_PORTS = setOf(443, 465, 636, 993, 995, 2376, 4443, 8443)

        val COMMON_PORT_SERVICES = mapOf(
            20 to "FTP-Data",
            21 to "FTP",
            22 to "SSH",
            23 to "Telnet",
            25 to "SMTP",
            53 to "DNS",
            69 to "TFTP",
            80 to "HTTP",
            88 to "Kerberos",
            110 to "POP3",
            111 to "RPCbind",
            123 to "NTP",
            135 to "MSRPC",
            137 to "NetBIOS-NS",
            139 to "NetBIOS-SSN",
            143 to "IMAP",
            161 to "SNMP",
            389 to "LDAP",
            443 to "HTTPS",
            445 to "SMB",
            465 to "SMTPS",
            514 to "Syslog",
            587 to "SMTP-Submission",
            636 to "LDAPS",
            873 to "Rsync",
            993 to "IMAPS",
            995 to "POP3S",
            1080 to "SOCKS",
            1433 to "MSSQL",
            1521 to "Oracle-DB",
            2049 to "NFS",
            2181 to "ZooKeeper",
            2375 to "Docker-API",
            2376 to "Docker-TLS",
            3000 to "HTTP-Alt",
            3306 to "MySQL",
            3389 to "RDP",
            4443 to "HTTPS-Alt",
            5000 to "HTTP-Dev",
            5432 to "PostgreSQL",
            5601 to "Kibana",
            5900 to "VNC",
            5984 to "CouchDB",
            6379 to "Redis",
            7001 to "WebLogic",
            8000 to "HTTP-Alt",
            8080 to "HTTP-Proxy",
            8081 to "HTTP-Alt",
            8443 to "HTTPS-Alt",
            8888 to "HTTP-Alt",
            9000 to "HTTP-Alt",
            9090 to "Prometheus/Admin",
            9200 to "Elasticsearch",
            11211 to "Memcached",
            27017 to "MongoDB"
        )
    }
}
