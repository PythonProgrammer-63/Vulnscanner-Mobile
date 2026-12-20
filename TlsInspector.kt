package com.example.scanner

import com.example.model.TlsAssessmentSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Inspects TLS/SSL configuration, certificate validity, chain trust, hostname verification,
 * cipher suites, and deprecated protocol support on an authorized target.
 */
class TlsInspector {

    suspend fun inspect(
        host: String,
        port: Int = 443,
        connectTimeoutMs: Int = 3500
    ): TlsAssessmentSummary = withContext(Dispatchers.IO) {
        var observedChain: Array<X509Certificate>? = null
        var chainTrusted = true

        val defaultTrustManager = loadDefaultTrustManager()
        val inspectingTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (!chain.isNullOrEmpty()) {
                    @Suppress("UNCHECKED_CAST")
                    observedChain = chain as Array<X509Certificate>
                }
                if (defaultTrustManager != null && chain != null) {
                    try {
                        defaultTrustManager.checkServerTrusted(chain, authType ?: "RSA")
                    } catch (_: Exception) {
                        chainTrusted = false
                    }
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(inspectingTrustManager), SecureRandom())
        }

        var socket: SSLSocket? = null
        try {
            val factory = sslContext.socketFactory
            socket = (factory.createSocket() as SSLSocket).apply {
                soTimeout = connectTimeoutMs
                // Enable SNI for virtual-hosted HTTPS servers
                val params: SSLParameters = sslParameters
                params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                sslParameters = params
            }
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            socket.startHandshake()

            val session = socket.session
            val protocol = session.protocol
            val cipherSuite = session.cipherSuite

            val leafCert = observedChain?.firstOrNull()
                ?: (session.peerCertificates.firstOrNull() as? X509Certificate)

            val now = System.currentTimeMillis()
            val validFrom = leafCert?.notBefore?.time
            val validUntil = leafCert?.notAfter?.time
            val daysUntilExpiry = validUntil?.let {
                TimeUnit.MILLISECONDS.toDays(it - now)
            }

            val hostnameMatches = if (leafCert != null) {
                runCatching {
                    HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)
                }.getOrDefault(false)
            } else {
                false
            }

            // Probe for deprecated TLSv1 / TLSv1.1 support safely
            val deprecatedSupported = probeDeprecatedProtocols(host, port, connectTimeoutMs)

            TlsAssessmentSummary(
                testedHost = host,
                port = port,
                isTlsAvailable = true,
                negotiatedProtocol = protocol,
                cipherSuite = cipherSuite,
                certificateSubject = leafCert?.subjectX500Principal?.name,
                certificateIssuer = leafCert?.issuerX500Principal?.name,
                validFromMillis = validFrom,
                validUntilMillis = validUntil,
                daysUntilExpiry = daysUntilExpiry,
                hostnameMatches = hostnameMatches,
                chainTrusted = chainTrusted,
                supportsDeprecatedProtocols = deprecatedSupported
            )
        } catch (e: Exception) {
            TlsAssessmentSummary(
                testedHost = host,
                port = port,
                isTlsAvailable = false,
                errorMessage = e.message ?: "TLS handshake failed"
            )
        } finally {
            runCatching { socket?.close() }
        }
    }

    private fun probeDeprecatedProtocols(
        host: String,
        port: Int,
        timeoutMs: Int
    ): List<String> {
        val deprecated = listOf("TLSv1", "TLSv1.1")
        val supported = mutableListOf<String>()
        val permissiveTrust = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })

        for (proto in deprecated) {
            var testSocket: SSLSocket? = null
            try {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, permissiveTrust, SecureRandom())
                val factory: SSLSocketFactory = ctx.socketFactory
                testSocket = (factory.createSocket() as SSLSocket)
                if (proto in testSocket.supportedProtocols) {
                    testSocket.enabledProtocols = arrayOf(proto)
                    testSocket.soTimeout = timeoutMs.coerceAtMost(2000)
                    testSocket.connect(InetSocketAddress(host, port), timeoutMs.coerceAtMost(2000))
                    testSocket.startHandshake()
                    if (testSocket.session.protocol == proto) {
                        supported.add(proto)
                    }
                }
            } catch (_: Exception) {
                // Expected when server properly rejects TLS 1.0 / 1.1
            } finally {
                runCatching { testSocket?.close() }
            }
        }
        return supported
    }

    private fun loadDefaultTrustManager(): X509TrustManager? {
        return runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as java.security.KeyStore?)
            tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }.getOrNull()
    }
}
