package com.example.data

import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import androidx.core.content.FileProvider
import com.example.model.ScanReport
import com.example.model.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ExportFormat(val extension: String, val mimeType: String, val label: String) {
    PDF("pdf", "application/pdf", "PDF Report"),
    JSON("json", "application/json", "JSON Export"),
    CSV("csv", "text/csv", "CSV Export")
}

object ReportGenerator {

    private val dateFormatter = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US)

    suspend fun generateReportFile(
        context: Context,
        report: ScanReport,
        format: ExportFormat
    ): File = withContext(Dispatchers.IO) {
        val reportsDir = File(context.cacheDir, "reports").apply { mkdirs() }
        val safeHost = report.normalizedHost.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val fileName = "vulnscan_${safeHost}_${report.id.take(8)}.${format.extension}"
        val outFile = File(reportsDir, fileName)

        when (format) {
            ExportFormat.PDF -> writePdf(report, outFile)
            ExportFormat.JSON -> outFile.writeText(buildJson(report))
            ExportFormat.CSV -> outFile.writeText(buildCsv(report))
        }
        outFile
    }

    fun getShareUri(context: Context, file: File): Uri {
        return FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file
        )
    }

    fun createShareIntent(context: Context, file: File, format: ExportFormat): Intent {
        val uri = getShareUri(context, file)
        return Intent(Intent.ACTION_SEND).apply {
            type = format.mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "VulnScan Mobile ${format.label}")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun buildJson(report: ScanReport): String {
        val root = JSONObject().apply {
            put("reportId", report.id)
            put("generatedBy", "VulnScan Mobile")
            put("target", report.targetDisplay)
            put("normalizedHost", report.normalizedHost)
            put("resolvedIp", report.resolvedIp)
            put("profile", report.profile.label)
            put("status", report.status.label)
            put("startedAt", dateFormatter.format(Date(report.startedAtMillis)))
            put("completedAt", dateFormatter.format(Date(report.completedAtMillis)))
            put("securityScore", report.securityScore)
            put("totalPortsScanned", report.totalPortsScanned)
            put("summary", JSONObject().apply {
                put("totalFindings", report.findings.size)
                put("critical", report.criticalCount)
                put("high", report.highCount)
                put("medium", report.mediumCount)
                put("low", report.lowCount)
                put("informational", report.infoCount)
            })
            put("openPorts", JSONArray().apply {
                report.openPorts.forEach { p ->
                    put(JSONObject().apply {
                        put("port", p.port)
                        put("service", p.serviceName)
                        put("product", p.detectedProduct)
                        put("version", p.detectedVersion)
                        put("latencyMs", p.latencyMs)
                        put("banner", p.banner)
                    })
                }
            })
            put("findings", JSONArray().apply {
                report.findings.forEach { f ->
                    put(JSONObject().apply {
                        put("id", f.id)
                        put("title", f.title)
                        put("severity", f.severity.label)
                        put("confidence", f.confidence.label)
                        put("cvssScore", f.cvssScore)
                        put("cvssVector", f.cvssVector)
                        put("affectedEndpoint", f.affectedEndpoint)
                        put("cweId", f.cweId)
                        put("owaspCategory", f.owaspCategory)
                        put("detectionMethod", f.detectionMethod)
                        put("evidence", f.evidence)
                        put("technicalExplanation", f.technicalExplanation)
                        put("attackScenario", f.attackScenario)
                        put("potentialImpact", f.potentialImpact)
                        put("remediation", f.remediation)
                        put("references", JSONArray(f.referenceUrls))
                    })
                }
            })
        }
        return root.toString(2)
    }

    fun buildCsv(report: ScanReport): String {
        val sb = StringBuilder()
        sb.appendLine("Title,Severity,Confidence,CVSS,Affected Endpoint,CWE,OWASP Category,Detection Method,Evidence,Attack Scenario,Remediation")
        for (f in report.findings) {
            sb.appendLine(
                listOf(
                    f.title,
                    f.severity.label,
                    f.confidence.label,
                    f.cvssScore.toString(),
                    f.affectedEndpoint,
                    f.cweId ?: "",
                    f.owaspCategory ?: "",
                    f.detectionMethod,
                    f.evidence,
                    f.attackScenario,
                    f.remediation
                ).joinToString(",") { csvEscape(it) }
            )
        }
        return sb.toString()
    }

    private fun csvEscape(value: String): String {
        val cleaned = value.replace("\r", " ").replace("\n", " | ")
        return "\"" + cleaned.replace("\"", "\"\"") + "\""
    }

    private fun writePdf(report: ScanReport, outFile: File) {
        val pdf = PdfDocument()
        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f
        val contentWidth = pageWidth - margin * 2

        val headerBgPaint = Paint().apply { color = Color.rgb(10, 18, 34) }
        val accentPaint = Paint().apply { color = Color.rgb(0, 229, 255) }
        val titlePaint = Paint().apply {
            color = Color.WHITE
            textSize = 20f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            isAntiAlias = true
        }
        val subtitlePaint = Paint().apply {
            color = Color.rgb(180, 200, 220)
            textSize = 10f
            isAntiAlias = true
        }
        val sectionPaint = Paint().apply {
            color = Color.rgb(15, 23, 42)
            textSize = 13f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
            isAntiAlias = true
        }
        val bodyPaint = Paint().apply {
            color = Color.rgb(30, 41, 59)
            textSize = 10f
            isAntiAlias = true
        }
        val monoPaint = Paint().apply {
            color = Color.rgb(51, 65, 85)
            textSize = 9f
            typeface = Typeface.MONOSPACE
            isAntiAlias = true
        }
        val dividerPaint = Paint().apply {
            color = Color.rgb(203, 213, 225)
            strokeWidth = 1f
        }

        var pageNumber = 1
        var page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
        var canvas: Canvas = page.canvas

        // Cover header band
        canvas.drawRect(0f, 0f, pageWidth.toFloat(), 105f, headerBgPaint)
        canvas.drawRect(0f, 102f, pageWidth.toFloat(), 105f, accentPaint)
        canvas.drawText("VULNSCAN MOBILE — SECURITY ASSESSMENT REPORT", margin, 42f, titlePaint)
        canvas.drawText(
            "Target: ${report.targetDisplay} (${report.resolvedIp})  |  Profile: ${report.profile.label}",
            margin,
            64f,
            subtitlePaint
        )
        canvas.drawText(
            "Scan Date: ${dateFormatter.format(Date(report.completedAtMillis))}  |  Security Score: ${report.securityScore}/100",
            margin,
            82f,
            subtitlePaint
        )

        var y = 132f

        fun ensureSpace(neededHeight: Float) {
            if (y + neededHeight > pageHeight - margin) {
                pdf.finishPage(page)
                pageNumber++
                page = pdf.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
                canvas = page.canvas
                y = margin + 10f
            }
        }

        fun drawWrappedText(text: String, paint: Paint, x: Float, maxWidth: Float, lineHeight: Float) {
            val words = text.replace("\r", "").split(Regex("\\s+"))
            val line = StringBuilder()
            for (word in words) {
                val candidate = if (line.isEmpty()) word else "${line} $word"
                if (paint.measureText(candidate) > maxWidth && line.isNotEmpty()) {
                    ensureSpace(lineHeight)
                    canvas.drawText(line.toString(), x, y, paint)
                    y += lineHeight
                    line.clear()
                    line.append(word)
                } else {
                    line.clear()
                    line.append(candidate)
                }
            }
            if (line.isNotEmpty()) {
                ensureSpace(lineHeight)
                canvas.drawText(line.toString(), x, y, paint)
                y += lineHeight
            }
        }

        // Executive Summary
        canvas.drawText("1. Executive Summary & Vulnerability Statistics", margin, y, sectionPaint)
        y += 18f
        canvas.drawText(
            "Total Findings: ${report.findings.size}   |   Critical: ${report.criticalCount}   |   High: ${report.highCount}   |   Medium: ${report.mediumCount}   |   Low: ${report.lowCount}   |   Info: ${report.infoCount}",
            margin,
            y,
            bodyPaint
        )
        y += 16f
        canvas.drawText(
            "Ports Scanned: ${report.totalPortsScanned}   |   Open TCP Ports Discovered: ${report.openPorts.size}",
            margin,
            y,
            bodyPaint
        )
        y += 14f
        canvas.drawLine(margin, y, pageWidth - margin, y, dividerPaint)
        y += 22f

        // Open Ports
        if (report.openPorts.isNotEmpty()) {
            canvas.drawText("2. Discovered Open Ports & Service Banners", margin, y, sectionPaint)
            y += 16f
            for (port in report.openPorts) {
                ensureSpace(28f)
                val versionPart = listOfNotNull(port.detectedProduct, port.detectedVersion).joinToString(" ")
                val line = "TCP/${port.port} (${port.serviceName}) ${if (versionPart.isNotBlank()) "[$versionPart] " else ""}- ${port.latencyMs} ms"
                canvas.drawText(line, margin, y, monoPaint)
                y += 14f
            }
            y += 10f
            canvas.drawLine(margin, y, pageWidth - margin, y, dividerPaint)
            y += 22f
        }

        // Detailed Findings
        canvas.drawText("3. Detailed Vulnerability Findings & Remediation", margin, y, sectionPaint)
        y += 20f

        if (report.findings.isEmpty()) {
            canvas.drawText("No vulnerabilities identified in the selected scan profile.", margin, y, bodyPaint)
        } else {
            report.findings.forEachIndexed { idx, finding ->
                ensureSpace(85f)
                val sevPaint = Paint(sectionPaint).apply {
                    textSize = 11f
                    color = when (finding.severity) {
                        Severity.CRITICAL -> Color.rgb(220, 38, 38)
                        Severity.HIGH -> Color.rgb(234, 88, 12)
                        Severity.MEDIUM -> Color.rgb(202, 138, 4)
                        Severity.LOW -> Color.rgb(2, 132, 199)
                        Severity.INFORMATIONAL -> Color.rgb(100, 116, 139)
                    }
                }
                canvas.drawText(
                    "${idx + 1}. [${finding.severity.label.uppercase(Locale.US)}] ${finding.title}",
                    margin,
                    y,
                    sevPaint
                )
                y += 15f
                canvas.drawText(
                    "CVSS: ${finding.cvssScore} | Confidence: ${finding.confidence.label} | Endpoint: ${finding.affectedEndpoint} ${finding.cweId?.let { "| $it" } ?: ""}",
                    margin,
                    y,
                    monoPaint
                )
                y += 14f
                if (finding.attackScenario.isNotBlank()) {
                    drawWrappedText("Attack Scenario: ${finding.attackScenario.replace("\n", " ")}", bodyPaint, margin, contentWidth, 13f)
                }
                drawWrappedText("Impact: ${finding.potentialImpact}", bodyPaint, margin, contentWidth, 13f)
                drawWrappedText("Evidence: ${finding.evidence.replace("\n", " ")}", monoPaint, margin, contentWidth, 12f)
                drawWrappedText("How to Secure: ${finding.remediation.replace("\n", " ")}", bodyPaint, margin, contentWidth, 13f)
                y += 8f
                canvas.drawLine(margin, y, pageWidth - margin, y, dividerPaint)
                y += 16f
            }
        }

        pdf.finishPage(page)
        FileOutputStream(outFile).use { stream ->
            pdf.writeTo(stream)
        }
        pdf.close()
    }
}
