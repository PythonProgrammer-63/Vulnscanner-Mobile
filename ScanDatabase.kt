package com.example.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Transaction
import com.example.model.ConfidenceLevel
import com.example.model.HttpHeaderSummary
import com.example.model.PortScanResult
import com.example.model.ScanProfile
import com.example.model.ScanReport
import com.example.model.ScanStatus
import com.example.model.Severity
import com.example.model.TlsAssessmentSummary
import com.example.model.VulnerabilityFinding
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject

@Entity(tableName = "scans")
data class ScanEntity(
    @PrimaryKey val id: String,
    val targetDisplay: String,
    val normalizedHost: String,
    val resolvedIp: String,
    val profileName: String,
    val statusName: String,
    val startedAtMillis: Long,
    val completedAtMillis: Long,
    val securityScore: Int,
    val totalPortsScanned: Int,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val infoCount: Int,
    val tlsJson: String?,
    val httpJson: String?,
    val auditNote: String
)

@Entity(
    tableName = "findings",
    foreignKeys = [
        ForeignKey(
            entity = ScanEntity::class,
            parentColumns = ["id"],
            childColumns = ["scanId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("scanId")]
)
data class FindingEntity(
    @PrimaryKey val id: String,
    val scanId: String,
    val title: String,
    val severityName: String,
    val confidenceName: String,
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
    val referenceUrlsJoined: String
)

@Entity(
    tableName = "open_ports",
    foreignKeys = [
        ForeignKey(
            entity = ScanEntity::class,
            parentColumns = ["id"],
            childColumns = ["scanId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index("scanId")]
)
data class OpenPortEntity(
    @PrimaryKey(autoGenerate = true) val rowId: Long = 0,
    val scanId: String,
    val port: Int,
    val serviceName: String,
    val detectedProduct: String?,
    val detectedVersion: String?,
    val banner: String,
    val latencyMs: Long,
    val isTlsLikely: Boolean
)

data class ScanWithDetails(
    @androidx.room.Embedded val scan: ScanEntity,
    @androidx.room.Relation(parentColumn = "id", entityColumn = "scanId")
    val findings: List<FindingEntity>,
    @androidx.room.Relation(parentColumn = "id", entityColumn = "scanId")
    val openPorts: List<OpenPortEntity>
)

@Dao
interface ScanDao {
    @Transaction
    @Query("SELECT * FROM scans ORDER BY completedAtMillis DESC")
    fun observeAllScans(): Flow<List<ScanWithDetails>>

    @Transaction
    @Query("SELECT * FROM scans WHERE id = :scanId LIMIT 1")
    fun observeScanById(scanId: String): Flow<ScanWithDetails?>

    @Transaction
    @Query("SELECT * FROM scans WHERE id = :scanId LIMIT 1")
    suspend fun getScanById(scanId: String): ScanWithDetails?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScan(scan: ScanEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertFindings(findings: List<FindingEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOpenPorts(ports: List<OpenPortEntity>)

    @Transaction
    suspend fun saveCompleteScan(
        scan: ScanEntity,
        findings: List<FindingEntity>,
        openPorts: List<OpenPortEntity>
    ) {
        insertScan(scan)
        if (findings.isNotEmpty()) insertFindings(findings)
        if (openPorts.isNotEmpty()) insertOpenPorts(openPorts)
    }

    @Query("DELETE FROM scans WHERE id = :scanId")
    suspend fun deleteScanById(scanId: String)

    @Query("DELETE FROM scans")
    suspend fun clearAllScans()
}

@Database(
    entities = [ScanEntity::class, FindingEntity::class, OpenPortEntity::class],
    version = 2,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun scanDao(): ScanDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        private val MIGRATION_1_2 = object : androidx.room.migration.Migration(1, 2) {
            override fun migrate(db: androidx.sqlite.db.SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE findings ADD COLUMN attackScenario TEXT NOT NULL DEFAULT ''")
            }
        }

        fun getInstance(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "vulnscan_history.db"
                )
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}

class ScanRepository(private val scanDao: ScanDao) {

    fun observeAllReports(): Flow<List<ScanReport>> =
        scanDao.observeAllScans().map { list -> list.map { it.toDomain() } }

    fun observeReport(scanId: String): Flow<ScanReport?> =
        scanDao.observeScanById(scanId).map { it?.toDomain() }

    suspend fun getReport(scanId: String): ScanReport? =
        scanDao.getScanById(scanId)?.toDomain()

    suspend fun saveReport(report: ScanReport) {
        val scanEntity = ScanEntity(
            id = report.id,
            targetDisplay = report.targetDisplay,
            normalizedHost = report.normalizedHost,
            resolvedIp = report.resolvedIp,
            profileName = report.profile.name,
            statusName = report.status.name,
            startedAtMillis = report.startedAtMillis,
            completedAtMillis = report.completedAtMillis,
            securityScore = report.securityScore,
            totalPortsScanned = report.totalPortsScanned,
            criticalCount = report.criticalCount,
            highCount = report.highCount,
            mediumCount = report.mediumCount,
            lowCount = report.lowCount,
            infoCount = report.infoCount,
            tlsJson = report.tlsSummary?.toJsonString(),
            httpJson = report.httpSummary?.toJsonString(),
            auditNote = report.auditNote
        )

        val findingEntities = report.findings.map { f ->
            FindingEntity(
                id = f.id,
                scanId = report.id,
                title = f.title,
                severityName = f.severity.name,
                confidenceName = f.confidence.name,
                cvssScore = f.cvssScore,
                cvssVector = f.cvssVector,
                affectedEndpoint = f.affectedEndpoint,
                cweId = f.cweId,
                owaspCategory = f.owaspCategory,
                detectionMethod = f.detectionMethod,
                evidence = f.evidence,
                technicalExplanation = f.technicalExplanation,
                attackScenario = f.attackScenario,
                potentialImpact = f.potentialImpact,
                remediation = f.remediation,
                referenceUrlsJoined = f.referenceUrls.joinToString("\n")
            )
        }

        val portEntities = report.openPorts.map { p ->
            OpenPortEntity(
                scanId = report.id,
                port = p.port,
                serviceName = p.serviceName,
                detectedProduct = p.detectedProduct,
                detectedVersion = p.detectedVersion,
                banner = p.banner,
                latencyMs = p.latencyMs,
                isTlsLikely = p.isTlsLikely
            )
        }

        scanDao.saveCompleteScan(scanEntity, findingEntities, portEntities)
    }

    suspend fun deleteReport(scanId: String) = scanDao.deleteScanById(scanId)

    suspend fun clearHistory() = scanDao.clearAllScans()

    private fun ScanWithDetails.toDomain(): ScanReport {
        return ScanReport(
            id = scan.id,
            targetDisplay = scan.targetDisplay,
            normalizedHost = scan.normalizedHost,
            resolvedIp = scan.resolvedIp,
            profile = runCatching { ScanProfile.valueOf(scan.profileName) }.getOrDefault(ScanProfile.STANDARD),
            status = runCatching { ScanStatus.valueOf(scan.statusName) }.getOrDefault(ScanStatus.COMPLETED),
            startedAtMillis = scan.startedAtMillis,
            completedAtMillis = scan.completedAtMillis,
            securityScore = scan.securityScore,
            openPorts = openPorts.sortedBy { it.port }.map { p ->
                PortScanResult(
                    port = p.port,
                    isOpen = true,
                    serviceName = p.serviceName,
                    detectedProduct = p.detectedProduct,
                    detectedVersion = p.detectedVersion,
                    banner = p.banner,
                    latencyMs = p.latencyMs,
                    isTlsLikely = p.isTlsLikely
                )
            },
            findings = findings.map { f ->
                VulnerabilityFinding(
                    id = f.id,
                    title = f.title,
                    severity = runCatching { Severity.valueOf(f.severityName) }.getOrDefault(Severity.INFORMATIONAL),
                    confidence = runCatching { ConfidenceLevel.valueOf(f.confidenceName) }.getOrDefault(ConfidenceLevel.POTENTIAL),
                    cvssScore = f.cvssScore,
                    cvssVector = f.cvssVector,
                    affectedEndpoint = f.affectedEndpoint,
                    cweId = f.cweId,
                    owaspCategory = f.owaspCategory,
                    detectionMethod = f.detectionMethod,
                    evidence = f.evidence,
                    technicalExplanation = f.technicalExplanation,
                    attackScenario = f.attackScenario,
                    potentialImpact = f.potentialImpact,
                    remediation = f.remediation,
                    referenceUrls = f.referenceUrlsJoined.lines().filter { it.isNotBlank() }
                )
            }.sortedWith(compareByDescending<VulnerabilityFinding> { it.severity.weight }.thenByDescending { it.cvssScore }),
            tlsSummary = scan.tlsJson?.let { tlsFromJson(it) },
            httpSummary = scan.httpJson?.let { httpFromJson(it) },
            totalPortsScanned = scan.totalPortsScanned,
            auditNote = scan.auditNote
        )
    }
}

private fun TlsAssessmentSummary.toJsonString(): String = JSONObject().apply {
    put("testedHost", testedHost)
    put("port", port)
    put("isTlsAvailable", isTlsAvailable)
    put("negotiatedProtocol", negotiatedProtocol)
    put("cipherSuite", cipherSuite)
    put("certificateSubject", certificateSubject)
    put("certificateIssuer", certificateIssuer)
    put("validFromMillis", validFromMillis)
    put("validUntilMillis", validUntilMillis)
    put("daysUntilExpiry", daysUntilExpiry)
    put("hostnameMatches", hostnameMatches)
    put("chainTrusted", chainTrusted)
    put("supportsDeprecatedProtocols", JSONArray(supportsDeprecatedProtocols))
    put("errorMessage", errorMessage)
}.toString()

private fun tlsFromJson(raw: String): TlsAssessmentSummary? = runCatching {
    val obj = JSONObject(raw)
    val depArr = obj.optJSONArray("supportsDeprecatedProtocols") ?: JSONArray()
    val depList = (0 until depArr.length()).mapNotNull { depArr.optString(it).takeIf { s -> s.isNotBlank() } }
    TlsAssessmentSummary(
        testedHost = obj.getString("testedHost"),
        port = obj.getInt("port"),
        isTlsAvailable = obj.getBoolean("isTlsAvailable"),
        negotiatedProtocol = obj.optString("negotiatedProtocol").takeIf { it.isNotBlank() && it != "null" },
        cipherSuite = obj.optString("cipherSuite").takeIf { it.isNotBlank() && it != "null" },
        certificateSubject = obj.optString("certificateSubject").takeIf { it.isNotBlank() && it != "null" },
        certificateIssuer = obj.optString("certificateIssuer").takeIf { it.isNotBlank() && it != "null" },
        validFromMillis = if (obj.has("validFromMillis") && !obj.isNull("validFromMillis")) obj.getLong("validFromMillis") else null,
        validUntilMillis = if (obj.has("validUntilMillis") && !obj.isNull("validUntilMillis")) obj.getLong("validUntilMillis") else null,
        daysUntilExpiry = if (obj.has("daysUntilExpiry") && !obj.isNull("daysUntilExpiry")) obj.getLong("daysUntilExpiry") else null,
        hostnameMatches = obj.optBoolean("hostnameMatches", true),
        chainTrusted = obj.optBoolean("chainTrusted", true),
        supportsDeprecatedProtocols = depList,
        errorMessage = obj.optString("errorMessage").takeIf { it.isNotBlank() && it != "null" }
    )
}.getOrNull()

private fun HttpHeaderSummary.toJsonString(): String = JSONObject().apply {
    put("probedUrl", probedUrl)
    put("statusCode", statusCode)
    put("redirectsToHttps", redirectsToHttps)
    put("finalUrl", finalUrl)
    put("serverHeader", serverHeader)
    put("poweredByHeader", poweredByHeader)
    put("presentSecurityHeaders", JSONArray(presentSecurityHeaders))
    put("missingSecurityHeaders", JSONArray(missingSecurityHeaders))
    put("cookieIssues", JSONArray(cookieIssues))
    put("errorMessage", errorMessage)
}.toString()

private fun httpFromJson(raw: String): HttpHeaderSummary? = runCatching {
    val obj = JSONObject(raw)
    fun JSONArray?.toStrList(): List<String> = if (this == null) emptyList() else (0 until length()).map { optString(it) }
    HttpHeaderSummary(
        probedUrl = obj.getString("probedUrl"),
        statusCode = if (obj.has("statusCode") && !obj.isNull("statusCode")) obj.getInt("statusCode") else null,
        redirectsToHttps = obj.optBoolean("redirectsToHttps", false),
        finalUrl = obj.optString("finalUrl").takeIf { it.isNotBlank() && it != "null" },
        serverHeader = obj.optString("serverHeader").takeIf { it.isNotBlank() && it != "null" },
        poweredByHeader = obj.optString("poweredByHeader").takeIf { it.isNotBlank() && it != "null" },
        presentSecurityHeaders = obj.optJSONArray("presentSecurityHeaders").toStrList(),
        missingSecurityHeaders = obj.optJSONArray("missingSecurityHeaders").toStrList(),
        cookieIssues = obj.optJSONArray("cookieIssues").toStrList(),
        errorMessage = obj.optString("errorMessage").takeIf { it.isNotBlank() && it != "null" }
    )
}.getOrNull()
