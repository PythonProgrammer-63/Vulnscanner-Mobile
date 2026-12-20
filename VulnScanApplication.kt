package com.example

import android.app.Application
import com.example.data.AppDatabase
import com.example.data.ScanRepository
import com.example.data.SettingsRepository

class VulnScanApplication : Application() {
    val database: AppDatabase by lazy { AppDatabase.getInstance(this) }
    val scanRepository: ScanRepository by lazy { ScanRepository(database.scanDao()) }
    val settingsRepository: SettingsRepository by lazy { SettingsRepository(this) }
}
