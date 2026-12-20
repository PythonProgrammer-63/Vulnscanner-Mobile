package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.ScanProfile
import com.example.model.ScanSettings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "vulnscan_settings")

class SettingsRepository(private val context: Context) {

    private object Keys {
        val CONCURRENCY_LIMIT = intPreferencesKey("concurrency_limit")
        val SOCKET_TIMEOUT_MS = intPreferencesKey("socket_timeout_ms")
        val RATE_LIMIT_DELAY_MS = longPreferencesKey("rate_limit_delay_ms")
        val ALLOW_PRIVATE_TARGETS = booleanPreferencesKey("allow_private_targets")
        val DEFAULT_PROFILE = stringPreferencesKey("default_profile")
        val BACKEND_API_URL = stringPreferencesKey("backend_api_url")
    }

    val settingsFlow: Flow<ScanSettings> = context.dataStore.data.map { prefs ->
        ScanSettings(
            concurrencyLimit = prefs[Keys.CONCURRENCY_LIMIT] ?: 24,
            socketTimeoutMs = prefs[Keys.SOCKET_TIMEOUT_MS] ?: 1500,
            rateLimitDelayMs = prefs[Keys.RATE_LIMIT_DELAY_MS] ?: 10L,
            allowPrivateNetworkTargets = prefs[Keys.ALLOW_PRIVATE_TARGETS] ?: false,
            defaultProfile = prefs[Keys.DEFAULT_PROFILE]?.let {
                runCatching { ScanProfile.valueOf(it) }.getOrNull()
            } ?: ScanProfile.STANDARD,
            backendApiUrl = prefs[Keys.BACKEND_API_URL] ?: ""
        )
    }

    suspend fun updateSettings(update: (ScanSettings) -> ScanSettings) {
        context.dataStore.edit { prefs ->
            val current = ScanSettings(
                concurrencyLimit = prefs[Keys.CONCURRENCY_LIMIT] ?: 24,
                socketTimeoutMs = prefs[Keys.SOCKET_TIMEOUT_MS] ?: 1500,
                rateLimitDelayMs = prefs[Keys.RATE_LIMIT_DELAY_MS] ?: 10L,
                allowPrivateNetworkTargets = prefs[Keys.ALLOW_PRIVATE_TARGETS] ?: false,
                defaultProfile = prefs[Keys.DEFAULT_PROFILE]?.let {
                    runCatching { ScanProfile.valueOf(it) }.getOrNull()
                } ?: ScanProfile.STANDARD,
                backendApiUrl = prefs[Keys.BACKEND_API_URL] ?: ""
            )
            val next = update(current)
            prefs[Keys.CONCURRENCY_LIMIT] = next.concurrencyLimit.coerceIn(4, 48)
            prefs[Keys.SOCKET_TIMEOUT_MS] = next.socketTimeoutMs.coerceIn(500, 5000)
            prefs[Keys.RATE_LIMIT_DELAY_MS] = next.rateLimitDelayMs.coerceIn(0L, 250L)
            prefs[Keys.ALLOW_PRIVATE_TARGETS] = next.allowPrivateNetworkTargets
            prefs[Keys.DEFAULT_PROFILE] = next.defaultProfile.name
            prefs[Keys.BACKEND_API_URL] = next.backendApiUrl.trim()
        }
    }
}
