package com.example.scanner

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.example.MainActivity

/**
 * Foreground service keeping authorized security scans alive reliably
 * with a live progress notification and user cancellation action.
 */
class ScanForegroundService : Service() {

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                ScanCoordinator.cancelActiveScan()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_UPDATE -> {
                val target = intent.getStringExtra(EXTRA_TARGET) ?: "Target"
                val phase = intent.getStringExtra(EXTRA_PHASE) ?: "Scanning..."
                val progress = intent.getIntExtra(EXTRA_PROGRESS, 0)
                val notification = buildNotification(target, phase, progress)
                val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                manager.notify(NOTIFICATION_ID, notification)
            }
            else -> {
                val target = intent?.getStringExtra(EXTRA_TARGET) ?: "Authorized Target"
                val notification = buildNotification(target, "Initializing scan engine...", 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Vulnerability Scan Progress",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows active authorized network and web security scan progress"
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(target: String, phase: String, progressPercent: Int): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val stopIntent = Intent(this, ScanForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("VulnScan: $target")
            .setContentText(phase)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, progressPercent.coerceIn(0, 100), progressPercent == 0)
            .setContentIntent(openPending)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Cancel", stopPending)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "vulnscan_progress_channel"
        const val NOTIFICATION_ID = 4102
        const val ACTION_START = "com.example.scanner.ACTION_START"
        const val ACTION_UPDATE = "com.example.scanner.ACTION_UPDATE"
        const val ACTION_STOP = "com.example.scanner.ACTION_STOP"
        const val EXTRA_TARGET = "extra_target"
        const val EXTRA_PHASE = "extra_phase"
        const val EXTRA_PROGRESS = "extra_progress"

        fun start(context: Context, target: String) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_TARGET, target)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun update(context: Context, target: String, phase: String, progress: Int) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_UPDATE
                putExtra(EXTRA_TARGET, target)
                putExtra(EXTRA_PHASE, phase)
                putExtra(EXTRA_PROGRESS, progress)
            }
            runCatching { context.startService(intent) }
        }

        fun stop(context: Context) {
            val intent = Intent(context, ScanForegroundService::class.java)
            context.stopService(intent)
        }
    }
}
