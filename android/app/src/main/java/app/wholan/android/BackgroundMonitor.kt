package app.wholan.android

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import app.wholan.android.core.LanPermissionGate
import app.wholan.android.core.LanReconCoordinator
import app.wholan.android.core.LanScanLaunchResult
import app.wholan.android.core.OfflineOuiLookup
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import uniffi.wholan_core.FusedDevice
import uniffi.wholan_core.ScanCallback
import uniffi.wholan_core.ScanDelta

enum class MonitorInterval(val label: String, val millis: Long) {
    OFF("Off", 0L),
    MIN_15("15 min", 15L * 60_000L),
    HOUR_1("1 hour", 60L * 60_000L),
    HOUR_6("6 hours", 6L * 60L * 60_000L),
    ;

    companion object {
        fun fromMillis(millis: Long?): MonitorInterval =
            entries.find { it.millis == millis } ?: OFF
    }
}

internal object BackgroundMonitor {
    private const val JOB_ID = 4101
    private const val CHANNEL_ID = "wholan_monitor"
    private const val PREFS = "monitor_prefs"
    private const val KEY_SHIZUKU = "shizuku_opt_in"

    fun savedInterval(context: Context): MonitorInterval {
        val scheduler = context.applicationContext.getSystemService(JobScheduler::class.java)
        return MonitorInterval.fromMillis(scheduler?.getPendingJob(JOB_ID)?.intervalMillis)
    }

    fun setInterval(context: Context, interval: MonitorInterval): Boolean {
        val app = context.applicationContext
        val scheduler = app.getSystemService(JobScheduler::class.java) ?: return false
        if (interval == MonitorInterval.OFF) {
            scheduler.cancel(JOB_ID)
            return true
        }
        val info = JobInfo.Builder(JOB_ID, ComponentName(app, BackgroundScanJobService::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
            .setPeriodic(interval.millis)
            .build()
        return try {
            scheduler.schedule(info) == JobScheduler.RESULT_SUCCESS
        } catch (_: IllegalStateException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun savedShizukuOptIn(context: Context): Boolean =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_SHIZUKU, false)

    fun setShizukuOptIn(context: Context, enabled: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_SHIZUKU, enabled).apply()
    }

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.applicationContext.getSystemService(PowerManager::class.java) ?: return false
        return pm.isIgnoringBatteryOptimizations(context.applicationContext.packageName)
    }

    fun batterySettingsIntent(context: Context): Intent =
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    fun notifyNewOrCameraDevices(context: Context, newCount: Int, cameraCount: Int, gateway: String) {
        if (newCount <= 0 && cameraCount <= 0) return
        val app = context.applicationContext
        if (Build.VERSION.SDK_INT >= 33 &&
            app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = app.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Background LAN monitor",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Alerts when new or camera-flagged devices appear on a monitored Wi-Fi network."
        }
        nm.createNotificationChannel(channel)

        val openIntent = Intent(app, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(app, 0, openIntent, PendingIntent.FLAG_IMMUTABLE)
        val summary = buildList {
            if (newCount > 0) add("$newCount new")
            if (cameraCount > 0) add("$cameraCount camera-flagged")
        }.joinToString(", ")

        val notification = android.app.Notification.Builder(app, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_radar)
            .setContentTitle("WhoLan · $gateway")
            .setContentText("Detected $summary device(s) on local network.")
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()
        nm.notify(JOB_ID, notification)
    }
}

class BackgroundScanJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val coordinator = LanReconCoordinator()

    override fun onStartJob(params: JobParameters): Boolean {
        val context = applicationContext
        if (!LanPermissionGate.evaluate(context).canScanLan) {
            return false
        }
        job = scope.launch {
            try {
                val latestDevices = ArrayList<FusedDevice>()
                val shizukuOptIn = BackgroundMonitor.savedShizukuOptIn(context)
                val outcome = OfflineOuiLookup(context).use { oui ->
                    coordinator.scanActiveLan(context, oui, shizukuOptIn, object : ScanCallback {
                        override fun onScanDelta(delta: ScanDelta) {
                            if (delta.isComplete || delta.devices.isNotEmpty()) {
                                synchronized(latestDevices) {
                                    latestDevices.clear()
                                    latestDevices.addAll(delta.devices)
                                }
                            }
                        }
                    })
                }
                if (outcome is LanScanLaunchResult.Completed && outcome.activeInterface.gatewayIp != null) {
                    val key = NetworkKey.of(
                        outcome.activeInterface.gatewayIp,
                        outcome.activeInterface.networkCidr,
                    )
                    val db = WholanDatabase.open(context)
                    try {
                        val inv = db.inventory()
                        val prior = inv.observe().first()
                            .firstOrNull { it.gateway == key.gateway && it.subnet == key.subnet }
                        val saved = prior?.let { parseInventory(key, it.latest).associateBy(InventoryDevice::address) }.orEmpty()
                        val rows = latestDevices.distinctBy { it.ip }.map { item ->
                            val existing = saved[item.ip]
                            val camera = existing?.camera == true ||
                                item.category.name.contains("CAMERA", true) ||
                                item.cameraEvidence.isNotEmpty()
                            InventoryDevice(
                                address = item.ip,
                                label = existing?.label ?: item.displayName.ifBlank { item.ip },
                                camera = camera,
                                mac = item.mac ?: existing?.mac,
                                vendor = item.brand ?: existing?.vendor,
                                ports = item.openPorts.map { it.toInt() },
                                rttMs = item.rttMs?.toInt(),
                            )
                        }
                        if (rows.isNotEmpty()) {
                            val report = inv.record(key, rows, System.currentTimeMillis())
                            BackgroundMonitor.notifyNewOrCameraDevices(
                                context,
                                report.newCount,
                                report.cameraCount,
                                key.gateway,
                            )
                        }
                    } finally {
                        db.close()
                    }
                }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        coordinator.cancelActiveScan()
        job?.cancel()
        return true
    }
}
