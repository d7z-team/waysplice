package org.golang.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import net.d7z.waysplice.R
import org.json.JSONObject

internal class BackgroundSettings(private val activity: Activity) {
    companion object {
        const val REQUEST = 101
    }

    private var notificationRequested = false

    fun status(): JSONObject = with(activity) {
        val power = getSystemService(PowerManager::class.java)
        val notifications = getSystemService(NotificationManager::class.java)
        fun enabled(channel: String) = notifications.getNotificationChannel(channel)?.let {
            it.importance != NotificationManager.IMPORTANCE_NONE
        }

        val result = JSONObject()
            .put("BatteryExempt", power.isIgnoringBatteryOptimizations(packageName))
            .put("Notifications", notifications.areNotificationsEnabled())
            .put("VPNNotifications", enabled(NetworkSession.VPN_CHANNEL))
            .put("ForwardNotifications", enabled(NetworkSession.FORWARD_CHANNEL))
        if (Build.VERSION.SDK_INT >= 28) {
            result.put("Restricted", getSystemService(ActivityManager::class.java).isBackgroundRestricted)
        }
        if (Build.VERSION.SDK_INT >= 34) {
            result.put("StandbyRestricted", power.isLowPowerStandbyEnabled && !power.isExemptFromLowPowerStandby)
        }
        result
    }

    fun open(target: String) = with(activity) {
        val pkg = Uri.fromParts("package", packageName, null)
        // Some devices provide only the general settings screen.
        fun launch(intent: Intent): Boolean = try {
            startActivityForResult(intent, REQUEST)
            true
        } catch (_: RuntimeException) {
            false
        }

        when (target) {
            "battery" -> {
                // Users opt in to keep live tunnels and forwarded ports reachable during Doze.
                @SuppressLint("BatteryLife")
                val request = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, pkg)
                if (!getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName) &&
                    launch(request)) return
                if (launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))) return
            }
            "notifications", NetworkSession.VPN_CHANNEL, NetworkSession.FORWARD_CHANNEL -> {
                if (target == "notifications" && Build.VERSION.SDK_INT >= 33 && !notificationRequested &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                    !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
                    notificationRequested = true
                    try {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST)
                        return
                    } catch (_: RuntimeException) {
                        // Fall back to the app notification settings.
                    }
                }
                if (target != "notifications" && launch(Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                        .putExtra(Settings.EXTRA_CHANNEL_ID, target))) return
                if (launch(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, packageName))) return
            }
        }
        if (!launch(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, pkg))) {
            Toast.makeText(NetworkSession.localized(activity), R.string.settings_unavailable, Toast.LENGTH_SHORT).show()
        }
    }
}
