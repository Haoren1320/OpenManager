/*
 * Copyright (c) 2026 OpenManager
 * All Rights Reserved.
 */

package me.zhanghai.android.files.appmanager.firewall

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.SystemClock

/** One UID with its apps: the network of those that share it cannot be told apart. */
class NetworkApp(
    val uid: Int,
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val packageCount: Int,
    val version: Long
)

/** The installed apps that can use the network, by UID. */
class FirewallApps private constructor(
    val byUid: Map<Int, NetworkApp>,
    val packages: List<FirewallVpnPolicy.App>,
    val uidOfPackage: Map<String, Int>
) {
    companion object {
        private const val KEPT_MS = 60_000L

        @Volatile
        private var last: Pair<Long, FirewallApps>? = null

        fun forget() {
            last = null
        }

        /** Blocking. Kept for a minute: Android takes a while with the names of hundreds of apps. */
        fun load(context: Context): FirewallApps {
            val now = SystemClock.elapsedRealtime()
            last?.let { (time, apps) -> if (now - time < KEPT_MS) return apps }
            val manager = context.packageManager
            val all = manager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            val withNetwork = all.filter { it.requestedPermissions?.contains(Manifest.permission.INTERNET) == true }
                .mapNotNull { info -> info.applicationInfo?.let { info to it } }
            val byUid = withNetwork.groupBy { (_, app) -> app.uid }.mapValues { (uid, own) ->
                // The one that gives its name to the others is the one with an icon to open it.
                val (info, app) = own.firstOrNull { it.first.packageName == "android" }
                    ?: own.firstOrNull { own.size > 1 && manager.getLaunchIntentForPackage(it.first.packageName) != null }
                    ?: own.first()
                NetworkApp(
                    uid = uid,
                    packageName = info.packageName,
                    label = runCatching { app.loadLabel(manager).toString() }.getOrDefault(info.packageName),
                    isSystem = app.flags and ApplicationInfo.FLAG_SYSTEM != 0,
                    packageCount = own.size,
                    version = info.lastUpdateTime
                )
            }
            val apps = FirewallApps(
                byUid = byUid,
                packages = withNetwork.map { (info, app) -> FirewallVpnPolicy.App(info.packageName, app.uid) },
                uidOfPackage = all.mapNotNull { info -> info.applicationInfo?.let { info.packageName to it.uid } }.toMap()
            )
            // Android may answer with nothing for a moment: that must not wipe the rules out.
            if (apps.uidOfPackage.isEmpty()) error("No installed apps")
            last = now to apps
            return apps
        }
    }
}
