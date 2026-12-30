package org.golang.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.system.OsConstants
import net.d7z.waysplice.R
import java.lang.ref.WeakReference
import java.net.Inet6Address
import java.util.Locale

class ForwardService : Service() {
    private val session by lazy { NetworkSession(this) }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) =
        session.start(intent, startId)

    override fun onDestroy() {
        session.destroy()
        super.onDestroy()
    }
}

internal class NetworkSession(private val service: Service) {
    companion object {
        const val VPN_CHANNEL = "vpn"
        const val FORWARD_CHANNEL = "forward"
        @Volatile private var current: WeakReference<NetworkSession>? = null
        var language = ""
            set(value) {
                if (field == value) return
                field = value
                active?.refreshNotification()
            }
        val active get() = current?.get()
        val tunnel get() = active?.service as? MeshVPN

        fun localized(context: Context): Context {
            if (language.isEmpty()) return context
            val config = Configuration(context.resources.configuration)
            config.setLocale(Locale.forLanguageTag(language))
            return context.createConfigurationContext(config)
        }
    }

    private var name = ""
    private val vpn = service is VpnService
    private val main = Handler(Looper.getMainLooper())
    private val manager = service.getSystemService(ConnectivityManager::class.java)
    private val networks = mutableSetOf<Network>()
    @Volatile private var session = 0
    @Volatile var uplink: Network? = null
        private set

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            networks.add(network)
            update()
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (network == uplink && session != 0) WayspliceActivity.event(session, 3)
        }

        override fun onLost(network: Network) {
            networks.remove(network)
            update()
        }

        private fun update() {
            val next = manager.activeNetwork?.takeIf { it in networks } ?: networks.lastOrNull()
            if (next == uplink) return
            uplink = next
            if (session != 0) WayspliceActivity.event(session, 2)
        }
    }

    init {
        uplink = manager.activeNetwork?.takeIf {
            !vpn || manager.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        }
        if (vpn) {
            uplink?.let { networks.add(it) }
            manager.registerNetworkCallback(NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), callback, main)
        } else {
            manager.registerDefaultNetworkCallback(callback, main)
        }
    }

    fun start(intent: Intent?, startId: Int): Int {
        val id = intent?.getIntExtra("id", 0) ?: 0
        if (intent?.action == "disconnect" || id == 0 || id != WayspliceActivity.pending) {
            if (session == 0) service.stopSelf(startId) else if (intent?.action == "disconnect") stop(id)
            return Service.START_NOT_STICKY
        }
        session = id
        current = WeakReference(this)
        name = intent?.getStringExtra("name").orEmpty()
        try {
            service.startForeground(id, notification(id))
            WayspliceActivity.event(id, 1)
        } catch (_: RuntimeException) {
            stop(id)
        }
        return Service.START_NOT_STICKY
    }

    fun uplinkIPv6(): String? {
        val network = uplink ?: return null
        if (manager.getNetworkCapabilities(network)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) != true) return null
        val link = manager.getLinkProperties(network) ?: return null
        if (link.routes.none { it.isDefaultRoute && it.destination.address is Inet6Address }) return null
        val unavailable = OsConstants.IFA_F_TENTATIVE or OsConstants.IFA_F_DADFAILED or OsConstants.IFA_F_DEPRECATED
        return link.linkAddresses.asSequence().filter {
            it.address is Inet6Address && (it.address.address[0].toInt() and 0xe0) == 0x20 &&
                (it.flags and unavailable) == 0
        }.minByOrNull { it.flags and OsConstants.IFA_F_TEMPORARY }?.address?.hostAddress
    }

    fun refreshNotification() {
        val id = session
        if (id == 0) return
        val notifications = service.getSystemService(NotificationManager::class.java)
        if (notifications.areNotificationsEnabled()) {
            try {
                notifications.notify(id, notification(id))
            } catch (_: SecurityException) {
                // Permission can be revoked between checking and posting.
            }
        }
    }

    private fun notification(id: Int): Notification {
        val context = localized(service)
        val title = if (vpn) "VPN" else context.getString(R.string.forwarding)
        val contentTitle = if (name.isNotEmpty()) "Waysplice $title · $name" else "Waysplice $title"
        val channel = if (vpn) VPN_CHANNEL else FORWARD_CHANNEL
        service.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(channel, title, NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(service, 0, Intent(service, WayspliceActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val close = PendingIntent.getService(service, id, Intent(service, service.javaClass)
            .setAction("disconnect").putExtra("id", id), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(service, channel).setSmallIcon(R.drawable.ic_vpn)
            .setContentTitle(contentTitle).setOngoing(true).setOnlyAlertOnce(true).setContentIntent(open)
            .addAction(Notification.Action.Builder(null, context.getString(R.string.disconnect), close).build()).build()
    }

    fun stop(id: Int) {
        if (session != id || id == 0) return
        session = 0
        WayspliceActivity.event(id, 0)
        service.stopForeground(Service.STOP_FOREGROUND_REMOVE)
        service.stopSelf()
    }

    fun revoke() {
        val id = session
        main.post { stop(id) }
    }

    fun destroy() {
        manager.unregisterNetworkCallback(callback)
        if (active === this) current = null
        val id = session
        session = 0
        if (id != 0) WayspliceActivity.event(id, 0)
    }
}
