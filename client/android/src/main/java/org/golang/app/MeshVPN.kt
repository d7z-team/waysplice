package org.golang.app

import android.content.Intent
import android.net.VpnService
import org.json.JSONObject

class MeshVPN : VpnService() {
    private val session by lazy { NetworkSession(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int) =
        session.start(intent, startId)

    fun open(plan: JSONObject): Int {
        val b = Builder().setSession("Waysplice").setMtu(plan.getInt("MTU")).setBlocking(false)
        for (family in listOf("IPv4", "IPv6")) {
            val (ip, bits) = plan.getString(family).split("/")
            b.addAddress(ip, bits.toInt())
        }
        plan.optJSONArray("AnycastIPs")?.let { ips ->
            for (i in 0 until ips.length()) {
                val ip = ips.getString(i)
                b.addAddress(ip, if (':' in ip) 128 else 32)
            }
        }
        val routes = plan.getJSONArray("Routes")
        for (i in 0 until routes.length()) {
            val (ip, bits) = routes.getString(i).split("/")
            b.addRoute(ip, bits.toInt())
        }
        plan.optJSONArray("Servers")?.let { servers ->
            for (i in 0 until servers.length()) b.addDnsServer(servers.getString(i))
        }
        plan.optJSONArray("Search")?.let { domains ->
            for (i in 0 until domains.length()) b.addSearchDomain(domains.getString(i))
        }
        session.uplink?.let { b.setUnderlyingNetworks(arrayOf(it)) }
        return checkNotNull(b.establish()).detachFd()
    }

    override fun onRevoke() = session.revoke()

    override fun onDestroy() {
        session.destroy()
        super.onDestroy()
    }
}
