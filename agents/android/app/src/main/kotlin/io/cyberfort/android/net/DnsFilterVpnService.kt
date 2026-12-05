package io.cyberfort.android.net

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.VpnService
import android.os.ParcelFileDescriptor
import io.cyberfort.android.R
import io.cyberfort.android.data.ContentStore
import io.cyberfort.core.dns.DnsFilter
import io.cyberfort.core.dns.DomainBlocklist
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicLong

/**
 * Local DNS filter. Only the virtual resolver address is routed into the tunnel, so all other traffic
 * keeps flowing directly and nothing is decrypted. Limits (documented in the README):
 *  - apps that use their own DNS-over-HTTPS or hard-coded resolvers bypass it;
 *  - Android "Private DNS" (DoT) set to a hostname bypasses it;
 *  - only one VPN can be active; Android shows the VPN key icon while it runs.
 */
class DnsFilterVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSelf(); return START_NOT_STICKY }
        startForeground(NOTIFICATION_ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        if (tun == null) start()
        return START_STICKY
    }

    private fun start() {
        val upstream = upstreamDns() ?: InetAddress.getByName("1.1.1.1")
        val blocklist = ContentStore(this).dnsBlocklist()
        val pfd = Builder()
            .setSession("CYBERFORT DNS protection")
            .addAddress(VIRTUAL_CLIENT, 32)
            .addDnsServer(VIRTUAL_DNS)
            .addRoute(VIRTUAL_DNS, 32)
            .setBlocking(true)
            .addDisallowedApplication(packageName)
            .establish() ?: return // user has not granted VPN consent
        tun = pfd
        running = true
        scope.launch { loop(pfd, upstream, blocklist) }
    }

    private fun loop(pfd: ParcelFileDescriptor, upstream: InetAddress, blocklist: DomainBlocklist) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(32_767)
        while (scope.isActive) {
            val n = try { input.read(buf) } catch (_: Exception) { break }
            if (n <= 0) continue
            val pkt = DnsFilter.parseUdp(buf, n) ?: continue
            if (pkt.dstPort != 53) continue
            val q = DnsFilter.parseQuestion(pkt.payload) ?: continue
            queries.incrementAndGet()
            val reply: ByteArray? = if (blocklist.match(q.name) != null) {
                blocked.incrementAndGet()
                DnsFilter.nxdomain(pkt.payload)
            } else {
                forward(pkt.payload, upstream)
            }
            if (reply != null) synchronized(output) { output.write(DnsFilter.buildReply(pkt, reply)) }
        }
    }

    /** Forward over a socket excluded from the VPN with protect(), so the query reaches the real resolver. */
    private fun forward(query: ByteArray, upstream: InetAddress): ByteArray? = runCatching {
        DatagramSocket().use { s ->
            protect(s)
            s.soTimeout = 5_000
            s.send(DatagramPacket(query, query.size, InetSocketAddress(upstream, 53)))
            val resp = DatagramPacket(ByteArray(4096), 4096)
            s.receive(resp)
            resp.data.copyOf(resp.length)
        }
    }.getOrNull()

    private fun upstreamDns(): InetAddress? {
        val cm = getSystemService(ConnectivityManager::class.java)
        val lp: LinkProperties = cm.getLinkProperties(cm.activeNetwork) ?: return null
        return lp.dnsServers.firstOrNull { it.hostAddress != VIRTUAL_DNS }
    }

    private fun notification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notif_channel_service), NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("DNS protection is on")
            .setContentText("Known malicious domains are blocked. Other traffic is not inspected.")
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        running = false
        scope.cancel()
        tun?.close(); tun = null
        super.onDestroy()
    }

    override fun onRevoke() { stopSelf() }

    companion object {
        const val ACTION_STOP = "io.cyberfort.android.STOP_DNS"
        private const val VIRTUAL_CLIENT = "10.111.0.2"
        private const val VIRTUAL_DNS = "10.111.0.1"
        private const val CHANNEL = "protection"
        private const val NOTIFICATION_ID = 7
        @Volatile var running = false
        val queries = AtomicLong()
        val blocked = AtomicLong()
    }
}
