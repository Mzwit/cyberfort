package io.cyberfort.core.dns

/**
 * Pure packet logic for the VpnService DNS filter.
 *
 * The app routes only the VPN's virtual DNS server address into the tunnel, so every packet it reads
 * is a DNS query. Blocked names get an NXDOMAIN answer built here; everything else is forwarded to the
 * real resolver over a socket the app protects from the VPN. No TLS is intercepted and no other
 * traffic passes through the tunnel.
 */
object DnsFilter {
    data class UdpPacket(
        val ipVersion: Int,
        val srcAddr: ByteArray,
        val dstAddr: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val payload: ByteArray,
    )

    data class Question(val name: String, val qtype: Int, val id: Int)

    /** Parse an IPv4/IPv6 UDP packet. Returns null for anything else (fragments, TCP, extension headers). */
    fun parseUdp(p: ByteArray, len: Int = p.size): UdpPacket? {
        if (len < 1) return null
        return when ((p[0].toInt() and 0xf0) shr 4) {
            4 -> {
                if (len < 20) return null
                val ihl = (p[0].toInt() and 0x0f) * 4
                val total = u16(p, 2)
                if (ihl < 20 || total > len || total < ihl + 8) return null
                if (p[9].toInt() != 17) return null
                if ((u16(p, 6) and 0x3fff) != 0) return null // fragmented
                udp(4, p.copyOfRange(12, 16), p.copyOfRange(16, 20), p, ihl, total)
            }
            6 -> {
                if (len < 48) return null
                if (p[6].toInt() != 17) return null // next header must be UDP directly
                val total = 40 + u16(p, 4)
                if (total > len) return null
                udp(6, p.copyOfRange(8, 24), p.copyOfRange(24, 40), p, 40, total)
            }
            else -> null
        }
    }

    private fun udp(v: Int, src: ByteArray, dst: ByteArray, p: ByteArray, off: Int, total: Int): UdpPacket? {
        val udpLen = u16(p, off + 4)
        if (udpLen < 8 || off + udpLen > total) return null
        return UdpPacket(v, src, dst, u16(p, off), u16(p, off + 2), p.copyOfRange(off + 8, off + udpLen))
    }

    /** Parse the first question of a DNS query. Returns null if the message is not a standard query. */
    fun parseQuestion(msg: ByteArray): Question? {
        if (msg.size < 12) return null
        val flags = u16(msg, 2)
        if (flags and 0x8000 != 0) return null       // response, not a query
        if ((flags shr 11) and 0xf != 0) return null // opcode != QUERY
        if (u16(msg, 4) < 1) return null
        val labels = ArrayList<String>()
        var i = 12
        var total = 0
        while (true) {
            if (i >= msg.size) return null
            val l = msg[i].toInt() and 0xff
            if (l == 0) { i++; break }
            if (l and 0xc0 != 0) return null // compression is not valid in the first question name
            if (i + 1 + l > msg.size) return null
            total += l + 1
            if (total > 255) return null
            labels += String(msg, i + 1, l, Charsets.ISO_8859_1).lowercase()
            i += 1 + l
        }
        if (i + 4 > msg.size) return null
        return Question(labels.joinToString("."), u16(msg, i), u16(msg, 0))
    }

    /** Build an NXDOMAIN response echoing the query's header and first question. */
    fun nxdomain(query: ByteArray): ByteArray? {
        val q = parseQuestion(query) ?: return null
        var end = 12
        while ((query[end].toInt() and 0xff) != 0) end += 1 + (query[end].toInt() and 0xff)
        end += 1 + 4
        val r = query.copyOf(end)
        val rd = query[2].toInt() and 0x01
        r[2] = (0x80 or rd).toByte()   // QR=1, opcode 0, AA=0, TC=0, RD copied
        r[3] = (0x80 or 0x03).toByte() // RA=1, RCODE=3 NXDOMAIN
        r[4] = 0; r[5] = 1             // QDCOUNT 1
        for (k in 6 until 12) r[k] = 0 // AN/NS/AR = 0
        check(q.id == u16(r, 0))
        return r
    }

    /** Wrap a DNS reply payload into an IP/UDP packet addressed back to the original sender. */
    fun buildReply(request: UdpPacket, dnsPayload: ByteArray): ByteArray {
        val udpLen = 8 + dnsPayload.size
        return if (request.ipVersion == 4) {
            val out = ByteArray(20 + udpLen)
            out[0] = 0x45; put16(out, 2, out.size); out[8] = 64; out[9] = 17
            System.arraycopy(request.dstAddr, 0, out, 12, 4)
            System.arraycopy(request.srcAddr, 0, out, 16, 4)
            put16(out, 10, checksum(out, 0, 20, 0))
            writeUdp(out, 20, request, dnsPayload)
            val pseudo = sum(out, 12, 8) + 17 + udpLen
            put16(out, 26, finish(checksum(out, 20, udpLen, pseudo)))
            out
        } else {
            val out = ByteArray(40 + udpLen)
            out[0] = 0x60; put16(out, 4, udpLen); out[6] = 17; out[7] = 64
            System.arraycopy(request.dstAddr, 0, out, 8, 16)
            System.arraycopy(request.srcAddr, 0, out, 24, 16)
            writeUdp(out, 40, request, dnsPayload)
            val pseudo = sum(out, 8, 32) + 17 + udpLen
            put16(out, 46, finish(checksum(out, 40, udpLen, pseudo)))
            out
        }
    }

    private fun writeUdp(out: ByteArray, off: Int, req: UdpPacket, payload: ByteArray) {
        put16(out, off, req.dstPort); put16(out, off + 2, req.srcPort); put16(out, off + 4, 8 + payload.size)
        System.arraycopy(payload, 0, out, off + 8, payload.size)
    }

    private fun finish(c: Int) = if (c == 0) 0xffff else c // UDP: 0 means "no checksum"

    private fun sum(b: ByteArray, off: Int, len: Int): Long {
        var s = 0L
        var i = off
        while (i + 1 < off + len) { s += u16(b, i); i += 2 }
        if (i < off + len) s += (b[i].toInt() and 0xff) shl 8
        return s
    }

    internal fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var s = initial + sum(b, off, len)
        while (s shr 16 != 0L) s = (s and 0xffff) + (s shr 16)
        return (s.inv() and 0xffff).toInt()
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
    private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte() }
}

/** Domain blocklist with parent-domain matching ("ads.example.com" is blocked by "example.com"). */
class DomainBlocklist(domains: Collection<String>, private val allow: Set<String> = emptySet()) {
    private val set = domains.map { it.trim().trimEnd('.').lowercase() }.filter { it.isNotEmpty() }.toHashSet()
    val size get() = set.size

    /** Returns the blocklist entry that matched, or null. */
    fun match(name: String): String? {
        var d: String? = name.trimEnd('.').lowercase()
        if (d in allow) return null
        while (d != null) {
            if (d in set) return d
            d = d.substringAfter('.', "").ifEmpty { null }
        }
        return null
    }
}
