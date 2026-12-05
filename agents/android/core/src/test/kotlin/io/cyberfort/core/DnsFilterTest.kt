package io.cyberfort.core

import io.cyberfort.core.dns.DnsFilter
import io.cyberfort.core.dns.DomainBlocklist
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class DnsFilterTest {
    private fun dnsQuery(name: String, id: Int = 0x1234): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(byteArrayOf((id shr 8).toByte(), id.toByte(), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        for (l in name.split('.')) { o.write(l.length); o.write(l.toByteArray()) }
        o.write(byteArrayOf(0, 0, 1, 0, 1))
        return o.toByteArray()
    }

    private fun ipv4Udp(payload: ByteArray): ByteArray {
        val total = 28 + payload.size
        val p = ByteArray(total)
        p[0] = 0x45; p[2] = (total shr 8).toByte(); p[3] = total.toByte(); p[8] = 64; p[9] = 17
        InetAddress.getByName("10.111.0.2").address.copyInto(p, 12)
        InetAddress.getByName("10.111.0.1").address.copyInto(p, 16)
        p[20] = (40000 shr 8).toByte(); p[21] = 40000.toByte(); p[23] = 53
        p[24] = ((8 + payload.size) shr 8).toByte(); p[25] = (8 + payload.size).toByte()
        payload.copyInto(p, 28)
        return p
    }

    @Test
    fun `parses query, blocks with NXDOMAIN and builds a valid IPv4 reply`() {
        val q = dnsQuery("Tracker.Ads.Example.com")
        val pkt = DnsFilter.parseUdp(ipv4Udp(q))
        assertNotNull(pkt)
        assertEquals(53, pkt.dstPort); assertEquals(40000, pkt.srcPort)
        val question = DnsFilter.parseQuestion(pkt.payload)!!
        assertEquals("tracker.ads.example.com", question.name); assertEquals(1, question.qtype); assertEquals(0x1234, question.id)

        val bl = DomainBlocklist(listOf("ads.example.com", "bad.test."), allow = setOf("ok.ads.example.com"))
        assertEquals("ads.example.com", bl.match(question.name))
        assertNull(bl.match("ok.ads.example.com")); assertNull(bl.match("example.com")); assertNull(bl.match("myads.example.com"))

        val nx = DnsFilter.nxdomain(pkt.payload)!!
        assertEquals(0x12, nx[0].toInt()); assertEquals(0x34, nx[1].toInt())
        assertEquals(0x81, nx[2].toInt() and 0xff); assertEquals(3, nx[3].toInt() and 0x0f)
        val reply = DnsFilter.buildReply(pkt, nx)
        // IP header checksum over a valid header is 0; UDP checksum incl. pseudo-header is 0.
        assertEquals(0, DnsFilter.checksum(reply, 0, 20, 0))
        var pseudo = 0L
        for (i in 12 until 20 step 2) pseudo += ((reply[i].toInt() and 0xff) shl 8) or (reply[i + 1].toInt() and 0xff)
        pseudo += 17 + (reply.size - 20)
        assertEquals(0, DnsFilter.checksum(reply, 20, reply.size - 20, pseudo))
        val back = DnsFilter.parseUdp(reply)!!
        assertEquals(53, back.srcPort); assertEquals(40000, back.dstPort)
        assertEquals("10.111.0.1", InetAddress.getByAddress(back.srcAddr).hostAddress)
    }

    @Test
    fun `rejects responses, compression, truncation and non-UDP`() {
        val resp = dnsQuery("a.com").also { it[2] = 0x81.toByte() }
        assertNull(DnsFilter.parseQuestion(resp))
        val compressed = dnsQuery("a.com").also { it[12] = 0xc0.toByte() }
        assertNull(DnsFilter.parseQuestion(compressed))
        assertNull(DnsFilter.parseQuestion(dnsQuery("a.com").copyOf(14)))
        assertNull(DnsFilter.parseUdp(ipv4Udp(dnsQuery("a.com")).also { it[9] = 6 }))
        assertNull(DnsFilter.parseUdp(ByteArray(10)))
        val r = java.util.Random(7)
        repeat(5000) { val b = ByteArray(r.nextInt(80)).also(r::nextBytes); DnsFilter.parseUdp(b)?.let { DnsFilter.parseQuestion(it.payload) } }
    }

    @Test
    fun `IPv6 reply round trip`() {
        val q = dnsQuery("example.org")
        val p = ByteArray(48 + q.size)
        p[0] = 0x60; p[4] = ((8 + q.size) shr 8).toByte(); p[5] = (8 + q.size).toByte(); p[6] = 17; p[7] = 64
        InetAddress.getByName("fd00::2").address.copyInto(p, 8); InetAddress.getByName("fd00::1").address.copyInto(p, 24)
        p[40] = 0x9c.toByte(); p[41] = 0x40; p[43] = 53; p[44] = p[4]; p[45] = p[5]
        q.copyInto(p, 48)
        val pkt = DnsFilter.parseUdp(p)!!
        assertEquals(6, pkt.ipVersion)
        val reply = DnsFilter.parseUdp(DnsFilter.buildReply(pkt, DnsFilter.nxdomain(pkt.payload)!!))!!
        assertEquals("example.org", DnsFilter.parseQuestion(reply.payload.also { it[2] = 0x01 })!!.name)
    }
}
