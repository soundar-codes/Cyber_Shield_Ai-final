package org.cybershield.lab

import java.util.Locale

data class ParsedDnsPacket(
    val ipVersion: Int, // 4 or 6
    val qname: String,
    val txId: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray
)

object DnsPacketInspector {
    fun parseUdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4UdpDns(packet, length)
            6 -> parseIpv6UdpDns(packet, length)
            else -> null
        }
    }

    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != 17) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val dnsOffset = ihl + 8
        if (length - dnsOffset < 12) return null
        val dnsPayload = packet.copyOfRange(dnsOffset, length)
        val txId = ((dnsPayload[0].toInt() and 0xFF) shl 8) or (dnsPayload[1].toInt() and 0xFF)
        val qname = extractQname(dnsPayload) ?: return null
        return ParsedDnsPacket(4, qname, txId, srcIp, dstIp, srcPort, dstPort, dnsPayload)
    }

    fun parseIpv6UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 48) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 6) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != 17) return null // UDP without extension headers

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        val srcPort = ((packet[40].toInt() and 0xFF) shl 8) or (packet[41].toInt() and 0xFF)
        val dstPort = ((packet[42].toInt() and 0xFF) shl 8) or (packet[43].toInt() and 0xFF)
        if (dstPort != 53) return null

        if (length - 48 < 12) return null
        val dnsPayload = packet.copyOfRange(48, length)
        val txId = ((dnsPayload[0].toInt() and 0xFF) shl 8) or (dnsPayload[1].toInt() and 0xFF)
        val qname = extractQname(dnsPayload) ?: return null
        return ParsedDnsPacket(6, qname, txId, srcIp, dstIp, srcPort, dstPort, dnsPayload)
    }

    fun extractQname(dnsPayload: ByteArray): String? {
        if (dnsPayload.size < 13) return null
        var idx = 12
        val labels = ArrayList<String>()
        while (idx < dnsPayload.size) {
            val len = dnsPayload[idx].toInt() and 0xFF
            idx++
            if (len == 0) break
            if ((len and 0xC0) != 0 || idx + len > dnsPayload.size) return null
            labels.add(String(dnsPayload, idx, len, Charsets.US_ASCII))
            idx += len
        }
        if (labels.isEmpty()) return null
        return labels.joinToString(".").lowercase(Locale.US)
    }

    fun buildNxdomainResponse(req: ParsedDnsPacket): ByteArray {
        val dnsResp = req.dnsPayload.copyOf()
        dnsResp[2] = ((dnsResp[2].toInt() and 0x01) or 0x81).toByte()
        dnsResp[3] = ((dnsResp[3].toInt() and 0x80) or 0x83).toByte()
        dnsResp[6] = 0; dnsResp[7] = 0
        dnsResp[8] = 0; dnsResp[9] = 0
        dnsResp[10] = 0; dnsResp[11] = 0
        return buildForwardResponsePacket(req, dnsResp, dnsResp.size)
    }

    fun buildNxdomainIpv4UdpResponse(req: ParsedDnsPacket): ByteArray = buildNxdomainResponse(req)

    fun buildForwardResponsePacket(req: ParsedDnsPacket, dnsRespBytes: ByteArray, dnsRespLen: Int): ByteArray {
        return if (req.ipVersion == 6) {
            buildIpv6UdpResponse(req, dnsRespBytes, dnsRespLen)
        } else {
            buildIpv4UdpResponse(req, dnsRespBytes, dnsRespLen)
        }
    }

    private fun buildIpv4UdpResponse(req: ParsedDnsPacket, dnsRespBytes: ByteArray, dnsRespLen: Int): ByteArray {
        val totalLen = 20 + 8 + dnsRespLen
        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64
        out[9] = 17
        System.arraycopy(req.dstIp, 0, out, 12, 4)
        System.arraycopy(req.srcIp, 0, out, 16, 4)
        val ipChecksum = ipv4Checksum(out, 20)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        val udpLen = 8 + dnsRespLen
        out[20] = ((req.dstPort ushr 8) and 0xFF).toByte()
        out[21] = (req.dstPort and 0xFF).toByte()
        out[22] = ((req.srcPort ushr 8) and 0xFF).toByte()
        out[23] = (req.srcPort and 0xFF).toByte()
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsRespBytes, 0, out, 28, dnsRespLen)
        return out
    }

    private fun buildIpv6UdpResponse(req: ParsedDnsPacket, dnsRespBytes: ByteArray, dnsRespLen: Int): ByteArray {
        val udpLen = 8 + dnsRespLen
        val totalLen = 40 + udpLen
        val out = ByteArray(totalLen)
        out[0] = 0x60
        out[4] = ((udpLen ushr 8) and 0xFF).toByte()
        out[5] = (udpLen and 0xFF).toByte()
        out[6] = 17 // UDP
        out[7] = 64 // Hop limit
        System.arraycopy(req.dstIp, 0, out, 8, 16)
        System.arraycopy(req.srcIp, 0, out, 24, 16)
        out[40] = ((req.dstPort ushr 8) and 0xFF).toByte()
        out[41] = (req.dstPort and 0xFF).toByte()
        out[42] = ((req.srcPort ushr 8) and 0xFF).toByte()
        out[43] = (req.srcPort and 0xFF).toByte()
        out[44] = ((udpLen ushr 8) and 0xFF).toByte()
        out[45] = (udpLen and 0xFF).toByte()
        val csum = ipv6UdpChecksum(out, 8, 24, out, 40, udpLen)
        out[46] = ((csum ushr 8) and 0xFF).toByte()
        out[47] = (csum and 0xFF).toByte()
        System.arraycopy(dnsRespBytes, 0, out, 48, dnsRespLen)
        return out
    }

    private fun ipv6UdpChecksum(pkt: ByteArray, srcOff: Int, dstOff: Int, udp: ByteArray, udpOff: Int, udpLen: Int): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += ((pkt[srcOff + i].toInt() and 0xFF) shl 8) or (pkt[srcOff + i + 1].toInt() and 0xFF)
            sum += ((pkt[dstOff + i].toInt() and 0xFF) shl 8) or (pkt[dstOff + i + 1].toInt() and 0xFF)
        }
        sum += 17L // Next header UDP
        sum += udpLen.toLong()
        var i = 0
        while (i + 1 < udpLen) {
            if (i != 6) {
                sum += ((udp[udpOff + i].toInt() and 0xFF) shl 8) or (udp[udpOff + i + 1].toInt() and 0xFF)
            }
            i += 2
        }
        if (i < udpLen) {
            sum += (udp[udpOff + i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = (sum.inv() and 0xFFFF).toInt()
        return if (res == 0) 0xFFFF else res
    }

    private fun ipv4Checksum(buf: ByteArray, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i < len) {
            if (i == 10) {
                i += 2
                continue
            }
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }
}
