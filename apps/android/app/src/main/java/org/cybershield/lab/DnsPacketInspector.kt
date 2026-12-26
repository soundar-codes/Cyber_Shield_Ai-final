package org.cybershield.lab

import java.nio.ByteBuffer
import java.util.Locale

data class ParsedDnsPacket(
    val qname: String,
    val txId: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray
)

object DnsPacketInspector {
    fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != 17) return null // UDP only

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return null

        val dnsOffset = ihl + 8
        val dnsLen = length - dnsOffset
        if (dnsLen < 12) return null
        val dnsPayload = packet.copyOfRange(dnsOffset, length)
        val txId = ((dnsPayload[0].toInt() and 0xFF) shl 8) or (dnsPayload[1].toInt() and 0xFF)
        val qname = extractQname(dnsPayload) ?: return null
        return ParsedDnsPacket(qname, txId, srcIp, dstIp, srcPort, dstPort, dnsPayload)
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

    fun buildNxdomainIpv4UdpResponse(req: ParsedDnsPacket): ByteArray {
        val dnsResp = req.dnsPayload.copyOf()
        // Set QR=1 (response), preserve RD, set RCODE=3 (NXDOMAIN), zero ANCOUNT/NSCOUNT/ARCOUNT
        dnsResp[2] = ((dnsResp[2].toInt() and 0x01) or 0x81).toByte()
        dnsResp[3] = ((dnsResp[3].toInt() and 0x80) or 0x83).toByte()
        dnsResp[6] = 0; dnsResp[7] = 0
        dnsResp[8] = 0; dnsResp[9] = 0
        dnsResp[10] = 0; dnsResp[11] = 0

        val totalLen = 20 + 8 + dnsResp.size
        val out = ByteArray(totalLen)
        // IPv4 header
        out[0] = 0x45
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        System.arraycopy(req.dstIp, 0, out, 12, 4) // swap src/dst
        System.arraycopy(req.srcIp, 0, out, 16, 4)
        val ipChecksum = ipv4Checksum(out, 20)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        // UDP header
        val udpLen = 8 + dnsResp.size
        out[20] = ((req.dstPort ushr 8) and 0xFF).toByte()
        out[21] = (req.dstPort and 0xFF).toByte()
        out[22] = ((req.srcPort ushr 8) and 0xFF).toByte()
        out[23] = (req.srcPort and 0xFF).toByte()
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        // UDP checksum left 0 (valid in IPv4)
        System.arraycopy(dnsResp, 0, out, 28, dnsResp.size)
        return out
    }

    fun buildForwardResponsePacket(req: ParsedDnsPacket, dnsRespBytes: ByteArray, dnsRespLen: Int): ByteArray {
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
