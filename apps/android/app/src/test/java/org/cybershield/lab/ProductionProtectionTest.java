package org.cybershield.lab;

import android.telecom.Connection;
import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import static org.junit.Assert.*;

public class ProductionProtectionTest {

    @Test
    public void callReputationDetectsSpoofingAndTelemarketers() {
        CallReputationVerdict failed = CallReputation.INSTANCE.assessIncoming("+919876543210", Connection.VERIFICATION_STATUS_FAILED);
        assertEquals("HIGH", failed.getRisk());
        assertEquals("***3210", failed.getMaskedNumber());

        CallReputationVerdict tm = CallReputation.INSTANCE.assessIncoming("1409123456", Connection.VERIFICATION_STATUS_PASSED);
        assertEquals("SUSPICIOUS", tm.getRisk());

        CallReputationVerdict verified = CallReputation.INSTANCE.assessIncoming("+919876543210", Connection.VERIFICATION_STATUS_PASSED);
        assertEquals("SAFE", verified.getRisk());

        // Legitimate Indian mobile number without STIR/SHAKEN must NOT be flagged suspicious
        CallReputationVerdict legitIndian = CallReputation.INSTANCE.assessIncoming("+919876543210", Connection.VERIFICATION_STATUS_NOT_VERIFIED);
        assertEquals("SAFE", legitIndian.getRisk());
    }

    @Test
    public void dnsInspectorParsesQueryAndBuildsNxdomain() {
        // Build minimal IPv4 + UDP + DNS query for "evil-phish.test"
        byte[] qnameBytes = new byte[]{
            10, 'e','v','i','l','-','p','h','i','s','h',
            4, 't','e','s','t',
            0
        };
        int dnsLen = 12 + qnameBytes.length + 4;
        int totalLen = 20 + 8 + dnsLen;
        byte[] pkt = new byte[totalLen];
        pkt[0] = 0x45;
        pkt[2] = (byte) ((totalLen >> 8) & 0xFF);
        pkt[3] = (byte) (totalLen & 0xFF);
        pkt[9] = 17; // UDP
        pkt[12] = 10; pkt[13] = (byte) 215; pkt[14] = (byte) 173; pkt[15] = 1;
        pkt[16] = 10; pkt[17] = (byte) 215; pkt[18] = (byte) 173; pkt[19] = 2;
        pkt[20] = 0x30; pkt[21] = 0x39; // srcPort 12345
        pkt[22] = 0x00; pkt[23] = 53;   // dstPort 53
        pkt[28] = 0x12; pkt[29] = 0x34; // txId
        pkt[30] = 0x01; // RD=1
        pkt[33] = 0x01; // QDCOUNT=1
        System.arraycopy(qnameBytes, 0, pkt, 40, qnameBytes.length);

        ParsedDnsPacket parsed = DnsPacketInspector.INSTANCE.parseIpv4UdpDns(pkt, pkt.length);
        assertNotNull(parsed);
        assertEquals("evil-phish.test", parsed.getQname());
        assertEquals(0x1234, parsed.getTxId());

        byte[] nx = DnsPacketInspector.INSTANCE.buildNxdomainIpv4UdpResponse(parsed);
        assertEquals(pkt.length, nx.length);
        assertEquals(0x81, nx[30] & 0xFF); // QR=1, RD=1
        assertEquals(3, nx[31] & 0x0F);    // RCODE=3 (NXDOMAIN)
        assertEquals(53, ((nx[20] & 0xFF) << 8) | (nx[21] & 0xFF)); // swapped srcPort=53
    }

    @Test
    public void threatIntelParsesBundledDbAndAvoidsSubstringFalsePositives() throws Exception {
        String raw = new String(Files.readAllBytes(Paths.get("src/main/assets/reputation-db.json")), StandardCharsets.UTF_8);
        ThreatIntelStore.INSTANCE.parseReputationDb$app_debug(raw);
        assertTrue(ThreatIntelStore.INSTANCE.getPhishDomains().size() > 100);
        assertTrue(ThreatIntelStore.INSTANCE.getPopupDomains().size() > 1000);

        ThreatDomainMatch kutty = ThreatIntelStore.INSTANCE.checkDomain("kuttymovies.test");
        assertTrue(kutty.getMatched());
        assertEquals("SUSPICIOUS", kutty.getRisk());

        ThreatDomainMatch benign = ThreatIntelStore.INSTANCE.checkDomain("planetfree.com");
        assertFalse(benign.getMatched());

        // Legitimate Indian banking/government domains must not be flagged
        assertFalse(ThreatIntelStore.INSTANCE.checkDomain("onlinesbi.sbi").getMatched());
        assertFalse(ThreatIntelStore.INSTANCE.checkDomain("hdfcbank.com").getMatched());
        assertFalse(ThreatIntelStore.INSTANCE.checkDomain("uidai.gov.in").getMatched());
        assertFalse(ThreatIntelStore.INSTANCE.checkDomain("cybercrime.gov.in").getMatched());
    }

    @Test
    public void navigationGuardBlocksPhishingAndAllowsGoogle() {
        GuardVerdict google = NavigationGuard.INSTANCE.assessUrl("https://www.google.com/search?q=test", Collections.emptySet(), Collections.emptySet());
        assertEquals("SAFE", google.getRisk());

        GuardVerdict apk = NavigationGuard.INSTANCE.assessUrl("https://untrusted.example/update.apk", Collections.emptySet(), Collections.emptySet());
        assertEquals("HIGH", apk.getRisk());
        assertEquals("BLOCK", apk.getAction());

        // Kuttymovies -> YouTube automatic cross-domain redirect must be prevented
        NavContext ytRedirect = new NavContext(
            "https://kuttymovies.test/movie",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            java.util.Arrays.asList("https://kuttymovies.test/movie", "https://www.youtube.com/watch?v=dQw4w9WgXcQ"),
            true, false, false, false, 1
        );
        GuardVerdict ytHijack = NavigationGuard.INSTANCE.assessNavigation(ytRedirect, Collections.emptySet(), Collections.emptySet());
        assertNotEquals("SAFE", ytHijack.getRisk());

        // Direct user-requested YouTube must remain SAFE
        NavContext ytDirect = new NavContext("", "https://www.youtube.com/watch?v=dQw4w9WgXcQ", Collections.emptyList(), false, true, false, false, 0);
        assertEquals("SAFE", NavigationGuard.INSTANCE.assessNavigation(ytDirect, Collections.emptySet(), Collections.emptySet()).getRisk());

        // External app intent:// launch must be blocked
        NavContext intentLaunch = new NavContext("https://kuttymovies.test/movie", "intent://youtube.com/#Intent;end", Collections.emptyList(), false, false, false, false, 1);
        assertEquals("BLOCK", NavigationGuard.INSTANCE.assessNavigation(intentLaunch, Collections.emptySet(), Collections.emptySet()).getAction());
    }
}
