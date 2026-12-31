package org.cybershield.lab;

import org.junit.Test;
import java.util.Set;
import static org.junit.Assert.*;

public class NavigationGuardTest {
    @Test
    public void detectsPhishingAndApkDownloads() {
        GuardVerdict v1 = NavigationGuard.INSTANCE.assessUrl(
            "https://paypa1-secure.example/login",
            Set.of(), Set.of()
        );
        assertEquals("HIGH", v1.getRisk());
        assertEquals("BLOCK", v1.getAction());

        GuardVerdict v2 = NavigationGuard.INSTANCE.assessUrl(
            "https://unknown-host.example/update.apk",
            Set.of(), Set.of()
        );
        assertEquals("HIGH", v2.getRisk());
    }

    @Test
    public void allowsTrustedAndExtractsSharedUrl() {
        GuardVerdict v = NavigationGuard.INSTANCE.assessUrl(
            "https://accounts.google.com/signin",
            Set.of(), Set.of()
        );
        assertEquals("SAFE", v.getRisk());
        assertEquals("ALLOW", v.getAction());

        String extracted = NavigationGuard.INSTANCE.extractSharedUrl("Check this link https://sbi-kyc.example/verify now");
        assertEquals("https://sbi-kyc.example/verify", extracted);
    }
}
