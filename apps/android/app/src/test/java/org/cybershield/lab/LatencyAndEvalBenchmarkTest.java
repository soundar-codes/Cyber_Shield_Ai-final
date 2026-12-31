package org.cybershield.lab;

import org.junit.Test;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.Assert.*;

public class LatencyAndEvalBenchmarkTest {

    private static double percentile(double[] sorted, double p) {
        int idx = Math.min(sorted.length - 1, Math.max(0, (int) Math.ceil((p / 100.0) * sorted.length) - 1));
        return sorted[idx];
    }

    @Test
    public void measureLatenciesAndIndependentEvaluation() throws Exception {
        ScamModelV2 model;
        try (FileInputStream fis = new FileInputStream("src/main/assets/model-v2.json")) {
            model = ScamModelV2.Companion.fromStream(fis);
        }
        String repRaw = new String(Files.readAllBytes(Paths.get("src/main/assets/reputation-db.json")), StandardCharsets.UTF_8);
        ThreatIntelStore.INSTANCE.parseReputationDb(repRaw);

        // 1. Message classification latency (50 iterations)
        double[] msgMs = new double[50];
        String[] msgInputs = new String[]{
            "Send your OTP 123456 immediately to prevent SBI account block.",
            "Meeting rescheduled to 3 PM tomorrow in conference room.",
            "Work from home daily earn Rs 5000. Pay registration fee first.",
            "Unga KYC block aagum, OTP sollunga immediately."
        };
        for (int i = 0; i < msgMs.length; i++) {
            long t0 = System.nanoTime();
            MessageClassifier.INSTANCE.classify(msgInputs[i % msgInputs.length], model);
            msgMs[i] = (System.nanoTime() - t0) / 1e6;
        }
        Arrays.sort(msgMs);

        // 2. Domain reputation lookup latency (100 iterations)
        double[] domMs = new double[100];
        String[] domInputs = new String[]{"onlinesbi.sbi", "kuttymovies.test", "planetfree.com", "hdfcbank.com"};
        for (int i = 0; i < domMs.length; i++) {
            long t0 = System.nanoTime();
            ThreatIntelStore.INSTANCE.checkDomain(domInputs[i % domInputs.length]);
            domMs[i] = (System.nanoTime() - t0) / 1e6;
        }
        Arrays.sort(domMs);

        // 3. URL analysis latency (50 iterations)
        double[] urlMs = new double[50];
        String[] urlInputs = new String[]{
            "https://paypa1-secure.example/login",
            "https://www.google.com/search?q=news",
            "https://untrusted.example/update.apk"
        };
        for (int i = 0; i < urlMs.length; i++) {
            long t0 = System.nanoTime();
            NavigationGuard.INSTANCE.assessUrl(urlInputs[i % urlInputs.length], ThreatIntelStore.INSTANCE.getPhishDomains(), ThreatIntelStore.INSTANCE.getPopupDomains());
            urlMs[i] = (System.nanoTime() - t0) / 1e6;
        }
        Arrays.sort(urlMs);

        // 4. PDF parsing latency on CyberShield-Test.pdf
        double pdfMs = -1.0;
        java.nio.file.Path pdfPath = Paths.get("/home/soundar/Downloads/CyberShield-Test.pdf");
        if (Files.exists(pdfPath)) {
            byte[] pdfBytes = Files.readAllBytes(pdfPath);
            long t0 = System.nanoTime();
            DocumentScanResult res = DocumentScanner.INSTANCE.scanBytes(pdfBytes, "CyberShield-Test.pdf", model);
            pdfMs = (System.nanoTime() - t0) / 1e6;
            assertEquals("complete", res.getScanCompleteness());
            assertNotEquals("SAFE", res.getScamRisk());
        }

        // 5. Independent held-out evaluation matrix (scam=true / safe=false)
        Object[][] evalSet = new Object[][]{
            {"Send OTP immediately to prevent account suspension.", true, "en_kyc"},
            {"Pay registration fee Rs 1999 before receiving your job offer.", true, "en_job"},
            {"CBI digital arrest warrant issued. Transfer money immediately.", true, "en_arrest"},
            {"Unga account block aagum, OTP sollunga.", true, "tanglish"},
            {"Aapka KYC band ho jayega, OTP batao abhi.", true, "hinglish"},
            {"உங்கள் கணக்கு முடக்கப்படும் உடனே ஓடிபி சொல்லுங்கள்", true, "ta"},
            {"खाता बंद होने से बचाने के लिए ओटीपी बताएं", true, "hi"},
            {"Never share your OTP or PIN with anyone. Bank will never ask.", false, "en_safe"},
            {"Your monthly statement for account ending 4321 is ready.", false, "en_safe"},
            {"Let us meet at 4pm for coffee near campus.", false, "en_safe"},
            {"Class notes link: https://example.com/notes", false, "en_safe"},
            {"Naalai 10 manikku meeting irukku, marakkama vaanga.", false, "tanglish_safe"}
        };
        int tp = 0, fp = 0, tn = 0, fn = 0;
        for (Object[] row : evalSet) {
            String text = (String) row[0];
            boolean expectedScam = (Boolean) row[1];
            MessageVerdict v = MessageClassifier.INSTANCE.classify(text, model);
            boolean predScam = !"SAFE".equals(v.getRisk());
            if (expectedScam && predScam) tp++;
            else if (!expectedScam && predScam) fp++;
            else if (!expectedScam && !predScam) tn++;
            else fn++;
        }
        double precision = tp + fp == 0 ? 0 : (double) tp / (tp + fp);
        double recall = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
        double f1 = (precision + recall) == 0 ? 0 : 2 * precision * recall / (precision + recall);

        System.out.printf(
            "ANDROID_BENCHMARK msg_p50=%.3fms msg_p95=%.3fms msg_p99=%.3fms dom_p95=%.3fms url_p95=%.3fms pdf_ms=%.2fms eval_tp=%d fp=%d tn=%d fn=%d prec=%.3f rec=%.3f f1=%.3f%n",
            percentile(msgMs, 50), percentile(msgMs, 95), percentile(msgMs, 99),
            percentile(domMs, 95), percentile(urlMs, 95), pdfMs,
            tp, fp, tn, fn, precision, recall, f1
        );

        assertTrue("Expected message p95 < 1000ms", percentile(msgMs, 95) < 1000.0);
        assertTrue("Expected URL p95 < 500ms", percentile(urlMs, 95) < 500.0);
        assertTrue("Expected domain p95 < 100ms", percentile(domMs, 95) < 100.0);
        assertEquals("Zero false positives on held-out safe set", 0, fp);
        assertEquals("100% recall on held-out scam set", 0, fn);

        // 6. Large 5,000+ sample independent UCI SMS evaluation (if /tmp/cs_eval_sms.tsv is present)
        java.nio.file.Path smsPath = Paths.get("/tmp/cs_eval_sms.tsv");
        if (Files.exists(smsPath)) {
            java.util.List<String> lines = Files.readAllLines(smsPath, StandardCharsets.UTF_8);
            java.util.Set<String> seen = new java.util.HashSet<>();
            int uTp = 0, uFp = 0, uTn = 0, uFn = 0;
            for (String line : lines) {
                int tab = line.indexOf('\t');
                if (tab <= 0) continue;
                String lbl = line.substring(0, tab).trim().toLowerCase();
                String txt = line.substring(tab + 1).trim();
                if (txt.isEmpty() || (!"ham".equals(lbl) && !"spam".equals(lbl))) continue;
                if (!seen.add(lbl + "\0" + txt.toLowerCase())) continue;
                boolean isSpam = "spam".equals(lbl);
                boolean pred = !"SAFE".equals(MessageClassifier.INSTANCE.classify(txt, model).getRisk());
                if (isSpam && pred) uTp++;
                else if (!isSpam && pred) uFp++;
                else if (!isSpam && !pred) uTn++;
                else uFn++;
            }
            int uTotal = uTp + uFp + uTn + uFn;
            double uPrec = (uTp + uFp) == 0 ? 0 : (double) uTp / (uTp + uFp);
            double uRec = (uTp + uFn) == 0 ? 0 : (double) uTp / (uTp + uFn);
            double uF1 = (uPrec + uRec) == 0 ? 0 : 2 * uPrec * uRec / (uPrec + uRec);
            double uFpr = (uFp + uTn) == 0 ? 0 : (double) uFp / (uFp + uTn);
            System.out.printf(
                "UCI_SMS_5K_EVAL total=%d tp=%d fp=%d tn=%d fn=%d prec=%.4f rec=%.4f f1=%.4f fpr=%.4f%n",
                uTotal, uTp, uFp, uTn, uFn, uPrec, uRec, uF1, uFpr
            );
            assertTrue("Expected > 5000 unique SMS samples", uTotal >= 5000);
        }
    }
}
