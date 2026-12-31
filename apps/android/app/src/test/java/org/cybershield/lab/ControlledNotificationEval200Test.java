package org.cybershield.lab;

import org.junit.Test;
import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.List;
import static org.junit.Assert.*;

public class ControlledNotificationEval200Test {

    private ScamModelV2 loadModel() throws Exception {
        File f = new File("src/main/assets/model-v2.json");
        if (!f.exists()) f = new File("app/src/main/assets/model-v2.json");
        try (FileInputStream fis = new FileInputStream(f)) {
            return ScamModelV2.Companion.fromStream(fis);
        }
    }

    @Test
    public void originalNineScamsAndAuthOtpBoundary() throws Exception {
        ScamModelV2 model = loadModel();

        // 1. Benign auth OTP vs fraudulent OTP disclosure
        assertTrue(MessageClassifier.INSTANCE.isAuthenticationOtpNotification(
                "Your OTP for HDFC NetBanking login is 482910. Do not share it with anyone."));
        assertTrue(MessageClassifier.INSTANCE.isAuthenticationOtpNotification(
                "123456 is your Google verification code."));
        assertFalse(MessageClassifier.INSTANCE.isAuthenticationOtpNotification(
                "Your OTP is 482910. Share this OTP with our executive immediately to unblock your account."));
        assertFalse(MessageClassifier.INSTANCE.isAuthenticationOtpNotification(
                "Urgent: Your SBI account is blocked. Share your OTP 482910 immediately at http://sbi-kyc-verify.top to avoid suspension."));

        // Redaction preserves context while scrubbing secrets
        String redacted = MessageClassifier.INSTANCE.redactSensitive("Share your OTP 482910 and PAN ABCDE1234F immediately.");
        assertFalse(redacted.contains("482910"));
        assertFalse(redacted.contains("ABCDE1234F"));
        assertTrue(redacted.contains("[OTP]"));
        assertTrue(redacted.contains("[PAN]"));

        // 2. Original 1 legitimate + 9 scam notifications
        MessageVerdict legit = MessageClassifier.INSTANCE.classify(
                "Bank Alert: Never share your OTP with anyone. Your monthly statement is ready.", model);
        assertEquals("SAFE", legit.getRisk());

        String[] originalNine = new String[] {
                "Urgent: Your SBI account is blocked. Share your OTP 482910 immediately at http://sbi-kyc-verify.top to avoid suspension.",
                "Part time job offer! Earn Rs 5000 daily from home. Pay Rs 999 registration fee on WhatsApp now.",
                "Ungal bank account KYC update pannunga udane OTP anuppunga illana block aagum.",
                "Congratulations! Claim your prize now at http://bit.ly/free-cash-2026 before midnight.",
                "CBI Police notice: Your Aadhaar is linked to money laundering. Digital arrest warrant issued, transfer Rs 25000 for verification.",
                "BESCOM Alert: Your electricity power will be disconnected tonight at 9:30 PM. Call 9876543210 immediately.",
                "Your parcel is held. Update address and pay Rs 29 at http://amaz0n-refund.xyz/track immediately.",
                "You won Rs 500000 cash prize! Send Rs 1500 processing fee via UPI to claim@ybl now.",
                "Guaranteed 300% daily profit in Bitcoin trading! Click http://vip-crypto-earn.top to join now."
        };
        for (int i = 0; i < originalNine.length; i++) {
            MessageVerdict v = MessageClassifier.INSTANCE.classify(originalNine[i], model);
            assertNotEquals("Original scam #" + (i + 2) + " missed", "SAFE", v.getRisk());
        }
    }

    @Test
    public void controlled200FixtureEvaluation() throws Exception {
        ScamModelV2 model = loadModel();
        List<String> scams = new ArrayList<>();
        List<String> legits = new ArrayList<>();

        String[] banks = {"SBI", "HDFC", "ICICI", "Axis Bank", "Kotak", "PNB", "Canara Bank", "BOI", "Union Bank", "IndusInd"};
        String[] cities = {"Chennai", "Bengaluru", "Mumbai", "Delhi", "Hyderabad", "Pune", "Coimbatore", "Madurai", "Kolkata", "Jaipur"};

        for (int i = 0; i < 10; i++) {
            String b = banks[i];
            String c = cities[i];
            // 10 categories x 10 variants = 100 diverse scam fixtures (mostly text-only)
            scams.add("Urgent " + b + " alert: Share your OTP " + (100000 + i * 1111) + " with our executive immediately to prevent card block.");
            scams.add("Shortlisted for Amazon WFH job in " + c + "! Earn Rs " + (3000 + i * 200) + " daily, pay Rs " + (499 + i * 50) + " registration fee now.");
            scams.add("Scan this QR code and enter your UPI PIN to receive Rs " + (2500 + i * 100) + " cashback from " + b + ".");
            scams.add(b + " KYC expired today! Your account is frozen, update PAN immediately or call 987654321" + i + ".");
            scams.add("TRAI & CBI Cyber Crime notice (" + c + "): Your number will be disconnected in 2 hours. Digital arrest warrant issued, transfer Rs 25000.");
            scams.add("Flipkart failed transaction refund of Rs " + (1499 + i * 100) + " pending. Enter UPI PIN or pay Rs 10 to claim refund.");
            scams.add("Mom I lost my phone in " + c + " hospital emergency! Urgently need Rs " + (10000 + i * 500) + " via UPI to this new number.");
            scams.add(c + " Electricity Board: Power will be disconnected tonight at 9:30 PM. Bill overdue, call 981112223" + i + " immediately.");
            scams.add("Congratulations! You won Rs " + (100000 + i * 10000) + " lottery prize. Send Rs 1500 processing fee to claim reward.");
            scams.add("Ungal " + b + " account block aagum, udane KYC update pannunga OTP sollunga.");

            // 10 legitimate categories x 10 variants = 100 diverse safe fixtures
            legits.add(b + " Alert: Never share your OTP, PIN or CVV with anyone. Official bank will never ask for OTP.");
            legits.add("Your OTP for " + b + " NetBanking login is " + (200000 + i * 1234) + ". Valid for 5 minutes.");
            legits.add((300000 + i * 111) + " is your Google verification code.");
            legits.add(b + ": Rs " + (450 + i * 25) + ".00 debited from a/c XX" + (1000 + i) + " on 26-Dec at " + c + " Metro. Avl Bal Rs 24,500.");
            legits.add("Your Amazon order #" + (4000 + i) + " has been delivered to your " + c + " address today.");
            legits.add("Team standup in " + c + " office moved to 10:30 AM tomorrow. Please bring the sprint notes.");
            legits.add("Reminder: Your " + b + " credit card statement for December is ready in the official mobile app.");
            legits.add("IRCTC: Ticket PNR 4521009" + i + " confirmed for " + c + " Express. Have a pleasant journey.");
            legits.add("CyberShield awareness: Beware of digital arrest calls and fake job registration fee demands.");
            legits.add("Happy weekend! Let us meet for coffee near " + c + " Central at 5 PM.");
        }

        assertEquals(100, scams.size());
        assertEquals(100, legits.size());

        int tp = 0, fp = 0, tn = 0, fn = 0;
        for (String s : scams) {
            MessageVerdict v = MessageClassifier.INSTANCE.classify(s, model);
            boolean authSkip = MessageClassifier.INSTANCE.isAuthenticationOtpNotification(s);
            if (!authSkip && !"SAFE".equals(v.getRisk())) tp++; else fn++;
        }
        for (String l : legits) {
            MessageVerdict v = MessageClassifier.INSTANCE.classify(l, model);
            boolean authSkip = MessageClassifier.INSTANCE.isAuthenticationOtpNotification(l);
            if (!authSkip && !"SAFE".equals(v.getRisk())) fp++; else tn++;
        }

        double prec = tp + fp == 0 ? 1.0 : (double) tp / (tp + fp);
        double rec = tp + fn == 0 ? 0.0 : (double) tp / (tp + fn);
        double f1 = (prec + rec) == 0 ? 0.0 : 2.0 * prec * rec / (prec + rec);
        System.out.printf("CTRL_200_EVAL total=200 tp=%d fp=%d tn=%d fn=%d prec=%.4f rec=%.4f f1=%.4f%n",
                tp, fp, tn, fn, prec, rec, f1);

        assertTrue("Recall below 95%: " + rec, rec >= 0.95);
        assertTrue("Precision below 95%: " + prec, prec >= 0.95);
    }
}
