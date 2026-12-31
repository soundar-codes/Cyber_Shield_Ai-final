package org.cybershield.lab;

import org.junit.Test;
import java.io.FileInputStream;
import static org.junit.Assert.*;

public class ModelV2ParityTest {
    @Test
    public void matchesPythonAndJsInference() throws Exception {
        try (FileInputStream fis = new FileInputStream("src/main/assets/model-v2.json")) {
            ScamModelV2 m = ScamModelV2.Companion.fromStream(fis);
            assertEquals("2.0-tfidf-lr", m.getVersion());

            ModelV2Score sWinner = m.score("WINNER!! As a valued network customer you have been selected to receivea £900 prize reward! To claim call 09061701461");
            ModelV2Score sOtp = m.score("Send OTP immediately to prevent account block.");
            ModelV2Score sSafe = m.score("Never share your OTP with anyone.");

            assertEquals(0.902006, sWinner.getProb(), 1e-4);
            assertEquals(0.390702, sOtp.getProb(), 1e-4);
            assertEquals(0.066516, sSafe.getProb(), 1e-4);
            assertTrue("Expected winner prob > 0.62", sWinner.getProb() > 0.62);
            assertTrue("Expected awareness prob < 0.35", sSafe.getProb() < 0.35);
        }
    }
}
