package org.cybershield.lab;

import org.junit.Test;
import static org.junit.Assert.*;

public class BrowserEngineAndContentBlockerTest {

    @Test
    public void omniboxResolvesUrlsAndSearchQueries() {
        assertEquals("https://example.com", BrowserStore.INSTANCE.resolveOmniboxInput("example.com", SearchEngine.GOOGLE));
        assertEquals("https://www.google.com/search?q=cyber+security", BrowserStore.INSTANCE.resolveOmniboxInput("cyber security", SearchEngine.GOOGLE));
        assertEquals("https://duckduckgo.com/?q=privacy", BrowserStore.INSTANCE.resolveOmniboxInput("privacy", SearchEngine.DUCKDUCKGO));
        assertEquals("https://search.brave.com/search?q=news", BrowserStore.INSTANCE.resolveOmniboxInput("news", SearchEngine.BRAVE));
    }

    @Test
    public void contentBlockerBlocksAdsTrackersAndStripsParams() {
        ContentBlockDecision ad = ContentBlocker.INSTANCE.evaluateRequest(
                "https://news.example.com/", "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", true);
        assertEquals(ContentBlockType.AD_BLOCKED, ad.getType());

        ContentBlockDecision tracker = ContentBlocker.INSTANCE.evaluateRequest(
                "https://shop.example.com/", "https://www.google-analytics.com/analytics.js", true);
        assertEquals(ContentBlockType.TRACKER_BLOCKED, tracker.getType());

        ContentBlockDecision disabled = ContentBlocker.INSTANCE.evaluateRequest(
                "https://news.example.com/", "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", false);
        assertEquals(ContentBlockType.ALLOW, disabled.getType());

        ContentBlockDecision ytVideo = ContentBlocker.INSTANCE.evaluateRequest(
                "https://m.youtube.com/watch?v=123", "https://m.youtube.com/s/player/main.js", true);
        assertEquals(ContentBlockType.ALLOW, ytVideo.getType());

        String cleaned = ContentBlocker.INSTANCE.stripTrackingParams("https://example.com/item?id=42&utm_source=x&fbclid=abc");
        assertEquals("https://example.com/item?id=42", cleaned);

        String ytCss = ContentBlocker.INSTANCE.cosmeticCssForHost("m.youtube.com");
        assertTrue(ytCss.contains("ytd-ad-slot-renderer"));
    }

    @Test
    public void downloadShieldInfersSanitizedFilename() {
        assertEquals("offer_letter.pdf", DownloadShield.INSTANCE.inferFileName(
                "https://example.com/files/offer%20letter.pdf",
                "attachment; filename=\"offer letter.pdf\""));
    }
}
