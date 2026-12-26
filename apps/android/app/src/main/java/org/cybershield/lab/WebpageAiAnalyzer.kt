package org.cybershield.lab

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject

data class WebpageVerdict(
    val risk: String, // "SAFE", "SUSPICIOUS", "HIGH"
    val category: String,
    val reasons: List<String>,
    val highlightedSnippets: List<String>,
    val latencyMs: Long
)

/**
 * Privacy-preserving on-device webpage DOM scam & phishing analyzer.
 * Excludes passwords, OTP inputs, payment fields, textareas, and contenteditable composers.
 */
object WebpageAiAnalyzer {
    // Runs inside WebView; extracts title, external form action hosts, and visible non-sensitive text chunks.
    val DOM_EXTRACTION_JS = """
        (function() {
          try {
            var title = document.title || '';
            var forms = [];
            var formEls = document.querySelectorAll('form[action]');
            for (var i = 0; i < Math.min(formEls.length, 6); i++) {
              var act = formEls[i].getAttribute('action') || '';
              if (act.indexOf('http') === 0) forms.push(act);
            }
            var skipSel = 'script,style,noscript,input,textarea,select,[contenteditable="true"],[contenteditable=""]';
            var walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT, null);
            var chunks = [];
            var total = 0;
            var node;
            while ((node = walker.nextNode()) && total < 4500 && chunks.length < 40) {
              var p = node.parentElement;
              if (!p || p.closest(skipSel)) continue;
              var t = (node.nodeValue || '').replace(/\s+/g, ' ').trim();
              if (t.length >= 12) {
                chunks.push(t.slice(0, 240));
                total += t.length;
              }
            }
            return JSON.stringify({ title: title.slice(0, 180), forms: forms, chunks: chunks });
          } catch (e) {
            return JSON.stringify({ title: '', forms: [], chunks: [] });
          }
        })();
    """.trimIndent()

    fun buildHighlightJs(snippets: List<String>): String {
        if (snippets.isEmpty()) return ""
        val arr = JSONArray()
        snippets.take(3).forEach { arr.put(it.take(60)) }
        return """
            (function(needles) {
              try {
                if (!document.body) return;
                var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
                var n;
                var count = 0;
                while ((n = walker.nextNode()) && count < 6) {
                  var p = n.parentElement;
                  if (!p || p.closest('script,style,input,textarea,[contenteditable]')) continue;
                  var v = (n.nodeValue || '');
                  for (var i = 0; i < needles.length; i++) {
                    if (needles[i].length >= 10 && v.indexOf(needles[i]) !== -1) {
                      p.style.outline = '2px solid #EF4444';
                      p.style.backgroundColor = 'rgba(239,68,68,0.14)';
                      p.setAttribute('data-cybershield-flag', '1');
                      count++;
                      break;
                    }
                  }
                }
              } catch (e) {}
            })(${arr});
        """.trimIndent()
    }

    fun analyzeExtractedJson(context: Context, pageUrl: String, jsonPayload: String): WebpageVerdict {
        val t0 = SystemClock.elapsedRealtime()
        IntelligenceEngine.ensureInitialized(context)

        val parsed = runCatching { JSONObject(jsonPayload) }.getOrNull()
            ?: return WebpageVerdict("SAFE", "No content extracted", emptyList(), emptyList(), 0L)

        val title = parsed.optString("title", "").trim()
        val forms = parsed.optJSONArray("forms") ?: JSONArray()
        val chunks = parsed.optJSONArray("chunks") ?: JSONArray()

        val reasons = mutableListOf<String>()
        val snippets = mutableListOf<String>()
        var highestRisk = "SAFE"
        var primaryCategory = "No known threat detected"

        fun escalate(risk: String, cat: String, snippet: String?, itemReasons: List<String>) {
            if (risk == "HIGH" || (risk == "SUSPICIOUS" && highestRisk == "SAFE")) {
                highestRisk = risk
                primaryCategory = cat
            }
            reasons.addAll(itemReasons)
            if (!snippet.isNullOrBlank()) snippets.add(snippet)
        }

        // Check external form submission targets against NavigationGuard
        val pageHost = NavigationGuard.hostOf(pageUrl)
        for (i in 0 until forms.length()) {
            val act = forms.optString(i, "")
            val actHost = NavigationGuard.hostOf(act)
            if (actHost.isNotEmpty() && actHost != pageHost) {
                val fv = NavigationGuard.assessUrl(act)
                if (fv.risk == "HIGH" || fv.risk == "SUSPICIOUS") {
                    escalate(fv.risk, "Suspicious form destination (${fv.domain})", null, fv.reasons)
                }
            }
        }

        if (title.length >= 8) {
            val tv = IntelligenceEngine.classifyMessageCached(title)
            if (tv.risk != "SAFE") {
                escalate(tv.risk, tv.category, title, tv.reasons)
            }
        }

        for (i in 0 until chunks.length()) {
            val chunk = chunks.optString(i, "").trim()
            if (chunk.length < 10) continue
            val cv = IntelligenceEngine.classifyMessageCached(chunk)
            if (cv.risk != "SAFE") {
                escalate(cv.risk, cv.category, chunk, cv.reasons)
            }
        }

        val elapsed = SystemClock.elapsedRealtime() - t0
        return WebpageVerdict(
            risk = highestRisk,
            category = primaryCategory,
            reasons = reasons.distinct().take(5),
            highlightedSnippets = snippets.distinct().take(3),
            latencyMs = elapsed
        )
    }
}
