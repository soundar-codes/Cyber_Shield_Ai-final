package org.cybershield.lab

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

enum class SearchEngine(val label: String, val queryUrl: String) {
    GOOGLE("Google", "https://www.google.com/search?q="),
    DUCKDUCKGO("DuckDuckGo", "https://duckduckgo.com/?q="),
    BRAVE("Brave Search", "https://search.brave.com/search?q="),
    BING("Bing", "https://www.bing.com/search?q=")
}

enum class BrowserThemeMode(val label: String) {
    SYSTEM("System"),
    DARK("Dark"),
    LIGHT("Light")
}

data class BrowserTab(
    val id: String = UUID.randomUUID().toString().take(8),
    val url: String = "https://www.google.com/",
    val title: String = "New Tab",
    val isPrivate: Boolean = false,
    val groupName: String = "General",
    val desktopMode: Boolean = false,
    val adsBlocked: Int = 0,
    val trackersBlocked: Int = 0,
    val redirectsBlocked: Int = 0
)

data class BookmarkItem(val title: String, val url: String, val createdAtMs: Long = System.currentTimeMillis())
data class HistoryItem(val title: String, val url: String, val visitedAtMs: Long = System.currentTimeMillis())
data class DownloadItem(
    val fileName: String,
    val url: String,
    val risk: String,
    val category: String,
    val completeness: String,
    val localPath: String = "",
    val timestampMs: Long = System.currentTimeMillis()
)

data class SiteShieldSettings(
    val shieldsEnabled: Boolean = true,
    val blockAdsAndTrackers: Boolean = true,
    val cosmeticFiltering: Boolean = true,
    val blockThirdPartyCookies: Boolean = true,
    val cameraAllowed: Boolean = false,
    val micAllowed: Boolean = false,
    val locationAllowed: Boolean = false
)

object BrowserStore {
    private const val PREFS = "cybershield_browser_store"
    private const val MAX_HISTORY = 120
    private const val MAX_DOWNLOADS = 60

    fun getSearchEngine(ctx: Context): SearchEngine {
        val name = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("search_engine", SearchEngine.GOOGLE.name)
        return SearchEngine.entries.firstOrNull { it.name == name } ?: SearchEngine.GOOGLE
    }

    fun setSearchEngine(ctx: Context, engine: SearchEngine) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("search_engine", engine.name).apply()
    }

    fun getThemeMode(ctx: Context): BrowserThemeMode {
        val name = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("theme_mode", BrowserThemeMode.DARK.name)
        return BrowserThemeMode.entries.firstOrNull { it.name == name } ?: BrowserThemeMode.DARK
    }

    fun setThemeMode(ctx: Context, mode: BrowserThemeMode) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("theme_mode", mode.name).apply()
    }

    fun isHttpsFirst(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("https_first", true)

    fun setHttpsFirst(ctx: Context, v: Boolean) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("https_first", v).apply()
    }

    fun isAiPageScanEnabled(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("ai_page_scan", true)

    fun setAiPageScanEnabled(ctx: Context, v: Boolean) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("ai_page_scan", v).apply()
    }

    fun isStripTrackingParams(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("strip_tracking", true)

    fun setStripTrackingParams(ctx: Context, v: Boolean) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("strip_tracking", v).apply()
    }

    fun getHomepage(ctx: Context): String =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("homepage", "https://www.google.com/") ?: "https://www.google.com/"

    fun getSiteShields(ctx: Context, host: String): SiteShieldSettings {
        val h = host.lowercase().trim()
        if (h.isEmpty()) return SiteShieldSettings()
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("site_$h", null) ?: return SiteShieldSettings()
        return runCatching {
            val o = JSONObject(raw)
            SiteShieldSettings(
                shieldsEnabled = o.optBoolean("shields", true),
                blockAdsAndTrackers = o.optBoolean("ads", true),
                cosmeticFiltering = o.optBoolean("cosmetic", true),
                blockThirdPartyCookies = o.optBoolean("cookies3p", true),
                cameraAllowed = o.optBoolean("cam", false),
                micAllowed = o.optBoolean("mic", false),
                locationAllowed = o.optBoolean("loc", false)
            )
        }.getOrDefault(SiteShieldSettings())
    }

    fun setSiteShields(ctx: Context, host: String, s: SiteShieldSettings) {
        val h = host.lowercase().trim()
        if (h.isEmpty()) return
        val o = JSONObject()
            .put("shields", s.shieldsEnabled)
            .put("ads", s.blockAdsAndTrackers)
            .put("cosmetic", s.cosmeticFiltering)
            .put("cookies3p", s.blockThirdPartyCookies)
            .put("cam", s.cameraAllowed)
            .put("mic", s.micAllowed)
            .put("loc", s.locationAllowed)
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("site_$h", o.toString()).apply()
    }

    fun saveSessionTabs(ctx: Context, tabs: List<BrowserTab>) {
        val publicTabs = tabs.filter { !it.isPrivate }
        val arr = JSONArray()
        for (t in publicTabs.take(20)) {
            arr.put(
                JSONObject()
                    .put("id", t.id)
                    .put("url", t.url)
                    .put("title", t.title)
                    .put("group", t.groupName)
                    .put("desktop", t.desktopMode)
            )
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("session_tabs", arr.toString()).apply()
    }

    fun loadSessionTabs(ctx: Context): List<BrowserTab> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("session_tabs", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                BrowserTab(
                    id = o.optString("id", UUID.randomUUID().toString().take(8)),
                    url = o.optString("url", "https://www.google.com/"),
                    title = o.optString("title", "New Tab"),
                    isPrivate = false,
                    groupName = o.optString("group", "General"),
                    desktopMode = o.optBoolean("desktop", false)
                )
            }
        }.getOrDefault(emptyList())
    }

    fun getBookmarks(ctx: Context): List<BookmarkItem> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("bookmarks", "[]") ?: "[]"
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                BookmarkItem(o.optString("title"), o.optString("url"), o.optLong("ts"))
            }
        }.getOrDefault(emptyList())
    }

    fun toggleBookmark(ctx: Context, title: String, url: String): Boolean {
        val cur = getBookmarks(ctx).toMutableList()
        val existingIdx = cur.indexOfFirst { it.url == url }
        val added: Boolean
        if (existingIdx >= 0) {
            cur.removeAt(existingIdx)
            added = false
        } else {
            cur.add(0, BookmarkItem(title.ifBlank { url }, url))
            added = true
        }
        val arr = JSONArray()
        cur.forEach { arr.put(JSONObject().put("title", it.title).put("url", it.url).put("ts", it.createdAtMs)) }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("bookmarks", arr.toString()).apply()
        return added
    }

    fun addHistory(ctx: Context, title: String, url: String, isPrivate: Boolean) {
        if (isPrivate || url.isBlank() || url.startsWith("about:")) return
        val cur = getHistory(ctx).filterNot { it.url == url }.toMutableList()
        cur.add(0, HistoryItem(title.ifBlank { url }, url))
        val arr = JSONArray()
        cur.take(MAX_HISTORY).forEach { arr.put(JSONObject().put("title", it.title).put("url", it.url).put("ts", it.visitedAtMs)) }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("history", arr.toString()).apply()
    }

    fun getHistory(ctx: Context): List<HistoryItem> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("history", "[]") ?: "[]"
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                HistoryItem(o.optString("title"), o.optString("url"), o.optLong("ts"))
            }
        }.getOrDefault(emptyList())
    }

    fun addDownload(ctx: Context, item: DownloadItem) {
        val cur = getDownloads(ctx).toMutableList()
        cur.add(0, item)
        val arr = JSONArray()
        cur.take(MAX_DOWNLOADS).forEach {
            arr.put(
                JSONObject()
                    .put("name", it.fileName)
                    .put("url", it.url)
                    .put("risk", it.risk)
                    .put("cat", it.category)
                    .put("comp", it.completeness)
                    .put("path", it.localPath)
                    .put("ts", it.timestampMs)
            )
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("downloads", arr.toString()).apply()
    }

    fun getDownloads(ctx: Context): List<DownloadItem> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("downloads", "[]") ?: "[]"
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                DownloadItem(
                    o.optString("name"),
                    o.optString("url"),
                    o.optString("risk", "UNVERIFIED"),
                    o.optString("cat", ""),
                    o.optString("comp", ""),
                    o.optString("path", ""),
                    o.optLong("ts")
                )
            }
        }.getOrDefault(emptyList())
    }

    fun clearBrowsingData(ctx: Context, clearHistory: Boolean = true, clearDownloads: Boolean = false) {
        val ed = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        if (clearHistory) ed.putString("history", "[]")
        if (clearDownloads) ed.putString("downloads", "[]")
        ed.apply()
    }

    // Call allowlist / blocklist (persisted independently of browser session)
    fun getCallAllowlist(ctx: Context): Set<String> =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet("call_allow", emptySet()) ?: emptySet()

    fun getCallBlocklist(ctx: Context): Set<String> =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet("call_block", emptySet()) ?: emptySet()

    fun isBlockHighRiskCalls(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("block_high_calls", false)

    fun setBlockHighRiskCalls(ctx: Context, v: Boolean) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("block_high_calls", v).apply()
    }

    fun addCallRule(ctx: Context, number: String, allow: Boolean) {
        val digits = number.filter { it.isDigit() }.takeLast(10)
        if (digits.length < 4) return
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val allowSet = getCallAllowlist(ctx).toMutableSet()
        val blockSet = getCallBlocklist(ctx).toMutableSet()
        if (allow) {
            allowSet.add(digits); blockSet.remove(digits)
        } else {
            blockSet.add(digits); allowSet.remove(digits)
        }
        prefs.edit().putStringSet("call_allow", allowSet).putStringSet("call_block", blockSet).apply()
    }

    fun resolveOmniboxInput(input: String, engine: SearchEngine): String {
        val t = input.trim()
        if (t.isEmpty()) return "https://www.google.com/"
        if (t.startsWith("http://", true) || t.startsWith("https://", true)) return t
        val looksLikeHost = !t.contains(' ') && t.contains('.') && !t.endsWith('.')
        return if (looksLikeHost) {
            "https://$t"
        } else {
            engine.queryUrl + java.net.URLEncoder.encode(t, "UTF-8")
        }
    }
}
