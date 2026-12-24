/**
 * Server-side-only threat intelligence aggregator blueprint.
 * API keys (GSB_API_KEY, VT_API_KEY, PHISHTANK_KEY) live strictly in server
 * environment variables and are NEVER bundled into apps/browser-extension.
 *
 * Supported providers:
 * - URLhaus (abuse.ch): free non-commercial CSV/JSON feed
 * - OpenPhish: free non-commercial community feed
 * - PhishTank: free community feed with App-Key rate limits
 * - Google Safe Browsing v5: hash-prefix lookup (4-byte SHA-256 prefix)
 * - VirusTotal: free non-commercial tier (4 req/min, 500/day)
 * - Google Web Risk: commercial upgrade path when billing is enabled
 */
export const PROVIDERS = Object.freeze({
  urlhaus: { endpoint: 'https://urlhaus.abuse.ch/downloads/text_online/', auth: 'none', license: 'free-noncommercial' },
  openphish: { endpoint: 'https://openphish.com/feed.txt', auth: 'none', license: 'free-noncommercial' },
  phishtank: { endpoint: 'https://data.phishtank.com/data/online-valid.json', auth: 'env:PHISHTANK_KEY', license: 'community-rate-limited' },
  gsb_v5: { endpoint: 'https://safebrowsing.googleapis.com/v5/hashes:search', auth: 'env:GSB_API_KEY', license: 'api-key-hash-prefix' },
  virustotal: { endpoint: 'https://www.virustotal.com/api/v3/urls', auth: 'env:VT_API_KEY', license: 'noncommercial-4rpm-500rpd' },
  webrisk: { endpoint: 'https://webrisk.googleapis.com/v1/uris:search', auth: 'env:WEBRISK_API_KEY', license: 'commercial-billed' }
})

export function buildSignedFeedHeaders() {
  return {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'public, max-age=300',
    'x-content-type-options': 'nosniff'
  }
}
