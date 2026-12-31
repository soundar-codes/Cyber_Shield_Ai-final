// Protection controller & session manager coordinating website classification and navigation enforcement.
import { createReputationStore } from './reputation-store.js'
import { assessNavigation, assessWebsite } from './website-classifier.js'

export function navigationSession() {
  const events = []
  const tabStates = new Map()
  return {
    record(tabId, ev) {
      const entry = { ...ev, ts: Date.now() }
      events.unshift(entry)
      if (events.length > 64) events.pop()
      const cur = tabStates.get(tabId) || { blockedBeforeRequest: 0, cancelled: 0, tabsClosed: 0, observed: 0 }
      if (ev.action === 'blocked_before_request') cur.blockedBeforeRequest++
      else if (ev.action === 'navigation_cancelled') cur.cancelled++
      else if (ev.action === 'unwanted_tab_closed') cur.tabsClosed++
      else if (ev.action === 'suspicious_navigation_observed') cur.observed++
      tabStates.set(tabId, cur)
      return cur
    },
    getTabStats(tabId) {
      return tabStates.get(tabId) || { blockedBeforeRequest: 0, cancelled: 0, tabsClosed: 0, observed: 0 }
    },
    clearTab(tabId) { tabStates.delete(tabId) },
    recent() { return events.slice(0, 12) }
  }
}

export { createReputationStore, assessWebsite, assessNavigation }
