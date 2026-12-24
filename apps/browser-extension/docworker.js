import { inspectFileBuffer } from './docscan.js'

self.onmessage = async (e) => {
  const { id, buffer, filename, mime, threatHashes, fileHashes } = e.data || {}
  try {
    const tSet = Array.isArray(threatHashes) ? new Set(threatHashes) : null
    const fSet = Array.isArray(fileHashes) ? new Set(fileHashes) : null
    const result = await inspectFileBuffer({
      buffer,
      filename,
      mime,
      threatHashes: tSet,
      fileHashes: fSet
    })
    self.postMessage({ id, ok: true, result })
  } catch (err) {
    self.postMessage({ id, ok: false, error: err?.message || 'Worker inspection failed' })
  }
}
