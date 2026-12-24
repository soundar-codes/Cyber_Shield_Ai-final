import { analyzeQrPayload, inspectDownloadCandidate, redactSensitive, redactUrlQuery } from './context.js'
import { analyzeDocumentContext } from './detect.js'
import { decodeQrFromRgba } from './qr.js'

export const MAX_FILE_BYTES = 15 * 1024 * 1024
export const MAX_DECOMPRESS_BYTES = 20 * 1024 * 1024
export const MAX_ARCHIVE_ENTRIES = 100

async function sha256BytesHex(bytes) {
  const dig = await crypto.subtle.digest('SHA-256', bytes)
  return Array.from(new Uint8Array(dig), b => b.toString(16).padStart(2, '0')).join('')
}

function decodeXmlEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
}

async function inflateBounded(rawBytes, format, limit = MAX_DECOMPRESS_BYTES) {
  const ds = new DecompressionStream(format)
  const writer = ds.writable.getWriter()
  writer.write(rawBytes).catch(() => {})
  writer.close().catch(() => {})
  const reader = ds.readable.getReader()
  const chunks = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > limit) {
      await reader.cancel().catch(() => {})
      throw new Error('Decompressed size limit exceeded')
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let off = 0
  for (const c of chunks) { out.set(c, off); off += c.byteLength }
  return out
}

function parseZipEntries(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  // Find End of Central Directory (0x06054b50)
  let eocd = -1
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65558); i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break }
  }
  if (eocd < 0) throw new Error('Corrupted ZIP directory')
  const totalEntries = view.getUint16(eocd + 10, true)
  const cdOffset = view.getUint32(eocd + 16, true)
  if (totalEntries > MAX_ARCHIVE_ENTRIES) throw new Error('Archive entry limit exceeded')
  const entries = []
  let pos = cdOffset
  for (let i = 0; i < totalEntries && pos + 46 <= eocd; i++) {
    if (view.getUint32(pos, true) !== 0x02014b50) break
    const flags = view.getUint16(pos + 8, true)
    const method = view.getUint16(pos + 10, true)
    const compSize = view.getUint32(pos + 20, true)
    const uncompSize = view.getUint32(pos + 24, true)
    const nameLen = view.getUint16(pos + 28, true)
    const extraLen = view.getUint16(pos + 30, true)
    const commentLen = view.getUint16(pos + 32, true)
    const localOff = view.getUint32(pos + 42, true)
    const name = new TextDecoder().decode(bytes.subarray(pos + 46, pos + 46 + nameLen))
    entries.push({ name, flags, method, compSize, uncompSize, localOff, encrypted: Boolean(flags & 1) })
    pos += 46 + nameLen + extraLen + commentLen
  }
  return entries
}

async function readZipEntry(bytes, entry) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const off = entry.localOff
  if (off + 30 > bytes.length || view.getUint32(off, true) !== 0x04034b50) {
    throw new Error('Corrupted ZIP local header')
  }
  const nameLen = view.getUint16(off + 26, true)
  const extraLen = view.getUint16(off + 28, true)
  const start = off + 30 + nameLen + extraLen
  const end = start + entry.compSize
  if (end > bytes.length) throw new Error('Truncated ZIP entry')
  const slice = bytes.subarray(start, end)
  if (entry.method === 0) return slice
  if (entry.method === 8) return await inflateBounded(slice, 'deflate-raw')
  throw new Error('Unsupported ZIP compression method ' + entry.method)
}

async function extractOfficeOrZip(bytes) {
  const entries = parseZipEntries(bytes)
  if (entries.some(e => e.encrypted)) {
    return { encrypted: true, text: '', links: [], macroPresent: false }
  }
  const macroPresent = entries.some(e => /vbaProject\.bin$/i.test(e.name))
  const textParts = []
  const links = new Set()
  const targets = entries.filter(e =>
    /^(?:word\/document\.xml|xl\/sharedStrings\.xml|xl\/worksheets\/sheet\d+\.xml|ppt\/slides\/slide\d+\.xml)$/i.test(e.name) ||
    /\.rels$/i.test(e.name)
  )
  let decompTotal = 0
  for (const entry of targets) {
    if (entry.uncompSize > MAX_DECOMPRESS_BYTES || decompTotal + entry.uncompSize > MAX_DECOMPRESS_BYTES) {
      throw new Error('Archive decompressed size limit exceeded')
    }
    const raw = await readZipEntry(bytes, entry)
    decompTotal += raw.byteLength
    const xml = new TextDecoder().decode(raw)
    if (/\.rels$/i.test(entry.name)) {
      for (const m of xml.matchAll(/Target="(https?:\/\/[^"]+)"/gi)) links.add(decodeXmlEntities(m[1]))
    } else {
      const stripped = decodeXmlEntities(xml.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim()
      if (stripped) textParts.push(stripped)
    }
  }
  return { encrypted: false, text: textParts.join('\n'), links: [...links], macroPresent, entryCount: entries.length }
}

function unescapePdfString(s) {
  return s
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\([()\\])/g, '$1')
    .replace(/\\([0-7]{1,3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)))
}

function extractPdfOperators(rawStr) {
  const parts = []
  for (const m of rawStr.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g)) {
    parts.push(unescapePdfString(m[1]))
  }
  for (const m of rawStr.matchAll(/\[([^\]]+)\]\s*TJ/g)) {
    for (const inner of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g)) {
      parts.push(unescapePdfString(inner[1]))
    }
  }
  return parts.join(' ').replace(/\s+/g, ' ').trim()
}

async function extractPdf(bytes) {
  const latin = new TextDecoder('latin1').decode(bytes)
  if (!latin.startsWith('%PDF-')) throw new Error('Invalid PDF header')
  if (/\/Encrypt\b/.test(latin)) return { encrypted: true, corrupted: false, text: '', links: [] }
  if (!latin.includes('%%EOF') && !latin.includes('endobj') && !latin.includes('stream')) {
    return { encrypted: false, corrupted: true, text: '', links: [] }
  }
  const links = new Set()
  for (const m of latin.matchAll(/\/URI\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)/g)) {
    links.add(unescapePdfString(m[1]))
  }
  const texts = []
  const direct = extractPdfOperators(latin)
  if (direct) texts.push(direct)

  let pos = 0
  while (pos < bytes.length) {
    const sIdx = latin.indexOf('stream', pos)
    if (sIdx < 0) break
    let dataStart = sIdx + 6
    if (latin[dataStart] === '\r' && latin[dataStart + 1] === '\n') dataStart += 2
    else if (latin[dataStart] === '\n' || latin[dataStart] === '\r') dataStart += 1
    const eIdx = latin.indexOf('endstream', dataStart)
    if (eIdx < 0) {
      if (!texts.length) return { encrypted: false, corrupted: true, text: '', links: [...links] }
      break
    }
    const header = latin.slice(Math.max(0, sIdx - 220), sIdx)
    if (/\/FlateDecode\b/.test(header)) {
      let end = eIdx
      if (latin[end - 1] === '\n') end--
      if (latin[end - 1] === '\r') end--
      try {
        const dec = await inflateBounded(bytes.subarray(dataStart, end), 'deflate', 4 * 1024 * 1024)
        const decStr = new TextDecoder('latin1').decode(dec)
        const t = extractPdfOperators(decStr)
        if (t) texts.push(t)
      } catch {
        // Ignore corrupted individual stream if other streams exist
      }
    }
    pos = eIdx + 9
  }
  const joined = texts.join('\n').trim()
  if (!joined && !latin.includes('%%EOF') && !latin.includes('/Type')) {
    return { encrypted: false, corrupted: true, text: '', links: [...links] }
  }
  return { encrypted: false, corrupted: false, text: joined, links: [...links] }
}

function extractImageMetadataText(bytes, ext) {
  const parts = []
  if (ext === 'png' && bytes.length > 8) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    let off = 8
    while (off + 12 <= bytes.length) {
      const len = view.getUint32(off, false)
      const type = String.fromCharCode(bytes[off+4], bytes[off+5], bytes[off+6], bytes[off+7])
      if (off + 12 + len > bytes.length) break
      if (type === 'tEXt' || type === 'iTXt') {
        const raw = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(off + 8, off + 8 + len)).replace(/\0+/g, ' ').trim()
        if (raw) parts.push(raw)
      }
      if (type === 'IEND') break
      off += 12 + len
    }
  } else if ((ext === 'jpg' || ext === 'jpeg') && bytes.length > 4) {
    let off = 2
    while (off + 4 <= bytes.length) {
      if (bytes[off] !== 0xff) break
      const marker = bytes[off + 1]
      if (marker === 0xd9 || marker === 0xda) break
      const len = (bytes[off + 2] << 8) | bytes[off + 3]
      if (len < 2 || off + 2 + len > bytes.length) break
      if (marker === 0xfe) {
        const com = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(off + 4, off + 2 + len)).trim()
        if (com) parts.push(com)
      }
      off += 2 + len
    }
  }
  return parts.join('\n')
}

function stripHtmlSafe(html) {
  const links = new Set()
  for (const m of html.matchAll(/href\s*=\s*["'](https?:\/\/[^"']+)["']/gi)) links.add(decodeXmlEntities(m[1]))
  const text = decodeXmlEntities(
    html
      .replace(/<(script|style|noscript|iframe|object|embed)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim()
  return { text, links: [...links] }
}

async function decodeImageQr(bytes, mime) {
  if (typeof createImageBitmap !== 'function' || typeof OffscreenCanvas !== 'function') return null
  try {
    const blob = new Blob([bytes], { type: mime || 'image/png' })
    const bmp = await createImageBitmap(blob)
    const w = Math.min(bmp.width, 1024)
    const h = Math.min(bmp.height, 1024)
    const canvas = new OffscreenCanvas(w, h)
    const ctx = canvas.getContext('2d')
    ctx.drawImage(bmp, 0, 0, w, h)
    bmp.close?.()
    if (typeof BarcodeDetector === 'function') {
      try {
        const bd = new BarcodeDetector({ formats: ['qr_code'] })
        const res = await bd.detect(canvas)
        if (res?.length && res[0].rawValue) return res[0].rawValue
      } catch {}
    }
    const imgData = ctx.getImageData(0, 0, w, h)
    return decodeQrFromRgba(imgData.data, w, h)
  } catch {
    return null
  }
}

export async function inspectFileBuffer({ buffer, filename = '', mime = '', threatHashes = null, fileHashes = null, ocrTextHook = null } = {}) {
  const t0 = performance.now()
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer || 0)
  const lowerName = String(filename || '').toLowerCase()
  const ext = lowerName.includes('.') ? lowerName.split('.').pop() : ''
  const metaCheck = inspectDownloadCandidate({ filename, mime, threatHashes })

  if (bytes.byteLength > MAX_FILE_BYTES) {
    return {
      stage: 'unable_to_inspect',
      status: 'UNCERTAIN',
      reason: `File size (${(bytes.byteLength / (1024 * 1024)).toFixed(1)} MB) exceeds the 15 MB local inspection limit.`,
      filename,
      ext,
      sizeBytes: bytes.byteLength,
      metadataChecked: true,
      contentScanned: false,
      reputationChecked: false,
      qrScanned: false,
      ocrStatus: 'skipped_size_limit',
      indicators: [],
      qrPayloads: [],
      durationMs: Math.round((performance.now() - t0) * 100) / 100
    }
  }

  const sha256 = await sha256BytesHex(bytes)
  const hashMatched = Boolean(fileHashes && (typeof fileHashes.has === 'function' ? fileHashes.has(sha256) : Array.isArray(fileHashes) && fileHashes.includes(sha256)))

  const isPe = bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a
  const isElf = bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46
  if (isPe || isElf || metaCheck.doubleExt || ['exe', 'msi', 'bat', 'cmd', 'scr', 'ps1', 'vbs', 'apk', 'jar'].includes(ext)) {
    const reasons = [...metaCheck.reasons]
    if (hashMatched) reasons.unshift('SHA-256 hash matches a known malicious file in local threat intelligence.')
    return {
      stage: 'metadata_and_hash_checked',
      status: (hashMatched || metaCheck.risk === 'high') ? 'SUSPICIOUS' : 'UNCERTAIN',
      family: 'download',
      reason: reasons[0] || 'Executable or installable file; contents are not executed or fully antivirus-scanned.',
      indicators: reasons,
      riskScore: hashMatched ? 96 : (metaCheck.risk === 'high' ? 86 : 60),
      filename,
      ext,
      sha256,
      sizeBytes: bytes.byteLength,
      metadataChecked: true,
      contentScanned: false,
      reputationChecked: Boolean(fileHashes),
      hashMatched,
      qrScanned: false,
      ocrStatus: 'not_applicable',
      qrPayloads: [],
      durationMs: Math.round((performance.now() - t0) * 100) / 100
    }
  }

  let extractedText = '', links = [], encrypted = false, corrupted = false, macroPresent = false
  let qrScanned = false, qrPayloads = [], ocrStatus = 'not_applicable'

  try {
    const isPdf = (bytes.length >= 5 && String.fromCharCode(...bytes.subarray(0, 5)) === '%PDF-') || ext === 'pdf'
    const isZip = (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) || ['docx', 'xlsx', 'pptx', 'zip'].includes(ext)
    const isImg = ['png', 'jpg', 'jpeg', 'webp'].includes(ext) || /^image\//.test(mime)

    if (isPdf) {
      const pdf = await extractPdf(bytes)
      encrypted = pdf.encrypted; corrupted = pdf.corrupted; extractedText = pdf.text; links = pdf.links
    } else if (isZip) {
      const z = await extractOfficeOrZip(bytes)
      encrypted = z.encrypted; extractedText = z.text; links = z.links; macroPresent = z.macroPresent
    } else if (isImg) {
      qrScanned = true
      const metaText = extractImageMetadataText(bytes, ext)
      const qrText = await decodeImageQr(bytes, mime)
      if (qrText) {
        qrPayloads.push(analyzeQrPayload(qrText, threatHashes))
        extractedText = [metaText, qrText].filter(Boolean).join('\n')
      } else {
        extractedText = metaText
      }
      if (typeof ocrTextHook === 'function') {
        const ocrOut = await ocrTextHook(bytes, ext)
        if (ocrOut) { extractedText = [extractedText, ocrOut].filter(Boolean).join('\n'); ocrStatus = 'local_ocr_completed' }
      } else {
        ocrStatus = 'unavailable_offline'
      }
    } else if (['html', 'htm'].includes(ext) || /html/.test(mime)) {
      const h = stripHtmlSafe(new TextDecoder('utf-8', { fatal: false }).decode(bytes))
      extractedText = h.text; links = h.links
    } else if (['txt', 'csv', 'log', 'md'].includes(ext) || /^text\//.test(mime)) {
      extractedText = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    } else {
      return {
        stage: 'unable_to_inspect',
        status: 'UNCERTAIN',
        reason: `Unsupported file format (.${ext || 'unknown'}). Metadata checked only.`,
        filename, ext, sha256, sizeBytes: bytes.byteLength,
        metadataChecked: true, contentScanned: false, reputationChecked: Boolean(fileHashes), hashMatched,
        qrScanned: false, ocrStatus: 'not_applicable', qrPayloads: [], indicators: [],
        durationMs: Math.round((performance.now() - t0) * 100) / 100
      }
    }
  } catch (err) {
    corrupted = true
    return {
      stage: 'scan_incomplete',
      status: 'UNCERTAIN',
      reason: `Scan incomplete: ${err?.message || 'corrupted or malformed document'}.`,
      filename, ext, sha256, sizeBytes: bytes.byteLength,
      metadataChecked: true, contentScanned: false, reputationChecked: Boolean(fileHashes), hashMatched,
      qrScanned, ocrStatus, qrPayloads, indicators: [], corrupted: true,
      durationMs: Math.round((performance.now() - t0) * 100) / 100
    }
  }

  if (encrypted) {
    return {
      stage: 'unable_to_inspect',
      status: 'UNCERTAIN',
      reason: 'Password-protected or encrypted file. Contents cannot be inspected locally.',
      filename, ext, sha256, sizeBytes: bytes.byteLength,
      metadataChecked: true, contentScanned: false, reputationChecked: Boolean(fileHashes), hashMatched,
      encrypted: true, qrScanned: false, ocrStatus: 'not_applicable', qrPayloads: [], indicators: [],
      durationMs: Math.round((performance.now() - t0) * 100) / 100
    }
  }

  if (corrupted) {
    return {
      stage: 'scan_incomplete',
      status: 'UNCERTAIN',
      reason: 'Corrupted or truncated document structure; readable text could not be verified.',
      filename, ext, sha256, sizeBytes: bytes.byteLength,
      metadataChecked: true, contentScanned: false, reputationChecked: Boolean(fileHashes), hashMatched,
      corrupted: true, qrScanned, ocrStatus, qrPayloads, indicators: [],
      durationMs: Math.round((performance.now() - t0) * 100) / 100
    }
  }

  const analysis = analyzeDocumentContext(extractedText, { filename, links, threatHashes })
  const indicators = [...(analysis.indicators || [])]
  if (macroPresent) indicators.push('Macro-enabled Office document (vbaProject.bin present, not executed)')
  if (hashMatched) indicators.unshift('SHA-256 hash matches known malicious file')
  for (const q of qrPayloads) {
    for (const r of q.reasons || []) if (!indicators.includes(r)) indicators.push(r)
  }
  const qrRisky = qrPayloads.some(q => q.risk === 'high' || q.risk === 'suspicious')
  const finalStatus = (hashMatched || analysis.status === 'SUSPICIOUS' || qrRisky) ? 'SUSPICIOUS' : analysis.status
  return {
    stage: 'analysis_completed',
    status: finalStatus,
    family: hashMatched ? 'download' : (qrRisky && analysis.status !== 'SUSPICIOUS' ? 'link' : analysis.family),
    reason: hashMatched ? 'SHA-256 hash matches known malicious file.' : (qrRisky && analysis.status !== 'SUSPICIOUS' ? qrPayloads[0].reasons[0] : analysis.reason),
    indicators,
    riskScore: hashMatched ? 96 : Math.max(analysis.riskScore || 0, qrRisky ? 76 : 0),
    excerpt: redactSensitive(analysis.excerpt || extractedText.slice(0, 220)),
    educationalContext: Boolean(analysis.educationalContext),
    filename, ext, sha256, sizeBytes: bytes.byteLength,
    metadataChecked: true,
    contentScanned: Boolean(extractedText.length > 0 || !isImgOrEmpty(ext, qrPayloads)),
    reputationChecked: Boolean(fileHashes),
    hashMatched,
    macroPresent,
    qrScanned,
    qrPayloads,
    ocrStatus,
    links: links.slice(0, 20).map(redactUrlQuery),
    durationMs: Math.round((performance.now() - t0) * 100) / 100
  }
}

function isImgOrEmpty(ext, qrPayloads) {
  return ['png', 'jpg', 'jpeg', 'webp'].includes(ext) && (!qrPayloads || qrPayloads.length === 0)
}
