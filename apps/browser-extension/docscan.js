import { analyzeQrPayload, extractPdfContent, inspectDownloadCandidate, redactSensitive, redactUrlQuery } from './context.js'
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

function decodeAscii85(rawBytes) {
  const s = new TextDecoder('latin1').decode(rawBytes)
  const endMark = s.indexOf('~>')
  const body = (endMark >= 0 ? s.slice(0, endMark) : s).replace(/^<~/, '')
  const out = []
  let tuple = []
  for (let i = 0; i < body.length; i++) {
    const ch = body.charCodeAt(i)
    if (ch <= 32) continue
    if (ch === 122 && tuple.length === 0) { out.push(0, 0, 0, 0); continue } // 'z'
    if (ch < 33 || ch > 117) continue
    tuple.push(ch - 33)
    if (tuple.length === 5) {
      let val = 0
      for (const n of tuple) val = val * 85 + n
      out.push((val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff)
      tuple = []
    }
  }
  if (tuple.length > 1) {
    const pad = 5 - tuple.length
    for (let i = 0; i < pad; i++) tuple.push(84)
    let val = 0
    for (const n of tuple) val = val * 85 + n
    const keep = 4 - pad
    for (let i = 0; i < keep; i++) out.push((val >>> (24 - i * 8)) & 0xff)
  }
  return new Uint8Array(out)
}

function decodeAsciiHex(rawBytes) {
  const hex = new TextDecoder('latin1').decode(rawBytes).replace(/[^0-9a-fA-F]/g, '')
  const len = Math.ceil(hex.length / 2)
  const out = new Uint8Array(len)
  for (let i = 0; i < len; i++) {
    const pair = hex.slice(i * 2, i * 2 + 2).padEnd(2, '0')
    out[i] = parseInt(pair, 16)
  }
  return out
}

function decodePdfHexString(hex) {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '')
  if (!clean) return ''
  const bytes = new Uint8Array(Math.ceil(clean.length / 2))
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2).padEnd(2, '0'), 16)
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = ''
    for (let i = 2; i + 1 < bytes.length; i += 2) out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1])
    return out
  }
  return new TextDecoder('latin1').decode(bytes)
}

function extractPdfOperators(rawStr) {
  if (!/\b(?:BT|Tj|TJ)\b/.test(rawStr)) return ''
  const parts = []
  for (const m of rawStr.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|<([0-9a-fA-F\s]+)>\s*Tj/g)) {
    parts.push(m[1] !== undefined ? unescapePdfString(m[1]) : decodePdfHexString(m[2]))
  }
  for (const m of rawStr.matchAll(/\[([^\]]+)\]\s*TJ/g)) {
    let chunk = ''
    for (const inner of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9a-fA-F\s]+)>/g)) {
      chunk += inner[1] !== undefined ? unescapePdfString(inner[1]) : decodePdfHexString(inner[2])
    }
    if (chunk) parts.push(chunk)
  }
  return parts.join('\n').replace(/[ \t]+/g, ' ').trim()
}

async function extractPdf(bytes) {
  const latin = new TextDecoder('latin1').decode(bytes)
  if (!latin.startsWith('%PDF-')) throw new Error('Invalid PDF header')
  if (/\/Encrypt\b/.test(latin)) return { encrypted: true, corrupted: false, text: '', pages: [], links: [] }
  if (!latin.includes('%%EOF') && !latin.includes('endobj') && !latin.includes('stream')) {
    return { encrypted: false, corrupted: true, text: '', pages: [], links: [] }
  }
  const links = new Set()
  for (const m of latin.matchAll(/\/URI\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)/g)) {
    links.add(unescapePdfString(m[1]))
  }
  const pages = []
  const direct = extractPdfOperators(latin)
  if (direct) pages.push({ page: 1, text: direct })

  let pos = 0, pageIdx = pages.length
  while (pos < bytes.length) {
    const sIdx = latin.indexOf('stream', pos)
    if (sIdx < 0) break
    let dataStart = sIdx + 6
    if (latin[dataStart] === '\r' && latin[dataStart + 1] === '\n') dataStart += 2
    else if (latin[dataStart] === '\n' || latin[dataStart] === '\r') dataStart += 1
    const eIdx = latin.indexOf('endstream', dataStart)
    if (eIdx < 0) {
      if (!pages.length) return { encrypted: false, corrupted: true, text: '', pages: [], links: [...links] }
      break
    }
    const header = latin.slice(Math.max(0, sIdx - 280), sIdx)
    let end = eIdx
    if (latin[end - 1] === '\n') end--
    if (latin[end - 1] === '\r') end--
    let cur = bytes.subarray(dataStart, end)
    try {
      const filters = header.match(/\/(?:ASCII85Decode|ASCIIHexDecode|FlateDecode)\b/g) || []
      for (const flt of filters) {
        if (flt === '/ASCII85Decode') cur = decodeAscii85(cur)
        else if (flt === '/ASCIIHexDecode') cur = decodeAsciiHex(cur)
        else if (flt === '/FlateDecode') cur = await inflateBounded(cur, 'deflate', 4 * 1024 * 1024)
      }
      if (filters.length || !/\/Subtype\s*\/Image\b/i.test(header)) {
        const decStr = new TextDecoder('latin1').decode(cur)
        if (!decStr.includes('c2pa.assertions') && !decStr.includes('jumdc2pa')) {
          const t = extractPdfOperators(decStr)
          if (t) {
            pageIdx++
            pages.push({ page: pageIdx, text: t })
          }
        }
      }
    } catch {
      // Ignore corrupted individual stream if other streams exist
    }
    pos = eIdx + 9
  }
  const joined = pages.map(p => p.text).join('\n').trim()
  if (!joined && !latin.includes('%%EOF') && !latin.includes('/Type')) {
    return { encrypted: false, corrupted: true, text: '', pages: [], links: [...links] }
  }
  return { encrypted: false, corrupted: false, text: joined, pages, links: [...links] }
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

  let extractedText = '', links = [], pages = [], encrypted = false, corrupted = false, macroPresent = false
  let qrScanned = false, qrPayloads = [], ocrStatus = 'not_applicable'

  try {
    const isPdf = (bytes.length >= 5 && String.fromCharCode(...bytes.subarray(0, 5)) === '%PDF-') || ext === 'pdf'
    const isZip = (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) || ['docx', 'xlsx', 'pptx', 'zip'].includes(ext)
    const isImg = ['png', 'jpg', 'jpeg', 'webp'].includes(ext) || /^image\//.test(mime)

    if (isPdf) {
      const pdf = await extractPdfContent(bytes)
      encrypted = pdf.encrypted; corrupted = pdf.corrupted; extractedText = pdf.text; pages = pdf.pages || []; links = pdf.links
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
  const pageFindings = []
  for (const pg of pages) {
    const pa = analyzeDocumentContext(pg.text, { filename, links, threatHashes })
    pageFindings.push({
      page: pg.page,
      status: pa.status,
      privacySensitivity: pa.privacySensitivity,
      indicators: pa.indicators || [],
      excerpt: redactSensitive(pa.excerpt || pg.text.slice(0, 160))
    })
  }
  const indicators = [...(analysis.indicators || [])]
  if (macroPresent) indicators.push('Macro-enabled Office document (vbaProject.bin present, not executed)')
  if (hashMatched) indicators.unshift('SHA-256 hash matches known malicious file')
  for (const q of qrPayloads) {
    for (const r of q.reasons || []) if (!indicators.includes(r)) indicators.push(r)
  }
  const qrRisky = qrPayloads.some(q => q.risk === 'high' || q.risk === 'suspicious')
  const finalStatus = (hashMatched || analysis.status === 'SUSPICIOUS' || qrRisky) ? 'SUSPICIOUS' : analysis.status
  const contentScanned = Boolean(extractedText.length > 0 || !isImgOrEmpty(ext, qrPayloads))
  return {
    stage: 'analysis_completed',
    scanCompleteness: contentScanned ? 'complete' : 'partial',
    status: finalStatus,
    scamRisk: finalStatus,
    scamCategory: hashMatched ? 'download' : (qrRisky && analysis.status !== 'SUSPICIOUS' ? 'link' : analysis.scamCategory),
    privacySensitivity: analysis.privacySensitivity || 'none',
    privacyCategory: analysis.privacyCategory || null,
    privacySignals: analysis.privacySignals || [],
    recommendedActions: analysis.recommendedActions || [],
    family: hashMatched ? 'download' : (qrRisky && analysis.status !== 'SUSPICIOUS' ? 'link' : analysis.family),
    reason: hashMatched ? 'SHA-256 hash matches known malicious file.' : (qrRisky && analysis.status !== 'SUSPICIOUS' ? qrPayloads[0].reasons[0] : analysis.reason),
    indicators,
    riskScore: hashMatched ? 96 : Math.max(analysis.riskScore || 0, qrRisky ? 76 : 0),
    excerpt: redactSensitive(analysis.excerpt || extractedText.slice(0, 220)),
    educationalContext: Boolean(analysis.educationalContext),
    filename, ext, sha256, sizeBytes: bytes.byteLength,
    metadataChecked: true,
    contentScanned,
    reputationChecked: Boolean(fileHashes),
    hashMatched,
    macroPresent,
    qrScanned,
    qrPayloads,
    ocrStatus,
    pages: pageFindings,
    links: links.slice(0, 20).map(redactUrlQuery),
    durationMs: Math.round((performance.now() - t0) * 100) / 100
  }
}

function isImgOrEmpty(ext, qrPayloads) {
  return ['png', 'jpg', 'jpeg', 'webp'].includes(ext) && (!qrPayloads || qrPayloads.length === 0)
}
