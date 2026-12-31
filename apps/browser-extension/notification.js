// Shared CyberShieldNotification component and centralized UI design tokens.

export const CS_UI_TOKENS = {
  width: 380,
  height: 360,
  marginTop: 16,
  marginRight: 16,
  radius: 16,
  padding: 16,
  widgetWidth: 280,
  widgetHeight: 60,
  bg: 'linear-gradient(165deg, rgba(8,15,28,0.97) 0%, rgba(17,28,48,0.97) 100%)',
  bgSolid: '#080F1C',
  bgSecondary: '#111C30',
  text: '#F8FAFC',
  textMuted: '#E2E8F0',
  textSubtle: '#CBD5E1',
  severity: {
    active: { accent: '#2DD4BF', border: 'rgba(45,212,191,0.78)', glow: 'rgba(45,212,191,0.24)', chipBg: 'rgba(45,212,191,0.16)', chipText: '#99F6E4' },
    suspicious: { accent: '#F59E0B', border: 'rgba(245,158,11,0.88)', glow: 'rgba(245,158,11,0.28)', chipBg: 'rgba(245,158,11,0.16)', chipText: '#FDE68A' },
    high: { accent: '#FF365F', border: 'rgba(255,54,95,0.92)', glow: 'rgba(255,54,95,0.32)', chipBg: 'rgba(255,54,95,0.18)', chipText: '#FECDD3' },
    info: { accent: '#22D3EE', border: 'rgba(34,211,238,0.82)', glow: 'rgba(34,211,238,0.24)', chipBg: 'rgba(34,211,238,0.16)', chipText: '#A5F3FC' },
    unavailable: { accent: '#94A3B8', border: 'rgba(148,163,184,0.65)', glow: 'rgba(148,163,184,0.16)', chipBg: 'rgba(148,163,184,0.16)', chipText: '#E2E8F0' }
  }
}

let csActiveNotif = null

export function closeActiveCyberShieldNotification() {
  if (csActiveNotif) {
    try { csActiveNotif.onCloseCb?.() } catch {}
    csActiveNotif.box?.remove()
    csActiveNotif = null
  }
}

export function showCyberShieldNotification({
  dataAttr = 'data-cs-alert',
  role = 'alertdialog',
  ariaLabel = 'CyberShield Security Notification',
  severity = 'high',
  category = 'SECURITY ALERT',
  title = 'Security Warning',
  badgeText = '',
  riskScore = null,
  summary = '',
  preview = '',
  chips = [],
  bullets = [],
  advice = '',
  detailsSummary = 'Technical details',
  detailsText = '',
  checkboxLabel = '',
  onCheckboxChange = null,
  actions = [],
  dragKey = 'notif',
  topOffset = 84,
  makeDraggableFn = null,
  onClose = null,
  autoCloseMs = 0
} = {}) {
  closeActiveCyberShieldNotification()
  const sev = CS_UI_TOKENS.severity[severity] || CS_UI_TOKENS.severity.high
  const box = document.createElement('div')
  box.setAttribute(dataAttr, '')
  box.setAttribute('data-cs-unified-notif', '1')
  box.style.cssText = `all:initial!important;display:block!important;position:fixed!important;top:${topOffset}px!important;right:${CS_UI_TOKENS.marginRight}px!important;z-index:2147483647!important;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif!important;font-size:16px!important;zoom:1!important`

  const root = box.attachShadow({ mode: 'closed' })
  const st = document.createElement('style')
  st.textContent = `
    :host{all:initial;font-size:16px;line-height:1.5}
    @keyframes csUIn{from{opacity:0;transform:translate3d(24px,0,0) scale(.97)}to{opacity:1;transform:none}}
    @keyframes csUOut{from{opacity:1;transform:none}to{opacity:0;transform:translate3d(24px,0,0) scale(.97)}}
    @keyframes csURipple{0%{transform:scale(.9);opacity:.55}100%{transform:scale(1.65);opacity:0}}
    @keyframes csUBar{from{width:0}to{width:var(--risk,75%)}}
    @media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
    .panel{
      width:min(${CS_UI_TOKENS.width}px, calc(100vw - 32px));
      height:${CS_UI_TOKENS.height}px;
      max-height:calc(100vh - 104px);
      display:flex;
      flex-direction:column;
      box-sizing:border-box;
      padding:${CS_UI_TOKENS.padding}px;
      border-radius:${CS_UI_TOKENS.radius}px;
      background:${CS_UI_TOKENS.bg};
      backdrop-filter:blur(16px);
      border:1.5px solid ${sev.border};
      box-shadow:0 24px 56px rgba(0,0,0,.72), 0 0 28px ${sev.glow};
      color:${CS_UI_TOKENS.text};
      font:400 15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
      direction:ltr;
      overflow:hidden;
      animation:csUIn .24s cubic-bezier(.22,1,.36,1);
      position:relative;
    }
    .panel.out{animation:csUOut .16s ease-in forwards}
    .panel::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,${sev.accent},#22D3EE,${sev.accent});pointer-events:none}
    .hdr{display:flex;align-items:center;justify-content:space-between;gap:10px;flex:0 0 auto;margin-bottom:8px;cursor:grab}
    .hdr-l{display:flex;align-items:center;gap:8px;min-width:0;font:700 13px/1.3 system-ui,sans-serif;letter-spacing:.04em;text-transform:uppercase;color:${sev.accent}}
    .ico{position:relative;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;background:${sev.chipBg};color:${sev.accent};flex-shrink:0}
    .ico::after{content:'';position:absolute;inset:0;border-radius:8px;border:1.5px solid ${sev.border};animation:csURipple 1.3s ease-out 1 forwards;pointer-events:none}
    .cat{overflow-wrap:anywhere}
    .x{all:unset;display:grid;place-items:center;width:28px;height:28px;border-radius:8px;color:${CS_UI_TOKENS.textSubtle};font:700 18px/1 system-ui,sans-serif;cursor:pointer;flex-shrink:0}
    .x:hover{background:rgba(148,163,184,.24);color:${CS_UI_TOKENS.text}}
    .x:focus-visible{outline:2px solid #22D3EE}
    .trow{display:flex;align-items:flex-start;justify-content:space-between;gap:8px;flex:0 0 auto;margin-bottom:8px}
    h2{margin:0;font:700 20px/1.3 system-ui,sans-serif;color:${CS_UI_TOKENS.text};overflow-wrap:anywhere}
    .pill{font:700 13px/1.2 system-ui,sans-serif;padding:4px 9px;border-radius:999px;background:${sev.chipBg};color:${sev.chipText};border:1px solid ${sev.border};white-space:nowrap;flex-shrink:0}
    .body{flex:1 1 auto;min-height:0;overflow-y:auto;padding-right:4px;display:flex;flex-direction:column;gap:10px}
    .body::-webkit-scrollbar{width:5px}
    .body::-webkit-scrollbar-thumb{background:rgba(148,163,184,.36);border-radius:4px}
    .summary{margin:0;font:400 15px/1.5 system-ui,sans-serif;color:${CS_UI_TOKENS.textMuted}}
    .preview{font:500 14px/1.5 ui-monospace,SFMono-Regular,monospace;color:${CS_UI_TOKENS.text};background:rgba(8,15,28,.86);border:1px solid rgba(148,163,184,.22);border-radius:10px;padding:8px 10px;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;word-break:break-word;flex:0 0 auto}
    .rtrack{height:6px;background:rgba(255,255,255,.1);border-radius:99px;overflow:hidden;flex:0 0 auto}
    .rfill{height:100%;width:var(--risk,75%);background:linear-gradient(90deg,#F59E0B,${sev.accent});border-radius:99px;animation:csUBar .5s ease-out forwards}
    .chips{display:flex;flex-wrap:wrap;gap:6px}
    .chip{font:600 13px/1.35 system-ui,sans-serif;padding:4px 9px;border-radius:999px;background:${sev.chipBg};color:${sev.chipText};border:1px solid ${sev.border}}
    ul{margin:0;padding-left:18px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textMuted}}
    li{margin:3px 0}
    .advice{font:400 13.5px/1.5 system-ui,sans-serif;background:${CS_UI_TOKENS.bgSecondary};border:1px solid rgba(148,163,184,.22);border-radius:10px;padding:8px 10px;color:${CS_UI_TOKENS.textMuted}}
    details{border-radius:10px;background:rgba(17,28,48,.72);border:1px solid rgba(148,163,184,.22);padding:7px 10px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textSubtle}}
    summary{cursor:pointer;font:600 13px/1.4 system-ui,sans-serif;color:#22D3EE;user-select:none}
    .dtxt{margin-top:6px;word-break:break-word;color:${CS_UI_TOKENS.textMuted};font-size:13px;line-height:1.5}
    .ack{display:flex;align-items:flex-start;gap:8px;font-size:13px;line-height:1.5;color:${CS_UI_TOKENS.textMuted};cursor:pointer}
    .acts{display:flex;flex-wrap:wrap;gap:8px;flex:0 0 auto;margin-top:10px;padding-top:8px;border-top:1px solid rgba(148,163,184,.18)}
    button{all:unset;box-sizing:border-box;cursor:pointer;border-radius:9px;padding:8px 13px;font:600 14px/1.25 system-ui,sans-serif;transition:transform .12s,filter .12s}
    button:hover{filter:brightness(1.08);transform:translateY(-1px)}
    button:active{transform:scale(.97)}
    button:disabled{opacity:.45;cursor:not-allowed;transform:none}
    button:focus-visible{outline:2px solid #22D3EE;outline-offset:1px}
    .pri{background:linear-gradient(135deg,#2DD4BF,#22D3EE);color:#080F1C;font-weight:700}
    .sec{background:${CS_UI_TOKENS.bgSecondary};color:${CS_UI_TOKENS.text};border:1px solid rgba(148,163,184,.32)}
    .danger{background:transparent;color:#FCA5A5;border:1px solid rgba(255,54,95,.45)}
  `

  const panel = document.createElement('section')
  panel.className = 'panel'
  panel.setAttribute('role', role)
  panel.setAttribute('aria-label', ariaLabel)

  const closeNow = () => {
    if (csActiveNotif?.box === box) csActiveNotif = null
    box.remove()
    try { onClose?.() } catch {}
  }

  const hdr = document.createElement('div')
  hdr.className = 'hdr'
  const hdrL = document.createElement('div')
  hdrL.className = 'hdr-l'
  const ico = document.createElement('span')
  ico.className = 'ico'
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('width', '17')
  svg.setAttribute('height', '17')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2.2')
  const sp1 = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  sp1.setAttribute('d', 'M12 2 20 5.5v6.2c0 5.1-3.4 9.6-8 10.8-4.6-1.2-8-5.7-8-10.8V5.5L12 2z')
  const sp2 = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  sp2.setAttribute('d', severity === 'active' ? 'm8.5 12.2 2.3 2.3 4.7-5' : 'M12 8v5m0 3h.01')
  svg.append(sp1, sp2)
  ico.append(svg)
  const cat = document.createElement('span')
  cat.className = 'cat'
  cat.textContent = `CYBERSHIELD AI · ${category}`
  hdrL.append(ico, cat)

  const xBtn = document.createElement('span')
  xBtn.className = 'x'
  xBtn.tabIndex = 0
  xBtn.setAttribute('aria-label', 'Close warning')
  xBtn.textContent = '×'
  xBtn.onclick = e => { e.stopPropagation(); closeNow() }
  xBtn.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); closeNow() } }
  hdr.append(hdrL, xBtn)

  const trow = document.createElement('div')
  trow.className = 'trow'
  const h2 = document.createElement('h2')
  h2.textContent = title
  trow.append(h2)
  if (badgeText) {
    const pill = document.createElement('span')
    pill.className = 'pill'
    pill.textContent = badgeText
    trow.append(pill)
  }

  const body = document.createElement('div')
  body.className = 'body'
  if (Number.isFinite(riskScore) && riskScore > 0) {
    const rtrack = document.createElement('div')
    rtrack.className = 'rtrack'
    const rfill = document.createElement('div')
    rfill.className = 'rfill'
    rfill.style.setProperty('--risk', Math.min(100, Math.max(8, Math.round(riskScore))) + '%')
    rtrack.append(rfill)
    body.append(rtrack)
  }
  if (summary) {
    const p = document.createElement('p')
    p.className = 'summary'
    p.textContent = summary
    body.append(p)
  }
  if (preview) {
    const prev = document.createElement('div')
    prev.className = 'preview'
    prev.textContent = preview
    body.append(prev)
  }
  if (chips && chips.length) {
    const cw = document.createElement('div')
    cw.className = 'chips'
    for (const ch of chips.slice(0, 6)) {
      const s = document.createElement('span')
      s.className = 'chip'
      s.textContent = ch
      cw.append(s)
    }
    body.append(cw)
  }
  if (bullets && bullets.length) {
    const ul = document.createElement('ul')
    for (const b of bullets.slice(0, 5)) {
      const li = document.createElement('li')
      li.textContent = b
      ul.append(li)
    }
    body.append(ul)
  }
  if (advice) {
    const adv = document.createElement('div')
    adv.className = 'advice'
    adv.textContent = advice
    body.append(adv)
  }
  if (detailsText) {
    const det = document.createElement('details')
    const sum = document.createElement('summary')
    sum.textContent = detailsSummary
    const dtxt = document.createElement('div')
    dtxt.className = 'dtxt'
    dtxt.textContent = detailsText
    det.append(sum, dtxt)
    body.append(det)
  }
  if (checkboxLabel) {
    const lbl = document.createElement('label')
    lbl.className = 'ack'
    const cb = document.createElement('input')
    cb.type = 'checkbox'
    cb.onchange = () => onCheckboxChange?.(cb.checked)
    lbl.append(cb, document.createTextNode(checkboxLabel))
    body.append(lbl)
  }

  const acts = document.createElement('div')
  acts.className = 'acts'
  const btnMap = {}
  for (const a of actions) {
    const b = document.createElement('button')
    b.type = 'button'
    b.className = a.variant === 'primary' ? 'pri' : (a.variant === 'danger' ? 'danger' : 'sec')
    b.textContent = a.label
    if (a.disabled) b.disabled = true
    b.onclick = e => {
      e.stopPropagation()
      a.onClick?.({ close: closeNow, button: b })
    }
    if (a.id) btnMap[a.id] = b
    acts.append(b)
  }

  panel.append(hdr, trow, body, acts)
  root.append(st, panel)
  document.documentElement.append(box)
  if (makeDraggableFn) makeDraggableFn(box, hdr, dragKey, box)

  let timerId = null
  if (autoCloseMs > 0) {
    timerId = setTimeout(closeNow, autoCloseMs)
  }
  csActiveNotif = { box, onCloseCb: () => { if (timerId) clearTimeout(timerId); onClose?.() } }
  return { box, panel, buttons: btnMap, close: closeNow }
}
