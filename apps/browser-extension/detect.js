import {analyzeBehavior,extractUrls,inspectUrl,notice,redactSensitive,requestsCode} from './context.js'
import model from './model.js'
import {scoreV2, MODEL_V2_META} from './model-v2.js'

export function margin(text, data=model) {
  const words = text.toLowerCase().match(/[a-z]+/g) ?? []
  const keys = new Set(words)
  for (let i=1; i<words.length; i++) keys.add(words[i-1]+' '+words[i])
  let value = data.bias
  for (const key of keys) {
    if (Object.hasOwn(data.weights,key)) value += data.weights[key]
  }
  if (data.version !== 1 || !Number.isFinite(value)) throw Error()
  return value
}

const CATEGORY_MAP = {
  credentials: 'Credential phishing',
  payment: 'Financial scam',
  recruitment: 'Financial scam',
  investment: 'Financial scam',
  reward: 'Financial scam',
  impersonation: 'Suspicious social engineering',
  remote: 'Suspicious social engineering',
  link: 'Malicious URL',
  download: 'Malware-related threat',
  promo: 'Promotional spam',
  notice: 'Safe'
}
const uncertain = (reason='There is too little evidence. Verify the sender independently.') =>
  ({status:'UNCERTAIN', family:'unverified', threatCategory:'Unknown or insufficient evidence', reason, indicators:[], riskScore:0})
const highSignals=new Set(['OTP / credential request','Advance-fee recruitment fraud','Known phishing database match','Brand impersonation domain','Remote-access software request','Guaranteed-return investment claim'])
function computeRiskScore(family,indicators){
  let score=45
  for(const ind of indicators)score+=highSignals.has(ind)?14:8
  if(['credentials','payment','recruitment','remote','investment'].includes(family))score=Math.max(score,72)
  return Math.min(99,score)
}
const warn = (family,reason,indicators=[]) => ({status:'SUSPICIOUS',family,threatCategory:CATEGORY_MAP[family]||'Suspicious social engineering',reason,indicators,riskScore:computeRiskScore(family,indicators)})

// Stage 1: Fast synchronous pre-check for high-confidence scam patterns (never isolated keywords).
export function instantKeywordCheck(raw){
  const t=String(raw||'').normalize('NFKC').toLowerCase()
  if(/\b(?:send|share|give|tell|forward|enter|provide)\b.{0,32}\b(?:otp|pin|password|cvv|verification code)\b/.test(t))return 'scam'
  if(/\b(?:account|card|kyc)\b.{0,30}\b(?:suspend\w*|block\w*|lock\w*)\b/.test(t)&&/\b(?:verify|update|confirm)\b/.test(t))return 'scam'
  if(/\b(?:registration fee|interview fee|processing fee|upfront fee)\b/.test(t))return 'scam'
  if(/\b(?:anydesk|teamviewer|remote access)\b/.test(t)&&/\b(?:install|download)\b/.test(t))return 'suspicious'
  return 'safe'
}

// Only fixed labels and explanations leave this function.
export function review(raw, data=model, opts={}) {
  if (typeof raw !== 'string' || raw.length > 2048 || !raw.trim()) return uncertain()
  try {
    const safeRaw=redactSensitive(raw)
    const text=safeRaw.normalize('NFKC').replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g,'')
      .toLowerCase().replace(/\s+/g,' ').replace(/\[redacted(?:_[a-z]+)?\]/g,'#').replace(/\d{4,}/g,'#')
    const score=margin(text,data)
    if(/^(?:example|scam awareness|phishing example|training example|this is an example of a phishing message)[: ]+[“"].+[”"][.!]?$/.test(text))return uncertain()
    const allUrls=new Set(extractUrls(safeRaw))
    if(Array.isArray(opts?.links))for(const l of opts.links)allUrls.add(l)
    const indicators=analyzeBehavior(safeRaw,[...allUrls],opts?.threatHashes,opts?.linkPairs||[])
    const w=(family,reason)=>warn(family,reason,indicators)
    if(requestsCode(text)) return w('credentials','Someone appears to be asking for a private code. Verify independently and never share the code.')
    if (/\bverify now\b.*\b(?:bit\.ly|tinyurl\.com)\//.test(text))
      return w('link','An urgent verification request uses a shortened address. Use the official app.')
    if(indicators.includes('Suspicious recruitment / registration lure')||
       (indicators.includes('Work-from-home / daily earnings lure')&&indicators.includes('Shortened URL')))
      return w('recruitment','A work-from-home or daily earnings offer uses a shortened registration link. Verify the employer through its official careers portal.')
    if (/\b(?:won|winner|selected|jackpot)\b.{0,45}\b(?:reward|prize|cash|award|£\d+|\$\d+|rs\.?\s*\d+)\b.{0,50}\b(?:claim|call|txt|text|reply)\b/.test(text))
      return w('reward','An unexpected prize or jackpot includes an urgent claim request. Check the offer independently.')
    if (/\b(?:shortlisted|selected|interview|offer\s*letter|hr\s*team|recruiter)\b.{0,70}\b(?:registration\s*fee|upi|aadhaar|pan\s*card|complete\s*your\s*kyc|bit\.ly|tinyurl\.com)\b/.test(text))
      return w('recruitment','A job or interview message requests an upfront fee, UPI payment, identity documents, or a shortened verification link.')
    if(indicators.includes('Deceptive hyperlink text'))
      return w('link','The visible link text points to a different website than the actual destination.')
    const hasUrgentContext=/\b(?:verify|urgent\w*|suspend\w*|block\w*|lock\w*|kyc|login|password|otp|claim|refund|pay|fee|reward)\b/i.test(text)
    for (const rawUrl of allUrls) {
      const verdict=inspectUrl(rawUrl,opts?.threatHashes)
      if(verdict.risk==='high'||verdict.risk==='suspicious') return w(verdict.family,verdict.reason)
      if(verdict.risk==='unknown'&&hasUrgentContext&&/https?:\/\//i.test(rawUrl)&&!/^https:\/\/(?:127\.0\.0\.1|localhost)\b/i.test(rawUrl)){
        if(/\bverify (?:your )?account\b/.test(text)&&/\b(?:suspend\w*|block\w*|lock\w*)\b/.test(text))
          return w('link','A link is paired with an account threat. Check your account from the official app.')
      }
    }
    if (/\b(?:open|run)\s+\S+\.(?:exe|scr|bat|vbs)\b/.test(text) && /\bdisable (?:your )?antivirus\b/.test(text))
      return w('download','Someone asks you to turn off protection and run a file. Keep protection enabled.')
    if (/\b(?:account|card|kyc)\b.{0,30}\b(?:suspend\w*|block\w*|lock\w*|deactivat\w*)\b/.test(text) && /\b(?:verify|update|confirm)\b.{0,24}\b(?:now|immediately|urgent\w*|today)\b/.test(text))
      return w('credentials','An urgent verification demand is paired with an account suspension threat. Check your account from the official app.')
    if (/\b(?:electricity|power|meter|water|gas)\b.{0,45}\b(?:disconnect\w*|cut\s*off|suspend\w*)\b/.test(text) && /\b(?:pay|upi|call|rs\.?|inr|\d{10})\b/.test(text))
      return w('payment','A utility disconnection threat is paired with an urgent payment or phone call request. Verify via your official provider app.')
    if (/\b(?:digital\s*arrest|cbi\s*officer|ncb|enforcement\s*directorate|customs|narcotics|cyber\s*cell)\b/.test(text) && /\b(?:parcel|drugs|arrest|jail|transfer|wire|pay|rs\.?|inr)\b/.test(text))
      return w('impersonation','Law-enforcement or customs impersonation is paired with an arrest threat or money transfer demand. Do not pay; verify independently.')
    for (const part of text.split(/[.!?;,\n]|\b(?:but|instead|then|however)\b/)) {
      if(/\b(?:never|do not|don't|avoid) (?:install|download|scan|pay|send|transfer|invest)\b/.test(part)&&! /\band\b/.test(part))continue
      if(/\b(?:pay|transfer|send|deposit)\b/.test(part)&&/\b(?:registration fee|interview fee|job offer|appointment letter)\b/.test(part)&&/\b(?:fee|before|secure|receiv\w*)\b/.test(part))return w('recruitment','Payment is requested for employment. Verify the employer before paying.')
      if(/\b(?:send money|invest|deposit|transfer)\b/.test(part)&&/guaranteed.{0,28}(?:returns|profit)/.test(part))return w('investment','A payment is tied to guaranteed returns. Pause and check the investment independently.')
      if(/scan.{0,30}qr.{0,42}(?:refund|receive money|claim)/.test(part))return w('payment','A QR scan is requested to receive money. Check the transaction before authorizing anything.')
      if(/\b(?:install|download)\b.{0,35}remote-access/.test(part))return w('remote','Remote access software is requested. Do not grant control of your device.')
      const request=/\b(?:send|share|give|tell|read|forward|reply with|provide|enter|disclose)\b.{0,48}\b(?:otp|o t p|pin|password|cvv|verification code|one.time code|access code)\b/.exec(part)
      if (request && !/\b(?:never|do not|don't|won't|cannot|must not|not to)\s+(?:ever\s+)?(?:ask you to\s+)?$/.test(part.slice(0,request.index)))
        return w('credentials','This looks like a request for a private code or password. Do not share it. Open the official app independently.')
      if (/\b(?:transfer|wire|pay|deposit|send money)\b/.test(part) &&
          /\b(?:arrest|urgent\w*|now|immediately|registration fee|redelivery fee|upfront|processing fee|secret)\b/.test(part) &&
          !/\b(?:do not|never|don't) (?:pay|transfer|wire|send|deposit)\b/.test(part))
        return w('payment','A payment request includes pressure or a fee. Verify it through a known contact first.')
      if (/\b(?:install|download)\b.{0,35}\b(?:anydesk|teamviewer|remote access)\b/.test(part))
        return w('remote','A remote access tool is being requested. Do not give a stranger control of your device.')
    }
    try {
      if (typeof scoreV2 === 'function' && data !== null) {
        const v2 = scoreV2(raw)
        const v2Thresh = 0.62
        if (v2 && Number.isFinite(v2.prob) && v2.prob >= v2Thresh && !/\b(?:never|do not|don't)\s+(?:share|give|send|enter)\b/.test(text)) {
          if (/\b(?:free\s*entry|ringtone|txt\s*stop|reply\s*stop|unsubscribe|wkly|horoscope|std\s*rate|msg\s*&\s*data)\b/i.test(text)) {
            return {status:'UNCERTAIN',family:'promo',threatCategory:'Promotional spam',reason:'Promotional or marketing spam pattern detected by local Engine v2 without confirmed financial theft demands.',indicators:['Promotional spam (Engine v2)'],riskScore:Math.round(v2.prob*50)}
          }
          const fam = /\b(?:otp|pin|password|cvv|kyc|account|login)\b/i.test(text) ? 'credentials' : (/\b(?:job|interview|offer|shortlisted|hr)\b/i.test(text) ? 'recruitment' : 'payment')
          return warn(fam, `Local Engine v2 (${MODEL_V2_META?.version||'2.0'}) detected high-probability scam language (${Math.round(v2.prob*100)}%).`, [...indicators, 'Local TF-IDF Engine v2'])
        }
      }
    } catch {}
    if (score>1 && /\b(send|give|share|pay|wire|transfer|buy|forward|provide)\b/.test(text))
      return uncertain('The local model found request language. Check the purpose and recipient independently.')
    if (notice(text) || /^[a-z #:'’.-]+$/.test(text) && /^(?:your (?:payment|order|appointment) (?:is confirmed|has shipped|was processed)|never share your otp|do not share your otp)[.!]?$/.test(text))
      return {status:'SAFE',family:'notice',threatCategory:'Safe',reason:'This looks like a routine notice. The sender has not been verified.',indicators:[],riskScore:0}
    if (/\b(?:txt\s*stop|reply\s*stop|unsubscribe|opt\s*out|free\s*entry|msg\s*&\s*data\s*rates|std\s*rate|wkly|ringtone)\b/.test(text))
      return {status:'UNCERTAIN',family:'promo',threatCategory:'Promotional spam',reason:'Promotional or marketing message indicators detected without credential or financial scam demands.',indicators:['Promotional messaging cue'],riskScore:25}
    return uncertain()
  } catch { return uncertain('Local analysis failed. No remote check was attempted.') }
}

const awarenessRe=/\b(?:cybersecurity awareness|security training|how to spot (?:phishing|scams)|phishing awareness|educational guide|example of a scam|never share your otp|protect yourself from fraud|fraud prevention guide)\b/i

export function classifyDocumentPrivacy(rawText,filename=''){
 const t=`${filename}\n${String(rawText||'')}`.slice(0,12000)
 const signals=[]
 const add=s=>{if(!signals.includes(s))signals.push(s)}
 let cat=null
 if(/\b(?:aadhaar|uidai|unique identification authority)\b/i.test(t)||/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/.test(t)){add('Aadhaar identity pattern');cat=cat||'identity_document'}
 if(/\b(?:permanent account number|income tax department|pan card)\b/i.test(t)||/\b[A-Z]{5}\d{4}[A-Z]\b/.test(t)){add('PAN card pattern');cat=cat||'identity_document'}
 if(/\b(?:passport no|epic no|election commission|driving licen[cs]e|voter id)\b/i.test(t)){add('Government ID pattern');cat=cat||'identity_document'}
 if(/\b(?:account statement|bank statement|ifsc|opening balance|closing balance|savings account|a\/c no|transaction history)\b/i.test(t)){add('Bank statement / account record');cat=cat||'financial_statement'}
 if(/\b(?:certificate of|degree of|provisional certificate|marksheet|transcript|university|registrar|cgpa)\b/i.test(t)){add('Academic / official certificate');cat=cat||'academic_certificate'}
 return {
  privacySensitivity:signals.length?'sensitive_personal_document':'none',
  privacyCategory:cat,
  privacySignals:signals
 }
}

function docRecommendedActions(scamRisk,privacySensitivity,educationalContext){
 const acts=[]
 if(scamRisk==='SUSPICIOUS'){
  acts.push('Do not share OTPs, PINs, passwords, or identity documents based on this file.')
  acts.push('Do not pay registration or processing fees or open unverified links inside the document.')
  acts.push('Verify the sender or institution through an independent official channel.')
 }
 if(privacySensitivity==='sensitive_personal_document'){
  acts.push('Sensitive personal document detected locally. Keep this file private and avoid uploading it to unverified sites.')
 }
 if(!acts.length){
  acts.push(educationalContext?'Educational or awareness document; no scam demands detected.':'No scam indicators detected locally; verify unfamiliar senders independently.')
 }
 return acts
}

export function analyzeDocumentContext(rawText,{filename='',links=[],threatHashes=null}={}){
 const text=String(rawText||'').trim()
 const privacy=classifyDocumentPrivacy(text,filename)
 if(!text)return {status:'UNCERTAIN',scamRisk:'UNCERTAIN',scamCategory:'unverified',family:'unverified',reason:'No readable text extracted from document.',indicators:[],riskScore:0,...privacy,recommendedActions:docRecommendedActions('UNCERTAIN',privacy.privacySensitivity,false),segmentsChecked:0,educationalContext:false}
 const educationalContext=awarenessRe.test(text.slice(0,2500))
 const allLinks=[...new Set([...extractUrls(text),...(Array.isArray(links)?links:[])])]
 const linkRisky=allLinks.some(u=>{const v=inspectUrl(u,threatHashes);return v.risk==='high'||v.risk==='suspicious'})
 // Segment into <= 1800-char chunks on paragraph/line boundaries (bounded to 60 chunks).
 const rawParts=text.split(/\n{2,}|(?<=[.!?])\s+(?=[A-Z0-9])/).filter(Boolean)
 const chunks=[]
 let buf=''
 for(const p of rawParts){
  if(buf.length+p.length+1>1800){
   if(buf)chunks.push(buf)
   buf=p.slice(0,1800)
  }else buf=buf?buf+'\n'+p:p
  if(chunks.length>=60)break
 }
 if(buf&&chunks.length<60)chunks.push(buf)
 const indicators=new Set()
 let best=null,excerpt=''
 for(const chunk of chunks){
  const v=review(chunk,model,{links:allLinks,threatHashes})
  for(const ind of v.indicators||[])indicators.add(ind)
  if(v.status==='SUSPICIOUS'&&(!best||v.riskScore>best.riskScore)){
   best=v
   excerpt=chunk.slice(0,220)
  }
 }
 // If educational/awareness document has no malicious/suspicious links and no active demand, treat as safe educational content.
 if(educationalContext&&!linkRisky&&(!best||best.riskScore<85)){
  return {status:'SAFE',scamRisk:'SAFE',scamCategory:'educational',family:'notice',reason:'Cybersecurity awareness or educational material detected; no active malicious links or credential harvesting demands found.',indicators:[],riskScore:0,...privacy,recommendedActions:docRecommendedActions('SAFE',privacy.privacySensitivity,true),segmentsChecked:chunks.length,educationalContext:true,excerpt:''}
 }
 if(best){
  return {...best,scamRisk:best.status,scamCategory:best.family,indicators:[...indicators],...privacy,recommendedActions:docRecommendedActions(best.status,privacy.privacySensitivity,educationalContext),segmentsChecked:chunks.length,educationalContext,excerpt}
 }
 const safeReason=privacy.privacySensitivity==='sensitive_personal_document'
  ?'Sensitive personal or identity document detected; no scam or phishing indicators found.'
  :'No scam indicators detected in the extracted document text.'
 return {status:'SAFE',scamRisk:'SAFE',scamCategory:privacy.privacyCategory||'benign',family:'notice',reason:safeReason,indicators:[...indicators],riskScore:0,...privacy,recommendedActions:docRecommendedActions('SAFE',privacy.privacySensitivity,educationalContext),segmentsChecked:chunks.length,educationalContext,excerpt:''}
}
