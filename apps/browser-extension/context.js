// Bounded clauses. A reminder can never exempt another clause from scrutiny.
const secret=/(?:\b(?:otp|pin|password|cvv)\b|ओटीपी|पासवर्ड|पिन|ஓடிபி|ஓடிபீ|கடவுச்சொல்|ஒடிபி)/
const ask=/(?:\b(?:bhej[oie]*|batao|bataiye|dena|anuppu(?:nga)?|sollunga|kudunga|share pannunga)\b|भेज|बताओ|बताएं|साझा करें|அனுப்ப|சொல்ல|பகிர)/
const negative=/(?:\b(?:mat|nahi|pannatheenga|kudukatheenga|anuppatheenga)\b|मत |न बताएं|न भेजें|வேண்டாம்|அனுப்பாதீ|பகிராதீ)/
export function requestsCode(text){
 return text.split(/[.!?।;,]|\b(?:lekin|par|but|aana)\b|लेकिन|ஆனால்/).some(s=>{
   if(!secret.test(s)||!ask.test(s))return false
   return !negative.test(s)
 })
}
// Whole-message grammar, no arbitrary trailing text, links or calls to action.
const routine=[
 /^(?:your )?(?:one time password|otp|verification code) is #\. (?:never|do not) share (?:it|your otp)$/,
 /^(?:do not|never) share your (?:otp|password|pin)(?: even with your bank)?$/,
 /^(?:support|we|your bank) will never ask you to (?:enter|send|share) your (?:otp|pin|password)(?: over chat)?$/,
 /^(?:bank alert: )?your (?:bank account|credit card) statement is (?:available|ready)$/,
 /^your (?:payment method|address) was updated successfully$/,
 /^your (?:expense |travel )?reimbursement was approved$/,
 /^your (?:parcel|order|delivery) will arrive by (?:noon|evening|tomorrow)$/,
 /^(?:internship|job) interviews start (?:today|tomorrow)\. no fees required$/,
 /^(?:अपना )?(?:ओटीपी|पासवर्ड) किसी को (?:न बताएं|मत भेजें)$/,
 /^(?:உங்கள் )?(?:கடவுச்சொல்லைப்|ஓடிபியை) பகிர வேண்டாம்$/,
 /^(?:otp|pin) (?:kisi ko mat bhejo|share mat karo|share pannatheenga|share pannunga nu sonna kooda kudukatheenga)$/
]
export const notice=text=>routine.some(r=>r.test(text.replace(/[.!।]$/,'')))

// Compact synchronous SHA-256 for local hash-based threat-list matching (zero network).
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2])
export function sha256Hex(str){
 const b=new TextEncoder().encode(str),l=b.length,n=((l+9+63)>>6)<<4,w=new Uint32Array(n)
 for(let i=0;i<l;i++)w[i>>2]|=b[i]<<(24-(i&3)*8)
 w[l>>2]|=0x80<<(24-(l&3)*8);w[n-1]=l*8;w[n-2]=Math.floor(l*8/0x100000000)
 let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19
 const m=new Uint32Array(64)
 for(let i=0;i<n;i+=16){
  for(let j=0;j<16;j++)m[j]=w[i+j]
  for(let j=16;j<64;j++){
   const x=m[j-15],y=m[j-2]
   const s0=((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3)
   const s1=((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10)
   m[j]=(m[j-16]+s0+m[j-7]+s1)>>>0
  }
  let a=h0,b0=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7
  for(let j=0;j<64;j++){
   const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7))
   const ch=(e&f)^((~e)&g),t1=(h+S1+ch+K[j]+m[j])>>>0
   const S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10))
   const maj=(a&b0)^(a&c)^(b0&c),t2=(S0+maj)>>>0
   h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b0;b0=a;a=(t1+t2)>>>0
  }
  h0=(h0+a)>>>0;h1=(h1+b0)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0
 }
 return [h0,h1,h2,h3,h4,h5,h6,h7].map(v=>v.toString(16).padStart(8,'0')).join('')
}

const shorteners=new Set(['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rb.gy','shorturl.at'])
const brands={
 paypal:['paypal.com'],google:['google.com','accounts.google.com'],microsoft:['microsoft.com','login.microsoftonline.com'],
 apple:['apple.com','icloud.com'],amazon:['amazon.com','amazon.in'],whatsapp:['whatsapp.com'],
 instagram:['instagram.com'],linkedin:['linkedin.com'],facebook:['facebook.com'],
 sbi:['onlinesbi.sbi','sbi.co.in'],hdfc:['hdfcbank.com'],icici:['icicibank.com'],
 paytm:['paytm.com'],phonepe:['phonepe.com'],airtel:['airtel.in']
}
const normBrand=s=>s.toLowerCase().replace(/0/g,'o').replace(/[1!]/g,'i').replace(/3/g,'e').replace(/5/g,'s').replace(/4/g,'a').replace(/7/g,'t').replace(/vv/g,'w').replace(/rn/g,'m')

export function extractUrls(raw){
 const out=new Set()
 for(const m of String(raw||'').matchAll(/https?:\/\/[^\s<>"')\]]+/gi))out.add(m[0])
 for(const m of String(raw||'').matchAll(/\bwww\.[a-z0-9-]+(?:\.[a-z]{2,})+(?:\/[^\s<>"')\]]*)?/gi))out.add('https://'+m[0])
 return [...out]
}

export function unwrapGmailUrl(rawUrl){
 try{
  const u=new URL(rawUrl)
  if(u.hostname.toLowerCase()==='www.google.com'&&u.pathname==='/url'){
   const q=u.searchParams.get('q')||u.searchParams.get('url')
   if(q&&/^https?:\/\//i.test(q))return q
  }
 }catch{}
 return rawUrl
}

export function inspectUrl(rawUrl,threatHashes=null){
 const res=(risk,family,reason,codes=[],extra={})=>({risk,family,reason,databaseMatch:Boolean(extra.databaseMatch),reputation:extra.databaseMatch?'known_malicious':'unknown',matchedProvider:extra.matchedProvider??null,reasonCodes:codes})
 let u
 try{u=new URL(unwrapGmailUrl(rawUrl))}catch{return res('unknown','unverified','Malformed URL.')}
 if(!['http:','https:'].includes(u.protocol))return res('unknown','unverified','Non-HTTP URL.')
 const host=u.hostname.toLowerCase()
 const canonical=u.origin.toLowerCase()+u.pathname
 if(threatHashes){
  const has=h=>typeof threatHashes.has==='function'?threatHashes.has(h):Array.isArray(threatHashes)&&threatHashes.includes(h)
  if(has(sha256Hex(canonical))||has(sha256Hex(host))||has(sha256Hex(u.href)))
   return res('high','link','This URL matches a known malicious address in the local threat database.',['database_match'],{databaseMatch:true,matchedProvider:'local_threat_db'})
 }
 if(u.username||u.password||/(^|\.)xn--/.test(host)||/[^\x00-\x7f]/.test(host))
  return res('high','link','The address contains login details or internationalized/homograph characters. Check spelling independently.',['homograph_or_userinfo'])
 if(/\.(exe|scr|bat|apk|vbs|msi|jar)$/i.test(u.pathname))
  return res('high','download','The link points to an installable file. Confirm its source before opening.',['download'])
 if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)&&host!=='127.0.0.1'&&!host.startsWith('127.'))
  return res('suspicious','link','The link uses a raw IP address instead of a verified domain name.',['raw_ip'])
 const normL=normBrand(host.replace(/1/g,'l')),normI=normBrand(host)
 for(const [brand,official] of Object.entries(brands)){
  if((normL.includes(brand)||normI.includes(brand))&&!official.some(d=>host===d||host.endsWith('.'+d)))
   return res('high','link',`This domain may impersonate ${brand}. Navigate to the official site manually.`,['brand_impersonation'])
 }
 if(shorteners.has(host))
  return res('suspicious','link','This shortened link hides the final destination. Verify before opening.',['shortener'])
 for(const k of ['redirect','url','next','target','dest','continue','goto','r']){
  const v=u.searchParams.get(k)
  if(v&&/^https?:\/\//i.test(v)){
   try{
    const target=new URL(v)
    if(target.hostname.toLowerCase()!==host){
     const codes=['redirect_param']
     if(/%[0-9a-f]{2}/i.test(rawUrl))codes.push('encoded_redirect')
     return res('suspicious','link',`This URL redirects to an external site (${target.hostname}).`,codes)
    }
   }catch{}
  }
 }
 if((host.split('.').length>=4||/\.(tk|ml|ga|cf|gq|xyz|top|click|zip)$/i.test(host))&&/login|verify|secure|update|kyc|bank|wallet|signin|account/i.test(u.href))
  return res('suspicious','link','Suspicious domain structure combined with account or verification keywords.',['suspicious_tld_path'])
 return res('unknown','unverified','Not listed in local threat databases; absence does not guarantee safety.')
}

function parseVisibleHost(text){
 const s=String(text||'').trim()
 if(!s||/\s/.test(s))return null
 try{
  const u=new URL(/^https?:\/\//i.test(s)?s:`https://${s}`)
  if(!u.hostname.includes('.'))return null
  return u.hostname.toLowerCase().replace(/^www\./,'')
 }catch{return null}
}

export function analyzeBehavior(raw,links=[],threatHashes=null,linkPairs=[]){
 const out=[]
 const add=s=>{if(!out.includes(s))out.push(s)}
 const t=String(raw||'').normalize('NFKC').toLowerCase()
 if(/\b(?:otp|pin|password|cvv|verification code|one.time code|access code)\b/.test(t)&&/\b(?:send|share|give|tell|read|forward|reply|provide|enter|disclose|bhej|batao|anuppu|sollunga)\b/.test(t))
  add('OTP / credential request')
 if(/\b(?:registration fee|interview fee|upfront fee|processing fee|training fee)\b/.test(t)&&/\b(?:job|interview|employment|offer|appointment)\b/.test(t))
  add('Advance-fee recruitment fraud')
 if(/\b(?:pay|transfer|wire|deposit|send money|gift cards?|scan.{0,20}qr)\b/.test(t))
  add('Financial / payment pressure')
 if(/\b(?:immediately|urgent\w*|right now|within \d+ (?:min|hour)|today only|expires? soon)\b/.test(t))
  add('Artificial urgency')
 if(/\b(?:suspend\w*|block\w*|lock\w*|deactivat\w*|arrest|detention|legal action)\b/.test(t))
  add('Account suspension or coercion threat')
 if(/\b(?:won|winner|lottery|prize|reward|jackpot)\b/.test(t)&&/\b(?:claim|collect|unlock)\b/.test(t))
  add('Prize / lottery claim manipulation')
 if(/\b(?:sbi|hdfc|icici|rbi|income tax|customs|police|cyber cell|government|bank|kyc)\b/.test(t)&&/\b(?:verify|kyc|update|arrest|fine|blocked)\b/.test(t))
  add('Bank / government impersonation')
 if(/\b(?:anydesk|teamviewer|remote access|quicksupport)\b/.test(t))
  add('Remote-access software request')
 if(/\b(?:guaranteed|assured)\b.{0,24}\b(?:returns|profit|income)\b/.test(t))
  add('Guaranteed-return investment claim')
 if(/\b(?:in secret|do not tell|bypass|skip verification)\b/.test(t))
  add('Secrecy / verification-bypass request')
 const wfhEarn=/\b(?:earn|income|salary|make)\b.{0,24}(?:₹|rs\.?|inr|\$)\s*\d[\d,]*(?:\s*(?:\/|\bper\b)\s*(?:day|daily|week|hour))|\b(?:work[- ]from[- ]home|part[- ]time job|no experience required)\b/i.test(t)
 const hasShort=links.some(u=>inspectUrl(u,threatHashes).reasonCodes?.includes('shortener'))
 const claimedBrand=/\b(?:flipkart|amazon|google|microsoft|sbi|hdfc|icici|paypal|paytm|phonepe|airtel|whatsapp|apple)\b/i.test(t)
 const isForwarded=/forwarded message/i.test(t)
 const senderMismatch=!isForwarded&&/\bfrom\s*:\s*[^@\n]+@(?:gmail|yahoo|outlook|hotmail|protonmail)\./i.test(t)
 if(wfhEarn&&(hasShort||claimedBrand||/\bregister|apply now|join now\b/i.test(t)))
  add('Work-from-home / daily earnings lure')
 if(claimedBrand&&(hasShort||senderMismatch))
  add('Potential brand impersonation (unverified sender/link)')
 if(wfhEarn&&hasShort)
  add('Suspicious recruitment / registration lure')

 for(const u of links){
  const v=inspectUrl(u,threatHashes)
  if(v.databaseMatch===true)add('Known phishing database match')
  for(const code of v.reasonCodes){
   if(code==='brand_impersonation')add('Brand impersonation domain')
   else if(code==='homograph_or_userinfo')add('Lookalike / homograph domain')
   else if(code==='shortener')add('Shortened URL')
   else if(code==='redirect_param')add('Suspicious redirect parameter')
   else if(code==='encoded_redirect')add('Encoded destination URL')
   else if(code==='download')add('Suspicious executable/APK download')
   else if(code==='raw_ip'||code==='suspicious_tld_path')add('Suspicious URL structure')
  }
 }
 for(const pair of linkPairs){
  const visHost=parseVisibleHost(pair.text)
  if(!visHost)continue
  try{
   const actHost=new URL(unwrapGmailUrl(pair.href)).hostname.toLowerCase().replace(/^www\./,'')
   if(actHost!==visHost&&!actHost.endsWith('.'+visHost)&&!visHost.endsWith('.'+actHost))
    add('Deceptive hyperlink text')
  }catch{}
 }
 return out
}

const riskyExts=new Set(['exe','msi','bat','cmd','scr','ps1','vbs','vbe','js','jse','jar','apk','dmg','pkg','iso','hta','lnk','com','pif','reg'])
const archiveExts=new Set(['zip','rar','7z','tar','gz','tgz'])
const docExts=new Set(['pdf','docx','xlsx','pptx','txt','csv','html','htm'])

export function isDownloadUrl(rawUrl,hasDownloadAttr=false){
 if(hasDownloadAttr)return true
 try{
  const u=new URL(unwrapGmailUrl(rawUrl))
  const base=(u.pathname.split('/').pop()||'').toLowerCase()
  const dot=base.lastIndexOf('.')
  if(dot<=0)return false
  const ext=base.slice(dot+1)
  return riskyExts.has(ext)||archiveExts.has(ext)||docExts.has(ext)
 }catch{return false}
}

export function inspectDownloadCandidate({url='',filename='',mime='',surroundingText='',threatHashes=null}={}){
 const unwrapped=url?unwrapGmailUrl(url):''
 let derivedName=String(filename||'').trim()
 if(!derivedName&&unwrapped){
  try{derivedName=decodeURIComponent(new URL(unwrapped).pathname.split('/').pop()||'')}catch{}
 }
 const lowerName=derivedName.toLowerCase()
 const parts=lowerName.split('.').filter(Boolean)
 const ext=parts.length>=2?parts[parts.length-1]:''
 const prevExt=parts.length>=3?parts[parts.length-2]:''
 const doubleExt=Boolean(prevExt&&riskyExts.has(ext)&&(docExts.has(prevExt)||archiveExts.has(prevExt)||['jpg','jpeg','png','webp'].includes(prevExt)))
 const urlVerdict=unwrapped?inspectUrl(unwrapped,threatHashes):{risk:'unknown',family:'unverified',reason:'No source URL provided.',databaseMatch:false,reputation:'unknown',matchedProvider:null,reasonCodes:[]}
 const reasons=[]
 let risk='unknown',family='download'
 if(urlVerdict.databaseMatch){
  risk='high';family='link';reasons.push('Known malicious download source in local threat database')
 }
 if(doubleExt){
  risk='high';reasons.push(`Misleading double extension (.${prevExt}.${ext})`)
 }else if(riskyExts.has(ext)){
  risk='high';reasons.push(`Executable or installable file type (.${ext})`)
 }else if(archiveExts.has(ext)){
  risk='suspicious';reasons.push(`Compressed archive (.${ext}) — contents cannot be verified before extraction`)
 }
 if(/\b(?:otp|kyc|urgent|verify|suspend|offer.?letter|invoice|refund|prize|lottery|tax|arrest)\b/i.test(lowerName)&&(riskyExts.has(ext)||archiveExts.has(ext))){
  if(risk==='unknown')risk='suspicious'
  reasons.push('Suspicious lure keyword in filename')
 }
 if(urlVerdict.risk==='high'&&risk!=='high'){risk='high';family=urlVerdict.family;reasons.push(urlVerdict.reason)}
 else if(urlVerdict.risk==='suspicious'&&risk==='unknown'){risk='suspicious';family=urlVerdict.family;reasons.push(urlVerdict.reason)}
 if(surroundingText){
  const beh=analyzeBehavior(surroundingText,unwrapped?[unwrapped]:[],threatHashes)
  for(const b of beh)if(!reasons.includes(b))reasons.push(b)
  if(beh.length&&risk==='unknown')risk='suspicious'
 }
 if(mime&&/application\/(?:x-msdownload|x-dosexec|vnd\.android\.package-archive|x-sh)/i.test(mime)){
  risk='high'
  if(!reasons.some(r=>r.includes('Executable')))reasons.push('Executable MIME type: '+mime)
 }
 const hasHashes=Boolean(threatHashes&&((typeof threatHashes.size==='number'&&threatHashes.size>0)||(Array.isArray(threatHashes)&&threatHashes.length>0)))
 return {
  stage:'metadata_and_url_checked',
  urlChecked:Boolean(unwrapped),
  metadataChecked:Boolean(derivedName||ext||mime),
  contentScanned:false,
  reputationChecked:hasHashes,
  risk,
  family,
  reasons:reasons.length?reasons:['Metadata and source URL checked; file contents have not been scanned.'],
  filename:derivedName||'unknown',
  ext,
  doubleExt,
  urlVerdict
 }
}

export function analyzeQrPayload(payload,threatHashes=null){
 const raw=String(payload||'').trim()
 if(!raw)return {kind:'empty',risk:'unknown',reasons:[],urls:[]}
 if(/^upi:\/\/pay\b/i.test(raw)){
  let pa='',pn='',am='',tn=''
  try{
   const u=new URL(raw)
   pa=u.searchParams.get('pa')||''
   pn=u.searchParams.get('pn')||''
   am=u.searchParams.get('am')||''
   tn=u.searchParams.get('tn')||''
  }catch{}
  const reasons=[`UPI payment request${pn?' to '+pn:''}${pa?' ('+pa+')':''}${am?' for ₹'+am:''}`]
  const beh=analyzeBehavior(`${pn} ${tn}`,[],threatHashes)
  const risk=beh.length?'suspicious':'info'
  for(const b of beh)reasons.push(b)
  return {kind:'upi_payment',risk,pa,pn,am,tn,reasons,urls:[]}
 }
 const urls=extractUrls(raw)
 if(urls.length){
  const v=inspectUrl(urls[0],threatHashes)
  return {kind:'url',risk:v.risk,reasons:[v.reason],urls,urlVerdict:v}
 }
 const beh=analyzeBehavior(raw,[],threatHashes)
 return {kind:'text',risk:beh.length?'suspicious':'unknown',reasons:beh,urls:[]}
}

const sensitiveParams=new Set(['token','otp','code','pin','cvv','password','passwd','pwd','secret','key','api_key','apikey','auth','session','sid','access_token','refresh_token','id_token','aadhaar','pan'])

export function redactUrlQuery(rawUrl){
 try{
  const u=new URL(rawUrl)
  let changed=false
  for(const [k] of u.searchParams){
   if(sensitiveParams.has(k.toLowerCase())){u.searchParams.set(k,'[REDACTED]');changed=true}
  }
  return changed?u.href:rawUrl
 }catch{return rawUrl}
}

export function redactSensitive(raw){
 if(typeof raw!=='string'||!raw)return ''
 let s=raw
 s=s.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,'[REDACTED_PRIVATE_KEY]')
 s=s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,'Bearer [REDACTED_TOKEN]')
 s=s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,'[REDACTED_TOKEN]')
 s=s.replace(/\b(?:sk_live|sk_test|pk_live|ghp|github_pat|AIza|AKIA)[A-Za-z0-9_-]{8,}\b/g,'[REDACTED_TOKEN]')
 s=s.replace(/\b(api[_-]?key|token|session[_-]?id|auth[_-]?token|secret)\s*([:=])\s*['"]?[A-Za-z0-9._~+/=-]{6,}['"]?/gi,'$1$2[REDACTED_TOKEN]')
 s=s.replace(/https?:\/\/[^\s<>"')\]]+/gi,m=>redactUrlQuery(m))
 s=s.replace(/\b(?:\d[ -]?){13,18}\d\b/g,'[REDACTED_CARD]')
 s=s.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g,'[REDACTED_PAN]')
 s=s.replace(/\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g,'[REDACTED_AADHAAR]')
 s=s.replace(/\b(aadhaar|uidai)\b([^\d]{0,12})\d{12}\b/gi,'$1$2[REDACTED_AADHAAR]')
 s=s.replace(/\b(account|a\/c|acct)\b(\s*(?:no\.?|number|#|:)?\s*)\d{9,18}\b/gi,'$1$2[REDACTED_ACCOUNT]')
 s=s.replace(/\b(otp|o t p|pin|cvv|password|passcode|verification code)\b(\s*(?:is|was|:|=|#)?\s*)([A-Za-z0-9@#$_-]{3,16})\b/gi,(m,lbl,sep,val)=>{
  if(!/\d/.test(val)&&!/[:=]|\bis\b|\bwas\b/i.test(sep))return m
  if(/^(?:immediately|now|urgent|today|please|here|before|after|unless|with|from|for|and|or|to)$/i.test(val))return m
  return lbl+sep+'[REDACTED]'
 })
 return s
}

const trustedAuthPayHosts=new Set([
 'accounts.google.com','login.microsoftonline.com','appleid.apple.com','github.com',
 'checkout.stripe.com','js.stripe.com','api.razorpay.com','checkout.razorpay.com',
 'www.paypal.com','paypal.com','securegw.paytm.in','paytm.com','phonepe.com',
 'www.youtube.com','youtube.com','player.vimeo.com'
])

export function isLegitimateAuthOrPaymentFlow(targetUrl){
 try{
  const u=new URL(unwrapGmailUrl(targetUrl))
  const h=u.hostname.toLowerCase()
  if(trustedAuthPayHosts.has(h)||/\.(?:edu|ac\.in|gov|gov\.in)$/i.test(h))return true
  if(/\/(?:oauth2?|authorize|sso|saml|checkout|payment|pay)\b/i.test(u.pathname)&&!/paypa1|sbi-kyc|login-secure/i.test(h))return true
 }catch{}
 return false
}

export function isSearchEngineHost(host){
 const h=String(host||'').toLowerCase()
 return /^(?:www\.|encrypted\.)?google\.[a-z.]{2,}$/.test(h)||
  /^(?:www\.)?(?:bing\.com|duckduckgo\.com|search\.yahoo\.com|search\.brave\.com|ecosia\.org|startpage\.com)$/.test(h)
}

export function isPlatformHost(host){
 const h=String(host||'').toLowerCase()
 return isSearchEngineHost(h)||
  /^(?:web\.whatsapp\.com|mail\.google\.com|(?:www\.)?instagram\.com|(?:www\.)?linkedin\.com|(?:www\.)?facebook\.com|(?:www\.)?messenger\.com|web\.telegram\.org|discord\.com|outlook\.(?:live|office)\.com|x\.com|(?:www\.)?reddit\.com|(?:www\.)?youtube\.com)$/.test(h)
}

export function assessWebsiteReputation({url='',title='',text='',hasFakePlay=false,hasFakeDownload=false,hasFakeUpdate=false,downloadButtonCount=0,popupAttempts=0,redirectAttempts=0,threatHashes=null}={}){
 let host=''
 try{host=new URL(url).hostname.toLowerCase()}catch{}
 if(isPlatformHost(host)){
  return {category:isSearchEngineHost(host)?'Search engine':'Verified platform',technicalCategory:'Unknown reputation',copyrightCategory:null,risk:'unknown',indicators:[],domain:host}
 }
 const urlVerdict=url?inspectUrl(url,threatHashes):{risk:'unknown',databaseMatch:false,reasonCodes:[]}
 const indicators=[]
 const add=s=>{if(!indicators.includes(s))indicators.push(s)}
 const combined=`${title} ${text}`.toLowerCase()

 if(urlVerdict.databaseMatch){add('Known malicious domain in local threat database');return {category:'Phishing website',technicalCategory:'Phishing website',copyrightCategory:null,risk:'high',indicators,domain:host}}
 if(urlVerdict.reasonCodes?.includes('brand_impersonation')||urlVerdict.reasonCodes?.includes('homograph_or_userinfo')){
  add('Domain impersonation or homograph characters')
  return {category:'Phishing website',technicalCategory:'Phishing website',copyrightCategory:null,risk:'high',indicators,domain:host}
 }

 const fakeSystemAlert=/\b(?:your (?:device|system|pc|browser) is infected|critical security warning|flash player.*outdated|update your browser to watch|virus detected.*download)\b/i.test(combined)
 if(hasFakeUpdate||fakeSystemAlert)add('Fake browser/player update or system security warning')
 if(hasFakePlay)add('Deceptive video play overlay / hijacked player')
 if(hasFakeDownload||downloadButtonCount>=3)add('Multiple misleading or deceptive download buttons')
 if(popupAttempts>=2)add(`Repeated unwanted popup attempts (${popupAttempts})`)
 if(redirectAttempts>=1)add(`Unauthorized cross-domain redirect attempts (${redirectAttempts})`)
 if(urlVerdict.reasonCodes?.includes('suspicious_tld_path')||urlVerdict.reasonCodes?.includes('raw_ip'))add('Suspicious domain or TLD structure')

 const streamingCue=/\b(?:free movies|hdcam|dvdrip|1080p download|watch online free|full movie download|tamilrockers|kuttymovies|netmirror|moviesda|filmyzilla|vegamovies)\b/i.test(`${host} ${combined}`)
 const distCue=/\b(?:crack|keygen|serial key|mod apk|unlocked apk|torrent magnet|pirated)\b/i.test(`${host} ${combined}`)
 const hasTechRisk=indicators.length>0

 let copyrightCategory=null
 if(streamingCue&&hasTechRisk)copyrightCategory='Suspected unauthorized streaming'
 else if(distCue&&hasTechRisk)copyrightCategory='Suspected unauthorized content distribution'

 let technicalCategory='Unknown reputation'
 let risk='unknown'
 if(hasFakeUpdate||fakeSystemAlert){technicalCategory='Malware distribution website';risk='high'}
 else if(hasFakeDownload||downloadButtonCount>=3){technicalCategory='High-risk download website';risk='high'}
 else if(redirectAttempts>=2||(redirectAttempts>=1&&popupAttempts>=1)){technicalCategory='Suspicious redirect network';risk='high'}
 else if(hasFakePlay||popupAttempts>=2){technicalCategory='Deceptive advertisement website';risk='suspicious'}
 else if(hasTechRisk){technicalCategory='Deceptive advertisement website';risk='suspicious'}

 if(copyrightCategory)add(copyrightCategory+' indicators (separate from malware/phishing)')
 const category=technicalCategory!=='Unknown reputation'?technicalCategory:(copyrightCategory||'Unknown reputation')
 return {category,technicalCategory,copyrightCategory,risk,indicators,domain:host}
}

export function classifyNavigationIntent({sourceUrl='',targetUrl='',userIntent='link_click',linkText='',reputation=null,threatHashes=null}={}){
 let srcHost='',dstHost=''
 try{srcHost=new URL(sourceUrl).hostname.toLowerCase()}catch{}
 try{dstHost=new URL(unwrapGmailUrl(targetUrl)).hostname.toLowerCase()}catch{return {action:'allow',reason:'Non-HTTP or malformed target'}}
 if(!dstHost)return {action:'allow',reason:''}
 const unwrapped=unwrapGmailUrl(targetUrl)
 const targetVerdict=inspectUrl(unwrapped,threatHashes)
 if(targetVerdict.databaseMatch||targetVerdict.risk==='high'){
  return {action:'block',severity:'high',reason:targetVerdict.reason,urlVerdict:targetVerdict}
 }
 if(isLegitimateAuthOrPaymentFlow(unwrapped)){
  return {action:'allow',severity:'safe',reason:'Legitimate authentication, payment, or embedded media flow',urlVerdict:targetVerdict}
 }
 const crossDomain=Boolean(srcHost&&dstHost&&dstHost!==srcHost&&!dstHost.endsWith('.'+srcHost)&&!srcHost.endsWith('.'+dstHost))
 if(userIntent==='play_video'&&crossDomain){
  return {action:'block',severity:'high',reason:`Clicking the video player attempted to redirect to an unrelated external domain (${dstHost}).`,urlVerdict:targetVerdict}
 }
 if((userIntent==='popup'||userIntent==='auto_redirect')&&crossDomain){
  if(targetVerdict.risk==='suspicious'||reputation?.risk==='high'||reputation?.risk==='suspicious'||/\b(?:ad|ads|pop|click|track|promo|bet|casino|offer)\b/i.test(dstHost)){
   return {action:'block',severity:'high',reason:`Unauthorized cross-domain ${userIntent==='popup'?'popup':'redirect'} to ${dstHost}.`,urlVerdict:targetVerdict}
  }
 }
 if(userIntent==='download'){
  const dl=inspectDownloadCandidate({url:unwrapped,filename:linkText,threatHashes})
  if(dl.risk==='high'||dl.risk==='suspicious'){
   return {action:'block',severity:dl.risk,reason:dl.reasons[0],urlVerdict:targetVerdict,dlVerdict:dl}
  }
 }
 if(targetVerdict.risk==='suspicious'){
  return {action:'warn',severity:'suspicious',reason:targetVerdict.reason,urlVerdict:targetVerdict}
 }
 if(crossDomain&&reputation?.risk==='high'&&(userIntent==='fake_download'||userIntent==='fake_update')){
  return {action:'block',severity:'high',reason:`Deceptive ${userIntent.replace('_',' ')} attempted external navigation to ${dstHost}.`,urlVerdict:targetVerdict}
 }
 return {action:'allow',severity:'safe',reason:'Normal user-initiated navigation',urlVerdict:targetVerdict}
}

export function inspectDestinationLink(rawUrl,visibleText='',threatHashes=null){
 const unwrapped=unwrapGmailUrl(String(rawUrl||''))
 let host=''
 try{
  const u=new URL(unwrapped)
  if(!['http:','https:'].includes(u.protocol))return {url:unwrapped,host:'',risk:'unknown',databaseMatch:false,reputation:'unknown',matchedProvider:null,indicators:[],reason:'Non-HTTP link'}
  host=u.hostname.toLowerCase()
 }catch{
  return {url:unwrapped,host:'',risk:'unknown',databaseMatch:false,reputation:'unknown',matchedProvider:null,indicators:[],reason:'Malformed URL'}
 }
 const v=inspectUrl(unwrapped,threatHashes)
 const indicators=[]
 const add=s=>{if(!indicators.includes(s))indicators.push(s)}
 if(v.databaseMatch)add('Known malicious destination in local threat database')
 for(const code of v.reasonCodes||[]){
  if(code==='brand_impersonation')add('Brand impersonation domain')
  else if(code==='homograph_or_userinfo')add('Lookalike or homograph characters')
  else if(code==='shortener')add('Shortened URL hides final destination')
  else if(code==='redirect_param')add('Suspicious external redirect parameter')
  else if(code==='encoded_redirect')add('Encoded destination URL')
  else if(code==='download')add('Executable or installable file download')
  else if(code==='raw_ip')add('Raw IP address instead of domain')
  else if(code==='suspicious_tld_path')add('Suspicious domain structure with account/login lure')
 }
 let dlVerdict=null
 if(isDownloadUrl(unwrapped,false)){
  dlVerdict=inspectDownloadCandidate({url:unwrapped,threatHashes})
  if(dlVerdict.doubleExt)add(`Misleading double extension (.${dlVerdict.ext})`)
  else if(dlVerdict.risk==='high')add(`High-risk file type (.${dlVerdict.ext})`)
 }
 const visHost=parseVisibleHost(visibleText)
 if(visHost){
  const normAct=host.replace(/^www\./,'')
  if(normAct!==visHost&&!normAct.endsWith('.'+visHost)&&!visHost.endsWith('.'+normAct)){
   add(`Deceptive link text (${visHost} -> ${normAct})`)
  }
 }
 let risk=v.risk
 if(dlVerdict?.risk==='high'||indicators.some(i=>i.startsWith('Deceptive link text')))risk='high'
 else if(dlVerdict?.risk==='suspicious'&&risk==='unknown')risk='suspicious'
 const isOfficialBrand=Object.values(brands).some(list=>list.some(d=>host===d||host.endsWith('.'+d)))
 const knownSafe=risk==='unknown'&&(isLegitimateAuthOrPaymentFlow(unwrapped)||isOfficialBrand)
 if(knownSafe)risk='safe'
 return {
  url:unwrapped,
  host,
  risk,
  databaseMatch:Boolean(v.databaseMatch),
  reputation:v.databaseMatch?'known_malicious':(knownSafe?'trusted_domain':'unknown'),
  matchedProvider:v.matchedProvider||null,
  indicators,
  reason:indicators[0]||v.reason,
  dlVerdict
 }
}

async function inflateDeflateBounded(rawBytes,limit=4*1024*1024){
 const ds=new DecompressionStream('deflate')
 const writer=ds.writable.getWriter()
 writer.write(rawBytes).catch(()=>{})
 writer.close().catch(()=>{})
 const reader=ds.readable.getReader()
 const chunks=[];let total=0
 while(true){
  const {done,value}=await reader.read()
  if(done)break
  total+=value.byteLength
  if(total>limit){await reader.cancel().catch(()=>{});throw new Error('Decompressed size limit exceeded')}
  chunks.push(value)
 }
 const out=new Uint8Array(total);let off=0
 for(const c of chunks){out.set(c,off);off+=c.byteLength}
 return out
}

function unescapePdfStr(s){
 return s.replace(/\\n/g,'\n').replace(/\\r/g,'\r').replace(/\\t/g,'\t').replace(/\\([()\\])/g,'$1').replace(/\\([0-7]{1,3})/g,(_,oct)=>String.fromCharCode(parseInt(oct,8)))
}

function decodeAscii85Bytes(rawBytes){
 const s=new TextDecoder('latin1').decode(rawBytes)
 const endMark=s.indexOf('~>')
 const body=(endMark>=0?s.slice(0,endMark):s).replace(/^<~/,'')
 const out=[];let tuple=[]
 for(let i=0;i<body.length;i++){
  const ch=body.charCodeAt(i)
  if(ch<=32)continue
  if(ch===122&&tuple.length===0){out.push(0,0,0,0);continue}
  if(ch<33||ch>117)continue
  tuple.push(ch-33)
  if(tuple.length===5){
   let val=0;for(const n of tuple)val=val*85+n
   out.push((val>>>24)&0xff,(val>>>16)&0xff,(val>>>8)&0xff,val&0xff)
   tuple=[]
  }
 }
 if(tuple.length>1){
  const pad=5-tuple.length;for(let i=0;i<pad;i++)tuple.push(84)
  let val=0;for(const n of tuple)val=val*85+n
  for(let i=0;i<4-pad;i++)out.push((val>>>(24-i*8))&0xff)
 }
 return new Uint8Array(out)
}

function decodeAsciiHexBytes(rawBytes){
 const hex=new TextDecoder('latin1').decode(rawBytes).replace(/[^0-9a-fA-F]/g,'')
 const out=new Uint8Array(Math.ceil(hex.length/2))
 for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2).padEnd(2,'0'),16)
 return out
}

function decodePdfHexStr(hex){
 const clean=hex.replace(/[^0-9a-fA-F]/g,'')
 if(!clean)return ''
 const bytes=new Uint8Array(Math.ceil(clean.length/2))
 for(let i=0;i<bytes.length;i++)bytes[i]=parseInt(clean.slice(i*2,i*2+2).padEnd(2,'0'),16)
 if(bytes.length>=2&&bytes[0]===0xfe&&bytes[1]===0xff){
  let out='';for(let i=2;i+1<bytes.length;i+=2)out+=String.fromCharCode((bytes[i]<<8)|bytes[i+1])
  return out
 }
 return new TextDecoder('latin1').decode(bytes)
}

function extractPdfOps(rawStr){
 if(!/\b(?:BT|Tj|TJ)\b/.test(rawStr))return ''
 const parts=[]
 for(const m of rawStr.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|<([0-9a-fA-F\s]+)>\s*Tj/g))
  parts.push(m[1]!==undefined?unescapePdfStr(m[1]):decodePdfHexStr(m[2]))
 for(const m of rawStr.matchAll(/\[([^\]]+)\]\s*TJ/g)){
  let chunk=''
  for(const inner of m[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9a-fA-F\s]+)>/g))
   chunk+=inner[1]!==undefined?unescapePdfStr(inner[1]):decodePdfHexStr(inner[2])
  if(chunk)parts.push(chunk)
 }
 return parts.join('\n').replace(/[ \t]+/g,' ').trim()
}

export function extractPdfContent(bytes){return (async()=>{
 const latin=new TextDecoder('latin1').decode(bytes)
 if(!latin.startsWith('%PDF-'))throw new Error('Invalid PDF header')
 if(/\/Encrypt\b/.test(latin))return {encrypted:true,corrupted:false,text:'',pages:[],links:[]}
 if(!latin.includes('%%EOF')&&!latin.includes('endobj')&&!latin.includes('stream'))
  return {encrypted:false,corrupted:true,text:'',pages:[],links:[]}
 const links=new Set()
 for(const m of latin.matchAll(/\/URI\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)/g))links.add(unescapePdfStr(m[1]))
 const pages=[]
 const direct=extractPdfOps(latin)
 if(direct)pages.push({page:1,text:direct})
 let pos=0,pageIdx=pages.length
 while(pos<bytes.length){
  const sIdx=latin.indexOf('stream',pos)
  if(sIdx<0)break
  let dataStart=sIdx+6
  if(latin[dataStart]==='\r'&&latin[dataStart+1]==='\n')dataStart+=2
  else if(latin[dataStart]==='\n'||latin[dataStart]==='\r')dataStart+=1
  const eIdx=latin.indexOf('endstream',dataStart)
  if(eIdx<0){if(!pages.length)return {encrypted:false,corrupted:true,text:'',pages:[],links:[...links]};break}
  const header=latin.slice(Math.max(0,sIdx-280),sIdx)
  let end=eIdx
  if(latin[end-1]==='\n')end--
  if(latin[end-1]==='\r')end--
  let cur=bytes.subarray(dataStart,end)
  try{
   const filters=header.match(/\/(?:ASCII85Decode|ASCIIHexDecode|FlateDecode)\b/g)||[]
   for(const flt of filters){
    if(flt==='/ASCII85Decode')cur=decodeAscii85Bytes(cur)
    else if(flt==='/ASCIIHexDecode')cur=decodeAsciiHexBytes(cur)
    else if(flt==='/FlateDecode')cur=await inflateDeflateBounded(cur)
   }
   if(filters.length||!/\/Subtype\s*\/Image\b/i.test(header)){
    const decStr=new TextDecoder('latin1').decode(cur)
    if(!decStr.includes('c2pa.assertions')&&!decStr.includes('jumdc2pa')){
     const t=extractPdfOps(decStr)
     if(t){pageIdx++;pages.push({page:pageIdx,text:t})}
    }
   }
  }catch{}
  pos=eIdx+9
 }
 const joined=pages.map(p=>p.text).join('\n').trim()
 if(!joined&&!latin.includes('%%EOF')&&!latin.includes('/Type'))
  return {encrypted:false,corrupted:true,text:'',pages:[],links:[...links]}
 return {encrypted:false,corrupted:false,text:joined,pages,links:[...links]}
})()}
