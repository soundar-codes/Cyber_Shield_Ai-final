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
