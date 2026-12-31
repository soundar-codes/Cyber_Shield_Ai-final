import {review} from '../apps/browser-extension/detect.js'
import fs from 'node:fs'
import assert from 'node:assert/strict'
const rows=fs.readFileSync('tests/cases.tsv','utf8').trim().split('\n').map(s=>s.split('\t'))
const groups={}
for(const [truth,tag,text] of rows){
 const lang=['hi','ta','tanglish','hinglish'].includes(tag)?tag:'en'
 const group=groups[lang]??={}
 const label=review(text).status
 const k=truth+' -> '+label
 group[k]=(group[k]??0)+1
 if(truth==='scam') assert.equal(label,'SUSPICIOUS',tag)
 if(truth==='safe') assert(['UNCERTAIN','SAFE'].includes(label))
}
for(const [good,bad] of [
 ['Your OTP is 123456. Do not share it.','Please send your OTP here'],
 ['உங்கள் ஓடிபியை பகிர வேண்டாம்','ஓடிபியை அனுப்புங்கள்'],
 ['पासवर्ड किसी को मत भेजें','मुझे पासवर्ड भेजें'],
 ['PIN share pannatheenga','PIN sollunga'],
 ['OTP kisi ko mat bhejo','OTP abhi batao']
]){
 assert.equal(review(good).status,'SAFE')
 assert.equal(review(bad).status,'SUSPICIOUS')
 assert.equal(review(good+'. '+bad).status,'SUSPICIOUS')
 assert.notEqual(review(good+' https://example.invalid').status,'SAFE')
}
console.log(JSON.stringify(groups,null,2))
