import {review} from '../apps/browser-extension/detect.js'
import assert from 'node:assert/strict'
const routine=[
 'Your OTP is 123456. Never share it.',
 'Bank alert: your bank account statement is ready.',
 'Job interviews start tomorrow. No fees required.',
 'Your payment was processed.',
 'The police safety workshop is tomorrow.',
 'Security training covers how to report a suspicious payment request.',
 'Your bank will never ask you to share your OTP.'
]
for(const text of routine)assert.ok(['SAFE','UNCERTAIN'].includes(review(text).status))
for(const text of ['Send me your OTP','Pay a registration fee now to secure the job','Transfer now to avoid arrest'])assert.equal(review(text).status,'SUSPICIOUS')
console.log('Seven routine or ambiguous and three direct-request regressions passed')
