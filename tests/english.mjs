import {review} from '../apps/browser-extension/detect.js'
import assert from 'node:assert/strict'
const ordinary=['Your OTP is 123456. Do not share it.','Never tell anyone your password.','I transferred ₹500 for lunch.','Your salary has been credited.','Your appointment is confirmed.','Please review your monthly invoice.','We are offering a legitimate product discount.','Contact your bank using the official number.','This is an example of a phishing message.','Example: “Send me your password”','Never install remote access software.']
const risk=['Tell me your OTP so I can unblock your bank account.','Send your password immediately to avoid account suspension.','Pay a registration fee before receiving your job offer.','Transfer money now or the police will arrest you.','You have won a lottery, but you must pay a processing fee.','Install this remote-access application so I can access your banking account.','Send money immediately to receive guaranteed investment returns.','Scan this QR to receive money','Give me your O T P']
for(const x of ordinary)assert.notEqual(review(x).status,'SUSPICIOUS',x)
for(const x of risk)assert.equal(review(x).status,'SUSPICIOUS',x)
console.log('English fixtures passed',ordinary.length,risk.length)
