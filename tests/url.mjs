import {probability} from '../ml/url-research.mjs'
import fs from 'node:fs'
import assert from 'node:assert/strict'
const model=JSON.parse(fs.readFileSync('ml/url-research.json'))
const vectors=JSON.parse(fs.readFileSync('tests/url-vectors.json'))
assert.equal(vectors.length,64)
for(const [x,y] of vectors)assert(Math.abs(probability(model,x)-y)<1e-10)
console.log('64 URL model parity vectors passed')
