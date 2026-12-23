import {review} from './detect.js'
const sample=document.querySelector('#sample')
const size=document.querySelector('#size')
sample.onchange=()=>{
 const answer=review(sample.value)
 document.querySelector('#example').textContent=answer.status+' · '+answer.reason
}
size.onchange=()=>document.body.classList.toggle('large',size.checked)
document.querySelector('#clear').onclick=()=>{
 size.checked=false
 size.onchange()
 sample.selectedIndex=0
 sample.onchange()
}
sample.onchange()
const theme=document.querySelector('#theme')
theme.onchange=()=>document.documentElement.dataset.theme=theme.value
document.querySelector('#clear').addEventListener('click',()=>{
 theme.value='auto'
 theme.onchange()
})
