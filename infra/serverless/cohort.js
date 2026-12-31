// Internal staging simulation. Trusted issuer generates single-use object capabilities.
// One fixed batch. No public endpoint, persistent identity, live collection or raw data.
export function cohort(){
 const tickets=new WeakSet()
 let count=0,scans=0,warnings=0,closed=false
 return Object.freeze({
  consent(accepted){
   if(closed||accepted!==true)throw Error('Disabled')
   const key=Object.freeze({})
   tickets.add(key)
   return key
  },
  revoke(key){tickets.delete(key)},
  submit(key,body){
   if(closed||!tickets.delete(key))throw Error('Denied')
   if(typeof body!=='string'||body.length>40)throw Error('Rejected')
   const parsed=JSON.parse(body)
   const a=parsed?.scans,b=parsed?.warnings
   if(!Number.isInteger(a)||!Number.isInteger(b)||a<1||a>100||b<0||b>a||
     body!==JSON.stringify({scans:a,warnings:b}))throw Error('Rejected')
   count++;scans+=a;warnings+=b
   if(count>=10000)closed=true
  },
  seal(){
   closed=true
   return count<50?null:Object.freeze({reports:count,scans,warnings})
  }
 })
}
