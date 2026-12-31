// For finite precomputed features in url_lab.py order. No input URL or network.
export function probability(model,x){
 if(x.length!==9||!x.every(v=>Number.isSafeInteger(v)&&v>=0&&v<=2048)) throw Error('Invalid features')
 let score=model.bias
 for(const tree of model.trees){
   let i=0,remaining=tree.length
   while(remaining--){
     const [f,limit,left,right,leaf]=tree[i]
     if(leaf!==null){score+=leaf;break}
     i=x[f]<=limit?left:right
   }
   if(remaining<0) throw Error('Invalid tree')
 }
 return 1/(1+Math.exp(-score))
}
