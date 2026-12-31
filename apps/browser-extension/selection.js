// Serialized by chrome.scripting. Keep this function self-contained.
export function selection(allowEditable=false) {
  if (document.visibilityState !== 'visible' || location.protocol !== 'https:') return null
  const denied = allowEditable
    ? 'input,textarea,select,option,form,[hidden],[inert],[aria-hidden="true"],script,style,template,[data-private],[data-sensitive],[autocomplete],[role="searchbox"],[role="combobox"]'
    : 'input,textarea,select,option,form,[contenteditable],[role="textbox"],[hidden],[inert],[aria-hidden="true"],script,style,template,code,pre,[data-private],[data-sensitive],[autocomplete],[role="searchbox"],[role="combobox"]'
  if (document.activeElement?.closest(denied)) return null
  const s = window.getSelection()
  if (!s || s.rangeCount !== 1 || s.isCollapsed) return null
  const r = s.getRangeAt(0)
  const node = r.startContainer
  if (node !== r.endContainer || node.nodeType !== Node.TEXT_NODE ||
      r.endOffset-r.startOffset>2048 || node.getRootNode()!==document) return null
  const el=node.parentElement
  if (!el || el.closest(denied) || (!allowEditable && el.isContentEditable) ||
      !el.checkVisibility?.({opacityProperty:true,visibilityProperty:true,contentVisibilityAuto:true})) return null
  const rects=r.getClientRects()
  if (!rects.length || Array.from(rects).some(b=>b.width<=0 || b.height<=0 ||
      b.left<0 || b.top<0 || b.right>innerWidth || b.bottom>innerHeight ||
      !(hit=>{
        const target=document.elementFromPoint((b.left+b.right)/2,(b.top+b.bottom)/2)
        return allowEditable ? (target && (el.contains(target) || target.contains(el))) : target===el
      })())) return null
  const value=r.toString()
  return /(?:bearer\s|[a-z0-9_-]{24,}|[?&](?:token|session|auth|key)=)/i.test(value)?null:value
}
