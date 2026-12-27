import re
from pathlib import Path
p=Path("pro.py");s=p.read_text(encoding="utf-8-sig")

CSS=""".card.mini{height:100%;display:flex;flex-direction:column}.card.mini h3{margin:12px 0}.card.mini button{margin-top:auto;align-self:flex-start}
.veil{position:fixed;inset:0;z-index:50;display:flex;align-items:center;justify-content:center;padding:16px;background:#000b;backdrop-filter:blur(8px);animation:fade .25s}
.sheet{width:min(820px,100%);max-height:90vh;overflow:auto;padding:26px;border-radius:24px;background:#12121a;border:1px solid #ff6a1a55;box-shadow:0 30px 90px #000;animation:pop .35s cubic-bezier(.2,.9,.3,1.2);overflow-wrap:anywhere;line-height:1.5}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px}.sheet h4{margin:22px 0 8px;color:#ff8a3d}
.kv{display:grid;grid-template-columns:190px 1fr;border:1px solid #ffffff1c;border-radius:14px;overflow:hidden;font-size:14px}.kv>*{padding:9px 14px;border-bottom:1px solid #ffffff12}.kv b{color:#aeb0c0;background:#ffffff08}
.two{display:grid;grid-template-columns:1fr 1fr;gap:8px 14px}@media(max-width:600px){.kv,.two{grid-template-columns:1fr}}
@keyframes fade{from{opacity:0}}@keyframes pop{from{opacity:0;transform:translateY(40px) scale(.92)}}
"""

VIEW="""useEffect(()=>{if(!open)return;const k=e=>e.key==='Escape'&&set(false);addEventListener('keydown',k);document.body.style.overflow='hidden';
  return()=>{removeEventListener('keydown',k);document.body.style.overflow=''}},[open]);
 const tags=[h('span',{key:1,className:'tag'},x.type.replaceAll('_',' ')),' ',x.level&&h('span',{key:2,className:'tag '+x.level},x.level+' '+x.score)];
 const rows=x.details.filter(([k,v])=>!['-','Website not visited','Not identified'].includes(v));
 const pick=(name,value,list)=>h('select',{name,defaultValue:value},list.map(o=>h('option',{key:o},o)));
 const info=[['Complaint',x.complaint],['Officer review',x.review],x.status&&['Website status',x.status],x.failure&&['Page check','⚠ '+x.failure]].filter(Boolean).concat(rows);
 const sheet=h('div',{className:'veil',onClick:e=>e.target===e.currentTarget&&set(false)},h('div',{className:'sheet',role:'dialog','aria-modal':true},
  h('div',{className:'top'},h('div',null,tags),h('button',{onClick:()=>set(false)},'✕ Close')),h('h2',{style:{textAlign:'left'}},x.value),
  h('div',{className:'kv'},info.map(([k,v])=>h(React.Fragment,{key:k},h('b',null,k),h('span',null,v)))),
  x.shot&&h('a',{className:'btn',href:'/shot/'+x.shot,target:'_blank'},'View screenshot'),
  h('h4',null,'Officer review'),h('form',{onSubmit:save},
   x.flags.map((f,n)=>h('label',{key:n},f.flag+' — '+f.reason,pick('flag'+n,f.officer,['Pending','Confirmed','Rejected']))),
   h('div',{className:'two'},pick('review',x.review,['Pending','Confirmed','Rejected','Needs examination','Benign']),
    h('select',{name:'category',defaultValue:x.category},h('option',{value:''},'Choose category'),types.map(o=>h('option',{key:o},o))),
    h('input',{name:'evidence',placeholder:'Supporting evidence',defaultValue:x.evidence}),h('input',{name:'remarks',placeholder:'Remarks',defaultValue:x.remarks})),
   h('button',null,'Save review'),' ',msg),
  x.domain&&h('form',{onSubmit:async e=>{e.preventDefault();await fetch('/list',{method:'POST',body:new FormData(e.target)});reload()}},h('h4',null,'Website marking'),
   h('input',{type:'hidden',name:'domain',value:x.domain}),h('select',{name:'choice',required:true},[['','Mark website as'],['blacklist','Blacklist'],['whitelist','Genuine'],['monitoring','Monitor'],['actioned','Action taken'],['clear','Remove marking']].map(([v,t])=>h('option',{key:v,value:v},t))),h('button',null,'Set')),
  x.notice&&h('div',null,h('h4',null,'Draft notice'),h('a',{className:'btn',href:'/notice/'+x.id},'Word notice'),h('a',{className:'btn',href:'/pdf/'+x.id},'PDF notice'))));
 return h('div',{className:'card mini'},h('div',null,tags),h('h3',null,x.value),h('div',null,'Complaint '+x.complaint+' · '+x.review),x.status&&h('div',null,x.status),x.failure&&h('div',null,'⚠ '+x.failure),
  h('button',{onClick:()=>set(true)},'Review'),open&&ReactDOM.createPortal(sheet,document.body))}
"""

if "className:'veil'" in s:print("Already added")
else:
    s,n=re.subn(r" return h\('div',\{className:'card'\},h\('span',\{className:'tag'\}.*?(?=function Hero\()",lambda m:" "+VIEW,s,flags=re.S)
    assert n==1,"Card code not found"
    s=s.replace("@keyframes up",CSS+"@keyframes up",1).replace("align-items:start}.num","align-items:stretch}.num")
    p.write_text(s,encoding="utf-8");print("Done")