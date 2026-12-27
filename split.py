import re
from pathlib import Path
p=Path("pro.py");s=p.read_text(encoding="utf-8-sig")

CSS=""".card.mini{display:flex;flex-direction:column;height:100%}.card.mini button{margin-top:auto;align-self:flex-start}
.deck{position:fixed;inset:0;z-index:60;display:grid;gap:14px;padding:14px;background:#000c;backdrop-filter:blur(10px);animation:fade .25s}
.n1{grid-template:minmax(0,1fr)/minmax(0,820px);justify-content:center}
.n2{grid-template:minmax(0,min(88vh,48vw))/repeat(2,minmax(0,min(88vh,48vw)));place-content:center}
.n3{grid-template:repeat(2,minmax(0,1fr))/repeat(4,minmax(0,1fr))}.n3>:nth-child(1){grid-column:2/4}.n3>:nth-child(2){grid-column:1/3;grid-row:2}.n3>:nth-child(3){grid-column:3/5;grid-row:2}
.pane{position:relative;display:flex;flex-direction:column;min-height:0;border-radius:22px;background:#12121a;border:1px solid #ff6a1a55;box-shadow:0 30px 80px #000;animation:pop .4s cubic-bezier(.2,.9,.3,1.2);overflow:hidden}
.head{display:flex;gap:8px;align-items:center;padding:10px 16px;border-bottom:1px solid #ffffff1c}.head b{flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}.head button{padding:6px 12px}
.body{overflow:auto;padding:14px 16px;font-size:14px;overflow-wrap:anywhere}.body h4{margin:18px 0 6px;color:#ff8a3d}
.kv{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,3fr)}.kv>*{padding:7px 10px;border-bottom:1px solid #ffffff14}.kv b{color:#aeb0c0}
.pick{position:absolute;inset:0;overflow:auto;padding:16px;background:#12121af8;animation:pop .3s}.pick button{display:block;width:100%;text-align:left;box-shadow:none;background:#ffffff14}
@keyframes fade{from{opacity:0}}@keyframes pop{from{opacity:0;transform:translateY(40px) scale(.9)}}
@media(max-width:760px){.deck{display:block;overflow:auto}.pane{height:85vh;margin-bottom:12px}}
"""

CODE="""function Item({x}){return h('div',{className:'card mini'},h('div',null,h('span',{className:'tag'},x.type.replaceAll('_',' ')),' ',x.level&&h('span',{className:'tag '+x.level},x.level+' '+x.score)),
  h('h3',null,x.value),h('div',null,'Complaint '+x.complaint+' · '+x.review),x.status&&h('div',null,x.status),x.failure&&h('div',null,'⚠ '+x.failure),
  h('button',{onClick:()=>dispatchEvent(new CustomEvent('open-card',{detail:x.id}))},'Review'))}
function Pane({x,types,reload,close,others,add}){const[msg,say]=useState(''),[choose,setChoose]=useState(false);
 const save=async e=>{e.preventDefault();const r=await fetch('/review/'+x.id,{method:'POST',body:new FormData(e.target)});say(r.ok?'Saved ✓':'Could not save');reload()};
 const pick=(name,value,list)=>h('select',{name,defaultValue:value},list.map(o=>h('option',{key:o},o)));
 const rows=[['Complaint',x.complaint],['Officer review',x.review],['Website status',x.status],['Page check',x.failure]].concat(x.details).filter(([k,v])=>v&&!['-','Website not visited','Not identified'].includes(v));
 return h('section',{className:'pane',role:'dialog'},
  h('div',{className:'head'},x.level&&h('span',{className:'tag '+x.level},x.score),h('b',{title:x.value},x.value),h('button',{onClick:close,'aria-label':'Close'},'✕')),
  h('div',{className:'body'},h('div',{className:'kv'},rows.map(([k,v])=>h(React.Fragment,{key:k},h('b',null,k),h('span',null,v)))),
   x.shot&&h('a',{className:'btn',href:'/shot/'+x.shot,target:'_blank'},'View screenshot'),
   h('h4',null,'Officer review'),h('form',{onSubmit:save},x.flags.map((f,n)=>h('label',{key:n},f.flag+' — '+f.reason,pick('flag'+n,f.officer,['Pending','Confirmed','Rejected']))),
    pick('review',x.review,['Pending','Confirmed','Rejected','Needs examination','Benign']),
    h('select',{name:'category',defaultValue:x.category},h('option',{value:''},'Choose category'),types.map(o=>h('option',{key:o},o))),
    h('input',{name:'evidence',placeholder:'Supporting evidence',defaultValue:x.evidence}),h('input',{name:'remarks',placeholder:'Remarks',defaultValue:x.remarks}),h('button',null,'Save review'),' ',msg),
   x.domain&&h('form',{onSubmit:async e=>{e.preventDefault();await fetch('/list',{method:'POST',body:new FormData(e.target)});reload()}},h('h4',null,'Website marking'),h('input',{type:'hidden',name:'domain',value:x.domain}),
    h('select',{name:'choice',required:true},[['','Mark website as'],['blacklist','Blacklist'],['whitelist','Genuine'],['monitoring','Monitor'],['actioned','Action taken'],['clear','Remove marking']].map(([v,t])=>h('option',{key:v,value:v},t))),h('button',null,'Set')),
   x.notice&&h('div',null,h('a',{className:'btn',href:'/notice/'+x.id},'Word notice'),h('a',{className:'btn',href:'/pdf/'+x.id},'PDF notice')),
   add&&others.length>0&&h('div',null,h('button',{onClick:()=>setChoose(true)},'＋ Open another review'))),
  choose&&h('div',{className:'pick'},h('button',{onClick:()=>setChoose(false)},'← Back'),others.map(o=>h('button',{key:o.id,onClick:()=>{setChoose(false);add(o.id)}},o.value+' · '+o.complaint))))}
function Deck({d,reload}){const[ids,set]=useState([]);
 const add=id=>set(a=>a.includes(id)||a.length>=3?a:[...a,id]);
 useEffect(()=>{const open=e=>set([e.detail]),key=e=>e.key==='Escape'&&set(a=>a.slice(0,-1));addEventListener('open-card',open);addEventListener('keydown',key);
  return()=>{removeEventListener('open-card',open);removeEventListener('keydown',key)}},[]);
 const shown=ids.map(i=>d.items.find(x=>x.id===i)).filter(Boolean);
 useEffect(()=>{document.body.style.overflow=shown.length?'hidden':''},[shown.length]);
 if(!shown.length)return null;
 return ReactDOM.createPortal(h('div',{className:'deck n'+shown.length},shown.map(x=>h(Pane,{key:x.id,x,types:d.types,reload,close:()=>set(a=>a.filter(i=>i!==x.id)),
  others:d.items.filter(o=>!ids.includes(o.id)),add:ids.length<3?add:null}))),document.body)}
"""

if "function Deck(" in s:print("Already added")
else:
    s,n=re.subn(r"function Item\(\{.*?(?=function Hero\()",lambda m:CODE,s,flags=re.S)
    assert n==1,"Card code not found"
    a=s.index("function App(");b=s.index("h(React.Fragment,null,",a)+len("h(React.Fragment,null,")
    s=s[:b]+"h(Deck,{d,reload:load}),"+s[b:]
    s=s.replace("@keyframes up",CSS+"@keyframes up",1)
    p.write_text(s,encoding="utf-8");print("Done")  