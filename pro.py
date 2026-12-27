import json,urllib.request
import ui,gaps
from intel import load_lists
from app import db,D,TYPES,can_notice

LIBS={"react.js":"react/18.3.1/umd/react.production.min.js","dom.js":"react-dom/18.3.1/umd/react-dom.production.min.js"}
FONTS={f"font{w}.woff2":f"https://cdn.jsdelivr.net/npm/@fontsource/manrope@6.0.0/files/manrope-latin-{w}-normal.woff2" for w in(400,600,800)}
def lib(n):
    """Downloaded once, then served from this computer."""
    p=D/n
    if not p.exists():p.write_bytes(urllib.request.urlopen(FONTS.get(n) or "https://cdnjs.cloudflare.com/ajax/libs/"+LIBS[n],timeout=30).read())
    return p.read_bytes()

STYLE="""<meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>KaavalAI</title>
<style>
@font-face{font-family:Manrope;font-weight:400;src:url(/font400.woff2)}@font-face{font-family:Manrope;font-weight:600;src:url(/font600.woff2)}@font-face{font-family:Manrope;font-weight:800;src:url(/font800.woff2)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;font-family:Manrope,Segoe UI,sans-serif;color:#fff;background:radial-gradient(900px 600px at 90% 0,#1b1a4a88,transparent),radial-gradient(800px 700px at 0 70%,#ff5a0a2b,transparent),#07070c fixed}
a{color:#ff8a3d;text-decoration:none}nav{position:fixed;z-index:9;top:12px;left:4%;right:4%;display:flex;gap:18px;align-items:center;padding:10px 18px;border-radius:40px;background:#0a0a1288;border:1px solid #ffffff1f;backdrop-filter:blur(16px);flex-wrap:wrap}nav b{flex:1;font-size:22px}nav b i{color:#ff6a1a;font-style:normal}nav a{color:#fff}
.hero{height:100vh}.stick{position:relative;height:100vh;overflow:hidden}.stick video{width:100%;height:100%;object-fit:cover}.shade{position:absolute;inset:0;background:linear-gradient(90deg,#05050acc,#05050a00 65%),linear-gradient(0deg,#07070c,transparent 35%)}
.copy{position:absolute;left:7%;top:32%;max-width:620px;animation:up .7s}.copy h1{font-size:clamp(38px,6vw,72px);line-height:1.05;margin:14px 0;font-weight:600}
.w{max-width:1150px;margin:auto;padding:60px 20px}h2{font-size:38px;font-weight:600;text-align:center}
.card{background:linear-gradient(145deg,#ffffff14,#ffffff05);border:1px solid #ffffff1c;border-radius:20px;padding:22px;backdrop-filter:blur(18px);box-shadow:0 20px 50px #0009;transition:.25s;overflow-wrap:anywhere}.card:hover{border-color:#ff6a1a99;box-shadow:0 14px 50px #ff5a0a33}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px;margin:16px 0;align-items:stretch}.num{font-size:46px;font-weight:800;color:#ff8a3d}
.bar{height:8px;border-radius:8px;background:#ffffff14;margin:4px 0 12px}.bar i{display:block;height:100%;border-radius:8px;background:linear-gradient(90deg,#ff3d00,#ffb347);transition:width 1s}
.drop{display:block;text-align:center;padding:44px;border:2px dashed #ff6a1a;cursor:pointer}.over{background:#ff6a1a33}
button,.btn{display:inline-block;border:0;border-radius:30px;padding:12px 24px;margin:6px 4px;font:600 14px Manrope,sans-serif;color:#fff;background:linear-gradient(90deg,#ff4d00,#ff8a2a);cursor:pointer;box-shadow:0 8px 24px #ff5a0a55;transition:.2s}button:hover,.btn:hover{transform:translateY(-2px)}button:disabled{opacity:.45}
input,select{width:100%;padding:12px;margin:5px 0;border-radius:12px;border:1px solid #ffffff2b;background:#101019;color:#fff;font:inherit}input[type=checkbox]{width:auto}
.tag{display:inline-block;padding:4px 12px;border-radius:20px;font-size:12px;background:#ffffff1a}.Critical,.High{background:#e5342b}.Medium{background:#d97706}.Low{background:#15803d}
.box{max-width:370px;margin:14vh auto;text-align:center}.card.mini{height:100%;display:flex;flex-direction:column}.card.mini h3{margin:12px 0}.card.mini button{margin-top:auto;align-self:flex-start}
.veil{position:fixed;inset:0;z-index:50;display:flex;align-items:center;justify-content:center;padding:16px;background:#000b;backdrop-filter:blur(8px);animation:fade .25s}
.sheet{width:min(820px,100%);max-height:90vh;overflow:auto;padding:26px;border-radius:24px;background:#12121a;border:1px solid #ff6a1a55;box-shadow:0 30px 90px #000;animation:pop .35s cubic-bezier(.2,.9,.3,1.2);overflow-wrap:anywhere;line-height:1.5}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px}.sheet h4{margin:22px 0 8px;color:#ff8a3d}
.kv{display:grid;grid-template-columns:190px 1fr;border:1px solid #ffffff1c;border-radius:14px;overflow:hidden;font-size:14px}.kv>*{padding:9px 14px;border-bottom:1px solid #ffffff12}.kv b{color:#aeb0c0;background:#ffffff08}
.two{display:grid;grid-template-columns:1fr 1fr;gap:8px 14px}@media(max-width:600px){.kv,.two{grid-template-columns:1fr}}
@keyframes fade{from{opacity:0}}@keyframes pop{from{opacity:0;transform:translateY(40px) scale(.92)}}
.card.mini{display:flex;flex-direction:column;height:100%}.card.mini button{margin-top:auto;align-self:flex-start}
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
@keyframes up{from{opacity:0;transform:translateY(30px)}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}.hero{height:100vh}}
.quietable{transition:opacity .6s,visibility .6s}.quiet{opacity:0;visibility:hidden}
.soc{max-width:1320px;margin:auto;padding:80px 16px 40px;display:flex;gap:14px;scroll-margin-top:20px}
.rail{position:sticky;top:90px;align-self:flex-start;display:flex;flex-direction:column;gap:8px;padding:10px;border-radius:30px;background:#ffffff0a;border:1px solid #ffffff1c}
.rail a{width:38px;height:38px;display:grid;place-items:center;border-radius:14px;color:#aab;font-size:18px}.rail a:hover,.rail a:first-child{background:#ff6a1a;color:#fff}
.main{flex:1;min-width:0}.top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px}.top h2{font-size:28px;margin:6px 0}
.pills button{background:#ffffff12;box-shadow:none;padding:8px 14px;margin:2px}.pills button.on{background:#ff6a1a}
.bento{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;margin:14px 0}.bento .card{padding:18px}.bento h4{margin:0;font-size:14px;font-weight:600;color:#cfd0dc}
.s3{grid-column:span 3}.s5{grid-column:span 5}.s7{grid-column:span 7}.s9{grid-column:span 9}.r2{grid-row:span 2}
.big{font-size:32px;font-weight:800;margin:4px 0}.red{color:#ff5b4d}.blue{color:#5aa2ff}.green{color:#2fd39a}.dim{color:#9a9bb0;font-size:12px}
.chart{width:100%;height:80px;display:block}.heat{display:grid;grid-template-columns:repeat(10,1fr);gap:4px;margin-top:8px}.heat i{aspect-ratio:1;border-radius:4px;background:#ffffff10}
.cols{display:flex;gap:8px;height:80px;align-items:flex-end}.cols div{flex:1;text-align:center;height:100%;display:flex;flex-direction:column;justify-content:flex-end}.cols i{display:block;border-radius:5px 5px 2px 2px;background:#2fd39a;min-height:3px}
.feed{display:flex;justify-content:space-between;gap:8px;align-items:center;padding:10px;margin-top:8px;border-radius:12px;background:#ffffff0d;cursor:pointer}.feed span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:12px}.tile{display:block;padding:12px;border-radius:14px;background:#ffffff0d;border:1px solid #ffffff14;color:#fff}.tile:hover{border-color:#ff6a1a}.tile b{display:block;font-size:22px}
.bento .hot{background:linear-gradient(150deg,#ff6a1a,#d9261c);border:0}.hot .dim,.hot h4{color:#fff}
@media(max-width:1000px){.s3,.s5,.s7,.s9{grid-column:span 6}.r2{grid-row:auto}.s7,.s9,.s5{grid-column:span 12}}
@media(max-width:640px){.rail{display:none}.s3{grid-column:span 12}.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>"""

JS="""<div id=root></div><script src=/react.js></script><script src=/dom.js></script><script>
const h=React.createElement,{useState,useEffect}=React;
const tilt={onMouseMove:e=>{const c=e.currentTarget,r=c.getBoundingClientRect();c.style.transform=`rotateY(${((e.clientX-r.left)/r.width-.5)*5}deg) rotateX(${(.5-(e.clientY-r.top)/r.height)*5}deg)`},onMouseLeave:e=>e.currentTarget.style.transform=''};
function Item({x}){return h('div',{className:'card mini'},h('div',null,h('span',{className:'tag'},x.type.replaceAll('_',' ')),' ',x.level&&h('span',{className:'tag '+x.level},x.level+' '+x.score)),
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
   x.html&&h('a',{className:'btn',href:'/file/'+x.html+'.html'},'Page source'),
   x.qr.map((q,n)=>h('a',{key:q,className:'btn',href:'/shot/'+q,target:'_blank'},'QR image '+(n+1))),
   x.files.map(a=>h('a',{key:a.sha,className:'btn',href:'/file/'+a.sha+a.suffix,target:'_blank'},a.name)),
   h('form',{onSubmit:async e=>{e.preventDefault();const form=e.target,r=await fetch('/attach/'+x.id,{method:'POST',body:new FormData(form)});say(r.ok?'Evidence attached ✓':await r.text());form.reset();reload()}},
    h('h4',null,'Attach evidence'),h('input',{type:'file',name:'file',required:true,accept:'.png,.jpg,.jpeg,.pdf,.txt'}),h('button',null,'Attach')),
   h('h4',null,'Officer review'),h('form',{onSubmit:save},x.flags.map((f,n)=>h('label',{key:n},f.flag+' — '+f.reason,pick('flag'+n,f.officer,['Pending','Confirmed','Rejected']))),
    pick('review',x.review,['Pending','Confirmed','Rejected','Needs examination','Benign']),
    h('select',{name:'category',defaultValue:x.category},h('option',{value:''},'Choose category'),types.map(o=>h('option',{key:o},o))),
    x.suggested&&h('button',{type:'button',onClick:e=>e.target.form.category.value=x.suggested},'Accept suggestion: '+x.suggested),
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
function Hero(){const[step,setStep]=useState(0),[src,setSrc]=useState(),[quiet,setQuiet]=useState(false);
 useEffect(()=>{fetch('/hero.mp4').then(r=>r.ok&&r.blob()).then(b=>b&&setSrc(URL.createObjectURL(b)));
  const id=setInterval(()=>setStep(n=>(n+1)%3),5000);return()=>clearInterval(id)},[]);
 // The video shows its own words from 33s to 48s, and is blank white after 52s.
 const tick=e=>{const v=e.currentTarget;if(v.currentTime>=51.5)v.currentTime=0;setQuiet(v.currentTime>=33&&v.currentTime<48.3)};
 const c=[['Protect citizens from online fraud','Turn daily complaints into clear, linked evidence.'],['Find the scam behind the link','Extract phones, UPI IDs and websites, then flag look-alikes.'],['Officers stay in control','AI suggests. A person reviews and decides.']][step];
 const q='quietable'+(quiet?' quiet':'');
 return h('section',{className:'hero'},h('div',{className:'stick'},h('video',{src,autoPlay:true,loop:true,muted:true,playsInline:true,onTimeUpdate:tick}),h('div',{className:'shade '+q}),
  h('div',{className:q},h('div',{className:'copy',key:step},h('span',{className:'tag'},'Built for cyber patrolling'),h('h1',null,c[0]),h('p',null,c[1]),h('a',{className:'btn',href:'#work'},'Upload complaints ↗')))))}
const LEVELS=['Critical','High','Medium','Low'],COLOR={Critical:'#ff3b30',High:'#ff7a1a',Medium:'#f5b301',Low:'#2fd39a'};
function Area({v,stroke,label,cap=1}){if(!v.length)return h('div',{className:'chart dim'},'No data yet');
 const a=v.length<2?[v[0],v[0]]:v,max=Math.max(...a,cap),pts=a.map((y,i)=>(i*200/(a.length-1))+','+(74-68*y/max)).join(' ');
 return h('svg',{className:'chart',viewBox:'0 0 200 80',preserveAspectRatio:'none',role:'img','aria-label':label},h('polygon',{points:'0,80 '+pts+' 200,80',fill:stroke,opacity:.22}),h('polyline',{points:pts,fill:'none',stroke,strokeWidth:2,vectorEffect:'non-scaling-stroke'}))}
function Dash({items,level,setLevel,show}){
 const total=items.length,sites=items.filter(x=>x.level),by=l=>sites.filter(x=>x.level===l).length,done=items.filter(x=>x.review!=='Pending').length,pct=total?Math.round(100*done/total):0;
 const flags={};items.forEach(x=>x.flags.filter(f=>f.officer!=='Rejected').forEach(f=>flags[f.flag]=(flags[f.flag]||0)+1));
 const top=Object.entries(flags).sort((a,b)=>b[1]-a[1]).slice(0,6),next=items.find(x=>x.review==='Pending');
 const verdicts=[['Pending','Wait'],['Confirmed','Conf'],['Rejected','Rej'],['Needs examination','Exam'],['Benign','Safe']].map(([v,t])=>[t,items.filter(x=>x.review===v).length]),most=Math.max(1,...verdicts.map(v=>v[1]));
 const card=(cls,title,...kids)=>h('div',{className:'card '+cls},h('h4',null,title),...kids);
 const tiles=[['Extraction',total,'indicators','#work'],['Look-alikes',items.filter(x=>x.flags.some(f=>/look-?alike/i.test(f.flag))).length,'flagged','/tools'],['Screenshots',items.filter(x=>x.shot).length,'captured','#results'],['Blacklist',items.filter(x=>x.status==='Blacklisted').length,'matches','/tools'],
  ['Payment',items.filter(x=>x.flags.some(f=>f.group==='payment')).length,'with red flags','#results'],['Failed visits',items.filter(x=>x.failure).length,'recorded','#results'],['Notices',items.filter(x=>x.notice).length,'ready','#results'],['Export','⇩','CSV report','/export']];
 return h(React.Fragment,null,
  h('div',{className:'top'},h('h2',null,'Security Operations Center'),h('div',{className:'pills'},['All',...LEVELS].map(l=>h('button',{key:l,className:level===l?'on':'',onClick:()=>setLevel(l)},l+' '+(l==='All'?total:by(l)))))),
  h('div',{className:'bento'},
   card('s3','Threat Detection',h('div',{className:'big red'},by('Critical')+by('High')),h('div',{className:'dim'},'high and critical websites'),h(Area,{v:sites.map(x=>x.score||0).reverse(),stroke:'#ff5b4d',cap:100,label:'Website risk scores'})),
   card('s3','Indicator Events',h('div',{className:'big blue'},total),h('div',{className:'dim'},'latest 40; darker means lower risk'),h('div',{className:'heat'},Array.from({length:40},(_,i)=>{const x=items[i];return h('i',{key:i,title:x?x.value:'',style:x?{background:'#5aa2ff',opacity:x.level?.35+Math.min(x.score||0,100)/155:.35}:{}})}))),
   card('s3','Review Health',h('div',{className:'big green'},pct+'%'),h('div',{className:'dim'},'reviewed by an officer'),h('div',{className:'cols'},verdicts.map(([t,n])=>h('div',{key:t,title:t+': '+n},h('i',{style:{height:(70*n/most)+'%'}}),h('span',{className:'dim'},t))))),
   card('s3 r2','Recent Indicators',total?items.slice(0,6).map(x=>h('div',{key:x.id,className:'feed',role:'button',tabIndex:0,onClick:()=>show(x.value),onKeyDown:e=>e.key==='Enter'&&show(x.value)},h('span',null,x.value,h('div',{className:'dim'},x.complaint)),h('span',{className:'tag '+(x.level||'')},x.level||x.type.split('_')[0]))):h('p',{className:'dim'},'Upload a file to begin.')),
   card('s9','Review Progress',h('div',{className:'top'},h('div',{className:'big'},done+'/'+total),h('div',{className:'dim'},(total-done)+' waiting for an officer'),h('button',{disabled:!next,onClick:()=>show(next.value)},'Review next')),h('div',{className:'bar'},h('i',{style:{width:pct+'%',background:'#2fd39a'}}))),
   card('s7','Security Tools',h('div',{className:'tiles'},tiles.map(([t,n,d,u])=>h('a',{key:t,className:'tile',href:u},t,h('b',null,n),h('span',{className:'dim'},d))))),
   card('s5 hot','Red Flag Analytics',h(Area,{v:top.map(t=>t[1]),stroke:'#fff',label:'Most common red flags'}),top.map(([name,n])=>h('div',{key:name,className:'top'},h('span',{className:'dim'},name),h('b',null,n))))))}
function App(){const[d,set]=useState({items:[],types:[]}),[file,pick]=useState(null),[live,setLive]=useState(true),[busy,setBusy]=useState(false),[msg,say]=useState(''),[q,find]=useState(''),[over,drag]=useState(false),[level,setLevel]=useState('All');
 const load=()=>fetch('/api/data').then(r=>r.json()).then(set);useEffect(()=>{load()},[]);
 const go=async()=>{setBusy(true);say('');const f=new FormData();f.append('file',file);if(live)f.append('live','on');
  try{const r=await fetch('/upload',{method:'POST',body:f});say(r.ok?'Done! The dashboard is updated.':await r.text());await load()}catch(e){say('Upload failed. Is the app running?')}setBusy(false)};
 const jump=id=>document.getElementById(id).scrollIntoView();
 const show=v=>{find(v);setLevel('All');jump('results')};
 const list=d.items.filter(x=>(level==='All'||x.level===level)&&(x.complaint+' '+x.value).toLowerCase().includes(q.toLowerCase()));
 return h(React.Fragment,null,h(Deck,{d,reload:load}),h('nav',null,h('b',null,'Kaaval',h('i',null,'AI')),h('a',{href:'#work'},'Dashboard'),h('a',{href:'/tools'},'Tools'),h('a',{href:'/export'},'CSV'),h('a',{href:'/xlsx'},'Excel'),h('a',{href:'/logout'},'Log out')),h(Hero),
 h('div',{className:'soc',id:'work'},
  h('div',{className:'rail'},[['▦','Dashboard','#work'],['⬆','Upload','#upload'],['☰','Results','#results'],['⚙','Tools','/tools'],['⇩','Export','/export']].map(([i,t,u])=>h('a',{key:t,href:u,title:t,'aria-label':t},i))),
  h('div',{className:'main'},h(Dash,{items:d.items,level,setLevel,show}),
   h('label',{id:'upload',className:'card drop'+(over?' over':''),onDragOver:e=>{e.preventDefault();drag(true)},onDragLeave:()=>drag(false),onDrop:e=>{e.preventDefault();drag(false);pick(e.dataTransfer.files[0])}},
    h('div',{className:'num'},'⬆'),file?file.name:'Drop your CSV or Excel file here, or click to choose',h('input',{type:'file',accept:'.csv,.xlsx',hidden:true,onChange:e=>pick(e.target.files[0])})),
   h('label',null,h('input',{type:'checkbox',checked:live,onChange:e=>setLive(e.target.checked)}),' Visit websites (needs internet) '),h('button',{disabled:!file||busy,onClick:go},busy?'Analysing… please wait':'Analyse'),h('div',{role:'status'},msg),
   h('input',{id:'results',style:{scrollMarginTop:90},value:q,placeholder:'Search complaint, link, phone or UPI',onChange:e=>find(e.target.value)}),
   list.length===0&&h('div',{className:'card'},d.items.length?'Nothing matches this filter.':'No results yet. Upload a file to begin.'),
   h('div',{className:'grid'},list.map(x=>h(Item,{key:x.id,x,types:d.types,reload:load}))))))}
ReactDOM.createRoot(document.getElementById('root')).render(h(App));</script>"""

def data():
    out=[];lists=load_lists()
    for r in db.execute("select * from ind order by id desc").fetchall():
        f=json.loads(r[4])
        out.append(dict(id=r[0],complaint=r[1],type=r[2],value=r[3],review=r[5],category=r[6],remarks=r[7],evidence=f.get("evidence",""),
            level=f.get("level"),score=f.get("score"),status=f.get("status"),domain=f.get("domain"),failure=f.get("failure_reason"),shot=f.get("shot"),flags=f.get("flag_details",[]),notice=can_notice(r),
            suggested=f.get("site_type") if f.get("site_type") in TYPES else "",html=f.get("html"),qr=f.get("qr_images",[]),files=f.get("attachments",[]),
            details=gaps.report(f,lists) if f.get("domain") else [[k,v] for k,v in(("Also in complaints",", ".join(f.get("repeated_in",[]))),
                ("Final URL",f.get("final_url")),("Page title",f.get("title")),("Attached evidence",", ".join(a["name"] for a in f.get("attachments",[])))) if v]))
    return {"items":out,"types":TYPES}

def login_page(msg=""):
    return (STYLE+f"""<div class="card box"><h1>KaavalAI</h1><p>Cyber Patrol &middot; TAMX Wize Technologies</p><form method=post action=/login>
<input name=user placeholder=Username required autofocus><input name=password type=password placeholder=Password required><button>Sign in</button></form><p>{msg}</p></div>""").encode()
ui.login_page=login_page

# Tools and other server pages: same theme as the dashboard
ui.CSS=(STYLE+"""<style>body{padding:90px 4% 40px}h2,h3{text-align:left;font-weight:600}h2{font-size:28px;margin:6px 0 16px}h3{margin:28px 0 8px;color:#ff8a3d}
table{width:100%;border-collapse:separate;border-spacing:0;background:#ffffff0a;border:1px solid #ffffff1c;border-radius:20px;overflow:hidden}
td,th{border:0!important;border-bottom:1px solid #ffffff14!important;padding:12px 16px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
tr:first-child td,tr:first-child th{background:#ff6a1a22;color:#ffb347;font-weight:600}tr:hover td{background:#ffffff0a}
input,select{width:auto;max-width:100%;margin:5px}pre{white-space:pre-wrap}main{display:block;max-width:1320px;margin:auto}</style>""").encode()
ui.NAV=b"<nav><b>Kaaval<i>AI</i></b><a href=/#work>Dashboard</a><a href=/tools>Tools</a><a href=/settings>Settings</a><a href=/export>CSV</a><a href=/xlsx>Excel</a><a href=/logout>Log out</a></nav>"

async def app(scope,receive,send):
    path=scope.get("path")
    if scope["type"]=="http" and path[1:] in FONTS:   # the login page needs fonts too
        try:body,code=lib(path[1:]),200
        except Exception:body,code=b"",404   # offline on first run: the system font is used
        await send({"type":"http.response.start","status":code,"headers":[(b"content-type",b"font/woff2")]})
        return await send({"type":"http.response.body","body":body})
    if scope["type"]=="http" and scope["method"]=="GET" and path in("/","/api/data","/hero.mp4","/react.js","/dom.js"):
        cookies=dict(scope["headers"]).get(b"cookie",b"").decode().split("; ")
        if any(c.startswith("kaaval=") and c[7:] in ui.SESSIONS for c in cookies):
            if path=="/":body,kind=(STYLE+JS).encode(),b"text/html; charset=utf-8"
            elif path=="/api/data":body,kind=json.dumps(data()).encode(),b"application/json"
            elif path=="/hero.mp4":body,kind=((D/"hero.mp4").read_bytes() if (D/"hero.mp4").exists() else b""),b"video/mp4"
            else:body,kind=lib(path[1:]),b"text/javascript"
            await send({"type":"http.response.start","status":200,"headers":[(b"content-type",kind),(b"cache-control",b"no-store")]})
            return await send({"type":"http.response.body","body":body})
    await ui.app(scope,receive,send)