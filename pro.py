import json,urllib.request
import ui
from app import db,D,TYPES,can_notice

LIBS={"react.js":"react/18.3.1/umd/react.production.min.js","dom.js":"react-dom/18.3.1/umd/react-dom.production.min.js"}
def lib(n):
    p=D/n
    if not p.exists():p.write_bytes(urllib.request.urlopen("https://cdnjs.cloudflare.com/ajax/libs/"+LIBS[n],timeout=30).read())
    return p.read_bytes()

STYLE="""<meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>KaavalAI</title>
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;800&display=swap" rel=stylesheet><style>
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;font-family:Manrope,Segoe UI,sans-serif;color:#fff;background:radial-gradient(900px 600px at 90% 0,#1b1a4a88,transparent),radial-gradient(800px 700px at 0 70%,#ff5a0a2b,transparent),#07070c fixed}
a{color:#ff8a3d;text-decoration:none}nav{position:fixed;z-index:9;top:12px;left:4%;right:4%;display:flex;gap:18px;align-items:center;padding:10px 18px;border-radius:40px;background:#0a0a1288;border:1px solid #ffffff1f;backdrop-filter:blur(16px);flex-wrap:wrap}nav b{flex:1;font-size:22px}nav b i{color:#ff6a1a;font-style:normal}nav a{color:#fff}
.hero{height:100vh}.stick{position:relative;height:100vh;overflow:hidden}.stick video{width:100%;height:100%;object-fit:cover}.shade{position:absolute;inset:0;background:linear-gradient(90deg,#05050acc,#05050a00 65%),linear-gradient(0deg,#07070c,transparent 35%)}
.copy{position:absolute;left:7%;top:32%;max-width:620px;animation:up .7s}.copy h1{font-size:clamp(38px,6vw,72px);line-height:1.05;margin:14px 0;font-weight:600}
.w{max-width:1150px;margin:auto;padding:60px 20px}h2{font-size:38px;font-weight:600;text-align:center}
.card{background:linear-gradient(145deg,#ffffff14,#ffffff05);border:1px solid #ffffff1c;border-radius:20px;padding:22px;backdrop-filter:blur(18px);box-shadow:0 20px 50px #0009;transition:.25s;overflow-wrap:anywhere}.card:hover{border-color:#ff6a1a99;box-shadow:0 14px 50px #ff5a0a33}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:16px;margin:16px 0;align-items:start}.num{font-size:46px;font-weight:800;color:#ff8a3d}
.bar{height:8px;border-radius:8px;background:#ffffff14;margin:4px 0 12px}.bar i{display:block;height:100%;border-radius:8px;background:linear-gradient(90deg,#ff3d00,#ffb347);transition:width 1s}
.drop{display:block;text-align:center;padding:44px;border:2px dashed #ff6a1a;cursor:pointer}.over{background:#ff6a1a33}
button,.btn{display:inline-block;border:0;border-radius:30px;padding:12px 24px;margin:6px 4px;font:600 14px Manrope,sans-serif;color:#fff;background:linear-gradient(90deg,#ff4d00,#ff8a2a);cursor:pointer;box-shadow:0 8px 24px #ff5a0a55;transition:.2s}button:hover,.btn:hover{transform:translateY(-2px)}button:disabled{opacity:.45}
input,select{width:100%;padding:12px;margin:5px 0;border-radius:12px;border:1px solid #ffffff2b;background:#101019;color:#fff;font:inherit}input[type=checkbox]{width:auto}
.tag{display:inline-block;padding:4px 12px;border-radius:20px;font-size:12px;background:#ffffff1a}.Critical,.High{background:#e5342b}.Medium{background:#d97706}.Low{background:#15803d}
.box{max-width:370px;margin:14vh auto;text-align:center}@keyframes up{from{opacity:0;transform:translateY(30px)}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}.hero{height:100vh}}</style>"""

JS="""<div id=root></div><script src=/react.js></script><script src=/dom.js></script><script>
const h=React.createElement,{useState,useEffect}=React;
const tilt={onMouseMove:e=>{const c=e.currentTarget,r=c.getBoundingClientRect();c.style.transform=`rotateY(${((e.clientX-r.left)/r.width-.5)*5}deg) rotateX(${(.5-(e.clientY-r.top)/r.height)*5}deg)`},onMouseLeave:e=>e.currentTarget.style.transform=''};
function Item({x,types,reload}){const[open,set]=useState(false),[msg,say]=useState('');
 const save=async e=>{e.preventDefault();const r=await fetch('/review/'+x.id,{method:'POST',body:new FormData(e.target)});say(r.ok?'Saved ✓':'Could not save');reload()};
 return h('div',{className:'card'},h('span',{className:'tag'},x.type.replaceAll('_',' ')),' ',x.level&&h('span',{className:'tag '+x.level},x.level+' '+x.score),
  h('h3',null,x.value),h('div',null,'Complaint '+x.complaint+' · '+x.review),x.status&&h('div',null,'Website status: '+x.status),x.failure&&h('div',null,'⚠ '+x.failure),
  x.shot&&h('a',{href:'/shot/'+x.shot,target:'_blank'},'View screenshot'),h('div',null,h('button',{onClick:()=>set(!open)},open?'Close':'Review')),
  open&&h('form',{onSubmit:save},x.flags.map((f,n)=>h('label',{key:n},f.flag+' — '+f.reason,h('select',{name:'flag'+n,defaultValue:f.officer},['Pending','Confirmed','Rejected'].map(o=>h('option',{key:o},o))))),
   h('select',{name:'review',defaultValue:x.review},['Pending','Confirmed','Rejected','Needs examination','Benign'].map(o=>h('option',{key:o},o))),
   h('select',{name:'category',defaultValue:x.category},h('option',{value:''},'Choose category'),types.map(o=>h('option',{key:o},o))),
   h('input',{name:'evidence',placeholder:'Supporting evidence',defaultValue:x.evidence}),h('input',{name:'remarks',placeholder:'Remarks',defaultValue:x.remarks}),h('button',null,'Save'),' ',msg),
  open&&x.domain&&h('form',{onSubmit:async e=>{e.preventDefault();await fetch('/list',{method:'POST',body:new FormData(e.target)});reload()}},h('input',{type:'hidden',name:'domain',value:x.domain}),h('select',{name:'choice',required:true},[['','Mark website as'],['blacklist','Blacklist'],['whitelist','Genuine'],['monitoring','Monitor'],['actioned','Action taken'],['clear','Remove marking']].map(([v,t])=>h('option',{key:v,value:v},t))),h('button',null,'Set')),
  x.notice&&h('div',null,h('a',{className:'btn',href:'/notice/'+x.id},'Word notice'),h('a',{className:'btn',href:'/pdf/'+x.id},'PDF notice')))}
function Hero(){const[step,setStep]=useState(0),[src,setSrc]=useState();
 useEffect(()=>{fetch('/hero.mp4').then(r=>r.ok&&r.blob()).then(b=>b&&setSrc(URL.createObjectURL(b)));
  const id=setInterval(()=>setStep(n=>(n+1)%3),5000);return()=>clearInterval(id)},[]);
 const c=[['Protect citizens from online fraud','Turn daily complaints into clear, linked evidence.'],['Find the scam behind the link','Extract phones, UPI IDs and websites, then flag look-alikes.'],['Officers stay in control','AI suggests. A person reviews and decides.']][step];
 return h('section',{className:'hero'},h('div',{className:'stick'},h('video',{src,autoPlay:true,loop:true,muted:true,playsInline:true}),h('div',{className:'shade'}),
  h('div',{className:'copy',key:step},h('span',{className:'tag'},'Built for cyber patrolling'),h('h1',null,c[0]),h('p',null,c[1]),h('a',{className:'btn',href:'#work'},'Upload complaints ↗'))))}
function App(){const[d,set]=useState({items:[],types:[]}),[file,pick]=useState(null),[live,setLive]=useState(false),[busy,setBusy]=useState(false),[msg,say]=useState(''),[q,find]=useState(''),[over,drag]=useState(false);
 const load=()=>fetch('/api/data').then(r=>r.json()).then(set);useEffect(()=>{load()},[]);
 const go=async()=>{setBusy(true);say('');const f=new FormData();f.append('file',file);if(live)f.append('live','on');
  try{const r=await fetch('/upload',{method:'POST',body:f});say(r.ok?'Done! Results are below.':await r.text());await load()}catch(e){say('Upload failed. Is the app running?')}setBusy(false)};
 const n=new Set(d.items.map(x=>x.complaint)).size;
 const count=l=>d.items.filter(x=>x.level===l).length;
 return h(React.Fragment,null,h('nav',null,h('b',null,'Kaaval',h('i',null,'AI')),h('a',{href:'#work'},'Dashboard'),h('a',{href:'/tools'},'Tools'),h('a',{href:'/export'},'CSV'),h('a',{href:'/xlsx'},'Excel'),h('a',{href:'/logout'},'Log out')),h(Hero),
 h('div',{className:'w',id:'work'},h('h2',null,'Security Operations'),
  h('div',{className:'grid'},[['Complaints',n],['Indicators',d.items.length],['To review',d.items.filter(x=>x.review==='Pending').length]].map(([a,b])=>h('div',{key:a,className:'card'},a,h('div',{className:'num'},b))),
   h('div',{className:'card'},['Critical','High','Medium','Low'].map(l=>h('div',{key:l},l+' · '+count(l),h('div',{className:'bar'},h('i',{style:{width:(100*count(l)/(d.items.length||1))+'%'}})))))),
 h('label',{className:'card drop'+(over?' over':''),onDragOver:e=>{e.preventDefault();drag(true)},onDragLeave:()=>drag(false),onDrop:e=>{e.preventDefault();drag(false);pick(e.dataTransfer.files[0])}},
   h('div',{className:'num'},'⬆'),
   file?file.name:'Drop your CSV or Excel file here, or click to choose',h('input',{type:'file',accept:'.csv,.xlsx',hidden:true,onChange:e=>pick(e.target.files[0])})),
  h('label',null,h('input',{type:'checkbox',checked:live,onChange:e=>setLive(e.target.checked)}),' Visit websites (needs internet) '),h('button',{disabled:!file||busy,onClick:go},busy?'Analysing… please wait':'Analyse'),h('div',{role:'status'},msg),
  h('input',{placeholder:'Search complaint, link, phone or UPI',onChange:e=>find(e.target.value.toLowerCase())}),
  d.items.length===0&&h('div',{className:'card'},'No results yet. Upload a file to begin.'),
  h('div',{className:'grid'},d.items.filter(x=>(x.complaint+x.value).toLowerCase().includes(q)).map(x=>h(Item,{key:x.id,x,types:d.types,reload:load})))))}
ReactDOM.createRoot(document.getElementById('root')).render(h(App));</script>"""

def data():
    out=[]
    for r in db.execute("select * from ind order by id desc").fetchall():
        f=json.loads(r[4])
        out.append(dict(id=r[0],complaint=r[1],type=r[2],value=r[3],review=r[5],category=r[6],remarks=r[7],evidence=f.get("evidence",""),
            level=f.get("level"),score=f.get("score"),status=f.get("status"),domain=f.get("domain"),failure=f.get("failure_reason"),shot=f.get("shot"),flags=f.get("flag_details",[]),notice=can_notice(r)))
    return {"items":out,"types":TYPES}

def login_page(msg=""):
    return (STYLE+f"""<div class="card box"><h1>KaavalAI</h1><p>Cyber Patrol &middot; TAMX Wize Technologies</p><form method=post action=/login>
<input name=user placeholder=Username required autofocus><input name=password type=password placeholder=Password required><button>Sign in</button></form><p>{msg}</p></div>""").encode()
ui.login_page=login_page

async def app(scope,receive,send):
    path=scope.get("path")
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