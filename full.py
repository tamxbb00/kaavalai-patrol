import json,re,io,base64,secrets,hashlib,threading,time,datetime as dt
import requests,pandas as pd,dns.resolver
from reportlab.platypus import SimpleDocTemplate,Paragraph
from reportlab.lib.styles import getSampleStyleSheet
from fastapi import Request
from fastapi.responses import HTMLResponse,Response,RedirectResponse
import monitor,evidence,intel,websitetype
from pathlib import Path
from app import app,db,analyse,refresh,e,D,records,safe
from intel import assess,notice_lines,can_notice

db.execute("create table if not exists alert(t,domain,change)")
db.execute("create table if not exists audit(t,action,prev,hash)")
LOCK=threading.Lock()
PW=D/"password.txt"
if not PW.exists():PW.write_text(secrets.token_urlsafe(9))

def log(action):
    with LOCK:
        r=db.execute("select hash from audit order by rowid desc limit 1").fetchone()
        t,prev=dt.datetime.now().isoformat(),r[0] if r else ""
        db.execute("insert into audit values(?,?,?,?)",(t,action,prev,hashlib.sha256(f"{t}|{action}|{prev}".encode()).hexdigest()));db.commit()

@app.middleware("http")
async def guard(q:Request,nxt):
    good="Basic "+base64.b64encode(f"officer:{PW.read_text().strip()}".encode()).decode()
    if not secrets.compare_digest(q.headers.get("authorization","").encode(),good.encode()):
        return Response(status_code=401,headers={"WWW-Authenticate":"Basic"})
    o=q.headers.get("origin")
    if q.method=="POST" and o and o.split("//")[-1]!=q.headers.get("host"):return Response(status_code=403)
    r=await nxt(q)
    if q.method=="POST" or q.url.path.startswith(("/notice","/pdf","/export","/xlsx")):log(f"{q.method} {q.url.path} {r.status_code}")
    return r

def network(dom,ip):
    n={}
    for k in("NS","MX","A"):
        try:n[k]=sorted(str(a) for a in dns.resolver.resolve(dom,k,lifetime=8))
        except Exception:n[k]=[]
    try:
        r=requests.get("https://rdap.org/ip/"+ip,timeout=10).json()
        n["hosting"]={"name":r.get("name"),"country":r.get("country"),"range":r.get("handle")}
    except Exception:n["hosting"]="unavailable"
    return n

PAY={"UPI":r"\bupi\b|@ybl|@ok\w+|@paytm","Card":r"credit card|debit card|cvv","Bank transfer":r"ifsc|imps|neft|rtgs",
 "Net banking":r"net ?banking","Wallet":r"wallet|paytm|phonepe","Crypto":r"bitcoin|usdt|\bbtc\b","Gift card":r"gift ?card","Payment gateway":r"razorpay|payu|cashfree|stripe|paypal"}
WEIGHT={"UPI":10,"Crypto":40,"Gift card":40,"Bank transfer":20}
def payments(text):
    modes=[k for k,p in PAY.items() if re.search(p,text,re.I)]
    ids=sorted(set(re.findall(r"\b[\w.-]{2,}@[a-z]{2,}\b(?!\.\w)",text,re.I)))
    n=sum(WEIGHT.get(m,0) for m in modes)+(20 if len(ids)>1 else 0)
    return {"modes":modes,"upi_ids":ids,"multiple_ids":len(ids)>1,"payment_risk":min(n,100),"verification":"Pending"}

def deep(dom):
    rows=db.execute("select id,value,info from ind where type in('url','domain')").fetchall()
    rows=[r for r in rows if json.loads(r[2]).get("domain")==dom]
    if not rows:return
    old=json.loads(rows[0][2])
    new=analyse(rows[0][1],dom)
    if "text" in new:
        new["payments"]=payments(new["text"]);new["text_hash"]=hashlib.sha256(new["text"].encode()).hexdigest()
        try:
            from classify import classify
            new["ai_page"]=classify(new["text"][:1500])
        except Exception:new["ai_page"]="unavailable"
    with LOCK:
        for i,_,_ in rows:
            info=db.execute("select info from ind where id=?",(i,)).fetchone()[0]   # keep officer edits made meanwhile
            base={k:v for k,v in json.loads(info).items() if k!="error"}
            merged=base|new|{"checked":True};merged|=assess(base.get("complaint_text",""),merged) if "shot" in new else {}
            db.execute("update ind set info=? where id=?",(json.dumps(merged),i))
        refresh()
        monitor.check(db,json.loads(db.execute("select info from ind where id=?",(rows[0][0],)).fetchone()[0]));db.commit()

def watch():
    while True:
        time.sleep(6*3600)
        for d in {json.loads(x).get("domain") for x, in db.execute("select info from ind").fetchall() if json.loads(x).get("checked") or json.loads(x).get("url_visited")}:
            try:deep(d)
            except Exception as x:log(f"monitor failed {d}: {type(x).__name__}")
threading.Thread(target=watch,daemon=True).start()

def table(head,rows):
    return "<table border=1 cellpadding=6><tr>"+"".join(f"<th>{h}" for h in head)+"".join("<tr>"+"".join(f"<td>{e(c)}" for c in r) for r in rows)+"</table>"

@app.get("/tools",response_class=HTMLResponse)
def tools():
    rows=db.execute("select id,complaint,type,value,info,review from ind").fetchall()
    doms={}
    for r in rows:
        f=json.loads(r[4])
        if f.get("domain"):doms[f["domain"]]=f
    links={}
    for r in rows:
        f=json.loads(r[4])
        keys=[f"{r[2]}: {r[3]}"]+([f"IP: {f['ip']}"] if f.get("ip") else [])+[f"NS: {n}" for n in f.get("network",{}).get("NS",[])]
        for k in keys:links.setdefault(k,set()).add((r[1],f.get("domain","")))
    shared=[(k,", ".join(sorted({c for c,_ in v}))) for k,v in links.items() if len({c for c,_ in v})>1 or len({d for _,d in v if d})>1]
    btn="".join(f"<form method=post action=/deep style=display:inline><input type=hidden name=domain value='{e(d)}'><button>Deep check {e(d)}</button></form> " for d in doms)
    pay=[(d,", ".join(p["modes"]),", ".join(p["upi_ids"]),p["payment_risk"]) for d,f in doms.items() if (p:=f.get("payments"))]
    pdfs="".join(f"<a href=/pdf/{r[0]}>PDF notice {e(r[3])}</a><br>" for r in db.execute("select * from ind") if can_notice(r))
    return f"""<meta charset=utf-8><h2>KaavalAI Tools</h2><p><a href=/>Back</a> | <a href=/xlsx>Export XLSX</a>
<p>{len(rows)} indicators, {len(doms)} domains, {sum(f.get('score',0)>=50 for f in doms.values())} high risk
<h3>Deep check (uses internet)</h3>{btn}<h3>Payment analysis</h3>{table(["Domain","Modes","UPI IDs","Risk %"],pay)}
<h3>Shared infrastructure and identifiers</h3>{table(["Link","Complaints"],shared)}
<h3>Infrastructure clusters</h3>{table(["Websites","Linked by"],[(", ".join(d),"; ".join(w)) for d,w in evidence.clusters(doms)])}
<h3>Change alerts</h3>{table(["Time","Domain","Change"],db.execute("select * from alert order by rowid desc").fetchall())}
<h3>Notices</h3>{pdfs}<h3>Audit log</h3>{table(["Time","Action"],db.execute("select t,action from audit order by rowid desc limit 30").fetchall())}"""

SETTINGS={"flags.json":"Red-flag rules and weights","risk_levels.json":"Risk level thresholds",
 "categories.txt":"Extra fraud categories, one per line (restart after saving)","blacklist.csv":"Blacklist: domain,level,source,date,reason,confidence"}
def valid(name,text):
    if name=="flags.json":
        for group,pattern,weight in json.loads(text).values():
            if not pattern.startswith("@"):re.compile(pattern)
            int(weight)
    if name=="risk_levels.json":
        t=json.loads(text);[int(t[k]) for k in("Critical","High","Medium")]

@app.get("/settings",response_class=HTMLResponse)
def settings(q:Request):
    if q.headers.get("x-role")!="admin":return HTMLResponse("<p>Admin only. Log out and sign in as <b>admin</b>.</p>",403)
    intel.rules();websitetype.level(0)
    return "<meta charset=utf-8><h2>Settings (admin)</h2>"+"".join(
        f"<h3>{title}</h3><form method=post action=/settings><input type=hidden name=name value={n}><textarea name=text rows=10 style=width:100%>"
        f"{e(Path(n).read_text(encoding='utf-8-sig') if Path(n).exists() else '')}</textarea><button>Save {n}</button></form>" for n,title in SETTINGS.items())

@app.post("/settings")
async def save_settings(q:Request):
    if q.headers.get("x-role")!="admin":return Response("Admin only",403)
    f=await q.form();name=f.get("name","");text=f.get("text","").replace("\r\n","\n")
    if name not in SETTINGS:return Response("Bad request",400)
    try:valid(name,text)
    except Exception as x:return Response(f"Not saved, the file has a mistake: {x}",400)
    Path(name).write_text(text,encoding="utf-8");log(f"settings changed {name}");refresh()
    return RedirectResponse("/settings",303)

@app.post("/deep")
async def run_deep(q:Request):
    from fastapi.concurrency import run_in_threadpool
    f=await q.form();await run_in_threadpool(deep,f["domain"]);return RedirectResponse("/tools",303)

@app.get("/xlsx")
def xlsx():
    b=io.BytesIO()
    pd.DataFrame([{k:safe(v) for k,v in r.items()} for r in records()]).to_excel(b,index=False)
    return Response(b.getvalue(),media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",headers={"Content-Disposition":"attachment; filename=patrol.xlsx"})

@app.get("/pdf/{i}")
def pdf(i:int):
    r=db.execute("select * from ind where id=?",(i,)).fetchone()
    if not r or not can_notice(r):return Response("Officer must confirm and choose a fraud category",403)
    f=json.loads(r[4]);s=getSampleStyleSheet();b=io.BytesIO()
    lines=notice_lines(r,f)
    SimpleDocTemplate(b).build([Paragraph("DRAFT - Notice under Section 79(3)(b), IT Act, 2000",s["Title"])]+[Paragraph(e(x),s["BodyText"]) for x in lines])
    return Response(b.getvalue(),media_type="application/pdf",headers={"Content-Disposition":f"attachment; filename=notice_{i}.pdf"})