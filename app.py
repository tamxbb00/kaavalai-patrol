import csv,io,re,json,sqlite3,hashlib,socket,ssl,ipaddress,difflib,html,datetime as dt
from pathlib import Path
from urllib.parse import urlparse
import pandas as pd, requests
from docx import Document
from fastapi import FastAPI,UploadFile,Form
from fastapi.responses import HTMLResponse,RedirectResponse,FileResponse,Response

D=Path("data");D.mkdir(exist_ok=True)
db=sqlite3.connect(D/"patrol.db",check_same_thread=False)
db.execute("create table if not exists ind(id integer primary key,complaint,type,value,info text default '{}',review default 'Pending',category default '',remarks default '',unique(complaint,type,value))")
from classify import classify,TYPES
from extract import fields,find
from intel import status,failure,assess,notice_lines
app=FastAPI();e=lambda x:html.escape(str(x))

def cfg(name,default):
    p=Path(name)
    if not p.exists():p.write_text(default)
    return p.read_text()
RULES=lambda:json.loads(cfg("rules.json",json.dumps({
 "upi":[r"\bupi\b|@ok\w+|@ybl",15],"crypto":[r"bitcoin|usdt|crypto",25],"gift card":[r"gift ?card",25],
 "bank transfer":[r"account number|ifsc|imps|neft",15],"urgency":[r"urgent|within \d+ (hours|minutes)|limited time",10],
 "unrealistic returns":[r"guaranteed (return|profit)|double your",25],"asks OTP/password":[r"\botp\b|password|cvv",20],
 "blacklisted":["$^",40],"look-alike":["$^",25],"new domain (<90 days)":["$^",20]},indent=1)))

def host(v):
    return (urlparse(v if "://" in v else "http://"+v).hostname or "").removeprefix("www.")
def public(h):
    try:return all(ipaddress.ip_address(a[4][0]).is_global for a in socket.getaddrinfo(h,None))
    except Exception:return False
def listed(f):
    return {l.split(",")[0].strip().lower():l.strip() for l in cfg(f,"").splitlines() if l.strip()}

def analyse(url,dom):
    i={"time":dt.datetime.now().isoformat(timespec="seconds")}
    if not public(dom):return i|{"error":"DNS failure or non-public address","failure_reason":"DNS resolution failure"}
    i["ip"]=socket.gethostbyname(dom)
    try:
        r=requests.get("https://rdap.org/domain/"+dom,timeout=10).json()
        i["dates"]={x["eventAction"]:x["eventDate"] for x in r.get("events",[])}
        i["registrar"]=[v[3] for x in r.get("entities",[]) if "registrar" in x.get("roles",[]) for v in x["vcardArray"][1] if v[0]=="fn"]
    except Exception:i["rdap"]="unavailable"
    try:
        with ssl.create_default_context().wrap_socket(socket.create_connection((dom,443),8),server_hostname=dom) as s:
            c=s.getpeercert();i["ssl"]={"issuer":str(c["issuer"]),"expires":c["notAfter"]}
    except Exception as x:i["ssl"]="failed: "+type(x).__name__
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b=p.chromium.launch();pg=b.new_page(accept_downloads=False)
            pg.route("**/*",lambda rt:rt.continue_() if public(host(rt.request.url)) else rt.abort())
            seen=[];pg.on("request",lambda q:seen.append(host(q.url)))
            res=pg.goto(url if "://" in url else "http://"+url,timeout=25000)
            chain=[];q=res.request if res else None
            while q:chain.insert(0,q.url);q=q.redirected_from
            i|={"redirect_chain":chain,"contacted_hosts":sorted(set(seen))[:40],"links":pg.eval_on_selector_all("a[href]","a=>a.map(x=>x.href).slice(0,100)")}
            shot=pg.screenshot(full_page=True);h=hashlib.sha256(shot).hexdigest()
            (D/(h+".png")).write_bytes(shot)
            i|={"final_url":pg.url,"http":res.status if res else None,"title":pg.title(),"shot":h,
                "forms":pg.locator("form").count(),"password_field":pg.locator("input[type=password]").count()>0,
                "text":pg.inner_text("body")[:3000]}
            b.close()
    except Exception as x:i["error"]=str(x).split("\n")[0][:200]
    i["failure_reason"]=failure(i)
    i["pages"]=[n for n,p in (("login","log ?in|sign ?in"),("payment","pay now|checkout|upi"),("contact","contact us|helpline|customer care"),("registration","register|sign ?up")) if re.search(p,i.get("text",""),re.I)]
    return i

@app.post("/upload")
def upload(file:UploadFile,live:str=Form("")):
    raw=io.BytesIO(file.file.read())
    df=(pd.read_excel if file.filename.lower().endswith("xlsx") else pd.read_csv)(raw,dtype=str).fillna("")
    for n,row in df.iterrows():
        cid=next((row[c] for c in df.columns if "complaint" in c.lower() and "id" in c.lower()),f"{file.filename}:{n+2}")
        cols=fields(row);text=" ".join(cols.values())
        try: ai=classify(text)
        except Exception as x: ai={"reason":"AI unavailable: "+type(x).__name__}
        cat=ai.get("type") if ai.get("type") in TYPES else "Undetermined"
        found,ai_status=find(cols)
        for (t,v),meta in found.items():
            info={}
            if t in("url","domain"):
                d=host(v)
                past={host(x) for x,c in db.execute("select value,complaint from ind where type in('url','domain')") if c!=cid}
                info={"domain":d}|status(d,past)
                if live and info["status"]!="Whitelisted or Benign":info|=analyse(v,d)
                info|=assess(text,info)
            else:
                info={"seen_in":[c for c, in db.execute("select complaint from ind where value=? and complaint!=?",(v,cid))]}
            db.execute("insert or ignore into ind(complaint,type,value,info,category) values(?,?,?,?,?)",(cid,t,v,json.dumps(info|meta|{"ai_extraction":ai_status,"ai_reason":ai.get("reason","")}),cat))
    db.commit();return RedirectResponse("/",303)

@app.get("/",response_class=HTMLResponse)
def home():
    rows=""
    for i,c,t,v,info,rv,cat,rm in db.execute("select * from ind order by id desc"):
        f=json.loads(info);shot=f"<br><a href='/shot/{f['shot']}'>screenshot</a>" if "shot" in f else ""
        det=e(json.dumps({k:x for k,x in f.items() if k!="text"},indent=1))
        act=f"""<form method=post action=/review/{i}><select name=review><option>{e(rv)}<option>Confirmed<option>Rejected<option>Needs examination<option>Benign</select>
<input name=category placeholder=Category value="{e(cat)}"><input name=remarks placeholder=Remarks value="{e(rm)}"><button>Save</button></form>"""
        if rv=="Confirmed" and t in("url","domain"):act+=f"<a href=/notice/{i}>Draft notice</a>"
        rows+=f"<tr><td>{e(c)}<td>{e(t)}<td>{e(v)}{shot}<td>{f.get('score','')} {f.get('level','')}<details><summary>details</summary><pre>{det}</pre></details><td>{act}"
    return f"""<meta charset=utf-8><style>body{{font-family:sans-serif;margin:20px}}td{{border:1px solid #ccc;padding:6px;vertical-align:top;word-break:break-all}}</style>
<h2>KaavalAI Cyber Patrol</h2><form method=post action=/upload enctype=multipart/form-data><input type=file name=file required>
<label><input type=checkbox name=live> Visit websites (internet)</label> <button>Analyse</button></form><p><a href=/export>Export CSV</a><table>
<tr><td>Complaint<td>Type<td>Value<td>Risk<td>Officer review{rows}</table>"""

@app.post("/review/{i}")
def review(i:int,review:str=Form(),category:str=Form(""),remarks:str=Form("")):
    db.execute("update ind set review=?,category=?,remarks=? where id=?",(review,category,remarks,i));db.commit()
    return RedirectResponse("/",303)
@app.get("/shot/{h}")
def shot(h:str):
    return FileResponse(D/(h+".png")) if re.fullmatch("[0-9a-f]{64}",h) else Response(status_code=404)
@app.get("/notice/{i}")
def notice(i:int):
    r=db.execute("select * from ind where id=? and review='Confirmed'",(i,)).fetchone()
    if not r:return Response("Officer confirmation required",403)
    f=json.loads(r[4]);d=Document();d.add_heading("DRAFT - Notice under Section 79(3)(b), IT Act, 2000",1)
    for line in notice_lines(r,f):d.add_paragraph(line)
    p=D/f"notice_{i}.docx";d.save(p);return FileResponse(p,filename=p.name)
@app.get("/export")
def export():
    s=io.StringIO();w=csv.writer(s)
    cols="domain final_url status blacklist dates ip network failure_reason pages payments flags flag_count criteria_applicable red_flag_percent score level payment_risk shot time".split()
    w.writerow(["complaint","type","value","website_type","verification","remarks",*cols])
    for r in db.execute("select * from ind"):
        f=json.loads(r[4])
        row=[r[1],r[2],r[3],r[6],r[5],r[7],*[json.dumps(x) if isinstance(x:=f.get(k,""),(dict,list)) else x for k in cols]]
        w.writerow(["'"+x if str(x).startswith(("=","+","-","@")) else x for x in row])
    return Response(s.getvalue(),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=patrol.csv"})