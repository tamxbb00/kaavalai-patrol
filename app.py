import csv,io,re,json,sqlite3,hashlib,socket,ssl,ipaddress,difflib,html,datetime as dt
from pathlib import Path
from urllib.parse import urlparse
import pandas as pd, requests, tempfile, truststore
from docx import Document
from fastapi import FastAPI,UploadFile,Form,Request
from fastapi.responses import HTMLResponse,RedirectResponse,FileResponse,Response

D=Path("data").resolve();D.mkdir(exist_ok=True)
db=sqlite3.connect(D/"patrol.db",check_same_thread=False)
db.execute("create table if not exists ind(id integer primary key,complaint,type,value,info text default '{}',review default 'Pending',category default '',remarks default '',unique(complaint,type,value))")
from classify import classify,TYPES
from extract import fields,find
from intel import status,failure,assess,notice_lines,can_notice,record,set_list,load_lists,LISTS
import ingest,evidence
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

def target(t,v):
    """The public page to open for an indicator, else ''."""
    if t=="instagram_handle":return "https://instagram.com/"+v.lstrip("@")
    if t in("telegram_username","telegram_channel"):return "https://t.me/"+v.lstrip("@")
    if t in("instagram_profile","facebook_profile","facebook_page","facebook_group","telegram_group",
            "whatsapp_group","whatsapp_link","social_url","payment_link") and v.startswith("http"):return v
    return ""

CLAIMS=(r"guaranteed (return|profit|income)|double your|\d+% (daily|return)|daily \d+%|rbi approved|government of india|"
        r"income tax refund|kyc (update|expired)|lottery|you (have )?won|work from home.{0,30}earn|instant loan|limited time|last chance")

def expired(dom):
    try:
        for x in requests.get("https://rdap.org/domain/"+dom,timeout=10).json().get("events",[]):
            if x["eventAction"]=="expiration":return dt.date.fromisoformat(x["eventDate"][:10])<dt.date.today()
    except Exception:pass
    return False

def analyse(url,dom,website=True):
    """website=False: a social, chat or payment link, so no domain lookups."""
    link=url if "://" in url else "http://"+url
    i={"time":dt.datetime.now().isoformat(timespec="seconds"),"url_visited":link}
    if not public(dom):
        return i|{"error":"DNS failure or non-public address","failure_reason":"Domain expired" if website and expired(dom) else "DNS resolution failure"}
    if website:i["ip"]=socket.gethostbyname(dom)
    if website:
     try:
        r=requests.get("https://rdap.org/domain/"+dom,timeout=10).json()
        i["dates"]={x["eventAction"]:x["eventDate"] for x in r.get("events",[])}
        i["registrar"]=[v[3] for x in r.get("entities",[]) if "registrar" in x.get("roles",[]) for v in x["vcardArray"][1] if v[0]=="fn"]
     except Exception:i["rdap"]="unavailable"
    if website:
     try:
        with truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_socket(socket.create_connection((dom,443),8),server_hostname=dom) as s:
            c=s.getpeercert();i["ssl"]={"issuer":str(c["issuer"]),"valid_from":c["notBefore"],"expires":c["notAfter"],
                "sha256":hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()}
     except Exception as x:i["ssl"]="failed: "+type(x).__name__
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b=p.chromium.launch();pg=b.new_page(accept_downloads=False)
            pg.route("**/*",lambda rt:rt.continue_() if public(host(rt.request.url)) else rt.abort())
            seen=[];pg.on("request",lambda q:seen.append(host(q.url)))
            res=pg.goto(link,timeout=25000)
            chain=[];q=res.request if res else None
            while q:chain.insert(0,q.url);q=q.redirected_from
            i|={"redirect_chain":chain,"contacted_hosts":sorted(set(seen))[:40],"links":pg.eval_on_selector_all("a[href]","a=>a.map(x=>x.href).slice(0,100)")}
            h=evidence.save(D,pg.screenshot(full_page=True),".png")
            i["html"]=evidence.save(D,pg.content().encode("utf-8"),".html")
            i["meta"]=pg.eval_on_selector_all("meta[name],meta[property]","a=>a.map(x=>(x.getAttribute('name')||x.getAttribute('property'))+'='+x.content).slice(0,20)")
            i|={"final_url":pg.url,"http":res.status if res else None,"title":pg.title(),"shot":h,
                "forms":pg.locator("form").count(),"password_field":pg.locator("input[type=password]").count()>0,
                "text":pg.inner_text("body")[:20000],
                "card_field":pg.locator("input[autocomplete^=cc-], input[name*=card i], input[name*=cvv i]").count()>0,
                "new_password":pg.locator("input[type=password]").count()>1}
            i["form_fields"]=pg.eval_on_selector_all("input:not([type=hidden]),select,textarea","a=>a.map(x=>x.type+':'+(x.name||x.placeholder||'')).slice(0,40)")
            b.close()
    except Exception as x:i["error"]=str(x).split("\n")[0][:200]
    i["failure_reason"]=failure(i)
    final=i.get("final_url","")
    wall=r"/(accounts/)?(login|checkpoint)\b"
    if re.search(wall,urlparse(final).path) and not re.search(wall,urlparse(link).path):i["failure_reason"]="Login required"
    if final:i["protocol"]=urlparse(final).scheme.upper()
    i["suspicious_claims"]=[l.strip()[:200] for l in i.get("text","").splitlines() if re.search(CLAIMS,l,re.I)][:10]
    i["contacts"]=list(dict.fromkeys(re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|(?<!\w)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\w)",i.get("text",""))))[:10]
    i["pages"]=[n for n,p in (("login",r"\b(log ?in|sign ?in)\b"),("payment",r"\b(pay now|proceed to pay|checkout|upi|scan[^.\n]{0,20}\bqr)\b"),("contact",r"\b(contact us|helpline|customer care)\b"),("registration",r"\b(register|sign ?up|create (an )?account)\b"))
        if re.search(p,i.get("text",""),re.I) or (n=="login" and i.get("password_field")) or (n=="payment" and i.get("card_field"))
        or (n=="registration" and i.get("new_password")) or (n=="contact" and i["contacts"])]
    t=i.get("text","")
    i["https"]=i.get("final_url","").startswith("https://")
    i["claims"]=sorted({m.group().lower() for m in re.finditer(r"guaranteed \w+|double your \w+|rbi approved|government approved|100% \w+|limited time",t,re.I)})
    if website:
        import gaps;gaps.enrich(i,dom)
    return i

@app.post("/upload")
def upload(file:UploadFile,live:str=Form("")):
    suffix=Path(file.filename or "").suffix.lower()
    with tempfile.TemporaryDirectory() as folder:
        p=Path(folder)/("upload"+suffix);p.write_bytes(file.file.read())
        try:headers,records=ingest.read_rows(p)   # skips title rows above the header
        except Exception as x:return Response(f"Could not read the file: {x}",400)
    ref=ingest.pick_columns(headers)[0];seen={}
    def visit(url,dom,website):   # open each page only once per upload
        if url not in seen:seen[url]=analyse(url,dom,website)
        return dict(seen[url])
    for n,row in enumerate(records,1):
        cid=str(row.get(ref) or "").strip() or f"{file.filename}:row-{n}"
        cols=fields(row);text=" ".join(cols.values())
        try: ai=classify(text)
        except Exception as x: ai={"reason":"AI unavailable: "+type(x).__name__}
        cat=ai.get("type") if ai.get("type") in TYPES else "Undetermined"
        found,ai_status=find(cols)
        for (t,v),meta in found.items():
            info={};shotinfo={}
            if t in("url","domain"):
                d=host(v)
                past={host(x) for x,c in db.execute("select value,complaint from ind where type in('url','domain')") if c!=cid}
                info={"domain":d}|status(d,past)
                if live and info["status"]!="Whitelisted or Benign":shotinfo=visit(v,d,True);info|=shotinfo
                info|=assess(text,info)
            else:
                info={"seen_in":[c for c, in db.execute("select complaint from ind where value=? and complaint!=?",(v,cid))]}
                page=target(t,v)
                if t=="instagram_handle" and ("instagram_profile","https://instagram.com/"+v.lstrip("@")) in found:page=""
                if live and page:shotinfo=visit(page,host(page),False);info|=shotinfo
            info|={"complaint_text":text,"ai_type":cat}
            added=db.execute("insert or ignore into ind(complaint,type,value,info,category) values(?,?,?,?,?)",(cid,t,v,json.dumps(info|meta|{"ai_extraction":ai_status,"ai_reason":ai.get("reason","")}),cat)).rowcount
            if not added and shotinfo:   # seen before: add the new capture, keep officer's work
                old=json.loads(db.execute("select info from ind where complaint=? and type=? and value=?",(cid,t,v)).fetchone()[0])
                old.pop("error",None)
                db.execute("update ind set info=? where complaint=? and type=? and value=?",(json.dumps(old|shotinfo),cid,t,v))
    refresh();return RedirectResponse("/",303)

def refresh():
    """Recheck every website against the lists and all other complaints."""
    sites=[(i,c,json.loads(info)) for i,c,info in db.execute("select id,complaint,info from ind where type in('url','domain') order by id")]
    lists=load_lists();known={f["domain"] for _,_,f in sites}
    for i,c,f in sites:
        past={g["domain"] for j,o,g in sites if j<i and o!=c}
        f|=status(f["domain"],past,known,lists)
        db.execute("update ind set info=? where id=?",(json.dumps(f),i))
    rows=[(i,c,v,json.loads(x)) for i,c,v,x in db.execute("select id,complaint,value,info from ind")]
    bad={g["domain"] for *_,g in rows if g.get("status") in("Blacklisted","Previously Actioned","Previously Reported")}
    for i,c,v,f in rows:
        f["repeated_in"]=sorted({o for _,o,w,_ in rows if w==v and o!=c})
        if f.get("domain"):
            domains={g["domain"] for *_,g in rows if g.get("domain")}
            f["related"]=sorted(({host(u) for u in f.get("links",[])+f.get("redirect_chain",[])}&domains)-{f["domain"]})
        if f.get("ip"):f["shares_ip_with"]=sorted({g["domain"] for *_,g in rows if g.get("ip")==f["ip"] and g.get("domain") in bad-{f.get("domain")}})
        db.execute("update ind set info=? where id=?",(json.dumps(f),i))
    pays={}
    for _,c,t,v in db.execute("select id,complaint,type,value from ind where type in('upi_id','bank_account','payment_link','crypto_wallet')"):
        pays.setdefault(v,set()).add(c)
    for i,c,f in [(i,c,json.loads(x)) for i,c,x in db.execute("select id,complaint,info from ind where type in('url','domain')")]:
        f["repeated_payment"]=sorted(v for v,cs in pays.items() if c in cs and len(cs)>1)
        f|=assess(f.get("complaint_text",""),f)
        db.execute("update ind set info=? where id=?",(json.dumps(f),i))
    db.commit()

CHOICES=dict(zip(LISTS+("clear",),("Blacklist","Genuine (whitelist)","Monitor","Action taken","Remove my marking")))
def list_form(domain=""):
    field=f"<input type=hidden name=domain value='{e(domain)}'>" if domain else "<input name=domain placeholder='example.co.in' required>"
    return (f"<form method=post action=/list>{field}<select name=choice required><option value=''>Mark website as</option>"
            +"".join(f"<option value={k}>{v}</option>" for k,v in CHOICES.items())
            +"</select><input name=reason placeholder=Reason><button>Set</button></form>")

@app.post("/list")
def mark(domain:str=Form(...),choice:str=Form(...),reason:str=Form("")):
    d=host(domain.strip().lower())
    if choice not in CHOICES or not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}",d):return Response("Bad request",400)
    set_list(d,choice,reason.strip());refresh()
    return RedirectResponse("/",303)

@app.get("/",response_class=HTMLResponse)
def home():
    rows=""
    for i,c,t,v,info,rv,cat,rm in db.execute("select * from ind order by id desc"):
        f=json.loads(info);shot=f"<br><a href='/shot/{f['shot']}'>screenshot</a>" if "shot" in f else ""
        det=e(json.dumps({k:x for k,x in f.items() if k not in("text","complaint_text","flag_details")},indent=1))
        opt=lambda items,now:"".join(f"<option{' selected' if x==now else ''}>{e(x)}</option>" for x in items)
        flags="".join(f"<div>{e(h['flag'])}: <small>{e(h['reason'])}</small> <select name=flag{n}>{opt(('Pending','Confirmed','Rejected'),h['officer'])}</select></div>"
            for n,h in enumerate(f.get("flag_details",[])))
        act=f"""<form method=post action=/review/{i}>{flags}<select name=review>{opt(('Pending','Confirmed','Rejected','Needs examination','Benign'),rv)}</select>
<select name=category><option value="">Category</option>{opt(TYPES,cat)}</select>
<input name=evidence placeholder="Supporting evidence" value="{e(f.get('evidence',''))}"><input name=remarks placeholder=Remarks value="{e(rm)}"><button>Save</button></form>"""
        if can_notice((i,c,t,v,info,rv,cat,rm)):act+=f"<a href=/notice/{i}>DOCX notice</a> <a href=/pdf/{i}>PDF notice</a>"
        intel="".join(f"<div><small>{e(k)}: {e(x)}</small></div>" for k,x in (("Page check failed",f.get("failure_reason")),
            ("Page elements",", ".join(f.get("pages",[]))),("Contacts on page",", ".join(f.get("contacts",[]))),("Suspicious claims","; ".join(f.get("suspicious_claims",[]))),
            ("Also in complaints",", ".join(f.get("repeated_in",[]))),("Same IP as reported",", ".join(f.get("shares_ip_with",[])))) if x)
        if f.get("domain"):
            intel+=(f"<br><b>{e(f.get('status',''))}</b>"+"".join(f"<div><small>Similar to {e(x)}</small></div>" for x in f.get("variants",[]))
                   +list_form(f["domain"]))
        rows+=f"<tr><td>{e(c)}<td>{e(t)}<td>{e(v)}{shot}{intel}<td>{f.get('score','')} {f.get('level','')}<details><summary>details</summary><pre>{det}</pre></details><td>{act}"
    return f"""<meta charset=utf-8><style>body{{font-family:sans-serif;margin:20px}}td{{border:1px solid #ccc;padding:6px;vertical-align:top;word-break:break-all}}</style>
<h2>KaavalAI Cyber Patrol</h2><form method=post action=/upload enctype=multipart/form-data><input type=file name=file required>
<label><input type=checkbox name=live checked> Visit websites (internet)</label> <button>Analyse</button></form><p><a href=/export>Export CSV</a>
<h3>Add a genuine or known website</h3>{list_form()}<table>
<tr><td>Complaint<td>Type<td>Value<td>Risk<td>Officer review{rows}</table>"""

@app.post("/review/{i}")
async def review(i:int,q:Request):
    form=await q.form()
    row=db.execute("select info,category from ind where id=?",(i,)).fetchone()
    verdict=form.get("review","")
    if not row or verdict not in("Pending","Confirmed","Rejected","Needs examination","Benign"):return Response("Bad request",400)
    f=json.loads(row[0]);f["evidence"]=form.get("evidence","").strip()
    for n,h in enumerate(f.get("flag_details",[])):
        if form.get(f"flag{n}") in("Pending","Confirmed","Rejected"):h["officer"]=form[f"flag{n}"]
    cat=form.get("category","")
    db.execute("update ind set review=?,category=?,remarks=?,info=? where id=?",
        (verdict,cat if cat in TYPES else "",form.get("remarks",""),json.dumps(f),i))
    db.commit();refresh();return RedirectResponse("/",303)
TYPES_OK={".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".pdf":"application/pdf",".txt":"text/plain",".html":"text/plain"}
def stored(h,suffix):
    """Decrypt, check the hash, and never let captured HTML run in the browser."""
    path=D/(h+suffix)
    if not re.fullmatch("[0-9a-f]{64}",h) or suffix not in TYPES_OK or not path.exists():return Response(status_code=404)
    data=evidence.load(path)
    if data is None:return Response("Integrity check FAILED: this evidence file was changed",409)
    headers={"X-Content-Type-Options":"nosniff"}
    if suffix in(".html",".txt",".pdf"):headers["Content-Disposition"]=f"attachment; filename={h[:12]}{suffix}.txt" if suffix==".html" else f"attachment; filename={h[:12]}{suffix}"
    return Response(data,media_type=TYPES_OK[suffix],headers=headers)
@app.get("/shot/{h}")
def shot(h:str):
    return stored(h,".png")
@app.get("/file/{name}")
def evidence_file(name:str):
    h,_,ext=name.partition(".")
    return stored(h,"."+ext)
@app.post("/attach/{i}")
def attach(i:int,file:UploadFile):
    row=db.execute("select info from ind where id=?",(i,)).fetchone()
    suffix=Path(file.filename or "").suffix.lower();data=file.file.read(10*1024*1024+1)
    if not row or suffix not in TYPES_OK or suffix==".html" or not data or len(data)>10*1024*1024:
        return Response("Attach a PNG, JPG, PDF or TXT file up to 10 MB",400)
    f=json.loads(row[0]);h=evidence.save(D,data,suffix)
    f.setdefault("attachments",[]).append({"name":Path(file.filename).name[:80],"sha":h,"suffix":suffix,"time":dt.datetime.now().isoformat(timespec="seconds")})
    db.execute("update ind set info=? where id=?",(json.dumps(f),i));db.commit()
    return RedirectResponse("/",303)
@app.get("/notice/{i}")
def notice(i:int):
    r=db.execute("select * from ind where id=?",(i,)).fetchone()
    if not r or not can_notice(r):return Response("Officer must confirm and choose a fraud category",403)
    f=json.loads(r[4]);d=Document();d.add_heading("DRAFT - Notice under Section 79(3)(b), IT Act, 2000",1)
    for line in notice_lines(r,f):d.add_paragraph(line)
    p=D/f"notice_{i}.docx";d.save(p);return FileResponse(p,filename=p.name)
def records():
    return [record(r,json.loads(r[4])) for r in db.execute("select * from ind where type in('url','domain')")]
def safe(x):   # stop spreadsheet formula injection
    return "'"+x if isinstance(x,str) and x.startswith(("=","+","-","@")) else x
@app.get("/export")
def export():
    s=io.StringIO();rows=records()
    w=csv.writer(s);w.writerow(rows[0].keys() if rows else ["No websites yet"])
    for r in rows:w.writerow([safe(x) for x in r.values()])
    return Response("\ufeff"+s.getvalue(),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=patrol.csv"})