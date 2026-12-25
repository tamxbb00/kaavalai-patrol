"""Intelligence status, variants, failure reasons, red flags, risk and notice text."""
import json,re,csv,difflib,datetime as dt
from pathlib import Path

def table(f):
    p=Path(f)
    if not p.exists():return {}
    return {r[0].strip().lower():[x.strip() for x in r[1:]] for r in csv.reader(p.open(encoding="utf-8-sig")) if r and r[0].strip()}

def variants(d,known):
    out=[];name,_,tld=d.partition(".")
    for k in known:
        n,_,t=k.partition(".")
        if k==d:continue
        if n==name and t!=tld:out.append(f"{k} (TLD variation)")
        elif difflib.SequenceMatcher(None,n,name).ratio()>=0.8:out.append(f"{k} (typo/look-alike)")
        elif len(n)>4 and n.replace("-","") in name.replace("-",""):out.append(f"{k} (name reused)")
    return out

def status(d,past):
    bl,wl,mon,act=(table(f) for f in("blacklist.csv","whitelist.csv","monitoring.csv","actioned.csv"))
    b=(bl.get(d,[])+[""]*5)[:5]
    level=(b[0] or "Confirmed Blacklisted") if d in bl else "Not Found" if bl else "Unknown"
    s=("Whitelisted or Benign" if d in wl else "Previously Actioned" if d in act else "Blacklisted" if level=="Confirmed Blacklisted"
       else "Under Monitoring" if d in mon else "Previously Reported" if d in past or level=="Reported" else "New")
    return {"status":s,"blacklist":{"level":level,"source":b[1],"date":b[2],"reason":b[3],"confidence":b[4]},
            "variants":variants(d,set(past)|set(bl))}

FAIL=[("DNS resolution failure","ERR_NAME|DNS failure"),("Timeout","Timeout|TIMED_OUT"),("SSL certificate error","ERR_CERT|ERR_SSL"),
 ("CAPTCHA/bot protection","captcha|verify you are human|just a moment"),("Account suspended","account (has been )?suspended"),
 ("Private profile","this account is private"),("Geo-blocked","not available in your (country|region)"),("Domain expired","domain (name )?(has )?expired"),
 ("Access denied","access denied|HTTP 403"),("Page unavailable","page not found|HTTP (404|410|5\\d\\d)|ERR_CONNECTION"),("Login required","log ?in to (continue|view)")]
def failure(i):
    s=f"{i.get('error','')} HTTP {i.get('http','')} {i.get('title','')} {i.get('text','')[:600]}"
    return next((n for n,p in FAIL if re.search(p,s,re.I)),"")

# name: [group, regex or "@signal", weight]
RULES={
 "Anonymous fund transfer":["payment","bitcoin|usdt|crypto|gift ?card|western union",20],
 "Personal account requested":["payment","personal (account|upi)|my (account|upi)|gpay (me|to)",20],
 "Multiple UPI IDs/accounts":["payment","@multi_upi",15],
 "UPI ID on a personal handle":["payment",r"\b[6-9]\d{9}@[a-z]+",15],
 "Crypto payment request":["payment","bitcoin|usdt|wallet address",20],
 "Gift card/voucher request":["payment","gift ?card|voucher code",25],
 "QR code payment":["payment","scan (the |this )?qr|qr code",10],
 "Redirects to another domain":["website","@redirect",10],
 "Recently registered domain":["domain","@new",20],
 "Look-alike domain":["domain","@variants",20],
 "Blacklist match":["correlation","@blacklist",30],
 "Previously reported/actioned":["correlation","@past",20],
 "Unrealistic offer or returns":["content",r"guaranteed (return|profit|income)|double your|\d+% (daily|return)|daily \d+%",25],
 "Urgent payment demand":["content",r"urgent|within \d+ (hours|minutes)|limited time|last chance",10],
 "Asks for sensitive information":["content",r"\botp\b|\bcvv\b|\bpin\b|password|aadhaar|pan card",20],
 "Login/credential form":["content","@password",15],
 "Government/bank identity claim":["content","rbi approved|government of india|income tax refund|kyc (update|expired)",20]}

def rules():
    p=Path("flags.json")
    if not p.exists():p.write_text(json.dumps(RULES,indent=1))
    return json.loads(p.read_text())

def assess(text,i):
    visited="shot" in i
    body=text+" "+i.get("text","")
    upi=set(re.findall(r"\b[\w.-]{2,}@[a-z]{2,}\b(?!\.\w)",body,re.I))
    reg=i.get("dates",{}).get("registration")
    final=re.sub(r"^https?://(www\.)?","",i.get("final_url","")).split("/")[0]
    sig={"@multi_upi":len(upi)>1,"@variants":bool(i.get("variants")),
     "@blacklist":i.get("blacklist",{}).get("level") in("Confirmed Blacklisted","Reported","Suspected"),
     "@past":i.get("status") in("Previously Reported","Previously Actioned")}
    if visited:sig|={"@redirect":bool(final) and final!=i.get("domain"),"@password":bool(i.get("password_field"))}
    if reg:sig["@new"]=(dt.date.today()-dt.date.fromisoformat(reg[:10])).days<90
    hit=[];total=possible=applicable=0
    for name,(group,p,w) in rules().items():
        if p.startswith("@"):
            if p not in sig:continue
            why=f"{group} check '{p[1:]}' matched" if sig[p] else ""
        else:
            m=re.search(p,body,re.I);why=f"text contains '{m.group()}'" if m else ""
        applicable+=1;possible+=w
        if why:hit.append({"flag":name,"group":group,"reason":why,"weight":w,"officer":"Pending"});total+=w
    score=min(100,total)
    pay=[h for h in hit if h["group"]=="payment"]
    return {"score":score,"level":"Critical" if score>=75 else "High" if score>=50 else "Medium" if score>=25 else "Low",
     "flags":[h["flag"] for h in hit],"flag_details":hit,"flag_count":len(hit),"criteria_applicable":applicable,
     "red_flag_percent":round(100*total/possible) if possible else 0,"payment_flags":len(pay),
     "payment_risk":min(100,sum(h["weight"] for h in pay))}

WHY={"Phishing website":"collects credentials or financial data by deception",
 "Fake investment/trading website":"solicits money on false promises of returns",
 "Impersonation website":"impersonates a genuine organisation or person"}
def notice_lines(r,f):
    return [f"Date: {dt.date.today()}","To: [Intermediary / Nodal Officer]",f"Complaint: {r[1]}",f"URL/Identifier: {r[3]}",
     f"Final URL: {f.get('final_url','not captured')}",f"Officer-approved category: {r[6]}",
     f"Justification: the reported resource appears to be one that {WHY.get(r[6],'is being used to commit cyber fraud')}.",
     *[f"Indicator: {h['flag']} ({h['reason']})" for h in f.get("flag_details",[])],
     f"Officer remarks: {r[7]}",f"Captured: {f.get('time','not captured')}",f"Screenshot SHA-256: {f.get('shot','not captured')}",
     "You are requested to remove or disable access to the above, as per applicable law.","[Legal review required] [Name, designation, signature]"]