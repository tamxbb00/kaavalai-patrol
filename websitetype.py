"""(k) Explainable website-type suggestion from all the evidence, and (j) configurable risk levels."""
import json,re,sqlite3,datetime as dt
from pathlib import Path

def level(score):
    p=Path("risk_levels.json")
    if not p.exists():p.write_text(json.dumps({"Critical":75,"High":50,"Medium":25}))
    t=json.loads(p.read_text(encoding="utf-8-sig"))
    return next((n for n in("Critical","High","Medium") if score>=t[n]),"Low")

WORDS={"Phishing website":r"\botp\b|kyc|verify your|account (blocked|suspended)|reward points",
 "Impersonation website":r"impersonat|posing as|pretend",
 "Fake government website":r"government|income tax|electricity bill|e-?challan|subsidy",
 "Fake banking/financial website":r"\bbank\b|\bsbi\b|hdfc|icici|credit card|net ?banking",
 "Fake investment/trading website":r"invest|trading|returns?\b|profit|stock|forex",
 "Fake loan website":r"\bloan\b|emi\b|processing fee","Fake job/recruitment website":r"\bjob\b|recruit|work from home|part.?time|salary|task",
 "Fake e-commerce/shopping website":r"order|delivery|add to cart|discount|product|refund",
 "Fake customer-care/support website":r"customer (care|support)|helpline|toll.?free",
 "Fake service-provider website":r"recharge|booking|courier|parcel|visa service",
 "Fake social-media/login website":r"instagram|facebook|whatsapp web|log ?in to continue",
 "Malware/malicious download website":r"\.apk\b|download (the )?app|install",
 "Gambling/betting-related website":r"betting|casino|gambl|satta|jackpot",
 "Illegal content website":r"pirated|torrent|illegal content",
 "Fraudulent payment website":r"pay now|upi|scan.{0,20}qr|payment link",
 "Cryptocurrency scam website":r"bitcoin|crypto|usdt|\bbtc\b|wallet address"}

def confirmed():
    """Officer-confirmed categories, by domain."""
    if not Path("data/patrol.db").exists():return {}
    try:
        c=sqlite3.connect("data/patrol.db")
        rows=c.execute("select info,category from ind where review='Confirmed' and category!=''").fetchall();c.close()
        return {d:cat for info,cat in rows if (d:=json.loads(info).get("domain"))}
    except sqlite3.Error:return {}

def classify_site(i,complaint):
    score={};why={}
    def add(t,n,reason):
        score[t]=score.get(t,0)+n;why.setdefault(t,[]).append(reason)
    dom=i.get("domain","");forms=" ".join(i.get("form_fields",[])).lower()
    for t,p in WORDS.items():
        for name,text,n in(("complaint",complaint,3),("page",i.get("title","")+" "+i.get("text",""),2),("domain",dom,3)):
            m=re.search(p,text,re.I)
            if m:add(t,n,f"{name} mentions '{m.group()}'")
    if i.get("password_field"):add("Phishing website",3,"page has a password field")
    if re.search(r"otp|cvv|pin|aadhaar|pan",forms):add("Phishing website",4,"form asks for sensitive details")
    if i.get("card_field"):add("Fraudulent payment website",2,"page has card fields")
    if i.get("ai_type") in WORDS:add(i["ai_type"],3,"local AI reading of the complaint")
    if "payment" in i.get("pages",[]):add("Fraudulent payment website",1,"page has a payment step")
    if "login" in i.get("pages",[]):add("Phishing website",1,"page has a login step")
    boost=[]
    reg_date=i.get("dates",{}).get("registration","")[:10]
    if reg_date and (dt.date.today()-dt.date.fromisoformat(reg_date)).days<90:boost.append("domain is under 90 days old")
    if i.get("blacklist",{}).get("level") in("Confirmed Blacklisted","Reported","Suspected"):boost.append("domain is on a blacklist")
    if score and boost:
        top=max(score,key=score.get)
        for reason in boost:add(top,2,reason)
    old=confirmed()
    for d in i.get("clone_of",[]):
        if d in old:add(old[d],5,f"page matches confirmed site {d}")
    for d in i.get("shares_ip_with",[]):
        if d in old:add(old[d],2,f"shares a server with confirmed site {d}")
    if dom in old:add(old[dom],6,"officer confirmed this domain earlier")
    extra=[]
    if i.get("status") in("Blacklisted","Previously Actioned","Previously Reported"):extra.append("intelligence status: "+i["status"])
    reg=i.get("dates",{}).get("registration")
    if reg:extra.append("registered "+reg[:10])
    if i.get("status")=="Whitelisted or Benign":best,conf,reasons="Benign/legitimate website",95,["marked genuine by an officer"]
    else:
        ranked=sorted(score.items(),key=lambda x:-x[1])
        if ranked and ranked[0][1]>=4:
            best,top=ranked[0];second=ranked[1][1] if len(ranked)>1 else 0
            conf=min(90,round(100*top/(top+second+3)));reasons=why[best]+extra
        elif i.get("score",0)>=50:best,conf,reasons="Scam/fraud landing page",40,["several red flags but no clear type"]+extra
        elif i.get("score",0)>0:best,conf,reasons="Suspicious website – category undetermined",20,["not enough evidence for a type"]+extra
        else:best,conf,reasons="Undetermined",0,["no evidence yet"]+extra
    return {"site_type":best,"type_confidence":conf,"type_reasons":reasons[:8]}