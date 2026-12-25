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
    old={h["flag"]:h["officer"] for h in i.get("flag_details",[])}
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
        if why:hit.append({"flag":name,"group":group,"reason":why,"weight":w,"officer":old.get(name,"Pending")});total+=w
    score=min(100,total)
    pay=[h for h in hit if h["group"]=="payment"]
    return {"score":score,"level":"Critical" if score>=75 else "High" if score>=50 else "Medium" if score>=25 else "Low",
     "flags":[h["flag"] for h in hit],"flag_details":hit,"flag_count":len(hit),"criteria_applicable":applicable,
     "red_flag_percent":round(100*total/possible) if possible else 0,"payment_flags":len(pay),
     "payment_risk":min(100,sum(h["weight"] for h in pay))}

NO_NOTICE=("","Benign/legitimate website","Undetermined")
NOTICE_TYPES=("url","domain","instagram_profile","instagram_handle","facebook_profile","facebook_page",
 "facebook_group","telegram_username","telegram_group","whatsapp_number","whatsapp_group","whatsapp_link","social_url","payment_link")

# Draft wording only: a legal officer must review it. First key found in the category wins.
TEMPLATES={
 "Phishing":"appears to collect credentials or financial data by deception",
 "social-media/login":"appears to imitate a login page to collect credentials",
 "government":"appears to pose as a Government service or authority",
 "banking":"appears to pose as a bank or financial institution",
 "Impersonation":"appears to impersonate a genuine organisation or person",
 "customer-care":"appears to pose as customer support in order to deceive users",
 "investment":"appears to solicit money on false promises of investment returns",
 "Cryptocurrency":"appears to solicit virtual-asset payments by deception",
 "loan":"appears to offer loans by deception and seek money or personal data",
 "job":"appears to offer employment by deception and seek money or personal data",
 "shopping":"appears to take payment for goods by deception",
 "Malware":"appears to distribute malicious software",
 "Gambling":"appears to promote gambling or betting that may not be permitted",
 "Illegal content":"appears to host unlawful content",
 "payment":"appears to collect fraudulent payments"}

def can_notice(r):
    return r[5]=="Confirmed" and r[2] in NOTICE_TYPES and r[6] not in NO_NOTICE

def notice_lines(r,f):
    why=next((w for k,w in TEMPLATES.items() if k.lower() in r[6].lower()),"is reported as being used to commit cyber fraud")
    flags=[h for h in f.get("flag_details",[]) if h.get("officer")=="Confirmed"]
    return [f"Date: {dt.date.today()}","To: [Intermediary / Nodal Officer]",f"Complaint: {r[1]}",f"URL/Identifier: {r[3]}",
     f"Final URL: {f.get('final_url','not captured')}",f"Officer-approved category: {r[6]}",
     f"Justification: on officer review, the reported resource {why}.",
     *([f"Officer-confirmed indicator: {h['flag']} ({h['reason']})" for h in flags] or ["No individual indicator has been confirmed."]),
     f"Supporting evidence: {f.get('evidence') or 'none recorded'}",
     f"Officer remarks: {r[7]}",f"Captured: {f.get('time','not captured')}",f"Screenshot SHA-256: {f.get('shot','not captured')}",
     "You are requested to remove or disable access to the above, as per applicable law.","[Legal review required] [Name, designation, signature]"]

MODES={"UPI":r"\bupi\b|@ybl|@ok\w+|@paytm","Card":r"credit card|debit card|\bcvv\b","Bank transfer":r"ifsc|imps|neft|rtgs",
 "Net banking":r"net ?banking","Wallet":r"wallet|phonepe","Crypto":r"bitcoin|usdt|\bbtc\b","Gift card":r"gift ?card"}
GATEWAY=r"razorpay|payu|cashfree|stripe|paypal|instamojo"

def record(r,f):
    """One row of the consolidated record in section C of the requirement."""
    text=f.get("complaint_text","")+" "+f.get("text","")
    flags=[h for h in f.get("flag_details",[]) if h.get("officer")!="Rejected"]
    pay=[h["flag"] for h in flags if h["group"]=="payment"]
    web=[h["flag"] for h in flags if h["group"]!="payment"]
    level=f.get("blacklist",{}).get("level","Unknown")
    reg=f.get("dates",{}).get("registration")
    gateway=sorted({m.lower() for m in re.findall(GATEWAY,text,re.I)})
    action=("Monitor" if r[5] in("Rejected","Benign") else "Notice" if can_notice(r)
            else "Verify" if flags else "Monitor")
    yes=lambda x:"Yes" if x else "No"
    return {"Complaint ID":r[1],"URL":r[3],"Final URL":f.get("final_url",""),"Domain":f.get("domain",""),
     "Website Type (AI)":f.get("ai_type",""),"Officer Category":r[6] if r[5]=="Confirmed" else "",
     "Fraud Type (AI reason)":f.get("ai_reason",""),
     "Blacklist Status":"Yes" if level=="Confirmed Blacklisted" else "No" if level=="Not Found" else "Unknown",
     "Blacklist Source":f.get("blacklist",{}).get("source",""),
     "Domain Age (days)":(dt.date.today()-dt.date.fromisoformat(reg[:10])).days if reg else "",
     "Hosting/IP":" ".join(filter(None,[f.get("ip",""),str((f.get("network",{}).get("hosting") or {}) and f.get("network",{}).get("hosting",""))])),
     "Payment Mode":", ".join(k for k,p in MODES.items() if re.search(p,text,re.I)),
     "Payment Gateway":", ".join(gateway) or "Not Identified",
     "Anonymous Transfer":yes({"Anonymous fund transfer","Crypto payment request","Gift card/voucher request"}&set(pay)),
     "Suspicious Payment Indicator":yes(pay),
     "Payment Red Flags":f"{len(pay)}: {', '.join(pay)}","Website Red Flags":f"{len(web)}: {', '.join(web)}",
     "Red-Flag Percentage":f.get("red_flag_percent",""),"Risk Level":f.get("level",""),
     "AI Confidence":"Not measured","Evidence Available":yes(f.get("shot") or f.get("evidence")),
     "Human Verification":r[5],"Reviewer Remarks":r[7],"Action Recommended":action,"Date/Time":f.get("time","")}