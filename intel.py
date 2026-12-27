import gaps,redflags,websitetype
"""Intelligence status, variants, failure reasons, red flags, risk and notice text."""
import json,re,csv,difflib,datetime as dt
from pathlib import Path

def table(f):
    p=Path(f)
    if not p.exists():return {}
    return {r[0].strip().lower():[x.strip() for x in r[1:]] for r in csv.reader(p.open(encoding="utf-8-sig")) if r and r[0].strip()}

SECOND={"co","gov","org","net","ac","edu","res","nic","gen","firm","ind","bank","com"}
LISTS=("blacklist","whitelist","monitoring","actioned")

def parts(d):
    """(subdomain labels, name, suffix): login.sbi.co.in -> (['login'], 'sbi', 'co.in')"""
    x=d.lower().strip(".").split(".")
    n=3 if len(x)>2 and len(x[-1])==2 and x[-2] in SECOND else 2
    if len(x)<2:return [],d,""
    return x[:-n],x[-n],".".join(x[-n+1:])

def skeleton(n):
    """Make characters that look alike identical: sb1 = sbi, paytrn = paytm, hyphens ignored."""
    for a,b in(("-",""),("rn","m"),("vv","w"),("0","o"),("1","l"),("i","l"),("3","e"),("5","s")):n=n.replace(a,b)
    return n

def one_edit(a,b):
    """One letter added, removed, changed, or two neighbours swapped."""
    if a==b or abs(len(a)-len(b))>1:return False
    i=next((i for i,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
    if len(a)!=len(b):
        s,l=sorted((a,b),key=len);return s[i:]==l[i+1:]
    return a[i+1:]==b[i+1:] or (a[i:i+2]==b[i:i+2][::-1] and a[i+2:]==b[i+2:])

def variants(d,known):
    out=[];sub,name,tld=parts(d)
    words=set(name.split("-"))|{w for s in sub for w in s.split("-")}
    for k in sorted(known):
        _,n,t=parts(k)
        if not t or (n,t)==(name,tld):continue   # same registered domain
        if n==name:kind="TLD variation"
        elif skeleton(n)==skeleton(name):kind="look-alike characters"
        elif min(len(n),len(name))>=4 and (one_edit(n,name) or difflib.SequenceMatcher(None,n,name).ratio()>=0.85):kind="typo variation"
        elif (len(n)>=3 and n in words) or (len(n)>=5 and n.replace("-","") in name.replace("-","")):kind="name reused"
        else:continue
        out.append(f"{k} ({kind})")
    return out

def listed(t,d):
    """The domain or a parent domain that is on the list, else ''."""
    x=d.split(".")
    return next((c for c in (".".join(x[i:]) for i in range(len(x)-1)) if c in t and parts(c)[2]),"")

def load_lists():
    """feeds/*.csv: blacklist files from authorised sources. Your own blacklist.csv wins."""
    lists={n:table(n+".csv") for n in LISTS}
    for p in sorted(Path("feeds").glob("*.csv")):
        for d,row in table(p).items():
            row=(row+[""]*5)[:5];row[1]=row[1] or p.stem
            lists["blacklist"].setdefault(d,row)
    return lists

def status(d,past,known=None,lists=None):
    """past: domains in earlier complaints. known: every domain to compare spelling with."""
    lists=lists or load_lists()
    bl,wl,mon,act=(lists[n] for n in LISTS)
    hit=listed(bl,d)
    b=(bl.get(hit,[])+[""]*5)[:5]
    level=(b[0] or "Confirmed Blacklisted") if hit else "Not Found" if bl else "Unknown"
    seen={parts(x)[1:] for x in past}
    # whitelist is exact only: a genuine host can also carry other people's pages
    s=("Whitelisted or Benign" if d in wl else "Previously Actioned" if listed(act,d) else "Blacklisted" if level=="Confirmed Blacklisted"
       else "Under Monitoring" if listed(mon,d) else "Previously Reported" if d in past or level=="Reported" else "New")
    others=set(past if known is None else known)|set(bl)|set(wl)|set(mon)|set(act)
    return {"status":s,"blacklist":{"level":level,"source":b[1],"date":b[2],"reason":b[3],"confidence":b[4]},
            "variants":[] if d in wl else variants(d,others-{d}),"seen_before":parts(d)[1:] in seen}

def set_list(d,choice,reason=""):
    """Officer's decision. choice: one of LISTS, or 'clear' to undo officer entries."""
    today=dt.date.today().isoformat()
    def save(name,rows):
        with open(name+".csv","w",encoding="utf-8",newline="") as f:
            csv.writer(f).writerows([k,*v] for k,v in rows.items())
    for name in LISTS:
        rows=table(name+".csv");before=dict(rows)
        if choice=="clear":
            # imported blacklist entries stay; only the officer's own are removed
            if name!="blacklist" or (rows.get(d,[])+["",""])[1]=="Internal (officer)":rows.pop(d,None)
        elif name==choice:
            if name=="blacklist":
                if d not in rows or rows[d][:1] not in([],[""],["Confirmed Blacklisted"]):
                    rows[d]=["Confirmed Blacklisted","Internal (officer)",today,reason,"Officer verified"]
            else:rows[d]=[today,reason]
        elif name=="whitelist":rows.pop(d,None)
        if rows!=before:save(name,rows)

FAIL=[("Browser not available","BrowserType\\.launch|Executable doesn't exist"),("DNS resolution failure","ERR_NAME|DNS failure"),("Timeout","Timeout|TIMED_OUT"),("SSL certificate error","ERR_CERT|ERR_SSL"),
 ("CAPTCHA/bot protection","(complete|solve) the captcha|captcha (challenge|verification)|verify (that )?you are (a )?human|are you a robot|checking your browser|just a moment"),("Account suspended","account (has been )?suspended"),
 ("Private profile","this account is private"),("Geo-blocked","HTTP 451|not available in your (country|region)"),("Domain expired","domain (name )?(has )?expired"),
 ("Access denied","access denied|HTTP 403"),("Page unavailable","this page isn.t available|content isn.t available|page not found|HTTP (404|410|5\\d\\d)|ERR_CONNECTION"),("Login required","HTTP 401|log ?in to (continue|view)")]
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
 "Shared infrastructure with reported domain":["correlation","@infra",10],
 "Repeated payment identifier":["payment","@repeat_pay",20],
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
     "@infra":bool(i.get("shares_ip_with")),"@repeat_pay":bool(i.get("repeated_payment")),
     "@blacklist":i.get("blacklist",{}).get("level") in("Confirmed Blacklisted","Reported","Suspected")}
    if visited:sig|={"@redirect":bool(final) and final!=i.get("domain"),"@password":bool(i.get("password_field"))}
    if reg:sig["@new"]=(dt.date.today()-dt.date.fromisoformat(reg[:10])).days<90
    if visited:sig|=gaps.payment(text,i)["signals"]
    sig|=redflags.signals(i,body)
    hit=[];total=possible=applicable=0
    for name,(group,p,w) in (gaps.NEW_RULES|redflags.RULES|rules()).items():
        if p.startswith("@"):
            if p not in sig:continue
            why=(gaps.WHY|redflags.WHY).get(p,f"{group} check '{p[1:]}' matched") if sig[p] else ""
        else:
            m=re.search(p,body,re.I);why=f"text contains '{m.group()}'" if m else ""
        applicable+=1;possible+=w
        if why:hit.append({"flag":name,"group":group,"reason":why,"weight":w,"officer":old.get(name,"Pending")});total+=0 if old.get(name)=="Rejected" else w
    score=min(100,total)
    live=[h for h in hit if h["officer"]!="Rejected"]
    pay=[h for h in live if h["group"]=="payment"]
    level=websitetype.level(score)
    kind=websitetype.classify_site(i|{"score":score},text)
    return redflags.summary(level,score,live)|kind|{"clone_of":i.get("clone_of",[]),"score":score,"level":level,
     "flags":[h["flag"] for h in live],"flag_details":hit,"flag_count":len(live),"criteria_applicable":applicable,
     "red_flag_percent":round(100*total/possible) if possible else 0,"payment_flags":len(pay),
     "payment_risk":min(100,sum(h["weight"] for h in pay))}

NO_NOTICE=("","Benign/legitimate website","Undetermined","Suspicious website – category undetermined")
NOTICE_TYPES=("url","domain","instagram_profile","instagram_handle","facebook_profile","facebook_page",
 "facebook_group","telegram_username","telegram_channel","telegram_group","whatsapp_number","whatsapp_group","whatsapp_link","social_url","payment_link")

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
     *([f"Attached evidence: {a['name']} (SHA-256 {a['sha']})" for a in f.get("attachments",[])]),
     *([f"Intelligence source: {b['source']} ({b.get('level','')}, {b.get('date','')})"] if (b:=f.get("blacklist",{})).get("source") else []),
     f"Officer remarks: {r[7]}",f"Captured: {f.get('time','not captured')}",f"Screenshot SHA-256: {f.get('shot','not captured')}",
     "You are requested to remove or disable access to the above, as per applicable law.","[Legal review required] [Name, designation, signature]"]

MODES={"UPI":r"\bupi\b|@ybl|@ok\w+|@paytm","Card":r"credit card|debit card|\bcvv\b","Bank transfer":r"ifsc|imps|neft|rtgs",
 "Net banking":r"net ?banking","Wallet":r"wallet|phonepe","Crypto":r"bitcoin|usdt|\bbtc\b","Gift card":r"gift ?card"}
GATEWAY=r"razorpay|payu|cashfree|stripe|paypal|instamojo"

# first key found in the website type wins
FRAUD={"benign":"None","phishing":"Phishing / credential theft","social-media":"Phishing / credential theft",
 "government":"Government impersonation","banking":"Banking fraud","impersonation":"Impersonation fraud",
 "customer-care":"Fake customer-care fraud","investment":"Investment fraud","crypto":"Cryptocurrency fraud",
 "loan":"Loan fraud","job":"Job fraud","shopping":"Online shopping fraud","service-provider":"Fake service fraud",
 "malware":"Malware distribution","gambling":"Gambling / betting","illegal":"Illegal content",
 "payment":"Payment fraud","cyber-fraud":"Other cyber fraud","scam":"Other cyber fraud"}

def record(r,f):
    """One row of the consolidated record in section C of the requirement."""
    text=f.get("complaint_text","")+" "+f.get("text","")
    flags=[h for h in f.get("flag_details",[]) if h.get("officer")!="Rejected"]
    pay=[h["flag"] for h in flags if h["group"]=="payment"]
    web=[h["flag"] for h in flags if h["group"]!="payment"]
    level=f.get("blacklist",{}).get("level","Unknown")
    reg=f.get("dates",{}).get("registration")
    gateway=sorted({m.lower() for m in re.findall(GATEWAY,text,re.I)})
    action=("Other (no action)" if r[5] in("Rejected","Benign") or f.get("status")=="Whitelisted or Benign"
            else ("Block" if f.get("level")=="Critical" else "Notice") if can_notice(r)
            else "Verify" if flags else "Monitor")
    kind=f.get("site_type") or "Undetermined"
    if "undetermined" in kind.lower():kind=f.get("ai_type") or kind
    fraud=next((v for k,v in FRAUD.items() if k in kind.lower()),"Undetermined")
    hosting=f.get("network",{}).get("hosting")
    if isinstance(hosting,dict):hosting=" ".join(str(v) for v in hosting.values() if v)
    yes=lambda x:"Yes" if x else "No"
    return {"Complaint ID":r[1],"URL":r[3],"Final URL":f.get("final_url",""),"Domain":f.get("domain",""),
     "Website Type (AI)":kind,"Officer Category":r[6] if r[5]=="Confirmed" else "",
     "Fraud Type":fraud,"Type Reasons":"; ".join(f.get("type_reasons",[])),
     "Blacklist Status":"Yes" if level=="Confirmed Blacklisted" else "No" if level=="Not Found" else "Unknown",
     "Blacklist Source":f.get("blacklist",{}).get("source",""),
     "Domain Age (days)":(dt.date.today()-dt.date.fromisoformat(reg[:10])).days if reg else "",
     "Hosting/IP":" ".join(filter(None,[f.get("ip",""),f.get("network",{}).get("asn",""),hosting])) or "Not checked",
     "Payment Mode":", ".join(k for k,p in MODES.items() if re.search(p,text,re.I)),
     "Payment Gateway":", ".join(gateway) or "Not Identified",
     "Anonymous Transfer":yes({"Anonymous fund transfer","Crypto payment request","Gift card/voucher request"}&set(pay)),
     "Suspicious Payment Indicator":yes(pay),
     "Payment Red Flags":f"{len(pay)}: {', '.join(pay)}","Website Red Flags":f"{len(web)}: {', '.join(web)}",
     "Red-Flag Percentage":f.get("red_flag_percent",""),"Risk Level":f.get("level",""),
     "AI Confidence":f"{f['type_confidence']}% (rule-based estimate)" if "type_confidence" in f and kind==f.get("site_type") else "Not measured","Evidence Available":yes(f.get("shot") or f.get("evidence")),
     "Human Verification":r[5],"Reviewer Remarks":r[7],"Action Recommended":action,"Date/Time":f.get("time") or "Not captured"}