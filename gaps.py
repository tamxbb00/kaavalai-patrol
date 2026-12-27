"""Only what was missing from requirements (e) to (h). Passive lookups."""
import json,re,datetime as dt
from pathlib import Path
from urllib.parse import urlparse,unquote
import requests,dns.resolver
import evidence

GATEWAYS=("razorpay","payu","cashfree","stripe","paypal","instamojo","ccavenue","billdesk")
CDNS=("cloudflare","akamai","fastly","cloudfront","incapsula","sucuri")

def q(name,kind):
    for _ in range(2):   # one retry for a slow or dropped lookup
        try:return [str(a).strip('"').rstrip(".") for a in dns.resolver.resolve(name,kind,lifetime=5)]
        except (dns.resolver.NoAnswer,dns.resolver.NXDOMAIN):break
        except Exception:pass
    return []

def walk(items):
    for x in items or []:
        yield x
        yield from walk(x.get("entities"))

def enrich(i,dom):
    """Domain status, contact emails, DNS, ASN, CDN and our own IP history."""
    Path("data").mkdir(exist_ok=True)
    try:
        r=requests.get("https://rdap.org/domain/"+dom,timeout=10).json()
        i["domain_status"]=r.get("status",[])
        for x in walk(r.get("entities")):
            for v in x.get("vcardArray",[0,[]])[1]:
                if "registrant" in x.get("roles",[]) and v[0] in("fn","org") and v[3] and not re.search("redacted|privacy|proxy",str(v[3]),re.I):
                    i["registrant"]=str(v[3])
                if v[0]=="email":i["abuse_email" if "abuse" in x.get("roles",[]) else "contact_email"]=v[3]
    except Exception:pass
    n={k:q(dom,k) for k in("A","AAAA","CNAME","NS","MX")}
    ip=i.get("ip","")
    if ip.count(".")==3:
        got=q(".".join(reversed(ip.split(".")))+".origin.asn.cymru.com","TXT")
        if got:
            asn=got[0].split("|")[0].split()[0];name=q(f"AS{asn}.asn.cymru.com","TXT")
            n["asn"]=f"AS{asn} "+(name[0].split("|")[-1].strip() if name else "")
    clue=" ".join(n["CNAME"]+n["NS"]+[n.get("asn","")]).lower()
    n["cdn"]=next((c for c in CDNS if c in clue),"not detected")
    i["network"]=n
    if i.get("shot"):
        path=Path("data")/(i["shot"]+".png")
        i["qr"]=read_qr(path)
        png=evidence.load(path) if path.exists() else None
        if png:
            i["qr_images"]=evidence.qr_images(path.parent,png)
            i["image_text"]=evidence.image_text(png)
    now=sorted(set().union(*ids_on(i)));log=Path("data/pay_history.jsonl")
    if now:
        old=[x[1] for x in map(json.loads,log.read_text().splitlines()) if x[0]==dom] if log.exists() else []
        if old and old[-1]!=now:i["pay_changed"]=old[-1]
        with log.open("a") as f:f.write(json.dumps([dom,now])+"\n")
    with Path("data/dns_history.jsonl").open("a") as f:
        f.write(json.dumps([dom,i.get("time"),ip,n["NS"]])+"\n")

def listfile(name):
    """Authorised data the unit supplies: one entry per line."""
    p=Path(name)
    return [[x.strip().lower() for x in l.split(",")] for l in p.read_text(encoding="utf-8-sig").splitlines() if l.strip()] if p.exists() else []

def read_qr(path):
    try:
        import cv2,numpy as np
        img=cv2.imdecode(np.frombuffer(evidence.load(path),np.uint8),cv2.IMREAD_COLOR);d=getattr(cv2,"QRCodeDetectorAruco",cv2.QRCodeDetector)()
        ok,found,_,_=d.detectAndDecodeMulti(img)
        out=[x for x in found if x] if ok else []
        return out or [x for x in [d.detectAndDecode(img)[0]] if x]
    except Exception:return []

def ids_on(i):
    s=i.get("text","")+" "+i.get("image_text","")+" "+" ".join(unquote(x) for x in i.get("qr",[]))
    upi={u.lower() for u in re.findall(r"\b[\w.-]{2,}@[a-z]{2,}\b(?!\.\w)",s,re.I)}
    acc=set(re.findall(r"(?:a/c|account)\s*(?:no|number)?\.?\s*[:\-]?\s*(\d{9,18})",s,re.I))
    return upi,acc

def more(i,upi,acc,gw,off):
    """Signals for the remaining red flags."""
    dom=i.get("domain","");page=i.get("text","").lower();qr=i.get("qr",[]);ids=upi|acc
    known={r[1] for r in listfile("beneficiaries.csv") if len(r)>1 and r[0]==dom}
    bad={r[0] for r in listfile("gateway_blocklist.csv")}
    black={r[0] for r in listfile("blacklist.csv")}
    hosts=[urlparse(u).hostname or "" for u in off]
    official=re.search(r"government|income tax|electricity|\bbank\b|customs|police",page)
    return {"@third_party":bool(known and ids-known),
     "@bad_gateway":any(b in " ".join(i.get("contacted_hosts",[])+i.get("links",[])).lower() for b in bad),
     "@gateway_mismatch":bool(gw and off and not any(g in " ".join(off).lower() for g in gw)),
     "@business_mismatch":bool(official and (re.search(r"bitcoin|usdt|gift ?card",page) or any(re.match(r"[6-9]\d{9}@",u) for u in upi))),
     "@id_changed":bool(i.get("pay_changed")),
     "@no_interface":bool(ids or qr) and not gw and not i.get("card_field"),
     "@qr_unknown":any("pn=" not in x.lower() for x in qr),
     "@multi_account":len(acc)>1,
     "@personal_account":bool(re.search(r"savings (bank )?account|send (money|payment) to (mr|mrs|ms)\b",page)),
     "@bad_pay_domain":any(h in black or h.endswith((".top",".xyz",".icu",".click")) for h in hosts)}

def payment(text,i):
    """Payment facts from the page, and signals for the extra red flags."""
    dom=i.get("domain","");page=i.get("text","");links=i.get("links",[])
    hosts=" ".join(i.get("contacted_hosts",[])+links).lower()
    gw=[g for g in GATEWAYS if g in hosts or g in page.lower()]
    upi=re.findall(r"\b([\w.-]{2,})@[a-z]{2,}\b(?!\.\w)",page,re.I)
    name=dom.split(".")[0].replace("-","")
    ups,acc=ids_on(i);upi=upi or [u.split("@")[0] for u in ups]
    off=[u for u in links if re.search(r"pay|checkout|upi:",u,re.I) and dom and not (urlparse(u).hostname or "").endswith(dom)
         and not any(g in u.lower() for g in GATEWAYS)]
    modes=[k for k,p in (("UPI",r"\bupi\b"),("UPI QR",r"scan.{0,20}qr"),("Card",r"credit card|debit card|\bcvv\b"),("Bank transfer",r"ifsc|imps|neft|rtgs"),
        ("Net banking",r"net ?banking"),("Wallet",r"wallet|phonepe|paytm"),("Crypto",r"bitcoin|usdt|\bbtc\b"),("Gift card",r"gift ?card"),
        ("International",r"western union|swift code|moneygram")) if re.search(p,page,re.I)]
    if off:modes.append("Payment link")
    if any(x.lower().startswith("upi:") for x in i.get("qr",[])) and "UPI QR" not in modes:modes.append("UPI QR")
    if not modes and re.search(r"pay now|payment",page,re.I):modes.append("Other")
    unknown=bool(i.get("card_field")) and not gw
    gwhosts=sorted({h for h in i.get("contacted_hosts",[]) if any(g in h for g in GATEWAYS)})
    return {"gateway_domains":gwhosts,"modes":modes,"gateway":gw,"links":off[:5],"beneficiary":bool(upi or re.search(r"account (no|number|name)",page,re.I)),
        "signals":{"@upi_mismatch":bool(upi and name) and not any(name in u.lower().replace(".","") for u in upi),
                   "@offsite_pay":bool(off),"@unknown_gateway":unknown,"@crypto_only":modes==["Crypto"]}|more(i,ups,acc,gw,off)}

NEW_RULES={"UPI ID does not match the website name":["payment","@upi_mismatch",15],
 "Payment link or page on another domain":["payment","@offsite_pay",20],
 "Unidentified payment gateway":["payment","@unknown_gateway",20],
 "Cryptocurrency-only payment":["payment","@crypto_only",25],
 "Payment to unrelated third-party account":["payment","@third_party",30],
 "Unauthorised payment gateway":["payment","@bad_gateway",35],
 "Gateway and domain mismatch":["payment","@gateway_mismatch",15],
 "Payment method does not fit the business":["payment","@business_mismatch",20],
 "Payment identifier changed":["payment","@id_changed",20],
 "Payment details in text or image":["payment","@no_interface",10],
 "QR with unidentified beneficiary":["payment","@qr_unknown",20],
 "Multiple bank accounts":["payment","@multi_account",15],
 "Personal bank account":["payment","@personal_account",20],
 "Payment page on a suspicious domain":["payment","@bad_pay_domain",25]}
WHY={'@third_party': 'payment ID is not in the authorised beneficiary list for this website', '@bad_gateway': 'page uses a host on the gateway block list', '@gateway_mismatch': 'a gateway is named but payment links go elsewhere', '@business_mismatch': 'official-looking page asks for crypto, gift cards or a phone-number UPI', '@id_changed': 'payment IDs differ from an earlier visit', '@no_interface': 'payment ID or QR shown without a recognised gateway or card form', '@qr_unknown': 'the QR code carries no payee name', '@multi_account': 'more than one account number is shown', '@personal_account': 'page asks for payment to a savings account or a person', '@bad_pay_domain': 'the payment link domain is blacklisted or uses a high-risk ending'}

def certificate(c):
    """Readable form of the stored certificate."""
    if not isinstance(c,dict):return c
    who={k:v[1:-1] for k,v in re.findall(r"""'(organizationName|commonName)', ('[^']*'|"[^"]*")""",c.get("issuer",""))}
    out=["Issued by "+", ".join(who.values())]
    if c.get("valid_from"):out.append("valid from "+c["valid_from"])
    if c.get("expires"):out.append("expires "+c["expires"])
    return "; ".join(out)

def report(f,lists):
    """Readable rows for one website, built when the page is viewed."""
    d=f.get("domain","");n=f.get("network",{});p=payment("",f);flags=[h for h in f.get("flag_details",[]) if h["group"]=="payment"]
    tail=".".join(d.split(".")[-2:])
    near=[k for k in lists["blacklist"] if k!=d and (k.endswith("."+tail) or k==tail)]+f.get("shares_ip_with",[])
    old={}
    if Path("data/dns_history.jsonl").exists():
        for line in Path("data/dns_history.jsonl").read_text().splitlines():
            x=json.loads(line)
            if x[0]==d and x[2]:old.setdefault(x[2],x[1])
    for row in listfile("dns_feed.csv"):   # domain,ip,date,source from an authorised provider
        if len(row)>2 and row[0]==d:old.setdefault(row[1],f"{row[2]} ({row[3] if len(row)>3 else 'feed'})")
    seen="page" in f or "text" in f
    every=f.get("flag_details",[])
    top=[("Suggested website type",f.get("site_type")),("Type confidence",f"{f.get('type_confidence',0)}% (estimate)"),("Why this type",f.get("type_reasons")),
     ("Number of red flags",f.get("flag_count",0)),("Applicable criteria",f.get("criteria_applicable",0)),("Weighted risk score",f"{f.get('score',0)}/100"),
     ("Red-flag percentage",f"{f.get('red_flag_percent',0)}%"),("Risk level",f.get("level")),
     ("All flag reasons",[f"{h['flag']} (+{h['weight']}): {h['reason']} [{h['officer']}]" for h in every])]
    b=f.get("blacklist",{});dates=f.get("dates",{})
    shown=[("URL visited",f.get("url_visited")),("Final URL",f.get("final_url")),("Redirect chain"," → ".join(f.get("redirect_chain",[]))),
     ("HTTP status"," ".join(str(x) for x in(f.get("http"),f.get("protocol")) if x)),("Page title",f.get("title")),("Visited at",f.get("time")),
     ("IP address",f.get("ip")),("Registrar",f.get("registrar")),("Registrant",f.get("registrant")),
     ("Domain created",dates.get("registration","")[:10]),("Domain expires",dates.get("expiration","")[:10]),
     ("Page elements",f.get("pages")),("Contacts on page",f.get("contacts")),("Suspicious claims",f.get("suspicious_claims")),
     ("Similar domains",f.get("variants")),("Also in complaints",f.get("repeated_in")),("Related websites",f.get("related")),
     ("Blacklist level",b.get("level")),("Blacklist source",b.get("source")),("Blacklist date",b.get("date")),
     ("Blacklist reason",b.get("reason")),("Source confidence",b.get("confidence")),
     ("DNS A records",n.get("A")),("Certificate SHA-256",f["ssl"].get("sha256") if isinstance(f.get("ssl"),dict) else None),
     ("Screenshot SHA-256",f.get("shot")),("Page source SHA-256",f.get("html")),("Page metadata",f.get("meta")),
     ("Text read from images",f.get("image_text","").strip()[:300]),("Attached evidence",[a["name"] for a in f.get("attachments",[])])]
    rows=shown+top+[("Summary",f.get("summary")),("தமிழ்",f.get("summary_ta")),("Copied page seen on",f.get("clone_of")),("Domain status",f.get("domain_status")),("Abuse email",f.get("abuse_email")),("Contact email",f.get("contact_email")),
     ("Nameservers",n.get("NS")),("MX",["None (accepts no email)" if x.strip()=="0" else x for x in n.get("MX",[])]),("ASN",n.get("asn")),("CDN",n.get("cdn")),("Certificate",certificate(f.get("ssl"))),
     ("IP history",[f"{k} from {v}" for k,v in old.items()]),("Previous action",lists["actioned"].get(d)),("Related blacklisted",near),
     ("Payment modes",p["modes"] if seen else "Website not visited"),("Payment gateway",p["gateway"] or "Not identified"),
     ("Gateway domain",p["gateway_domains"]),("QR contents",f.get("qr")),
     ("Beneficiary information","Visible" if p["beneficiary"] else "Not visible"),
     ("Anonymous payment","Yes" if any(h["flag"].startswith(("Anonymous","Crypto","Gift")) for h in flags) else "No"),
     ("Suspicious payment","Yes" if flags else "No"),("Illegal gateway","Yes" if p["signals"]["@bad_gateway"] else "No" if p["gateway"] and all(g in {r[0] for r in listfile("gateway_allowlist.csv")} for g in p["gateway"]) else "Requires verification" if p["gateway"] or p["signals"]["@unknown_gateway"] else "No gateway seen"),
     ("Payment red flags",sum(h["officer"]!="Rejected" for h in flags)),
     ("Human verification","No flags" if not flags else "Confirmed" if any(h["officer"]=="Confirmed" for h in flags) else "Rejected" if all(h["officer"]=="Rejected" for h in flags) else "Pending"),("Payment risk",f"{f.get('payment_risk',0)}%"),
     ("Reasons",[f"{h['flag']}: {h['reason']} ({h['officer']})" for h in flags])]
    show=lambda v:", ".join(map(str,v)) if isinstance(v,list) else json.dumps(v) if isinstance(v,dict) else str(v)
    return [[k,show(v) if v not in(None,"",[],{}) else "-"] for k,v in rows]