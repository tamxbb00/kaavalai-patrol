"""The (i) red flags that were missing, plus clone-site detection and a Tamil/English summary."""
import json,re,hashlib,datetime as dt
from pathlib import Path
from urllib.parse import urlparse

BRANDS={"sbi":"sbi","state bank":"sbi","hdfc":"hdfc","icici":"icici","paytm":"paytm","phonepe":"phonepe","amazon":"amazon",
        "flipkart":"flipkart","india post":"indiapost","airtel":"airtel"}

def lines(name):
    p=Path(name)
    return {l.strip().lower() for l in p.read_text(encoding="utf-8-sig").splitlines() if l.strip()} if p.exists() else set()

def load(name):
    p=Path("data")/name
    return p.read_text(encoding="utf-8").splitlines() if p.exists() else []

def clones(dom,text):
    """Other sites whose page wording is largely the same: often one scam kit reused."""
    w=re.findall(r"\w+",text.lower())
    if len(w)<30:return []
    mine=set(sorted(hashlib.md5(" ".join(w[i:i+5]).encode()).hexdigest()[:12] for i in range(len(w)-4))[:200])
    seen=dict(json.loads(x) for x in load("fingerprints.jsonl"))
    out=[d for d,h in seen.items() if d!=dom and len(mine&set(h))/len(mine|set(h))>=0.5]
    if set(seen.get(dom,[]))!=mine:
        Path("data").mkdir(exist_ok=True)
        with (Path("data")/"fingerprints.jsonl").open("a",encoding="utf-8") as f:f.write(json.dumps([dom,sorted(mine)])+"\n")
    return sorted(out)

def correlation(i):
    from intel import load_lists
    lists=load_lists();dom=i.get("domain","")
    black=set(lists["blacklist"]);known=black|set(lists["actioned"])
    hosts={urlparse(u).hostname or "" for u in i.get("links",[])+i.get("redirect_chain",[])}|set(i.get("contacted_hosts",[]))
    linked={b for b in black-{dom} for h in hosts if h==b or h.endswith("."+b)}
    if i.get("ip") and i.get("network",{}).get("cdn","not detected")=="not detected":   # shared CDN addresses prove nothing
        linked|={x[0] for x in map(json.loads,load("dns_history.jsonl")) if x[0] in black-{dom} and x[2]==i["ip"]}
    ns={n.lower() for n in i.get("network",{}).get("NS",[])};asn=i.get("network",{}).get("asn","").split(" ")[0].lower()
    reports={l.split(",")[0].strip() for l in lines("internal_reports.csv")}
    i["linked_blacklisted"]=sorted(linked)
    return {"@ncrp":i.get("status")=="Previously Reported" or bool(i.get("repeated_in")),
        "@internal":dom in reports,
        "@assoc_black":bool(linked),
        "@bad_infra":i.get("ip","") in lines("bad_ips.csv") or bool(ns&lines("bad_nameservers.csv")) or asn in lines("bad_asns.csv"),
        "@similar":bool(set(i.get("variants",[]))&known)}

def signals(i,body):
    dom=i.get("domain","");text=i.get("text","");low=text.lower();visited="shot" in i
    history=[x for x in map(json.loads,load("dns_history.jsonl")) if x[0]==dom]
    sig={"@moving":len({x[2] for x in history if x[2]})>2 or len({tuple(sorted(x[3])) for x in history if x[3]})>1,
         "@cluster":len(i.get("shares_ip_with",[]))>1,
         "@takedown":i.get("status")=="Previously Actioned"}
    sig|=correlation(i)
    if "dates" in i:sig["@hidden_reg"]=not i["dates"].get("registration")
    s=i.get("ssl")
    if s:sig["@bad_ssl"]=isinstance(s,str) and "Cert" in s
    if visited:
        i["clone_of"]=clones(dom,text)
        head=(i.get("title","")+" "+text[:300]).lower()
        reg=i.get("dates",{}).get("registration")
        new=bool(reg) and (dt.date.today()-dt.date.fromisoformat(reg[:10])).days<90
        sig|={"@similar":sig["@similar"] or bool(i["clone_of"]),
          "@brand":any(re.search(rf"\b{b}\b",head) and k not in dom.replace("-","") for b,k in BRANDS.items()) and dom.endswith((".xyz",".top",".online",".site",".shop",".info",".live",".icu",".click")),
          "@support":bool(re.search(r"customer (care|support)|helpline",low)) and bool(re.search(r"(?<!\d)[6-9]\d{9}(?!\d)|whatsapp|@gmail\.com",low)),
          "@misleading":bool(re.search(r"100% (safe|genuine|guaranteed)|no risk|rbi approved|government approved",low)),
          "@new_risky":new and bool(re.search(r"guaranteed|double your|\botp\b|pay now|lottery|instant loan",low))}
    return sig

RULES={"Registration details unavailable or hidden":["domain","@hidden_reg",10],
 "Frequent DNS or IP changes":["domain","@moving",10],
 "Previous NCRP complaints":["correlation","@ncrp",20],
 "Previous internal reports":["correlation","@internal",20],
 "Association with blacklisted domains":["correlation","@assoc_black",25],
 "Association with known malicious infrastructure":["correlation","@bad_infra",35],
 "Several suspicious domains on one server":["correlation","@cluster",15],
 "Previous blocking or takedown":["correlation","@takedown",30],
 "Suspicious SSL certificate":["domain","@bad_ssl",20],
 "Similarity to known fraudulent website":["correlation","@similar",30],
 "Brand name does not match the domain":["content","@brand",25],
 "Suspicious customer-support contact":["content","@support",20],
 "Misleading claim":["content","@misleading",15],
 "New website with high-risk content":["content","@new_risky",25]}
WHY={"@hidden_reg":"no registration date is published","@moving":"our own visit history shows repeated address changes",
 "@ncrp":"seen in another NCRP complaint","@internal":"listed in internal_reports.csv",
 "@assoc_black":"links to, redirects to or shares an IP with a blacklisted domain","@bad_infra":"IP, nameserver or ASN is on the unit's malicious list","@cluster":"two or more reported domains share this IP","@takedown":"marked as already actioned",
 "@bad_ssl":"certificate failed verification","@similar":"spelling resembles a blacklisted or actioned domain, or page text matches another complaint website",
 "@brand":"a known brand is named on a low-cost domain that does not carry it","@support":"support offered through a mobile number, WhatsApp or Gmail",
 "@misleading":"page makes an absolute safety or approval claim","@new_risky":"domain under 90 days old with risky wording"}
TA={"Critical":"மிக அபாயகரம்","High":"அதிக ஆபத்து","Medium":"நடுத்தர ஆபத்து","Low":"குறைந்த ஆபத்து"}

def summary(level,score,hits):
    top=", ".join(h["flag"] for h in sorted(hits,key=lambda h:-h["weight"])[:3]) or "no red flags"
    return {"summary":f"{level} risk ({score}/100). Main reasons: {top}. Officer verification needed.",
            "summary_ta":f"{TA[level]} (மதிப்பெண் {score}/100). {len(hits)} எச்சரிக்கை அறிகுறிகள் கண்டறியப்பட்டன. அதிகாரி சரிபார்க்க வேண்டும்."}