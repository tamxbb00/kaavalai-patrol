"""(m) Infrastructure correlation across complaint websites, from data already collected."""
import json,re
from pathlib import Path
from urllib.parse import urlparse
import gaps

# Big public services: a link to these says nothing about who runs a site
COMMON=("google.","gstatic.","googleapis.","googletagmanager.","doubleclick.","facebook.","fbcdn.","instagram.","whatsapp.","wa.me",
        "t.me","telegram.","youtube.","twitter.","x.com","linkedin.","cloudflare.","jsdelivr.","jquery.","bootstrapcdn.","unpkg.",
        "fontawesome.","w3.org","apple.","microsoft.","wordpress.")

def common(h):
    return any(h==c.rstrip(".") or h.startswith(c) or "."+c in h for c in COMMON)

def host(u):
    try:return (urlparse(u).hostname or "").removeprefix("www.")
    except ValueError:return ""

def history():
    p=Path("data/dns_history.jsonl")
    if not p.exists():return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]

def sites(rows):
    """rows: (complaint, info). One merged record for each website."""
    out={}
    for complaint,f in rows:
        d=f.get("domain")
        if not d:continue
        s=out.setdefault(d,{"complaints":set(),"info":{},"upi":set(),"account":set()})
        s["complaints"].add(complaint);s["info"]|={k:v for k,v in f.items() if v not in(None,"",[],{})}
        upi,acc=gaps.ids_on(f)
        s["upi"]|=upi;s["account"]|=acc
        # payment IDs written in a complaint belong to its website only if it names one website
        s.setdefault("texts",{})[complaint]=f.get("complaint_text","")
    for d,s in out.items():
        for c,text in s.get("texts",{}).items():
            if sum(c in o["complaints"] for o in out.values())==1:
                upi,acc=gaps.ids_on({"text":text})
                s["upi"]|=upi;s["account"]|=acc
    return out

def facts(s,past):
    """What one website has that another could share: {(kind, value): strength}."""
    i=s["info"];n=i.get("network",{});cdn=n.get("cdn","not detected")!="not detected"
    out={}
    for v in s["upi"]:out[("Same UPI ID",v)]="strong"
    for v in s["account"]:out[("Same bank account",v)]="strong"
    ssl=i.get("ssl")
    if isinstance(ssl,dict) and ssl.get("fingerprint"):out[("Same SSL certificate",ssl["fingerprint"][:16])]="weak" if cdn else "strong"
    reg=i.get("registrant",{})
    for k in("email","org","name"):
        if reg.get(k):out[("Same registrant "+k,reg[k].lower())]="strong" if k=="email" else "medium"
    made=i.get("dates",{}).get("registration","")[:10]
    who=" ".join(i.get("registrar") or [])
    if made and who:out[("Same registrar and registration day",f"{who}, {made}")]="weak"
    if i.get("ip"):out[("Same hosting IP",i["ip"])]="weak" if cdn else "medium"
    for ip in past-{i.get("ip")}:out[("Same hosting IP",ip)]="weak" if cdn else "medium"
    for ns in n.get("NS",[]):out[("Same nameserver",ns.lower())]="weak"
    return out

def correlate(rows):
    all_=sites(rows);log=history()
    ips={d:{x[2] for x in log if x[0]==d and x[2]}|({s["info"]["ip"]} if s["info"].get("ip") else set()) for d,s in all_.items()}
    have={d:facts(s,ips[d]) for d,s in all_.items()}
    links={d:{} for d in all_}
    def link(a,b,reason,strength):
        links[a].setdefault(b,{})[reason]=strength
    names=sorted(all_)
    for n,a in enumerate(names):
        for b in names[n+1:]:
            for key in have[a].keys()&have[b].keys():
                weak="weak" in(have[a][key],have[b][key])
                reason=f"{key[0]}: {key[1]}"
                strength="weak" if weak else have[a][key]
                link(a,b,reason,strength);link(b,a,reason,strength)
    refs={}
    for a,s in all_.items():
        i=s["info"];red={host(u) for u in i.get("redirect_chain",[])+[i.get("final_url","")]}
        ssl=i.get("ssl") if isinstance(i.get("ssl"),dict) else {}
        for h,why,strength in [(h,"Redirect","strong") for h in red]+[(host(u),"Link on page","medium") for u in i.get("links",[])]\
                +[(h.removeprefix("*.").removeprefix("www."),"Named in SSL certificate","weak") for h in ssl.get("names",[])]:
            if not h or h==a or h.endswith("."+a) or common(h):continue
            if h in all_:
                link(a,h,f"{why}: {a} -> {h}",strength);link(h,a,f"{why}: {a} -> {h}",strength)
            else:refs.setdefault(a,{}).setdefault(h,why)
    # clusters join only strong or medium evidence, so a shared CDN or nameserver cannot merge strangers
    seen=set();clusters=[]
    for a in names:
        if a in seen:continue
        group=[a];seen.add(a)
        for x in group:
            for y,why in sorted(links[x].items()):
                if y not in seen and set(why.values())-{"weak"}:seen.add(y);group.append(y)
        if len(group)>1:clusters.append(sorted(group))
    return {"links":links,"references":refs,"clusters":clusters,"history":{d:sorted(v) for d,v in ips.items()},
            "complaints":{d:sorted(s["complaints"]) for d,s in all_.items()}}

def rows_for(result,d):
    """Readable rows for one website. The same rows are used by both interfaces."""
    related=[f"{o} [{'; '.join(f'{r} ({s})' for r,s in sorted(why.items()))}]" for o,why in sorted(result["links"].get(d,{}).items())]
    cluster=next((c for c in result["clusters"] if d in c),[])
    refs=[f"{h} ({why})" for h,why in sorted(result["references"].get(d,{}).items())][:15]
    return [["Related domains","; ".join(related) or "-"],["Infrastructure cluster",", ".join(cluster) or "-"],
            ["Other domains referenced",", ".join(refs) or "-"],["IP addresses seen",", ".join(result["history"].get(d,[])) or "-"]]
