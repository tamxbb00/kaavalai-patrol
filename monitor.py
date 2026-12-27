"""Compares each website check with the last one and records what changed."""
import json
from urllib.parse import urlparse
from intel import status
import gaps

def snapshot(f):
    """Only facts we actually got. A failed lookup is left out, so it is not reported as a change."""
    d=f.get("domain","");n=f.get("network",{});s=f.get("ssl")
    upi,acc=gaps.ids_on(f);st=status(d,set())
    out={"Blacklist status":st.get("blacklist",{}).get("level"),"Marked status":st.get("status"),
         "Related domains":sorted(set(f.get("shares_ip_with",[]))|{h for h in [urlparse(u).hostname for u in f.get("redirect_chain",[])] if h and h!=d})}
    facts={"Registrar":f.get("registrar"),"IP address":f.get("ip"),"Nameservers":sorted(x.lower() for x in n.get("NS",[])),
        "Mail servers":sorted(x.lower() for x in n.get("MX",[])),"Hosting":n.get("asn"),
        "SSL certificate":gaps.certificate(s) if isinstance(s,dict) else None,"Availability":f.get("failure_reason") if "failure_reason" in f else None}
    out|={k:v for k,v in facts.items() if v not in(None,[])and(v!="" or k=="Availability")}
    if f.get("final_url") and not f.get("failure_reason"):
        out|={"Final URL":f["final_url"],"Page title":f.get("title"),"Page text":f.get("text_hash"),
              "Payment IDs":sorted(upi|acc),"Payment gateway":gaps.payment("",f)["gateway"]}
    return out

def check(db,f):
    d=f.get("domain");now=snapshot(f)
    db.execute("create table if not exists snap(domain primary key,data)")
    r=db.execute("select data from snap where domain=?",(d,)).fetchone()
    old=json.loads(r[0]) if r else {}
    for k,v in now.items():
        if k in old and old[k]!=v:
            show=lambda x:"changed" if k=="Page text" else (", ".join(x) if isinstance(x,list) else x) or "none"
            change=f"{k} changed" if k=="Page text" else f"{k}: {show(old[k])} -> {show(v)}"
            db.execute("insert into alert values(?,?,?)",(f.get("time"),d,change))
    db.execute("insert or replace into snap values(?,?)",(d,json.dumps(old|now)))