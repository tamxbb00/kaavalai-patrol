from pathlib import Path
p=Path("app.py");s=p.read_text(encoding="utf-8-sig")
old="    db.commit()\n\nCHOICES="
new='''    rows=[(i,c,v,json.loads(x)) for i,c,v,x in db.execute("select id,complaint,value,info from ind")]
    bad={g["domain"] for *_,g in rows if g.get("status") in("Blacklisted","Previously Actioned","Previously Reported")}
    for i,c,v,f in rows:
        f["repeated_in"]=sorted({o for _,o,w,_ in rows if w==v and o!=c})
        if f.get("ip"):f["shares_ip_with"]=sorted({g["domain"] for *_,g in rows if g.get("ip")==f["ip"] and g.get("domain") in bad-{f.get("domain")}})
        db.execute("update ind set info=? where id=?",(json.dumps(f),i))
    db.commit()

CHOICES='''
if "repeated_in" in s:print("Already added")
else:
    assert s.count(old)==1,"Code not found"
    p.write_text(s.replace(old,new),encoding="utf-8");print("Done")