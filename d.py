from pathlib import Path
p=Path("app.py");s=p.read_text(encoding="utf-8-sig")
def patch(old,new):
    global s
    assert s.count(old)==1,"Code not found: "+old
    s=s.replace(old,new)
if '"form_fields"' in s:print("Already added")
else:
    patch('            b.close()\n','''            i["form_fields"]=pg.eval_on_selector_all("input:not([type=hidden]),select,textarea","a=>a.map(x=>x.type+':'+(x.name||x.placeholder||'')).slice(0,40)")
            b.close()
''')
    patch('    return i\n\n@app.post("/upload")','''    t=i.get("text","")
    i["https"]=i.get("final_url","").startswith("https://")
    i["contacts"]=sorted(set(re.findall(r"[\\w.+-]+@[\\w-]+\\.[a-z]{2,}|(?<!\\d)(?:\\+91[- ]?)?[6-9]\\d{9}(?!\\d)",t)))
    i["claims"]=sorted({m.group().lower() for m in re.finditer(r"guaranteed \\w+|double your \\w+|rbi approved|government approved|100% \\w+|limited time",t,re.I)})
    return i

@app.post("/upload")''')
    patch('(v,cid))]}\n','''(v,cid))]}
                if live and "/" in v and "." in v.split("/")[0]:info|=analyse(v,host(v))   # public social/messaging links
''')
    p.write_text(s,encoding="utf-8");print("Done")