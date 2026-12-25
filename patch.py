from pathlib import Path
def patch(file, old, new):
    p = Path(file)
    s = p.read_text(encoding="utf-8-sig")
    assert old in s, "Not found in " + file + ": " + old
    p.write_text(s.replace(old, new, 1), encoding="utf-8")

patch("classify.py", "Complaint: {text}",
      "Amounts are in Indian rupees. Tanglish 'anuppunen' means 'I sent'.\nKeep the reason under 20 words.\nComplaint: {text}")
patch("classify.py", "print(classify(", "if __name__ == '__main__': print(classify(")

patch("app.py", "app=FastAPI();", "from classify import classify,TYPES\napp=FastAPI();")
patch("app.py", 'text=" ".join(row.values)\n', '''text=" ".join(row.values)
        try: ai=classify(text)
        except Exception as x: ai={"reason":"AI unavailable: "+type(x).__name__}
        cat=ai.get("type") if ai.get("type") in TYPES else "Undetermined"
''')
patch("app.py", 'info,type,value,info)'[5:] if False else 'insert or ignore into ind(complaint,type,value,info) values(?,?,?,?)",(cid,t,v,json.dumps(info))',
      'insert or ignore into ind(complaint,type,value,info,category) values(?,?,?,?,?)",(cid,t,v,json.dumps(info|{"ai_reason":ai.get("reason","")}),cat)')
print("Done")
