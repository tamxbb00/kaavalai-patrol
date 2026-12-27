import base64,secrets
from urllib.parse import parse_qs
from full import app as inner,PW,log

SESSIONS={}   # token -> role
ADMIN=PW.parent/"admin.txt"
if not ADMIN.exists():ADMIN.write_text(secrets.token_urlsafe(9))
CSS=b"""<meta name=viewport content="width=device-width,initial-scale=1"><style>
body{margin:0;padding:24px;background:#0a0f1c;color:#e5edff;font-family:Segoe UI,sans-serif}
h2{color:#38e1ff;letter-spacing:1px}h3{color:#a78bfa;margin-top:28px}a{color:#38e1ff;margin-right:12px}
table{width:100%;border-collapse:collapse;background:#111a2e;margin-top:8px}
td,th{border:1px solid #243352!important;padding:10px;text-align:left;vertical-align:top;word-break:break-word}
tr:first-child td,th{background:#1b2744;color:#38e1ff;font-weight:600}
input,select{background:#0a0f1c;color:#e5edff;border:1px solid #2f4470;border-radius:6px;padding:8px;margin:2px}
button{background:#38e1ff;color:#05101f;border:0;border-radius:6px;padding:9px 16px;margin:3px;font-weight:600;cursor:pointer}
button:hover{background:#a78bfa}pre{white-space:pre-wrap;max-width:420px}
.nav{margin-bottom:12px}.box{max-width:340px;margin:12vh auto;background:#111a2e;border:1px solid #243352;border-radius:14px;padding:28px;text-align:center}
.box input,.box button{width:100%;box-sizing:border-box;margin:6px 0}</style>"""
NAV=b"<div class=nav><b>TAMX Wize</b> &nbsp; <a href=/>Dashboard</a><a href=/tools>Tools</a><a href=/settings>Settings</a><a href=/logout>Log out</a></div>"

def login_page(msg=""):
    return (f"<!doctype html><meta charset=utf-8><title>KaavalAI Login</title>".encode()+CSS+
    f"""<div class=box><h2>KaavalAI</h2><p>Cyber Patrol &middot; TAMX Wize Technologies</p>
<form method=post action=/login><input name=user placeholder=Username required autofocus>
<input name=password type=password placeholder=Password required><button>Sign in</button></form><p style=color:#ff7b8a>{msg}</p></div>""".encode())

async def send_page(send,body,status=200,headers=()):
    await send({"type":"http.response.start","status":status,"headers":[(b"content-type",b"text/html; charset=utf-8"),*headers]})
    await send({"type":"http.response.body","body":body})

async def app(scope,receive,send):
    if scope["type"]!="http":return await inner(scope,receive,send)
    h=dict(scope["headers"]);path=scope["path"]
    token=next((c.split("=",1)[1] for c in h.get(b"cookie",b"").decode().split("; ") if c.startswith("kaaval=")),"")
    if path=="/login":
        if scope["method"]!="POST":return await send_page(send,login_page())
        body=b""
        while True:
            m=await receive();body+=m.get("body",b"")
            if not m.get("more_body") or len(body)>2000:break
        f=parse_qs(body.decode())
        user=f.get("user",[""])[0].strip();secret={"officer":PW,"admin":ADMIN}.get(user)
        if secret and secrets.compare_digest(f.get("password",[""])[0].strip().encode(),secret.read_text().strip().encode()):
            t=secrets.token_urlsafe(32);SESSIONS[t]=user;log(f"login ok {user}")
            return await send_page(send,b"",303,[(b"location",b"/"),(b"set-cookie",f"kaaval={t}; HttpOnly; SameSite=Strict; Path=/".encode())])
        log("login failed")
        return await send_page(send,login_page("Wrong username or password"),401)
    if path=="/logout":
        SESSIONS.pop(token,None)
        return await send_page(send,b"",303,[(b"location",b"/login")])
    if token not in SESSIONS:return await send_page(send,b"",303,[(b"location",b"/login")])
    auth=b"Basic "+base64.b64encode(f"officer:{PW.read_text().strip()}".encode())
    scope=dict(scope,headers=[*[x for x in scope["headers"] if x[0] not in(b"authorization",b"x-role")],
        (b"authorization",auth),(b"x-role",SESSIONS[token].encode())])
    start={};chunks=[]
    async def style(m):
        if m["type"]=="http.response.start":start.update(m);return
        chunks.append(m.get("body",b""))
        if m.get("more_body"):return
        body=b"".join(chunks);hs=start["headers"]
        if dict(hs).get(b"content-type",b"").startswith(b"text/html"):
            body=CSS+NAV+body
            hs=[x for x in hs if x[0]!=b"content-length"]+[(b"content-length",str(len(body)).encode())]
        await send(dict(start,headers=hs))
        await send({"type":"http.response.body","body":body})
    await inner(scope,receive,style)