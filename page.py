"""Web page for indicator extraction. Separate test page on port 8001:
python -m uvicorn page:app --host 127.0.0.1 --port 8001
No login yet: keep it on 127.0.0.1 and use made-up data."""
import hashlib
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

import ingest

DB = "indicators.db"
MAX_BYTES = 10 * 1024 * 1024
app = FastAPI()
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])


@app.middleware("http")
async def same_origin_only(request: Request, call_next):
    """Stop other websites from posting forms to this page."""
    origin = request.headers.get("origin")
    if request.method == "POST" and origin and urlsplit(origin).netloc != request.headers.get("host"):
        return HTMLResponse("Blocked: request came from another site", status_code=403)
    return await call_next(request)


def db():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS indicators(
        id INTEGER PRIMARY KEY, complaint_id TEXT, type TEXT, value TEXT, field TEXT,
        source TEXT, status TEXT DEFAULT 'suggested', first_seen TEXT,
        UNIQUE(complaint_id, type, value))""")
    return con


def save(report, file_id):
    now = datetime.now().isoformat(timespec="seconds")
    with closing(db()) as con, con:
        for c in report["complaints"]:
            cid = c["complaint_id"]
            if cid.startswith("row-"):  # no acknowledgement number: keep files apart
                cid = f"{file_id}-{cid}"
            # OR IGNORE keeps the officer's decision when a file is uploaded again
            con.executemany(
                "INSERT OR IGNORE INTO indicators(complaint_id,type,value,field,source,first_seen) "
                "VALUES(?,?,?,?,?,?)",
                [(cid, i["type"], i["value"], i["field"], i["source"], now) for i in c["indicators"]])


@app.post("/upload")
def upload(file: UploadFile = File(...), use_ai: bool = Form(False)):
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in (".csv", ".xlsx"):
        raise HTTPException(400, "Upload a .csv or .xlsx file")
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File is larger than 10 MB")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / ("upload" + suffix)
        path.write_bytes(data)
        try:
            report = ingest.analyse(path, use_ai=use_ai)
        except Exception as e:  # damaged file or missing column
            raise HTTPException(400, f"Could not read the file: {e}")
    save(report, hashlib.sha256(data).hexdigest()[:8])
    failed = sum(1 for c in report["complaints"] if c["ai_error"])
    return RedirectResponse(f"/?read={len(report['complaints'])}&ai_failed={failed}", 303)


@app.post("/review")
def review(row_id: int = Form(...), status: str = Form(...)):
    if status not in ("confirmed", "rejected"):
        raise HTTPException(400, "Unknown status")
    with closing(db()) as con, con:
        con.execute("UPDATE indicators SET status=? WHERE id=?", (status, row_id))
    return RedirectResponse(f"/#r{row_id}", 303)


@app.get("/", response_class=HTMLResponse)
def home(read: int = 0, ai_failed: int = 0):
    with closing(db()) as con:
        rows = con.execute("SELECT id,complaint_id,type,value,field,source,status FROM indicators "
                           "ORDER BY complaint_id,type,value").fetchall()
        shared = con.execute(
            "SELECT type,value,COUNT(DISTINCT complaint_id),GROUP_CONCAT(complaint_id, ', ') "
            "FROM indicators WHERE status!='rejected' AND type NOT LIKE 'suspect_%' "
            "GROUP BY type,value HAVING COUNT(DISTINCT complaint_id)>1 ORDER BY 3 DESC").fetchall()

    def cells(values):
        return "".join(f"<td>{escape(str(v))}</td>" for v in values)

    note = f"<p><b>Read {read} complaints. AI failed on {ai_failed}.</b></p>" if read else ""
    shared_html = "".join(f"<tr>{cells(s)}</tr>" for s in shared) or "<tr><td colspan=4>None yet</td></tr>"
    body = "".join(
        f'<tr id="r{r[0]}" class="{r[6]}">{cells(r[1:])}<td><form method="post" action="/review">'
        f'<input type="hidden" name="row_id" value="{r[0]}">'
        '<button name="status" value="confirmed">Confirm</button> '
        '<button name="status" value="rejected">Reject</button></form></td></tr>'
        for r in rows)
    return f"""<!doctype html><meta charset="utf-8"><title>KaavalAI - Indicators</title>
<style>body{{font-family:sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;text-align:left;word-break:break-all}}form{{margin:0}}
.confirmed{{background:#e3f6e3}}.rejected{{background:#f8e1e1}}</style>
<h1>Cyber indicators</h1>
<form method="post" action="/upload" enctype="multipart/form-data">
<input type="file" name="file" accept=".csv,.xlsx" required>
<label><input type="checkbox" name="use_ai" value="true" checked> Use local AI</label>
<button>Upload and extract</button></form>{note}
<h2>Seen in more than one complaint</h2>
<table><tr><th>Type</th><th>Value</th><th>Count</th><th>Complaints</th></tr>{shared_html}</table>
<h2>All indicators ({len(rows)})</h2>
<table><tr><th>Complaint</th><th>Type</th><th>Value</th><th>Column</th><th>Source</th><th>Status</th>
<th>Officer</th></tr>{body}</table>"""