"""(n) evidence capture in a real browser. A fake payment page is served from this computer."""
import base64, hashlib, io, json, os, shutil, sys, tempfile, threading, unittest, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent
OLD = os.getcwd()
TMP = tempfile.mkdtemp()
for name in ("rules.json", "flags.json"):
    shutil.copy(SRC / name, TMP)
os.chdir(TMP)
sys.path.insert(0, str(SRC))
import app, evidence
from fastapi.testclient import TestClient
from ui import app as web_app
from full import PW
os.chdir(OLD)

UPI = "upi://pay?pa=demoshop@ybl&pn=Demo"


def page():
    import cv2
    qr = cv2.QRCodeEncoder.create().encode(UPI)
    qr = cv2.copyMakeBorder(cv2.resize(qr, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST), 32, 32, 32, 32, cv2.BORDER_CONSTANT, value=255)
    data = base64.b64encode(cv2.imencode(".png", qr)[1].tobytes()).decode()
    return (f"<title>Demo Pay</title><meta name=description content='made-up page'><h1>Pay now by UPI</h1>"
            f"<p>Scan the QR. Guaranteed return.</p><img src='data:image/png;base64,{data}'>")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(page().encode())

    def log_message(self, *a):
        pass


def offline(*a, **k):
    raise OSError("no internet in tests")


class Evidence(unittest.TestCase):
    def test_capture_and_pack(self):
        os.chdir(TMP); self.addCleanup(os.chdir, OLD)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        for target, attr, value in ((app, "public", lambda h: True), (app.requests, "get", offline)):
            p = mock.patch.object(target, attr, value); p.start(); self.addCleanup(p.stop)
        url = f"http://127.0.0.1:{server.server_port}/pay"
        first = app.analyse(url, "127.0.0.1", website=False)
        self.assertNotIn("evidence_error", first)
        second = app.analyse(url, "127.0.0.1", website=False)
        found = evidence.records(app.D, {"url_visited": url})
        self.assertGreaterEqual(len(found), 1)

        app.db.execute("insert into ind(complaint,type,value,info) values(?,?,?,?)", ("E1", "payment_link", url, json.dumps(second)))
        app.db.commit()
        self.addCleanup(lambda: (app.db.execute("delete from ind"), app.db.commit()))
        i = app.db.execute("select id from ind where complaint='E1'").fetchone()[0]
        c = TestClient(web_app)
        c.post("/login", data={"user": "officer", "password": PW.read_text()})
        z = zipfile.ZipFile(io.BytesIO(c.get(f"/evidence/{i}").content))
        record = json.loads(z.read("capture_1/evidence.json"))
        self.assertEqual((record["url"], record["final_url"], record["page_title"]), (url, url, "Demo Pay"))
        self.assertIn("Pay now", record["page_text"])
        self.assertIn("UPI QR", record["payment_methods"])
        self.assertEqual(record["upi_ids"], ["demoshop@ybl"])
        self.assertEqual(record["qr_contents"], [UPI])
        self.assertEqual(record["page_metadata"]["description"], "made-up page")
        for name in ("capture_1/screenshot.png", "capture_1/page_source.txt", "capture_1/qr_image_1.png", "source_reference.json"):
            self.assertIn(name, z.namelist())
        self.assertNotIn("CHANGED", z.read("integrity.txt").decode())
        self.assertEqual(json.loads(z.read("source_reference.json"))["complaint_id"], "E1")

        # someone edits a stored screenshot: the next pack says so
        shot = app.D / "evidence" / record["files"]["screenshot"]["file"]
        original = shot.read_bytes()
        shot.write_bytes(original + b"x")
        self.addCleanup(shot.write_bytes, original)
        z = zipfile.ZipFile(io.BytesIO(c.get(f"/evidence/{i}").content))
        self.assertIn("CHANGED  capture_1/screenshot.png", z.read("integrity.txt").decode())


if __name__ == "__main__":
    unittest.main()
