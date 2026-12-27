"""(o) draft notices and (p) monitoring. Made-up data; no page is really opened."""
import io, json, os, shutil, sys, tempfile, unittest, hashlib
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent
OLD = os.getcwd()
TMP = tempfile.mkdtemp()
for name in ("rules.json", "flags.json"):
    shutil.copy(SRC / name, TMP)
os.chdir(TMP)
sys.path.insert(0, str(SRC))
import app, intel, evidence, full
from classify import TYPES
from fastapi.testclient import TestClient
from ui import app as web_app
from docx import Document
from openpyxl import load_workbook
os.chdir(OLD)

PAGE = {"ip": "203.0.113.5", "text": "Guaranteed return. Pay to aaa@ybl. Visitors 100", "title": "Demo",
        "registrar": ["Old Registrar"], "network": {"NS": ["ns1.demo.test"]}, "failure_reason": ""}


def fake(url, dom, website=True):
    from PIL import Image
    b = io.BytesIO(); Image.new("RGB", (400, 1600), "white").save(b, "PNG")
    h = hashlib.sha256(b.getvalue()).hexdigest()
    (app.D / (h + ".png")).write_bytes(b.getvalue())
    i = dict(PAGE) | {"url_visited": url, "final_url": url, "time": "2026-12-27T10:00:00", "shot": h}
    evidence.preserve(app.D, i, dom, "<html></html>", {})
    return i


def no_ai(*a, **k):
    raise OSError("AI off in tests")


class NoticeAndMonitoring(unittest.TestCase):
    def setUp(self):
        os.chdir(TMP); self.addCleanup(os.chdir, OLD)
        for target, attr, value in ((app, "analyse", fake), (full, "analyse", fake), (app, "classify", no_ai), (app.requests, "post", no_ai)):
            p = mock.patch.object(target, attr, value); p.start(); self.addCleanup(p.stop)
        p = mock.patch("urllib.request.urlopen", no_ai); p.start(); self.addCleanup(p.stop)

        def clear():
            for t in ("ind", "alert", "checked", "snap"):
                app.db.execute(f"delete from {t}")
            app.db.commit()
            Path(TMP, "whitelist.csv").unlink(missing_ok=True)
        app.db.execute("create table if not exists snap(domain primary key,data)")
        clear(); self.addCleanup(clear)
        self.c = TestClient(web_app)
        self.c.post("/login", data={"user": "officer", "password": full.PW.read_text()})
        text = "Acknowledgement No,Crime Additional Information\nP1,guaranteed return on demo-watch.top pay aaa@ybl\n"
        self.c.post("/upload", files={"file": ("a.csv", text.encode())}, data={"live": "on"})
        self.i = app.db.execute("select id from ind where type in('url','domain')").fetchone()[0]

    def test_every_category_has_wording(self):
        for t in TYPES:
            if t not in intel.NO_NOTICE:
                self.assertTrue(any(k.lower() in t.lower() for k in intel.TEMPLATES), t)

    def test_notice_uses_officer_decision_and_evidence(self):
        self.assertEqual(self.c.get(f"/notice/{self.i}").status_code, 403)
        flag = "Unrealistic offer or returns"
        self.c.post(f"/review/{self.i}", data={"decision": "modify", "category": "Fake loan website",
                                              "evidence": "Bank confirmed", "f:" + flag: "Confirmed"})
        word = Document(io.BytesIO(self.c.get(f"/notice/{self.i}").content))
        text = "\n".join(p.text for p in word.paragraphs)
        for part in ("Fake loan website", "offer loans by deception", "Bank confirmed", flag, "Modified", "Evidence record 1", "record SHA-256"):
            self.assertIn(part, text)
        self.assertNotIn("Fake investment", text)
        self.assertEqual(len(word.inline_shapes), 1)
        pdf = self.c.get(f"/pdf/{self.i}").content
        self.assertEqual(pdf[:4], b"%PDF")
        self.assertIn(b"/Image", pdf)

    def test_changes_raise_alerts_and_export(self):
        self.assertEqual(full.alerts(), [])
        self.assertEqual(full.due(), ["demo-watch.top"])
        full.run_checks()
        self.assertEqual(full.alerts(), [], "nothing changed")
        self.assertEqual(full.due(), [], "not due again yet")
        with mock.patch.dict(PAGE, {"text": PAGE["text"].replace("100", "999")}):
            full.run_checks(True)
        self.assertEqual(full.alerts(), [], "a counter is not a change")
        with mock.patch.dict(PAGE, {"ip": "198.51.100.9", "registrar": ["New Registrar"], "network": {"NS": ["ns2.demo.test"]},
                                    "text": "Send money to bbb@ybl today"}):
            full.run_checks(True)
        got = " ".join(a["Change"] for a in full.alerts())
        for part in ("IP address", "Registrar", "Nameservers", "Payment IDs", "Page text"):
            self.assertIn(part, got)
        self.assertEqual(full.alerts()[0]["Complaint IDs"], "P1")
        self.assertIn("demo-watch.top", self.c.get("/alerts.csv").text)
        sheet = load_workbook(io.BytesIO(self.c.get("/alerts.xlsx").content)).active
        self.assertEqual(sheet.max_row, len(full.alerts()) + 1)
        self.assertIn("Check all now", self.c.get("/tools").text)

    def test_new_related_domain_alerts(self):
        text = "Acknowledgement No,Crime Additional Information\nP2,pay aaa@ybl on demo-second.top\n"
        self.c.post("/upload", files={"file": ("b.csv", text.encode())}, data={"live": "on"})
        got = [a["Change"] for a in full.alerts() if a["Domain"] == "demo-watch.top"]
        self.assertTrue(any(x.startswith("Related domains") and "demo-second.top" in x for x in got), got)

    def test_genuine_sites_are_not_monitored(self):
        self.c.post("/list", data={"domain": "demo-watch.top", "choice": "whitelist"})
        self.assertEqual(full.due(True), [])


if __name__ == "__main__":
    unittest.main()
