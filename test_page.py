"""End-to-end test of the main website with made-up data, in a temporary folder."""
import io, os, shutil, sys, tempfile, unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent
TMP = tempfile.mkdtemp()
for name in ("rules.json", "flags.json"):
    if (SRC / name).exists():
        shutil.copy(SRC / name, TMP)
os.chdir(TMP)  # never touch the real data folder
sys.path.insert(0, str(SRC))

import requests
def no_ai(*a, **k): raise OSError("AI off in tests")
requests.post = no_ai
import urllib.request
urllib.request.urlopen = no_ai

from openpyxl import load_workbook
from fastapi.testclient import TestClient
from ui import app
from full import db, PW

CSV = ("NCRP export (made-up)\n"
       "Acknowledgement No,Victim Mobile,Crime Additional Information,Suspect Social Media ID\n"
       "A1,9000000009,guaranteed return on www.demo-invest.top pay demo@ybl urgent,facebook.com/demo.page\n")


class Site(unittest.TestCase):
    def test_flow(self):
        c = TestClient(app)
        c.post("/login", data={"user": "officer", "password": PW.read_text()})
        r = c.post("/upload", files={"file": ("a.csv", CSV.encode())})
        self.assertIn("demo-invest.top", r.text)
        self.assertNotIn("9000000009", r.text)
        i = db.execute("select id from ind where type='url'").fetchone()[0]
        self.assertEqual(c.get(f"/notice/{i}").status_code, 403)
        form = {"review": "Confirmed", "category": "", "flag0": "Confirmed", "evidence": "seen by officer"}
        c.post(f"/review/{i}", data=form)
        self.assertEqual(c.get(f"/pdf/{i}").status_code, 403)  # no category yet
        c.post(f"/review/{i}", data=form | {"category": "Fake investment/trading website"})
        self.assertEqual(c.get(f"/notice/{i}").status_code, 200)
        self.assertEqual(c.get(f"/pdf/{i}").status_code, 200)
        out = c.get("/export").text
        for part in ("A1", "Action Recommended", "Notice", "UPI"):
            self.assertIn(part, out)
        sheet = load_workbook(io.BytesIO(c.get("/xlsx").content)).active
        self.assertEqual(sheet.max_row, 2)
        self.assertEqual(c.get("/tools").status_code, 200)


if __name__ == "__main__":
    unittest.main()