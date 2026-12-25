"""Requirements (c) and (d) end to end. Made-up data; no page is really opened."""
import datetime as dt, json, os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent
OLD = os.getcwd()
TMP = tempfile.mkdtemp()
for name in ("rules.json", "flags.json"):
    shutil.copy(SRC / name, TMP)
os.chdir(TMP)
sys.path.insert(0, str(SRC))
import app
from fastapi.testclient import TestClient
from ui import app as web_app
from full import PW
os.chdir(OLD)


def no_ai(*a, **k):
    raise OSError("AI off in tests")


HEAD = "Acknowledgement No,Crime Additional Information,Suspect Social Media ID\n"
CSV = HEAD + ("A1,pay demo@ybl on www.demo-shop.top and t.me/demo_chan,instagram.com/demo.page\n"
              "A2,paid demo@ybl on demo-other.top whatsapp https://wa.me/919000000001,\n")
OPENED = []


def fake(url, dom, website=True):
    OPENED.append((url, website))
    i = {"url_visited": url, "shot": "0" * 64, "failure_reason": "", "text": "guaranteed return daily"}
    return i | ({"ip": "203.0.113.5", "final_url": url} if website else {})


class Flow(unittest.TestCase):
    def setUp(self):
        os.chdir(TMP)
        self.addCleanup(os.chdir, OLD)
        for target, attr, value in ((app, "analyse", fake), (app, "classify", no_ai),
                                    (app.requests, "post", no_ai)):
            p = mock.patch.object(target, attr, value)
            p.start(); self.addCleanup(p.stop)
        p = mock.patch("urllib.request.urlopen", no_ai)
        p.start(); self.addCleanup(p.stop)

        self.addCleanup(lambda: (app.db.execute("delete from ind"), app.db.commit()))

    def rows(self, kind):
        return {v: json.loads(x) for v, x in app.db.execute("select value,info from ind where type=?", (kind,))}

    def test_flow(self):
        c = TestClient(web_app)
        c.post("/login", data={"user": "officer", "password": PW.read_text()})
        send = lambda live: c.post("/upload", files={"file": ("a.csv", CSV.encode())}, data={"live": live})
        self.assertIn("name=live checked", c.get("/").text)
        send("")
        self.assertEqual(OPENED, [])
        send("on")  # same file again: captures are added to the rows already there
        urls = [u for u, _ in OPENED]
        self.assertEqual(len(urls), len(set(urls)))
        for u in ("https://t.me/demo_chan", "https://instagram.com/demo.page", "https://wa.me/919000000001"):
            self.assertIn((u, False), OPENED)
        self.assertIn("shot", self.rows("telegram_username")["@demo_chan"])
        self.assertNotIn("ip", self.rows("telegram_username")["@demo_chan"])
        site = next(f for f in self.rows("url").values() if f["domain"] == "demo-shop.top")
        self.assertEqual(site["repeated_payment"], ["demo@ybl"])
        self.assertIn("Repeated payment identifier", site["flags"])
        self.assertIn("Unrealistic offer or returns", site["flags"])
        self.assertIn("Also in complaints: A2", c.get("/").text)
        # blacklisting one site makes the other on the same address show the link
        c.post("/list", data={"domain": "demo-other.top", "choice": "blacklist"})
        site = next(f for f in self.rows("url").values() if f["domain"] == "demo-shop.top")
        self.assertEqual(site["shares_ip_with"], ["demo-other.top"])
        self.assertIn("Shared infrastructure with reported domain", site["flags"])


class Failures(unittest.TestCase):
    def test_expired_domain(self):
        reply = mock.Mock()
        reply.json.return_value = {"events": [{"eventAction": "expiration", "eventDate": "2020-01-01T00:00:00Z"}]}
        with mock.patch.object(app, "public", lambda h: False), mock.patch.object(app.requests, "get", lambda *a, **k: reply):
            self.assertEqual(app.analyse("http://old.invalid", "old.invalid")["failure_reason"], "Domain expired")


if __name__ == "__main__":
    unittest.main()