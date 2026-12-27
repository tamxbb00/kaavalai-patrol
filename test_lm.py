"""(l) officer decisions and (m) infrastructure correlation. Made-up data only."""
import json, os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent
OLD = os.getcwd()
TMP = tempfile.mkdtemp()
for name in ("rules.json", "flags.json"):
    shutil.copy(SRC / name, TMP)
os.chdir(TMP)
sys.path.insert(0, str(SRC))
import app, correlate
from fastapi.testclient import TestClient
from ui import app as web_app
from full import PW
import pro
os.chdir(OLD)


def site(domain, complaint="C1", **info):
    return (complaint, {"domain": domain} | info)


def no_ai(*a, **k):
    raise OSError("AI off in tests")


class Correlation(unittest.TestCase):
    def setUp(self):
        os.chdir(tempfile.mkdtemp())
        self.addCleanup(os.chdir, OLD)

    def test_strong_links_and_clusters(self):
        cert = {"fingerprint": "ab" * 32, "names": ["a.top", "extra.top"]}
        r = correlate.correlate([
            site("a.top", ssl=cert, text="pay xshop@ybl", links=["https://c.top/p", "https://google.com/x"]),
            site("b.top", "C2", ssl=cert, text="pay xshop@ybl", registrant={"email": "r@demo.test"}),
            site("c.top", "C3", registrant={"email": "r@demo.test"}),
            site("d.top", "C4")])
        self.assertEqual(r["clusters"], [["a.top", "b.top", "c.top"]])
        self.assertIn("Same UPI ID: xshop@ybl", r["links"]["a.top"]["b.top"])
        self.assertIn("Same SSL certificate: " + "ab" * 8, r["links"]["a.top"]["b.top"])
        self.assertIn("Same registrant email: r@demo.test", r["links"]["b.top"]["c.top"])
        self.assertEqual(r["references"]["a.top"], {"extra.top": "Named in SSL certificate"})

    def test_shared_cdn_and_nameserver_do_not_cluster(self):
        net = {"cdn": "cloudflare", "NS": ["ns1.cdn.test"]}
        r = correlate.correlate([site("a.top", ip="203.0.113.1", network=net), site("b.top", "C2", ip="203.0.113.1", network=net)])
        self.assertEqual(r["clusters"], [])
        self.assertEqual(set(r["links"]["a.top"]["b.top"].values()), {"weak"})

    def test_history_redirect_and_complaint_payment(self):
        os.mkdir("data")
        Path("data/dns_history.jsonl").write_text(json.dumps(["a.top", "t", "198.51.100.7", []]) + "\n")
        r = correlate.correlate([
            site("a.top", ip="203.0.113.1", complaint_text="pay qshop@ybl"),
            site("b.top", "C2", ip="198.51.100.7", complaint_text="pay qshop@ybl"),
            site("c.top", "C3", redirect_chain=["http://c.top", "http://b.top/x"])])
        self.assertIn("Same hosting IP: 198.51.100.7", r["links"]["a.top"]["b.top"])
        self.assertIn("Same UPI ID: qshop@ybl", r["links"]["a.top"]["b.top"])
        self.assertIn("b.top", r["links"]["c.top"])
        self.assertEqual(r["clusters"], [["a.top", "b.top", "c.top"]])


class Decisions(unittest.TestCase):
    def setUp(self):
        os.chdir(TMP)
        self.addCleanup(os.chdir, OLD)
        for target, attr in ((app, "classify"), (app.requests, "post")):
            p = mock.patch.object(target, attr, no_ai)
            p.start(); self.addCleanup(p.stop)
        p = mock.patch("urllib.request.urlopen", no_ai)
        p.start(); self.addCleanup(p.stop)
        self.addCleanup(lambda: (app.db.execute("delete from ind"), app.db.commit()))

    def test_officer_choices(self):
        c = TestClient(web_app)
        c.post("/login", data={"user": "officer", "password": PW.read_text()})
        text = "Acknowledgement No,Crime Additional Information\nA1,invest for guaranteed return on demo-invest.top pay demo@ybl urgent\n"
        c.post("/upload", files={"file": ("a.csv", text.encode())})
        i = app.db.execute("select id from ind where type in('url','domain')").fetchone()[0]

        def row():
            review, cat, info = app.db.execute("select review,category,info from ind where id=?", (i,)).fetchone()
            return review, cat, json.loads(info)

        def send(**form):
            return c.post(f"/review/{i}", data=form).status_code

        suggested = row()[2]["site_type"]
        send(decision="accept", remarks="ok")
        self.assertEqual(row()[:2], ("Confirmed", suggested))
        self.assertEqual(row()[2]["ai_decision"], "Accepted")
        flag = row()[2]["flags"][0]
        send(decision="modify", category="Fake loan website", evidence="bank reply", **{"f:" + flag: "Confirmed"})
        review, cat, f = row()
        self.assertEqual((review, cat, f["ai_decision"], f["ai_suggested"]), ("Confirmed", "Fake loan website", "Modified", suggested))
        self.assertEqual([h["flag"] for h in f["flag_details"] if h["officer"] == "Confirmed"], [flag])
        for choice, want in (("reject", "Rejected"), ("examine", "Needs examination"), ("benign", "Benign")):
            send(decision=choice)
            self.assertEqual(row()[0], want)
        self.assertEqual(len(row()[2]["history"]), 5)
        self.assertEqual(send(decision="modify"), 400)
        self.assertEqual(send(decision="nonsense"), 400)
        out = c.get("/export").text
        self.assertIn("AI Decision", out)
        self.assertIn("Benign/False positive", out)
        tools = c.get("/tools").text
        self.assertIn("Infrastructure clusters", tools)
        item = next(x for x in pro.data()["items"] if x["id"] == i)
        self.assertEqual(item["decision"], "Benign/False positive")
        self.assertIn("Related domains", [k for k, _ in item["details"]])


if __name__ == "__main__":
    unittest.main()
