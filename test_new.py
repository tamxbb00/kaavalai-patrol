"""Encryption, roles, attachments, channels, clusters and dashboard details. Made-up data only."""
import json,os,sys,tempfile,unittest
from pathlib import Path
SRC=Path(__file__).resolve().parent;sys.path.insert(0,str(SRC));OLD=os.getcwd();os.chdir(tempfile.mkdtemp())
import extract,evidence,intel,pro
from app import db,D
from full import PW
from fastapi.testclient import TestClient

def client(user,password):
    c=TestClient(pro.app,base_url="http://127.0.0.1",follow_redirects=False)
    c.post("/login",data={"user":user,"password":password.read_text().strip()})
    return c

class New(unittest.TestCase):
    def test_channel(self):
        got=extract.pattern_indicators("Join Telegram channel @demo_tips and message telegram id @demo_agent")
        self.assertIn(("telegram_channel","@demo_tips"),got);self.assertIn(("telegram_username","@demo_agent"),got)

    def test_encrypted_and_tamper_evident(self):
        h=evidence.save(D,b"demo evidence",".txt");p=D/(h+".txt")
        self.assertNotIn(b"demo evidence",p.read_bytes());self.assertEqual(evidence.load(p),b"demo evidence")
        p.write_bytes(p.read_bytes()[:-4]+b"AAAA");self.assertIsNone(evidence.load(p))

    def test_dashboard_details_attach_and_roles(self):
        site={"domain":"demo-pay.top","final_url":"https://final-demo.top/x","redirect_chain":["http://demo-pay.top","https://final-demo.top/x"],
              "http":200,"title":"DemoTitle","registrar":["DemoRegistrar"],"pages":["login"],"contacts":["demo@demo.example"],
              "variants":["demo-bank.com (typo variation)"],"blacklist":{"level":"Suspected","source":"DemoFeed","reason":"DemoReason"}}
        db.execute("insert into ind(complaint,type,value,info) values('C1','url','http://demo-pay.top',?)",(json.dumps(site),));db.commit()
        officer=client("officer",PW);admin=client("admin",PW.parent/"admin.txt")
        text=json.dumps(officer.get("/api/data").json())
        for needle in("final-demo.top/x","DemoTitle","DemoRegistrar","demo@demo.example","demo-bank.com","Suspected","DemoFeed","DemoReason"):
            self.assertIn(needle,text)
        self.assertEqual(officer.post("/attach/1",files={"file":("proof.txt",b"note")}).status_code,303)
        self.assertEqual(officer.post("/attach/1",files={"file":("x.html",b"<script>")}).status_code,400)
        a=officer.get("/api/data").json()["items"][0]["files"][0]
        self.assertEqual(officer.get(f"/file/{a['sha']}.txt").content,b"note")
        self.assertEqual(officer.get("/settings").status_code,403)
        self.assertEqual(officer.get("/settings",headers={"x-role":"admin"}).status_code,403)
        self.assertEqual(admin.get("/settings").status_code,200)
        self.assertEqual(admin.post("/settings",data={"name":"risk_levels.json","text":"oops"}).status_code,400)
        self.assertEqual(admin.post("/settings",data={"name":"risk_levels.json","text":'{"Critical":30,"High":20,"Medium":10}'}).status_code,303)

    def test_feeds_and_clusters(self):
        Path("feeds").mkdir(exist_ok=True);Path("feeds/demo_feed.csv").write_text("feed-bad.top,Reported\n")
        self.assertEqual(intel.status("feed-bad.top",set())["blacklist"]["source"],"demo_feed")
        intel.set_list("other.top","blacklist")
        self.assertNotIn("feed-bad.top",Path("blacklist.csv").read_text())
        got=evidence.clusters({"a.top":{"ssl":{"sha256":"abc"}},"b.top":{"ssl":{"sha256":"abc"},"registrant":"Demo"},
                               "c.top":{"registrant":"Demo"},"d.top":{}})
        self.assertEqual(got[0][0],["a.top","b.top","c.top"])

if __name__=="__main__":unittest.main()