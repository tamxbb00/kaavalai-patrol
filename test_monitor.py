import os,sys,sqlite3,tempfile,unittest
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)));os.chdir(tempfile.mkdtemp())
import monitor
class Changes(unittest.TestCase):
    def test_alerts(self):
        db=sqlite3.connect(":memory:");db.execute("create table alert(t,domain,change)")
        a={"domain":"demo.example","time":"1","registrar":["A"],"ip":"1.1.1.1","network":{"NS":["n1"]},"ssl":{"issuer":"","expires":"2027"},
           "failure_reason":"","final_url":"https://demo.example","title":"T","text":"pay aa@ybl","text_hash":"1"}
        monitor.check(db,a);monitor.check(db,a)
        self.assertEqual(db.execute("select count(*) from alert").fetchone()[0],0)
        monitor.check(db,{"domain":"demo.example","time":"2","failure_reason":"Timeout"})   # failed visit
        self.assertEqual([r[2].split(":")[0] for r in db.execute("select * from alert")],["Availability"])
        monitor.check(db,a|{"time":"3","registrar":["B"],"network":{"NS":["n2"]},"ssl":{"issuer":"","expires":"2028"},"text":"pay bb@ybl","text_hash":"2"})
        got=" ".join(r[2] for r in db.execute("select * from alert where t='3'"))
        for k in("Registrar","Nameservers","SSL certificate","Payment IDs","Page text","Availability"):self.assertIn(k,got)
unittest.main()