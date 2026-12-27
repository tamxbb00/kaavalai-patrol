import os,sys,tempfile,unittest
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)));os.chdir(tempfile.mkdtemp())
import intel
PAGE="SBI reward centre 100% safe and rbi approved claim your prize today by paying a small processing fee to our agent now call customer care 9876543210 for help with your reward points before they expire tonight"
class Flags(unittest.TestCase):
    def test_flags_and_clone(self):
        site=lambda d:{"domain":d,"shot":"x","text":PAGE,"title":"SBI Rewards","dates":{},"ssl":"failed: SSLCertVerificationError"}
        first=intel.assess("",site("one-gift.xyz"));second=intel.assess("",site("two-gift.xyz"))
        for f in("Registration details unavailable or hidden","Suspicious SSL certificate","Brand name does not match the domain","Suspicious customer-support contact","Misleading claim"):
            self.assertIn(f,first["flags"])
        self.assertEqual(second["clone_of"],["one-gift.xyz"]);self.assertIn("Similarity to known fraudulent website",second["flags"])
        self.assertIn("Officer",second["summary"])
    def test_clean(self):
        self.assertEqual(intel.assess("",{"domain":"example.com"})["flags"],[])

class Correlation(unittest.TestCase):
    def test_seven_flags(self):
        for n,t in(("blacklist","bad-shop.example"),("actioned","old-shop.example"),("internal_reports","demo-shop.example,REF1"),("bad_ips","203.0.113.9")):
            open(n+".csv","w").write(t+"\n")
        got=intel.assess("",{"domain":"demo-shop.example","status":"Previously Reported","ip":"203.0.113.9","variants":["bad-shop.example"],
            "links":["http://bad-shop.example/pay"],"shot":"x","repeated_payment":["aa@ybl"]})["flags"]
        for f in("Previous NCRP complaints","Previous internal reports","Association with blacklisted domains","Association with known malicious infrastructure",
                 "Similarity to known fraudulent website","Repeated payment identifier"):self.assertIn(f,got)
        self.assertIn("Previous blocking or takedown",intel.assess("",{"domain":"old-shop.example","status":"Previously Actioned"})["flags"])
unittest.main()