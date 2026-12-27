"""Section C: the consolidated record. Made-up data only."""
import os,sys,tempfile,unittest
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)));os.chdir(tempfile.mkdtemp())
import intel

FIELDS=["Complaint ID","URL","Final URL","Domain","Website Type (AI)","Fraud Type","Blacklist Status","Blacklist Source",
 "Domain Age (days)","Hosting/IP","Payment Mode","Payment Gateway","Anonymous Transfer","Suspicious Payment Indicator",
 "Payment Red Flags","Website Red Flags","Red-Flag Percentage","Risk Level","AI Confidence","Evidence Available",
 "Human Verification","Reviewer Remarks","Action Recommended","Date/Time"]

def row(info,review="Pending",category=""):
    return intel.record((1,"C1","url","https://demo.example","{}",review,category,""),info)

class Record(unittest.TestCase):
    def test_every_field(self):
        r=row({})
        for f in FIELDS:self.assertIn(f,r)
        self.assertEqual((r["Hosting/IP"],r["Date/Time"]),("Not checked","Not captured"))

    def test_type_fraud_and_hosting(self):
        r=row({"site_type":"Fake loan website","type_confidence":60,"ip":"203.0.113.5",
               "network":{"hosting":{"name":"DemoHost","country":"IN","range":None}}})
        self.assertEqual((r["Website Type (AI)"],r["Fraud Type"]),("Fake loan website","Loan fraud"))
        self.assertEqual(r["Hosting/IP"],"203.0.113.5 DemoHost IN")

    def test_actions(self):
        self.assertEqual(row({"level":"Critical"},"Confirmed","Phishing website")["Action Recommended"],"Block")
        self.assertEqual(row({"level":"High"},"Confirmed","Phishing website")["Action Recommended"],"Notice")
        self.assertEqual(row({"level":"Critical"},"Rejected")["Action Recommended"],"Other (no action)")
        self.assertEqual(row({})["Action Recommended"],"Monitor")

    def test_levels_from_file(self):
        with open("risk_levels.json","w") as f:f.write('{"Critical":30,"High":20,"Medium":5}')
        try:self.assertEqual(intel.assess("urgent, share your OTP",{"domain":"a.example"})["level"],"Critical")
        finally:os.remove("risk_levels.json")

if __name__=="__main__":unittest.main()