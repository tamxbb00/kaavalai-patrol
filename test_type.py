import os,sys,tempfile,unittest
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)));os.chdir(tempfile.mkdtemp())
import intel,websitetype,gaps
class Types(unittest.TestCase):
    def test_types_and_counts(self):
        r=intel.assess("guaranteed profit on trading, invest now",{"domain":"fast-trading.example"})
        self.assertEqual(r["site_type"],"Fake investment/trading website")
        for k in("flag_count","criteria_applicable","score","red_flag_percent","level","flag_details","type_confidence"):self.assertIn(k,r)
        self.assertEqual(intel.assess("",{"domain":"a.example","status":"Whitelisted or Benign"})["site_type"],"Benign/legitimate website")
        rows=dict(gaps.report(r|{"domain":"fast-trading.example"},intel.load_lists()))
        self.assertIn("Applicable criteria",rows)
    def test_levels_configurable(self):
        open("risk_levels.json","w").write('{"Critical":30,"High":20,"Medium":10}')
        self.assertEqual(websitetype.level(35),"Critical")
unittest.main()