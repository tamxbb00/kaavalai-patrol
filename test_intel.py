"""Item 2: website variants and intelligence statuses. Made-up data only."""
import os
import tempfile
import unittest

import intel


class Variants(unittest.TestCase):
    def kind(self, new, known):
        found = intel.variants(new, {known})
        return found[0].split("(")[1].rstrip(")") if found else ""

    def test_kinds(self):
        self.assertEqual(self.kind("demobank.top", "demobank.co.in"), "TLD variation")
        self.assertEqual(self.kind("dem0bank.com", "demobank.com"), "look-alike characters")
        self.assertEqual(self.kind("demo-bank.com", "demobank.com"), "look-alike characters")
        self.assertEqual(self.kind("demobnak.com", "demobank.com"), "typo variation")
        self.assertEqual(self.kind("demobankk.com", "demobank.com"), "typo variation")
        self.assertEqual(self.kind("sbi-reward.xyz", "sbi.co.in"), "name reused")
        self.assertEqual(self.kind("sbi.verify-kyc.top", "sbi.co.in"), "name reused")

    def test_not_variants(self):
        self.assertEqual(self.kind("login.demobank.com", "demobank.com"), "")
        self.assertEqual(self.kind("rbi.org.in", "sbi.co.in"), "")
        self.assertEqual(self.kind("flowers.com", "demobank.com"), "")


class Statuses(unittest.TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def status(self, d, past=()):
        return intel.status(d, set(past))["status"]

    def test_all_six(self):
        self.assertEqual(self.status("demo.top"), "New")
        self.assertEqual(self.status("demo.top", ["demo.top"]), "Previously Reported")
        for choice, want in (("monitoring", "Under Monitoring"), ("blacklist", "Blacklisted"),
                             ("actioned", "Previously Actioned"), ("whitelist", "Whitelisted or Benign")):
            intel.set_list("demo.top", choice, "test")
            self.assertEqual(self.status("demo.top"), want)

    def test_clear_and_change_of_mind(self):
        intel.set_list("demo.top", "whitelist")
        intel.set_list("demo.top", "monitoring")
        self.assertEqual(self.status("demo.top"), "Under Monitoring")
        intel.set_list("demo.top", "clear")
        self.assertEqual(self.status("demo.top"), "New")

    def test_imported_blacklist_is_kept(self):
        with open("blacklist.csv", "w") as f:
            f.write("bad.top,Confirmed Blacklisted,Test feed,2026-12-01,phishing,High\n")
        intel.set_list("bad.top", "blacklist")
        intel.set_list("bad.top", "clear")
        result = intel.status("pay.bad.top", set())
        self.assertEqual(result["status"], "Blacklisted")
        self.assertEqual(result["blacklist"]["source"], "Test feed")

    def test_clear_with_plain_list_file(self):
        with open("blacklist.csv", "w") as f:
            f.write("bad.top\n")
        intel.set_list("bad.top", "clear")
        self.assertEqual(self.status("bad.top"), "Blacklisted")

    def test_genuine_site_exposes_copy(self):
        intel.set_list("sbi.co.in", "whitelist")
        self.assertIn("sbi.co.in (name reused)", intel.status("sbi-reward.xyz", set())["variants"])
        self.assertEqual(self.status("evil.sbi.co.in"), "New")


if __name__ == "__main__":
    unittest.main()