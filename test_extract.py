import csv
import json
import os
import tempfile
import unittest

import extract as x
import ingest


def types(text):
    return set(x.pattern_indicators(text))


class Patterns(unittest.TestCase):
    def test_websites(self):
        r = types("Visit hxxp://demo-shop[.]top/login or demo-bank.co.in today. See bill.pdf")
        self.assertIn(("domain", "demo-shop.top"), r)
        self.assertIn(("url", "https://demo-shop.top/login"), r)
        self.assertIn(("domain", "demo-bank.co.in"), r)
        self.assertNotIn(("domain", "bill.pdf"), r)

    def test_social(self):
        r = types("instagram.com/Demo.Shop/ insta id @demo_two fb.com/demo.page "
                  "facebook.com/pages/Demo/123 https://t.me/demo_chan t.me/+AbCd123 telegram: @demo_user")
        for item in [("instagram_handle", "@demo.shop"), ("instagram_handle", "@demo_two"),
                     ("facebook_profile", "https://facebook.com/demo.page"),
                     ("facebook_page", "https://facebook.com/pages/Demo/123"),
                     ("telegram_username", "@demo_chan"), ("telegram_username", "@demo_user"),
                     ("telegram_group", "https://t.me/+AbCd123")]:
            self.assertIn(item, r)

    def test_whatsapp(self):
        for t in ("WhatsApp number: +91 90000 00001", "9000000001 (WhatsApp)",
                  "https://wa.me/919000000001", "whatsapp 09000000001"):
            self.assertIn(("whatsapp_number", "+919000000001"), types(t), t)
        self.assertNotIn("whatsapp_number", [t for t, _ in types("Call 9000000001")])

    def test_payments(self):
        r = types("upi://pay?pa=demo%40ybl&am=1 rzp.io/l/demo demo.pay@okaxis mail a.b@demo.com "
                  "a/c no: 9123456789 IFSC DEMO0001234 UTR 412345678901")
        for item in [("upi_id", "demo@ybl"), ("payment_link", "https://rzp.io/l/demo"),
                     ("upi_id", "demo.pay@okaxis"), ("email", "a.b@demo.com"),
                     ("bank_account", "9123456789"), ("ifsc", "DEMO0001234"),
                     ("transaction_id", "412345678901")]:
            self.assertIn(item, r)
        self.assertNotIn(("phone", "+919123456789"), r)
        self.assertNotIn(("upi_id", "a.b@demo"), r)


class AI(unittest.TestCase):
    def test_invented_values_dropped(self):
        fake = lambda p: json.dumps({"items": [
            {"type": "suspect_name", "value": "Ravi Demo"},
            {"type": "suspect_alias", "value": "Kumar"},
            {"type": "nonsense", "value": "Ravi"}, "junk"]})
        r = x.extract("Caller said he is Ravi Demo.", ask=fake)
        self.assertEqual(r["indicators"], [{"type": "suspect_name", "value": "Ravi Demo", "source": "ai"}])

    def test_wrong_model_answers_rejected(self):
        text = ("Job offer on insta id @demo.jobs, site www.demo-jobs.top, call 9000000001, "
                "page facebook.com/demo.jobs.page")
        wrong = lambda p: json.dumps({"items": [
            {"type": "suspect_name", "value": "9000000001"},
            {"type": "suspect_name", "value": "demo"},
            {"type": "suspect_address", "value": "www.demo-jobs.top"},
            {"type": "facebook_page", "value": "demo.jobs.page"}]})
        r = x.extract(text, ask=wrong)
        self.assertEqual([i for i in r["indicators"] if i["source"] == "ai"], [])

    def test_good_model_answers_kept(self):
        good = lambda p: json.dumps({"items": [
            {"type": "suspect_name", "value": "R. Ravi Demo"},
            {"type": "suspect_address", "value": "12 Demo Street, Madurai"}]})
        r = x.extract("R. Ravi Demo of 12 Demo Street, Madurai called.", ask=good)
        self.assertEqual(len(r["indicators"]), 2)

    def test_ai_down_keeps_patterns(self):
        def down(p):
            raise OSError("refused")
        r = x.extract("WhatsApp 9000000001", ask=down)
        self.assertTrue(r["indicators"])
        self.assertIn("refused", r["ai_error"])


class Ingest(unittest.TestCase):
    def test_csv_links_complaints(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.csv")
            with open(path, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerows([
                    ["Acknowledgement No", "Victim Mobile", "Crime AdditionalInfo", "Suspect UPI"],
                    ["A1", "9000000009", "paid money", "demo@ybl"],
                    ["A2", "9000000008", "sent to demo@ybl", ""]])
            r = ingest.analyse(path, use_ai=False)
        self.assertEqual(r["shared_indicators"],
                         [{"type": "upi_id", "value": "demo@ybl", "complaints": ["A1", "A2"]}])
        self.assertNotIn("9000000009", json.dumps(r))

    def test_missing_column(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.csv")
            with open(path, "w") as f:
                f.write("a,b\n1,2\n")
            with self.assertRaises(ValueError):
                ingest.read_rows(path)


if __name__ == "__main__":
    unittest.main()