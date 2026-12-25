import os
import tempfile
import unittest

from fastapi.testclient import TestClient

import page

HEAD = "Acknowledgement No,Crime Additional Information\n"


class Page(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        page.DB = os.path.join(self.dir.name, "t.db")
        self.c = TestClient(page.app)

    def tearDown(self):
        self.dir.cleanup()

    def send(self, text, name="a.csv"):
        return self.c.post("/upload", files={"file": (name, (HEAD + text).encode())})

    def test_history_across_days_and_review(self):
        self.send("D1,paid demo@ybl\n")
        r = self.send("D2,paid demo@ybl\n")
        self.assertIn("D1, D2", r.text)
        self.c.post("/review", data={"row_id": 1, "status": "rejected"})
        self.send("D1,paid demo@ybl\n")  # same day again
        html = self.c.get("/").text
        self.assertIn("All indicators (2)", html)
        self.assertIn('class="rejected"', html)
        self.assertIn("None yet", html)

    def test_bad_file_and_html_escaped(self):
        self.assertEqual(self.send("x", "a.txt").status_code, 400)
        r = self.send("<script>alert(1)</script>,paid demo@ybl\n")
        self.assertNotIn("<script>", r.text)

    def test_other_site_blocked(self):
        r = self.c.post("/review", data={"row_id": 1, "status": "confirmed"},
                        headers={"origin": "http://evil.example"})
        self.assertEqual(r.status_code, 403)


if __name__ == "__main__":
    unittest.main()