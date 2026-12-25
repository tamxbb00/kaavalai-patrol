"""Item 3: failure reasons, redirect chain and page detection, in a real browser.
Fake pages are served from this computer only."""
import hashlib, os, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

SRC = Path(__file__).resolve().parent
OLD = os.getcwd()
os.chdir(tempfile.mkdtemp())  # never touch the real data folder
import sys; sys.path.insert(0, str(SRC))
import app
DATA = app.D.resolve()
os.chdir(OLD)
app.D = DATA

FORM = "<form><input name=u><input type=password></form>"
PAGES = {  # path: (status, body)
    "/ok": (200, "<h1>Welcome to our shop</h1>"),
    "/signin": (200, "<h1>Account</h1>" + FORM),
    "/pay": (200, "<button>Proceed to Pay</button> Scan the QR code"),
    "/help": (200, "Contact us: customer care"),
    "/join": (200, "<form><input type=email><button>Create account</button></form>"),
    "/news": (200, "We are a registered company. Occupied since 1990."),
    "/captchaform": (200, "<h1>Login</h1>" + FORM + "Enter the captcha shown"),
    "/bot": (403, "<title>Just a moment...</title>Verify you are human"),
    "/gone": (404, "Not here"),
    "/auth": (401, "Unauthorized"),
    "/wall": (200, "Please log in to continue"),
    "/private": (200, "This account is private"),
    "/banned": (200, "Account suspended"),
    "/denied": (403, "Forbidden"),
    "/geo": (451, "Unavailable"),
    "/expired": (200, "This domain has expired"),
    "/down": (503, "Service down"),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hop = {"/r1": "/r2", "/r2": "/ok"}.get(self.path)
        if hop:
            self.send_response(302); self.send_header("Location", hop); self.end_headers(); return
        status, body = PAGES.get(self.path, (404, ""))
        self.send_response(status); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def offline(*a, **k):
    raise OSError("no internet in tests")


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.patches = [mock.patch.object(app, "public", lambda h: True), mock.patch.object(app.requests, "get", offline)]
        for p in cls.patches: p.start()

    @classmethod
    def tearDownClass(cls):
        for p in cls.patches: p.stop()
        cls.server.shutdown(); cls.server.server_close()

    def visit(self, path):
        return app.analyse(self.base + path, "127.0.0.1")

    def test_failure_reasons(self):
        want = {"/ok": "", "/signin": "", "/captchaform": "", "/bot": "CAPTCHA/bot protection",
                "/gone": "Page unavailable", "/down": "Page unavailable", "/auth": "Login required",
                "/wall": "Login required", "/private": "Private profile", "/banned": "Account suspended",
                "/denied": "Access denied", "/geo": "Geo-blocked", "/expired": "Domain expired"}
        for path, reason in want.items():
            with self.subTest(path):
                self.assertEqual(self.visit(path)["failure_reason"], reason)

    def test_page_types(self):
        want = {"/signin": ["login"], "/pay": ["payment"], "/help": ["contact"],
                "/join": ["registration"], "/news": [], "/ok": []}
        for path, pages in want.items():
            with self.subTest(path):
                self.assertEqual(self.visit(path).get("pages"), pages)

    def test_redirects_and_screenshot(self):
        r = self.visit("/r1")
        self.assertEqual([u.replace(self.base, "") for u in r["redirect_chain"]], ["/r1", "/r2", "/ok"])
        self.assertEqual((r["final_url"], r["http"]), (self.base + "/ok", 200))
        self.assertEqual(hashlib.sha256((DATA / (r["shot"] + ".png")).read_bytes()).hexdigest(), r["shot"])

    def test_browser_missing(self):
        from playwright.sync_api._generated import BrowserType
        def broken(*a, **k):
            raise Exception("BrowserType.launch: Executable doesn't exist")
        with mock.patch.object(BrowserType, "launch", broken):
            self.assertEqual(self.visit("/ok")["failure_reason"], "Browser not available")

    def test_dns_failure(self):
        with mock.patch.object(app, "public", lambda h: False):
            self.assertEqual(app.analyse("http://nope.invalid", "nope.invalid")["failure_reason"], "DNS resolution failure")


if __name__ == "__main__":
    unittest.main()