from __future__ import annotations

import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from app.scanner import _findings_from_report, _scan_web_target


class _VulnerableApp(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)

        if parsed.path == "/":
            self._html(
                """
                <html><body>
                  <h1>Home</h1>
                  <form action="/discover" method="get">
                    <input type="search" name="q" value="" />
                    <button type="submit">Go</button>
                  </form>
                  <form action="/comment-preview" method="post">
                    <textarea name="comment"></textarea>
                    <button type="submit">Preview</button>
                  </form>
                  <iframe src="/frame-hub"></iframe>
                </body></html>
                """,
            )
            return

        if parsed.path == "/frame-hub":
            self._html('<html><body><a href="/discover?q=frame">Frame discover</a></body></html>')
            return

        if parsed.path == "/discover":
            term = query.get("q", [""])[0]
            self._html(
                f"""
                <html><body>
                  <p>Results for {term}</p>
                  <a href="/product?id=1">Product</a>
                  <a href="/report?report=1">Report</a>
                  <a href="/account/change-email">Account</a>
                  <form action="/search" method="get">
                    <input type="text" name="content" value="{term}" />
                    <button type="submit">Search</button>
                  </form>
                  <form action="/login" method="post">
                    <input type="text" name="username" value="" />
                    <input type="password" name="password" value="" />
                    <button type="submit">Login</button>
                  </form>
                </body></html>
                """,
            )
            return

        if parsed.path == "/search":
            content = query.get("content", [""])[0]
            self._html(f"<html><body><div>{content}</div></body></html>")
            return

        if parsed.path == "/product":
            item_id = query.get("id", ["1"])[0]
            if "1=2" in item_id:
                self._html("<html><body>No results</body></html>")
                return
            if any(token in item_id for token in ("'", '"', "waitfor", "sleep", "pg_sleep")):
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body>SQL syntax error near product lookup</body></html>")
                return
            self._html("<html><body>Product detail for item 1</body></html>")
            return

        if parsed.path == "/report":
            report_id = query.get("report", ["1"])[0].lower()
            if any(token in report_id for token in ("sleep(2)", "pg_sleep(2)", "waitfor delay '0:0:2'")):
                time.sleep(2)
            self._html("<html><body>Report ready</body></html>")
            return

        if parsed.path == "/account/change-email":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
            self.end_headers()
            self.wfile.write(
                b"""
                <html><body>
                  <form action="/account/change-email" method="post">
                    <input type="email" name="email" value="" />
                    <button type="submit">Save</button>
                  </form>
                </body></html>
                """,
            )
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        form = parse_qs(body, keep_blank_values=True)

        if parsed.path == "/comment-preview":
            comment = form.get("comment", [""])[0]
            self._html(f"<html><body><article>{comment}</article></body></html>")
            return

        if parsed.path == "/login":
            username = form.get("username", [""])[0]
            if any(token in username.lower() for token in ("'", '"', " or ", " and ", "--")):
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"<html><body>PostgreSQL query failed: syntax error at or near \"'\"</body></html>")
                return
            self._html("<html><body>Invalid login</body></html>")
            return

        if parsed.path == "/account/change-email":
            email = form.get("email", [""])[0]
            self._html(f"<html><body>Email changed to {email}</body></html>")
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        return

    def _html(self, body: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode())


class ScannerWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableApp)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}/"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.server_close()

    def test_web_scanner_finds_xss_sqli_and_csrf(self) -> None:
        web_scan = _scan_web_target(self.base_url, "full")
        report = {"http_probe": {}, "web_scan": web_scan, "semgrep": {"results": []}, "bandit": {"results": []}}
        findings = _findings_from_report(self.base_url, report)
        titles = {str(finding.get("title")) for finding in findings}
        locations = {str(finding.get("location")) for finding in findings}

        self.assertIn("Reflected XSS candidate in POST parameter 'comment'", titles)
        self.assertIn("SQL injection candidate in parameter 'id'", titles)
        self.assertIn("SQL injection candidate in parameter 'report'", titles)
        self.assertIn("SQL injection candidate in POST parameter 'username'", titles)
        self.assertIn("POST form missing CSRF protection", titles)
        self.assertTrue(any("/account/change-email" in location for location in locations))

        targets = web_scan.get("targets") or []
        self.assertTrue(any(target.get("request_url", "").endswith("/search") for target in targets))
        self.assertTrue(any(target.get("request_url", "").endswith("/login") for target in targets))


if __name__ == "__main__":
    unittest.main()
