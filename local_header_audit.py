#!/usr/bin/env python3
"""
Authorized Local Loopback (127.0.0.1) HTTP Security Header Audit
InternNova Cyber Security Internship — Week 4 Practical Activity
Author: Mohammad Balva (INST26CS089523)

Scope & Ethics: Strictly binds to 127.0.0.1 (localhost only).
Never use against external websites or networks without written permission.
"""

import http.server
import socket
import socketserver
import threading
import urllib.request

HOST = "127.0.0.1"
REQUIRED_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def main():
    with socketserver.TCPServer((HOST, 0), QuietHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()

        target_url = f"http://{HOST}:{port}/"
        print(f"=== Authorized Local Loopback Security Assessment ===")
        print(f"Target Scope   : {HOST} (Localhost Only)")
        print(f"Target URL     : {target_url}")

        # 1. Verify TCP Port State
        with socket.create_connection((HOST, port), timeout=2):
            print(f"TCP Port Check : {HOST}:{port} OPEN")

        # 2. Fetch Real HTTP Response & Headers
        with urllib.request.urlopen(target_url, timeout=2) as resp:
            print(f"HTTP Status    : {resp.status} {resp.reason} (Cleartext HTTP - No TLS)")
            headers = dict(resp.headers.items())
            print("\nRaw Response Headers:")
            for k, v in headers.items():
                print(f"  {k}: {v}")

        # 3. Check Missing Defensive Security Headers
        present_lower = {k.lower() for k in headers}
        missing = [h for h in REQUIRED_HEADERS if h.lower() not in present_lower]
        print(f"\nMissing Security Headers ({len(missing)}/{len(REQUIRED_HEADERS)}):")
        for h in missing:
            print(f"  [-] {h}")

        httpd.shutdown()
        print("\n[OK] Local loopback server shut down cleanly.")


if __name__ == "__main__":
    main()
