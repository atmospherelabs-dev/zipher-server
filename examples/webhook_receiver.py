#!/usr/bin/env python3
"""Minimal zipherd webhook receiver: verifies signatures, rejects stale or
replayed events, and processes each event id once.

    ZIPHERD_WEBHOOK_SECRET=... python3 examples/webhook_receiver.py 9100

Configure zipherd with webhook_url = "http://127.0.0.1:9100/" (loopback may use
plain HTTP; anything else must be HTTPS) and the same webhook_secret.
"""
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ["ZIPHERD_WEBHOOK_SECRET"].encode()
MAX_SKEW_SECS = 300
seen_ids = set()  # use your database in production


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        ts = self.headers.get("x-zipherd-timestamp", "")
        sig = self.headers.get("x-zipherd-signature", "")
        expected = "v1=" + hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return self.reply(401)
        if not ts.isdigit() or abs(time.time() - int(ts)) > MAX_SKEW_SECS:
            return self.reply(401)
        event = json.loads(body)
        if event["id"] in seen_ids:
            return self.reply(200)  # already processed: acknowledge again
        seen_ids.add(event["id"])
        # Act here: credit on deposit.confirmed, undo on deposit.reversed,
        # close the withdrawal on withdrawal.final_paid / final_not_paid.
        print(json.dumps(event), flush=True)
        self.reply(200)

    def reply(self, code):
        self.send_response(code)
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9100), Handler).serve_forever()
