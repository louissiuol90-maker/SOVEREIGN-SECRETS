#!/usr/bin/env python3
"""Sovereign Secrets relay — dumb ciphertext postbox. Python stdlib only.

Sees: recipient/sender Sovereign Secrets IDs (public keys), timing, blob size.
Never sees plaintext or private keys. Messages deleted on ack,
and purged after 7 days undelivered.

Endpoints:
  GET  /health                  -> {"ok": true}
  POST /register {id}           -> {"ok": true}
  POST /send {from,to,blob}     -> {"ok": true, "mid": n}
  GET  /poll?id=<sov id>       -> {"messages":[{mid,from,blob,ts}]}
  POST /ack {id, mids:[...]}    -> {"ok": true, "deleted": n}

Env: PORT (default 8080), SOVEREIGN_DB (default sovereign.db; ":memory:" ok; VEIL_DB honoured for old deploys)
Run: python3 relay.py
"""
import json, os, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DB_PATH = os.environ.get("SOVEREIGN_DB") or os.environ.get("VEIL_DB", "sovereign.db")
PORT = int(os.environ.get("PORT", "8080"))
MAX_BLOB = 64 * 1024
TTL = 7 * 24 * 3600

db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, seen INTEGER)")
db.execute("""CREATE TABLE IF NOT EXISTS queue (
    mid INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT, sender TEXT, blob TEXT, ts INTEGER)""")
db.commit()

import threading
lock = threading.Lock()

def purge():
    with lock:
        db.execute("DELETE FROM queue WHERE ts < ?", (int(time.time()) - TTL,))
        db.commit()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # don't log IDs/timing beyond defaults
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BLOB + 4096:
            return None
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None

    @staticmethod
    def _valid_id(s):
        return isinstance(s, str) and (s.startswith("sov1_") or s.startswith("veil1_")) and 20 < len(s) < 200

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/health":
            return self._json(200, {"ok": True, "service": "sovereign-secrets-relay"})
        if u.path == "/poll":
            uid = (parse_qs(u.query).get("id") or [""])[0]
            if not self._valid_id(uid):
                return self._json(400, {"error": "bad id"})
            purge()
            with lock:
                rows = db.execute(
                    "SELECT mid, sender, blob, ts FROM queue WHERE recipient=? ORDER BY mid LIMIT 100",
                    (uid,)).fetchall()
            return self._json(200, {"messages": [
                {"mid": r[0], "from": r[1], "blob": r[2], "ts": r[3]} for r in rows]})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        body = self._body()
        if body is None:
            return self._json(400, {"error": "bad json / too large"})
        if u.path == "/register":
            if not self._valid_id(body.get("id")):
                return self._json(400, {"error": "bad id"})
            with lock:
                db.execute("INSERT OR REPLACE INTO users VALUES (?,?)",
                           (body["id"], int(time.time())))
                db.commit()
            return self._json(200, {"ok": True})
        if u.path == "/send":
            frm, to, blob = body.get("from"), body.get("to"), body.get("blob")
            if not (self._valid_id(frm) and self._valid_id(to)
                    and isinstance(blob, str) and 0 < len(blob) <= MAX_BLOB):
                return self._json(400, {"error": "bad send"})
            purge()
            with lock:
                cur = db.execute(
                    "INSERT INTO queue (recipient, sender, blob, ts) VALUES (?,?,?,?)",
                    (to, frm, blob, int(time.time())))
                db.commit()
                mid = cur.lastrowid
            return self._json(200, {"ok": True, "mid": mid})
        if u.path == "/ack":
            uid, mids = body.get("id"), body.get("mids")
            if not self._valid_id(uid) or not isinstance(mids, list):
                return self._json(400, {"error": "bad ack"})
            deleted = 0
            with lock:
                for m in mids[:200]:
                    if isinstance(m, int):
                        cur = db.execute(
                            "DELETE FROM queue WHERE mid=? AND recipient=?", (m, uid))
                        deleted += cur.rowcount
                db.commit()
            return self._json(200, {"ok": True, "deleted": deleted})
        return self._json(404, {"error": "not found"})

if __name__ == "__main__":
    print(f"sovereign secrets relay on :{PORT} db={DB_PATH}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
