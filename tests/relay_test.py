#!/usr/bin/env python3
"""Relay e2e + basic fuzz. Spawns relay on a scratch port, in-memory DB."""
import json, os, subprocess, sys, time, urllib.request, urllib.error

PORT = 18099
BASE = f"http://127.0.0.1:{PORT}"
A = "sov1_" + "A" * 87
B = "sov1_" + "B" * 87
OLD = "veil1_" + "C" * 87
passed = failed = 0

def check(name, cond):
    global passed, failed
    if cond: passed += 1; print(f"ok - {name}")
    else: failed += 1; print(f"FAIL - {name}")

def req(method, path, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE + path, data=data, method=method,
                               headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {}

env = dict(os.environ, PORT=str(PORT), SOVEREIGN_DB=":memory:")
proc = subprocess.Popen([sys.executable, "relay/relay.py"], env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(50):
        try:
            if req("GET", "/health")[0] == 200: break
        except Exception: pass
        time.sleep(0.1)
    check("health", req("GET", "/health")[1].get("service") == "sovereign-secrets-relay")
    check("register sov1_", req("POST", "/register", {"id": A})[0] == 200)
    check("register legacy veil1_", req("POST", "/register", {"id": OLD})[0] == 200)
    check("register bad id rejected", req("POST", "/register", {"id": "nope"})[0] == 400)
    code, r = req("POST", "/send", {"from": A, "to": B, "blob": "ciphertext-blob"})
    check("send", code == 200 and "mid" in r)
    code, r = req("GET", f"/poll?id={B}")
    check("poll delivers", code == 200 and len(r["messages"]) == 1
          and r["messages"][0]["blob"] == "ciphertext-blob")
    mid = r["messages"][0]["mid"]
    code, r = req("POST", "/ack", {"id": B, "mids": [mid]})
    check("ack deletes", code == 200 and r["deleted"] == 1)
    check("queue empty after ack", req("GET", f"/poll?id={B}")[1]["messages"] == [])
    check("send to unknown recipient queues (postbox)",
          req("POST", "/send", {"from": A, "to": "sov1_" + "Z" * 87, "blob": "x"})[0] == 200)
    # fuzz
    check("malformed JSON rejected", req("POST", "/send", raw=b"{not json")[0] == 400)
    check("oversize blob rejected",
          req("POST", "/send", {"from": A, "to": B, "blob": "x" * 70000})[0] == 400)
    check("huge body rejected", req("POST", "/send", raw=b"x" * 200000)[0] == 400)
    check("missing fields rejected", req("POST", "/send", {"from": A})[0] == 400)
    check("wrong types rejected",
          req("POST", "/send", {"from": 1, "to": [B], "blob": {"a": 1}})[0] == 400)
    check("poll bad id rejected", req("GET", "/poll?id=../../etc")[0] == 400)
    check("ack wrong owner deletes nothing",
          req("POST", "/ack", {"id": A, "mids": [mid]})[1].get("deleted") == 0)
    check("unknown path 404", req("GET", "/admin")[0] == 404)
    check("relay still alive after fuzz", req("GET", "/health")[0] == 200)
finally:
    proc.terminate()
print(f"passed={passed} failed={failed}")
sys.exit(1 if failed else 0)
