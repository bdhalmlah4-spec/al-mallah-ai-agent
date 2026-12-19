"""Production: connections against a real public third-party HTTP service (httpbin.org) + webhook against production itself."""
import sys, hmac, hashlib, httpx, os
from common import Client, BASE
H = "https://httpbin.org"; ok_all = True
def chk(n, c, d=""):
    global ok_all; ok_all &= bool(c); print(("PASS " if c else "FAIL "), n, "|", str(d)[:140])
A, B = Client(), Client(); h = A.http
d = h.post("/api/connections/discover", json={"url": "https://httpbin.org"}).json(); print("   discover:", d["signals"], d["suggested"])
chk("private address refused on production", h.post("/api/connections", json={"spec": {"name": "x", "method": "bearer", "base_url": "http://127.0.0.1:8000"}, "secrets": {"token": "t"}}).status_code == 400)
mk = lambda name, method, path, extra=None: {"name": name, "method": method, "base_url": H, "auth": {}, "test": {"method": "GET", "path": path, "expect_status": [200]}, **(extra or {})}
b = h.post("/api/connections", json={"spec": mk("httpbin bearer", "bearer", "/bearer"), "secrets": {"token": "abc"}}).json()
chk("bearer: real third-party accepted token -> connected", b["status"] == "connected", b["detail"])
ba = h.post("/api/connections", json={"spec": mk("httpbin basic good", "basic", "/basic-auth/dana/pw1"), "secrets": {"username": "dana", "password": "pw1"}}).json()
bb = h.post("/api/connections", json={"spec": mk("httpbin basic bad", "basic", "/basic-auth/dana/pw1"), "secrets": {"username": "dana", "password": "WRONG"}}).json()
chk("basic: right password connected, wrong one is failed", ba["status"] == "connected" and bb["status"] == "failed", bb["detail"])
f5 = h.post("/api/connections", json={"spec": mk("httpbin 500", "bearer", "/status/500"), "secrets": {"token": "t"}}).json()
chk("API failure (500) is reported, not connected", f5["status"] == "failed" and "500" in f5["test"]["why"])
f4 = h.post("/api/connections", json={"spec": mk("httpbin 403", "bearer", "/status/403"), "secrets": {"token": "t"}}).json()
chk("permission failure (403) explained", f4["status"] == "failed" and "403" in f4["test"]["why"])
dn = h.post("/api/connections", json={"spec": {**mk("offline", "bearer", "/"), "base_url": "https://no-such-host-madar-test.invalid"}, "secrets": {"token": "t"}}).json()
chk("no internet / unknown host -> failed with reason", dn["status"] == "failed" and "could not reach" in dn["test"]["why"])
r = h.post(f"/api/connections/{b['id']}/request", json={"method": "GET", "path": "/bearer"}).json()
chk("read through the connection returns the service answer", r["ok"] and r["json"].get("authenticated") is True)
w = h.post(f"/api/connections/{b['id']}/request", json={"method": "POST", "path": "/post", "json_body": {"a": 1}})
chk("external write blocked pending approval", w.status_code == 409 and w.json()["needs_approval"])
wh = h.post("/api/connections", json={"spec": {"name": "hook", "method": "webhook"}, "secrets": {}}).json(); tok = wh["webhook_url"].split("/")[-1]
body = b'{"event":"paid"}'; sig = "sha256=" + hmac.new(tok.encode(), body, hashlib.sha256).hexdigest()
httpx.post(BASE + wh["webhook_url"], content=body, headers={"x-signature": sig})
chk("webhook: signed event received on production -> connected", h.post(f"/api/connections/{wh['id']}/check").json()["status"] == "connected")
chk("isolation: user B sees nothing and cannot touch A's", B.http.get("/api/connections").json()["connections"] == [] and B.http.post(f"/api/connections/{b['id']}/check").status_code == 404)
hl = h.post("/api/connections/health").json(); print("   health:", [(x["name"], x["status"]) for x in hl["connections"]])
chk("health check covers all connections", hl["checked"] >= 7)
chk("disconnect works", h.delete(f"/api/connections/{b['id']}").json()["ok"] and h.post(f"/api/connections/{b['id']}/check").status_code == 404)
chk("audit log recorded", len(h.get("/api/connections/audit").json()["audit"]) > 10)
print("ALL PASSED:", ok_all); sys.exit(0 if ok_all else 1)
