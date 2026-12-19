"""Universal Connections acceptance tests (items 5-10, 13-14 of the spec). Target service: tests/mock_service.py (real HTTP, local stand-in)."""
import sys, time, httpx, json
from common import Client
M = "http://127.0.0.1:8088"; ok_all = True; results = []
def chk(n, cond, d=""):
    global ok_all; ok_all &= bool(cond); results.append((n, bool(cond))); print(("PASS " if cond else "FAIL "), n, "|", str(d)[:150])
A, B = Client(), Client(); h = A.http
chk("templates are generic (not a closed list)", len(h.get("/api/connections/templates").json()["templates"]) >= 6)
d = h.post("/api/connections/discover", json={"url": M}).json(); print("   discover:", d["signals"], d["suggested"])
chk("discovery finds OAuth metadata of an unknown service", "oauth2" in d["signals"] and "oauth2" in d["suggested"] and d["oauth"]["token_url"].endswith("/token"))
# 6: API connector via the in-app interface, brand-new service defined by spec only (8: no code change)
spec = {"name": "Acme Orders", "method": "api_key", "base_url": M, "auth": {"in": "header", "name": "X-API-Key"}, "test": {"method": "GET", "path": "/me", "expect_status": [200], "expect_json_key": "user"}, "permissions": ["read items", "create items (needs approval)"]}
bad = h.post("/api/connections", json={"spec": spec, "secrets": {"api_key": "WRONG"}}).json()
chk("wrong key is NOT reported connected, reason given", bad["status"] == "failed" and "rejected" in bad["test"]["why"], bad["detail"])
good = h.post("/api/connections", json={"spec": spec, "secrets": {"api_key": "good-key-123"}}).json()
chk("right key: connected after a real test request", good["status"] == "connected" and "HTTP 200" in good["detail"], good["detail"])
cid = good["id"]
chk("secrets never returned by the API", "good-key-123" not in json.dumps(h.get("/api/connections").json()))
import sqlite3, glob
dbf = [f for f in glob.glob("/tmp/data/*.db")][0]
raw = sqlite3.connect(dbf).execute("select secrets from connections where id=?", (cid,)).fetchone()[0]
chk("secret is encrypted at rest", "good-key-123" not in raw and len(raw) > 40)
r = h.post(f"/api/connections/{cid}/request", json={"method": "GET", "path": "/items"}).json()
chk("agent read through the connection works", r["ok"] and r["json"] == {"items": []}, r)
# 14: external action needs approval
r = h.post(f"/api/connections/{cid}/request", json={"method": "POST", "path": "/items", "json_body": {"n": 1}})
chk("write is held for approval, nothing sent", r.status_code == 409 and r.json()["needs_approval"] and httpx.get(M + "/items", headers={"X-API-Key": "good-key-123"}).json()["items"] == [])
aid = r.json()["approval_id"]
chk("approval cannot be granted by another user", B.http.post(f"/api/connections/approvals/{aid}/approve").status_code == 404)
h.post(f"/api/connections/approvals/{aid}/approve")
r = h.post(f"/api/connections/{cid}/request", json={"method": "POST", "path": "/items", "json_body": {"n": 1}, "approval_id": aid}).json()
chk("after approval the write happens once", r["ok"] and len(httpx.get(M + "/items", headers={"X-API-Key": "good-key-123"}).json()["items"]) == 1)
r = h.post(f"/api/connections/{cid}/request", json={"method": "POST", "path": "/items", "json_body": {"n": 2}, "approval_id": aid})
chk("approval is single-use", r.status_code == 409 and r.json().get("needs_approval"))
# 13: failures
f1 = h.post("/api/connections", json={"spec": {**spec, "name": "Down", "base_url": "http://127.0.0.1:9"}, "secrets": {"api_key": "x"}}).json()
chk("unreachable service -> failed with a clear reason", f1["status"] == "failed" and f1["test"]["why"], f1["detail"])
f2 = h.post("/api/connections", json={"spec": {**spec, "name": "Flaky", "test": {"method": "GET", "path": "/flaky"}}, "secrets": {"api_key": "good-key-123"}}).json()
chk("service 500 -> failed, says the service failed", f2["status"] == "failed" and "HTTP 500" in f2["test"]["why"])
f3 = h.post("/api/connections", json={"spec": {**spec, "name": "Paid", "test": {"method": "GET", "path": "/paid"}}, "secrets": {"api_key": "good-key-123"}}).json()
chk("permission/plan limit -> failed with plan/permission hint", f3["status"] == "failed" and "403" in f3["test"]["why"] and "plan" in f3["test"]["needs"])
# session expiry: service stops accepting the stored token -> health flips to needs_attention
bt = h.post("/api/connections", json={"spec": {**spec, "name": "Bearer svc", "method": "bearer", "auth": {}}, "secrets": {"token": "good-token"}}).json()
chk("bearer connector connected", bt["status"] == "connected")
# OAuth2 (5)
osp = {"name": "OAuth svc", "method": "oauth2", "base_url": M, "oauth": {"authorize_url": d["oauth"]["authorize_url"], "token_url": d["oauth"]["token_url"], "scopes": ["read"]}, "test": {"method": "GET", "path": "/me", "expect_json_key": "user"}}
oc = h.post("/api/connections", json={"spec": osp, "secrets": {"client_id": "cid", "client_secret": "cs-ok"}}).json()
chk("oauth connection is pending, not connected, before authorization", oc["status"] == "pending")
st = h.post(f"/api/connections/{oc['id']}/oauth/start").json()
loc = httpx.get(st["authorize_url"], follow_redirects=False).headers["location"]
cb = httpx.get(loc); print("   callback:", cb.status_code, cb.text[:90])
chk("oauth: PKCE + code exchange + verification test -> connected", "verified" in cb.text and [c for c in h.get("/api/connections").json()["connections"] if c["id"] == oc["id"]][0]["status"] == "connected")
chk("oauth: reusing the state is rejected", httpx.get(loc).status_code == 400)
# webhooks
wh = h.post("/api/connections", json={"spec": {"name": "Hook svc", "method": "webhook"}, "secrets": {}}).json()
tok = wh["webhook_url"].split("/")[-1]
chk("webhook pending until a verified event arrives", wh["status"] == "pending")
httpx.post(M.replace("8088", "8000") + wh["webhook_url"], content=b'{"e":1}')
chk("unsigned event is stored but not proof", h.post(f"/api/connections/{wh['id']}/check").json()["status"] != "connected")
import hmac, hashlib
sig = "sha256=" + hmac.new(tok.encode(), b'{"e":2}', hashlib.sha256).hexdigest()
httpx.post("http://127.0.0.1:8000" + wh["webhook_url"], content=b'{"e":2}', headers={"x-signature": sig})
chk("signed event -> connected", h.post(f"/api/connections/{wh['id']}/check").json()["status"] == "connected")
chk("wrong webhook token -> 404", httpx.post("http://127.0.0.1:8000" + wh["webhook_url"][:-3] + "xxx", content=b"{}").status_code == 404)
# 9 isolation
chk("user B sees none of A's connections", B.http.get("/api/connections").json()["connections"] == [])
chk("user B cannot read/check/use/delete A's connection", all(c == 404 for c in (B.http.post(f"/api/connections/{cid}/check").status_code, B.http.post(f"/api/connections/{cid}/request", json={"path": "/items"}).status_code, B.http.delete(f"/api/connections/{cid}").status_code, B.http.get(f"/api/connections/{cid}/events").status_code)))
chk("audit log is per user", B.http.get("/api/connections/audit").json()["audit"] == [] and len(h.get("/api/connections/audit").json()["audit"]) > 5)
# health after revoking at the service
import subprocess
# 10 disconnect
r = h.delete(f"/api/connections/{cid}").json()
chk("disconnect erases credentials", r["ok"] and not sqlite3.connect(dbf).execute("select 1 from connections where id=?", (cid,)).fetchall())
chk("a disconnected connection cannot be used", h.post(f"/api/connections/{cid}/request", json={"path": "/items"}).status_code == 404)
# browser connection (7)
bs = h.post("/api/connections", json={"spec": {"name": "Members site", "method": "browser", "base_url": "http://127.0.0.1:8099"}, "secrets": {}}).json()
chk("browser connection is not 'connected' by name alone", bs["status"] == "pending")
conv = A.chat("hi")["conversation_id"]
h.post("/api/browser/live/open", json={"conversation_id": conv, "goal": "Wait for the owner to sign in; do not type any password", "url": "http://127.0.0.1:8099/login.html"})
time.sleep(10)
c1 = h.post(f"/api/connections/{bs['id']}/check").json()
chk("before sign-in: no proof -> not connected", not c1["ok"], c1.get("why"))
print("   takeover:", h.post("/api/browser/live/takeover").json().get("status"))
h.post("/api/browser/live/input", json={"kind": "type", "text": "open-sesame"}); h.post("/api/browser/live/input", json={"kind": "key", "key": "Enter"})
time.sleep(1)
c2 = h.post(f"/api/connections/{bs['id']}/check").json()
chk("after the owner signs in himself: connected from page evidence", c2["ok"] and c2["status"] == "connected", c2.get("evidence"))
h.post("/api/browser/live/close")
print("ALL PASSED:", ok_all, f"{sum(1 for _,x in results if x)}/{len(results)}"); sys.exit(0 if ok_all else 1)
