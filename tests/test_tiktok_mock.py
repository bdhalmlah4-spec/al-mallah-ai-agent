"""MOCK-ONLY: full TikTok flow against tests/mock_tiktok.py. Real TikTok is untested."""
import sys, httpx
from urllib.parse import urlparse, parse_qs
from common import Client
c = Client(); ok = True
def chk(n, cond, d=""):
    global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL "), n, d)
chk("status configured", c.http.get("/api/tiktok/status").json().get("configured"))
u = c.http.post("/api/tiktok/connect").json()["url"]; q = parse_qs(urlparse(u).query)
chk("authorize url has scopes+state", "video.publish" in q["scope"][0] and q["state"])
chk("bad state rejected", c.http.get("/api/tiktok/callback", params={"code": "x", "state": "nope"}).status_code == 400)
chk("callback connects", c.http.get("/api/tiktok/callback", params={"code": "abc", "state": q["state"][0]}).status_code == 200)
chk("status connected", c.http.get("/api/tiktok/status").json().get("connected"))
r = c.chat("اعمل لي فيديو شرائح عن فوائد الماء 10 ثواني عمودي من غير صوت هادي")
m = c.wait_message(r["conversation_id"], lambda m: (m.get("meta") or {}).get("media") or m.get("media"), timeout=400)
media = (m.get("meta") or {}).get("media") or m.get("media"); mid = media["id"]; qq = media["player_url"].split("?")[1]
chk("publish before review -> 409", c.http.post(f"/api/media/{mid}/publish", json={"platform": "tiktok"}).status_code == 409)
c.http.post(f"/api/media/{mid}/review?{qq}", json={"decision": "approve"})
chk("approved video still needs publish confirm -> 409", c.http.post(f"/api/media/{mid}/publish", json={"platform": "tiktok"}).status_code == 409)
chk("verify before submit says nothing submitted", not c.http.get(f"/api/media/{mid}/publish/verify").json()["verified"])
c.http.post(f"/api/media/{mid}/publish/confirm")
p = c.http.post(f"/api/media/{mid}/publish", json={"platform": "tiktok"}).json(); print(p)
chk("submitted, not claimed published", p.get("state") == "submitted" and p.get("privacy") == "SELF_ONLY")
v = c.http.get(f"/api/media/{mid}/publish/verify").json(); print(v)
chk("verified only via account video list", v["verified"] and v["share_url"])
chk("mock received the file bytes", httpx.get("http://127.0.0.1:8077/_state").json()["uploaded"] > 1000)
print("ALL PASSED (MOCK):", ok); sys.exit(0 if ok else 1)
