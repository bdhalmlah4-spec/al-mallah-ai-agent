"""Video honesty gate (no keys), slides only on explicit request, player page, review gate, publish refusal."""
import re, time
from common import Client
c = Client()
print("CAPS:", c.http.get("/api/capabilities").json())
r = c.chat("اعمل لي فيديو كرتون متحرك عن فوائد الماء بصوت مصري")
print("tools:", [(t["name"], t["ok"]) for t in r["tools_used"]], "tasks:", r["tasks"], "media:", r["media"])
print(r["reply"][:700])
r2 = c.chat("اعمل لي فيديو شرائح عن فوائد الماء 15 ثانية عمودي من غير صوت هادي", r["conversation_id"])
print("\nSLIDES tools:", [(t["name"], t["ok"]) for t in r2["tools_used"]], "tasks:", r2["tasks"])
m = c.wait_message(r["conversation_id"], lambda m: (m.get("meta") or {}).get("media") or m.get("media"), timeout=400)
media = (m.get("meta") or {}).get("media") or m.get("media")
print(m["content"][:300]); print({k: media.get(k) for k in ("production", "voice", "voice_engine", "review", "player_url")})
page = c.http.get(media["player_url"]); print("PLAYER PAGE", page.status_code, "controls" in page.text, "تنزيل" in page.text, "إغلاق" in page.text)
rg = c.http.get(media["url"], headers={"Range": "bytes=0-99"}); print("RANGE", rg.status_code, rg.headers.get("content-range"), rg.headers.get("content-disposition"))
dl = c.http.get(media["url"] + "&download=1"); print("DOWNLOAD", dl.status_code, dl.headers.get("content-disposition"), len(dl.content))
mid = media["id"]; q = media["player_url"].split("?")[1]
print("PUBLISH before review:", c.http.post(f"/api/media/{mid}/publish", json={"platform": "tiktok"}).json())
print("REVIEW:", c.http.post(f"/api/media/{mid}/review?{q}", json={"decision": "approve"}).json())
pr = c.http.post(f"/api/media/{mid}/publish", json={"platform": "tiktok"}); print("PUBLISH after review:", pr.status_code, pr.json())
