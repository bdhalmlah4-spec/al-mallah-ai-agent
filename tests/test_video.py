import subprocess, json, sys
from common import Client
c = Client()
r = c.chat("اعمل لي فيديو عن فوائد شرب الماء")
print("ASK TURN tools:", [(t["name"], t["ok"], t["detail"][:60]) for t in r["tools_used"]], "tasks:", r["tasks"], "media:", r["media"])
print(r["reply"])
conv = r["conversation_id"]
r2 = c.chat("30 ثانية، عمودي، بصوت تعليق، ستايل هادي ومحترف", conv)
print("\nSPEC TURN tools:", [(t["name"], t["ok"]) for t in r2["tools_used"]], "tasks:", r2["tasks"])
print(r2["reply"])
m = c.wait_message(conv, lambda m: (m.get("meta") or {}).get("media") or (m.get("media") if isinstance(m, dict) else None), timeout=600)
print("\nDELIVERED:", m["content"])
media = (m.get("meta") or {}).get("media") or m.get("media")
print(json.dumps(media, ensure_ascii=False))
data = c.http.get(media["url"])
open("/tmp/video_out.mp4", "wb").write(data.content)
print("download", data.status_code, len(data.content))
