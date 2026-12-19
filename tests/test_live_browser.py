"""(b) The server opens a NAMED real site in its own Chromium, acts inside it, verifies, reports only evidence."""
import time, sys
from common import Client
c = Client()
goal = sys.argv[1] if len(sys.argv) > 1 else "ادخل على ويكيبيديا وابحث عن Cairo وقولي كام عدد سكان القاهرة حسب الصفحة"
r = c.chat(goal)
print("REPLY:", r["reply"][:300]); print("tools:", [(t["name"], t["ok"], t["detail"][:80]) for t in r["tools_used"]]); print("live:", r.get("live_browser"))
conv = r["conversation_id"]
seen = set()
for i in range(90):
    v = c.http.get("/api/browser/live").json()
    for e in v.get("events", []):
        k = (e["t"], e["text"])
        if k not in seen:
            seen.add(k); print(f'  [{e["kind"]}] {e["text"][:200]}')
    if v["status"] in ("done", "stopped", "error", "needs_user", "needs_approval"):
        break
    time.sleep(4)
print("\nFINAL VIEW:", {k: v[k] for k in ("session_open", "status", "url", "title", "step", "last_step_verified", "account")})
print("ANSWER:", v.get("answer"), "\nEVIDENCE:", v.get("evidence"))
shot = c.http.get("/api/browser/live/screenshot"); open("/tmp/live.jpg", "wb").write(shot.content); print("screenshot", shot.status_code, len(shot.content))
msgs = c.messages(conv); msgs = msgs["messages"] if isinstance(msgs, dict) else msgs
print("LAST CHAT MSG:", [m for m in msgs if m["role"] == "assistant"][-1]["content"][:400])
