"""Captcha -> needs_user + manual takeover (real clicks into the same page) -> handback -> agent re-reads and finishes.
Also pause/resume/stop and reconnect (status survives a new HTTP client)."""
import time, httpx
from common import Client, BASE
c = Client(); tok = c.token
conv = c.chat("hi")["conversation_id"]
r = c.http.post("/api/browser/live/open", json={"conversation_id": conv, "goal": "Read the secret report on the site and tell me the revenue figure", "url": "http://127.0.0.1:8099/captcha.html"})
print("open:", r.status_code, r.json())
def view(h=c.http): return h.get("/api/browser/live").json()
for _ in range(30):
    v = view()
    if v["status"] == "needs_user": break
    time.sleep(2)
print("1) CAPTCHA detected ->", v["status"], "|", v["needs_user"][:90])
# reconnect with a brand-new client: session must still be there
h2 = httpx.Client(base_url=BASE, timeout=60, headers={"authorization": f"Bearer {tok}"})
v2 = view(h2); print("2) reconnect sees same session:", v2["session_open"], v2["status"], v2["url"])
print("   input before takeover refused:", h2.post("/api/browser/live/input", json={"kind": "click", "x": 5, "y": 5}).status_code)
print("3) takeover:", h2.post("/api/browser/live/takeover").json()["status"])
# find the button by clicking its position via the screenshot-free path: use keyboard Tab+Enter (real input)
for k in ("Tab", "Enter"):
    print("   key", k, h2.post("/api/browser/live/input", json={"kind": "key", "key": k}).json())
time.sleep(1)
v = view(h2); print("   page after manual input:", v["title"], "|", v["url"])
print("4) handback:", h2.post("/api/browser/live/handback").json()["status"])
for _ in range(40):
    v = view(h2)
    if v["status"] in ("done", "stopped", "error"): break
    time.sleep(3)
print("5) agent final:", v["status"], "|", (v.get("answer") or v.get("reason"))[:200], "| evidence:", v.get("evidence")[:100])
print("   events:", [e["kind"] for e in v["events"]])
# pause / stop on a fresh run
r = c.http.post("/api/browser/live/open", json={"conversation_id": conv, "goal": "Scroll through the page and report its heading", "url": "http://127.0.0.1:8099/index.html"})
print("6) second run:", r.status_code)
print("   pause:", h2.post("/api/browser/live/pause").json()["status"]); time.sleep(2)
print("   stop:", h2.post("/api/browser/live/stop").json()["status"]); time.sleep(6)
print("   after stop:", view(h2)["status"])
print("LESSONS:", c.http.get("/api/agent/lessons").json()["failures"])
