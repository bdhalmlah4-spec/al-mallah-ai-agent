"""(d) Background task finishes while the client is disconnected."""
import time, httpx
from common import Client, BASE
c = Client()
token = c.token
r = c.chat("Research in the background and notify me when done: compare 3 free ways to learn SQL, then recommend one with a 7-day plan.")
conv = r["conversation_id"]
print("tools:", [(t["name"], t["ok"]) for t in r["tools_used"]], "tasks:", r["tasks"])
print("ack:", r["reply"][:300])
c.http.close()
print("\n-- app closed: no connection for 120s --")
time.sleep(120)
h = httpx.Client(base_url=BASE, timeout=60, headers={"authorization": f"Bearer {token}"})
n = h.get("/api/notifications", params={"since": 0}).json()
print("NOTIFICATIONS:", {k: (v if k != "items" else [{kk: str(vv)[:150] for kk, vv in i.items()} for i in v]) for k, v in n.items()})
d = h.get(f"/api/conversations/{conv}/messages").json()
msgs = d["messages"] if isinstance(d, dict) else d
last = [m for m in msgs if m["role"] == "assistant"][-1]
print("\nLAST MESSAGE IN CHAT:\n", last["content"][:2500])
