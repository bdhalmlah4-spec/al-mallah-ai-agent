import sys
from common import Client
c = Client()
r = c.http.post("/api/agent/skills/selftest", timeout=180); d = r.json()
for s in d["skills"]:
    for ch in s["checks"]: print(("PASS " if ch["ok"] else "FAIL "), s["skill"], "-", ch["check"])
print("ALL PASSED:", d["passed"]); sys.exit(0 if d["passed"] else 1)
