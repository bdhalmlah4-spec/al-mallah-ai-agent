from common import Client
c = Client()
r = c.chat("I run a small bakery with 3 employees and want to start taking online orders within two weeks on a budget under 500 USD. Compare the realistic options, pick one, and give me a day-by-day launch plan with what could go wrong.")
print("TOOLS:", [(t["name"], t["ok"], t["detail"][:90]) for t in r["tools_used"]])
print(r["reply"])
r2 = c.chat("Using your plan, what exactly do I do on day 3, and which risk is most likely to delay me?", r["conversation_id"])
print("\n--- FOLLOW-UP ---\nTOOLS:", [(t["name"], t["ok"]) for t in r2["tools_used"]])
print(r2["reply"])
