from common import Client
c = Client()
r = c.chat("I run a small bakery with 3 employees and want to start taking online orders within two weeks on a budget under 500 USD. Compare the realistic options, pick one, and give me a day-by-day launch plan with what could go wrong.")
print("TOOLS:", [(t["name"], t["ok"], t["detail"][:90]) for t in r["tools_used"]])
print(r["reply"])
conv = r["conversation_id"]
r2 = c.chat("Using your plan, what exactly do I do on day 3, and which risk is most likely to delay me?", conv)
print("\n--- FOLLOW-UP (context use) ---\nTOOLS:", [(t["name"], t["ok"]) for t in r2["tools_used"]])
print(r2["reply"])
r3 = c.chat("اعملي خطة من 3 خطوات لتعلم البرمجة في شهرين وأنا مبتدئ", None)
print("\n--- ARABIC ---\nTOOLS:", [(t["name"], t["ok"]) for t in r3["tools_used"]])
print(r3["reply"])
