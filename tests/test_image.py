"""Image understanding: a product image is sent in a conversation that was just about Khamsat; the answer must be about the image."""
import base64, io, sys
from PIL import Image, ImageDraw, ImageFont
from common import Client
img = Image.new("RGB", (480, 640), (240, 240, 240)); d = ImageDraw.Draw(img)
d.rounded_rectangle((120, 60, 360, 580), 40, fill=(10, 60, 160)); d.rectangle((120, 300, 360, 380), fill=(220, 20, 40))
f = ImageFont.load_default(size=44) if hasattr(ImageFont, "load_default") else None
d.text((175, 320), "PEPSI", fill="white", font=f); d.text((150, 450), "330 ml  cola", fill="white", font=ImageFont.load_default(size=26))
buf = io.BytesIO(); img.save(buf, "PNG"); b64 = base64.b64encode(buf.getvalue()).decode()
c = Client(); r1 = c.chat("افتحلي موقع خمسات واقرالي الصفحة الرئيسية"); conv = r1["conversation_id"]
print("turn 1 tools:", [t["name"] for t in r1["tools_used"]])
r2 = c.http.post("/api/chat", json={"message": "ايه ده؟ وايه المكتوب عليه؟", "conversation_id": conv, "image_base64": b64, "image_mime": "image/png"}).json()
print("tools:", [(t["name"], t["ok"]) for t in r2["tools_used"]]); print(r2["reply"][:400])
rep = r2["reply"].lower()
ok = ("pepsi" in rep or "بيبسي" in rep) and "خمسات" not in rep and not any(t["name"] in ("open_browser", "link_platform") for t in r2["tools_used"])
print("IMAGE ANSWER ABOUT THE IMAGE:", ok); sys.exit(0 if ok else 1)
