"""MOCK TikTok API for tests only. Proves our client code follows the documented request flow; proves nothing about real TikTok."""
from fastapi import FastAPI, Request
import uvicorn
app = FastAPI(); S = {"uploaded": 0, "posted": False}
@app.post("/v2/oauth/token/")
async def tok(request: Request):
    return {"access_token": "mock_access", "refresh_token": "mock_refresh", "expires_in": 86400, "open_id": "mock_open"}
@app.get("/v2/user/info/")
async def ui(): return {"data": {"user": {"display_name": "Mock Account"}}}
@app.post("/v2/post/publish/creator_info/query/")
async def ci(): return {"data": {"privacy_level_options": ["SELF_ONLY", "PUBLIC_TO_EVERYONE"]}}
@app.post("/v2/post/publish/video/init/")
async def init(request: Request):
    b = await request.json(); S["privacy"] = b["post_info"]["privacy_level"]
    return {"data": {"publish_id": "pub1", "upload_url": "http://127.0.0.1:8077/upload"}, "error": {"code": "ok"}}
@app.put("/upload")
async def up(request: Request):
    S["uploaded"] = len(await request.body()); S["posted"] = True; return {}
@app.post("/v2/post/publish/status/fetch/")
async def st(): return {"data": {"status": "PUBLISH_COMPLETE", "publicaly_available_post_id": ["777"] if S["posted"] else []}}
@app.post("/v2/video/list/")
async def vl(): return {"data": {"videos": [{"id": "777", "share_url": "https://mock/v/777"}] if S["posted"] else []}}
@app.get("/_state")
async def state(): return S
if __name__ == "__main__": uvicorn.run(app, host="127.0.0.1", port=8077, log_level="warning")
