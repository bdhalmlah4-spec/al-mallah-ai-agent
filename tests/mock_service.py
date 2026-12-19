"""A real HTTP service on :8088 used as the target of connector tests (keys, bearer, oauth2, webhooks). It is a local stand-in, not a third-party service."""
import time, secrets as sc, base64, hashlib
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
import uvicorn
app = FastAPI(); DB = {"items": [], "codes": {}}
KEY = "good-key-123"; TOKEN = "good-token"
def need(request: Request):
    a = request.headers
    if a.get("x-api-key") == KEY or request.query_params.get("api_key") == KEY or a.get("authorization") in (f"Bearer {TOKEN}", "Bearer oauth-access-1", "Bearer oauth-access-2"):
        return
    raise HTTPException(401, "bad credentials")
@app.get("/me")
async def me(request: Request): need(request); return {"user": "dana", "plan": "free"}
@app.get("/items")
async def items(request: Request): need(request); return {"items": DB["items"]}
@app.post("/items")
async def add(request: Request): need(request); DB["items"].append(await request.json()); return {"created": True}
@app.get("/flaky")
async def flaky(): raise HTTPException(500, "boom")
@app.get("/paid")
async def paid(request: Request): need(request); raise HTTPException(403, "upgrade your plan")
@app.get("/.well-known/oauth-authorization-server")
async def meta(request: Request):
    b = "http://127.0.0.1:8088"; return {"authorization_endpoint": b + "/authorize", "token_endpoint": b + "/token", "scopes_supported": ["read"]}
@app.get("/authorize")
async def authorize(redirect_uri: str, state: str, code_challenge: str, client_id: str):
    code = sc.token_urlsafe(8); DB["codes"][code] = code_challenge
    return RedirectResponse(f"{redirect_uri}?code={code}&state={state}")
@app.post("/token")
async def token(request: Request):
    from urllib.parse import parse_qs
    f = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
    grant_type, code, code_verifier, client_secret = f.get("grant_type", ""), f.get("code", ""), f.get("code_verifier", ""), f.get("client_secret", "")
    if client_secret != "cs-ok": return JSONResponse({"error": "invalid_client"}, 401)
    if grant_type == "refresh_token": return {"access_token": "oauth-access-2", "expires_in": 3600}
    ch = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip("=")
    if DB["codes"].pop(code, None) != ch: return JSONResponse({"error": "invalid_grant", "error_description": "pkce mismatch"}, 400)
    return {"access_token": "oauth-access-1", "refresh_token": "r1", "expires_in": 3600}
if __name__ == "__main__": uvicorn.run(app, host="127.0.0.1", port=8088, log_level="warning")
