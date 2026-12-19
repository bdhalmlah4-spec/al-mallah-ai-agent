"""Official TikTok connector: OAuth (Login Kit v2) + Content Posting API + visibility check.
Needs TIKTOK_CLIENT_KEY / TIKTOK_CLIENT_SECRET from an approved TikTok app. Never logs tokens."""
import json, os, time
from urllib.parse import urlencode
import httpx

AUTH_URL = os.environ.get("MADAR_TIKTOK_AUTH", "https://www.tiktok.com/v2/auth/authorize/")
API = os.environ.get("MADAR_TIKTOK_API", "https://open.tiktokapis.com").rstrip("/")
SCOPES = "user.info.basic,video.upload,video.publish,video.list"


def creds() -> tuple[str, str]:
    return os.environ.get("TIKTOK_CLIENT_KEY", ""), os.environ.get("TIKTOK_CLIENT_SECRET", "")


def configured() -> bool:
    k, s = creds()
    return bool(k and s)


def status() -> dict:
    if configured():
        return {"configured": True}
    return {"configured": False, "needs": ["TIKTOK_CLIENT_KEY", "TIKTOK_CLIENT_SECRET"],
            "how": "Create an app at developers.tiktok.com, add Login Kit and Content Posting API, request scopes video.upload, video.publish, video.list, set the redirect URI to <server>/api/tiktok/callback, then add both values as Railway service variables."}


def authorize_url(state: str, redirect_uri: str) -> str:
    k, _ = creds()
    return AUTH_URL + "?" + urlencode({"client_key": k, "scope": SCOPES, "response_type": "code", "redirect_uri": redirect_uri, "state": state})


def _token_path(data_dir: str, user_id: str) -> str:
    d = os.path.join(data_dir, "tiktok"); os.makedirs(d, exist_ok=True)
    return os.path.join(d, f"tt_{user_id}.json")


def save_tokens(data_dir: str, user_id: str, tok: dict) -> None:
    p = _token_path(data_dir, user_id)
    tok = {**tok, "obtained_at": time.time()}
    with open(p, "w") as f:
        json.dump(tok, f)
    os.chmod(p, 0o600)


def load_tokens(data_dir: str, user_id: str) -> dict | None:
    p = _token_path(data_dir, user_id)
    return json.load(open(p)) if os.path.exists(p) else None


async def exchange_code(code: str, redirect_uri: str) -> dict:
    k, s = creds()
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/v2/oauth/token/", data={"client_key": k, "client_secret": s, "code": code, "grant_type": "authorization_code", "redirect_uri": redirect_uri})
    d = r.json()
    if r.status_code != 200 or "access_token" not in d:
        raise RuntimeError("token exchange failed: " + str(d.get("error_description") or d.get("error") or r.status_code))
    return d


async def access_token(data_dir: str, user_id: str) -> str | None:
    t = load_tokens(data_dir, user_id)
    if not t:
        return None
    if time.time() < t["obtained_at"] + int(t.get("expires_in", 0)) - 60:
        return t["access_token"]
    k, s = creds()
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/v2/oauth/token/", data={"client_key": k, "client_secret": s, "grant_type": "refresh_token", "refresh_token": t.get("refresh_token", "")})
    d = r.json()
    if r.status_code != 200 or "access_token" not in d:
        return None
    save_tokens(data_dir, user_id, {**t, **d})
    return d["access_token"]


async def user_info(tok: str) -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.get(f"{API}/v2/user/info/", params={"fields": "open_id,display_name,username"}, headers={"Authorization": f"Bearer {tok}"})
    return (r.json().get("data") or {}).get("user") or {}


async def creator_info(tok: str) -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/v2/post/publish/creator_info/query/", headers={"Authorization": f"Bearer {tok}"}, json={})
    return r.json().get("data") or {}


async def post_video(tok: str, path: str, title: str, privacy: str) -> dict:
    """Direct post with FILE_UPLOAD. Returns the publish_id; success of the API call is NOT proof of a visible post."""
    size = os.path.getsize(path)
    body = {"post_info": {"title": title[:150], "privacy_level": privacy, "disable_comment": False},
            "source_info": {"source": "FILE_UPLOAD", "video_size": size, "chunk_size": size, "total_chunk_count": 1}}
    async with httpx.AsyncClient(timeout=300) as c:
        r = await c.post(f"{API}/v2/post/publish/video/init/", headers={"Authorization": f"Bearer {tok}"}, json=body)
        d = r.json()
        if r.status_code != 200 or (d.get("error") or {}).get("code") not in ("ok", None):
            raise RuntimeError("init failed: " + str((d.get("error") or {}).get("message") or r.status_code))
        data = d["data"]
        up = await c.put(data["upload_url"], content=open(path, "rb").read(), headers={"Content-Type": "video/mp4", "Content-Range": f"bytes 0-{size-1}/{size}"})
        if up.status_code not in (200, 201, 206):
            raise RuntimeError(f"upload failed: {up.status_code}")
    return {"publish_id": data["publish_id"]}


async def publish_status(tok: str, publish_id: str) -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/v2/post/publish/status/fetch/", headers={"Authorization": f"Bearer {tok}"}, json={"publish_id": publish_id})
    return r.json().get("data") or {}


async def find_in_account(tok: str, post_ids: list[str]) -> dict | None:
    """Visibility proof: the post id must appear in the account's own video list."""
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/v2/video/list/", params={"fields": "id,title,share_url,create_time"}, headers={"Authorization": f"Bearer {tok}"}, json={"max_count": 20})
    for v in (r.json().get("data") or {}).get("videos", []):
        if str(v.get("id")) in [str(i) for i in post_ids]:
            return v
    return None
