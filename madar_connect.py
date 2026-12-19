"""Universal Connections: data-driven connectors (no per-service code).
A connector SPEC is plain JSON the user can create from the app. Methods: api_key / bearer / basic / oauth2 / webhook / browser.
A connection is 'connected' only after a REAL test request (or page evidence for browser) succeeds."""
import base64, hashlib, hmac, json, os, re, time
from typing import Any
from urllib.parse import urlencode, urlparse
import httpx
from cryptography.fernet import Fernet, InvalidToken

METHODS = ("api_key", "bearer", "basic", "oauth2", "webhook", "browser")
SPEC_FIELDS = {"name", "base_url", "method", "auth", "test", "permissions", "docs_url", "oauth", "limits"}
TEMPLATES = [  # starting points only; any service can be added with a custom spec
    {"id": "generic_api_key", "method": "api_key", "auth": {"in": "header", "name": "X-API-Key"}, "test": {"method": "GET", "path": "/", "expect_status": [200]},
     "help": "Any REST API that takes a key in a header or query parameter."},
    {"id": "generic_bearer", "method": "bearer", "auth": {}, "test": {"method": "GET", "path": "/", "expect_status": [200]}, "help": "Any REST API with a Bearer token."},
    {"id": "generic_basic", "method": "basic", "auth": {}, "test": {"method": "GET", "path": "/", "expect_status": [200]}, "help": "Username and password / API id + secret."},
    {"id": "generic_oauth2", "method": "oauth2", "auth": {}, "oauth": {"authorize_url": "", "token_url": "", "scopes": []}, "test": {"method": "GET", "path": "/", "expect_status": [200]},
     "help": "Any OAuth 2.0 service: you need a developer app (client id and secret) from that service."},
    {"id": "generic_webhook", "method": "webhook", "auth": {}, "help": "Receive events from any service at a private URL."},
    {"id": "generic_browser", "method": "browser", "auth": {}, "help": "Sign in yourself in a secure live browser session; the agent then works inside the page."},
]


class Vault:
    """Per-user encrypted secrets. Key is derived from the server secret + user id, so one user's blob cannot be opened as another's."""
    def __init__(self, server_secret: bytes):
        self.s = server_secret

    def _f(self, user_id: str) -> Fernet:
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"vault|" + self.s + b"|" + user_id.encode()).digest()))

    def seal(self, user_id: str, data: dict) -> str:
        return self._f(user_id).encrypt(json.dumps(data).encode()).decode()

    def open(self, user_id: str, blob: str) -> dict:
        try:
            return json.loads(self._f(user_id).decrypt(blob.encode()))
        except (InvalidToken, ValueError):
            return {}


def validate_spec(spec: dict) -> tuple[dict | None, str]:
    if not isinstance(spec, dict):
        return None, "spec must be an object"
    s = {k: spec[k] for k in SPEC_FIELDS if k in spec}
    s["name"] = str(s.get("name") or "").strip()[:60]
    if not s["name"]:
        return None, "name is required"
    if s.get("method") not in METHODS:
        return None, f"method must be one of {', '.join(METHODS)}"
    if s["method"] != "webhook" and s["method"] != "browser":
        u = urlparse(str(s.get("base_url") or ""))
        if u.scheme not in ("https", "http") or not u.hostname:
            return None, "base_url must be an http(s) address"
        s["base_url"] = str(s["base_url"]).rstrip("/")
    if s["method"] == "browser":
        u = urlparse(str(s.get("base_url") or ""))
        if u.scheme not in ("https", "http") or not u.hostname:
            return None, "base_url (the site address) is required"
    s.setdefault("auth", {}); s.setdefault("permissions", []); s.setdefault("test", {"method": "GET", "path": "/", "expect_status": [200]})
    if s["method"] == "oauth2":
        o = s.get("oauth") or {}
        if not (o.get("authorize_url") and o.get("token_url")):
            return None, "oauth.authorize_url and oauth.token_url are required"
    return s, ""


SECRET_NEEDS = {"api_key": ["api_key"], "bearer": ["token"], "basic": ["username", "password"], "oauth2": ["client_id", "client_secret"], "webhook": [], "browser": []}


def apply_auth(spec: dict, secrets: dict, headers: dict, params: dict) -> None:
    m, a = spec["method"], spec.get("auth") or {}
    if m == "api_key":
        if a.get("in") == "query":
            params[a.get("name", "api_key")] = secrets.get("api_key", "")
        else:
            headers[a.get("name", "X-API-Key")] = (a.get("prefix", "") + secrets.get("api_key", ""))
    elif m == "bearer":
        headers["Authorization"] = "Bearer " + secrets.get("token", "")
    elif m == "basic":
        headers["Authorization"] = "Basic " + base64.b64encode(f"{secrets.get('username','')}:{secrets.get('password','')}".encode()).decode()
    elif m == "oauth2":
        headers["Authorization"] = "Bearer " + secrets.get("access_token", "")


def explain_failure(status: int | None, err: str, spec: dict) -> dict:
    """Plain, specific reasons and what the user must do. Never claims success."""
    if status in (401, 403):
        return {"why": f"the service rejected the credentials or permissions (HTTP {status})", "needs": "check the key/token and that it has the required permissions or scopes; some services need a paid plan or developer approval"}
    if status == 404:
        return {"why": "the test address was not found (HTTP 404)", "needs": "set the correct base address or test path for this service"}
    if status == 429:
        return {"why": "the service is rate limiting this connection (HTTP 429)", "needs": "wait and retry"}
    if status and status >= 500:
        return {"why": f"the service itself failed (HTTP {status})", "needs": "retry later"}
    if status:
        return {"why": f"unexpected answer (HTTP {status})", "needs": "check the expected status in the connector's test"}
    return {"why": "could not reach the service (" + (err or "no answer") + ")", "needs": "check the address and your internet connection, then retry"}


async def request(spec: dict, secrets: dict, method: str, path: str, *, params: dict | None = None, json_body: Any = None, timeout: float = 20, retries: int = 1) -> dict:
    url = spec["base_url"] + (path if path.startswith("/") else "/" + path)
    headers: dict = {"User-Agent": "MADAR-AI/1.0", "Accept": "application/json, */*"}
    q = dict(params or {})
    apply_auth(spec, secrets, headers, q)
    last = ""
    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as c:
                r = await c.request(method.upper(), url, headers=headers, params=q, json=json_body)
            if r.status_code >= 500 and attempt < retries:
                continue
            body = r.text[:4000]
            return {"ok": True, "status": r.status_code, "body": body, "json": _try_json(r)}
        except Exception as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
    return {"ok": False, "status": None, "error": last}


def _try_json(r):
    try:
        return r.json()
    except Exception:
        return None


async def test_connection(spec: dict, secrets: dict) -> dict:
    t = spec.get("test") or {}
    res = await request(spec, secrets, t.get("method", "GET"), t.get("path", "/"))
    ok_status = [int(x) for x in t.get("expect_status", [200])]
    if res["ok"] and res["status"] in ok_status:
        key = t.get("expect_json_key")
        if key and not (isinstance(res.get("json"), dict) and key in res["json"]):
            return {"ok": False, "status": res["status"], **{"why": f"answer did not contain «{key}»", "needs": "check the test path"}}
        return {"ok": True, "status": res["status"], "evidence": f"{t.get('method','GET')} {t.get('path','/')} -> HTTP {res['status']}"}
    return {"ok": False, "status": res.get("status"), **explain_failure(res.get("status"), res.get("error", ""), spec)}


async def discover(url: str) -> dict:
    """Look at a service the way a developer would, and say which connection methods are plausible. Never guesses a success."""
    u = urlparse(url if "://" in url else "https://" + url)
    base = f"{u.scheme}://{u.netloc}"
    found: dict = {"base_url": base, "signals": [], "suggested": []}
    async with httpx.AsyncClient(timeout=10, follow_redirects=True, headers={"User-Agent": "MADAR-AI/1.0"}) as c:
        async def get(p):
            try:
                return await c.get(base + p)
            except Exception:
                return None
        for p, label in (("/.well-known/openid-configuration", "openid"), ("/.well-known/oauth-authorization-server", "oauth2")):
            r = await get(p)
            if r is not None and r.status_code == 200 and _try_json(r):
                d = _try_json(r)
                found["signals"].append(label)
                found["oauth"] = {"authorize_url": d.get("authorization_endpoint"), "token_url": d.get("token_endpoint"), "scopes": d.get("scopes_supported", [])[:20]}
        for p in ("/openapi.json", "/swagger.json", "/api/openapi.json"):
            r = await get(p)
            if r is not None and r.status_code == 200 and isinstance(_try_json(r), dict) and ("openapi" in _try_json(r) or "swagger" in _try_json(r)):
                d = _try_json(r); found["signals"].append("openapi")
                found["openapi"] = {"path": p, "title": (d.get("info") or {}).get("title"), "security_schemes": list(((d.get("components") or {}).get("securitySchemes") or {}).keys())}
                break
        r = await get("/")
        if r is not None:
            wa = r.headers.get("www-authenticate", "")
            if r.status_code == 401 and wa:
                found["signals"].append("www-authenticate:" + wa.split()[0].lower())
            if "text/html" in r.headers.get("content-type", ""):
                found["signals"].append("website")
    s = found["signals"]
    if "openid" in s or "oauth2" in s:
        found["suggested"].append("oauth2")
    if "openapi" in s or any(x.startswith("www-authenticate:bearer") for x in s):
        found["suggested"] += ["bearer", "api_key"]
    if any(x.startswith("www-authenticate:basic") for x in s):
        found["suggested"].append("basic")
    if "website" in s:
        found["suggested"].append("browser")
    if not found["suggested"]:
        found["suggested"] = ["api_key", "browser"]
        found["note"] = "no machine-readable hints; ask the service for API docs, or use the secure browser session if its terms allow"
    found["suggested"] = list(dict.fromkeys(found["suggested"]))
    found["honest_note"] = "Detection shows what is possible, not that it works. A connection counts only after a real test passes. Some services require developer approval, review or a paid plan."
    return found


def pkce_pair() -> tuple[str, str]:
    v = base64.urlsafe_b64encode(os.urandom(40)).decode().rstrip("=")
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")


def oauth_authorize_url(spec: dict, client_id: str, redirect_uri: str, state: str, challenge: str) -> str:
    o = spec["oauth"]
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    if o.get("scopes"):
        q["scope"] = " ".join(o["scopes"])
    sep = "&" if "?" in o["authorize_url"] else "?"
    return o["authorize_url"] + sep + urlencode(q)


async def oauth_exchange(spec: dict, secrets: dict, code: str, redirect_uri: str, verifier: str) -> dict:
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(spec["oauth"]["token_url"], data={"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                         "client_id": secrets["client_id"], "client_secret": secrets["client_secret"], "code_verifier": verifier})
    d = _try_json(r) or {}
    if r.status_code != 200 or "access_token" not in d:
        raise RuntimeError("token exchange failed: " + str(d.get("error_description") or d.get("error") or r.status_code))
    return d


async def oauth_refresh(spec: dict, secrets: dict) -> dict | None:
    if not secrets.get("refresh_token"):
        return None
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(spec["oauth"]["token_url"], data={"grant_type": "refresh_token", "refresh_token": secrets["refresh_token"],
                         "client_id": secrets["client_id"], "client_secret": secrets["client_secret"]})
    d = _try_json(r) or {}
    return d if r.status_code == 200 and "access_token" in d else None


def webhook_signature_ok(secret: str, body: bytes, header: str) -> bool:
    exp = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return bool(header) and hmac.compare_digest(exp, header.removeprefix("sha256="))
